//! VLESS inbound (official: `protocol/vless/inbound.go`;
//! split from `server.rs`, layout batch 3, pure move).

use super::relay::{forward_udp, read_exact_vec, read_vmess_addrport, relay_routed, target_of};
use adapter::DialContext;
use adapter::ReplySink;
use common::msg;
use common::BoxStream;
use common::CoreError;
use common::UdpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
// ---- vless inbound (sing-vmess vless/server.go) ----

pub async fn handle_vless(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::NamedUser],
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let (mut stream, complete) = common::stream::pending_handshake(stream);
    if stream.read_u8().await? != 0 {
        return Err(msg("vless: bad version"));
    }
    let mut uuid = [0; 16];
    stream.read_exact(&mut uuid).await?;
    let count = stream.read_u8().await?;
    let addons = read_exact_vec(&mut stream, count as usize).await?;
    let flow = read_flow(&addons)?;
    let command = stream.read_u8().await?;
    // sing-vmess/vless.ReadRequest consumes the address before dispatch.
    let destination = if command == 3 {
        None
    } else {
        Some(read_vmess_addrport(&mut stream).await?)
    };
    let user = users
        .iter()
        .find(|u| crate::outbound::protocol::parse_uuid_pub(&u.uuid) == uuid)
        .ok_or_else(|| msg("vless: unknown user"))?;
    if flow != user.flow || (flow == "xtls-rprx-vision" && command == 2) {
        return Err(msg("vless: flow mismatch"));
    }
    let auth_user = (!user.name.is_empty()).then(|| user.name.clone());
    match command {
        1 => {
            let dst = destination.ok_or_else(|| msg("vless: missing address"))?;
            complete();
            // Response header: version + addons len 0. With vision
            // flow the padding layer wraps both directions.
            let target = target_of(tag, dst.host, dst.port, "tcp", Some(source), auth_user);
            if flow == "xtls-rprx-vision" {
                // Response header is raw; padding wraps after it.
                relay_routed(engine, stream, target, Vec::new(), |mut s| async move {
                    s.write_all(&[0, 0]).await?;
                    Ok(crate::outbound::vision::wrap_vless_server(s, uuid))
                })
                .await
            } else {
                relay_routed(engine, stream, target, Vec::new(), |mut s| async move {
                    s.write_all(&[0, 0]).await?;
                    Ok(s)
                })
                .await
            }
        }
        0x02 => {
            // CommandUDP: length-prefixed packets (plain), or
            // packetaddr/xudp magic destinations.
            let dst = destination.ok_or_else(|| msg("vless: missing address"))?;
            complete();
            stream.write_all(&[0, 0]).await?;
            handle_vless_udp(engine, stream, tag, source, dst, udp_timeout, auth_user).await
        }
        0x03 => {
            complete();
            // CommandMux carries no address/port in the header
            // (Xray encoding.EncodeRequestHeader omits it for
            // Mux/Rvs; sing-vmess DialEarlyXUDPPacketConn does
            // the same). UDP clients reach here by default:
            // Xray cone NAT (on unless xray.cone.disabled)
            // turns UDP into Mux/XUDP to v1.mux.cool:666, and
            // sing-box packet_encoding absent/xudp does too.
            // Per-packet destinations ride in the XUDP frames.
            // Reading an addrport here would eat the first
            // frame and hang the client waiting for the
            // response header.
            stream.write_all(&[0, 0]).await?;
            let stream = if flow == "xtls-rprx-vision" {
                // Response header is raw; vision padding wraps
                // the XUDP frames after it (XRV UDP path).
                crate::outbound::vision::wrap_vless_server(stream, uuid)
            } else {
                stream
            };
            let dst = UdpAddr {
                host: "v1.mux.cool".to_string(),
                port: 666,
            };
            handle_vless_udp(engine, stream, tag, source, dst, udp_timeout, auth_user).await
        }
        other => Err(msg(format!("vless: unknown command {other}"))),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UdpFraming {
    Plain,
    PacketAddr,
    Xudp,
}

impl UdpFraming {
    fn for_host(host: &str) -> Self {
        match host {
            crate::outbound::udp::PACKETADDR_MAGIC => Self::PacketAddr,
            "v1.mux.cool" => Self::Xudp,
            _ => Self::Plain,
        }
    }

    fn reply(self, src: &UdpAddr, data: &[u8]) -> Result<Vec<u8>, CoreError> {
        use crate::outbound::udp::{packetaddr_encode, xudp_encode};
        // PacketAddr is carried *inside* a VLESS UDP length prefix.
        // XUDP already supplies its own frame.
        let packet;
        let payload = match self {
            Self::Xudp => return xudp_encode(false, src, data),
            Self::Plain => data,
            Self::PacketAddr => {
                packet = packetaddr_encode(src, data)?;
                &packet[..]
            }
        };
        let len = u16::try_from(payload.len()).map_err(|_| msg("vless udp: packet too large"))?;
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        Ok(frame)
    }
}

async fn handle_vless_udp(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    dst: UdpAddr,
    timeout: std::time::Duration,
    auth_user: Option<String>,
) -> Result<(), CoreError> {
    let framing = UdpFraming::for_host(&dst.host);
    let (rd, mut wr) = tokio::io::split(stream);
    let (reply_tx, mut reply_rx) =
        tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(adapter::UDP_REPLY_QUEUE_CAPACITY);
    let bound = dst.clone();
    // The writer must not outlive the read loop: the engine
    // NAT session keeps a reply-sender clone for the whole
    // udp_timeout, so waiting for the channel to close would
    // hold the connection open long after an XUDP End frame
    // (or client EOF / a frame error) ended the session.
    let (close_tx, mut close_rx) = tokio::sync::oneshot::channel::<()>();
    let writer = runtime::spawn_scoped(async move {
        'writer: loop {
            let (src, data) = tokio::select! {
                _ = &mut close_rx => break,
                reply = reply_rx.recv() => match reply {
                    Some(pair) => pair,
                    None => break,
                },
            };
            let Ok(frame) = framing.reply(&src, &data) else {
                adapter::record_vless_udp_reply_encode_failed();
                continue;
            };
            tokio::select! {
                _ = &mut close_rx => break 'writer,
                result = wr.write_all(&frame) => {
                    if result.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    let result = vless_udp_read_loop(
        engine, rd, tag, source, bound, framing, timeout, reply_tx, auth_user,
    )
    .await;
    let _ = close_tx.send(());
    let _ = writer.await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn vless_udp_read_loop(
    engine: Arc<dyn DialContext>,
    mut rd: tokio::io::ReadHalf<BoxStream>,
    tag: &str,
    source: SocketAddr,
    bound: UdpAddr,
    framing: UdpFraming,
    timeout: std::time::Duration,
    reply_tx: tokio::sync::mpsc::Sender<(UdpAddr, Vec<u8>)>,
    auth_user: Option<String>,
) -> Result<(), CoreError> {
    use crate::outbound::udp::packetaddr_decode;
    // Last XUDP destination: a Keep frame may omit it.
    let mut last_dst: Option<UdpAddr> = None;
    loop {
        let packet: Vec<u8>;
        let mut packet_dst = bound.clone();
        if framing == UdpFraming::Xudp {
            // Assemble the whole frame, then validate it with
            // the parser shared with the VMess path
            // (parse_xudp_frame): identical consistency rules
            // for id/status/option/meta/data lengths.
            let mut head = [0u8; 6];
            if rd.read_exact(&mut head).await.is_err() {
                return Ok(());
            }
            let length = u16::from_be_bytes([head[0], head[1]]) as usize;
            if !(4..=512).contains(&length) {
                return Err(msg(format!("xudp: invalid frame length {length}")));
            }
            let mut frame = head.to_vec();
            frame.resize(2 + length, 0);
            rd.read_exact(&mut frame[6..]).await?;
            if head[5] & 1 == 1 {
                let mut len = [0u8; 2];
                rd.read_exact(&mut len).await?;
                let data_len = u16::from_be_bytes(len) as usize;
                frame.extend_from_slice(&len);
                let at = frame.len();
                frame.resize(at + data_len, 0);
                rd.read_exact(&mut frame[at..]).await?;
            }
            match crate::outbound::udp::parse_xudp_frame(&frame, &mut last_dst)? {
                crate::outbound::udp::XudpFrame::Packet { dst, payload, .. } => {
                    packet_dst = dst;
                    packet = payload;
                }
                crate::outbound::udp::XudpFrame::KeepAlive => continue,
                crate::outbound::udp::XudpFrame::End => return Ok(()),
            }
        } else {
            let mut len = [0u8; 2];
            if rd.read_exact(&mut len).await.is_err() {
                return Ok(());
            }
            let data_len = u16::from_be_bytes(len) as usize;
            let mut data = vec![0u8; data_len];
            rd.read_exact(&mut data).await?;
            if framing == UdpFraming::PacketAddr {
                let (decoded_dst, payload) = packetaddr_decode(&data)?;
                packet_dst = decoded_dst;
                packet = payload;
            } else {
                packet = data;
            }
        }
        if let Err(error) = forward_udp(
            &engine,
            tag,
            source,
            &packet_dst,
            &packet,
            timeout,
            ReplySink::Channel(reply_tx.clone()),
            auth_user.as_deref(),
        )
        .await
        {
            adapter::record_stream_udp_packet_failed();
            engine.log(
                common::LogLevel::Warn,
                format!("vless udp packet forward failed in {tag}: {error}"),
            );
        }
    }
}

// sing-vmess/vless/protocol.go readAddons: flow and seed are the
// only accepted length-delimited fields. The whole block fits in a u8.
fn read_flow(mut buf: &[u8]) -> Result<&str, CoreError> {
    let mut flow = "";
    while let Some((&field, rest)) = buf.split_first() {
        if !matches!(field, 10 | 18) {
            return Err(msg("vless: invalid addon"));
        }
        buf = rest;
        let mut len = 0usize;
        for shift in (0..=63).step_by(7) {
            let (&byte, rest) = buf
                .split_first()
                .ok_or_else(|| msg("vless: short length"))?;
            buf = rest;
            if shift >= 8 && byte & 127 != 0 || shift == 63 && byte >= 128 {
                return Err(msg("vless: invalid length"));
            }
            len |= usize::from(byte & 127).checked_shl(shift).unwrap_or(0);
            if byte < 128 {
                break;
            }
        }
        let (value, rest) = buf
            .split_at_checked(len)
            .ok_or_else(|| msg("vless: truncated addon"))?;
        if field == 10 {
            flow = std::str::from_utf8(value).map_err(|_| msg("vless: invalid flow"))?;
        }
        buf = rest;
    }
    Ok(flow)
}
#[cfg(test)]
mod addon_tests {
    use super::*;
    #[test]
    fn strictly_bounded_fields() {
        assert_eq!(read_flow(&[18, 1, 1, 10, 1, b'x']).unwrap(), "x");
        for bytes in [&[1, 0][..], &[10, 2, 1], &[18, 128], &[10, 255, 255, 255]] {
            assert!(read_flow(bytes).is_err());
        }
    }
}

#[cfg(test)]
mod framing_tests {
    use super::*;

    #[test]
    fn packetaddr_exact_marker_and_nested_length() {
        let mode = UdpFraming::for_host("sp.packet-addr.v2fly.arpa");
        assert_eq!(mode, UdpFraming::PacketAddr);
        for host in [
            "x.sp.packet-addr.v2fly.arpa",
            "sp.v2.udp-over-tcp.arpa",
            "sp.udp-over-tcp.arpa",
        ] {
            assert_eq!(UdpFraming::for_host(host), UdpFraming::Plain);
        }
        assert_eq!(UdpFraming::for_host("v1.mux.cool"), UdpFraming::Xudp);
        let dst = UdpAddr::new("127.0.0.1", 53);
        assert_eq!(
            mode.reply(&dst, b"x").unwrap(),
            [0, 8, 1, 127, 0, 0, 1, 0, 53, b'x']
        );
        assert_eq!(UdpFraming::Plain.reply(&dst, b"x").unwrap(), [0, 1, b'x']);
        let dst = UdpAddr::new("::1", 53);
        let data = vec![0; u16::MAX as usize - 19];
        let frame = mode.reply(&dst, &data).unwrap();
        assert_eq!(&frame[..2], &[255, 255]);
        assert_eq!(
            crate::outbound::udp::packetaddr_decode(&frame[2..])
                .unwrap()
                .0,
            dst
        );
        assert!(mode.reply(&dst, &vec![0; data.len() + 1]).is_err());
    }
}
