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
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::NamedUser],
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let head = read_exact_vec(&mut stream, 18).await?;
    if head[0] != 0 {
        return Err(msg("vless: bad version"));
    }
    let uuid: [u8; 16] = head[1..17].try_into().unwrap();
    let user = users
        .iter()
        .find(|u| crate::outbound::protocol::parse_uuid_pub(&u.uuid) == uuid)
        .ok_or_else(|| msg("vless: unknown user"))?;
    let auth_user = (!user.name.is_empty()).then(|| user.name.clone());
    let addons_len = head[17] as usize;
    let mut flow = String::new();
    if addons_len > 0 {
        let addons = read_exact_vec(&mut stream, addons_len).await?;
        // protobuf: field 1 (flow) wire type 2.
        let mut pos = 0;
        while pos < addons.len() {
            let key = addons[pos];
            pos += 1;
            if key == (1 << 3) | 2 && pos < addons.len() {
                let len = addons[pos] as usize;
                pos += 1;
                if pos + len <= addons.len() {
                    flow = String::from_utf8_lossy(&addons[pos..pos + len]).into_owned();
                }
                pos += len;
            } else {
                break;
            }
        }
    }
    if !flow.is_empty() && flow != user.flow {
        return Err(msg("vless: flow mismatch"));
    }
    let command = read_exact_vec(&mut stream, 1).await?[0];
    match command {
        0x01 => {
            let dst = read_vmess_addrport(&mut stream).await?;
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
            let dst = read_vmess_addrport(&mut stream).await?;
            stream.write_all(&[0, 0]).await?;
            handle_vless_udp(engine, stream, tag, source, dst, udp_timeout, auth_user).await
        }
        0x03 => {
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

async fn handle_vless_udp(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    dst: UdpAddr,
    timeout: std::time::Duration,
    auth_user: Option<String>,
) -> Result<(), CoreError> {
    use crate::outbound::udp::{packetaddr_encode, xudp_encode};
    let magic = dst.host == "sp.v2.udp-over-tcp.arpa" || dst.host.ends_with(".udp-over-tcp.arpa");
    let xudp = dst.host == "v1.mux.cool";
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
            let frame = if xudp {
                match xudp_encode(false, &src, &data) {
                    Ok(f) => f,
                    Err(_) => {
                        adapter::record_vless_udp_reply_encode_failed();
                        continue;
                    }
                }
            } else if magic {
                match packetaddr_encode(&src, &data) {
                    Ok(f) => f,
                    Err(_) => {
                        adapter::record_vless_udp_reply_encode_failed();
                        continue;
                    }
                }
            } else {
                let mut f = (data.len() as u16).to_be_bytes().to_vec();
                f.extend_from_slice(&data);
                f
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
        engine, rd, tag, source, bound, magic, xudp, timeout, reply_tx, auth_user,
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
    magic: bool,
    xudp: bool,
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
        if xudp {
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
            if magic {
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
