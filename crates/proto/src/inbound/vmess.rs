//! VMess inbound (official: `protocol/vmess/inbound.go`;
//! split from `server.rs`, layout batch 3, pure move).

use super::relay::{forward_udp, relay_routed, target_of};
use crate::outbound::udp::{parse_xudp_frame, XudpFrame};
use crate::outbound::vmess::{COMMAND_MUX, COMMAND_UDP};
use adapter::DialContext;
use adapter::ReplySink;
use bytes::BytesMut;
use common::msg;
use common::BoxStream;
use common::CoreError;
use common::UdpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
// ---- vmess inbound ----

pub async fn handle_vmess(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::NamedUser],
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    handle_vmess_with_mode(
        engine,
        stream,
        tag,
        source,
        users,
        udp_timeout,
        common::VmessLengthMode::default(),
    )
    .await
}

pub async fn handle_vmess_with_mode(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::NamedUser],
    udp_timeout: std::time::Duration,
    mode: common::VmessLengthMode,
) -> Result<(), CoreError> {
    use crate::outbound::udp::{packetaddr_decode, packetaddr_encode, xudp_encode};
    let (stream, complete) = common::stream::pending_handshake(stream);
    let (accepted, command) = crate::outbound::vmess::vmess_accept_with_command(
        stream,
        users,
        mode,
        engine.inbound_replay().map(|r| (r, tag)),
    )
    .await?;
    complete();
    match accepted {
        crate::outbound::vmess::VmessAccepted::Tcp {
            stream,
            dst,
            auth_user,
        } => {
            let target = target_of(tag, dst.host, dst.port, "tcp", Some(source), auth_user);
            relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
        }
        crate::outbound::vmess::VmessAccepted::Udp {
            tx,
            mut rx,
            dst,
            auth_user,
        } => {
            let magic = is_packetaddr(command, &dst.host);
            let xudp = command == COMMAND_MUX;
            let (reply_tx, mut reply_rx) =
                tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(adapter::UDP_REPLY_QUEUE_CAPACITY);
            let pump_engine = engine.clone();
            let pump_tag = tag.to_string();
            // The reply pump must not outlive the read loop
            // (official cddbb59, sing-vmess: mux inbound
            // sending to ended sessions): the NAT session
            // keeps a reply-sender clone for udp_timeout, so
            // without a close signal replies kept being
            // written to the client after an XUDP End frame
            // or EOF ended the session. Same shape as the
            // VLESS writer close signal.
            let (close_tx, mut close_rx) = tokio::sync::oneshot::channel::<()>();
            let pump = runtime::spawn_scoped(async move {
                'pump: loop {
                    let (src, data) = tokio::select! {
                        _ = &mut close_rx => break,
                        reply = reply_rx.recv() => match reply {
                            Some(pair) => pair,
                            None => break,
                        },
                    };
                    let frame = if xudp {
                        xudp_encode(false, &src, &data)
                    } else if magic {
                        packetaddr_encode(&src, &data)
                    } else {
                        Ok(data)
                    };
                    match frame {
                        Ok(frame) => {
                            let mut rest = frame;
                            loop {
                                let tail = if xudp && rest.len() > 15000 {
                                    Some(rest.split_off(15000))
                                } else {
                                    None
                                };
                                tokio::select! {
                                    _ = &mut close_rx => break 'pump,
                                    sent = tx.send(rest) => {
                                        if sent.is_err() {
                                            break 'pump;
                                        }
                                    }
                                }
                                let Some(next) = tail else { break };
                                rest = next;
                            }
                        }
                        Err(error) => {
                            adapter::record_vmess_udp_reply_encode_failed();
                            pump_engine.log(
                                common::LogLevel::Warn,
                                format!("vmess udp reply encode failed in {pump_tag}: {error}"),
                            );
                        }
                    }
                }
            });
            let mut last_dst: Option<UdpAddr> = None;
            let mut result: Result<(), CoreError> = Ok(());
            let mut buf = BytesMut::new();
            'read: loop {
                let (packet_dst, payload) = if xudp {
                    match recv_xudp(&mut rx, &mut buf, &mut last_dst).await {
                        Ok(XudpFrame::Packet { dst, payload, .. }) => {
                            // The destination belongs to this frame, never to the MUX header.
                            (dst, payload)
                        }
                        Ok(XudpFrame::KeepAlive) => continue,
                        Ok(XudpFrame::End) => break,
                        Err(error) => {
                            result = Err(error);
                            break;
                        }
                    }
                } else {
                    let Some(packet) = rx.recv().await else { break };
                    if magic {
                        match packetaddr_decode(&packet) {
                            Ok(decoded) => decoded,
                            Err(error) => {
                                result = Err(error);
                                break 'read;
                            }
                        }
                    } else {
                        (dst.clone(), packet)
                    }
                };
                if let Err(error) = forward_udp(
                    &engine,
                    tag,
                    source,
                    &packet_dst,
                    &payload,
                    udp_timeout,
                    ReplySink::Channel(reply_tx.clone()),
                    auth_user.as_deref(),
                )
                .await
                {
                    adapter::record_stream_udp_packet_failed();
                    engine.log(
                        common::LogLevel::Warn,
                        format!("vmess udp packet forward failed in {tag}: {error}"),
                    );
                }
            }
            let _ = close_tx.send(());
            let _ = pump.await;
            result
        }
    }
}

fn is_packetaddr(command: u8, host: &str) -> bool {
    command == COMMAND_UDP && host == crate::outbound::udp::PACKETADDR_MAGIC
}

// MUX is a byte stream. A VMess chunk can split a frame anywhere or
// contain several frames. Keep only the incomplete tail between reads.
async fn recv_xudp(
    rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    buf: &mut BytesMut,
    last_dst: &mut Option<UdpAddr>,
) -> Result<XudpFrame, CoreError> {
    loop {
        if buf.len() >= 6 {
            let meta = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if !(4..=512).contains(&meta) {
                return Err(msg(format!("xudp: invalid frame length {meta}")));
            }
            let end = 2 + meta;
            let has_data = buf[5] & 1 != 0;
            if !has_data || buf.len() >= end + 2 {
                let size = if has_data {
                    end + 2 + u16::from_be_bytes([buf[end], buf[end + 1]]) as usize
                } else {
                    end
                };
                if buf.len() >= size {
                    return parse_xudp_frame(&buf.split_to(size), last_dst);
                }
            }
        }
        match rx.recv().await {
            Some(chunk) => buf.extend_from_slice(&chunk),
            None if buf.is_empty() => return Ok(XudpFrame::End),
            None => return Err(msg("xudp: truncated frame at EOF")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::udp::xudp_encode;

    #[test]
    fn packetaddr_requires_exact_udp_marker() {
        let marker = "sp.packet-addr.v2fly.arpa";
        assert!(is_packetaddr(COMMAND_UDP, marker));
        assert!(!is_packetaddr(COMMAND_MUX, marker));
        for host in [
            "sp.v2.udp-over-tcp.arpa",
            "v1.mux.cool",
            "x.sp.packet-addr.v2fly.arpa",
        ] {
            assert!(!is_packetaddr(COMMAND_UDP, host));
        }
    }

    #[tokio::test]
    async fn xudp_spans_chunks_and_preserves_following_frames() {
        let dst = UdpAddr::new("127.0.0.1", 53);
        let payload = vec![17; 30001];
        let mut wire = xudp_encode(true, &dst, &payload).unwrap();
        wire.extend_from_slice(&[0, 4, 0, 0, 4, 0]); // KeepAlive
        wire.extend_from_slice(&[0, 4, 0, 0, 2, 1, 0, 1, 7]); // Keep with inherited address
        wire.extend_from_slice(&[0, 4, 0, 0, 3, 0]); // End
        for split in [1, 5, 6, 13, 14, 15, 16, 15000] {
            let (tx, mut rx) = tokio::sync::mpsc::channel(8);
            tx.send(wire[..split].to_vec()).await.unwrap();
            for part in wire[split..].chunks(15000) {
                tx.send(part.to_vec()).await.unwrap();
            }
            drop(tx);
            let mut buf = BytesMut::new();
            let mut last = None;
            let XudpFrame::Packet {
                dst: first,
                payload: data,
                status: 1,
            } = recv_xudp(&mut rx, &mut buf, &mut last).await.unwrap()
            else {
                panic!("missing New")
            };
            assert_eq!(first, dst);
            assert_eq!(data, payload);
            assert!(matches!(
                recv_xudp(&mut rx, &mut buf, &mut last).await.unwrap(),
                XudpFrame::KeepAlive
            ));
            let XudpFrame::Packet {
                dst: next,
                payload: data,
                status: 2,
            } = recv_xudp(&mut rx, &mut buf, &mut last).await.unwrap()
            else {
                panic!("missing Keep")
            };
            assert_eq!(next, dst);
            assert_eq!(data, [7]);
            assert!(matches!(
                recv_xudp(&mut rx, &mut buf, &mut last).await.unwrap(),
                XudpFrame::End
            ));
            assert!(buf.is_empty());
        }
    }

    #[tokio::test]
    async fn bad_mux_stream_never_becomes_plain_udp() {
        for bytes in [
            vec![0, 3, 0, 0, 1, 1],
            vec![2, 1, 0, 0, 1, 1],
            vec![0, 4, 0, 0, 1, 1, 0, 5, 3],
            vec![0, 4, 0, 1, 2, 0],
            vec![0, 4, 0, 0, 2, 1, 0, 1, 9],
        ] {
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);
            tx.send(bytes).await.unwrap();
            drop(tx);
            assert!(recv_xudp(&mut rx, &mut BytesMut::new(), &mut None)
                .await
                .is_err());
        }
    }
}
