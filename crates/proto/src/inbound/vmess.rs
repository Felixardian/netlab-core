//! VMess inbound (official: `protocol/vmess/inbound.go`;
//! split from `server.rs`, layout batch 3, pure move).

use super::relay::{forward_udp, relay_routed, target_of};
use adapter::DialContext;
use adapter::ReplySink;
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
    use crate::outbound::udp::{packetaddr_decode, packetaddr_encode, xudp_encode};
    match crate::outbound::vmess::vmess_accept(stream, users).await? {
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
            let magic =
                dst.host == "sp.v2.udp-over-tcp.arpa" || dst.host.ends_with(".udp-over-tcp.arpa");
            let xudp = dst.host == "v1.mux.cool";
            let (reply_tx, mut reply_rx) =
                tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(adapter::UDP_REPLY_QUEUE_CAPACITY);
            let pump_engine = engine.clone();
            let pump_tag = tag.to_string();
            runtime::spawn_scoped(async move {
                while let Some((src, data)) = reply_rx.recv().await {
                    let frame = if xudp {
                        xudp_encode(false, &src, &data)
                    } else if magic {
                        packetaddr_encode(&src, &data)
                    } else {
                        Ok(data)
                    };
                    match frame {
                        Ok(frame) => {
                            if tx.send(frame).await.is_err() {
                                break;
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
            while let Some(packet) = rx.recv().await {
                let (packet_dst, payload) = if magic {
                    packetaddr_decode(&packet)?
                } else if xudp {
                    // XUDP frame in one chunk, validated by the
                    // parser shared with the VLESS path.
                    match crate::outbound::udp::parse_xudp_frame(&packet, &mut last_dst)? {
                        crate::outbound::udp::XudpFrame::Packet { dst, payload, .. } => {
                            (dst, payload)
                        }
                        crate::outbound::udp::XudpFrame::KeepAlive => continue,
                        crate::outbound::udp::XudpFrame::End => return Ok(()),
                    }
                } else {
                    (dst.clone(), packet)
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
            Ok(())
        }
    }
}
