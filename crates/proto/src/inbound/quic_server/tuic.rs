//! Split from `quic_server.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- tuic server ----

use crate::outbound::quic::{tuic_udp_unpack, QuicUdpMessage, UdpReassembly};

// After version and command: 8 fixed bytes, a maximum-length domain
// address (family, length, name, port), and a u16-sized payload.
const MAX_UNI_BODY: usize = 8 + 259 + u16::MAX as usize;

// A peer can send each fragment on a different uni stream. Keep the
// bounded table local to this connection and separate from datagrams.
fn unpack_uni_packet(
    fragments: &std::sync::Mutex<UdpReassembly>,
    packet: &[u8],
) -> Result<Option<(u16, QuicUdpMessage)>, CoreError> {
    let (session, message) = tuic_udp_unpack(packet)?;
    let message = fragments.lock().unwrap().feed(u32::from(session), message);
    Ok(message.map(|m| (session, m)))
}

pub struct TuicServerParams {
    pub users: Vec<common::NamedUser>,
    pub udp_timeout: std::time::Duration,
    /// sing-quic tuic/service.go AuthTimeout (default 3s).
    pub auth_timeout: std::time::Duration,
    /// sing-quic tuic/service.go Heartbeat (default 10s):
    /// server sends heartbeat datagrams at this interval.
    pub heartbeat: std::time::Duration,
}

// sing-quic/tuic/service.go closeWithError never sends diagnostic text.
fn close_tuic(conn: &quinn::Connection) {
    conn.close(quinn::VarInt::from_u32(0), b"");
}

pub async fn serve_tuic(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    params: TuicServerParams,
) {
    let params = Arc::new(params);
    let gate = quic_accept_gate();
    while let Some(incoming) = endpoint.accept().await {
        let Some((incoming, permit)) = admit_incoming(&gate, incoming) else {
            continue;
        };
        let engine = engine.clone();
        let tag = tag.clone();
        let params = params.clone();
        runtime::spawn_scoped(async move {
            let _permit = permit;
            let _ = tuic_connection(engine, incoming, &tag, &params).await;
        });
    }
}

pub(super) async fn tuic_connection(
    engine: Arc<dyn DialContext>,
    incoming: quinn::Incoming,
    tag: &str,
    params: &TuicServerParams,
) -> Result<(), CoreError> {
    let source = incoming.remote_address();
    let conn = incoming
        .await
        .map_err(|e| msg(format!("tuic accept: {e}")))?;
    // service_packet.go waits for authDone. A datagram may
    // arrive before the authentication stream is scheduled.
    let (authenticated, auth) = tokio::sync::watch::channel(None::<Option<String>>);
    // handleAuthTimeout: close when authenticate never arrives.
    {
        let conn = conn.clone();
        let auth = auth.clone();
        let auth_timeout = params.auth_timeout;
        runtime::spawn_scoped(async move {
            tokio::time::sleep(auth_timeout).await;
            if auth.borrow().is_none() {
                close_tuic(&conn);
            }
        });
    }
    // loopHeartbeats: server heartbeat datagrams.
    {
        let conn = conn.clone();
        let heartbeat = params.heartbeat;
        runtime::spawn_scoped(async move {
            let mut ticker = tokio::time::interval(heartbeat);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if conn
                            .send_datagram(bytes::Bytes::from_static(&[5, 4]))
                            .is_err()
                        {
                            break;
                        }
                    }
                    _ = conn.closed() => break,
                }
            }
        });
    }
    // Datagrams: heartbeat [5,4] and packet UDP [5,2,...].
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let mut auth = auth.clone();
        let udp_timeout = params.udp_timeout;
        runtime::spawn_scoped(async move {
            let mut fragments = crate::outbound::quic::UdpReassembly::default();
            let reply_id = Arc::new(std::sync::atomic::AtomicU16::new(1));
            while let Ok(datagram) = conn.read_datagram().await {
                if datagram.len() >= 2 && datagram[0] == 5 && datagram[1] == 4 {
                    continue; // heartbeat
                }
                let Some(auth_user) = wait_for_auth(&mut auth, &conn).await else {
                    return;
                };
                let Ok((session_id, message)) = crate::outbound::quic::tuic_udp_unpack(&datagram)
                else {
                    close_tuic(&conn);
                    return;
                };
                let Some(message) = fragments.feed(u32::from(session_id), message) else {
                    continue;
                };
                let reply_id = reply_id.clone();
                let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                {
                    let conn = conn.clone();
                    runtime::spawn_scoped(async move {
                        while let Some((src, data)) = reply_rx.recv().await {
                            let packet_id =
                                reply_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if send_udp_reply(&conn, &data, |id, total, part| {
                                crate::outbound::quic::tuic_udp_pack(
                                    session_id,
                                    packet_id,
                                    total,
                                    id,
                                    (id == 0).then_some(&src),
                                    part,
                                )
                            })
                            .is_err()
                            {
                                break;
                            }
                        }
                    });
                }
                let _ = forward_udp(
                    &engine,
                    &tag,
                    source,
                    &message.destination,
                    &message.data,
                    udp_timeout,
                    ReplySink::Channel(reply_tx),
                    auth_user.as_deref(),
                )
                .await;
            }
        });
    }
    // Uni streams: authenticate [5,0,uuid,token] and packet
    // Packet relay on uni streams (udp_relay_mode=quic).
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let users = params.users.clone();
        let udp_timeout = params.udp_timeout;
        runtime::spawn_scoped(async move {
            let fragments = Arc::new(std::sync::Mutex::new(UdpReassembly::default()));
            while let Ok(mut recv) = conn.accept_uni().await {
                let fragments = fragments.clone();
                let engine = engine.clone();
                let conn = conn.clone();
                let tag = tag.clone();
                let mut auth = auth.clone();
                let authenticated = authenticated.clone();
                let users = users.clone();
                runtime::spawn_scoped(async move {
                    // Authentication is a fixed 50-byte request, not a
                    // read-to-FIN stream. Reject truncated requests immediately.
                    let mut buf = vec![0; 2];
                    if recv.read_exact(&mut buf).await.is_err() || buf[0] != 5 {
                        close_tuic(&conn);
                        return;
                    }
                    match buf[1] {
                        0 => {
                            buf.resize(50, 0);
                            if recv.read_exact(&mut buf[2..]).await.is_err() {
                                close_tuic(&conn);
                                return;
                            }
                        }
                        2 | 3 => {
                            let Ok(body) = recv.read_to_end(MAX_UNI_BODY).await else {
                                close_tuic(&conn);
                                return;
                            };
                            buf.extend_from_slice(&body);
                        }
                        _ => {
                            close_tuic(&conn);
                            return;
                        }
                    }
                    match buf[1] {
                        0 => {
                            // Authenticate.
                            let uuid: [u8; 16] = buf[2..18].try_into().unwrap();
                            let token = &buf[18..50];
                            let matched = users
                                .iter()
                                .find(|u| common::parse_uuid(&u.uuid) == Some(uuid));
                            let Some(user) = matched else {
                                close_tuic(&conn);
                                return;
                            };
                            let mut expected = [0u8; 32];
                            if conn
                                .export_keying_material(
                                    &mut expected,
                                    &uuid,
                                    user.password.as_bytes(),
                                )
                                .is_err()
                                || expected != token
                            {
                                close_tuic(&conn);
                                return;
                            }
                            if authenticated.send_if_modified(|current| {
                                if current.is_some() {
                                    return false;
                                }
                                *current = Some((!user.name.is_empty()).then(|| user.name.clone()));
                                true
                            }) {
                                return;
                            }
                            close_tuic(&conn);
                        }
                        2 => {
                            let Some(auth_user) = wait_for_auth(&mut auth, &conn).await else {
                                return;
                            };
                            if let Ok(packet) = unpack_uni_packet(&fragments, &buf) {
                                let Some((session_id, message)) = packet else {
                                    return;
                                };
                                let (reply_tx, mut reply_rx) =
                                    tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                                {
                                    let conn = conn.clone();
                                    runtime::spawn_scoped(async move {
                                        while let Some((src, data)) = reply_rx.recv().await {
                                            if let Ok(mut send) = conn.open_uni().await {
                                                let packet = crate::outbound::quic::tuic_udp_pack(
                                                    session_id,
                                                    message.packet_id,
                                                    1,
                                                    0,
                                                    Some(&src),
                                                    &data,
                                                );
                                                let _ = send.write_all(&packet).await;
                                                let _ = send.finish();
                                            }
                                        }
                                    });
                                }
                                let _ = forward_udp(
                                    &engine,
                                    &tag,
                                    source,
                                    &message.destination,
                                    &message.data,
                                    udp_timeout,
                                    ReplySink::Channel(reply_tx),
                                    auth_user.as_deref(),
                                )
                                .await;
                            } else {
                                close_tuic(&conn);
                            }
                        }
                        3 if buf.len() == 4 => {}
                        _ => close_tuic(&conn),
                    }
                });
            }
        });
    }
    // Bi streams: connect [5,1,addr].
    loop {
        let (send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| msg(format!("tuic accept stream: {e}")))?;
        let engine = engine.clone();
        let tag = tag.to_string();
        let mut auth = auth.clone();
        let conn = conn.clone();
        runtime::spawn_scoped(async move {
            let mut header = [0u8; 2];
            if recv.read_exact(&mut header).await.is_err() || header != [5, 1] {
                let _ = recv.stop(0u32.into());
                return;
            }
            let Ok(dst) = read_tuic_addr(&mut recv).await else {
                let _ = recv.stop(0u32.into());
                return;
            };
            // Wait for auth (client sends it first, but stream
            // order is not guaranteed). sing-quic tuic
            // service.go handleStream blocks on authDone and
            // handleAuthTimeout closes the connection when it
            // never arrives: an unauthenticated connect stream
            // must never relay (F-Q1).
            let Some(auth_user) = wait_for_auth(&mut auth, &conn).await else {
                return;
            };
            let target = target_of(&tag, dst.host, dst.port, "tcp", Some(source), auth_user);
            let stream = quic_stream(send, recv);
            let _ =
                relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await;
        });
    }
}

pub(super) async fn read_tuic_addr(recv: &mut quinn::RecvStream) -> Result<UdpAddr, CoreError> {
    let mut family = [0u8; 1];
    recv.read_exact(&mut family)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let host = match family[0] {
        1 => {
            let mut octets = [0u8; 4];
            recv.read_exact(&mut octets)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        2 => {
            let mut octets = [0u8; 16];
            recv.read_exact(&mut octets)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        0 => {
            let mut len = [0u8; 1];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            let mut name = vec![0u8; len[0] as usize];
            recv.read_exact(&mut name)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            String::from_utf8_lossy(&name).into_owned()
        }
        other => return Err(msg(format!("tuic: unknown address family {other}"))),
    };
    let mut port = [0u8; 2];
    recv.read_exact(&mut port)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    Ok(UdpAddr {
        host,
        port: u16::from_be_bytes(port),
    })
}

async fn wait_for_auth(
    auth: &mut tokio::sync::watch::Receiver<Option<Option<String>>>,
    conn: &quinn::Connection,
) -> Option<Option<String>> {
    tokio::select! {
        result = auth.wait_for(Option::is_some) => result.ok()?.clone(),
        _ = conn.closed() => None,
    }
}

#[cfg(test)]
mod uni_tests {
    use super::*;
    use crate::outbound::quic::tuic_udp_pack;

    #[test]
    fn uni_reassembles_by_session_out_of_order_and_only_once() {
        let table = std::sync::Mutex::new(UdpReassembly::default());
        let dst = UdpAddr::new("127.0.0.1", 53);
        let part = |session, index, data: &[u8]| {
            let wire = tuic_udp_pack(session, 7, 2, index, (index == 0).then_some(&dst), data);
            unpack_uni_packet(&table, &wire).unwrap()
        };
        assert!(part(1, 1, b"b").is_none());
        assert!(part(1, 1, b"duplicate").is_none());
        assert!(part(2, 0, b"x").is_none());
        let (session, msg) = part(1, 0, &vec![1; 1180]).unwrap();
        assert_eq!(session, 1);
        assert_eq!(msg.destination, dst);
        assert_eq!(msg.data.len(), 1181);
        assert!(msg.data[..1180].iter().all(|&x| x == 1));
        assert_eq!(msg.data[1180], b'b');
        assert_eq!(part(2, 1, b"y").unwrap().1.data, b"xy");
        assert!(part(1, 1, b"late").is_none());
        assert!(unpack_uni_packet(&table, &[5, 2]).is_err());
    }
}
