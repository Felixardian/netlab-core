//! Split from `quic_server.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- tuic server ----

pub struct TuicServerParams {
    pub users: Vec<common::NamedUser>,
    pub udp_timeout: std::time::Duration,
    /// sing-quic tuic/service.go AuthTimeout (default 3s).
    pub auth_timeout: std::time::Duration,
    /// sing-quic tuic/service.go Heartbeat (default 10s):
    /// server sends heartbeat datagrams at this interval.
    pub heartbeat: std::time::Duration,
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
    let auth = Arc::new(tokio::sync::Mutex::new(None::<Option<String>>));
    // handleAuthTimeout: close when authenticate never arrives.
    {
        let conn = conn.clone();
        let auth = auth.clone();
        let auth_timeout = params.auth_timeout;
        runtime::spawn_scoped(async move {
            tokio::time::sleep(auth_timeout).await;
            if auth.lock().await.is_none() {
                conn.close(
                    quinn::VarInt::from_u64(0).unwrap(),
                    b"authentication timeout",
                );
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
        let auth = auth.clone();
        let udp_timeout = params.udp_timeout;
        runtime::spawn_scoped(async move {
            while let Ok(datagram) = conn.read_datagram().await {
                if datagram.len() >= 2 && datagram[0] == 5 && datagram[1] == 4 {
                    continue; // heartbeat
                }
                let Some(auth_user) = auth.lock().await.clone() else {
                    continue;
                };
                let Ok((session_id, message)) = crate::outbound::quic::tuic_udp_unpack(&datagram)
                else {
                    continue;
                };
                if message.fragment_total > 1 {
                    continue; // fragmented client UDP dropped (deviation)
                }
                let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                {
                    let conn = conn.clone();
                    runtime::spawn_scoped(async move {
                        while let Some((src, data)) = reply_rx.recv().await {
                            let packet = crate::outbound::quic::tuic_udp_pack(
                                session_id,
                                message.packet_id,
                                1,
                                0,
                                Some(&src),
                                &data,
                            );
                            let _ = conn.send_datagram(bytes::Bytes::from(packet));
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
    // relay [5,2,...] (udp_relay_mode quic / udp_over_stream).
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let users = params.users.clone();
        let udp_timeout = params.udp_timeout;
        runtime::spawn_scoped(async move {
            while let Ok(mut recv) = conn.accept_uni().await {
                let engine = engine.clone();
                let conn = conn.clone();
                let tag = tag.clone();
                let auth = auth.clone();
                let users = users.clone();
                runtime::spawn_scoped(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while let Ok(Some(n)) = recv.read(&mut chunk).await {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > 65536 {
                            break;
                        }
                    }
                    if buf.len() < 2 || buf[0] != 5 {
                        return;
                    }
                    match buf[1] {
                        0 => {
                            // Authenticate.
                            if buf.len() < 50 {
                                return;
                            }
                            let uuid: [u8; 16] = buf[2..18].try_into().unwrap();
                            let token = &buf[18..50];
                            let matched = users
                                .iter()
                                .find(|u| common::parse_uuid(&u.uuid) == Some(uuid));
                            let Some(user) = matched else {
                                conn.close(quinn::VarInt::from_u64(0).unwrap(), b"unknown user");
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
                                conn.close(
                                    quinn::VarInt::from_u64(0).unwrap(),
                                    b"authentication failed",
                                );
                                return;
                            }
                            *auth.lock().await =
                                Some((!user.name.is_empty()).then(|| user.name.clone()));
                        }
                        2 => {
                            let Some(auth_user) = auth.lock().await.clone() else {
                                return;
                            };
                            if let Ok((session_id, message)) =
                                crate::outbound::quic::tuic_udp_unpack(&buf)
                            {
                                if message.fragment_total > 1 {
                                    return;
                                }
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
                            }
                        }
                        _ => {}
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
        let auth = auth.clone();
        let auth_timeout = params.auth_timeout;
        runtime::spawn_scoped(async move {
            let mut header = [0u8; 2];
            if recv.read_exact(&mut header).await.is_err() {
                return;
            }
            if header != [5, 1] {
                return;
            }
            // Wait for auth (client sends it first, but stream
            // order is not guaranteed). sing-quic tuic
            // service.go handleStream blocks on authDone and
            // handleAuthTimeout closes the connection when it
            // never arrives: an unauthenticated connect stream
            // must never relay (F-Q1).
            let mut auth_user = None;
            let mut authenticated = false;
            let deadline = tokio::time::Instant::now() + auth_timeout;
            while tokio::time::Instant::now() < deadline {
                {
                    let guard = auth.lock().await;
                    if let Some(user) = &*guard {
                        auth_user = user.clone();
                        authenticated = true;
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            if !authenticated {
                return;
            }
            let Ok(dst) = read_tuic_addr(&mut recv).await else {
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
