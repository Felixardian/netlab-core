//! Split from `quic_server.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- hysteria (v1) server ----
//
// Reference: sing-quic hysteria/service.go (control stream
// ClientHello auth, ServerHello rates, per-stream ClientRequest,
// ServerResponse written lazily on first TCP write / eagerly for
// UDP sessions, datagram UDP sessions with hold stream),
// hysteria/protocol.go, hysteria/packet.go. Deviations: Brutal
// congestion not ported (rates exchanged only, as client);
// Session-scoped reassembly and MTU-aware replies are shared with hy2.

pub struct Hy1ServerParams {
    pub users: Vec<common::NamedUser>,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub udp_timeout: std::time::Duration,
}

pub async fn serve_hysteria1(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    params: Hy1ServerParams,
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
            if let Err(e) = hy1_connection(engine.clone(), incoming, &tag, &params).await {
                engine.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("inbound", "hysteria", &tag),
                    format!("hysteria inbound[{tag}] connection error: {e}"),
                );
            }
        });
    }
}

pub(super) async fn hy1_connection(
    engine: Arc<dyn DialContext>,
    incoming: quinn::Incoming,
    tag: &str,
    params: &Hy1ServerParams,
) -> Result<(), CoreError> {
    let source = incoming.remote_address();
    let conn = incoming
        .await
        .map_err(|e| msg(format!("hysteria accept: {e}")))?;
    // Control stream (ProtocolTimeout 10s): ClientHello
    // [version u8][sendBPS u64][recvBPS u64][authLen u16][auth].
    let (mut ctl_send, mut ctl_recv) =
        tokio::time::timeout(std::time::Duration::from_secs(10), conn.accept_bi())
            .await
            .map_err(|_| msg("hysteria: control stream timeout"))?
            .map_err(|e| msg(format!("hysteria accept control stream: {e}")))?;
    let mut head = [0u8; 19];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        ctl_recv.read_exact(&mut head),
    )
    .await
    .map_err(|_| msg("hysteria: client hello timeout"))?
    .map_err(|e| msg(format!("hysteria read client hello: {e}")))?;
    if head[0] != 3 {
        conn.close(quinn::VarInt::from_u64(1).unwrap(), b"protocol error");
        return Err(msg(format!("unsupported client version: {}", head[0])));
    }
    let client_send = u64::from_be_bytes(head[1..9].try_into().unwrap());
    let client_recv = u64::from_be_bytes(head[9..17].try_into().unwrap());
    if client_send == 0 || client_recv == 0 {
        conn.close(quinn::VarInt::from_u64(1).unwrap(), b"protocol error");
        return Err(msg("invalid rate from client"));
    }
    let auth_len = u16::from_be_bytes([head[17], head[18]]) as usize;
    let mut auth = vec![0u8; auth_len];
    if auth_len > 0 {
        ctl_recv
            .read_exact(&mut auth)
            .await
            .map_err(|e| msg(format!("hysteria read client hello: {e}")))?;
    }
    let auth = String::from_utf8_lossy(&auth).into_owned();
    let matched = params.users.iter().find(|u| u.password == auth);
    // ServerHello [ok u8][sendBPS u64][recvBPS u64][msgLen u16][msg].
    let mut hello = Vec::with_capacity(19);
    match matched {
        Some(_) => {
            hello.push(1u8);
            hello.extend_from_slice(&params.send_bps.to_be_bytes());
            hello.extend_from_slice(&params.receive_bps.to_be_bytes());
            hello.extend_from_slice(&0u16.to_be_bytes());
        }
        None => {
            let message = b"Wrong password";
            hello.push(0u8);
            hello.extend_from_slice(&0u64.to_be_bytes());
            hello.extend_from_slice(&0u64.to_be_bytes());
            hello.extend_from_slice(&(message.len() as u16).to_be_bytes());
            hello.extend_from_slice(message);
        }
    }
    ctl_send
        .write_all(&hello)
        .await
        .map_err(|e| msg(format!("hysteria write server hello: {e}")))?;
    let Some(user) = matched else {
        conn.close(quinn::VarInt::from_u64(2).unwrap(), b"auth error");
        return Err(msg(format!("authentication failed, auth_str={auth}")));
    };
    let auth_user = (!user.name.is_empty()).then(|| user.name.clone());
    // Hold control stream open for the connection.
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 1024];
        while let Ok(Some(_)) = ctl_recv.read(&mut buf).await {}
        drop(ctl_send);
    });
    // UDP sessions allocated by hold streams.
    let sessions = Arc::new(std::sync::Mutex::new(
        std::collections::HashSet::<u32>::new(),
    ));
    let next_session = Arc::new(std::sync::atomic::AtomicU32::new(0));
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let sessions = sessions.clone();
        let auth_user = auth_user.clone();
        let udp_timeout = params.udp_timeout;
        runtime::spawn_scoped(async move {
            let mut fragments = crate::outbound::quic::UdpReassembly::default();
            let reply_id = Arc::new(std::sync::atomic::AtomicU16::new(1));
            while let Ok(datagram) = conn.read_datagram().await {
                let Ok((session_id, message)) = crate::outbound::quic::hy1_udp_unpack(&datagram)
                else {
                    continue;
                };
                if !sessions.lock().unwrap().contains(&session_id) {
                    continue;
                }
                let Some(message) = fragments.feed(session_id, message) else {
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
                                crate::outbound::quic::hy1_udp_pack(
                                    session_id, packet_id, id, total, &src, part,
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
    loop {
        let (send, recv) = conn
            .accept_bi()
            .await
            .map_err(|e| msg(format!("hysteria accept stream: {e}")))?;
        let engine = engine.clone();
        let tag = tag.to_string();
        let auth_user = auth_user.clone();
        let sessions = sessions.clone();
        let next_session = next_session.clone();
        runtime::spawn_scoped(async move {
            if let Err(e) = hy1_stream(
                engine.clone(),
                send,
                recv,
                &tag,
                source,
                auth_user,
                sessions,
                next_session,
            )
            .await
            {
                engine.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("inbound", "hysteria", &tag),
                    format!("hysteria inbound[{tag}] stream error: {e}"),
                );
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn hy1_stream(
    engine: Arc<dyn DialContext>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    tag: &str,
    source: SocketAddr,
    auth_user: Option<String>,
    sessions: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>,
    next_session: Arc<std::sync::atomic::AtomicU32>,
) -> Result<(), CoreError> {
    // ClientRequest [udp u8][hostLen u16][host][port u16].
    let mut head = [0u8; 3];
    recv.read_exact(&mut head)
        .await
        .map_err(|e| msg(format!("hysteria read request: {e}")))?;
    let udp = head[0] == 1;
    let host_len = u16::from_be_bytes([head[1], head[2]]) as usize;
    if host_len > 255 {
        return Err(msg("fqdn too long"));
    }
    let mut host = vec![0u8; host_len];
    recv.read_exact(&mut host)
        .await
        .map_err(|e| msg(format!("hysteria read request: {e}")))?;
    let mut port = [0u8; 2];
    recv.read_exact(&mut port)
        .await
        .map_err(|e| msg(format!("hysteria read request: {e}")))?;
    let host = String::from_utf8_lossy(&host).into_owned();
    let port = u16::from_be_bytes(port);
    if udp {
        let session_id = next_session.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        sessions.lock().unwrap().insert(session_id);
        // ServerResponse [ok u8][sessionID u32][msgLen u16].
        let mut response = vec![1u8];
        response.extend_from_slice(&session_id.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        if let Err(e) = send.write_all(&response).await {
            sessions.lock().unwrap().remove(&session_id);
            return Err(msg(format!("hysteria write server response: {e}")));
        }
        // Hold stream: client closing it ends the session.
        let mut buf = [0u8; 1024];
        while let Ok(Some(_)) = recv.read(&mut buf).await {}
        sessions.lock().unwrap().remove(&session_id);
        return Ok(());
    }
    let target = target_of(tag, host, port, "tcp", Some(source), auth_user);
    let stream = quic_stream(send, recv);
    relay_routed_full(
        engine,
        stream,
        target,
        Vec::new(),
        |mut s| async move {
            // ServerResponse ok, session 0, empty message.
            s.write_all(&[1u8, 0, 0, 0, 0, 0, 0]).await?;
            Ok(s)
        },
        |mut s| async move {
            let message = b"dial failed";
            let mut response = vec![0u8, 0, 0, 0, 0];
            response.extend_from_slice(&(message.len() as u16).to_be_bytes());
            response.extend_from_slice(message);
            let _ = s.write_all(&response).await;
            Ok(s)
        },
    )
    .await
}
