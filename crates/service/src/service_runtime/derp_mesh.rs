// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// STUN binding responder (tailscale `net/stun`): request
/// 0x0001, response 0x0101 with XOR-MAPPED-ADDRESS.
pub(crate) fn stun_binding_response(packet: &[u8], source: SocketAddr) -> Option<Vec<u8>> {
    if packet.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes(packet[0..2].try_into().unwrap());
    if msg_type != 0x0001 {
        return None;
    }
    // Magic cookie 0x2112A442 (RFC 5389).
    if packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let transaction = &packet[8..20];
    let mut attr = Vec::new();
    match source {
        SocketAddr::V4(addr) => {
            attr.extend_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0);
            attr.push(0x01);
            let port = addr.port() ^ 0x2112;
            attr.extend_from_slice(&port.to_be_bytes());
            let ip = u32::from(*addr.ip()) ^ 0x2112_a442;
            attr.extend_from_slice(&ip.to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            attr.extend_from_slice(&0x0020u16.to_be_bytes());
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0);
            attr.push(0x02);
            let port = addr.port() ^ 0x2112;
            attr.extend_from_slice(&port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
            mask[4..].copy_from_slice(&transaction[..12]);
            for (i, byte) in addr.ip().octets().iter().enumerate() {
                attr.push(byte ^ mask[i]);
            }
        }
    }
    let mut out = Vec::with_capacity(20 + attr.len());
    out.extend_from_slice(&0x0101u16.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    out.extend_from_slice(transaction);
    out.extend_from_slice(&attr);
    Some(out)
}

/// Mesh dial-out client (derphttp.Client with MeshKey +
/// WatchConnectionChanges): connect, WatchConns, register a
/// packet forwarder per remote peer, reconnect with backoff
/// (RunWatchConnectionLoop).
pub(crate) async fn derp_mesh_loop(
    engine: Arc<ServiceManager>,
    state: Arc<DerpState>,
    mesh: common::DerpMeshWith,
) {
    // Host keep-alive: former Arc<Engine> capture
    let _host_keepalive = engine.host();
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let mut backoff = Duration::from_secs(1);
    loop {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        match derp_mesh_session(&engine, &state, &mesh, id).await {
            Ok(()) => backoff = Duration::from_secs(1),
            Err(e) => {
                engine.log_tagged(
                    LogLevel::Warn,
                    &state.log_tag(),
                    format!("derp mesh({}): {e}", mesh.server),
                );
            }
        }
        state
            .forwarders
            .lock()
            .unwrap()
            .retain(|_, (owner, _)| *owner != id);
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

pub(crate) async fn derp_mesh_session(
    engine: &Arc<ServiceManager>,
    state: &Arc<DerpState>,
    mesh: &common::DerpMeshWith,
    id: u64,
) -> Result<(), CoreError> {
    use adapter::DialContext;
    let hostname = if mesh.host.is_empty() {
        mesh.server.clone()
    } else {
        mesh.host.clone()
    };
    let tls_enabled = mesh.tls.as_ref().is_some_and(|t| t.enabled);
    let port = if mesh.server_port != 0 {
        mesh.server_port
    } else if tls_enabled {
        443
    } else {
        80
    };
    let ctx: Arc<dyn DialContext> = engine.host().dial_context();
    let target = common::Target {
        host: mesh.server.clone(),
        port,
        network: "tcp".into(),
        inbound: String::new(),
        meta: Default::default(),
    };
    let mut stream: BoxStream = if let Some(detour) = &mesh.detour {
        ctx.dial_detour(Some(detour), &target).await?
    } else {
        let resolver = mesh.domain_resolver.as_ref();
        let ips = ctx
            .resolve_domain(
                &mesh.server,
                resolver.and_then(|r| r.server_tag()),
                resolver.and_then(|r| r.strategy.as_deref()),
                "",
                true,
            )
            .await?;
        let mut last_err = msg("derp mesh host did not resolve");
        let mut connected = None;
        for ip in ips {
            match net::with_dialer_options(
                mesh.dialer.clone(),
                net::connect_tcp(SocketAddr::new(ip, port)),
            )
            .await
            {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = e.into(),
            }
        }
        Box::pin(connected.ok_or(last_err)?)
    };
    if tls_enabled {
        let tls = mesh.tls.clone().unwrap_or_default();
        stream = tls::tls::tls_wrap(stream, &tls, &hostname).await?;
    }
    let host_header = if (tls_enabled && port == 443) || (!tls_enabled && port == 80) {
        hostname.clone()
    } else if hostname.contains(':') && !hostname.starts_with('[') {
        format!("[{hostname}]:{port}")
    } else {
        format!("{hostname}:{port}")
    };
    stream
        .write_all(
            format!(
                "GET /derp HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    // Read 101 head; leftover bytes feed the frame reader.
    let mut head = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("derp mesh: unexpected EOF in upgrade"));
        }
        head.extend_from_slice(&chunk[..n]);
        if head.len() > 64 * 1024 {
            return Err(msg("derp mesh: upgrade head too large"));
        }
    };
    if !head.starts_with(b"HTTP/1.1 101") && !head.starts_with(b"HTTP/1.0 101") {
        return Err(msg(format!(
            "derp mesh: upgrade rejected: {}",
            String::from_utf8_lossy(&head[..head.len().min(120)])
        )));
    }
    let mut buffered = head[head_end..].to_vec();
    // FrameServerKey.
    let (frame_type, payload) = derp_read_frame(&mut stream, &mut buffered)
        .await
        .ok_or_else(|| msg("derp mesh: no server key"))?;
    if frame_type != derp_frame::SERVER_KEY || payload.len() < 40 {
        return Err(msg("derp mesh: bad server key frame"));
    }
    let server_public: [u8; 32] = payload[8..40].try_into().unwrap();
    // FrameClientInfo with meshKey (derp.ClientInfo).
    let info = serde_json::json!({
        "version": DERP_PROTOCOL_VERSION,
        "meshKey": state.mesh_key.clone().unwrap_or_default(),
    });
    let nonce = random_bytes::<24>();
    let sealed = nacl_box_seal(
        &server_public,
        &state.private_key,
        &nonce,
        info.to_string().as_bytes(),
    )
    .ok_or_else(|| msg("derp mesh: seal client info"))?;
    let mut payload = state.public_key.to_vec();
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&sealed);
    stream
        .write_all(&derp_encode_frame(derp_frame::CLIENT_INFO, &payload))
        .await?;
    // FrameServerInfo.
    let (frame_type, _) = derp_read_frame(&mut stream, &mut buffered)
        .await
        .ok_or_else(|| msg("derp mesh: no server info"))?;
    if frame_type != derp_frame::SERVER_INFO {
        return Err(msg("derp mesh: bad server info frame"));
    }
    stream
        .write_all(&derp_encode_frame(derp_frame::WATCH_CONNS, &[]))
        .await?;
    stream.flush().await?;
    engine.log_tagged(
        LogLevel::Info,
        &state.log_tag(),
        format!("derp mesh({}) connected", mesh.server),
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let writer = runtime::spawn_scoped(async move {
        while let Some(frame) = rx.recv().await {
            if write_half.write_all(&frame).await.is_err() {
                break;
            }
            let _ = write_half.flush().await;
        }
    });
    let result = async {
        loop {
            let Some((frame_type, payload)) = derp_read_frame(&mut read_half, &mut buffered).await
            else {
                return Err(msg("derp mesh: connection closed"));
            };
            match frame_type {
                derp_frame::PEER_PRESENT if payload.len() >= 32 => {
                    let key: [u8; 32] = payload[..32].try_into().unwrap();
                    if key != state.public_key {
                        state
                            .forwarders
                            .lock()
                            .unwrap()
                            .insert(key, (id, tx.clone()));
                    }
                }
                derp_frame::PEER_GONE if payload.len() >= 32 => {
                    let key: [u8; 32] = payload[..32].try_into().unwrap();
                    let mut forwarders = state.forwarders.lock().unwrap();
                    if forwarders.get(&key).is_some_and(|(owner, _)| *owner == id) {
                        forwarders.remove(&key);
                    }
                }
                derp_frame::PING => {
                    let _ = tx.try_send(derp_encode_frame(derp_frame::PONG, &payload));
                }
                _ => {}
            }
        }
    }
    .await;
    writer.abort();
    result
}

pub(crate) async fn start_derp(
    engine: &Arc<ServiceManager>,
    service: &common::Service,
) -> Result<(), CoreError> {
    // service/derp/service.go NewService validation.
    if !service.tls.as_ref().is_some_and(|tls| tls.enabled) {
        return Err(msg("TLS is required for DERP server"));
    }
    let Some(config_path) = &service.config_path else {
        return Err(msg("missing config_path"));
    };
    let private_key = derp_load_or_generate_key(config_path)?;
    let public_key = derp_public_from_private(&private_key);
    let mut mesh_key = service.mesh_psk.clone();
    if let Some(path) = &service.mesh_psk_file {
        let content =
            std::fs::read_to_string(path).map_err(|_| msg("invalid mesh_psk_path file"))?;
        mesh_key = Some(content.trim().to_string());
    }
    if let Some(key) = &mesh_key {
        // checkMeshKey ^[0-9a-f]{64}$
        if key.len() != 64
            || !key
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(msg("key must contain exactly 64 hex digits"));
        }
    }
    if !service.mesh_with.is_empty() && mesh_key.is_none() {
        return Err(msg("missing mesh psk"));
    }
    let mut verify_keys = Vec::new();
    for key in &service.verify_client_key {
        let hex = key.strip_prefix("nodekey:").unwrap_or(key);
        let bytes = hex_decode(hex)
            .filter(|b| b.len() == 32)
            .ok_or_else(|| msg(format!("invalid verify_client_key: {key}")))?;
        verify_keys.push(bytes.try_into().unwrap());
    }
    // verify_client_inbound: tailcat users allowlist keys
    // (official derp Admission source HasNodeKey over
    // TailcatInbound.UserPublicKeys).
    let mut verify_inbound_configured = false;
    for inbound_tag in &service.verify_client_inbound {
        let inbound = engine
            .options
            .inbounds
            .iter()
            .find(|inbound| &inbound.tag == inbound_tag)
            .ok_or_else(|| {
                msg(format!(
                    "verify_client_inbound: inbound not found: {inbound_tag}"
                ))
            })?;
        let common::InboundKind::Tailcat(options) = &inbound.kind else {
            return Err(msg(format!(
                "verify_client_inbound: inbound is not Tailcat: {inbound_tag}"
            )));
        };
        verify_inbound_configured = true;
        for user in &options.users {
            let bytes = common::base64_decode_strict(&user.public_key)
                .filter(|bytes| bytes.len() == 32)
                .ok_or_else(|| {
                    msg(format!(
                        "verify_client_inbound[{inbound_tag}]: invalid user public_key"
                    ))
                })?;
            verify_keys.push(bytes.try_into().unwrap());
        }
    }
    let mut verify_urls = Vec::new();
    for (index, verify) in service.verify_client_url.iter().enumerate() {
        let client = engine
            .host()
            .resolve_http_client_direct(&verify.http_client)
            .map_err(|e| msg(format!("verify_client_url[{index}]: {e}")))?;
        verify_urls.push((verify.url.clone(), client));
    }
    let state = Arc::new(DerpState {
        tag: service.tag.clone(),
        private_key,
        public_key,
        clients: Mutex::new(HashMap::new()),
        watchers: Mutex::new(Vec::new()),
        verify_keys,
        verify_inbound_configured,
        verify_urls,
        verify_endpoint_tags: service.verify_client_endpoint.clone(),
        forwarders: Mutex::new(HashMap::new()),
        mesh_key,
        home: service.home.clone(),
    });
    if service.stun_enabled {
        let listen = service.stun_listen.clone().unwrap_or_default();
        let (host, port) = listen.udp_bind();
        let socket = net::bind_udp_listener_host_with_options(&host, port, &listen.dialer)
            .await
            .map_err(|e| msg(format!("derp stun listen error: {e}")))?;
        runtime::spawn_scoped(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, source)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                if let Some(response) = stun_binding_response(&buf[..n], source) {
                    let _ = socket.send_to(&response, source).await;
                }
            }
        });
    }
    let mesh_state = state.clone();
    serve_tcp_http(
        engine,
        service,
        &["h2", "http/1.1"],
        move |engine, stream, source| {
            let state = state.clone();
            async move {
                handle_derp_http(engine, stream, state, source).await;
            }
        },
    )
    .await?;
    // Mesh dial-out (service/derp/service.go startMeshWithHost,
    // PostStart): one reconnecting mesh client per mesh_with.
    for mesh in &service.mesh_with {
        runtime::spawn_scoped(derp_mesh_loop(
            engine.clone(),
            mesh_state.clone(),
            mesh.clone(),
        ));
    }
    Ok(())
}
