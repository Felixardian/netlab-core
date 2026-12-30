//! Split from `ikev2.rs` (layout batch 4, pure move).

use super::*;

// ---- Server ----

pub(super) type IkeSessions = Arc<Mutex<HashMap<u64, Arc<Mutex<ServerSession>>>>>;

pub(super) struct ServerSession {
    pub(super) peer: SocketAddr,
    pub(super) spi_i: u64,
    pub(super) spi_r: u64,
    pub(super) keys: IkeKeys,
    pub(super) nonce_i: Vec<u8>,
    pub(super) nonce_r: Vec<u8>,
    pub(super) message1: Vec<u8>,
    pub(super) message2: Vec<u8>,
    pub(super) esp: Option<Arc<EspSa>>,
    /// Post-AUTH session core (local/peer rekey, MOBIKE,
    /// DPD); built once IKE_AUTH completes.
    pub(super) core: Option<IkeSession>,
    pub(super) mobike_offered: bool,
    /// RFC 7383 fragmentation negotiated in IKE_SA_INIT
    /// (never over TCP encapsulation).
    pub(super) fragmentation: bool,
    pub(super) reassembler: FragmentReassembler,
    pub(super) peer_additional: Vec<IpAddr>,
    pub(super) dh_group: u16,
    pub(super) client_ips: Vec<IpAddr>,
    pub(super) iv_counter: AtomicU64,
    pub(super) peer_schemes: Option<Vec<u16>>,
    /// ADDKE1 ML-KEM-768 selected; IKE_INTERMEDIATE must
    /// complete before IKE_AUTH (RFC 9370 §2.2.2).
    pub(super) addke_pending: bool,
    /// Child SA proposal chosen from SAi2 (suite/protocol/
    /// ESN) and whether USE_TRANSPORT_MODE was requested.
    pub(super) child_proposal: Option<Proposal>,
    pub(super) transport_requested: bool,
    /// RFC 8229 TCP reply channel when the session arrived
    /// over TCP encapsulation.
    pub(super) tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
    pub(super) stage: AuthStage,
    /// (message_id, response) retransmission cache.
    pub(super) last_response: Option<(u32, Vec<Vec<u8>>)>,
}

pub(super) enum AuthStage {
    Initial,
    Eap(Box<EapServerState>),
    Done,
}

pub(super) struct EapServerState {
    pub(super) id_i_body: Vec<u8>,
    pub(super) esp_spi_out: u32,
    pub(super) eap_id: u8,
    pub(super) kind: EapServerKind,
}

#[allow(clippy::large_enum_variant)]
pub(super) enum EapServerKind {
    MsChap {
        username: Option<String>,
        authenticator_challenge: Option<Vec<u8>>,
        msk: Option<[u8; 64]>,
        success_sent: bool,
    },
    Tls {
        peer: EapTlsPeer,
        msk: Option<[u8; 64]>,
        success_sent: bool,
    },
}

/// Preloaded server authentication material (option/ikev2.go):
/// own certificate identity, client-certificate trust roots,
/// and EAP-TLS client roots.
pub(super) struct ServerAuth {
    pub(super) identity: Option<crate::ikev2::auth::CertIdentity>,
    pub(super) client_roots: Vec<Vec<u8>>,
    pub(super) eap_tls_client_roots: Vec<Vec<u8>>,
}

pub async fn start_server(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: IkeV2ServerOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut problems = options.common.start_problems("ikev2-server");
    problems.extend(crate::stack::listen_problems(&options.listen));
    // Authentication (option/ikev2.go): responder authenticates
    // with certificate/key when configured, else pre_shared_key.
    // Initiators authenticate with PSK, a client certificate
    // chaining to client_certificate, EAP-MSCHAPv2 against
    // users, or EAP-TLS when eap_tls is set (preferred over
    // users when both are configured).
    let identity = crate::ikev2::auth::load_identity(
        &options.certificate,
        &options.certificate_path,
        &options.key,
        &options.key_path,
        "server",
    )?;
    let client_roots = crate::ikev2::auth::load_certificates(
        &options.client_certificate,
        &options.client_certificate_path,
        "client",
    )?;
    let mut eap_tls_client_roots = Vec::new();
    if let Some(eap_tls) = &options.eap_tls {
        eap_tls_client_roots = crate::ikev2::auth::load_certificates(
            &eap_tls.client_certificate,
            &eap_tls.client_certificate_path,
            "eap_tls client",
        )?;
        if eap_tls_client_roots.is_empty() {
            eap_tls_client_roots = client_roots.clone();
        }
        if identity.is_none() {
            problems.push("eap_tls requires certificate/key (EAP-TLS server certificate)".into());
        }
        if eap_tls_client_roots.is_empty() {
            problems.push(
                "eap_tls requires client_certificate trust roots for client certificates".into(),
            );
        }
    }
    let has_psk = !options.pre_shared_key.is_empty();
    if identity.is_none() && !has_psk {
        problems
            .push("missing responder authentication (certificate/key or pre_shared_key)".into());
    }
    if !has_psk && client_roots.is_empty() && options.users.is_empty() && options.eap_tls.is_none()
    {
        problems.push(
            "no initiator authentication configured (pre_shared_key, client_certificate, users or eap_tls)"
                .into(),
        );
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "ikev2-server endpoint {tag}: {}",
            problems.join(", ")
        )));
    }
    let server_auth = Arc::new(ServerAuth {
        identity,
        client_roots,
        eap_tls_client_roots,
    });
    check_proposal_strings(&options.ike_proposals, "ike_proposals")?;
    check_proposal_strings(&options.esp_proposals, "esp_proposals")?;
    let addresses = parse_addresses(&options.address);
    if addresses.is_empty() {
        return Err(msg(format!("ikev2-server endpoint {tag}: missing address")));
    }
    let bind: SocketAddr = options.listen.udp_socket_addr();
    let socket = Arc::new(
        net::bind_udp_listener(bind, &options.listen.dialer)
            .await
            .map_err(|e| msg(format!("ikev2-server bind: {e}")))?,
    );
    let mtu = if options.common.mtu == 0 {
        1400
    } else {
        options.common.mtu as usize
    };
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let forwarder = Forwarder {
        engine: engine.clone(),
        inbound: tag.clone(),
        udp_timeout: options.common.udp_timeout_duration(),
        udp_nat_max: options.common.udp_nat_max,
        udp_mapping: crate::stack::nat_behavior(&options.common.udp_mapping),
        udp_filtering: crate::stack::nat_behavior(&options.common.udp_filtering),
        user_lookup: None,
        dst_rewrite: None,
        reply_source: None,
    };
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses.clone(),
        mtu,
        options.common.udp_timeout_duration(),
        Some(forwarder),
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    let sessions: IkeSessions = Arc::new(Mutex::new(HashMap::new()));
    // Return traffic: route by destination IP to a session.
    let sessions_out = sessions.clone();
    let socket_out = socket.clone();
    let return_tx = inner_tx.clone();
    runtime::spawn_scoped(async move {
        let mut limiter = crate::masque::PacketTooBigLimiter::new();
        while let Some(packet) = packet_out_rx.recv().await {
            let Some(parsed) = netstack::stack::parse_ip(&packet) else {
                continue;
            };
            let sessions = sessions_out.lock().await;
            for session in sessions.values() {
                let mut session = session.lock().await;
                if session.client_ips.contains(&parsed.dst) {
                    if let Some(limit) = session
                        .core
                        .as_ref()
                        .and_then(IkeSession::esp_udp_limit)
                        .filter(|limit| packet.len() > *limit)
                    {
                        if let Some(reply) = limiter.reply(&packet, limit) {
                            let _ = return_tx.try_send(reply);
                        }
                        break;
                    }
                    let (dest, encrypted) = if let Some(core) = &session.core {
                        core.esp_encrypt(&packet)
                    } else if let Some(esp) = &session.esp {
                        (session.peer, esp.encrypt(&packet))
                    } else {
                        break;
                    };
                    if !encrypted.is_empty() {
                        if let Some(tcp_tx) = &session.tcp_tx {
                            let _ = tcp_tx.send(encrypted).await;
                        } else {
                            if let Err(error) = socket_out.send_to(&encrypted, dest).await {
                                if is_packet_too_big(&error) {
                                    if let Some(core) = session.core.as_mut() {
                                        core.note_packet_too_big(encrypted.len());
                                        if let Some(limit) = core.esp_udp_limit() {
                                            if let Some(reply) = limiter.reply(&packet, limit) {
                                                let _ = return_tx.try_send(reply);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
    });
    let assigned: Arc<Mutex<HashSet<IpAddr>>> = Arc::new(Mutex::new(HashSet::new()));
    let ctx = Arc::new(ServerCtx {
        local_addr: socket.local_addr().unwrap(),
        policy: RekeyPolicy::from_options(
            options.ike_lifetime.as_deref(),
            options.child_lifetime.as_deref(),
        ),
        dpd_interval: options
            .dpd_interval
            .as_deref()
            .and_then(common::parse_duration)
            .unwrap_or(Duration::from_secs(120)),
        tag,
        options,
        server_auth,
        addresses,
        inner_tx,
        sessions,
        assigned,
    });
    if ctx.options.tcp_encapsulation {
        // RFC 8229 TCP encapsulation listener (default port
        // 4500, or the UDP listen port when explicitly set).
        let tcp_port = if ctx.options.tcp_port != 0 {
            ctx.options.tcp_port
        } else if bind.port() != 0 {
            bind.port()
        } else {
            4500
        };
        let tcp_bind = SocketAddr::new(bind.ip(), tcp_port);
        let listener = tokio::net::TcpListener::bind(tcp_bind)
            .await
            .map_err(|e| msg(format!("ikev2-server tcp bind {tcp_bind}: {e}")))?;
        runtime::spawn_scoped(server_tcp_loop(listener, ctx.clone()));
    }
    runtime::spawn_scoped(server_loop(socket, ctx));
    Ok(handle)
}

pub(super) struct ServerCtx {
    pub(super) tag: String,
    pub(super) options: IkeV2ServerOptions,
    pub(super) server_auth: Arc<ServerAuth>,
    pub(super) addresses: Vec<(IpAddr, u8)>,
    pub(super) inner_tx: mpsc::Sender<Vec<u8>>,
    pub(super) sessions: IkeSessions,
    pub(super) assigned: Arc<Mutex<HashSet<IpAddr>>>,
    pub(super) local_addr: SocketAddr,
    pub(super) policy: RekeyPolicy,
    pub(super) dpd_interval: Duration,
}

pub(super) async fn server_loop(socket: Arc<UdpSocket>, ctx: Arc<ServerCtx>) {
    let mut buf = vec![0u8; 65536];
    let mut scan = tokio::time::interval(Duration::from_millis(500));
    let mut probe_scan = tokio::time::interval(Duration::from_secs(5));
    probe_scan.tick().await;
    loop {
        let (n, peer) = tokio::select! {
            recv = socket.recv_from(&mut buf) => {
                let Ok(pair) = recv else { break };
                pair
            }
            _ = scan.tick() => {
                // Local rekey/DPD/retransmission timers for
                // every established session.
                let snapshot: Vec<Arc<Mutex<ServerSession>>> =
                    ctx.sessions.lock().await.values().cloned().collect();
                let mut seen: Vec<usize> = Vec::new();
                for session_arc in snapshot {
                    if seen.contains(&(Arc::as_ptr(&session_arc) as usize)) {
                        continue;
                    }
                    seen.push(Arc::as_ptr(&session_arc) as usize);
                    let (outgoings, closed, tcp_tx) = {
                        let mut session = session_arc.lock().await;
                        let tcp_tx = session.tcp_tx.clone();
                        match &mut session.core {
                            Some(core) => (core.tick(Instant::now()), core.closed, tcp_tx),
                            None => (Vec::new(), false, tcp_tx),
                        }
                    };
                    for outgoing in outgoings {
                        if let Some(tcp_tx) = &tcp_tx {
                            let _ = tcp_tx.send(outgoing.wire).await;
                        } else {
                            let _ = socket.send_to(&outgoing.wire, outgoing.dest).await;
                        }
                    }
                    sync_session_map(&ctx.sessions, &session_arc, closed).await;
                }
                continue;
            }
            _ = probe_scan.tick() => {
                // MOBIKE responder address announcement: only
                // when listening on a wildcard address (a
                // bound address cannot move). Detection is a
                // route probe poll; no interface-change
                // callback is wired into endpoints. TCP
                // sessions are pinned to their connection and
                // do not move.
                if ctx.local_addr.ip().is_unspecified() {
                    let snapshot: Vec<Arc<Mutex<ServerSession>>> =
                        ctx.sessions.lock().await.values().cloned().collect();
                    let mut seen: Vec<usize> = Vec::new();
                    for session_arc in snapshot {
                        if seen.contains(&(Arc::as_ptr(&session_arc) as usize)) {
                            continue;
                        }
                        seen.push(Arc::as_ptr(&session_arc) as usize);
                        let outgoings = {
                            let mut session = session_arc.lock().await;
                            if session.tcp_tx.is_some() {
                                Vec::new()
                            } else {
                                match &mut session.core {
                                    Some(core) if core.mobike => {
                                        match probe_local_ip(core.peer) {
                                            Some(ip) => core.note_local_address(
                                                SocketAddr::new(ip, ctx.local_addr.port()),
                                                Instant::now(),
                                            ),
                                            None => Vec::new(),
                                        }
                                    }
                                    _ => Vec::new(),
                                }
                            }
                        };
                        for outgoing in outgoings {
                            let _ = socket.send_to(&outgoing.wire, outgoing.dest).await;
                        }
                    }
                }
                continue;
            }
        };
        let data = buf[..n].to_vec();
        for (dest, wire) in server_datagram(&ctx, &data, peer, None).await {
            let _ = socket.send_to(&wire, dest).await;
        }
    }
}

/// RFC 8229 TCP encapsulation accept loop: length-prefixed
/// frames in both directions on each connection.
pub(super) async fn server_tcp_loop(listener: tokio::net::TcpListener, ctx: Arc<ServerCtx>) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            break;
        };
        let ctx = ctx.clone();
        runtime::spawn_scoped(async move {
            let (mut read, mut write) = stream.into_split();
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
            runtime::spawn_scoped(async move {
                while let Some(wire) = rx.recv().await {
                    let mut frame = Vec::with_capacity(2 + wire.len());
                    frame.extend_from_slice(&(wire.len() as u16).to_be_bytes());
                    frame.extend_from_slice(&wire);
                    if write.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            });
            loop {
                let mut header = [0u8; 2];
                if read.read_exact(&mut header).await.is_err() {
                    break;
                }
                let length = u16::from_be_bytes(header) as usize;
                if length == 0 {
                    continue; // keepalive / stream sync
                }
                let mut data = vec![0u8; length];
                if read.read_exact(&mut data).await.is_err() {
                    break;
                }
                for (_, wire) in server_datagram(&ctx, &data, peer, Some(tx.clone())).await {
                    if tx.send(wire).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
}

/// One inbound datagram/frame (UDP or TCP-carried): returns
/// reply wires with destinations (destination ignored on
/// TCP, where the connection pins the peer).
pub(super) async fn server_datagram(
    ctx: &ServerCtx,
    data: &[u8],
    peer: SocketAddr,
    tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    if data == [0xff] {
        return out;
    }
    if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
        // IKE message.
        let Ok(message) = parse_message(&data[4..]) else {
            return out;
        };
        match message.exchange {
            EX_SA_INIT => {
                if let Ok(response) = handle_sa_init(
                    &message,
                    peer,
                    ctx.local_addr,
                    &ctx.sessions,
                    &ctx.server_auth,
                    &ctx.options,
                    tcp_tx,
                )
                .await
                {
                    let mut wire = vec![0, 0, 0, 0];
                    wire.extend_from_slice(&response);
                    out.push((peer, wire));
                }
            }
            EX_INTERMEDIATE => match resolve_fragment(&message, &ctx.sessions).await {
                FragmentInput::Drop => {}
                FragmentInput::Cached(responses) => {
                    for wire in marker_wires(responses) {
                        out.push((peer, wire));
                    }
                }
                FragmentInput::Ready(inner) => {
                    if let Ok(responses) = handle_intermediate(&message, inner, &ctx.sessions).await
                    {
                        for wire in marker_wires(responses) {
                            out.push((peer, wire));
                        }
                    }
                }
            },
            EX_AUTH => {
                let inner = match resolve_fragment(&message, &ctx.sessions).await {
                    FragmentInput::Drop => None,
                    FragmentInput::Cached(responses) => {
                        for wire in marker_wires(responses) {
                            out.push((peer, wire));
                        }
                        None
                    }
                    FragmentInput::Ready(inner) => Some(inner),
                };
                if let Some(inner) = inner {
                    if let Ok(responses) = handle_auth(
                        &message,
                        inner,
                        peer,
                        &ctx.tag,
                        &ctx.options,
                        &ctx.server_auth,
                        &ctx.addresses,
                        &ctx.sessions,
                        &ctx.assigned,
                    )
                    .await
                    {
                        for wire in marker_wires(responses) {
                            out.push((peer, wire));
                        }
                        // Build the session core once AUTH has
                        // installed the Child SA.
                        let session_arc = ctx.sessions.lock().await.get(&message.spi_i).cloned();
                        if let Some(session_arc) = session_arc {
                            let mut session = session_arc.lock().await;
                            if session.core.is_none() && matches!(session.stage, AuthStage::Done) {
                                if let Some(esp) = session.esp.take() {
                                    // Baseline the core's local
                                    // address on the route-selected
                                    // source IP when listening on
                                    // the wildcard address, so the
                                    // MOBIKE probe scan does not
                                    // report a spurious move (and
                                    // announce additional
                                    // addresses) at its first tick.
                                    let core_local = if ctx.local_addr.ip().is_unspecified() {
                                        probe_local_ip(session.peer)
                                            .map(|ip| SocketAddr::new(ip, ctx.local_addr.port()))
                                            .unwrap_or(ctx.local_addr)
                                    } else {
                                        ctx.local_addr
                                    };
                                    let mut core = IkeSession::new(
                                        session.peer,
                                        core_local,
                                        false,
                                        false,
                                        session.spi_i,
                                        session.spi_r,
                                        session.keys.clone(),
                                        esp,
                                        session.dh_group,
                                        session.mobike_offered && session.tcp_tx.is_none(),
                                        session.fragmentation,
                                        false,
                                        ctx.policy,
                                        ctx.dpd_interval,
                                        0,
                                        session.iv_counter.load(Ordering::SeqCst),
                                        Instant::now(),
                                    );
                                    core.peer_additional = session.peer_additional.clone();
                                    session.core = Some(core);
                                }
                            }
                        }
                    }
                }
            }
            EX_INFORMATIONAL | EX_CREATE_CHILD => {
                let session_arc = ctx.sessions.lock().await.get(&message.spi_i).cloned();
                if let Some(session_arc) = session_arc {
                    let (outgoings, closed) = {
                        let mut session = session_arc.lock().await;
                        match &mut session.core {
                            Some(core) => (
                                core.handle_ike(&data[4..], peer, Instant::now()),
                                core.closed,
                            ),
                            None => (Vec::new(), false),
                        }
                    };
                    for outgoing in outgoings {
                        out.push((outgoing.dest, outgoing.wire));
                    }
                    sync_session_map(&ctx.sessions, &session_arc, closed).await;
                }
            }
            _ => {}
        }
        return out;
    }
    // Child SA packet (ESP, or AH with its IP header): find
    // session by SPI (current or retained pre-rekey SA).
    if data.len() >= 4 {
        let spi = match ah_parse(data) {
            Some((_, _, spi, _)) => spi,
            None => u32::from_be_bytes(data[0..4].try_into().unwrap()),
        };
        let sessions_snapshot: Vec<Arc<Mutex<ServerSession>>> =
            ctx.sessions.lock().await.values().cloned().collect();
        for session_arc in sessions_snapshot {
            let packet = {
                let mut session = session_arc.lock().await;
                let over_tcp = session.tcp_tx.is_some();
                match &mut session.core {
                    Some(core) if core.esp_spi_known(spi) => {
                        let packet = core.esp_decrypt(data, peer).await;
                        if packet.is_some() && !core.mobike && !over_tcp && peer != core.peer {
                            core.peer = peer;
                        }
                        packet.map(|packet| (packet, session.client_ips.clone()))
                    }
                    _ => None,
                }
            };
            if let Some((packet, client_ips)) = packet {
                if let Some(parsed) = netstack::stack::parse_ip(&packet) {
                    if client_ips.contains(&parsed.src) {
                        let _ = ctx.inner_tx.send(packet).await;
                    }
                }
                break;
            }
        }
    }
    out
}

/// Keep the SPI_i -> session map aligned with the core's
/// current and retained IKE SAs after rekeying; drop the
/// session entirely when closed.
pub(super) async fn sync_session_map(
    sessions: &IkeSessions,
    session_arc: &Arc<Mutex<ServerSession>>,
    closed: bool,
) {
    let valid: Vec<u64> = {
        let session = session_arc.lock().await;
        match &session.core {
            Some(core) => {
                let mut valid = vec![core.spi_i];
                valid.extend(core.retained_ike.iter().map(|r| r.spi_i));
                valid
            }
            None => vec![session.spi_i],
        }
    };
    let mut sessions = sessions.lock().await;
    sessions
        .retain(|spi_i, arc| !Arc::ptr_eq(arc, session_arc) || (!closed && valid.contains(spi_i)));
    if !closed {
        for spi_i in valid {
            sessions.insert(spi_i, session_arc.clone());
        }
    }
}

/// Inbound SKF handling for the pre-AUTH exchanges
/// (IKE_INTERMEDIATE / IKE_AUTH), where no session core
/// exists yet to reassemble in `IkeSession::handle_ike`.
pub(super) enum FragmentInput {
    /// Incomplete fragment set, invalid/unnegotiated
    /// fragment, or retransmitted fragment other than the
    /// first: send nothing (RFC 7383 §2.6/§2.6.1).
    Drop,
    /// Retransmitted fragment 1 of an already-processed
    /// request: resend the cached response datagrams.
    Cached(Vec<Vec<u8>>),
    /// Unfragmented message (`None`: handler decrypts SK),
    /// or a completed fragment set with its inner payloads.
    Ready(Option<Vec<IkePayload>>),
}

pub(super) async fn resolve_fragment(message: &Message, sessions: &IkeSessions) -> FragmentInput {
    let Some((number, total)) = message_fragment(message) else {
        return FragmentInput::Ready(None);
    };
    if number == 0 || total == 0 || number > total {
        return FragmentInput::Drop;
    }
    let Some(session_arc) = sessions.lock().await.get(&message.spi_i).cloned() else {
        return FragmentInput::Drop;
    };
    let mut session = session_arc.lock().await;
    if !session.fragmentation {
        return FragmentInput::Drop;
    }
    let Ok((first_inner, chunk)) = decrypt_sk_content(message, &session.keys.sk_ei, PL_SKF) else {
        return FragmentInput::Drop;
    };
    if let Some((message_id, cached)) = &session.last_response {
        if *message_id == message.message_id {
            return if number == 1 {
                FragmentInput::Cached(cached.clone())
            } else {
                FragmentInput::Drop
            };
        }
    }
    match session.reassembler.feed(
        FragKey::of(message),
        number,
        total,
        first_inner,
        chunk,
        Instant::now(),
    ) {
        Some(inner) => FragmentInput::Ready(Some(inner)),
        None => FragmentInput::Drop,
    }
}

pub(super) async fn handle_sa_init(
    message: &Message,
    peer: SocketAddr,
    local_addr: SocketAddr,
    sessions: &IkeSessions,
    server_auth: &ServerAuth,
    options: &IkeV2ServerOptions,
    tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
) -> Result<Vec<u8>, CoreError> {
    let sa = message
        .find(PL_SA)
        .ok_or_else(|| msg("ikev2-server: missing SAi1"))?;
    let proposals = parse_sa(&sa.body)?;
    let ke = message
        .find(PL_KE)
        .ok_or_else(|| msg("ikev2-server: missing KEi"))?;
    if ke.body.len() < 4 {
        return Err(msg("ikev2-server: truncated KEi"));
    }
    let ke_group = u16::from_be_bytes([ke.body[0], ke.body[1]]);
    let allowed_encrs = ike_encrs(&options.ike_proposals);
    let restrict_encr = !options.ike_proposals.is_empty();
    let chosen = proposals
        .iter()
        .find(|p| {
            p.dh_group == Some(ke_group) && (!restrict_encr || allowed_encrs.contains(&p.encr))
        })
        .cloned();
    let Some(chosen) = chosen else {
        // INVALID_KE_PAYLOAD with the first acceptable group, or
        // NO_PROPOSAL_CHOSEN when nothing matches.
        if let Some(first) = proposals.first() {
            if let Some(group) = first.dh_group {
                let response = build_message(
                    message.spi_i,
                    0,
                    EX_SA_INIT,
                    0x20,
                    0,
                    &[notify_payload(NOTIFY_INVALID_KE, &group.to_be_bytes())],
                );
                return Ok(response);
            }
        }
        let response = build_message(
            message.spi_i,
            0,
            EX_SA_INIT,
            0x20,
            0,
            &[notify_payload(NOTIFY_NO_PROPOSAL, &[])],
        );
        return Ok(response);
    };
    let mut chosen = chosen;
    let intermediate_offered = message
        .notifies()
        .iter()
        .any(|(t, _)| *t == NOTIFY_INTERMEDIATE_SUPPORTED);
    if !intermediate_offered {
        // RFC 9370 §2.2.1: ADDKE transforms without the
        // INTERMEDIATE_EXCHANGE_SUPPORTED notify are treated
        // as unknown; select NONE.
        if !chosen.addke.is_empty() {
            chosen.addke = vec![0];
        }
    }
    let addke_selected = chosen.addke.first() == Some(&KE_MLKEM768);
    if options.post_quantum == "required" && !addke_selected {
        let response = build_message(
            message.spi_i,
            0,
            EX_SA_INIT,
            0x20,
            0,
            &[notify_payload(NOTIFY_NO_PROPOSAL, &[])],
        );
        return Ok(response);
    }
    let nonce_i = message
        .find(PL_NONCE)
        .ok_or_else(|| msg("ikev2-server: missing Ni"))?
        .body
        .clone();
    let keypair = dh_generate(ke_group)?;
    let shared = dh_shared(&keypair, &ke.body[4..])?;
    let spi_r = random_u64();
    let nonce_r = random_bytes(32);
    let keys = derive_ike_keys_suite(
        &shared,
        &nonce_i,
        &nonce_r,
        message.spi_i,
        spi_r,
        chosen.encr,
    );
    let mut ke_body = Vec::new();
    ke_body.extend_from_slice(&ke_group.to_be_bytes());
    ke_body.extend_from_slice(&[0, 0]);
    ke_body.extend_from_slice(&keypair.public);
    let mut payloads = vec![
        sa_payload(&[chosen]),
        IkePayload {
            payload_type: PL_KE,
            body: ke_body,
        },
        IkePayload {
            payload_type: PL_NONCE,
            body: nonce_r.clone(),
        },
        nat_d_src_payload(message.spi_i, spi_r, local_addr),
        nat_d_payload(NOTIFY_NAT_D_DST, message.spi_i, spi_r, peer),
        sig_hash_notify(),
    ];
    if addke_selected {
        payloads.push(notify_payload(NOTIFY_INTERMEDIATE_SUPPORTED, &[]));
    }
    // RFC 7383 §2.3: echo IKE fragmentation support only
    // when the initiator offered it, and never over TCP
    // encapsulation.
    let fragmentation = tcp_tx.is_none()
        && message
            .notifies()
            .iter()
            .any(|(t, _)| *t == NOTIFY_FRAGMENTATION_SUPPORTED);
    if fragmentation {
        payloads.push(notify_payload(NOTIFY_FRAGMENTATION_SUPPORTED, &[]));
    }
    if let Some(body) = crate::ikev2::auth::certreq_body(&server_auth.client_roots) {
        payloads.push(IkePayload {
            payload_type: PL_CERTREQ,
            body,
        });
    }
    let response = build_message(message.spi_i, spi_r, EX_SA_INIT, 0x20, 0, &payloads);
    let session = ServerSession {
        peer,
        spi_i: message.spi_i,
        spi_r,
        keys,
        nonce_i,
        nonce_r,
        message1: message.raw.clone(),
        message2: response.clone(),
        esp: None,
        core: None,
        mobike_offered: false,
        fragmentation,
        reassembler: FragmentReassembler::default(),
        peer_additional: Vec::new(),
        dh_group: ke_group,
        client_ips: Vec::new(),
        iv_counter: AtomicU64::new(1),
        peer_schemes: peer_sig_schemes(&message.notifies()),
        addke_pending: addke_selected,
        child_proposal: None,
        transport_requested: false,
        tcp_tx,
        stage: AuthStage::Initial,
        last_response: None,
    };
    sessions
        .lock()
        .await
        .insert(message.spi_i, Arc::new(Mutex::new(session)));
    Ok(response)
}

/// RFC 9370 IKE_INTERMEDIATE responder: encapsulate to the
/// initiator's ML-KEM-768 key and re-derive IKE keys.
pub(super) async fn handle_intermediate(
    message: &Message,
    inner: Option<Vec<IkePayload>>,
    sessions: &IkeSessions,
) -> Result<Vec<Vec<u8>>, CoreError> {
    let session = sessions
        .lock()
        .await
        .get(&message.spi_i)
        .cloned()
        .ok_or_else(|| msg("ikev2-server: unknown IKE SA"))?;
    let mut session = session.lock().await;
    if let Some((message_id, cached)) = &session.last_response {
        if *message_id == message.message_id && !session.addke_pending {
            return Ok(cached.clone());
        }
    }
    if !session.addke_pending {
        return Err(msg(
            "ikev2-server: IKE_INTERMEDIATE without negotiated ADDKE1",
        ));
    }
    let inner = match inner {
        Some(inner) => inner,
        None => sk_decrypt(message, &session.keys.sk_ei)?,
    };
    let ke = inner
        .iter()
        .find(|p| p.payload_type == PL_KE && p.body.len() >= 4)
        .ok_or_else(|| msg("ikev2-server: missing KE in INTERMEDIATE"))?;
    if u16::from_be_bytes([ke.body[0], ke.body[1]]) != KE_MLKEM768 {
        return Err(msg(
            "ikev2-server: INTERMEDIATE KE method is not ML-KEM-768",
        ));
    }
    let (ct, shared) = mlkem768_encapsulate(&ke.body[4..])?;
    let response_inner = vec![ke_payload(KE_MLKEM768, &ct)];
    let mut iv_counter = session.iv_counter.load(Ordering::SeqCst);
    let response = build_sk_messages(
        session.spi_i,
        session.spi_r,
        EX_INTERMEDIATE,
        0x20,
        message.message_id,
        &session.keys.sk_er,
        &response_inner,
        &mut iv_counter,
        session
            .fragmentation
            .then(|| udp_fragment_budget(session.peer.ip())),
    );
    session.iv_counter.store(iv_counter, Ordering::SeqCst);
    session.keys = addke_derive_keys(
        &session.keys,
        &shared,
        &session.nonce_i.clone(),
        &session.nonce_r.clone(),
        session.spi_i,
        session.spi_r,
    );
    session.addke_pending = false;
    session.last_response = Some((message.message_id, response.clone()));
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_auth(
    message: &Message,
    inner: Option<Vec<IkePayload>>,
    peer: SocketAddr,
    _tag: &str,
    options: &IkeV2ServerOptions,
    server_auth: &ServerAuth,
    addresses: &[(IpAddr, u8)],
    sessions: &IkeSessions,
    assigned: &Arc<Mutex<HashSet<IpAddr>>>,
) -> Result<Vec<Vec<u8>>, CoreError> {
    let session = sessions
        .lock()
        .await
        .get(&message.spi_i)
        .cloned()
        .ok_or_else(|| msg("ikev2-server: unknown IKE SA"))?;
    let mut session = session.lock().await;
    session.peer = peer;
    if let Some((message_id, cached)) = &session.last_response {
        if *message_id == message.message_id {
            return Ok(cached.clone());
        }
    }
    if session.addke_pending {
        return Err(msg(
            "ikev2-server: IKE_AUTH before IKE_INTERMEDIATE ADDKE completed",
        ));
    }
    let inner = match inner {
        Some(inner) => inner,
        None => sk_decrypt(message, &session.keys.sk_ei)?,
    };
    if has_notify(&inner, NOTIFY_MOBIKE_SUPPORTED) {
        session.mobike_offered = true;
    }
    if let Some(addresses) = parse_additional_addresses(&inner) {
        session.peer_additional = addresses;
    }
    let find = |payload_type: u8| inner.iter().find(|p| p.payload_type == payload_type);

    let auth_failed = |session: &ServerSession| -> Vec<IkePayload> {
        let _ = session;
        vec![notify_payload(NOTIFY_AUTH_FAILED, &[])]
    };

    // Responder identity + AUTH body for the given signed octets.
    let responder_auth = |session: &ServerSession,
                          signed_r: &[u8]|
     -> Result<(IkePayload, Vec<IkePayload>), CoreError> {
        if let Some(identity) = &server_auth.identity {
            let body = identity
                .key
                .auth_payload(signed_r, session.peer_schemes.as_deref())?;
            Ok((
                IkePayload {
                    payload_type: PL_AUTH,
                    body,
                },
                cert_payloads(&identity.chain_der),
            ))
        } else {
            Ok((
                auth_payload(options.pre_shared_key.as_bytes(), signed_r),
                Vec::new(),
            ))
        }
    };
    let id_r_payload = |session: &ServerSession| -> (IkePayload, Vec<u8>) {
        let _ = session;
        let id_r = id_payload(
            PL_IDR,
            &options.local_id,
            addresses.first().map(|(ip, _)| *ip),
        );
        (id_r.clone(), id_r.body)
    };
    let signed_r_for = |session: &ServerSession, id_r_body: &[u8]| -> Vec<u8> {
        let mut signed_r = session.message2.clone();
        signed_r.extend_from_slice(&session.nonce_i);
        signed_r.extend_from_slice(&prf(&session.keys.sk_pr, id_r_body));
        signed_r
    };

    let response_inner: Vec<IkePayload> =
        match std::mem::replace(&mut session.stage, AuthStage::Done) {
            AuthStage::Done => auth_failed(&session),
            AuthStage::Initial => {
                let Some(id_i) = find(PL_IDI).cloned() else {
                    session.stage = AuthStage::Initial;
                    return Err(msg("ikev2-server: missing IDi"));
                };
                let mut signed = session.message1.clone();
                signed.extend_from_slice(&session.nonce_r);
                signed.extend_from_slice(&prf(&session.keys.sk_pi, &id_i.body));
                let esp_cfg = esp_config(&options.esp_proposals);
                let restrict_child = !options.esp_proposals.is_empty();
                let chosen_child =
                    find(PL_SA)
                        .and_then(|sa| parse_sa(&sa.body).ok())
                        .and_then(|proposals| {
                            proposals.into_iter().find(|proposal| {
                                proposal.spi.len() == 4
                                    && (!restrict_child
                                        || (proposal.protocol == esp_cfg.protocol
                                            && proposal.encr == esp_cfg.encr
                                            && proposal.esn == esp_cfg.esn))
                            })
                        });
                if let Some(proposal) = &chosen_child {
                    session.child_proposal = Some(proposal.clone());
                    session.transport_requested = has_notify(&inner, NOTIFY_USE_TRANSPORT_MODE);
                }
                let esp_spi_out = chosen_child
                    .and_then(|proposal| <[u8; 4]>::try_from(proposal.spi.as_slice()).ok())
                    .map(u32::from_be_bytes);
                match find(PL_AUTH).cloned() {
                    Some(auth) => {
                        let certs = collect_certs(&inner);
                        let verified = if auth.body.first() == Some(&2) && certs.is_empty() {
                            !options.pre_shared_key.is_empty()
                                && verify_auth(options.pre_shared_key.as_bytes(), &signed, &auth)
                        } else {
                            crate::ikev2::auth::verify_peer_certificate(
                                &certs,
                                &server_auth.client_roots,
                                id_string(&id_i.body).as_deref(),
                                false,
                                &auth.body,
                                &signed,
                            )
                            .is_ok()
                        };
                        if !verified {
                            session.stage = AuthStage::Initial;
                            auth_failed(&session)
                        } else if let Some(esp_spi_out) = esp_spi_out {
                            let (id_r, id_r_body) = id_r_payload(&session);
                            let signed_r = signed_r_for(&session, &id_r_body);
                            let (auth, certs) = responder_auth(&session, &signed_r)?;
                            final_auth_response(
                                &mut session,
                                options,
                                addresses,
                                assigned,
                                esp_spi_out,
                                id_r,
                                certs,
                                auth,
                            )
                            .await?
                        } else {
                            session.stage = AuthStage::Initial;
                            return Err(msg("ikev2-server: missing SAi2 ESP SPI"));
                        }
                    }
                    None => {
                        // EAP (RFC 7296 §2.16): responder AUTH first,
                        // then EAP rounds, then MSK-keyed final AUTH.
                        if options.users.is_empty() && options.eap_tls.is_none() {
                            session.stage = AuthStage::Initial;
                            auth_failed(&session)
                        } else if let Some(esp_spi_out) = esp_spi_out {
                            let (id_r, id_r_body) = id_r_payload(&session);
                            let signed_r = signed_r_for(&session, &id_r_body);
                            let (auth, certs) = responder_auth(&session, &signed_r)?;
                            let kind = if options.eap_tls.is_some() {
                                let identity = server_auth
                                    .identity
                                    .as_ref()
                                    .ok_or_else(|| msg("ikev2-server: eap_tls without identity"))?;
                                let key_der = crate::ikev2::auth::load_key_der(
                                    &options.key,
                                    &options.key_path,
                                    "server",
                                )?
                                .unwrap_or_default();
                                EapServerKind::Tls {
                                    peer: EapTlsPeer::server(
                                        &server_auth.eap_tls_client_roots,
                                        identity.chain_der.clone(),
                                        key_der,
                                    )?,
                                    msk: None,
                                    success_sent: false,
                                }
                            } else {
                                EapServerKind::MsChap {
                                    username: None,
                                    authenticator_challenge: None,
                                    msk: None,
                                    success_sent: false,
                                }
                            };
                            session.stage = AuthStage::Eap(Box::new(EapServerState {
                                id_i_body: id_i.body.clone(),
                                esp_spi_out,
                                eap_id: 1,
                                kind,
                            }));
                            let mut response = vec![id_r];
                            response.extend(certs);
                            response.push(auth);
                            response.push(eap_payload(&EapPacket {
                                code: 1,
                                id: 1,
                                eap_type: Some(EAP_TYPE_IDENTITY),
                                data: Vec::new(),
                            }));
                            response
                        } else {
                            session.stage = AuthStage::Initial;
                            return Err(msg("ikev2-server: missing SAi2 ESP SPI"));
                        }
                    }
                }
            }
            AuthStage::Eap(mut state) => {
                // Final AUTH after EAP-Success.
                let (msk, success_sent) = match &state.kind {
                    EapServerKind::MsChap {
                        msk, success_sent, ..
                    } => (*msk, *success_sent),
                    EapServerKind::Tls {
                        msk, success_sent, ..
                    } => (*msk, *success_sent),
                };
                if success_sent {
                    if let (Some(auth), Some(msk)) = (find(PL_AUTH).cloned(), msk) {
                        let mut signed = session.message1.clone();
                        signed.extend_from_slice(&session.nonce_r);
                        signed.extend_from_slice(&prf(&session.keys.sk_pi, &state.id_i_body));
                        if !verify_auth(&msk, &signed, &auth) {
                            session.stage = AuthStage::Eap(state);
                            auth_failed(&session)
                        } else {
                            let (id_r, id_r_body) = id_r_payload(&session);
                            let signed_r = signed_r_for(&session, &id_r_body);
                            let auth = auth_payload(&msk, &signed_r);
                            final_auth_response(
                                &mut session,
                                options,
                                addresses,
                                assigned,
                                state.esp_spi_out,
                                id_r,
                                Vec::new(),
                                auth,
                            )
                            .await?
                        }
                    } else {
                        session.stage = AuthStage::Eap(state);
                        auth_failed(&session)
                    }
                } else {
                    let Some(eap) = find(PL_EAP).and_then(|payload| parse_eap(&payload.body))
                    else {
                        session.stage = AuthStage::Eap(state);
                        return Err(msg("ikev2-server: missing EAP payload"));
                    };
                    if eap.code != 2 {
                        session.stage = AuthStage::Eap(state);
                        auth_failed(&session)
                    } else {
                        state.eap_id = state.eap_id.wrapping_add(1);
                        let next_id = state.eap_id;
                        let request = eap_server_step(&mut state, options, &eap, next_id)?;
                        session.stage = AuthStage::Eap(state);
                        vec![eap_payload(&request)]
                    }
                }
            }
        };
    let mut iv_counter = session.iv_counter.load(Ordering::SeqCst);
    let response = build_sk_messages(
        session.spi_i,
        session.spi_r,
        EX_AUTH,
        0x20,
        message.message_id,
        &session.keys.sk_er,
        &response_inner,
        &mut iv_counter,
        session
            .fragmentation
            .then(|| udp_fragment_budget(session.peer.ip())),
    );
    session.iv_counter.store(iv_counter, Ordering::SeqCst);
    session.last_response = Some((message.message_id, response.clone()));
    Ok(response)
}

/// One EAP server round: consume the peer response, produce the
/// next request (or EAP-Success/Failure).
pub(super) fn eap_server_step(
    state: &mut EapServerState,
    options: &IkeV2ServerOptions,
    eap: &EapPacket,
    next_id: u8,
) -> Result<EapPacket, CoreError> {
    let request = |eap_type: u8, data: Vec<u8>| EapPacket {
        code: 1,
        id: next_id,
        eap_type: Some(eap_type),
        data,
    };
    match eap.eap_type {
        Some(EAP_TYPE_IDENTITY) => {
            let identity = String::from_utf8_lossy(&eap.data).into_owned();
            match &mut state.kind {
                EapServerKind::MsChap {
                    username,
                    authenticator_challenge,
                    ..
                } => {
                    *username = Some(identity);
                    let challenge = random_bytes(16);
                    *authenticator_challenge = Some(challenge.clone());
                    let mut data = vec![1, next_id, 0, 0, 16];
                    data.extend_from_slice(&challenge);
                    data.extend_from_slice(options.local_id.as_bytes());
                    let length = (data.len() + 5) as u16;
                    data[2..4].copy_from_slice(&length.to_be_bytes());
                    Ok(request(EAP_TYPE_MSCHAPV2, data))
                }
                EapServerKind::Tls { .. } => {
                    // EAP-TLS start (S flag, no TLS data).
                    Ok(request(EAP_TYPE_TLS, vec![0x20]))
                }
            }
        }
        Some(EAP_TYPE_MSCHAPV2) => {
            let EapServerKind::MsChap {
                username,
                authenticator_challenge,
                msk,
                success_sent,
            } = &mut state.kind
            else {
                return Err(msg("ikev2-server: MSCHAPv2 response in EAP-TLS session"));
            };
            if eap.data.is_empty() {
                return Err(msg("ikev2-server: truncated EAP-MSCHAPv2"));
            }
            match eap.data[0] {
                2 => {
                    // Response: opcode, id, length, value-size=49,
                    // peer challenge, reserved, NT response, flags, name.
                    if eap.data.len() < 5 + 49 {
                        return Err(msg("ikev2-server: truncated MSCHAPv2 response"));
                    }
                    let value = &eap.data[5..5 + 49];
                    let peer_challenge = &value[..16];
                    let nt_response = &value[24..48];
                    let name = String::from_utf8_lossy(&eap.data[5 + 49..]).into_owned();
                    let name = if name.is_empty() {
                        username.clone().unwrap_or_default()
                    } else {
                        name
                    };
                    let Some(challenge) = authenticator_challenge.clone() else {
                        return Err(msg("ikev2-server: MSCHAPv2 response before challenge"));
                    };
                    let user = options.users.iter().find(|user| user.username == name);
                    let verified = user.and_then(|user| {
                        let result = crate::ikev2::auth::mschapv2(
                            &name,
                            &user.password,
                            &challenge,
                            peer_challenge,
                        );
                        (result.nt_response == nt_response).then_some(result)
                    });
                    match verified {
                        Some(result) => {
                            *msk = Some(result.msk);
                            let message =
                                format!("{} M=Access granted", result.authenticator_response);
                            let mut data = vec![3, next_id, 0, 0];
                            data.extend_from_slice(message.as_bytes());
                            let length = (data.len() + 5) as u16;
                            data[2..4].copy_from_slice(&length.to_be_bytes());
                            Ok(request(EAP_TYPE_MSCHAPV2, data))
                        }
                        None => {
                            let mut data = vec![4, next_id, 0, 0];
                            data.extend_from_slice(b"E=691 R=0");
                            let length = (data.len() + 5) as u16;
                            data[2..4].copy_from_slice(&length.to_be_bytes());
                            Ok(request(EAP_TYPE_MSCHAPV2, data))
                        }
                    }
                }
                3 => {
                    // Success response: EAP-Success next.
                    if msk.is_none() {
                        return Ok(EapPacket {
                            code: 4,
                            id: next_id,
                            eap_type: None,
                            data: Vec::new(),
                        });
                    }
                    *success_sent = true;
                    Ok(EapPacket {
                        code: 3,
                        id: next_id,
                        eap_type: None,
                        data: Vec::new(),
                    })
                }
                _ => Err(msg("ikev2-server: unsupported MSCHAPv2 opcode")),
            }
        }
        Some(EAP_TYPE_TLS) => {
            let EapServerKind::Tls {
                peer,
                msk,
                success_sent,
            } = &mut state.kind
            else {
                return Err(msg("ikev2-server: EAP-TLS response in MSCHAPv2 session"));
            };
            let was_ack = eap.data.len() <= 1;
            let complete = peer.feed(&eap.data)?;
            if peer.handshake_complete() && msk.is_none() {
                *msk = Some(peer.msk()?);
            }
            if was_ack && peer.handshake_complete() && msk.is_some() {
                // Client ACKed our Finished flight.
                *success_sent = true;
                return Ok(EapPacket {
                    code: 3,
                    id: next_id,
                    eap_type: None,
                    data: Vec::new(),
                });
            }
            let data = if complete {
                peer.next_outbound()
            } else {
                vec![0]
            };
            Ok(request(EAP_TYPE_TLS, data))
        }
        Some(3) => {
            // Nak: switch to the method the peer asks for when
            // it is the configured one; otherwise fail.
            let wanted = eap.data.first().copied();
            match (&state.kind, wanted) {
                (EapServerKind::MsChap { .. }, Some(EAP_TYPE_MSCHAPV2))
                | (EapServerKind::Tls { .. }, Some(EAP_TYPE_TLS)) => {
                    // Re-drive via a synthetic identity response.
                    let identity = EapPacket {
                        code: 2,
                        id: eap.id,
                        eap_type: Some(EAP_TYPE_IDENTITY),
                        data: Vec::new(),
                    };
                    eap_server_step(state, options, &identity, next_id)
                }
                _ => Ok(EapPacket {
                    code: 4,
                    id: next_id,
                    eap_type: None,
                    data: Vec::new(),
                }),
            }
        }
        _ => Ok(EapPacket {
            code: 4,
            id: next_id,
            eap_type: None,
            data: Vec::new(),
        }),
    }
}

/// Final IKE_AUTH response: IDr, [CERT], AUTH, CP, SAr2, TSi,
/// TSr; installs the ESP SA and address assignment.
#[allow(clippy::too_many_arguments)]
pub(super) async fn final_auth_response(
    session: &mut ServerSession,
    options: &IkeV2ServerOptions,
    addresses: &[(IpAddr, u8)],
    assigned: &Arc<Mutex<HashSet<IpAddr>>>,
    esp_spi_out: u32,
    id_r: IkePayload,
    certs: Vec<IkePayload>,
    auth: IkePayload,
) -> Result<Vec<IkePayload>, CoreError> {
    // Recorded gap (beta.4): users[].address pools are
    // parsed and validated (option/vpn.go
    // BuildVPNAddressPools) but not yet used for allocation
    // here — the authenticated username is not threaded
    // into this response; upstream allocates from the
    // user's pool.
    let mut client_addresses: Vec<(IpAddr, u8)> = Vec::new();
    {
        let mut assigned = assigned.lock().await;
        for (gateway, bits) in addresses {
            let mut candidate = next_ip(*gateway);
            while assigned.contains(&candidate) || addresses.iter().any(|(ip, _)| *ip == candidate)
            {
                candidate = next_ip(candidate);
            }
            assigned.insert(candidate);
            client_addresses.push((candidate, *bits));
        }
    }
    session.client_ips = client_addresses.iter().map(|(ip, _)| *ip).collect();
    let esp_spi_in = random_u32();
    let child = session.child_proposal.clone().unwrap_or(Proposal {
        num: 1,
        protocol: 3,
        spi: esp_spi_out.to_be_bytes().to_vec(),
        dh_group: None,
        encr: Encr::AesGcm256,
        integ: false,
        esn: false,
        addke: Vec::new(),
    });
    let (key_i2r, key_r2i) = child_keymat_suite(
        &session.keys.sk_d,
        None,
        &session.nonce_i,
        &session.nonce_r,
        child.encr,
    );
    session.esp = Some(Arc::new(EspSa {
        spi_in: esp_spi_in,
        spi_out: esp_spi_out,
        key_in: key_i2r,
        key_out: key_r2i,
        seq_out: AtomicU64::new(0),
        bytes_out: AtomicU64::new(0),
        encr: child.encr,
        protocol: child.protocol,
        esn: child.esn,
        transport: if session.transport_requested || child.protocol == 2 {
            Some((addresses[0].0, client_addresses[0].0))
        } else {
            None
        },
        ah_tunnel: child.protocol == 2 && !session.transport_requested,
        replay: Mutex::new(ReplayWindow {
            highest: 0,
            bitmap: 0,
        }),
    }));
    let mut cp_attrs: Vec<(u16, Vec<u8>)> = Vec::new();
    for (ip, bits) in &client_addresses {
        match ip {
            IpAddr::V4(v4) => {
                cp_attrs.push((1, v4.octets().to_vec()));
                let mask = if *bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits.min(&32))
                };
                cp_attrs.push((2, mask.to_be_bytes().to_vec()));
            }
            IpAddr::V6(v6) => {
                let mut value = v6.octets().to_vec();
                value.push(*bits);
                cp_attrs.push((8, value));
            }
        }
    }
    for dns in &options.dns {
        if let Ok(ip) = dns.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => cp_attrs.push((3, v4.octets().to_vec())),
                IpAddr::V6(v6) => cp_attrs.push((10, v6.octets().to_vec())),
            }
        }
    }
    for domain in &options.split_dns_domains {
        let domain = domain.trim().trim_end_matches('.');
        if !domain.is_empty() {
            cp_attrs.push((25, domain.as_bytes().to_vec()));
        }
    }
    let routes = parse_addresses(&options.advertise_routes);
    let mut ts_r_ranges: Vec<(IpAddr, IpAddr)> = routes
        .iter()
        .map(|(ip, bits)| prefix_range(*ip, *bits))
        .collect();
    if ts_r_ranges.is_empty() {
        ts_r_ranges = vec![
            (
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
            ),
            (
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                IpAddr::V6(std::net::Ipv6Addr::from(u128::MAX)),
            ),
        ];
    }
    let ts_i_ranges: Vec<(IpAddr, IpAddr)> =
        client_addresses.iter().map(|(ip, _)| (*ip, *ip)).collect();
    let mut inner = vec![id_r];
    inner.extend(certs);
    inner.push(auth);
    inner.push(cp_payload(2, &cp_attrs));
    inner.push(sa_payload(&[Proposal {
        num: child.num,
        protocol: child.protocol,
        spi: esp_spi_in.to_be_bytes().to_vec(),
        dh_group: None,
        encr: child.encr,
        integ: child.integ,
        esn: child.esn,
        addke: Vec::new(),
    }]));
    if session.transport_requested {
        inner.push(notify_payload(NOTIFY_USE_TRANSPORT_MODE, &[]));
    }
    inner.push(ts_payload(PL_TSI, &ts_i_ranges));
    inner.push(ts_payload(PL_TSR, &ts_r_ranges));
    if session.mobike_offered {
        // RFC 4555 §3.2: signal support only when offered.
        // No additional addresses announced (no host address
        // enumeration API in this subset; see client note).
        inner.push(notify_payload(NOTIFY_MOBIKE_SUPPORTED, &[]));
        inner.push(notify_payload(NOTIFY_NO_ADDITIONAL, &[]));
    }
    Ok(inner)
}

pub(super) fn next_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4).wrapping_add(1)).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6).wrapping_add(1)).into()),
    }
}

pub(super) fn prefix_range(ip: IpAddr, bits: u8) -> (IpAddr, IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            let addr = u32::from(v4);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits.min(32))
            };
            (
                IpAddr::V4((addr & mask).into()),
                IpAddr::V4((addr | !mask).into()),
            )
        }
        IpAddr::V6(v6) => {
            let addr = u128::from(v6);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits.min(128))
            };
            (
                IpAddr::V6((addr & mask).into()),
                IpAddr::V6((addr | !mask).into()),
            )
        }
    }
}
