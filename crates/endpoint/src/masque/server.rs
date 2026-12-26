//! Split from `masque.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

pub async fn start_server(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueServerOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut problems = options.common.start_problems("masque-server");
    problems.extend(crate::stack::listen_problems(&options.listen));
    if !problems.is_empty() {
        return Err(msg(format!(
            "masque-server endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    // Versions default [1,2,3]; TLS is required only for
    // HTTP/3, HTTP/1.1 may run plain (option/masque.go).
    let versions = if options.versions.is_empty() {
        vec![1, 2, 3]
    } else {
        options.versions.clone()
    };
    let tls = options.tls.clone().filter(|tls| tls.enabled);
    if versions.contains(&3) && tls.is_none() {
        return Err(msg(format!(
            "masque-server endpoint {tag}: TLS is required for HTTP/3"
        )));
    }
    if let Some(tls) = &tls {
        if tls.ech_enabled {
            return Err(msg(
                "tls ech: server ECH in masque-server endpoint unimplemented (TCP inbounds supported)",
            ));
        }
    }
    let bind: SocketAddr = options.listen.udp_socket_addr();
    let quic_endpoint = if versions.contains(&3) {
        let tls = tls.as_ref().expect("checked above");
        let tls_config = tls::tls::tls_server_config(tls, &["h3"])?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
                .map_err(|e| msg(format!("masque-server tls: {e}")))?,
        ));
        server_config.transport_config(Arc::new(transport_config(
            &options.quic,
            &options.h3_congestion_control,
        )));
        Some(
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(server_config),
                Arc::new(quic::quic::UdpSocketWrapper::new(Arc::new(
                    net::bind_udp_listener(bind, &options.listen.dialer).await?,
                ))),
                quinn::default_runtime().ok_or_else(|| msg("masque-server: no runtime"))?,
            )
            .map_err(|e| msg(format!("masque-server listen: {e}")))?,
        )
    } else {
        None
    };
    let tcp_listener = if versions.contains(&1) || versions.contains(&2) {
        let tcp_bind: SocketAddr = options.listen.tcp_socket_addr();
        Some(
            net::bind_tcp_listener(tcp_bind, &options.listen.dialer)
                .await
                .map_err(|e| msg(format!("masque-server tcp listen: {e}")))?,
        )
    } else {
        None
    };
    let addresses = parse_addresses(&options.address);
    if addresses.is_empty() {
        return Err(msg(format!(
            "masque-server endpoint {tag}: missing address"
        )));
    }
    // protocol/masque/server.go buildAllowedRoutes at
    // construction (parse already checked; programmatic
    // options get the same errors here).
    common::build_masque_allowed_routes(&options.users, &options.address)
        .map_err(|e| msg(format!("masque-server endpoint {tag}: {e}")))?;
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    // Server stack: first address is the gateway; clients get
    // subsequent addresses from the same prefixes.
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
    // Client session registry for return traffic: exact
    // assigned address first, then the most specific
    // client-advertised route (site-to-site). Packets for a
    // destination no session advertised are dropped here --
    // there is no peer left to signal.
    let sessions: SessionRegistry = Arc::new(std::sync::Mutex::new(Vec::new()));
    // preferred_by (protocol/masque/server.go
    // ServerEndpoint.PreferredAddress -> Server.ContainsRoute):
    // an exact assigned client address, or a peer-advertised
    // route containing the address under the protocol
    // filter. PreferredDomain is always false. The
    // latest-owner/user conflict rule of transport/masque
    // lookupLocked is not modeled (sessions carry no user
    // here); any owning session counts.
    {
        let sessions = sessions.clone();
        handle.set_preferred_checker(Arc::new(move |network, _domain, address| {
            let Some(address) = address else {
                return false;
            };
            let protocol = preferred_protocol(network, address);
            sessions.lock().unwrap().iter().any(|session| {
                session
                    .client_addresses
                    .iter()
                    .any(|(ip, _)| *ip == address)
                    || session
                        .peer_routes
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|routes| routes_allow(routes, address, protocol))
            })
        }));
    }
    let sessions_out = sessions.clone();
    let inner_dispatch = inner_tx.clone();
    runtime::spawn_scoped(async move {
        let mut limiter = IcmpRateLimiter::new();
        while let Some(packet) = packet_out_rx.recv().await {
            let Some(parsed) = netstack::stack::parse_ip(&packet) else {
                continue;
            };
            let registered = sessions_out.lock().unwrap().clone();
            let mut best: Option<(u128, Arc<ServerSession>)> = None;
            for session in registered {
                let width = if session
                    .client_addresses
                    .iter()
                    .any(|(ip, _)| *ip == parsed.dst)
                {
                    Some(0)
                } else {
                    let peer_routes = session.peer_routes.lock().unwrap();
                    peer_routes.as_ref().and_then(|routes| {
                        routes
                            .iter()
                            .filter(|route| route.allows(parsed.dst, parsed.protocol))
                            .map(|route| route.width())
                            .min()
                    })
                };
                if let Some(width) = width {
                    if best
                        .as_ref()
                        .is_none_or(|(best_width, _)| width < *best_width)
                    {
                        best = Some((width, session));
                    }
                }
            }
            let Some((_, session)) = best else {
                continue;
            };
            if packet.len() > mtu {
                // Signal the inner flow (PMTU) instead of
                // silently truncating at the session MTU.
                if let Some(error) =
                    limiter.synthesize(&packet, None, IcmpErrorKind::PacketTooBig(mtu))
                {
                    let _ = inner_dispatch.try_send(error);
                }
                continue;
            }
            (session.sender)(&packet);
        }
    });
    let assigned: Arc<Mutex<HashSet<IpAddr>>> = Arc::new(Mutex::new(HashSet::new()));
    if let Some(listener) = tcp_listener {
        let mut alpn: Vec<&str> = Vec::new();
        if versions.contains(&2) {
            alpn.push("h2");
        }
        if versions.contains(&1) {
            alpn.push("http/1.1");
        }
        let tcp_tls_config = match &tls {
            Some(tls) => Some(tls::tls::tls_server_config(tls, &alpn)?),
            None => None,
        };
        let tag_tcp = tag.clone();
        let options_tcp = options.clone();
        let addresses_tcp = addresses.clone();
        let inner_tcp = inner_tx.clone();
        let sessions_tcp = sessions.clone();
        let assigned_tcp = assigned.clone();
        runtime::spawn_scoped(async move {
            let gate = Arc::new(runtime::AdmissionGate::new(
                runtime::ACCEPT_PER_INBOUND_LIMIT,
            ));
            while let Ok((tcp, _)) = listener.accept().await {
                let Some(permit) = runtime::accept_permit(&gate) else {
                    drop(tcp);
                    continue;
                };
                let tag = tag_tcp.clone();
                let options = options_tcp.clone();
                let addresses = addresses_tcp.clone();
                let tls_config = tcp_tls_config.clone();
                let inner_tx = inner_tcp.clone();
                let sessions = sessions_tcp.clone();
                let assigned = assigned_tcp.clone();
                runtime::spawn_scoped(async move {
                    let _permit = permit;
                    let _ = serve_tcp_connection(
                        tag, options, addresses, tls_config, tcp, inner_tx, sessions, assigned,
                    )
                    .await;
                });
            }
        });
    }
    if let Some(endpoint) = quic_endpoint {
        runtime::spawn_scoped(async move {
            // Accept admission (4096/inbound + global
            // 16384): excess QUIC incomings refused counted.
            let gate = Arc::new(runtime::AdmissionGate::new(
                runtime::ACCEPT_PER_INBOUND_LIMIT,
            ));
            while let Some(incoming) = endpoint.accept().await {
                let Some(permit) = runtime::accept_permit(&gate) else {
                    incoming.refuse();
                    continue;
                };
                let engine = engine.clone();
                let tag = tag.clone();
                let options = options.clone();
                let addresses = addresses.clone();
                let inner_tx = inner_tx.clone();
                let sessions = sessions.clone();
                let assigned = assigned.clone();
                runtime::spawn_scoped(async move {
                    let _permit = permit;
                    if let Err(e) = serve_connection(
                        engine, &tag, &options, &addresses, incoming, inner_tx, sessions, assigned,
                    )
                    .await
                    {
                        let _ = e;
                    }
                });
            }
        });
    }
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_connection(
    _engine: Arc<dyn DialContext>,
    tag: &str,
    options: &MasqueServerOptions,
    addresses: &[(IpAddr, u8)],
    incoming: quinn::Incoming,
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: SessionRegistry,
    assigned: Arc<Mutex<HashSet<IpAddr>>>,
) -> Result<(), CoreError> {
    let conn = incoming
        .await
        .map_err(|e| msg(format!("masque-server accept: {e}")))?;
    let qpack = open_control_streams(&conn).await?;
    // One connection carries many CONNECT-IP streams over
    // its lifetime (client connection pooling reconnects
    // on the same QUIC connection): QPACK state and the
    // datagram router are per-connection, sessions are
    // per-stream.
    let router = DatagramRouter::new();
    let _router_task = spawn_datagram_router(conn.clone(), router.clone());
    loop {
        let (send, recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(_) => return Ok(()),
        };
        runtime::spawn_scoped(serve_h3_stream(
            tag.to_string(),
            options.clone(),
            addresses.to_vec(),
            conn.clone(),
            qpack.clone(),
            router.clone(),
            send,
            recv,
            inner_tx.clone(),
            sessions.clone(),
            assigned.clone(),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_h3_stream(
    tag: String,
    options: MasqueServerOptions,
    addresses: Vec<(IpAddr, u8)>,
    conn: quinn::Connection,
    qpack: QpackPeer,
    router: Arc<DatagramRouter>,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: SessionRegistry,
    assigned: Arc<Mutex<HashSet<IpAddr>>>,
) -> Result<(), CoreError> {
    let options = &options;
    let addresses = &addresses;
    let tag = tag.as_str();
    let stream_id = send.id().index() * 4;
    let mut reader = FrameReader {
        recv,
        buf: Vec::new(),
        qpack,
        stream_id,
    };
    let headers = tokio::time::timeout(Duration::from_secs(15), reader.read_headers())
        .await
        .map_err(|_| msg("masque-server: request timeout"))??;
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let session = Arc::new(Session {
        conn: conn.clone(),
        stream_id,
        send: Arc::new(Mutex::new(send)),
        include_context_id: true,
    });
    let reject = |status: &str| {
        let session = session.clone();
        let status = status.to_string();
        async move {
            let _ = session
                .send
                .lock()
                .await
                .write_all(&h3_frame(
                    FRAME_HEADERS,
                    &qpack_encode(&[(":status".into(), status)]),
                ))
                .await;
        }
    };
    if header(":method") != "CONNECT" || header(":protocol") != "connect-ip" {
        reject("405").await;
        return Err(msg(format!(
            "masque-server {tag}: not a CONNECT-IP request"
        )));
    }
    if !path_matches(&options.path, &header(":path")) {
        reject("404").await;
        return Err(msg(format!(
            "masque-server {tag}: path does not match the configured template"
        )));
    }
    let username = match check_basic_auth(options, &header("authorization")) {
        Some(username) => username,
        None => {
            reject("401").await;
            return Err(msg(format!("masque-server {tag}: unauthorized")));
        }
    };
    session
        .send
        .lock()
        .await
        .write_all(&h3_frame(
            FRAME_HEADERS,
            &qpack_encode(&[
                (":status".into(), "200".into()),
                ("capsule-protocol".into(), "?1".into()),
            ]),
        ))
        .await
        .map_err(|e| msg(format!("masque-server write response: {e}")))?;
    let client_addresses = assign_client_addresses(options, addresses, &assigned, &username).await;
    session
        .write_capsules(&address_capsule(CAPSULE_ADDRESS_ASSIGN, &client_addresses))
        .await?;
    let local_routes = advertised_route_ranges(&options.advertise_routes);
    if let Some(routes) = &local_routes {
        session
            .write_capsules(&route_capsule_ranges(routes))
            .await?;
    }
    let client_ips: Vec<IpAddr> = client_addresses.iter().map(|(_, ip, _)| *ip).collect();
    let client_prefixes: Vec<(IpAddr, u8)> = client_addresses
        .iter()
        .map(|(_, ip, bits)| (*ip, *bits))
        .collect();
    let peer_routes: Arc<std::sync::Mutex<Option<Vec<RouteRange>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let sender: PacketSender = {
        let session = session.clone();
        Arc::new(move |packet: &[u8]| session.send_packet(packet))
    };
    let registered = Arc::new(ServerSession {
        client_addresses: client_prefixes.clone(),
        peer_routes: peer_routes.clone(),
        sender,
    });
    sessions.lock().unwrap().push(registered.clone());
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    drop(packet_out_tx);
    let (capsule_tx, mut capsule_rx) = mpsc::channel::<CapsuleEvent>(64);
    let (closed_tx, mut closed_rx) = mpsc::channel::<()>(4);
    // Inbound enforcement intercept: source/destination route
    // checks with synthesized ICMP errors back to the client.
    let (intercept_tx, mut intercept_rx) = mpsc::channel::<Vec<u8>>(1024);
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    {
        let session = session.clone();
        let peer_routes = peer_routes.clone();
        let gateway_addresses = addresses.to_vec();
        runtime::spawn_scoped(async move {
            let mut limiter = IcmpRateLimiter::new();
            while let Some(packet) = intercept_rx.recv().await {
                let verdict = {
                    let peer_routes = peer_routes.lock().unwrap();
                    server_inbound_verdict(
                        &packet,
                        &client_prefixes,
                        &peer_routes,
                        &local_routes,
                        &gateway_addresses,
                        mtu,
                    )
                };
                match verdict {
                    PacketVerdict::Forward => {
                        let _ = inner_tx.send(packet).await;
                    }
                    PacketVerdict::Drop => {}
                    PacketVerdict::Reject(kind) => {
                        let error_src = netstack::stack::parse_ip(&packet).and_then(|parsed| {
                            gateway_addresses
                                .iter()
                                .map(|(ip, _)| *ip)
                                .find(|ip| ip.is_ipv6() == parsed.src.is_ipv6())
                        });
                        if let Some(error) = limiter.synthesize(&packet, error_src, kind) {
                            session.send_packet(&error);
                        }
                    }
                }
            }
        });
    }
    let pump_tasks = spawn_session_pumps(
        session.clone(),
        router.clone(),
        reader,
        intercept_tx,
        packet_out_rx,
        capsule_tx,
        closed_tx,
    );
    // Answer ADDRESS_REQUEST; track ROUTE_ADVERTISEMENT
    // (superseding sets; malformed aborts the session).
    let allowed_routes = allowed_route_ranges(options, &username);
    let session_capsule = session.clone();
    let mut capsule_task = runtime::spawn_scoped(async move {
        while let Some(event) = capsule_rx.recv().await {
            match event {
                CapsuleEvent::AddressRequest(requested) => {
                    let reply: Vec<(u64, IpAddr, u8)> = requested
                        .iter()
                        .filter_map(|(request_id, ip, _)| {
                            client_addresses
                                .iter()
                                .find(|(_, assigned_ip, _)| assigned_ip == ip)
                                .map(|(_, assigned_ip, bits)| (*request_id, *assigned_ip, *bits))
                        })
                        .collect();
                    if !reply.is_empty() {
                        let _ = session_capsule
                            .write_capsules(&address_capsule(CAPSULE_ADDRESS_ASSIGN, &reply))
                            .await;
                    }
                }
                CapsuleEvent::Routes(Ok(routes)) => {
                    // transport/masque/server.go
                    // handleRouteAdvertisement: only the part
                    // inside users[].allowed_routes is
                    // accepted; the rest is ignored.
                    *peer_routes.lock().unwrap() =
                        Some(intersect_route_ranges(&routes, &allowed_routes));
                }
                CapsuleEvent::Routes(Err(_)) => {
                    // Abort only this request stream (RFC
                    // 9484 §4.7.3); other tunnels pooled on
                    // the same connection stay up.
                    let _ = session_capsule.send.lock().await.reset(0u32.into());
                    break;
                }
                CapsuleEvent::AddressAssign(_) => {}
            }
        }
    });
    // Session ends when its stream closes or the whole
    // connection dies, whichever first; cleanup releases
    // the datagram route, registry entry and addresses so
    // a pooled reconnect can reclaim them.
    tokio::select! {
        _ = closed_rx.recv() => {}
        _ = conn.closed() => {}
        // Capsule handler exited (malformed advertisement
        // reset the stream above).
        _ = &mut capsule_task => {}
    }
    capsule_task.abort();
    for task in pump_tasks {
        task.abort();
    }
    router.unregister(session.stream_id / 4);
    sessions
        .lock()
        .unwrap()
        .retain(|session| !Arc::ptr_eq(session, &registered));
    let mut assigned = assigned.lock().await;
    for ip in &client_ips {
        assigned.remove(ip);
    }
    Ok(())
}

pub(super) fn next_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4).wrapping_add(1)).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6).wrapping_add(1)).into()),
    }
}

/// Authenticated username, or None when auth fails / no users
/// configured (empty username means anonymous).
pub(super) fn check_basic_auth(options: &MasqueServerOptions, auth: &str) -> Option<String> {
    if options.users.is_empty() {
        return Some(String::new());
    }
    let credentials = auth
        .strip_prefix("Basic ")
        .and_then(base64_decode)
        .and_then(|decoded| String::from_utf8(decoded).ok())?;
    options
        .users
        .iter()
        .find(|user| credentials == format!("{}:{}", user.username, user.password))
        .map(|user| user.username.clone())
}

/// Register a TCP (h1/h2) session and pump inbound capsules
/// until `inbound` closes. `capsule_out` carries raw capsule
/// bytes to the writer task.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_tcp_session(
    options: &MasqueServerOptions,
    username: &str,
    addresses: &[(IpAddr, u8)],
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: SessionRegistry,
    assigned: Arc<Mutex<HashSet<IpAddr>>>,
    capsule_out: mpsc::Sender<Vec<u8>>,
    mut inbound: mpsc::Receiver<Vec<u8>>,
) {
    let client_addresses = assign_client_addresses(options, addresses, &assigned, username).await;
    let _ = capsule_out
        .send(address_capsule(CAPSULE_ADDRESS_ASSIGN, &client_addresses))
        .await;
    let local_routes = advertised_route_ranges(&options.advertise_routes);
    if let Some(routes) = &local_routes {
        let _ = capsule_out.send(route_capsule_ranges(routes)).await;
    }
    let allowed_routes = allowed_route_ranges(options, username);
    let client_ips: Vec<IpAddr> = client_addresses.iter().map(|(_, ip, _)| *ip).collect();
    let client_prefixes: Vec<(IpAddr, u8)> = client_addresses
        .iter()
        .map(|(_, ip, bits)| (*ip, *bits))
        .collect();
    let peer_routes: Arc<std::sync::Mutex<Option<Vec<RouteRange>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let sender: PacketSender = {
        let capsule_out = capsule_out.clone();
        Arc::new(move |packet: &[u8]| {
            let _ = capsule_out.try_send(capsule_datagram(packet, true));
        })
    };
    let registered = Arc::new(ServerSession {
        client_addresses: client_prefixes.clone(),
        peer_routes: peer_routes.clone(),
        sender,
    });
    sessions.lock().unwrap().push(registered.clone());
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    let mut limiter = IcmpRateLimiter::new();
    let mut pending: Vec<u8> = Vec::new();
    'session: while let Some(chunk) = inbound.recv().await {
        pending.extend_from_slice(&chunk);
        // Oversize capsule aborts the session stream.
        let Ok(capsules) = drain_capsules(&mut pending) else {
            break 'session;
        };
        for (capsule_type, payload) in capsules {
            match capsule_type {
                CAPSULE_DATAGRAM => {
                    if let Some((context_id, used)) = get_varint(&payload) {
                        if context_id == 0 {
                            let packet = payload[used..].to_vec();
                            let verdict = {
                                let peer_routes = peer_routes.lock().unwrap();
                                server_inbound_verdict(
                                    &packet,
                                    &client_prefixes,
                                    &peer_routes,
                                    &local_routes,
                                    addresses,
                                    mtu,
                                )
                            };
                            match verdict {
                                PacketVerdict::Forward => {
                                    let _ = inner_tx.send(packet).await;
                                }
                                PacketVerdict::Drop => {}
                                PacketVerdict::Reject(kind) => {
                                    let error_src =
                                        netstack::stack::parse_ip(&packet).and_then(|parsed| {
                                            addresses
                                                .iter()
                                                .map(|(ip, _)| *ip)
                                                .find(|ip| ip.is_ipv6() == parsed.src.is_ipv6())
                                        });
                                    if let Some(error) =
                                        limiter.synthesize(&packet, error_src, kind)
                                    {
                                        let _ =
                                            capsule_out.try_send(capsule_datagram(&error, true));
                                    }
                                }
                            }
                        }
                    }
                }
                CAPSULE_ADDRESS_REQUEST => {
                    if let Ok(requested) = parse_address_capsule(&payload) {
                        let reply: Vec<(u64, IpAddr, u8)> = requested
                            .iter()
                            .filter_map(|(request_id, ip, _)| {
                                client_addresses
                                    .iter()
                                    .find(|(_, assigned_ip, _)| assigned_ip == ip)
                                    .map(|(_, assigned_ip, bits)| {
                                        (*request_id, *assigned_ip, *bits)
                                    })
                            })
                            .collect();
                        if !reply.is_empty() {
                            let _ = capsule_out
                                .send(address_capsule(CAPSULE_ADDRESS_ASSIGN, &reply))
                                .await;
                        }
                    }
                }
                CAPSULE_ROUTE_ADVERTISEMENT => match parse_route_capsule(&payload) {
                    Ok(routes) => {
                        // Same allowed_routes intersection as
                        // the HTTP/3 session path.
                        *peer_routes.lock().unwrap() =
                            Some(intersect_route_ranges(&routes, &allowed_routes));
                    }
                    // Malformed advertisement aborts the
                    // request stream (RFC 9484 §4.7.3).
                    Err(_) => break 'session,
                },
                _ => {}
            }
        }
    }
    sessions
        .lock()
        .unwrap()
        .retain(|session| !Arc::ptr_eq(session, &registered));
    let mut assigned = assigned.lock().await;
    for ip in &client_ips {
        assigned.remove(ip);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_tcp_connection(
    tag: String,
    options: MasqueServerOptions,
    addresses: Vec<(IpAddr, u8)>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    tcp: tokio::net::TcpStream,
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: SessionRegistry,
    assigned: Arc<Mutex<HashSet<IpAddr>>>,
) -> Result<(), CoreError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // No TLS configured: plain HTTP/1.1 only.
    let (mut tls_stream, alpn): (common::BoxStream, Vec<u8>) = match tls_config {
        Some(tls_config) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(tls_config);
            let stream = acceptor
                .accept(tcp)
                .await
                .map_err(|e| msg(format!("masque-server tls: {e}")))?;
            let alpn = stream
                .get_ref()
                .1
                .alpn_protocol()
                .map(|p| p.to_vec())
                .unwrap_or_default();
            (Box::pin(stream), alpn)
        }
        None => (Box::pin(tcp), Vec::new()),
    };
    if alpn == b"h2" {
        let mut builder = h2::server::Builder::new();
        builder.enable_connect_protocol();
        apply_h2_tuning_server(&mut builder, &options.quic);
        if options.quic.max_concurrent_streams <= 0 {
            // Explicit QUIC-option tuning wins above; unset
            // gets the inbound cap instead of the h2 crate's
            // unlimited default.
            builder.max_concurrent_streams(common::H2_SERVER_MAX_CONCURRENT_STREAMS);
        }
        let mut connection = builder
            .handshake(tls_stream)
            .await
            .map_err(|e| msg(format!("masque-server h2: {e}")))?;
        // Idle close: no active connect-ip sessions and no
        // new stream for the timeout ends the connection
        // (common::H2_SERVER_IDLE_TIMEOUT).
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut idle_since = std::time::Instant::now();
        loop {
            let request =
                match tokio::time::timeout(std::time::Duration::from_secs(30), connection.accept())
                    .await
                {
                    Err(_) => {
                        if active.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                            idle_since = std::time::Instant::now();
                        } else if idle_since.elapsed() >= common::H2_SERVER_IDLE_TIMEOUT {
                            return Ok(());
                        }
                        continue;
                    }
                    Ok(None) => break,
                    Ok(Some(request)) => request,
                };
            idle_since = std::time::Instant::now();
            let (request, mut respond) =
                request.map_err(|e| msg(format!("masque-server h2 accept: {e}")))?;
            let protocol_ok = request
                .extensions()
                .get::<h2::ext::Protocol>()
                .is_none_or(|p| p.as_str() == "connect-ip");
            let auth = request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            if request.method() != http::Method::CONNECT || !protocol_ok {
                let response = http::Response::builder().status(405).body(()).unwrap();
                let _ = respond.send_response(response, true);
                continue;
            }
            if !path_matches(
                &options.path,
                request.uri().path_and_query().map_or("", |pq| pq.as_str()),
            ) {
                let response = http::Response::builder().status(404).body(()).unwrap();
                let _ = respond.send_response(response, true);
                continue;
            }
            let Some(username) = check_basic_auth(&options, &auth) else {
                let response = http::Response::builder().status(401).body(()).unwrap();
                let _ = respond.send_response(response, true);
                continue;
            };
            let response = http::Response::builder()
                .status(200)
                .header("capsule-protocol", "?1")
                .body(())
                .unwrap();
            let mut send_stream = respond
                .send_response(response, false)
                .map_err(|e| msg(format!("masque-server h2 response: {e}")))?;
            let mut body = request.into_body();
            let (capsule_out_tx, mut capsule_out_rx) = mpsc::channel::<Vec<u8>>(1024);
            runtime::spawn_scoped(async move {
                while let Some(data) = capsule_out_rx.recv().await {
                    // Flow-control capacity wait: a slow
                    // client backpressures capsule_out
                    // instead of growing h2-internal queues.
                    if !transport::h2_send_data(&mut send_stream, bytes::Bytes::from(data)).await {
                        break;
                    }
                }
            });
            let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(1024);
            runtime::spawn_scoped(async move {
                while let Some(chunk) = body.data().await {
                    let Ok(chunk) = chunk else { break };
                    let _ = body.flow_control().release_capacity(chunk.len());
                    if inbound_tx.send(chunk.to_vec()).await.is_err() {
                        break;
                    }
                }
            });
            // Spawn the session: the h2 connection must keep
            // being polled in accept() to drive frames, or the
            // response/capsules never flush.
            let options = options.clone();
            let addresses = addresses.clone();
            let inner_tx = inner_tx.clone();
            let sessions = sessions.clone();
            let assigned = assigned.clone();
            active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let active = active.clone();
            runtime::spawn_scoped(async move {
                serve_tcp_session(
                    &options,
                    &username,
                    &addresses,
                    inner_tx,
                    sessions,
                    assigned,
                    capsule_out_tx,
                    inbound_rx,
                )
                .await;
                active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            });
        }
        return Ok(());
    }
    // HTTP/1.1 upgrade (RFC 9484 §3.3 style): CONNECT with
    // Upgrade: connect-ip, answer 101, then capsule stream.
    let mut head = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = tls_stream
            .read(&mut chunk)
            .await
            .map_err(|e| msg(format!("masque-server read: {e}")))?;
        if n == 0 {
            return Err(msg(format!("masque-server {tag}: empty request")));
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if head.len() > 64 * 1024 {
            return Err(msg(format!("masque-server {tag}: request head too large")));
        }
    };
    let head_text = String::from_utf8_lossy(&head[..head_end]).into_owned();
    let mut lines = head_text.lines();
    let request_line = lines.next().unwrap_or_default().to_string();
    let mut auth = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                auth = value.trim().to_string();
            }
        }
    }
    if !request_line.starts_with("CONNECT ") {
        let _ = tls_stream
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(msg(format!("masque-server {tag}: not a CONNECT request")));
    }
    let request_path = request_line.split_whitespace().nth(1).unwrap_or_default();
    if !path_matches(&options.path, request_path) {
        let _ = tls_stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(msg(format!(
            "masque-server {tag}: path does not match the configured template"
        )));
    }
    let Some(username) = check_basic_auth(&options, &auth) else {
        let _ = tls_stream
            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(msg(format!("masque-server {tag}: unauthorized")));
    };
    tls_stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n",
        )
        .await
        .map_err(|e| msg(format!("masque-server write: {e}")))?;
    let leftover = head[head_end..].to_vec();
    let (mut read_half, mut write_half) = tokio::io::split(tls_stream);
    let (capsule_out_tx, mut capsule_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    runtime::spawn_scoped(async move {
        while let Some(data) = capsule_out_rx.recv().await {
            if write_half.write_all(&data).await.is_err() {
                break;
            }
        }
    });
    let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(1024);
    runtime::spawn_scoped(async move {
        if !leftover.is_empty() && inbound_tx.send(leftover).await.is_err() {
            return;
        }
        let mut buf = vec![0u8; 16384];
        loop {
            match read_half.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if inbound_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    serve_tcp_session(
        &options,
        &username,
        &addresses,
        inner_tx,
        sessions,
        assigned,
        capsule_out_tx,
        inbound_rx,
    )
    .await;
    Ok(())
}
