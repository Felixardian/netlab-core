//! Split from `openvpn.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- Server entry ----

pub async fn start_server(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenVpnServerOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut problems = options.common.start_problems("openvpn-server");
    problems.extend(crate::stack::listen_problems(&options.listen));
    if !problems.is_empty() {
        return Err(msg(format!(
            "openvpn-server endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    let network = if options.network.is_empty() {
        "udp"
    } else {
        options.network.as_str()
    };
    let mode = if options.mode.is_empty() {
        "tls"
    } else {
        options.mode.as_str()
    };
    let addresses = parse_addresses(&options.address);
    if addresses.is_empty() {
        return Err(msg(format!(
            "openvpn-server endpoint {tag}: missing address"
        )));
    }
    let mtu = if options.common.mtu == 0 {
        1500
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
    // Client sessions: client IPs -> (channel, io tx).
    type Sessions = Arc<Mutex<Vec<(Vec<IpAddr>, Arc<MultiKeyChannel>, mpsc::Sender<Vec<u8>>)>>>;
    let sessions: Sessions = Arc::new(Mutex::new(Vec::new()));
    let sessions_out = sessions.clone();
    runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            let Some(parsed) = netstack::stack::parse_ip(&packet) else {
                continue;
            };
            let sessions = sessions_out.lock().await;
            for (client_ips, channel, io_tx) in sessions.iter() {
                if client_ips.is_empty() || client_ips.contains(&parsed.dst) {
                    let _ = io_tx.send(channel.encrypt(&packet)).await;
                    break;
                }
            }
        }
    });

    if mode == "static_key" {
        // protocol/openvpn/server.go static-key validation.
        if RenegotiateOptions::from_fields(
            &options.renegotiate_interval,
            options.renegotiate_disabled,
            options.renegotiate_bytes,
            options.renegotiate_packets,
        )
        .is_set()
        {
            return Err(msg(
                "openvpn-server: TLS timing and renegotiation options are not supported in `static_key` mode",
            ));
        }
        let channel = static_channel(
            &options.cipher,
            &options.auth,
            &options.static_key,
            &options.static_key_path,
            &options.key_direction,
        )?;
        let client_ips: Vec<IpAddr> = if options.peer_address.is_empty() {
            Vec::new()
        } else {
            options
                .peer_address
                .parse::<IpAddr>()
                .map(|ip| vec![ip])
                .unwrap_or_default()
        };
        if network.starts_with("tcp") {
            let bind_addr: SocketAddr = options.listen.tcp_socket_addr();
            let listener = net::bind_tcp_listener(bind_addr, &options.listen.dialer)
                .await
                .map_err(|e| msg(format!("openvpn-server listen: {e}")))?;
            let sessions = sessions.clone();
            let inner_tx = inner_tx.clone();
            runtime::spawn_scoped(async move {
                while let Ok((stream, peer_addr)) = listener.accept().await {
                    let io = tcp_io(stream, peer_addr);
                    sessions.lock().await.push((
                        client_ips.clone(),
                        Arc::new(MultiKeyChannel::new(channel.clone())),
                        io.tx.clone(),
                    ));
                    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1);
                    let peer = Arc::new(Mutex::new(Some(peer_addr)));
                    let channel = channel.clone();
                    let inner_tx = inner_tx.clone();
                    runtime::spawn_scoped(async move {
                        let _packet_out_tx = packet_out_tx;
                        run_static_session(
                            io,
                            channel,
                            inner_tx,
                            packet_out_rx,
                            Duration::from_secs(10),
                            peer,
                        )
                        .await;
                    });
                }
            });
        } else {
            let bind: SocketAddr = options.listen.udp_socket_addr();
            let socket = Arc::new(
                net::bind_udp_listener(bind, &options.listen.dialer)
                    .await
                    .map_err(|e| msg(format!("openvpn-server bind: {e}")))?,
            );
            let peer = Arc::new(Mutex::new(None));
            let io = udp_io(socket, peer.clone());
            sessions.lock().await.push((
                client_ips,
                Arc::new(MultiKeyChannel::new(channel.clone())),
                io.tx.clone(),
            ));
            let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1);
            runtime::spawn_scoped(async move {
                let _packet_out_tx = packet_out_tx;
                run_static_session(
                    io,
                    channel,
                    inner_tx,
                    packet_out_rx,
                    Duration::from_secs(10),
                    peer,
                )
                .await;
            });
        }
        return Ok(handle);
    }
    if mode != "tls" {
        return Err(msg(format!(
            "openvpn-server endpoint {tag}: mode {mode} unimplemented"
        )));
    }
    let tls = options.tls.clone().unwrap_or_default();
    // Validate TLS config early.
    server_tls_config(&tls)?;
    let auth = Auth::parse(&options.auth)?;
    let candidates = cipher_candidates(&options.cipher, &options.data_ciphers)?;
    let users: Vec<(String, String)> = options
        .users
        .iter()
        .map(|user| (user.username.clone(), user.password.clone()))
        .collect();
    let assigned: Arc<Mutex<HashSet<IpAddr>>> = Arc::new(Mutex::new(HashSet::new()));
    let peer_id_counter = Arc::new(AtomicU32::new(0));

    let spawn_session = {
        let sessions = sessions.clone();
        let inner_tx = inner_tx.clone();
        let assigned = assigned.clone();
        let peer_id_counter = peer_id_counter.clone();
        move |io: PacketIo, peer_addr: Option<SocketAddr>| {
            let sessions = sessions.clone();
            let inner_tx = inner_tx.clone();
            let assigned = assigned.clone();
            let peer_id_counter = peer_id_counter.clone();
            let tls = tls.clone();
            let candidates = candidates.clone();
            let users = users.clone();
            let addresses = addresses.clone();
            let push_routes = options.push_routes.clone();
            let push_dns = options.push_dns.clone();
            let push_dns_servers = options.push_dns_servers.clone();
            let push_search_domains = options.push_search_domains.clone();
            let renegotiate = RenegotiateOptions::from_fields(
                &options.renegotiate_interval,
                options.renegotiate_disabled,
                options.renegotiate_bytes,
                options.renegotiate_packets,
            );
            runtime::spawn_scoped(async move {
                let wrap = match control_wrap(&tls, auth, true) {
                    Ok(wrap) => wrap,
                    Err(_) => return,
                };
                // Assign address. Recorded gap (beta.4):
                // users[].address pools are parsed and
                // validated (option/vpn.go
                // BuildVPNAddressPools) but not yet used for
                // allocation here — assignment happens before
                // the username is known, upstream allocates
                // from the authenticated user's pool.
                let assigned_address = {
                    let mut assigned = assigned.lock().await;
                    addresses.first().map(|(gateway, bits)| {
                        let mut candidate = next_ip(*gateway);
                        while assigned.contains(&candidate)
                            || addresses.iter().any(|(ip, _)| *ip == candidate)
                        {
                            candidate = next_ip(candidate);
                        }
                        assigned.insert(candidate);
                        (candidate, *bits)
                    })
                };
                let push = PushConfig {
                    assigned: assigned_address,
                    peer_id: peer_id_counter.fetch_add(1, Ordering::SeqCst),
                    ping_interval: Duration::from_secs(10),
                    routes: push_routes
                        .iter()
                        .map(|route| route.replace('/', " "))
                        .collect(),
                    dns: push_dns,
                    dns_servers: push_dns_servers,
                    search_domains: push_search_domains,
                };
                let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(1024);
                let peer = Arc::new(Mutex::new(peer_addr));
                let result = tls_handshake(
                    io.tx.clone(),
                    io.rx,
                    wrap,
                    true,
                    &tls,
                    "",
                    "",
                    "",
                    &users,
                    &candidates,
                    auth,
                    Some(push),
                    false,
                    renegotiate,
                    data_tx,
                    peer,
                )
                .await;
                let Ok(result) = result else { return };
                let client_ips: Vec<IpAddr> =
                    assigned_address.map(|(ip, _)| vec![ip]).unwrap_or_default();
                sessions
                    .lock()
                    .await
                    .push((client_ips, result.channel.clone(), io.tx.clone()));
                let channel = result.channel;
                let io_tx = io.tx.clone();
                let mut ping = tokio::time::interval(result.ping_interval);
                ping.tick().await;
                loop {
                    tokio::select! {
                        data = data_rx.recv() => {
                            let Some(packet) = data else { break };
                            if let Some(payload) = channel.decrypt(&packet).await {
                                if payload == PING_PAYLOAD {
                                    continue;
                                }
                                if inner_tx.send(payload).await.is_err() {
                                    break;
                                }
                            }
                        }
                        _ = ping.tick() => {
                            let _ = io_tx.send(channel.encrypt(&PING_PAYLOAD)).await;
                        }
                    }
                }
            });
        }
    };

    if network.starts_with("tcp") {
        let bind_addr: SocketAddr = options.listen.tcp_socket_addr();
        let listener = net::bind_tcp_listener(bind_addr, &options.listen.dialer)
            .await
            .map_err(|e| msg(format!("openvpn-server listen: {e}")))?;
        runtime::spawn_scoped(async move {
            while let Ok((stream, peer_addr)) = listener.accept().await {
                spawn_session(tcp_io(stream, peer_addr), Some(peer_addr));
            }
        });
    } else {
        // UDP server: demultiplex by peer address into sessions.
        let bind: SocketAddr = options.listen.udp_socket_addr();
        let socket = Arc::new(
            net::bind_udp_listener(bind, &options.listen.dialer)
                .await
                .map_err(|e| msg(format!("openvpn-server bind: {e}")))?,
        );
        runtime::spawn_scoped(async move {
            let mut session_txs: HashMap<SocketAddr, mpsc::Sender<(SocketAddr, Vec<u8>)>> =
                HashMap::new();
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, peer_addr)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let packet = buf[..n].to_vec();
                if let Some(tx) = session_txs.get(&peer_addr) {
                    if tx.send((peer_addr, packet.clone())).await.is_ok() {
                        continue;
                    }
                }
                // New session.
                let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
                let (rx_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
                let socket_send = socket.clone();
                runtime::spawn_scoped(async move {
                    while let Some(packet) = tx_rx.recv().await {
                        let _ = socket_send.send_to(&packet, peer_addr).await;
                    }
                });
                session_txs.insert(peer_addr, rx_tx.clone());
                spawn_session(PacketIo { tx, rx }, Some(peer_addr));
                let _ = rx_tx.send((peer_addr, packet)).await;
            }
        });
    }
    Ok(handle)
}

pub(super) fn next_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4).wrapping_add(1)).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6).wrapping_add(1)).into()),
    }
}
