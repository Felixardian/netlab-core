//! Split from `openvpn.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- Client entry ----

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenVpnClientOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    start_client_with_auth(engine, tag, options, AuthChallengeBroker::new()).await
}

/// Synchronous start validation (unimplemented fields),
/// separated so the engine can fail startup explicitly
/// before spawning the asynchronous connect/auth loop.
pub fn validate_client(tag: &str, options: &OpenVpnClientOptions) -> Result<(), CoreError> {
    let problems = options.common.start_problems("openvpn-client");
    if !problems.is_empty() {
        return Err(msg(format!(
            "openvpn-client endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    Ok(())
}

/// Server dynamic challenge parsed from
/// `AUTH_FAILED,CRV1:<flags>:<state>:<user_b64>:<text>`
/// (protocol/openvpn/status.go ChallengeSecret/OpenURL).
pub(super) struct DynamicChallenge {
    pub(super) state_id: String,
    pub(super) username: String,
    pub(super) text: String,
    pub(super) echo: bool,
}

pub(super) fn parse_dynamic_challenge(reply: &str) -> Option<DynamicChallenge> {
    let rest = reply.strip_prefix("AUTH_FAILED,CRV1:")?;
    let mut parts = rest.splitn(4, ':');
    let flags = parts.next()?;
    let state_id = parts.next()?.to_string();
    let username_b64 = parts.next()?;
    let text = parts.next()?.trim_end_matches('\0').to_string();
    let username = tls::tls::base64_decode(username_b64)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    Some(DynamicChallenge {
        state_id,
        username,
        text,
        echo: flags.split(',').any(|flag| flag == "E"),
    })
}

pub(super) fn credentials_form(
    username: &str,
    secret_message: &str,
    secret_echo: bool,
) -> VpnAuthForm {
    let mut fields = vec![
        VpnAuthFormField {
            submission_key: FIELD_USERNAME.into(),
            name: FIELD_USERNAME.into(),
            kind: FIELD_KIND_TEXT.into(),
            value: username.to_string(),
            ..Default::default()
        },
        VpnAuthFormField {
            submission_key: FIELD_PASSWORD.into(),
            name: FIELD_PASSWORD.into(),
            kind: FIELD_KIND_PASSWORD.into(),
            ..Default::default()
        },
    ];
    if !secret_message.is_empty() {
        fields.push(VpnAuthFormField {
            submission_key: FIELD_SECRET.into(),
            name: FIELD_SECRET.into(),
            label: secret_message.to_string(),
            kind: if secret_echo {
                FIELD_KIND_TEXT.into()
            } else {
                FIELD_KIND_PASSWORD.into()
            },
            ..Default::default()
        });
    }
    VpnAuthForm { fields }
}

pub(super) fn secret_form(secret_message: &str, echo: bool) -> VpnAuthForm {
    VpnAuthForm {
        fields: vec![VpnAuthFormField {
            submission_key: FIELD_SECRET.into(),
            name: FIELD_SECRET.into(),
            label: secret_message.to_string(),
            kind: if echo {
                FIELD_KIND_TEXT.into()
            } else {
                FIELD_KIND_PASSWORD.into()
            },
            ..Default::default()
        }],
    }
}

/// Connect with interactive-auth support (adapter/vpn.go
/// VPNAuthEndpoint): missing credentials and
/// `static_challenge` publish an auth-pending challenge
/// before the first attempt; a server dynamic challenge
/// (CRV1) or rejected interactive credentials publish a
/// new challenge and retry on a fresh session.
pub async fn start_client_with_auth(
    engine: Arc<dyn DialContext>,
    tag: String,
    mut options: OpenVpnClientOptions,
    broker: Arc<AuthChallengeBroker>,
) -> Result<Arc<StackHandle>, CoreError> {
    validate_client(&tag, &options)?;
    let tls_mode = options.mode.is_empty() || options.mode == "tls";
    let mut interactive = false;
    if tls_mode && (options.username.is_empty() || !options.static_challenge.is_empty()) {
        let challenge = if options.username.is_empty() {
            VpnAuthChallenge {
                username: options.username.clone(),
                form: Some(credentials_form(
                    &options.username,
                    &options.static_challenge,
                    options.static_challenge_echo,
                )),
                ..Default::default()
            }
        } else {
            VpnAuthChallenge {
                message: options.static_challenge.clone(),
                username: options.username.clone(),
                form: Some(secret_form(
                    &options.static_challenge,
                    options.static_challenge_echo,
                )),
                ..Default::default()
            }
        };
        let response = broker.request(challenge).await?;
        let Some(values) = response.form else {
            return Err(msg(
                "openvpn-client: browser authentication response to a form challenge",
            ));
        };
        interactive = true;
        if let Some(username) = values.get(FIELD_USERNAME) {
            options.username = username.clone();
        }
        if let Some(password) = values.get(FIELD_PASSWORD) {
            options.password = password.clone();
        }
        if !options.static_challenge.is_empty() {
            let secret = values.get(FIELD_SECRET).cloned().unwrap_or_default();
            options.password = format!(
                "SCRV1:{}:{}",
                common::base64_encode(options.password.as_bytes()),
                common::base64_encode(secret.as_bytes())
            );
        }
    }
    // Remotes: top-level server first, then servers[]
    // (option/openvpn.go); remote_random shuffles the order.
    // Each remote is tried until one connects.
    let mut remotes: Vec<(String, u16, String)> = Vec::new();
    if !options.server.is_empty() {
        remotes.push((
            options.server.clone(),
            options.server_port,
            options.network.clone(),
        ));
    }
    for remote in &options.servers {
        remotes.push((
            remote.server.clone(),
            remote.server_port,
            if remote.network.is_empty() {
                options.network.clone()
            } else {
                remote.network.clone()
            },
        ));
    }
    if options.remote_random && remotes.len() > 1 {
        // Fisher-Yates with a time-seeded xorshift (no rand dep
        // needed for ordering only).
        let mut state = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e3779b97f4a7c15)
            | 1;
        for i in (1..remotes.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            remotes.swap(i, (state % (i as u64 + 1)) as usize);
        }
    }
    let mut last_err = msg(format!("openvpn-client endpoint {tag}: no server"));
    for (server, server_port, network) in remotes {
        // Auth retry loop for this remote: dynamic challenge
        // and rejected interactive credentials re-challenge
        // and retry on a fresh session; other failures move
        // to the next remote.
        loop {
            match start_client_attempt(
                engine.clone(),
                tag.clone(),
                options.clone(),
                server.clone(),
                server_port,
                network.clone(),
            )
            .await
            {
                Ok(handle) => return Ok(handle),
                Err(e) => {
                    let text = e.to_string();
                    if let Some(dynamic) = parse_dynamic_marker(&text) {
                        let open_url = dynamic.text.starts_with("http://")
                            || dynamic.text.starts_with("https://");
                        let challenge = if open_url {
                            VpnAuthChallenge {
                                username: dynamic.username.clone(),
                                open_url: dynamic.text.clone(),
                                ..Default::default()
                            }
                        } else {
                            VpnAuthChallenge {
                                message: dynamic.text.clone(),
                                username: dynamic.username.clone(),
                                form: Some(secret_form(&dynamic.text, dynamic.echo)),
                                ..Default::default()
                            }
                        };
                        let response = broker.request(challenge).await?;
                        let secret = if open_url {
                            String::new()
                        } else {
                            let Some(values) = response.form else {
                                return Err(msg(
                                    "openvpn-client: browser authentication response to a form challenge",
                                ));
                            };
                            values.get(FIELD_SECRET).cloned().unwrap_or_default()
                        };
                        if !dynamic.username.is_empty() {
                            options.username = dynamic.username.clone();
                        }
                        options.password = format!("CRV1::{}::{}", dynamic.state_id, secret);
                        interactive = true;
                        continue;
                    }
                    if interactive && text.contains("authentication failed") {
                        let challenge = VpnAuthChallenge {
                            error: "authentication failed".into(),
                            username: options.username.clone(),
                            form: Some(credentials_form(&options.username, "", false)),
                            ..Default::default()
                        };
                        let response = broker.request(challenge).await?;
                        let Some(values) = response.form else {
                            return Err(msg(
                                "openvpn-client: browser authentication response to a form challenge",
                            ));
                        };
                        if let Some(username) = values.get(FIELD_USERNAME) {
                            options.username = username.clone();
                        }
                        if let Some(password) = values.get(FIELD_PASSWORD) {
                            options.password = password.clone();
                        }
                        continue;
                    }
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("endpoint", "openvpn-client", &tag),
                        format!("openvpn-client endpoint {tag}: remote {server} failed: {e}"),
                    );
                    last_err = e;
                    break;
                }
            }
        }
    }
    Err(last_err)
}

/// Inverse of the marker error built in establish_session.
pub(super) fn parse_dynamic_marker(text: &str) -> Option<DynamicChallenge> {
    let rest = text.strip_prefix("openvpn-dynamic-challenge:")?;
    let mut parts = rest.splitn(4, ':');
    let state_id = parts.next()?.to_string();
    let username = tls::tls::base64_decode(parts.next()?)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let echo = parts.next()? == "1";
    let text = tls::tls::base64_decode(parts.next()?)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    Some(DynamicChallenge {
        state_id,
        username,
        text,
        echo,
    })
}

/// Pushed DNS as endpoint DNS configuration
/// (protocol/openvpn/dns_transport.go): modern `dns server`
/// groups (priority order, resolve-domains split groups)
/// override legacy dhcp-option DNS addresses; DOMAIN-ROUTE
/// and search-domain suffixes route to the general
/// resolvers.
pub(super) fn parse_resolver_socket(address: &str) -> Option<SocketAddr> {
    address.parse::<SocketAddr>().ok().or_else(|| {
        address
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 53))
    })
}

pub(super) fn openvpn_dns_config(pushed: &PushedOptions) -> adapter::EndpointDnsConfig {
    let mut split_domains: Vec<String> = pushed
        .domain_routes
        .iter()
        .chain(pushed.search_domains.iter())
        .map(|domain| domain.trim().trim_end_matches('.').to_string())
        .filter(|domain| !domain.is_empty())
        .collect();
    split_domains.sort();
    split_domains.dedup();
    let resolvers = if !pushed.dns_servers.is_empty() {
        let mut groups: Vec<&common::OpenVpnPushDnsServer> = pushed.dns_servers.iter().collect();
        groups.sort_by_key(|group| group.priority);
        groups
            .into_iter()
            .map(|group| adapter::EndpointDnsResolver {
                addresses: group
                    .addresses
                    .iter()
                    .filter_map(|address| parse_resolver_socket(address))
                    .collect(),
                domains: group.resolve_domains.clone(),
                transport: group.transport.clone(),
                sni: group.sni.clone(),
                dnssec_required: group.dnssec.eq_ignore_ascii_case("yes"),
            })
            .collect()
    } else {
        vec![adapter::EndpointDnsResolver {
            addresses: pushed
                .dns
                .iter()
                .filter_map(|address| parse_resolver_socket(address))
                .collect(),
            ..Default::default()
        }]
    };
    adapter::EndpointDnsConfig {
        resolvers,
        split_domains,
        search_domains: pushed.search_domains.clone(),
        tunnel_all_dns: false,
        default_requires_no_split: false,
    }
}

pub(super) async fn start_client_attempt(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenVpnClientOptions,
    server: String,
    server_port_option: u16,
    network_option: String,
) -> Result<Arc<StackHandle>, CoreError> {
    let network = if network_option.is_empty() {
        "udp"
    } else {
        network_option.as_str()
    };
    let mode = if options.mode.is_empty() {
        "tls"
    } else {
        options.mode.as_str()
    };
    let server_port = if server_port_option == 0 {
        1194
    } else {
        server_port_option
    };
    let ping_interval = options
        .ping_interval
        .as_deref()
        .and_then(common::parse_duration)
        .unwrap_or(Duration::from_secs(10));
    let mtu = if options.common.mtu == 0 {
        1500
    } else {
        options.common.mtu as usize
    };

    // Transport.
    let peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let io = if network.starts_with("tcp") {
        let target = Target {
            host: server.clone(),
            port: server_port,
            network: "tcp".into(),
            inbound: tag.clone(),
            meta: Default::default(),
        };
        let stream = engine
            .dial_resolved_server(
                options.common.detour.as_deref(),
                options.common.domain_resolver.as_ref(),
                &target,
            )
            .await?;
        // dial_detour returns a boxed stream; downcast is not
        // available, so bridge through duplex framing manually.
        let (app, bridge) = tokio::io::duplex(256 * 1024);
        runtime::spawn_scoped(async move {
            let (mut a_read, mut a_write) = tokio::io::split(app);
            let (mut b_read, mut b_write) = tokio::io::split(stream);
            let _ = tokio::join!(
                tokio::io::copy(&mut a_read, &mut b_write),
                tokio::io::copy(&mut b_read, &mut a_write),
            );
        });
        // Frame over the duplex using a TcpStream-shaped adapter:
        // reuse tcp_io logic inline.
        let (mut read, mut write) = tokio::io::split(bridge);
        let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (rx_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
        runtime::spawn_scoped(async move {
            while let Some(packet) = tx_rx.recv().await {
                let mut framed = (packet.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&packet);
                if write.write_all(&framed).await.is_err() {
                    break;
                }
            }
        });
        runtime::spawn_scoped(async move {
            loop {
                let mut len_buf = [0u8; 2];
                if read.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let length = u16::from_be_bytes(len_buf) as usize;
                let mut packet = vec![0u8; length];
                if read.read_exact(&mut packet).await.is_err() {
                    break;
                }
                if rx_tx
                    .send((SocketAddr::from(([0, 0, 0, 0], 0)), packet))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        PacketIo { tx, rx }
    } else if let Some(detour) = &options.common.detour {
        let leaf = engine.resolve_group_network(detour, 0, "udp")?;
        let ips = engine
            .resolve_server(&server, options.common.domain_resolver.as_ref(), &tag)
            .await?;
        let mut last = msg("openvpn-client: server did not resolve");
        let mut selected = None;
        for ip in ips {
            let dst = common::UdpAddr::new(ip.to_string(), server_port);
            match engine.listen_packet_leaf(&leaf, &dst, &tag, 0).await {
                Ok(conn) => {
                    *peer.lock().await = Some(SocketAddr::new(ip, server_port));
                    selected = Some(detour_io(conn, dst));
                    break;
                }
                Err(error) => last = error,
            }
        }
        selected.ok_or(last)?
    } else {
        let resolver = options.common.domain_resolver.as_ref();
        let ips = engine
            .resolve_domain(
                &server,
                resolver.and_then(|r| r.server_tag()),
                resolver.and_then(|r| r.strategy.as_deref()),
                &tag,
                false,
            )
            .await?;
        let ip = ips.first().copied().ok_or_else(|| {
            msg(format!(
                "openvpn-client endpoint {tag}: server did not resolve"
            ))
        })?;
        let peer_addr = SocketAddr::new(ip, server_port);
        *peer.lock().await = Some(peer_addr);
        let bind: SocketAddr = if ip.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let socket = Arc::new(
            net::bind_udp(bind)
                .await
                .map_err(|e| msg(format!("openvpn-client bind: {e}")))?,
        );
        udp_io(socket, peer.clone())
    };

    if mode == "static_key" {
        // protocol/openvpn/client.go buildStaticKeyClientOptions.
        if options.route_no_pull {
            return Err(msg(
                "openvpn-client: pull options are not supported in `static_key` mode",
            ));
        }
        if RenegotiateOptions::from_fields(
            &options.renegotiate_interval,
            options.renegotiate_disabled,
            options.renegotiate_bytes,
            options.renegotiate_packets,
        )
        .is_set()
        {
            return Err(msg(
                "openvpn-client: TLS timing and renegotiation options are not supported in `static_key` mode",
            ));
        }
        let channel = static_channel(
            &options.cipher,
            &options.auth,
            &options.static_key,
            &options.static_key_path,
            &options.key_direction,
        )?;
        let addresses = parse_addresses(&options.address);
        if addresses.is_empty() {
            return Err(msg(format!(
                "openvpn-client endpoint {tag}: static_key mode requires address"
            )));
        }
        let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (handle, inner_tx) = start_stack(
            tag.clone(),
            addresses,
            mtu,
            options.common.udp_timeout_duration(),
            None,
            packet_out_tx,
            StackOptions::from_common(&options.common),
        )?;
        runtime::spawn_scoped(run_static_session(
            io,
            channel,
            inner_tx,
            packet_out_rx,
            ping_interval,
            peer,
        ));
        return Ok(handle);
    }
    if mode != "tls" {
        return Err(msg(format!(
            "openvpn-client endpoint {tag}: mode {mode} unimplemented"
        )));
    }
    let tls = options.tls.clone().unwrap_or_default();
    let auth = Auth::parse(&options.auth)?;
    let wrap = control_wrap(&tls, auth, false)?;
    let candidates = cipher_candidates(&options.cipher, &options.data_ciphers)?;
    let server_name = if tls.server_name.is_empty() {
        server.clone()
    } else {
        tls.server_name.clone()
    };
    let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(1024);
    let result = tls_handshake(
        io.tx.clone(),
        io.rx,
        wrap,
        false,
        &tls,
        &server_name,
        &options.username,
        &options.password,
        &[],
        &candidates,
        auth,
        None,
        options.route_no_pull,
        RenegotiateOptions::from_fields(
            &options.renegotiate_interval,
            options.renegotiate_disabled,
            options.renegotiate_bytes,
            options.renegotiate_packets,
        ),
        data_tx,
        peer.clone(),
    )
    .await?;
    if !result.pushed.routes.is_empty()
        || !result.pushed.dns.is_empty()
        || !result.pushed.dns_servers.is_empty()
        || !result.pushed.search_domains.is_empty()
    {
        // Pushed DNS feeds the openvpn DNS server (below);
        // pushed routes are retained/logged only (no OS route
        // installation surface).
        engine.log_tagged(
            common::LogLevel::Info,
            &common::instance_log_tag("endpoint", "openvpn-client", &tag),
            format!(
                "openvpn-client endpoint {tag}: pushed routes={:?} dns={:?} dns_servers={} search_domains={:?} (routes not installed)",
                result.pushed.routes,
                result.pushed.dns,
                result.pushed.dns_servers.len(),
                result.pushed.search_domains
            ),
        );
    }
    let addresses = match result.assigned {
        Some(assigned) => vec![assigned],
        None => parse_addresses(&options.address),
    };
    if addresses.is_empty() {
        return Err(msg(format!(
            "openvpn-client endpoint {tag}: no address assigned or configured"
        )));
    }
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses,
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    handle.set_dns_config(openvpn_dns_config(&result.pushed));
    let channel = result.channel;
    let io_tx = io.tx.clone();
    runtime::spawn_scoped(async move {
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
                packet = packet_out_rx.recv() => {
                    match packet {
                        Some(packet) => {
                            let _ = io_tx.send(channel.encrypt(&packet)).await;
                        }
                        None => break,
                    }
                }
                _ = ping.tick() => {
                    let _ = io_tx.send(channel.encrypt(&PING_PAYLOAD)).await;
                }
            }
        }
    });
    Ok(handle)
}
