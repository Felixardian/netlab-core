// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    // common/dialer/detour.go: DialContext and ListenPacket check the
    // explicitly named outbound on use, before resolving any selector.
    pub(super) fn dial_outbound_kind(&self, tag: &str) -> Result<Option<OutboundKind>, CoreError> {
        let kind = self.kind_clone(tag);
        let Some(detour) = kind.as_ref().and_then(option::outbound_detour) else {
            return Ok(kind);
        };
        // Leave the SBR cns dialer and direct's own constructor check alone.
        if matches!(
            kind,
            Some(OutboundKind::Cns { .. } | OutboundKind::Direct { .. })
        ) {
            return Ok(kind);
        }
        self.check_named_detour(detour)?;
        Ok(kind)
    }

    pub(super) fn check_named_detour(&self, detour: &str) -> Result<(), CoreError> {
        if !self.is_endpoint(detour) && self.kind_clone(detour).is_none() {
            return Err(msg(format!("outbound detour not found: {detour}")));
        }
        if let Some(outbound) = self.options.outbounds.iter().find(|o| o.tag == detour) {
            if matches!(
                &outbound.kind,
                OutboundKind::Direct {
                    detour: None,
                    domain_resolver: None,
                    ..
                }
            ) {
                // protocol/direct/outbound.go IsEmpty compares Go duration
                // values with zero. Pointer options (e.g. udp_fragment=false)
                // remain significant. Do not mutate the actual dialer options.
                let mut dialer = outbound.dialer.clone();
                dialer.connect_timeout = dialer.connect_timeout.filter(|d| !d.is_zero());
                dialer.tcp_keep_alive = dialer.tcp_keep_alive.filter(|d| !d.is_zero());
                dialer.tcp_keep_alive_interval =
                    dialer.tcp_keep_alive_interval.filter(|d| !d.is_zero());
                dialer.fallback_delay = dialer.fallback_delay.filter(|d| !d.is_zero());
                if dialer.is_empty() {
                    return Err(msg("detour to an empty direct outbound makes no sense"));
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn dial_leaf_inner(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
        depth: usize,
    ) -> Result<BoxStream, CoreError> {
        // Groups resolve to a leaf below; restriction applies to leaves.
        if !matches!(
            self.kind_clone(tag),
            Some(
                OutboundKind::Selector { .. }
                    | OutboundKind::UrlTest { .. }
                    | OutboundKind::LoadBalance { .. }
            )
        ) {
            self.check_network(tag, "tcp")?;
        }
        if self.is_endpoint(tag) {
            self.check_network(tag, "tcp")?;
            return self.dial_endpoint(tag, target).await;
        }
        // Multiplex (common/mux): dial through a mux session whose
        // underlying connection is this same outbound dialing the
        // mux destination. The session dial is marked in meta so it
        // does not recurse into multiplex.
        if target.meta.protocol.as_deref() != Some("mux-session") {
            let multiplex = match self.kind_clone(tag) {
                // protocol/shadowsocks/outbound.go NewOutbound:
                // udp_over_tcp enabled means no multiplex dialer
                // is built at all (TCP stays plain shadowsocks).
                Some(OutboundKind::Shadowsocks {
                    multiplex,
                    udp_over_tcp_enabled: false,
                    ..
                })
                | Some(OutboundKind::Vless { multiplex, .. })
                | Some(OutboundKind::Vmess { multiplex, .. })
                | Some(OutboundKind::Trojan { multiplex, .. }) => multiplex,
                _ => None,
            };
            if let Some(multiplex) = multiplex.filter(|m| m.enabled) {
                let client = {
                    let mut clients = self.proto_cache.mux_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(transport::mux::MuxClient::new(multiplex.clone()))
                        })
                        .clone()
                };
                let engine = self.clone();
                let tag_owned = tag.to_string();
                let inbound = target.inbound.clone();
                // Boxed: mux dial re-enters dial_leaf for the
                // session connection; keeping this future on
                // the heap avoids nesting two dial_leaf_inner
                // frames inline (stack overflow in CI).
                return Box::pin(client.dial(target, move || {
                    let engine = engine.clone();
                    let tag_owned = tag_owned.clone();
                    let inbound = inbound.clone();
                    async move {
                        let mut mux_target = Target {
                            host: transport::mux::MUX_DESTINATION_HOST.to_string(),
                            port: transport::mux::MUX_DESTINATION_PORT,
                            network: "tcp".into(),
                            inbound,
                            meta: Default::default(),
                        };
                        mux_target.meta.protocol = Some("mux-session".to_string());
                        Box::pin(engine.dial_leaf(&tag_owned, &mux_target, depth + 1)).await
                    }
                }))
                .await;
            }
        }
        let kind = self.dial_outbound_kind(tag)?;
        let (host, port) = kind
            .as_ref()
            .and_then(OutboundKind::server_endpoint)
            .unwrap_or((&target.host, target.port));
        let permit = self.dial_gate.enter(tag, host, port)?;
        permit
            .run(Box::pin(self.dial_kind(tag, target, depth, kind)))
            .await
    }

    async fn dial_kind(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
        depth: usize,
        kind: Option<OutboundKind>,
    ) -> Result<BoxStream, CoreError> {
        let ctx: Arc<dyn DialContext> = self.clone();
        match kind {
            Some(OutboundKind::Direct {
                detour,
                domain_resolver,
                proxy_protocol,
            }) => {
                if let Some(detour) = detour {
                    let leaf = self.resolve_group(&detour, 0)?;
                    let mut stream = Box::pin(self.dial_leaf(&leaf, target, depth + 1)).await?;
                    if proxy_protocol != 0 {
                        proto::outbound::direct::write_proxy_protocol(
                            &mut stream,
                            proxy_protocol,
                            target,
                            None,
                        )
                        .await?;
                    }
                    return Ok(stream);
                }
                // Domain targets resolve through the DNS layer
                // (protocol/direct/outbound.go + domain_resolver).
                let ips = if !target.meta.destination_ips.is_empty() {
                    target.meta.destination_ips.clone()
                } else {
                    self.resolve_dial_host(
                        &target.host,
                        domain_resolver.as_ref(),
                        &target.inbound,
                        true,
                    )
                    .await?
                };
                let addrs: Vec<std::net::SocketAddr> = ips
                    .iter()
                    .map(|ip| std::net::SocketAddr::new(*ip, target.port))
                    .collect();
                // Race addresses (staggered): serial connects
                // burned 5s per blackholed IP and starved
                // urltest probes of their budget.
                common::power::DIAL.inc();
                match net::connect_tcp_any(&addrs)
                    .await
                    .inspect_err(common::power::dial_failed)
                {
                    Ok(stream) => {
                        // 140: PROXY header dst = actually
                        // connected peer, not addrs[0].
                        let peer = stream.peer_addr().ok();
                        let mut stream: BoxStream = Box::pin(stream);
                        if proxy_protocol != 0 {
                            let dst = peer;
                            proto::outbound::direct::write_proxy_protocol(
                                &mut stream,
                                proxy_protocol,
                                target,
                                dst,
                            )
                            .await?;
                        }
                        Ok(stream)
                    }
                    // Keep the OS error for the inbound handshake (notably ECONNREFUSED).
                    Err(e) => Err(e.into()),
                }
            }
            // protocol/block/outbound.go returns EPERM, distinct from a route reject.
            Some(OutboundKind::Block) => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "blocked by block outbound",
            )
            .into()),
            Some(OutboundKind::Pass) => Err(msg("pass outbound cannot dial")),
            Some(OutboundKind::Socks {
                server,
                server_port,
                version,
                username,
                password,
                detour,
                domain_resolver,
                inner_domain_resolver,
                ..
            }) => {
                // protocol/socks/outbound.go: SOCKS4 needs an application
                // IPv4 address BEFORE dialing the proxy. Its resolver must
                // not inherit the proxy server's domain_resolver. Each
                // candidate gets a new tunnel, always on the same detour.
                if version == "4" {
                    common::dialer::DialStage::Resolve.mark();
                    let addresses = if let Ok(ip) = target.host.parse::<std::net::IpAddr>() {
                        vec![ip]
                    } else {
                        let resolver = inner_domain_resolver.as_ref();
                        self.resolve_domain(
                            &target.host,
                            resolver.and_then(|r| r.server_tag()),
                            resolver.and_then(|r| r.strategy.as_deref()),
                            &target.inbound,
                            true,
                        )
                        .await?
                    };
                    let mut last = msg("socks4: no IPv4 address for target");
                    for ip in addresses.into_iter().filter(std::net::IpAddr::is_ipv4) {
                        let result = async {
                            let mut stream = self
                                .connect_server(
                                    &server,
                                    server_port,
                                    detour.as_deref(),
                                    domain_resolver.as_ref(),
                                    target,
                                    depth,
                                )
                                .await?;
                            proto::outbound::socks::socks4_client_handshake(
                                &mut stream,
                                username.as_deref(),
                                &ip.to_string(),
                                target.port,
                                false,
                            )
                            .await?;
                            Ok(stream)
                        }
                        .await;
                        match result {
                            Ok(stream) => return Ok(stream),
                            Err(error) => last = error,
                        }
                    }
                    return Err(last);
                }
                let mut stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                match version.as_str() {
                    "4a" => {
                        proto::outbound::socks::socks4_client_handshake(
                            &mut stream,
                            username.as_deref(),
                            &target.host,
                            target.port,
                            true,
                        )
                        .await?;
                    }
                    _ => {
                        proto::outbound::socks::socks5_client_handshake(
                            &mut stream,
                            username.as_deref(),
                            password.as_deref(),
                            &target.host,
                            target.port,
                        )
                        .await?;
                    }
                }
                Ok(stream)
            }
            Some(OutboundKind::Shadowsocks {
                server,
                server_port,
                method,
                password,
                detour,
                domain_resolver,
                plugin,
                plugin_opts,
                ..
            }) => {
                // SIP003 plugin (protocol/shadowsocks/outbound.go:
                // plugin.DialContext replaces the plain dial;
                // UDP bypasses the plugin).
                let stream = if plugin.is_empty() {
                    self.connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?
                } else {
                    transport::sip003::validate_plugin(&plugin, &plugin_opts)?;
                    let opts = transport::sip003::parse_plugin_opts(&plugin_opts)?;
                    match plugin.as_str() {
                        "obfs-local" => {
                            let raw = self
                                .connect_server(
                                    &server,
                                    server_port,
                                    detour.as_deref(),
                                    domain_resolver.as_ref(),
                                    target,
                                    depth,
                                )
                                .await?;
                            let host = transport::sip003::opt_get(&opts, "obfs-host")
                                .unwrap_or_default()
                                .to_string();
                            match transport::sip003::opt_get(&opts, "obfs").unwrap_or("http") {
                                "tls" => transport::sip003::tls_obfs_wrap(raw, host),
                                _ => transport::sip003::http_obfs_wrap(raw, host, server_port),
                            }
                        }
                        "v2ray-plugin" => {
                            // transport/sip003/v2ray.go: websocket
                            // (mux-wrapped unless mux=0) or quic
                            // (TLS required, raw stream, UDP dial
                            // inside dial_transport_stream).
                            let plan = transport::sip003::parse_v2ray_plugin(&opts)?;
                            let raw = self
                                .dial_transport_stream(
                                    &server,
                                    server_port,
                                    detour.as_deref(),
                                    domain_resolver.as_ref(),
                                    plan.tls.as_ref(),
                                    Some(&plan.transport),
                                    target,
                                    depth,
                                )
                                .await?;
                            if plan.mux > 0 {
                                transport::sip003::vmess_mux_wrap(raw)
                            } else {
                                raw
                            }
                        }
                        other => return Err(msg(format!("plugin not found: {other}"))),
                    }
                };
                protocol::shadowsocks_dial(stream, &method, &password, target).await
            }
            Some(OutboundKind::Vless {
                server,
                server_port,
                uuid,
                flow,
                encryption,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                // Vision over raw TCP+TLS: arm the downlink
                // splice so a server padding-direct switch to
                // raw inner records is read correctly
                // (common::VisionSplice). Transports (ws/grpc/
                // xhttp) and VLESS encryption keep the framed
                // path, as upstream splice needs the TLS layer.
                let splice = (flow.as_deref() == Some("xtls-rprx-vision")
                    && transport.is_none()
                    && encryption.as_deref().is_none_or(|e| e.is_empty()))
                .then(common::VisionSplice::new);
                // Boxed: the splice-scoped future otherwise
                // inflates dial_leaf_inner's state machine and
                // detour chains overflow the stack.
                let dial = Box::pin(async {
                    let stream = self
                        .dial_transport_stream(
                            &server,
                            server_port,
                            detour.as_deref(),
                            domain_resolver.as_ref(),
                            tls.as_ref(),
                            transport.as_ref(),
                            target,
                            depth,
                        )
                        .await?;
                    common::dialer::DialStage::VlessRequest.mark();
                    let stream = match self.vless_encryption_client(tag, encryption.as_deref())? {
                        Some(client) => client.handshake(stream).await?,
                        None => stream,
                    };
                    protocol::vless_dial(stream, &uuid, flow.as_deref(), target).await
                });
                match splice {
                    Some(splice) => common::with_vision_splice(splice, dial).await,
                    None => dial.await,
                }
            }
            Some(OutboundKind::Vmess {
                server,
                server_port,
                uuid,
                security,
                alter_id,
                global_padding,
                authenticated_length,
                authenticated_length_mode,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                let stream = self
                    .dial_transport_stream(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        tls.as_ref(),
                        transport.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                let tls_enabled = tls.as_ref().is_some_and(|t| t.enabled);
                vmess::vmess_dial_with_mode(
                    stream,
                    &vmess::VmessParams {
                        uuid,
                        security,
                        alter_id,
                        global_padding,
                        authenticated_length,
                        tls_enabled,
                    },
                    target,
                    authenticated_length_mode,
                )
                .await
            }
            Some(OutboundKind::Trojan {
                server,
                server_port,
                password,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                let stream = self
                    .dial_transport_stream(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        tls.as_ref(),
                        transport.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                protocol::trojan_dial(stream, &password, target).await
            }
            Some(OutboundKind::AnyTls {
                server,
                server_port,
                password,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
                client_metadata,
                disable_reuse,
                tls,
                detour,
                domain_resolver,
            }) => {
                let client = {
                    let mut clients = self.proto_cache.anytls_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(anytls::AnyTlsClient::new(anytls::AnyTlsParams {
                                password: password.clone(),
                                client_metadata: client_metadata.clone(),
                                idle_check_interval: idle_session_check_interval
                                    .as_deref()
                                    .and_then(option::parse_duration)
                                    .unwrap_or_default(),
                                idle_timeout: idle_session_timeout
                                    .as_deref()
                                    .and_then(option::parse_duration)
                                    .unwrap_or_default(),
                                min_idle_session,
                                disable_reuse,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                let tls = tls.clone();
                client
                    .dial(target, move || async move {
                        let stream = engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                target,
                                depth,
                            )
                            .await?;
                        let tls = tls.as_ref().expect("config requires tls");
                        tls::tls::tls_wrap(stream, tls, &server).await
                    })
                    .await
            }
            Some(OutboundKind::ShadowTls {
                server,
                server_port,
                version,
                password,
                tls,
                detour,
                domain_resolver,
            }) => {
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                let tls = tls.as_ref().expect("config requires tls");
                shadowtls::shadowtls_dial(stream, version, &password, tls, &server).await
            }
            Some(OutboundKind::Hysteria2 {
                server,
                server_port,
                up_mbps,
                down_mbps,
                obfs_password,
                password,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                server_ports,
                hop_interval,
                hop_interval_max,
                obfs_type,
                obfs_min_packet_size,
                obfs_max_packet_size,
                realm,
                bbr_profile,
                brutal_debug,
                ..
            }) => {
                let ports = expand_server_ports(&server_ports)?;
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                quic::hysteria2_dial(
                    &ctx,
                    &cache,
                    &quic::Hysteria2Params {
                        server: &server,
                        server_port,
                        up_mbps,
                        down_mbps,
                        obfs_password: obfs_password.as_deref(),
                        password: &password,
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                        detour: detour.as_deref(),
                        server_ports: &ports,
                        hop_interval: parse_hop_interval(hop_interval.as_deref(), "hop_interval")?,
                        hop_interval_max: parse_hop_interval(
                            hop_interval_max.as_deref(),
                            "hop_interval_max",
                        )?,
                        gecko: (obfs_type == "gecko").then_some((
                            if obfs_min_packet_size > 0 {
                                obfs_min_packet_size as usize
                            } else {
                                512
                            },
                            if obfs_max_packet_size > 0 {
                                obfs_max_packet_size as usize
                            } else {
                                1200
                            },
                        )),
                        realm: realm.as_ref(),
                        bbr_profile: &bbr_profile,
                        brutal_debug,
                        log_tag: common::instance_log_tag("outbound", "hysteria2", tag),
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Tuic {
                server,
                server_port,
                uuid,
                password,
                congestion_control,
                zero_rtt_handshake,
                heartbeat,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                ..
            }) => {
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                quic::tuic_dial(
                    &ctx,
                    &cache,
                    &quic::TuicParams {
                        server: &server,
                        server_port,
                        uuid: &uuid,
                        password: &password,
                        congestion_control: &congestion_control,
                        udp_relay_mode: "",
                        udp_over_stream: false,
                        zero_rtt_handshake,
                        heartbeat: heartbeat.as_deref(),
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                        detour: detour.as_deref(),
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Ssh {
                server,
                server_port,
                user,
                password,
                private_key,
                private_key_path,
                private_key_passphrase,
                host_key,
                host_key_algorithms,
                client_version,
                cipher,
                mac,
                kex_algorithm,
                detour,
                domain_resolver,
            }) => {
                // protocol/ssh/outbound.go: port 0 -> 22.
                let server_port = if server_port == 0 { 22 } else { server_port };
                let client = {
                    let mut clients = self.proto_cache.ssh_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(ssh::SshClient::new(ssh::SshParams {
                                user,
                                password,
                                private_key,
                                private_key_path,
                                private_key_passphrase,
                                host_key,
                                host_key_algorithms,
                                client_version,
                                cipher,
                                mac,
                                kex_algorithm,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                client
                    .dial(target, move || async move {
                        engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                target,
                                depth,
                            )
                            .await
                    })
                    .await
            }
            Some(kind @ OutboundKind::Http { .. }) => {
                self.http_dial(tag, &kind, target, depth).await
            }

            Some(OutboundKind::Naive {
                server,
                server_port,
                username,
                password,
                insecure_concurrency,
                extra_headers,
                stream_receive_window,
                connection_receive_window,
                connection_rotation_interval,
                udp_over_tcp_version,
                quic: naive_quic,
                quic_congestion_control,
                quic_session_receive_window,
                tls,
                detour,
                domain_resolver,
                ..
            }) => {
                let params = naive::NaiveParams {
                    username,
                    password,
                    insecure_concurrency,
                    extra_headers,
                    stream_receive_window,
                    connection_receive_window,
                    connection_rotation_interval: naive::resolve_connection_rotation_interval(
                        connection_rotation_interval
                            .as_deref()
                            .and_then(option::parse_duration),
                    ),
                    udp_over_tcp_version,
                };
                if naive_quic {
                    let cache = self.quic_cache(tag);
                    let tls = tls.as_ref().expect("config requires tls");
                    return quic::naive_quic_dial(
                        &ctx,
                        &cache,
                        &quic::NaiveQuicParams {
                            detour: detour.as_deref(),
                            server: &server,
                            server_port,
                            congestion_control: &quic_congestion_control,
                            stream_receive_window,
                            connection_receive_window: connection_receive_window
                                .or(quic_session_receive_window),
                            connection_rotation_interval:
                                naive::resolve_connection_rotation_interval(
                                    connection_rotation_interval
                                        .as_deref()
                                        .and_then(option::parse_duration),
                                ),
                            tls,
                            domain_resolver: domain_resolver.as_ref(),
                        },
                        &params,
                        target,
                    )
                    .await;
                }
                let client = {
                    let mut clients = self.proto_cache.naive_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| Arc::new(naive::NaiveClient::new(params)))
                        .clone()
                };
                let engine = self.clone();
                let tls = tls.clone();
                let target_owned = target.clone();
                client
                    .dial(target, move || async move {
                        let stream = engine
                            .connect_naive_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &target_owned,
                                depth,
                            )
                            .await?;
                        let mut tls = tls.clone().expect("config requires tls");
                        if tls.alpn.is_empty() {
                            tls.alpn = vec!["h2".to_string()];
                        }
                        tls::tls::tls_wrap(stream, &tls, &server).await
                    })
                    .await
            }
            Some(OutboundKind::Snell {
                server,
                server_port,
                version,
                psk,
                userkey,
                reuse,
                obfs_mode,
                obfs_host,
                mode,
                detour,
                domain_resolver,
                ..
            }) => {
                let client = {
                    let mut clients = self.proto_cache.snell_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(snell::SnellClient::new(snell::SnellParams {
                                version,
                                psk: psk.clone(),
                                userkey: userkey.clone(),
                                reuse,
                                obfs_mode: obfs_mode.clone(),
                                obfs_host: obfs_host.clone(),
                                mode: mode.clone(),
                                quic_proxy_mode: false,
                                server_port,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                let target_owned = target.clone();
                client
                    .dial(target, move || async move {
                        engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &target_owned,
                                depth,
                            )
                            .await
                    })
                    .await
            }
            Some(OutboundKind::Hysteria {
                server,
                server_port,
                server_ports,
                hop_interval,
                send_bps,
                receive_bps,
                obfs,
                auth,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                ..
            }) => {
                let ports = expand_server_ports(&server_ports)?;
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                quic::hysteria1_dial(
                    &ctx,
                    &cache,
                    &quic::Hysteria1Params {
                        detour: detour.as_deref(),
                        server: &server,
                        server_port,
                        server_ports: &ports,
                        hop_interval: parse_hop_interval(hop_interval.as_deref(), "hop_interval")?,
                        send_bps,
                        receive_bps,
                        obfs: &obfs,
                        auth: &auth,
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Cns {
                server,
                server_port,
                key,
                password,
                flag,
                headers,
                detour,
                domain_resolver,
            }) => {
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                cns::cns_dial(
                    stream,
                    &cns::CnsParams {
                        server: server.clone(),
                        key,
                        password,
                        flag,
                        headers,
                    },
                    target,
                )
                .await
            }
            Some(kind @ OutboundKind::Tor { .. }) => {
                let params = proto::outbound::tor::TorParams::from_kind(&kind)
                    .expect("matched Tor outbound");
                let tor_backend = proto::outbound::tor::validate(&params)?;
                let cell = {
                    let mut clients = self.proto_cache.tor_clients.lock().await;
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| Arc::new(tokio::sync::OnceCell::new()))
                        .clone()
                };
                let tor_log = proto::outbound::tor::TorLog::new(
                    Some(self.logger.clone()),
                    common::instance_log_tag("outbound", "tor", tag),
                );
                let client = cell
                    .get_or_try_init(|| {
                        proto::outbound::tor::start_with_detour(
                            &tor_backend,
                            tor_log,
                            params.detour.clone().map(|tag| (tag, Arc::downgrade(&ctx))),
                        )
                    })
                    .await?
                    .clone();
                proto::outbound::tor::dial(&client, target).await
            }
            Some(OutboundKind::Tailcat(options)) => self.dial_tailcat(tag, &options, target).await,
            Some(OutboundKind::Bridge { .. }) => Err(msg("only L3 traffic is supported by bridge")),
            Some(_) => {
                let key = (
                    target
                        .meta
                        .source_ip
                        .map(|ip| ip.to_string())
                        .unwrap_or_default(),
                    target.host.clone(),
                );
                let leaf = self.resolve_group_network_key(tag, 0, "tcp", Some(&key))?;
                Box::pin(self.dial_leaf(&leaf, target, depth + 1)).await
            }
            None => Err(msg(format!("unknown outbound: {tag}"))),
        }
    }
}
