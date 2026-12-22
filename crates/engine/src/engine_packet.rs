// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// Open a routed UDP packet connection to `target`
    /// (route/route.go routePacketConnection + outbound
    /// ListenPacket). Reject/hijack-dns route actions error here;
    /// inbounds handle hijack-dns themselves.
    pub async fn listen_packet(self: &Arc<Self>, target: &Target) -> Result<PacketConn, CoreError> {
        self.scoped(Box::pin(self.listen_packet_entry(target)))
            .await
    }

    async fn listen_packet_entry(
        self: &Arc<Self>,
        target: &Target,
    ) -> Result<PacketConn, CoreError> {
        if adapter::GROUP_CHAIN.try_with(|_| ()).is_ok() {
            return self.listen_packet_routed(target).await;
        }
        let chain = Arc::new(Mutex::new((Vec::new(), true)));
        let conn = adapter::GROUP_CHAIN
            .scope(chain.clone(), self.listen_packet_routed(target))
            .await?;
        let groups = chain.lock().unwrap().0.clone();
        Ok(self.wrap_group_packet(conn, &groups, true))
    }

    pub(crate) async fn listen_packet_routed(
        self: &Arc<Self>,
        target: &Target,
    ) -> Result<PacketConn, CoreError> {
        self.urltest_touch();
        let mut owned;
        let target = if let Ok(ip) = target.host.parse::<IpAddr>() {
            match self.dns.dns_state.fakeip_reverse(ip) {
                Some(domain) => {
                    owned = target.clone();
                    owned.host = domain;
                    owned.network = "udp".into();
                    &owned
                }
                None if self.is_fakeip_ip(ip) => {
                    return Err(msg(format!(
                        "fakeip {ip} has no domain mapping (mapping lost or not allocated by this instance)"
                    )));
                }
                None => target,
            }
        } else {
            target
        };
        let mut udp_target = target.clone();
        udp_target.network = "udp".into();
        let plan = self.route_async(&mut udp_target).await?;
        plan.apply_override(&mut udp_target);
        if udp_target.meta.tls_spoof.is_some() {
            return Err(msg(
                "route tls_spoof: TCP ClientHello injection only, not applicable to UDP",
            ));
        }
        match plan
            .decision
            .ok_or_else(|| msg("route: no terminal decision"))?
        {
            RouteDecision::Outbound(leaf) => {
                let dst = UdpAddr::new(udp_target.host.clone(), udp_target.port);
                let conn = net::with_route_destination_ips(
                    udp_target.meta.destination_ips.clone(),
                    net::with_udp_connect(
                        udp_target.meta.udp_connect,
                        net::with_route_dialer_override(
                            net::RouteDialerOverride {
                                network_strategy: udp_target.meta.route_network_strategy.clone(),
                                fallback_delay: udp_target.meta.route_fallback_delay,
                            },
                            self.listen_packet_leaf(&leaf, &dst, &udp_target.inbound, 0),
                        ),
                    ),
                )
                .await
                .map_err(|error| {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        &self.outbound_log_tag(&leaf),
                        format!(
                            "udp listen {}:{} via {leaf} failed: {error}",
                            udp_target.host, udp_target.port
                        ),
                    );
                    error
                })?;
                // udp_connect pins the packet conn to the
                // destination (UnbindPacketConn); the direct
                // leaf additionally connected its socket.
                let conn = if udp_target.meta.udp_connect {
                    adapter::ConnectedPacket::wrap(conn, dst)
                } else {
                    conn
                };
                Ok(self.track_packet_connection(conn, &udp_target, &leaf, plan.matched_rule))
            }
            RouteDecision::Reject { .. } => {
                self.log_tagged(
                    common::LogLevel::Info,
                    "router",
                    format!(
                        "udp connection to {}:{} rejected by route rule",
                        udp_target.host, udp_target.port
                    ),
                );
                Err(msg("rejected by route rule"))
            }
            RouteDecision::HijackDns => Err(msg("hijack-dns handled at inbound")),
        }
    }

    /// Forward one client UDP packet through the NAT/session table
    /// (tun/socks inbounds). Route evaluation happens once per
    /// session, on its first destination.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn udp_forward(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> Result<(), CoreError> {
        self.udp_forward_inner(
            inbound, src, dst, payload, None, timeout, mapping, filtering, nat_max, reply, None,
            None,
        )
        .await
    }

    /// `udp_forward` with the authenticated inbound user name
    /// recorded on the session target (metadata.User).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn udp_forward_with_user(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        user: Option<&str>,
    ) -> Result<(), CoreError> {
        self.udp_forward_inner(
            inbound,
            src,
            dst,
            payload,
            None,
            timeout,
            mapping,
            filtering,
            nat_max,
            reply,
            None,
            user.map(str::to_string),
        )
        .await
    }

    /// Accepted TUN UDP packet with pre-match handoff.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn udp_forward_accepted(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        route_timeout: Option<std::time::Duration>,
        tun_timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        leaf: Option<&str>,
        matched_rule: Option<usize>,
        groups: &[String],
        target: Option<&Target>,
    ) -> Result<(), CoreError> {
        let accepted = leaf.map(|leaf| {
            (
                leaf.to_string(),
                matched_rule,
                groups.to_vec(),
                target.cloned(),
            )
        });
        self.udp_forward_inner(
            inbound,
            src,
            dst,
            payload,
            route_timeout,
            tun_timeout,
            mapping,
            filtering,
            nat_max,
            reply,
            accepted,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn udp_forward_inner(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        route_timeout: Option<std::time::Duration>,
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        accepted: Option<AcceptedUdp>,
        user: Option<String>,
    ) -> Result<(), CoreError> {
        self.urltest_touch();
        // route/splice.go packetTimeout: a route-action
        // udp_timeout wins outright; else the protocol timeout
        // caps the inbound session timeout.
        let route_target = Target {
            host: dst.host.clone(),
            port: dst.port,
            network: "udp".into(),
            inbound: inbound.to_string(),
            meta: common::TargetMeta {
                source_ip: Some(src.0),
                source_port: Some(src.1),
                user: user.clone(),
                auth_user: user.clone(),
                protocol: (dst.port == 53).then(|| "dns".to_string()),
                ..Default::default()
            },
        };
        // Only walk when some rule can set udp_timeout: a full
        // walk per packet would also double-count reject flood
        // triggers (listen_packet walks again for the session).
        let any_udp_timeout = self
            .options
            .route
            .rules
            .iter()
            .any(|rule| match rule.action() {
                option::RuleAction::Route { options, .. }
                | option::RuleAction::RouteOptions { options }
                | option::RuleAction::Bypass { options, .. } => options.udp_timeout.is_some(),
                _ => false,
            });
        let route_udp_timeout = route_timeout
            .filter(|timeout| !timeout.is_zero())
            .or_else(|| {
                (accepted.is_none() && any_udp_timeout)
                    .then(|| self.route_plan(&route_target, 0, false).ok())
                    .flatten()
                    .and_then(|plan| plan.options.udp_timeout)
                    .filter(|timeout| !timeout.is_zero())
            });
        let timeout = match route_udp_timeout {
            Some(route_timeout) => route_timeout,
            None => match udp::protocol_timeout(dst.port) {
                Some(protocol) => timeout.min(protocol),
                None => timeout,
            },
        };
        let engine = self.clone();
        let inbound_owned = inbound.to_string();
        let dst_owned = dst.clone();
        self.tunnel
            .udp_sessions
            .forward(
                inbound,
                src,
                dst,
                payload,
                timeout,
                mapping,
                filtering,
                nat_max,
                {
                    let reply = reply.clone();
                    move || reply.clone()
                },
                move || {
                    let engine = engine.clone();
                    let inbound_owned = inbound_owned.clone();
                    let dst_owned = dst_owned.clone();
                    let accepted = accepted.clone();
                    let user = user.clone();
                    async move {
                        let target = match accepted.as_ref().and_then(|accepted| accepted.3.clone())
                        {
                            Some(target) => target,
                            None => Target {
                                host: dst_owned.host.clone(),
                                port: dst_owned.port,
                                network: "udp".into(),
                                inbound: inbound_owned,
                                meta: common::TargetMeta {
                                    source_ip: Some(src.0),
                                    source_port: Some(src.1),
                                    user: user.clone(),
                                    auth_user: user.clone(),
                                    protocol: (dst_owned.port == 53).then(|| "dns".to_string()),
                                    ..Default::default()
                                },
                            },
                        };
                        match accepted {
                            Some((leaf, matched_rule, groups, _)) => {
                                engine
                                    .listen_packet_accepted(&target, &leaf, matched_rule, &groups)
                                    .await
                            }
                            None => engine.listen_packet(&target).await,
                        }
                    }
                },
            )
            .await
    }

    /// Batch variant of `udp_forward` for already-queued
    /// client packets of one session (inbound batch drain):
    /// session creation/timeout follow `udp_forward_inner`
    /// on the first destination, the send is one
    /// `send_batch` (sendmmsg/GSO on direct).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn udp_forward_batch(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        packets: &[(UdpAddr, Vec<u8>)],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> Result<(), CoreError> {
        self.udp_forward_batch_with_user(
            inbound, src, packets, timeout, mapping, filtering, nat_max, reply, None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn udp_forward_batch_with_user(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        packets: &[(UdpAddr, Vec<u8>)],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        user: Option<&str>,
    ) -> Result<(), CoreError> {
        let user = user.map(str::to_string);
        let Some((dst, _)) = packets.first() else {
            return Ok(());
        };
        // A route-action udp_timeout needs the per-packet
        // walk in udp_forward_inner; batch only the plain
        // path.
        let any_udp_timeout = self.options.route.rules.iter().any(|rule| {
            matches!(
                rule.action(),
                option::RuleAction::Route { options, .. }
                    | option::RuleAction::RouteOptions { options }
                    | option::RuleAction::Bypass { options, .. }
                    if options.udp_timeout.is_some()
            )
        });
        if any_udp_timeout {
            for (dst, payload) in packets {
                self.udp_forward_with_user(
                    inbound,
                    src,
                    dst,
                    payload,
                    timeout,
                    mapping,
                    filtering,
                    nat_max,
                    reply.clone(),
                    user.as_deref(),
                )
                .await?;
            }
            return Ok(());
        }
        self.urltest_touch();
        let timeout = match udp::protocol_timeout(dst.port) {
            Some(protocol) => timeout.min(protocol),
            None => timeout,
        };
        let engine = self.clone();
        let inbound_owned = inbound.to_string();
        let dst_owned = dst.clone();
        self.tunnel
            .udp_sessions
            .forward_batch(
                inbound,
                src,
                packets,
                timeout,
                mapping,
                filtering,
                nat_max,
                {
                    let reply = reply.clone();
                    move || reply.clone()
                },
                move || {
                    let engine = engine.clone();
                    let inbound_owned = inbound_owned.clone();
                    let dst_owned = dst_owned.clone();
                    let user = user.clone();
                    async move {
                        let target = Target {
                            host: dst_owned.host.clone(),
                            port: dst_owned.port,
                            network: "udp".into(),
                            inbound: inbound_owned,
                            meta: common::TargetMeta {
                                source_ip: Some(src.0),
                                source_port: Some(src.1),
                                user: user.clone(),
                                auth_user: user.clone(),
                                protocol: (dst_owned.port == 53).then(|| "dns".to_string()),
                                ..Default::default()
                            },
                        };
                        engine.listen_packet(&target).await
                    }
                },
            )
            .await
    }

    pub fn udp_session_count(&self) -> usize {
        self.tunnel.udp_sessions.count()
    }

    /// Datagram transport to a proxy server: through the detour
    /// outbound's packet connection, else a connected UDP socket
    /// to the resolved server address.
    pub(crate) fn datagram_transport<'a>(
        self: &'a Arc<Self>,
        server: &'a str,
        server_port: u16,
        detour: Option<&'a str>,
        domain_resolver: Option<&'a option::DomainResolver>,
        inbound: &'a str,
        depth: usize,
    ) -> adapter::BoxFuture<'a, Result<adapter::DatagramTransport, CoreError>> {
        let engine = self.clone();
        let server = server.to_string();
        let detour = detour.map(str::to_string);
        let domain_resolver = domain_resolver.cloned();
        let inbound = inbound.to_string();
        Box::pin(async move {
            if let Some(detour) = detour.as_deref() {
                let leaf = engine.resolve_group_network(detour, 0, "udp")?;
                let server_addr = UdpAddr::new(server.clone(), server_port);
                let conn =
                    Box::pin(engine.listen_packet_leaf(&leaf, &server_addr, &inbound, depth + 1))
                        .await
                        .map_err(|e| {
                            msg(format!("detour {leaf} -> {server}:{server_port}: {e}"))
                        })?;
                return Ok(adapter::DatagramTransport::Packet(conn, server_addr));
            }
            let resolver =
                domain_resolver
                    .as_ref()
                    .or(engine.options.route.default_domain_resolver.as_ref());
            let ips = engine
                .resolve_domain(
                    &server,
                    resolver.and_then(|r| r.server_tag()),
                    resolver.and_then(|r| r.strategy.as_deref()),
                    &inbound,
                    false,
                )
                .await?;
            let mut last_err = msg("server did not resolve");
            for ip in ips {
                let local: std::net::SocketAddr = if ip.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                match net::bind_udp(local).await {
                    Ok(socket) => match socket.connect((ip, server_port)).await {
                        Ok(()) => return Ok(adapter::DatagramTransport::Socket(Arc::new(socket))),
                        Err(e) => last_err = e.into(),
                    },
                    Err(e) => last_err = e.into(),
                }
            }
            Err(last_err)
        })
    }

    // Boxed future: the ECH query handler installed in
    // listen_packet_leaf_scoped calls back into the DNS
    // router, whose detour path re-enters listen_packet_leaf;
    // an opaque async-fn type makes Send inference cyclic
    // (same as dial_leaf).
    pub(crate) fn listen_packet_leaf<'a>(
        self: &'a Arc<Self>,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
        depth: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<PacketConn, CoreError>> + Send + 'a>,
    > {
        Box::pin(async move {
            adapter::with_exchange_dial_guard(
                &format!("listen_packet {tag}"),
                Box::pin(self.listen_packet_leaf_scoped(tag, dst, inbound, depth)),
            )
            .await?
        })
    }

    pub(crate) async fn listen_packet_leaf_scoped(
        self: &Arc<Self>,
        tag: &str,
        dst: &UdpAddr,
        inbound: &str,
        depth: usize,
    ) -> Result<PacketConn, CoreError> {
        // Query-only ECH handler, same as dial_leaf_scoped:
        // QUIC outbounds fetch the config list on this path.
        // Boxed future type spelled out: the handler calls
        // back into the DNS router (Send inference, E0283).
        let ech_query = self.ech_config_query_handler(tag);
        let dialer = self.dialer_for(tag);
        let inner: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<PacketConn, CoreError>> + Send + '_>,
        > = Box::pin(net::with_dialer_options(
            dialer,
            Box::pin(self.listen_packet_leaf_inner(tag, dst, inbound, depth)),
        ));
        if adapter::GROUP_CHAIN.try_with(|_| ()).is_ok() {
            return tls::tls::with_ech_config_query(ech_query, inner).await;
        }
        let chain = Arc::new(Mutex::new((Vec::new(), false)));
        let conn = adapter::GROUP_CHAIN
            .scope(
                chain.clone(),
                tls::tls::with_ech_config_query(ech_query, inner),
            )
            .await?;
        let groups = chain.lock().unwrap().0.clone();
        Ok(self.wrap_group_packet(conn, &groups, false))
    }
}
