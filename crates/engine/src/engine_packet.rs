// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// Both routed and preselected flows carry the same final destination.
    /// The route's addresses never replace a proxy's own server or relay.
    pub(super) async fn listen_routed_leaf(
        self: &Arc<Self>,
        leaf: &str,
        target: &Target,
    ) -> Result<PacketConn, CoreError> {
        let dst = UdpAddr::new(target.host.clone(), target.port);
        let meta = &target.meta;
        let open = |addr: UdpAddr| async move {
            let conn = net::with_udp_connect(
                meta.udp_connect,
                net::with_route_dialer_override(
                    net::RouteDialerOverride {
                        network_strategy: meta.route_network_strategy.clone(),
                        fallback_delay: meta.route_fallback_delay,
                    },
                    self.listen_packet_leaf(leaf, &addr, &target.inbound, 0),
                ),
            )
            .await?;
            Ok::<_, CoreError>(if meta.udp_connect {
                adapter::ConnectedPacket::wrap(conn, addr)
            } else {
                conn
            })
        };
        if meta.destination_ips.is_empty() {
            return open(dst).await;
        }
        let mut failures = Vec::new();
        for ip in &meta.destination_ips {
            let peer = UdpAddr::new(ip.to_string(), dst.port);
            match open(peer.clone()).await {
                Ok(conn) => {
                    return Ok(common::packet::ResolvedPacket::wrap(
                        conn,
                        dst,
                        peer,
                        meta.udp_disable_domain_unmapping,
                    ))
                }
                Err(error) => failures.push(error),
            }
        }
        Err(common::error::dial_errors(failures))
    }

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
        // Batch 2 ownership: hold the durable lease for
        // the UDP session lifetime (see dial_routed).
        let mut fakeip_hold = None;
        let mut owned;
        let target = if let Ok(ip) = target.host.parse::<IpAddr>() {
            match self.dns.dns_state.fakeip_reverse(ip) {
                Some(domain) => {
                    fakeip_hold = self.fakeip_hold(ip, &domain)?;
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
                let conn = self
                    .listen_routed_leaf(&leaf, &udp_target)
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
                let conn =
                    self.track_packet_connection(conn, &udp_target, &leaf, plan.matched_rule);
                Ok(Self::hold_packet(conn, fakeip_hold))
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
                // common/dialer/resolve.go ListenPacketWithDestination +
                // sing/common/network/multi.go ListenSerial. Keep the chosen
                // address for every send, not only for opening the relay.
                let candidates = if let Some(resolver) = domain_resolver
                    .as_ref()
                    .filter(|r| r.explicit_for_detour() && !common::is_ip(&server))
                {
                    engine
                        .dns
                        .resolve_detour_server(&server, resolver, &inbound)
                        .await?
                        .into_iter()
                        .map(|ip| ip.to_string())
                        .collect()
                } else {
                    vec![server]
                };
                let mut errors = Vec::new();
                for host in candidates {
                    let leaf = engine.resolve_group_network(detour, 0, "udp")?;
                    let addr = UdpAddr::new(host, server_port);
                    // The relay is a separate destination. Neither the final
                    // route's IP list nor a connected UDP association belongs here.
                    match net::with_route_destination_ips(
                        Vec::new(),
                        net::with_udp_connect(
                            false,
                            engine.listen_packet_leaf(&leaf, &addr, &inbound, depth + 1),
                        ),
                    )
                    .await
                    {
                        Ok(conn) => return Ok(adapter::DatagramTransport::Packet(conn, addr)),
                        Err(error) => errors.push(msg(format!(
                            "detour {leaf} -> {}:{server_port}: {error}",
                            addr.host
                        ))),
                    }
                }
                return Err(common::error::dial_errors(errors));
            }
            let ips = engine
                .resolve_dial_host(&server, domain_resolver.as_ref(), &inbound, false)
                .await?;
            let mut errors = Vec::new();
            for ip in ips {
                let local: std::net::SocketAddr = if ip.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                match net::bind_udp(local).await {
                    Ok(socket) => match socket.connect((ip, server_port)).await {
                        Ok(()) => return Ok(adapter::DatagramTransport::Socket(Arc::new(socket))),
                        Err(e) => errors.push(e.into()),
                    },
                    Err(e) => errors.push(e.into()),
                }
            }
            Err(common::error::dial_errors(errors))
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
        let engine = self.clone();
        let (tag, dst, inbound) = (tag.to_owned(), dst.clone(), inbound.to_owned());
        super::engine_dial_leaf::chain_hop(tag.clone(), "udp", async move {
            engine
                .listen_packet_leaf_scoped(&tag, &dst, &inbound, depth)
                .await
        })
    }

    pub(crate) async fn listen_packet_leaf_scoped(
        self: &Arc<Self>,
        tag: &str,
        dst: &UdpAddr,
        inbound: &str,
        depth: usize,
    ) -> Result<PacketConn, CoreError> {
        self.group.wait_network().await?;
        // A6 Touch, same as dial_leaf_scoped.
        self.urltest_touch_groups(&adapter::group_chain_snapshot());
        // Query-only ECH handler, same as dial_leaf_scoped:
        // QUIC outbounds fetch the config list on this path.
        // Boxed future type spelled out: the handler calls
        // back into the DNS router (Send inference, E0283).
        let ech_query = self.ech_config_query_handler(tag);
        let dialer = self.dialer_for(tag);
        let inner: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<PacketConn, CoreError>> + Send + '_>,
        > = Box::pin(net::socket::with_interface_history(
            self.interface_history(tag, &dialer),
            net::with_dialer_options(
                dialer,
                Box::pin(self.listen_packet_leaf_inner(tag, dst, inbound, depth)),
            ),
        ));
        if adapter::GROUP_CHAIN.try_with(|_| ()).is_ok() {
            let result = tls::tls::with_ech_config_query(ech_query, inner).await;
            if let Err(error) = &result {
                let chain = adapter::group_chain_snapshot();
                self.urltest_dial_failed(&chain, tag, error);
            }
            return result;
        }
        let chain = Arc::new(Mutex::new((Vec::new(), false)));
        let result = adapter::GROUP_CHAIN
            .scope(
                chain.clone(),
                tls::tls::with_ech_config_query(ech_query, inner),
            )
            .await;
        let groups = chain.lock().unwrap().0.clone();
        match result {
            Ok(conn) => Ok(self.wrap_group_packet(conn, &groups, false)),
            Err(error) => {
                self.urltest_dial_failed(&groups, tag, &error);
                Err(error)
            }
        }
    }
}
