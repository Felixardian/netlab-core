// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl adapter::ProviderMembers for Engine {
    fn group_members(&self, group: &str) -> Vec<String> {
        Engine::group_members(self, group)
    }
}

impl DialContext for Engine {
    fn forwarded_policy(&self) -> common::XForwardedForOptions {
        self.options.experimental.x_forwarded_for.clone()
    }

    fn inbound_replay(&self) -> Option<&adapter::InboundReplay> {
        Some(&self.proto_cache.inbound_replay)
    }
    fn default_domain_resolver(&self) -> Option<common::DomainResolver> {
        self.options.route.default_domain_resolver.clone()
    }
    fn http_client_by_tag(&self, tag: &str) -> Option<adapter::ResolvedHttpClient> {
        self.options
            .http_clients
            .iter()
            .find(|c| c.tag == tag)
            .map(|c| adapter::ResolvedHttpClient {
                tag: c.tag.clone(),
                engine: c.engine.clone(),
                version: c.version,
                disable_version_fallback: c.disable_version_fallback,
                headers: c.headers.clone(),
                tls: c.tls.clone(),
                detour: c.detour.clone(),
                domain_resolver: c.domain_resolver.clone(),
                dialer: c.dialer.clone(),
            })
    }
    fn validate_http_client(&self, client: &adapter::ResolvedHttpClient) -> Result<(), CoreError> {
        let options = &self.options;
        if let Some(detour) = &client.detour {
            let provider_node = detour.split_once('/').is_some_and(|(provider, node)| {
                !node.is_empty() && options.providers.iter().any(|p| p.tag == provider)
            });
            let known = options.outbounds.iter().any(|o| &o.tag == detour)
                || options.endpoints.iter().any(|e| &e.tag == detour)
                || provider_node
                || (detour == "Compatible" && !options.providers.is_empty())
                || (detour == "direct" && options.outbounds.is_empty());
            if !known {
                return Err(common::msg(format!(
                    "http_client detour references unknown outbound: {detour}"
                )));
            }
        }
        if let Some(tag) = client.domain_resolver.as_ref().and_then(|r| r.server_tag()) {
            if !options.dns.servers.iter().any(|s| s.tag == tag) {
                return Err(common::msg(format!(
                    "http_client domain_resolver references unknown dns server: {tag}"
                )));
            }
        }
        Ok(())
    }
    fn detour_is_empty_direct(&self, tag: &str) -> bool {
        self.options
            .outbounds
            .iter()
            .find(|o| o.tag == tag)
            .is_some_and(|outbound| {
                matches!(
                    &outbound.kind,
                    option::OutboundKind::Direct {
                        detour: inner,
                        domain_resolver,
                        ..
                    } if inner.is_none()
                        && domain_resolver
                            .as_ref()
                            .is_none_or(|r| r.server.is_none() && r.strategy.is_none())
                        && outbound.dialer.is_empty()
                        && outbound.network.is_empty()
                )
            })
    }
    fn engine_scope(&self) -> Option<runtime::EngineScope> {
        Some(self.scope.clone())
    }
    fn mux_inbound_options(&self, tag: &str) -> Option<(bool, Option<(i64, i64)>)> {
        self.options
            .inbounds
            .iter()
            .find(|i| i.tag == tag)
            .and_then(|i| {
                let mux = match &i.kind {
                    option::InboundKind::Shadowsocks { multiplex, .. }
                    | option::InboundKind::Vless { multiplex, .. }
                    | option::InboundKind::Vmess { multiplex, .. }
                    | option::InboundKind::Trojan { multiplex, .. } => multiplex,
                    _ => return None,
                };
                mux.enabled.then_some((
                    mux.padding,
                    mux.brutal_enabled
                        .then_some((mux.brutal_up_mbps, mux.brutal_down_mbps)),
                ))
            })
    }
    fn log(&self, level: common::LogLevel, message: String) {
        Engine::log(self, level, message);
    }
    fn log_tagged(&self, level: common::LogLevel, tag: &str, message: String) {
        Engine::log_tagged(self, level, tag, message);
    }
    fn log_enabled(&self, level: common::LogLevel) -> bool {
        Engine::log_enabled(self, level)
    }
    fn logger(&self) -> Option<std::sync::Arc<common::Logger>> {
        Some(self.logger.clone())
    }
    fn resolve_server<'a>(
        &'a self,
        host: &'a str,
        resolver: Option<&'a common::DomainResolver>,
        inbound: &'a str,
    ) -> adapter::BoxFuture<'a, Result<Vec<std::net::IpAddr>, CoreError>> {
        self.scoped_box(async move {
            self.arc_self()?
                .resolve_dial_host(host, resolver, inbound, true)
                .await
        })
    }
    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> adapter::BoxFuture<'a, Result<Vec<std::net::IpAddr>, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine
                .resolve_domain(host, server, strategy, inbound, tcp)
                .await
        })
    }
    fn apply_route_resolve<'a>(
        &'a self,
        target: &'a mut Target,
        request: &'a adapter::ResolveRequest,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.scoped_box(async move { self.arc_self()?.apply_resolve(target, request).await })
    }
    fn dial<'a>(
        &'a self,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine.dial(target).await
        })
    }
    fn dial_planned<'a>(
        &'a self,
        target: &'a Target,
        plan: adapter::RoutePlan,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine.dial_entry(target, Some(plan)).await
        })
    }
    fn check_detour(&self, tag: &str) -> Result<(), CoreError> {
        self.check_named_detour(tag)
    }
    fn listen_packet_detour<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
    ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        self.scoped_box(async move {
            self.check_named_detour(tag)?;
            let engine = self.arc_self()?;
            let peer = Target {
                host: dst.host.clone(),
                port: dst.port,
                network: "udp".into(),
                inbound: inbound.into(),
                meta: Default::default(),
            };
            // Resolve on every packet association, inside GROUP_CHAIN.
            net::with_route_destination_ips(
                Vec::new(),
                net::with_udp_connect(false, engine.listen_packet_via(tag, &peer)),
            )
            .await
        })
    }
    fn dial_detour<'a>(
        &'a self,
        detour: Option<&'a str>,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            match detour {
                Some(detour) => {
                    engine.check_named_detour(detour)?;
                    if adapter::GROUP_CHAIN.try_with(|_| ()).is_ok() {
                        let leaf = engine.resolve_group(detour, 0)?;
                        return engine.dial_leaf(&leaf, target, 0).await;
                    }
                    let chain = Arc::new(Mutex::new((Vec::new(), false)));
                    let engine2 = engine.clone();
                    let detour = detour.to_string();
                    let target = target.clone();
                    let stream = adapter::GROUP_CHAIN
                        .scope(chain.clone(), async move {
                            let leaf = engine2.resolve_group(&detour, 0)?;
                            engine2.dial_leaf(&leaf, &target, 0).await
                        })
                        .await?;
                    let groups = chain.lock().unwrap().0.clone();
                    Ok(engine.wrap_group_stream(stream, &groups, false))
                }
                None => {
                    // Direct dial (official net.Dialer without detour).
                    let resolver = engine.options.route.default_domain_resolver.as_ref();
                    let ips = engine
                        .resolve_domain(
                            &target.host,
                            resolver.and_then(|r| r.server_tag()),
                            resolver.and_then(|r| r.strategy.as_deref()),
                            &target.inbound,
                            true,
                        )
                        .await?;
                    let addrs: Vec<std::net::SocketAddr> = ips
                        .iter()
                        .map(|ip| std::net::SocketAddr::new(*ip, target.port))
                        .collect();
                    // connect_tcp_any, not TcpStream::connect:
                    // egress protection (Android
                    // VpnService.protect) must run before each
                    // SYN, else it loops into the tun; addresses
                    // race staggered instead of serial 5s waits.
                    match net::connect_tcp_any(&addrs).await {
                        Ok(stream) => {
                            let _ = stream.set_nodelay(true);
                            Ok(Box::pin(stream) as BoxStream)
                        }
                        Err(e) => Err(msg(format!("dial {}:{}: {e}", target.host, target.port))),
                    }
                }
            }
        })
    }
    fn icmp_echo<'a>(
        &'a self,
        inbound: &'a str,
        src: std::net::IpAddr,
        dst: std::net::IpAddr,
        identifier: u16,
        sequence: u16,
        payload: &'a [u8],
    ) -> adapter::BoxFuture<'a, Result<Option<Vec<u8>>, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            adapter::TunnelDataPlane::icmp_echo(
                &*engine.tunnel,
                inbound,
                src,
                dst,
                identifier,
                sequence,
                payload,
            )
            .await
        })
    }
    fn judge_flow<'a>(
        &'a self,
        request: &'a adapter::FlowJudgeRequest,
    ) -> adapter::BoxFuture<'a, Result<adapter::FlowVerdict, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            adapter::TunnelDataPlane::judge_flow(&*engine.tunnel, request).await
        })
    }
    fn dial_accepted<'a>(
        &'a self,
        target: &'a Target,
        leaf: Option<&'a str>,
        matched_rule: Option<usize>,
        groups: &'a [String],
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            adapter::TunnelDataPlane::dial_accepted(
                &*engine.tunnel,
                target,
                leaf,
                matched_rule,
                groups,
            )
            .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_accepted<'a>(
        &'a self,
        inbound: &'a str,
        src: (std::net::IpAddr, u16),
        dst: &'a UdpAddr,
        payload: &'a [u8],
        route_timeout: Option<std::time::Duration>,
        tun_timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        leaf: Option<&'a str>,
        matched_rule: Option<usize>,
        groups: &'a [String],
        target: Option<&'a Target>,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            adapter::TunnelDataPlane::udp_forward_accepted(
                &*engine.tunnel,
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
                leaf,
                matched_rule,
                groups,
                target,
            )
            .await
        })
    }
    fn route(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        Engine::route(self, target)
    }
    fn route_plan(
        &self,
        target: &Target,
        from_index: usize,
        allow_sniff: bool,
    ) -> Result<adapter::RoutePlan, CoreError> {
        // Preserve group selection and interrupt tracking across inbound
        // sniff/resolve and the final dial without selecting a second leaf.
        if adapter::GROUP_CHAIN.try_with(|_| ()).is_ok() {
            return Engine::route_plan(self, target, from_index, allow_sniff);
        }
        let chain = Arc::new(std::sync::Mutex::new((Vec::new(), true)));
        let mut plan = adapter::GROUP_CHAIN.sync_scope(chain.clone(), || {
            Engine::route_plan(self, target, from_index, allow_sniff)
        })?;
        plan.groups = std::mem::take(&mut chain.lock().unwrap().0);
        Ok(plan)
    }
    fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError> {
        Engine::resolve_group_network(self, tag, depth, network)
    }
    fn listen_packet_leaf<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
        depth: usize,
    ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine.listen_packet_leaf(tag, dst, inbound, depth).await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward<'a>(
        &'a self,
        inbound: &'a str,
        src: (std::net::IpAddr, u16),
        dst: &'a UdpAddr,
        payload: &'a [u8],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            adapter::TunnelDataPlane::udp_forward(
                &*engine.tunnel,
                inbound,
                src,
                dst,
                payload,
                timeout,
                mapping,
                filtering,
                nat_max,
                reply,
            )
            .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_batch<'a>(
        &'a self,
        inbound: &'a str,
        src: (std::net::IpAddr, u16),
        packets: &'a [(UdpAddr, Vec<u8>)],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            adapter::TunnelDataPlane::udp_forward_batch(
                &*engine.tunnel,
                inbound,
                src,
                packets,
                timeout,
                mapping,
                filtering,
                nat_max,
                reply,
            )
            .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_with_user<'a>(
        &'a self,
        inbound: &'a str,
        src: (std::net::IpAddr, u16),
        dst: &'a UdpAddr,
        payload: &'a [u8],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        user: Option<&'a str>,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            adapter::TunnelDataPlane::udp_forward_with_user(
                &*engine.tunnel,
                inbound,
                src,
                dst,
                payload,
                timeout,
                mapping,
                filtering,
                nat_max,
                reply,
                user,
            )
            .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_batch_with_user<'a>(
        &'a self,
        inbound: &'a str,
        src: (std::net::IpAddr, u16),
        packets: &'a [(UdpAddr, Vec<u8>)],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        user: Option<&'a str>,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            adapter::TunnelDataPlane::udp_forward_batch_with_user(
                &*engine.tunnel,
                inbound,
                src,
                packets,
                timeout,
                mapping,
                filtering,
                nat_max,
                reply,
                user,
            )
            .await
        })
    }
    fn dns_exchange_raw<'a>(
        &'a self,
        query: &'a [u8],
        inbound: &'a str,
    ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            let query = dns::Message::decode(query)?;
            let resp = engine.dns_exchange(&query, inbound).await?;
            Ok(resp.encode())
        })
    }
    fn dns_exchange_for_flow<'a>(
        &'a self,
        query: &'a [u8],
        flow: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            let query = dns::Message::decode(query)?;
            let ctx = common::QueryCtx::for_flow(flow);
            let response = engine.dns_exchange_ctx(&query, &ctx).await?;
            if flow.network == "udp" {
                response.encode_udp_response(&query)
            } else {
                response.try_encode()
            }
        })
    }
    fn dns_hijack_timeout(&self) -> std::time::Duration {
        match self.arc_self() {
            Ok(engine) => engine.dns_hijack_timeout(),
            Err(_) => std::time::Duration::from_secs(35),
        }
    }
    fn reverse_domain(&self, ip: std::net::IpAddr) -> Option<String> {
        if !self.options.dns.reverse_mapping {
            return None;
        }
        self.dns.dns_state.reverse_lookup(ip)
    }
    fn handle_hijack_dns<'a>(
        &'a self,
        stream: BoxStream,
        inbound: &'a str,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let flow = Target {
                host: String::new(),
                port: 0,
                inbound: inbound.to_owned(),
                network: "tcp".into(),
                meta: Default::default(),
            };
            self.handle_hijack_dns_for_flow(stream, &flow).await
        })
    }
    fn handle_hijack_dns_for_flow<'a>(
        &'a self,
        mut stream: BoxStream,
        flow: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.scoped_box(async move {
            let inbound = &flow.inbound;
            let ctx = common::QueryCtx::for_flow(flow);
            // hijack-dns over TCP: length-framed DNS queries into
            // the DNS router (route/route.go HijackDNS).
            let engine = self.arc_self()?;
            loop {
                let mut len = [0u8; 2];
                if stream.read_exact(&mut len).await.is_err() {
                    return Ok(());
                }
                let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                stream.read_exact(&mut buf).await?;
                let mut query = dns::Message::decode(&buf)?;
                // protocol/dns/handle.go (official d649db1):
                // strip EDNS0 TCP keepalive before the router
                // so it cannot bypass the DNS cache, and
                // answer with keepalive = DNSTimeout (10s).
                let tcp_keepalive = dns::strip_tcp_keepalive(&mut query);
                let payload = match engine.dns_exchange_ctx(&query, &ctx).await {
                    Ok(mut resp) => {
                        if tcp_keepalive {
                            dns::set_tcp_keepalive(&mut resp, std::time::Duration::from_secs(10));
                        }
                        resp.encode()
                    }
                    Err(error) => {
                        adapter::record_dns_hijack_failed();
                        engine.log(
                            common::LogLevel::Warn,
                            format!("dns hijack exchange failed in {inbound}: {error}"),
                        );
                        // protocol/dns/handle.go closes the TCP stream
                        // on an exchange error (including reject/drop).
                        // A wire SERVFAIL is an Ok response, sent above.
                        return Err(error);
                    }
                };
                stream
                    .write_all(&(payload.len() as u16).to_be_bytes())
                    .await?;
                stream.write_all(&payload).await?;
            }
        })
    }
}
