// Phase 3c assembly:
// the dns domain lives in crates/dns; the engine is the
// composition root. It injects the DNS options, TUN
// interface names and rule UUID/disabled state at
// construction, then itself as the adapter::DnsContext
// (dial/detour/resolve/log/cache narrow contract) plus the
// route conditions matcher. The wrappers keep the existing
// engine-internal call signatures unchanged; all DNS
// query/cache/rule/FakeIP/Hijack semantics live in the
// crate.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// The assembled DNS router (Phase 3c domain handle).
    pub fn dns_router(&self) -> &Arc<dns::DnsRouter> {
        &self.dns
    }

    /// The engine's parsed options (immutable after
    /// construction).
    pub fn options(&self) -> &Options {
        &self.options
    }

    pub async fn dns_exchange(
        self: &Arc<Self>,
        query: &dns::Message,
        inbound: &str,
    ) -> Result<dns::Message, CoreError> {
        self.dns.dns_exchange(query, inbound).await
    }

    pub async fn dns_exchange_ctx(
        self: &Arc<Self>,
        query: &dns::Message,
        ctx: &dns::QueryCtx<'_>,
    ) -> Result<dns::Message, CoreError> {
        self.dns.dns_exchange_ctx(query, ctx).await
    }

    pub async fn resolve_domain(
        self: &Arc<Self>,
        domain: &str,
        server: Option<&str>,
        strategy: Option<&str>,
        inbound: &str,
        skip_fakeip: bool,
    ) -> Result<Vec<IpAddr>, CoreError> {
        self.dns
            .resolve_domain(domain, server, strategy, inbound, skip_fakeip)
            .await
    }

    /// A dialer's explicit resolver wins. Otherwise inherit the route
    /// default as a whole, including its deadline, before applying a legacy
    /// strategy. A plain detour without a resolver skips this lookup.
    pub(super) async fn resolve_dial_host(
        self: &Arc<Self>,
        host: &str,
        resolver: Option<&common::DomainResolver>,
        inbound: &str,
        skip_fakeip: bool,
    ) -> Result<Vec<IpAddr>, CoreError> {
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        let selected = resolver.filter(|r| r.explicit_for_detour()).or(self
            .options
            .route
            .default_domain_resolver
            .as_ref());
        let strategy = resolver.and_then(|r| r.strategy.as_deref());
        if let Some(mut effective) = selected.cloned() {
            if effective.strategy.is_none() {
                effective.strategy = strategy.map(str::to_owned);
            }
            if effective.server_tag().is_some() {
                return self
                    .dns
                    .resolve_dialer_server(host, &effective, inbound, skip_fakeip)
                    .await;
            }
            return self
                .resolve_domain(
                    host,
                    None,
                    effective.strategy.as_deref(),
                    inbound,
                    skip_fakeip,
                )
                .await;
        }
        self.resolve_domain(host, None, strategy, inbound, skip_fakeip)
            .await
    }

    pub(crate) async fn resolve_domain_with_options(
        self: &Arc<Self>,
        domain: &str,
        server: Option<&str>,
        strategy: Option<&str>,
        inbound: &str,
        skip_fakeip: bool,
        options: &dns::ResolveQueryOptions,
    ) -> Result<Vec<IpAddr>, CoreError> {
        self.dns
            .resolve_domain_with_options(domain, server, strategy, inbound, skip_fakeip, options)
            .await
    }

    pub async fn exchange_via(
        self: &Arc<Self>,
        query: &dns::Message,
        tag: &str,
        ctx: &dns::QueryCtx<'_>,
    ) -> Result<dns::Message, CoreError> {
        self.dns.exchange_via(query, tag, ctx).await
    }

    pub fn validate_dns_startup(&self) -> Result<(), CoreError> {
        self.dns.validate_dns_startup()?;
        self.validate_dialer_resolvers()
    }

    /// common/dialer/dialer.go NewDNSQueryOptions: a direct dialer
    /// resolves request names, proxy dialers resolve their server host.
    fn validate_dialer_resolvers(&self) -> Result<(), CoreError> {
        use common::OutboundKind::*;
        if self.options.dns.servers.len() < 2
            || self
                .options
                .route
                .default_domain_resolver
                .as_ref()
                .and_then(|r| r.server_tag())
                .is_some()
            || std::env::var("ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER")
                .is_ok_and(|value| value == "true")
        {
            return Ok(());
        }
        let missing = |tag: &str| {
            msg(format!(
                "outbound[{tag}]: missing route.default_domain_resolver or domain_resolver with multiple DNS servers"
            ))
        };
        if self.options.outbounds.is_empty() {
            return Err(missing("direct"));
        }
        for outbound in &self.options.outbounds {
            let resolver = match &outbound.kind {
                Direct {
                    domain_resolver,
                    detour: None,
                    ..
                } => domain_resolver,
                Socks {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | Shadowsocks {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | Vless {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | Vmess {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | Trojan {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | AnyTls {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | ShadowTls {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | Hysteria2 {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | Tuic {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | Ssh {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | Http {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                }
                | Naive {
                    server,
                    domain_resolver,
                    ..
                }
                | Hysteria {
                    server,
                    domain_resolver,
                    detour: None,
                    ..
                } if server.parse::<std::net::IpAddr>().is_err() => domain_resolver,
                _ => continue,
            };
            if resolver.as_ref().and_then(|r| r.server_tag()).is_none() {
                return Err(missing(&outbound.tag));
            }
        }
        Ok(())
    }

    pub fn finalize_dns_legacy_mode(&self) -> Result<(), CoreError> {
        self.dns.finalize_dns_legacy_mode()
    }

    pub fn legacy_dns_mode(&self) -> bool {
        self.dns.legacy_dns_mode()
    }

    pub(crate) fn validate_rule_set_metadata_update(
        &self,
        tag: &str,
        metadata: adapter::RuleSetMetadata,
    ) -> Result<(), CoreError> {
        self.dns.validate_rule_set_metadata_update(tag, metadata)
    }

    pub(crate) fn is_fakeip_ip(&self, ip: IpAddr) -> bool {
        self.dns.is_fakeip_ip(ip)
    }

    pub fn dns_preferred_by(&self, domain: &str) -> Vec<String> {
        self.dns.dns_preferred_by(domain)
    }

    pub fn dns_hijack_timeout(&self) -> std::time::Duration {
        self.dns.dns_hijack_timeout()
    }

    pub fn dns_timeout(&self) -> std::time::Duration {
        self.dns.dns_timeout()
    }

    pub(crate) fn ech_config_query_handler(
        self: &Arc<Self>,
        tag: &str,
    ) -> tls::tls::EchConfigQuery {
        self.dns.ech_config_query_handler(tag)
    }

    pub fn local_server_addresses(&self, prefer_go: bool) -> Vec<IpAddr> {
        self.dns.local_server_addresses(prefer_go)
    }

    pub fn local_search_domains(&self, prefer_go: bool) -> Vec<String> {
        self.dns.local_search_domains(prefer_go)
    }
}

/// Tailscale endpoint node adapted to the dns contract:
/// status snapshots convert to adapter::TailscaleDnsStatus,
/// MagicDNS exchange and packet listen pass through.
struct TailscaleDnsNodeAdapter(Arc<endpoint::tailscale::TailscaleEndpoint>);

impl TailscaleDnsNodeAdapter {
    fn convert(status: endpoint::tailscale::TailscaleStatus) -> adapter::TailscaleDnsStatus {
        adapter::TailscaleDnsStatus {
            dns_name: status.dns_name,
            magic_dns_suffix: status.magic_dns_suffix,
            dns_resolvers: status.dns_resolvers,
            search_domains: status.search_domains,
            dns_routes: status.dns_routes,
            dns_hosts: status.dns_hosts,
            dns_bootstrap: status.dns_bootstrap,
        }
    }
}

impl adapter::TailscaleDnsNode for TailscaleDnsNodeAdapter {
    fn dial_tcp(
        &self,
        dst: std::net::SocketAddr,
    ) -> adapter::BoxFuture<'_, Result<BoxStream, CoreError>> {
        Box::pin(self.0.dial_dns_resolver(dst))
    }
    fn status<'a>(
        &'a self,
    ) -> adapter::BoxFuture<'a, Result<adapter::TailscaleDnsStatus, CoreError>> {
        Box::pin(async move { self.0.status().await.map(Self::convert) })
    }

    fn cached_status(&self) -> adapter::TailscaleDnsStatus {
        Self::convert(self.0.cached_status())
    }

    fn dns_exchange<'a>(
        &'a self,
        query: &'a [u8],
        timeout: std::time::Duration,
    ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        Box::pin(async move { self.0.dns_exchange(query, timeout).await })
    }

    fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move { self.0.listen_packet().await })
    }
}

impl adapter::DnsContext for Engine {
    fn scope(&self) -> runtime::EngineScope {
        self.scope.clone()
    }

    fn log_tagged(&self, level: common::LogLevel, tag: &str, message: String) {
        Engine::log_tagged(self, level, tag, message);
    }

    fn log_enabled(&self, level: common::LogLevel) -> bool {
        Engine::log_enabled(self, level)
    }

    fn dns_server_log_tag(&self, tag: &str) -> String {
        Engine::dns_server_log_tag(self, tag)
    }

    fn resolve_group(&self, tag: &str) -> Result<String, CoreError> {
        Engine::resolve_group(self, tag, 0)
    }

    fn resolve_group_network(&self, tag: &str, network: &str) -> Result<String, CoreError> {
        Engine::resolve_group_network(self, tag, 0, network)
    }

    fn dial_leaf<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine.dial_leaf(tag, target, 0).await
        })
    }

    fn listen_packet_leaf<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
    ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine.listen_packet_leaf(tag, dst, inbound, 0).await
        })
    }

    fn endpoint_node<'a>(
        &'a self,
        tag: &'a str,
    ) -> adapter::BoxFuture<'a, Result<Arc<dyn adapter::Endpoint>, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine.endpoint_node(tag).await
        })
    }

    fn tailscale_preferred(&self, tag: &str, domain: &str, search: bool) -> bool {
        let node = self
            .proto_cache
            .tailscale_nodes
            .lock()
            .unwrap()
            .get(tag)
            .cloned();
        node.is_some_and(|node| node.prefers_name(domain, search))
    }

    fn tailscale_node<'a>(
        &'a self,
        tag: &'a str,
    ) -> adapter::BoxFuture<'a, Result<Arc<dyn adapter::TailscaleDnsNode>, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            let node = engine.tailscale_node(tag).await?;
            Ok(Arc::new(TailscaleDnsNodeAdapter(node)) as Arc<dyn adapter::TailscaleDnsNode>)
        })
    }

    fn endpoint_is_client_type(&self, tag: &str, type_name: &str) -> Result<bool, CoreError> {
        let configured = self
            .endpoint_clone(tag)
            .ok_or_else(|| msg(format!("endpoint not found: {tag}")))?;
        Ok(match type_name {
            "ikev2" => matches!(configured.kind, option::EndpointKind::IkeV2Client(_)),
            "openconnect" => matches!(configured.kind, option::EndpointKind::OpenConnect(_)),
            "openvpn" => matches!(configured.kind, option::EndpointKind::OpenVpnClient(_)),
            "sstp" => matches!(configured.kind, option::EndpointKind::SstpClient(_)),
            _ => false,
        })
    }

    fn resolved_service_exists(&self, tag: &str) -> bool {
        self.options
            .services
            .iter()
            .any(|s| s.tag == tag && s.service_type == "resolved")
    }

    fn rule_set_metadata(&self, tag: &str) -> Option<adapter::RuleSetMetadata> {
        Engine::rule_set_metadata(self, tag)
    }

    fn with_host_environment(&self, target: &Target) -> Target {
        Engine::with_host_environment(self, target)
    }

    fn host_wifi(&self) -> (Option<String>, Option<String>) {
        let env = self.route.host_environment();
        (env.wifi_ssid.clone(), env.wifi_bssid.clone())
    }

    fn default_domain_resolver(&self) -> Option<common::DomainResolver> {
        self.options.route.default_domain_resolver.clone()
    }

    fn domain_resolver_for(&self, tag: &str) -> Option<common::DomainResolver> {
        let mut outbound = self
            .options
            .outbounds
            .iter()
            .find(|o| o.tag == tag)
            .cloned()
            .or_else(|| {
                self.dynamic_nodes
                    .outbounds
                    .lock()
                    .unwrap()
                    .get(tag)
                    .cloned()
            })?;
        option::outbound_domain_resolver_mut(&mut outbound.kind).and_then(|slot| slot.clone())
    }

    fn outbound_is_direct(&self, tag: &str) -> bool {
        matches!(self.kind_clone(tag), Some(OutboundKind::Direct { .. }))
    }

    fn reject_effective_method(
        &self,
        kind: &'static str,
        rule_index: usize,
        method: common::RejectMethod,
        no_drop: bool,
    ) -> common::RejectMethod {
        Engine::reject_effective_method(self, kind, rule_index, method, no_drop)
    }

    fn cache_rdrc_rejected(&self, tag: &str, qname: &str, qtype: u16) -> bool {
        match self.cache_file() {
            Some(cache_file) if cache_file.store_rdrc => cache_file.load_rdrc(tag, qname, qtype),
            _ => false,
        }
    }

    fn cache_store_rdrc(&self, tag: &str, qname: &str, qtype: u16) {
        if let Some(cache_file) = self.cache_file() {
            if cache_file.store_rdrc {
                cache_file.store_rdrc(tag, qname, qtype);
            }
        }
    }

    fn cache_store_dns_entry(
        &self,
        transport: &str,
        qname: &str,
        qtype: u16,
        expire_unix: u64,
        raw_message: &dyn Fn() -> Vec<u8>,
    ) {
        if let Some(cache_file) = self.cache_file() {
            if cache_file.store_dns {
                cache_file.store_dns_entry(transport, qname, qtype, expire_unix, &raw_message());
            }
        }
    }

    fn cache_load_dns_entry(
        &self,
        transport: &str,
        qname: &str,
        qtype: u16,
    ) -> Option<(Vec<u8>, u64)> {
        match self.cache_file() {
            Some(cache_file) if cache_file.store_dns => {
                cache_file.load_dns_entry(transport, qname, qtype)
            }
            _ => None,
        }
    }

    fn cache_delete_dns_entry(
        &self,
        transport: &str,
        qname: &str,
        qtype: u16,
        expire: u64,
        wire: &[u8],
    ) {
        if let Some(cache) = self.cache_file().filter(|cache| cache.store_dns) {
            cache.delete_dns_entry(transport, qname, qtype, expire, wire);
        }
    }

    fn cache_fakeip_mapping_epoch(&self) -> Option<u64> {
        self.cache_file()
            .filter(|cache| cache.store_fakeip)
            .map(|cache| cache.fakeip_mapping_epoch())
    }

    fn cache_lease_fakeip<'a>(
        &'a self,
        domain: &'a str,
        qtype: u16,
        base: u128,
        prefix: u32,
        bits: u32,
    ) -> adapter::BoxFuture<'a, Option<Result<IpAddr, CoreError>>> {
        let cache_file = self.cache_file().filter(|cache| cache.store_fakeip);
        // Batch 3 recovery barrier: store_fakeip is
        // configured but the cache_file has not started /
        // recovery has not completed (or the reused
        // in-process cache has store_fakeip off). The
        // query must SERVFAIL, never allocate an
        // ephemeral address the durable store does not
        // know about.
        let barrier_closed = cache_file.is_none() && self.fakeip_store_configured();
        let domain = domain.to_string();
        Box::pin(async move {
            if barrier_closed {
                return Some(Err(msg(
                    "fakeip recovery barrier: cache_file store_fakeip configured but startup recovery has not completed; refusing allocation",
                )));
            }
            let cache_file = cache_file?;
            Some(
                cache_file
                    .lease_fakeip(&domain, qtype, base, prefix, bits)
                    .await,
            )
        })
    }
}

/// Durable FakeIP lease ownership (batch 2): a stream /
/// packet conn carrying the lease hold for its session
/// lifetime, so the address is never recycled under an
/// active connection.
struct FakeIpHoldStream {
    inner: BoxStream,
    _hold: adapter::FakeIpHold,
}

impl tokio::io::AsyncRead for FakeIpHoldStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for FakeIpHoldStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.inner.as_mut().poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

struct FakeIpHoldPacket {
    inner: PacketConn,
    _hold: adapter::FakeIpHold,
}

impl adapter::PacketConnection for FakeIpHoldPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_to(payload, dst)
    }

    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.recv_from()
    }

    fn send_batch<'a>(
        &'a self,
        packets: &'a [(UdpAddr, Vec<u8>)],
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_batch(packets)
    }

    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.try_recv_from()
    }

    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> adapter::BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        self.inner.recv_batch(max)
    }
}

impl Engine {
    /// Whether config asks for durable fakeip storage
    /// (experimental.cache_file enabled + store_fakeip),
    /// regardless of whether start_cache_file has run.
    fn fakeip_store_configured(&self) -> bool {
        self.options
            .experimental
            .cache_file
            .as_ref()
            .is_some_and(|options| options.enabled && options.store_fakeip)
    }

    /// Acquire the durable-lease hold for a reverse-
    /// mapped fake address (batch 2 ownership). `Ok(None)`
    /// when no durable store is configured; `Err` when
    /// the persisted mapping changed under the lookup.
    pub(crate) fn fakeip_hold(
        &self,
        ip: IpAddr,
        domain: &str,
    ) -> Result<Option<adapter::FakeIpHold>, CoreError> {
        let Some(cache_file) = self.cache_file().filter(|cache| cache.store_fakeip) else {
            // Batch 3 barrier (see cache_lease_fakeip):
            // a configured durable store that is not
            // ready must fail the connection explicitly
            // instead of dialing an unverified mapping
            // without a hold.
            if self.fakeip_store_configured() {
                return Err(msg(
                    "fakeip recovery barrier: cache_file store_fakeip configured but startup recovery has not completed",
                ));
            }
            return Ok(None);
        };
        match cache_file.hold_fakeip(ip, domain) {
            Ok(Some(hold)) => Ok(Some(Arc::new(hold) as adapter::FakeIpHold)),
            Ok(None) => Ok(None),
            Err(error) => Err(msg(error)),
        }
    }

    /// Reverse-map a fake address and hold its lease:
    /// (domain, hold) for TUN flow verdicts.
    pub(crate) fn fakeip_reverse_hold(
        &self,
        ip: IpAddr,
    ) -> Result<Option<(String, Option<adapter::FakeIpHold>)>, CoreError> {
        let Some(domain) = self.dns.dns_state.fakeip_reverse(ip) else {
            return Ok(None);
        };
        let hold = self.fakeip_hold(ip, &domain)?;
        Ok(Some((domain, hold)))
    }

    pub(crate) fn hold_stream(stream: BoxStream, hold: Option<adapter::FakeIpHold>) -> BoxStream {
        match hold {
            Some(hold) => {
                // Keep the raw-fd walk (mux brutal
                // setsockopt) working through the wrapper.
                let fd = common::box_stream_raw_fd(&stream);
                common::preserve_raw_fd(
                    Box::pin(FakeIpHoldStream {
                        inner: stream,
                        _hold: hold,
                    }),
                    fd,
                )
            }
            None => stream,
        }
    }

    pub(crate) fn hold_packet(conn: PacketConn, hold: Option<adapter::FakeIpHold>) -> PacketConn {
        match hold {
            Some(hold) => Arc::new(FakeIpHoldPacket {
                inner: conn,
                _hold: hold,
            }),
            None => conn,
        }
    }
}
