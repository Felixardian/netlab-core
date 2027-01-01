// Phase 3f assembly: the tunnel domain lives in crates/tunnel;
// the engine is the composition root. It injects the
// configuration snapshot at construction, then itself
// as the host contract — adapter::TunnelContext (route
// planning, FakeIP reverse mapping, sniffing,
// flow-tracker creation, group interrupt registration,
// routed/accepted leaf dials, endpoint
// registry/status/broker records, auto-redirect
// listeners, log/scope narrow contract) plus
// tunnel::TunnelHost (configuration-typed
// kind/dynamic clones and the concrete endpoint
// factory). The wrappers keep the existing
// engine-internal and public call signatures unchanged;
// all tunnel state, JudgeFlow/dispatch/NAT, UDP
// session, bridge/ping, endpoint lifecycle and
// connection-statistics semantics live in the crate.
// Concrete endpoints are built here through the
// endpoint crate, exactly as provider dynamic nodes
// are built behind the group factory (Phase 3d); the
// running-endpoint registry table, endpoint status
// table and auth-broker table stay engine assembly
// behind the contract, with the registry session lock
// held across construction as before.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// The assembled tunnel manager (Phase 3f domain
    /// handle).
    pub fn tunnel_manager(&self) -> &Arc<tunnel::TunnelManager> {
        &self.tunnel
    }

    pub(crate) fn arc_self(&self) -> Result<Arc<Engine>, CoreError> {
        self.weak
            .lock()
            .unwrap()
            .upgrade()
            .ok_or_else(|| msg("engine dropped"))
    }

    /// Start every tun inbound through a host platform
    /// implementation (tunnel domain orchestration; the
    /// proto thin-shell handle wraps the tunnel handle).
    pub async fn start_tun_with_platform(
        self: &Arc<Self>,
        platform: Arc<dyn adapter::TunPlatform>,
    ) -> Result<HashMap<String, tunnel::tun_shell::TunHandle>, CoreError> {
        let handles = self.tunnel.start_tun_with_platform(platform).await?;
        Ok(handles
            .into_iter()
            .map(|(tag, handle)| (tag, handle.into()))
            .collect())
    }

    /// Start one tun inbound on a host-provided packet
    /// channel.
    pub async fn start_tun(
        self: &Arc<Self>,
        tag: &str,
        channel: adapter::PacketChannel,
    ) -> Result<tunnel::tun_shell::TunHandle, CoreError> {
        Ok(self.tunnel.start_tun(tag, channel).await?.into())
    }

    pub fn tun_options(&self, tag: &str) -> Option<option::TunOptions> {
        self.tunnel.tun_options(tag)
    }

    pub fn endpoint_options(&self, tag: &str) -> Option<option::WireGuardOptions> {
        self.tunnel.endpoint_options(tag)
    }

    /// Static or provider-injected endpoint by tag.
    pub(crate) fn endpoint_clone(&self, tag: &str) -> Option<option::Endpoint> {
        self.tunnel.endpoint_clone(tag)
    }

    pub(crate) fn is_endpoint(&self, tag: &str) -> bool {
        self.tunnel.is_endpoint(tag)
    }

    /// Lazily start (once) and return the endpoint node.
    pub(crate) async fn endpoint_node(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<Arc<dyn adapter::Endpoint>, CoreError> {
        self.tunnel.endpoint_node(tag).await
    }

    /// Start every endpoint (official Start stages).
    pub async fn start_endpoints(self: &Arc<Self>) -> Result<(), CoreError> {
        self.tunnel.start_endpoints().await
    }

    /// Graceful endpoint teardown on shutdown.
    pub async fn close_endpoints(&self) {
        self.tunnel.close_endpoints().await;
        // Release both the erased registry (including derived views)
        // and the concrete transports. No reset can pick up a stopped
        // device on a later generation.
        let mut clients = self.proto_cache.wg_clients.lock().await;
        clients.clear();
        self.proto_cache.wg_nodes.lock().unwrap().clear();
        self.proto_cache.tailscale_nodes.lock().unwrap().clear();
    }

    pub(crate) fn start_bridges(&self) -> Result<(), CoreError> {
        self.tunnel.start_bridges()
    }

    pub fn shutdown_bridges(&self) {
        self.tunnel.shutdown_bridges();
    }

    /// Active connections only, like trafficcontrol.Manager.ConnectionsLen.
    /// Status polling needs no per-connection metadata or traffic snapshots.
    pub fn connection_count(&self) -> usize {
        self.tunnel.connection_count()
    }

    /// Active count and a per-engine change counter for snapshot consumers.
    pub fn connection_summary(&self) -> (usize, u64) {
        self.tunnel.connection_summary()
    }

    pub fn udp_session_count(&self) -> usize {
        self.tunnel.udp_session_count()
    }

    /// Read-only Tailscale status snapshot for the host UI
    /// (hub `service.tailscaleStatus`). One entry per
    /// configured tailscale endpoint; an endpoint whose
    /// Rust node has not been built yet reports
    /// `started: false` instead of being started by the
    /// poll. Fresh sidecar status/peers are used when the
    /// node exists, falling back to the cached status and
    /// an empty peer list (with `error`) when the sidecar
    /// call fails, so a transient failure never blanks the
    /// page. No auth key or node key material is included.
    pub async fn tailscale_status_snapshot(&self) -> serde_json::Value {
        let mut endpoints = Vec::new();
        for endpoint in self.all_endpoints() {
            if !matches!(endpoint.kind, option::EndpointKind::Tailscale(_)) {
                continue;
            }
            let tag = endpoint.tag.clone();
            let node = self
                .proto_cache
                .tailscale_nodes
                .lock()
                .unwrap()
                .get(&tag)
                .cloned();
            let Some(node) = node else {
                endpoints.push(serde_json::json!({
                    "tag": tag,
                    "started": false,
                    "state": "stopped",
                    "auth_url": "",
                    "ips": [],
                    "dns_name": "",
                    "magic_dns_suffix": "",
                    "cert_domains": [],
                    "exit_node_applied": false,
                    "health": [],
                    "self_peer": null,
                    "peers": [],
                }));
                continue;
            };
            let (status, mut error) = match node.status().await {
                Ok(status) => (status, String::new()),
                Err(err) => (node.cached_status(), err.to_string()),
            };
            let peers = match node.peers().await {
                Ok(peers) => peers,
                Err(err) => {
                    if error.is_empty() {
                        error = err.to_string();
                    }
                    endpoint::tailscale::TailscalePeers::default()
                }
            };
            let peer_json = |peer: &endpoint::tailscale::TailscalePeer| {
                serde_json::json!({
                    "stable_id": peer.stable_id,
                    "hostname": peer.hostname,
                    "dns_name": peer.dns_name,
                    "os": peer.os,
                    "user_id": peer.user_id,
                    "ips": peer.ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "online": peer.online,
                    "exit_node": peer.exit_node,
                    "exit_node_option": peer.exit_node_option,
                    "can_receive_files": peer.can_receive_files,
                    "login_name": peer.login_name,
                    "display_name": peer.display_name,
                    "profile_pic_url": peer.profile_pic_url,
                    "sharee_node": peer.sharee_node,
                    "expired": peer.expired,
                    "last_seen": peer.last_seen,
                    "key_expiry": peer.key_expiry,
                    "active": peer.active,
                    "rx_bytes": peer.rx_bytes,
                    "tx_bytes": peer.tx_bytes,
                    "tags": peer.tags,
                    "allowed_ips": peer.allowed_ips,
                    "derp_region": peer.derp_region,
                    "ssh_host_keys": peer.ssh_host_keys,
                    "peer_api_urls": peer.peer_api_urls,

                })
            };
            endpoints.push(serde_json::json!({
                "tag": tag,
                "started": true,
                "state": status.state,
                "auth_url": status.auth_url,
                "ips": status.ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "dns_name": status.dns_name,
                "magic_dns_suffix": status.magic_dns_suffix,
                "cert_domains": status.cert_domains,
                "exit_node_applied": status.exit_node_applied,
                "prefs_error": status.prefs_error,
                "health": status.health,
                "can_share_files": peers.can_share_files,
                "self_peer": peers.self_peer.as_ref().map(peer_json),
                "peers": peers.peers.iter().map(peer_json).collect::<Vec<_>>(),
                "error": error,
            }));
        }
        serde_json::json!({ "endpoints": endpoints })
    }

    /// Concrete tailscale endpoint by tag for the DNS
    /// transport and certificate provider (official
    /// endpointManager.Get + *Endpoint assertion in
    /// protocol/tailscale/{dns_transport,certificate_provider}.go).
    /// Stays engine assembly: the concrete type is an
    /// endpoint-crate type the tunnel domain must not
    /// depend on; lifecycle runs through the tunnel
    /// manager, the concrete cache is filled by the
    /// factory below.
    pub(crate) async fn tailscale_node(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<Arc<endpoint::tailscale::TailscaleEndpoint>, CoreError> {
        if tag.is_empty() {
            return Err(msg("missing tailscale endpoint tag"));
        }
        let endpoint = self
            .endpoint_clone(tag)
            .ok_or_else(|| msg(format!("endpoint not found: {tag}")))?;
        if !matches!(endpoint.kind, option::EndpointKind::Tailscale(_)) {
            return Err(msg(format!("endpoint is not Tailscale: {tag}")));
        }
        self.endpoint_node(tag).await?;
        self.proto_cache
            .tailscale_nodes
            .lock()
            .unwrap()
            .get(tag)
            .cloned()
            .ok_or_else(|| msg(format!("endpoint is not Tailscale: {tag}")))
    }

    /// Concrete WireGuard node by tag, building and caching
    /// it on first use. Derived peer endpoints and the
    /// base endpoint share one device through this cache;
    /// endpoint construction is serialized by the registry
    /// session lock, so no second device can race in.
    pub(crate) async fn wg_node(
        self: &Arc<Self>,
        tag: &str,
        endpoint: &option::Endpoint,
    ) -> Result<Arc<endpoint::wireguard::WgEndpoint>, CoreError> {
        if let Some(node) = self.proto_cache.wg_nodes.lock().unwrap().get(tag).cloned() {
            return Ok(node);
        }
        let option::EndpointKind::WireGuard(options) = &endpoint.kind else {
            return Err(msg(format!("endpoint is not WireGuard: {tag}")));
        };
        let ctx: Arc<dyn DialContext> = self.clone();
        let node = net::with_dialer_options(
            endpoint.dialer.clone(),
            endpoint::wireguard::start_endpoint(ctx, tag.to_string(), (**options).clone()),
        )
        .await?;
        let mut nodes = self.proto_cache.wg_nodes.lock().unwrap();
        nodes.insert(tag.to_string(), node.clone());
        if self.group.network_paused() {
            node.interface_updated(true);
        }
        Ok(node)
    }

    /// Concrete Tailscale node by tag, building and caching
    /// it on first use (derived exit-node endpoints share
    /// the base Rust node through this cache).
    pub(crate) async fn tailscale_base_node(
        self: &Arc<Self>,
        tag: &str,
        endpoint: &option::Endpoint,
    ) -> Result<Arc<endpoint::tailscale::TailscaleEndpoint>, CoreError> {
        if let Some(node) = self
            .proto_cache
            .tailscale_nodes
            .lock()
            .unwrap()
            .get(tag)
            .cloned()
        {
            return Ok(node);
        }
        let option::EndpointKind::Tailscale(options) = &endpoint.kind else {
            return Err(msg(format!("endpoint is not Tailscale: {tag}")));
        };
        let ctx: Arc<dyn DialContext> = self.clone();
        let node = endpoint::tailscale::start_endpoint(
            ctx,
            tag.to_string(),
            (**options).clone(),
            endpoint.dialer.clone(),
        )
        .await?;
        self.proto_cache
            .tailscale_nodes
            .lock()
            .unwrap()
            .insert(tag.to_string(), node.clone());
        Ok(node)
    }

    pub(crate) async fn dial_endpoint(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
    ) -> Result<BoxStream, CoreError> {
        self.tunnel.dial_endpoint(tag, target).await
    }

    pub(crate) async fn listen_packet_endpoint(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<PacketConn, CoreError> {
        self.tunnel.listen_packet_endpoint(tag).await
    }
}

/// Locked session over the engine-owned running
/// endpoint registry (adapter::EndpointRegistrySession);
/// holding it holds the wg_clients table lock across
/// endpoint construction, as before.
struct EndpointRegistrySessionImpl<'a> {
    clients: tokio::sync::MutexGuard<'a, HashMap<String, Arc<dyn adapter::Endpoint>>>,
}

impl adapter::EndpointRegistrySession for EndpointRegistrySessionImpl<'_> {
    fn get(&self, tag: &str) -> Option<Arc<dyn adapter::Endpoint>> {
        self.clients.get(tag).cloned()
    }
    fn insert(&mut self, tag: String, node: Arc<dyn adapter::Endpoint>) {
        self.clients.insert(tag, node);
    }
    fn remove(&mut self, tag: &str) {
        self.clients.remove(tag);
    }
    fn values(&self) -> Vec<Arc<dyn adapter::Endpoint>> {
        self.clients.values().cloned().collect()
    }
}

impl adapter::TunnelContext for Engine {
    fn scope(&self) -> runtime::EngineScope {
        self.scope.clone()
    }

    fn logger(&self) -> Arc<common::Logger> {
        self.logger.clone()
    }

    fn log_tagged(&self, level: common::LogLevel, tag: &str, message: String) {
        Engine::log_tagged(self, level, tag, message);
    }

    fn log_enabled(&self, level: common::LogLevel) -> bool {
        Engine::log_enabled(self, level)
    }

    fn outbound_log_tag(&self, tag: &str) -> String {
        Engine::outbound_log_tag(self, tag)
    }

    fn dial_context(&self) -> Result<Arc<dyn DialContext>, CoreError> {
        Ok(self.arc_self()? as Arc<dyn DialContext>)
    }

    fn fakeip_reverse(&self, ip: IpAddr) -> Option<String> {
        self.dns.dns_state.fakeip_reverse(ip)
    }

    fn fakeip_reverse_hold(
        &self,
        ip: IpAddr,
    ) -> Result<Option<(String, Option<adapter::FakeIpHold>)>, CoreError> {
        Engine::fakeip_reverse_hold(self, ip)
    }

    fn route_plan(
        &self,
        target: &Target,
        from_index: usize,
        allow_sniff: bool,
    ) -> Result<adapter::RoutePlan, CoreError> {
        Engine::route_plan(self, target, from_index, allow_sniff)
    }

    fn route(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        Engine::route(self, target)
    }

    fn apply_resolve<'a>(
        &'a self,
        target: &'a mut Target,
        request: &'a adapter::ResolveRequest,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.apply_resolve(target, request).await
        })
    }

    fn promote_route_only_addresses(&self, target: &mut Target, plan: &adapter::RoutePlan) {
        Engine::promote_route_only_addresses(self, target, plan);
    }

    fn sniff_packet(
        &self,
        payload: &[u8],
        sniffers: &[String],
    ) -> (Option<String>, Option<String>) {
        let result = proto::inbound::server::sniff_packet(payload, sniffers);
        (result.protocol, result.domain)
    }

    fn host_environment(&self) -> common::HostEnvironment {
        self.route.host_environment()
    }

    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> adapter::BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .resolve_domain(host, server, strategy, inbound, tcp)
                .await
        })
    }

    fn new_flow_tracker(
        &self,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> Result<Arc<dyn adapter::FlowTracker>, CoreError> {
        Ok(self
            .arc_self()?
            .new_flow_tracker(target, leaf, matched_rule))
    }

    fn register_group_connection(
        &self,
        groups: &[String],
        external: bool,
    ) -> Option<Arc<adapter::InterruptHandle>> {
        Engine::register_group_connection(self, groups, external)
    }

    fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError> {
        Engine::resolve_group_network(self, tag, depth, network)
    }

    fn is_plain_direct(&self, tag: &str) -> bool {
        matches!(
            self.kind_clone(tag),
            Some(OutboundKind::Direct { detour: None, .. })
        )
    }

    fn dial<'a>(
        &'a self,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.dial(target).await
        })
    }

    fn accepted_dial_leaf<'a>(
        &'a self,
        target: &'a Target,
        leaf: &'a str,
        matched_rule: Option<usize>,
        groups: &'a [String],
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .dial_accepted_leaf_entry(target, leaf, matched_rule, groups)
                .await
        })
    }

    fn listen_packet<'a>(
        &'a self,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.listen_packet(target).await
        })
    }

    fn accepted_listen_packet<'a>(
        &'a self,
        target: &'a Target,
        leaf: &'a str,
        matched_rule: Option<usize>,
        groups: &'a [String],
    ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .listen_packet_accepted(target, leaf, matched_rule, groups)
                .await
        })
    }

    fn lock_endpoint_registry<'a>(
        &'a self,
    ) -> adapter::BoxFuture<'a, Box<dyn adapter::EndpointRegistrySession + Send + 'a>> {
        Box::pin(async move {
            Box::new(EndpointRegistrySessionImpl {
                clients: self.proto_cache.wg_clients.lock().await,
            }) as Box<dyn adapter::EndpointRegistrySession + Send + 'a>
        })
    }

    fn take_stale_endpoint(&self, tag: &str) -> bool {
        self.group.take_stale_endpoint(tag)
    }

    fn remove_tailscale_node(&self, tag: &str) {
        self.proto_cache.tailscale_nodes.lock().unwrap().remove(tag);
        // Concrete-node caches share the stale lifecycle:
        // a replaced provider endpoint must not serve a
        // derived peer view from the old device.
        self.proto_cache.wg_nodes.lock().unwrap().remove(tag);
    }

    fn record_endpoint_status(&self, tag: &str, status: adapter::EndpointStatus) {
        self.service.record_endpoint_status(
            tag,
            service::service_runtime::EndpointStatusRecord {
                state: status.state,
                error: status.error,
                last_error: status.last_error,
                connected_since: status.connected_since,
                addresses: status.addresses,
                dns: status.dns,
                mtu: status.mtu,
            },
        );
    }

    fn register_vpn_auth_broker(&self, tag: &str, broker: Arc<adapter::AuthChallengeBroker>) {
        self.service.register_vpn_auth_broker(tag, broker);
    }

    fn remove_vpn_auth_broker(&self, tag: &str) {
        self.service.remove_vpn_auth_broker(tag);
    }

    fn vpn_auth_broker_current(
        &self,
        tag: &str,
        broker: &Arc<adapter::AuthChallengeBroker>,
    ) -> bool {
        self.service.vpn_auth_broker_current(tag, broker)
    }

    fn endpoint_keep_idle(&self, tag: &str) -> bool {
        Engine::endpoint_keep_idle(self, tag)
    }

    fn update_references(&self) {
        Engine::update_references(self);
    }

    fn route_address_set_prefixes(
        &self,
        include_tags: &[String],
        exclude_tags: &[String],
    ) -> Result<(Vec<String>, Vec<String>), CoreError> {
        Engine::route_address_set_prefixes(self, include_tags, exclude_tags)
    }

    fn start_auto_redirect_listeners<'a>(
        &'a self,
        tag: &'a str,
        want_v6: bool,
        udp_timeout: std::time::Duration,
    ) -> adapter::BoxFuture<'a, Result<u16, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .start_auto_redirect_listeners(tag, want_v6, udp_timeout)
                .await
        })
    }

    fn oom_pressure(&self) -> Arc<std::sync::atomic::AtomicU8> {
        self.service.oom_pressure_flag()
    }
}

impl tunnel::TunnelHost for Engine {
    fn kind_clone(&self, tag: &str) -> Option<OutboundKind> {
        Engine::kind_clone(self, tag)
    }

    fn dynamic_endpoint_clone(&self, tag: &str) -> Option<option::Endpoint> {
        self.dynamic_nodes
            .endpoints
            .lock()
            .unwrap()
            .get(tag)
            .cloned()
    }

    fn dynamic_endpoint_exists(&self, tag: &str) -> bool {
        self.dynamic_nodes
            .endpoints
            .lock()
            .unwrap()
            .contains_key(tag)
    }

    fn dynamic_endpoint_tags(&self) -> Vec<String> {
        self.dynamic_nodes
            .endpoints
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    }

    fn dynamic_bridge_outbounds(&self) -> Vec<(String, OutboundKind)> {
        self.dynamic_nodes
            .outbounds
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, outbound)| matches!(outbound.kind, OutboundKind::Bridge { .. }))
            .map(|(tag, outbound)| (tag.clone(), outbound.kind.clone()))
            .collect()
    }

    fn validate_async_vpn(&self, tag: &str, endpoint: &option::Endpoint) -> Result<(), CoreError> {
        match &endpoint.kind {
            option::EndpointKind::OpenConnect(options) => {
                endpoint::openconnect::validate_client(tag, options)
            }
            option::EndpointKind::OpenVpnClient(options) => {
                endpoint::openvpn::validate_client(tag, options)
            }
            _ => unreachable!(),
        }
    }

    fn start_async_vpn<'a>(
        &'a self,
        tag: String,
        kind: option::EndpointKind,
        broker: Arc<adapter::AuthChallengeBroker>,
    ) -> adapter::BoxFuture<'a, Result<tunnel::BuiltEndpoint, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            let ctx: Arc<dyn DialContext> = engine.clone();
            #[allow(clippy::type_complexity)]
            let started: Result<
                (Arc<dyn adapter::Endpoint>, Vec<String>, u32),
                CoreError,
            > = match kind {
                option::EndpointKind::OpenConnect(options) => {
                    endpoint::openconnect::start_client_with_auth(
                        ctx,
                        tag.clone(),
                        *options,
                        broker.clone(),
                    )
                    .await
                    .map(|handle| {
                        let addresses = handle
                            .prefixes()
                            .iter()
                            .map(|(ip, bits)| format!("{ip}/{bits}"))
                            .collect();
                        let mtu = handle.mtu() as u32;
                        (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                    })
                }
                option::EndpointKind::OpenVpnClient(options) => {
                    endpoint::openvpn::start_client_with_auth(
                        ctx,
                        tag.clone(),
                        *options,
                        broker.clone(),
                    )
                    .await
                    .map(|handle| {
                        let addresses = handle
                            .prefixes()
                            .iter()
                            .map(|(ip, bits)| format!("{ip}/{bits}"))
                            .collect();
                        let mtu = handle.mtu() as u32;
                        (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                    })
                }
                _ => unreachable!(),
            };
            started
        })
    }

    fn build_endpoint<'a>(
        &'a self,
        tag: &'a str,
        endpoint: &'a option::Endpoint,
    ) -> adapter::BoxFuture<'a, Result<tunnel::BuiltEndpoint, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            let ctx: Arc<dyn DialContext> = engine.clone();
            #[allow(clippy::type_complexity)]
            let started: Result<
                (Arc<dyn adapter::Endpoint>, Vec<String>, u32),
                CoreError,
            > = match &endpoint.kind {
                option::EndpointKind::WireGuard(_) => {
                    // The transport UDP socket is created through the
                    // endpoint dialer options (netns/bind/mark),
                    // protocol/wireguard/endpoint.go ListenPacket
                    // (inside wg_node). A derived peer endpoint
                    // shares the base device and dials through
                    // the selected peer's stack.
                    match &endpoint.derived {
                        Some(common::DerivedEndpoint::WireGuardPeer { base, peer }) => {
                            let base_tag = endpoint
                                .derived
                                .as_ref()
                                .map(|derived| derived.base_tag_for(tag))
                                .unwrap_or_else(|| base.clone());
                            let base_endpoint = engine
                                .endpoint_clone(&base_tag)
                                .ok_or_else(|| msg(format!("endpoint not found: {base_tag}")));
                            match base_endpoint {
                                Ok(base_endpoint) => engine
                                    .wg_node(&base_tag, &base_endpoint)
                                    .await
                                    .and_then(|node| {
                                        node.peer_endpoint(peer).ok_or_else(|| {
                                            msg(format!("WireGuard peer not found: {peer}"))
                                        })
                                    })
                                    .map(|node| {
                                        (node as Arc<dyn adapter::Endpoint>, Vec::new(), 0)
                                    }),
                                Err(error) => Err(error),
                            }
                        }
                        _ => engine
                            .wg_node(tag, endpoint)
                            .await
                            .map(|node| (node as Arc<dyn adapter::Endpoint>, Vec::new(), 0)),
                    }
                }
                option::EndpointKind::MasqueClient(options) => {
                    endpoint::masque::start_client(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::MasqueServer(options) => {
                    endpoint::masque::start_server(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::OpenVpnClient(options) => {
                    endpoint::openvpn::start_client(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::OpenVpnServer(options) => {
                    endpoint::openvpn::start_server(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::OpenConnect(options) => {
                    endpoint::openconnect::start_client(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::IkeV2Client(options) => {
                    endpoint::ikev2::start_client(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::IkeV2Server(options) => {
                    endpoint::ikev2::start_server(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::SstpClient(options) => {
                    endpoint::sstp::start_client(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::SstpServer(options) => {
                    endpoint::sstp::start_server(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::Tailscale(_) => {
                    // protocol/tailscale/exit.go: derived outbounds share a
                    // device and carry their requested exit to the selected backend.
                    let base = match &endpoint.derived {
                        Some(common::DerivedEndpoint::TailscaleExitNode { base, exit_node }) => {
                            let base_tag = endpoint
                                .derived
                                .as_ref()
                                .map(|derived| derived.base_tag_for(tag))
                                .unwrap_or_else(|| base.clone());
                            match engine.endpoint_clone(&base_tag) {
                                Some(base_endpoint) => engine
                                    .tailscale_base_node(&base_tag, &base_endpoint)
                                    .await
                                    .map(|node| (node, Some(exit_node.clone()))),
                                None => Err(msg(format!("endpoint not found: {base_tag}"))),
                            }
                        }
                        _ => engine
                            .tailscale_base_node(tag, endpoint)
                            .await
                            .map(|node| (node, None)),
                    };
                    base.map(|(node, exit_node)| {
                        let addresses = node
                            .cached_status()
                            .ips
                            .iter()
                            .map(|ip| format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }))
                            .collect();
                        // Tailscale netstack MTU (tailscale
                        // DefaultMTU 1280).
                        let node: Arc<dyn adapter::Endpoint> = match exit_node {
                            Some(exit_node) => Arc::new(
                                endpoint::tailscale::ExitNodeEndpoint::new(node, exit_node),
                            ),
                            None => node,
                        };
                        (node, addresses, 1280)
                    })
                }
            };

            started
        })
    }
}
