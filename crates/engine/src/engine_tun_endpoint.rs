// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Asynchronous VPN client endpoint (openconnect /
/// openvpn-client): the connect/auth loop runs in the
/// background (official ensureStarted + client loop), the
/// placeholder is registered immediately, dials wait for
/// readiness (waitReady), and a pending interactive
/// challenge surfaces as auth-pending through the broker.
/// Terminal failure is recorded in the endpoint status and
/// returned to waiting dials; there is no reconnect loop
/// (pre-existing for every endpoint type here), so a
/// cancelled/failed attempt stays error until restart or
/// provider replacement.
pub(crate) struct AsyncVpnEndpoint {
    tag: String,
    broker: Arc<adapter::AuthChallengeBroker>,
    inner: tokio::sync::watch::Receiver<Option<Result<Arc<dyn adapter::Endpoint>, String>>>,
    keep_idle: Mutex<bool>,
}

impl AsyncVpnEndpoint {
    fn ready_node(&self) -> Option<Arc<dyn adapter::Endpoint>> {
        match &*self.inner.borrow() {
            Some(Ok(node)) => Some(node.clone()),
            _ => None,
        }
    }

    async fn wait_node(&self) -> Result<Arc<dyn adapter::Endpoint>, CoreError> {
        let mut inner = self.inner.clone();
        loop {
            match &*inner.borrow_and_update() {
                Some(Ok(node)) => return Ok(node.clone()),
                Some(Err(error)) => return Err(msg(error.clone())),
                None => {}
            }
            if inner.changed().await.is_err() {
                return Err(msg(format!("endpoint {}: connect task ended", self.tag)));
            }
        }
    }
}

impl adapter::Endpoint for AsyncVpnEndpoint {
    fn dial_tcp<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move { self.wait_node().await?.dial_tcp(dst).await })
    }
    fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move { self.wait_node().await?.listen_packet().await })
    }
    fn flow_port(&self) -> Option<Arc<dyn adapter::FlowPort>> {
        self.ready_node().and_then(|node| node.flow_port())
    }
    fn local_addresses(&self) -> Vec<IpAddr> {
        self.ready_node()
            .map(|node| node.local_addresses())
            .unwrap_or_default()
    }
    fn dns_config(&self) -> Option<adapter::EndpointDnsConfig> {
        self.ready_node().and_then(|node| node.dns_config())
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        *self.keep_idle.lock().unwrap() = keep;
        if let Some(node) = self.ready_node() {
            node.set_keep_idle_connections(keep);
        }
    }
    fn auth_broker(&self) -> Option<Arc<adapter::AuthChallengeBroker>> {
        Some(self.broker.clone())
    }
    fn is_ready(&self) -> bool {
        self.ready_node().is_some()
    }
    fn wait_ready<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { self.wait_node().await.map(|_| ()) })
    }
    fn close<'a>(&'a self) -> adapter::BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Some(node) = self.ready_node() {
                node.close().await;
            }
        })
    }
}

impl Engine {
    /// Graceful endpoint teardown on shutdown (official
    /// endpoint Close): every started endpoint gets its
    /// protocol close (IKEv2 Delete on the current SA),
    /// concurrently and individually bounded so one stuck
    /// peer cannot hold shutdown. Endpoints never started
    /// (lazy registry) have no session to terminate.
    pub async fn close_endpoints(&self) {
        let nodes: Vec<Arc<dyn adapter::Endpoint>> = {
            let clients = self.proto_cache.wg_clients.lock().await;
            clients.values().cloned().collect()
        };
        let mut tasks = Vec::new();
        for node in nodes {
            tasks.push(runtime::spawn_scoped(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(4), node.close()).await;
            }));
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    pub(crate) fn arc_self(&self) -> Result<Arc<Engine>, CoreError> {
        self.weak
            .lock()
            .unwrap()
            .upgrade()
            .ok_or_else(|| msg("engine dropped"))
    }

    pub fn tun_options(&self, tag: &str) -> Option<option::TunOptions> {
        self.options.inbounds.iter().find_map(|inbound| {
            if inbound.tag != tag {
                return None;
            }
            match &inbound.kind {
                InboundKind::Tun(options) => Some((**options).clone()),
                _ => None,
            }
        })
    }

    /// Start every tun inbound through a host platform implementation.
    pub async fn start_tun_with_platform(
        self: &Arc<Self>,
        platform: Arc<dyn adapter::TunPlatform>,
    ) -> Result<HashMap<String, proto::inbound::tun::TunHandle>, CoreError> {
        self.scoped(Box::pin(self.start_tun_with_platform_entry(platform)))
            .await
    }

    async fn start_tun_with_platform_entry(
        self: &Arc<Self>,
        platform: Arc<dyn adapter::TunPlatform>,
    ) -> Result<HashMap<String, proto::inbound::tun::TunHandle>, CoreError> {
        let mut handles: HashMap<String, proto::inbound::tun::TunHandle> = HashMap::new();
        // Official RegisterAutoRedirectOutputMark: only one
        // auto-redirect may be configured.
        let auto_redirect_count = self
            .options
            .inbounds
            .iter()
            .filter(|inbound| {
                matches!(&inbound.kind, InboundKind::Tun(options) if options.auto_redirect)
            })
            .count();
        if auto_redirect_count > 1 {
            return Err(msg("only one auto-redirect can be configured"));
        }
        for inbound in &self.options.inbounds {
            if let InboundKind::Tun(options) = &inbound.kind {
                let platform = platform.clone();
                let started = async {
                    // protocol/tun/inbound.go: route_*_set tags
                    // resolve against loaded rule-sets; mark
                    // mode cannot be disabled with them.
                    let (route_include, route_exclude) = self.route_address_set_prefixes(
                        &options.route_address_set,
                        &options.route_exclude_address_set,
                    )?;
                    if options.auto_redirect
                        && options.auto_redirect_disable_mark_mode
                        && (!options.route_address_set.is_empty()
                            || !options.route_exclude_address_set.is_empty())
                    {
                        return Err(msg(
                            "`auto_redirect` mark mode cannot be disabled with `route_address_set` or `route_exclude_address_set`",
                        ));
                    }
                    let mut context = adapter::AutoRedirectContext {
                        route_include: route_include.clone(),
                        route_exclude: route_exclude.clone(),
                        bridge_interfaces: self.bridge_interface_names(),
                        logger: Some(self.logger.clone()),
                        ..Default::default()
                    };
                    if options.auto_redirect {
                        // Egress sockets carry the output mark so
                        // nftables bypasses them (official
                        // AutoRedirectOutputMarkFunc); a conflicting
                        // route.default_mark cannot also apply.
                        let output_mark = if options.auto_redirect_output_mark != 0 {
                            options.auto_redirect_output_mark
                        } else {
                            0x2024
                        };
                        let default_mark = self.options.route.default_mark;
                        if default_mark != 0 && default_mark != output_mark {
                            return Err(msg(format!(
                                "auto_redirect output mark {output_mark:#x} conflicts with route.default_mark {default_mark:#x}"
                            )));
                        }
                        platform::set_default_mark(output_mark);
                        let want_v6 = options.address.iter().any(|a| a.contains(':'));
                        let udp_timeout = options
                            .udp_timeout
                            .as_deref()
                            .and_then(option::parse_duration)
                            .unwrap_or(std::time::Duration::from_secs(5 * 60));
                        let port = self
                            .start_auto_redirect_listeners(&inbound.tag, want_v6, udp_timeout)
                            .await?;
                        context.port = port;
                        // nfqueue pre-match judge (sing-tun
                        // AutoRedirectHandler.JudgeFlow).
                        // Weak: the nfqueue handler owns this
                        // closure; a strong Engine clone would
                        // cycle engine -> platform state ->
                        // judge -> engine and block teardown.
                        let engine = Arc::downgrade(self);
                        context.judge = Some(Arc::new(move |request| {
                            let engine = engine.clone();
                            Box::pin(async move {
                                match engine.upgrade() {
                                    Some(engine) => engine.judge_flow(&request).await,
                                    None => Err(common::msg(
                                        "auto_redirect judge: engine shutting down",
                                    )),
                                }
                            })
                        }));
                    }
                    platform.set_auto_redirect_context(context);
                    let mut channel = platform.open_tun(&inbound.tag, options)?;
                    // Live route_*_set updates under
                    // auto_redirect (UpdateRouteAddressSet on
                    // rule-set change upstream; 1s poll of the
                    // extracted prefixes here, matching the
                    // local rule-set watcher cadence).
                    if options.auto_redirect
                        && (!options.route_address_set.is_empty()
                            || !options.route_exclude_address_set.is_empty())
                    {
                        let weak = Arc::downgrade(self);
                        let platform = platform.clone();
                        let include_tags = options.route_address_set.clone();
                        let exclude_tags = options.route_exclude_address_set.clone();
                        let mut last = (route_include, route_exclude);
                        runtime::spawn_scoped(async move {
                            loop {
                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                let Some(engine) = weak.upgrade() else {
                                    return;
                                };
                                let Ok(current) = engine
                                    .route_address_set_prefixes(&include_tags, &exclude_tags)
                                else {
                                    continue;
                                };
                                if current != last {
                                    match platform
                                        .update_route_address_set(&current.0, &current.1)
                                    {
                                        Ok(()) => last = current,
                                        Err(error) => engine.log_tagged(
                                            common::LogLevel::Error, "router",
                                            format!("update route address set: {error}"),
                                        ),
                                    }
                                }
                            }
                        });
                    }
                    // protocol/tun/inbound.go: the oom-killer
                    // service state is the stack memory-
                    // pressure source (nil upstream when the
                    // service is absent; ours stays None=0
                    // until the timer runs).
                    if channel.memory_pressure.is_none() {
                        channel.memory_pressure = Some(self.service.oom_state.pressure.clone());
                    }
                    let ctx: Arc<dyn DialContext> = self.clone();
                    proto::inbound::tun::start_tun_platform_applied(
                        ctx,
                        &inbound.tag,
                        (**options).clone(),
                        channel,
                        platform.handled_fields(),
                    )
                    .await
                }
                .await;
                let handle = match started {
                    Ok(handle) => handle,
                    Err(error) => {
                        // Partial start: shut down the TUNs that
                        // did come up (see start_with_platform).
                        for (_, handle) in handles.drain() {
                            handle.shutdown().await;
                        }
                        return Err(error);
                    }
                };
                handles.insert(inbound.tag.clone(), handle);
            }
        }
        Ok(handles)
    }

    /// Start one tun inbound on a host-provided packet channel.
    pub async fn start_tun(
        self: &Arc<Self>,
        tag: &str,
        channel: adapter::PacketChannel,
    ) -> Result<proto::inbound::tun::TunHandle, CoreError> {
        self.scoped(Box::pin(self.start_tun_entry(tag, channel)))
            .await
    }

    async fn start_tun_entry(
        self: &Arc<Self>,
        tag: &str,
        mut channel: adapter::PacketChannel,
    ) -> Result<proto::inbound::tun::TunHandle, CoreError> {
        if channel.memory_pressure.is_none() {
            channel.memory_pressure = Some(self.service.oom_state.pressure.clone());
        }
        let options = self
            .tun_options(tag)
            .ok_or_else(|| msg(format!("tun inbound not found: {tag}")))?;
        self.start_bridges()?;
        let ctx: Arc<dyn DialContext> = self.clone();
        proto::inbound::tun::start_tun(ctx, tag, options, channel).await
    }

    pub fn endpoint_options(&self, tag: &str) -> Option<option::WireGuardOptions> {
        match &self.endpoint_clone(tag)?.kind {
            option::EndpointKind::WireGuard(options) => Some((**options).clone()),
            _ => None,
        }
    }

    /// Static or provider-injected endpoint by tag.
    pub(crate) fn endpoint_clone(&self, tag: &str) -> Option<option::Endpoint> {
        if let Some(endpoint) = self.options.endpoints.iter().find(|e| e.tag == tag) {
            return Some(endpoint.clone());
        }
        self.group
            .dynamic_endpoints
            .lock()
            .unwrap()
            .get(tag)
            .cloned()
    }

    pub(crate) fn is_endpoint(&self, tag: &str) -> bool {
        self.options.endpoints.iter().any(|e| e.tag == tag)
            || self
                .group
                .dynamic_endpoints
                .lock()
                .unwrap()
                .contains_key(tag)
    }

    /// Lazily start (once) and return the endpoint node
    /// (official: endpoint registry construction at Start).
    pub(crate) async fn endpoint_node(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<Arc<dyn adapter::Endpoint>, CoreError> {
        let mut clients = self.proto_cache.wg_clients.lock().await;
        if self.group.stale_endpoints.lock().unwrap().remove(tag) {
            clients.remove(tag);
            self.proto_cache.tailscale_nodes.lock().unwrap().remove(tag);
            self.service.vpn_auth_brokers.lock().unwrap().remove(tag);
        }
        if let Some(endpoint) = clients.get(tag) {
            return Ok(endpoint.clone());
        }
        let endpoint = self
            .endpoint_clone(tag)
            .ok_or_else(|| msg(format!("unknown endpoint: {tag}")))?;
        let endpoint = &endpoint;
        // api Subscribe*Status record: connecting until the
        // synchronous tunnel setup returns.
        self.service.endpoint_status.lock().unwrap().insert(
            tag.to_string(),
            service_runtime::EndpointStatusRecord {
                state: "connecting".into(),
                ..Default::default()
            },
        );
        // VPN client endpoints with an interactive-auth
        // surface connect asynchronously: validation errors
        // still fail here synchronously, everything else
        // (including auth-pending) progresses in the
        // background and dials wait for readiness.
        if matches!(
            endpoint.kind,
            option::EndpointKind::OpenConnect(_) | option::EndpointKind::OpenVpnClient(_)
        ) {
            match &endpoint.kind {
                option::EndpointKind::OpenConnect(options) => {
                    endpoint::openconnect::validate_client(tag, options)?
                }
                option::EndpointKind::OpenVpnClient(options) => {
                    endpoint::openvpn::validate_client(tag, options)?
                }
                _ => unreachable!(),
            }
            let broker = adapter::AuthChallengeBroker::new();
            self.service
                .vpn_auth_brokers
                .lock()
                .unwrap()
                .insert(tag.to_string(), broker.clone());
            let (inner_tx, inner_rx) = tokio::sync::watch::channel(None);
            let placeholder = Arc::new(AsyncVpnEndpoint {
                tag: tag.to_string(),
                broker: broker.clone(),
                inner: inner_rx,
                keep_idle: Mutex::new(true),
            });
            clients.insert(
                tag.to_string(),
                placeholder.clone() as Arc<dyn adapter::Endpoint>,
            );
            // Reference-manager keep-idle policy, applied to
            // the inner node when it becomes ready.
            adapter::Endpoint::set_keep_idle_connections(
                &*placeholder,
                self.endpoint_keep_idle(tag),
            );
            let engine = self.clone();
            let ctx: Arc<dyn DialContext> = self.clone();
            let tag_owned = tag.to_string();
            let kind = endpoint.kind.clone();
            let task_placeholder = placeholder.clone();
            runtime::spawn_scoped(async move {
                #[allow(clippy::type_complexity)]
                let started: Result<
                    (Arc<dyn adapter::Endpoint>, Vec<String>, u32),
                    CoreError,
                > = match kind {
                    option::EndpointKind::OpenConnect(options) => {
                        endpoint::openconnect::start_client_with_auth(
                            ctx,
                            tag_owned.clone(),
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
                            tag_owned.clone(),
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
                // Generation guard: a provider replacement
                // may have registered a newer broker for this
                // tag; stale generations must not overwrite
                // the status record.
                let current = engine
                    .service
                    .vpn_auth_brokers
                    .lock()
                    .unwrap()
                    .get(&tag_owned)
                    .is_some_and(|registered| Arc::ptr_eq(registered, &broker));
                match started {
                    Ok((node, addresses, mtu)) => {
                        node.set_keep_idle_connections(*task_placeholder.keep_idle.lock().unwrap());
                        if current {
                            let mut dns: Vec<String> = Vec::new();
                            if let Some(config) = node.dns_config() {
                                for address in config.general_addresses() {
                                    let ip = address.ip().to_string();
                                    if !dns.contains(&ip) {
                                        dns.push(ip);
                                    }
                                }
                            }
                            engine.service.endpoint_status.lock().unwrap().insert(
                                tag_owned.clone(),
                                service_runtime::EndpointStatusRecord {
                                    state: "connected".into(),
                                    connected_since: service_runtime::unix_now(),
                                    addresses,
                                    dns,
                                    mtu,
                                    ..Default::default()
                                },
                            );
                        }
                        let _ = inner_tx.send(Some(Ok(node)));
                    }
                    Err(error) => {
                        if current {
                            engine.service.endpoint_status.lock().unwrap().insert(
                                tag_owned.clone(),
                                service_runtime::EndpointStatusRecord {
                                    state: "error".into(),
                                    error: error.to_string(),
                                    last_error: error.to_string(),
                                    ..Default::default()
                                },
                            );
                        }
                        let _ = inner_tx.send(Some(Err(error.to_string())));
                    }
                }
            });
            return Ok(placeholder as Arc<dyn adapter::Endpoint>);
        }
        let ctx: Arc<dyn DialContext> = self.clone();
        #[allow(clippy::type_complexity)]
        let started: Result<(Arc<dyn adapter::Endpoint>, Vec<String>, u32), CoreError> =
            match &endpoint.kind {
                option::EndpointKind::WireGuard(options) => {
                    // The transport UDP socket is created through the
                    // endpoint dialer options (netns/bind/mark),
                    // protocol/wireguard/endpoint.go ListenPacket.
                    net::with_dialer_options(
                        endpoint.dialer.clone(),
                        endpoint::wireguard::start_endpoint(
                            ctx,
                            tag.to_string(),
                            (**options).clone(),
                        ),
                    )
                    .await
                    .map(|node| (node as Arc<dyn adapter::Endpoint>, Vec::new(), 0))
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
                option::EndpointKind::Tailscale(options) => {
                    // protocol/tailscale/endpoint.go: the Go
                    // tsnet stack runs in the on-demand sidecar
                    // library (endpoint/tsnet-go); start does
                    // not block on authentication.
                    endpoint::tailscale::start_endpoint(
                        ctx,
                        tag.to_string(),
                        (**options).clone(),
                        endpoint.dialer.clone(),
                    )
                    .await
                    .map(|node| {
                        let addresses = node
                            .cached_status()
                            .ips
                            .iter()
                            .map(|ip| format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }))
                            .collect();
                        self.proto_cache
                            .tailscale_nodes
                            .lock()
                            .unwrap()
                            .insert(tag.to_string(), node.clone());
                        // tsnet netstack MTU (tailscale
                        // DefaultMTU 1280).
                        (node as Arc<dyn adapter::Endpoint>, addresses, 1280)
                    })
                }
            };
        let (node, addresses, mtu) = match started {
            Ok(started) => started,
            Err(error) => {
                self.service.endpoint_status.lock().unwrap().insert(
                    tag.to_string(),
                    service_runtime::EndpointStatusRecord {
                        state: "error".into(),
                        error: error.to_string(),
                        last_error: error.to_string(),
                        ..Default::default()
                    },
                );
                return Err(error);
            }
        };
        // tunnelInfo.dns: negotiated general resolvers from
        // the endpoint's pushed DNS config (openconnect
        // X-CSTP-DNS, openvpn pushed dhcp-option/dns server,
        // ikev2 CP INTERNAL_IP4/6_DNS), IP form, de-duplicated
        // in pushed order. Split-DNS groups are not general
        // resolvers and stay out.
        let mut dns: Vec<String> = Vec::new();
        if let Some(config) = node.dns_config() {
            for address in config.general_addresses() {
                let ip = address.ip().to_string();
                if !dns.contains(&ip) {
                    dns.push(ip);
                }
            }
        }
        self.service.endpoint_status.lock().unwrap().insert(
            tag.to_string(),
            service_runtime::EndpointStatusRecord {
                state: "connected".into(),
                connected_since: service_runtime::unix_now(),
                addresses,
                dns,
                mtu,
                ..Default::default()
            },
        );
        // Reference-manager keep-idle policy at registration
        // (on-demand endpoints suspend when unreferenced).
        node.set_keep_idle_connections(self.endpoint_keep_idle(tag));
        clients.insert(tag.to_string(), node.clone());
        Ok(node)
    }

    /// Start every endpoint (official Start stages).
    pub async fn start_endpoints(self: &Arc<Self>) -> Result<(), CoreError> {
        self.scoped(Box::pin(self.start_endpoints_entry())).await
    }

    async fn start_endpoints_entry(self: &Arc<Self>) -> Result<(), CoreError> {
        let mut tags: Vec<String> = self
            .options
            .endpoints
            .iter()
            .map(|e| e.tag.clone())
            .collect();
        // Provider endpoints loaded by now (inline + initial
        // local/remote) start eagerly like static ones; endpoints
        // arriving on later provider updates start lazily on first
        // dial (deviation: official UpdateNodes starts them during
        // the update and rolls back on failure).
        let mut dynamic: Vec<String> = self
            .group
            .dynamic_endpoints
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        dynamic.sort();
        tags.extend(dynamic);
        for tag in tags {
            self.endpoint_node(&tag).await?;
        }
        // Reference manager initial update (route/reference.go
        // Start at StartStateStarted): unreferenced on-demand
        // endpoints suspend, referenced ones stay up.
        self.update_references();
        Ok(())
    }

    /// Concrete tailscale endpoint by tag for the DNS
    /// transport and certificate provider (official
    /// endpointManager.Get + *Endpoint assertion in
    /// protocol/tailscale/{dns_transport,certificate_provider}.go).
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

    pub(crate) async fn dial_endpoint(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
    ) -> Result<BoxStream, CoreError> {
        let endpoint = self.endpoint_node(tag).await?;
        // protocol/wireguard/endpoint.go DialContext: domain
        // destinations are resolved through the DNS router first;
        // inner_domain_resolver forces a resolver for destinations
        // dialed through the endpoint (common/dialer
        // NewInnerDNSQueryOptions).
        let resolver = self
            .options
            .endpoints
            .iter()
            .find(|endpoint| endpoint.tag == tag)
            .and_then(|endpoint| endpoint.inner_domain_resolver().cloned());
        let ips = self
            .resolve_domain(
                &target.host,
                resolver.as_ref().and_then(|r| r.server_tag()),
                resolver.as_ref().and_then(|r| r.strategy.as_deref()),
                &target.inbound,
                true,
            )
            .await?;
        let mut last_err = msg("wireguard: no addresses");
        for ip in ips {
            match endpoint
                .dial_tcp(std::net::SocketAddr::new(ip, target.port))
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    pub(crate) async fn listen_packet_endpoint(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<PacketConn, CoreError> {
        let conn = self.endpoint_node(tag).await?.listen_packet().await?;
        let resolver = self
            .options
            .endpoints
            .iter()
            .find(|endpoint| endpoint.tag == tag)
            .and_then(|endpoint| endpoint.inner_domain_resolver().cloned());
        Ok(Arc::new(InnerResolvingPacket {
            inner: conn,
            engine: Arc::downgrade(self),
            resolver,
            inbound: tag.to_string(),
        }))
    }
}
