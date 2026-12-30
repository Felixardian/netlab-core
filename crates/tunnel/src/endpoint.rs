//! Endpoint lifecycle + TUN inbound start orchestration
//! (official: endpoint registry Start/Close stages,
//! `protocol/tun/inbound.go` Start with platform
//! interface, `adapter/vpn.go` status/auth-pending
//! shapes). Phase 3f: moved from the engine's
//! engine_tun_endpoint.rs; concrete endpoint
//! construction crosses the [`crate::host::TunnelHost`]
//! factory, the running-endpoint registry/status/broker
//! tables stay engine assembly behind
//! `adapter::TunnelContext`, and the TUN stack core is
//! `crate::tun` (proto keeps the inbound thin shell).

use crate::manager::TunnelManager;
use adapter::{DialContext, PacketConn};
use common::InboundKind;
use common::{msg, BoxStream, CoreError, Target, UdpAddr};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

/// Packet connection through an endpoint that resolves
/// domain destinations first (common/dialer
/// NewInnerDNSQueryOptions: `inner_domain_resolver`
/// forces the resolver for destinations dialed through
/// the endpoint; unset follows DNS route rules). The
/// inner stacks only accept IP destinations.
pub(crate) struct InnerResolvingPacket {
    pub(crate) inner: PacketConn,
    pub(crate) host: std::sync::Weak<dyn crate::host::TunnelHost>,
    pub(crate) resolver: Option<common::DomainResolver>,
    pub(crate) inbound: String,
}

impl adapter::PacketConnection for InnerResolvingPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if dst.host.parse::<IpAddr>().is_ok() {
                return self.inner.send_to(payload, dst).await;
            }
            let host = self.host.upgrade().ok_or_else(|| msg("engine is gone"))?;
            let ips = host
                .resolve_domain(
                    &dst.host,
                    self.resolver.as_ref().and_then(|r| r.server_tag()),
                    self.resolver.as_ref().and_then(|r| r.strategy.as_deref()),
                    &self.inbound,
                    false,
                )
                .await?;
            let ip = ips
                .first()
                .ok_or_else(|| msg(format!("no addresses for {}", dst.host)))?;
            self.inner
                .send_to(payload, &UdpAddr::new(ip.to_string(), dst.port))
                .await
        })
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move { self.inner.recv_from().await })
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> adapter::BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        self.inner.recv_batch(max)
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.try_recv_from()
    }
}

/// Lazy endpoint startup state (adapter/endpoint/
/// startup.go): in-flight single-flight starts by tag and
/// the wait-for graph between endpoint constructions.
type EndpointStartResult = Result<Arc<dyn adapter::Endpoint>, String>;
type EndpointStartWatch = tokio::sync::watch::Receiver<Option<EndpointStartResult>>;

#[derive(Default)]
pub struct EndpointStarts {
    inflight: HashMap<String, EndpointStartWatch>,
    /// builder tag -> target tags it is waiting on.
    waiting: HashMap<String, Vec<String>>,
}

impl EndpointStarts {
    /// Path from `from` to `to` over wait-for edges, if
    /// adding builder->target would close a cycle.
    fn wait_path(&self, from: &str, to: &str) -> Option<Vec<String>> {
        let mut visited: Vec<String> = vec![from.to_string()];
        let mut queue: Vec<Vec<String>> = vec![vec![from.to_string()]];
        while let Some(path) = queue.pop() {
            let last = path.last().unwrap();
            if last == to {
                return Some(path);
            }
            if let Some(targets) = self.waiting.get(last) {
                for target in targets {
                    if !visited.contains(target) {
                        visited.push(target.clone());
                        let mut next = path.clone();
                        next.push(target.clone());
                        queue.push(next);
                    }
                }
            }
        }
        None
    }
}

tokio::task_local! {
    /// Endpoint tags whose construction is on this task
    /// chain (startup owner stack for cycle detection and
    /// interactive-auth fail-fast).
    static BUILDING_STACK: Vec<String>;
}

fn current_building_stack() -> Vec<String> {
    BUILDING_STACK
        .try_with(|stack| stack.clone())
        .unwrap_or_default()
}

/// Removes a wait-for edge when the waiter finishes or is
/// cancelled.
struct WaitEdgeGuard {
    manager: std::sync::Weak<TunnelManager>,
    builder: String,
    target: String,
}

impl Drop for WaitEdgeGuard {
    fn drop(&mut self) {
        if let Some(manager) = self.manager.upgrade() {
            let mut starts = manager.endpoint_starts.lock().unwrap();
            if let Some(targets) = starts.waiting.get_mut(&self.builder) {
                if let Some(position) = targets.iter().position(|target| target == &self.target) {
                    targets.remove(position);
                }
                if targets.is_empty() {
                    starts.waiting.remove(&self.builder);
                }
            }
        }
    }
}

/// Asynchronous VPN client endpoint (openconnect /
/// openvpn-client): the connect/auth loop runs in the
/// background (official ensureStarted + client loop), the
/// placeholder is registered immediately, dials wait for
/// readiness (waitReady), and a pending interactive
/// challenge surfaces as auth-pending through the broker.
/// A failed initial setup is surfaced to waiting dials. After
/// establishment the supervisor can replace a lost VPN stack.
pub(crate) struct AsyncVpnEndpoint {
    tag: String,
    broker: Option<Arc<adapter::AuthChallengeBroker>>,
    stop: tokio::sync::watch::Sender<bool>,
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

type VpnSender = tokio::sync::watch::Sender<Option<EndpointStartResult>>;

impl AsyncVpnEndpoint {
    fn publish(
        &self,
        host: &dyn crate::host::TunnelHost,
        tx: &VpnSender,
        node: Arc<dyn adapter::Endpoint>,
        addresses: Vec<String>,
        mtu: u32,
    ) {
        let mut dns = Vec::new();
        if let Some(config) = node.dns_config() {
            for addr in config.general_addresses() {
                let ip = addr.ip().to_string();
                if !dns.contains(&ip) {
                    dns.push(ip);
                }
            }
        }
        host.record_endpoint_status(
            &self.tag,
            adapter::EndpointStatus {
                state: "connected".into(),
                connected_since: common::unix_now(),
                addresses,
                dns,
                mtu,
                ..Default::default()
            },
        );
        let keep = self.keep_idle.lock().unwrap();
        node.set_keep_idle_connections(*keep);
        tx.send_replace(Some(Ok(node)));
    }
}

fn vpn_error(host: &dyn crate::host::TunnelHost, tag: &str, error: &str) {
    host.record_endpoint_status(
        tag,
        adapter::EndpointStatus {
            state: "error".into(),
            error: error.into(),
            last_error: error.into(),
            ..Default::default()
        },
    );
}

async fn supervise_vpn(
    owner: std::sync::Weak<AsyncVpnEndpoint>,
    host: std::sync::Weak<dyn crate::host::TunnelHost>,
    endpoint: common::Endpoint,
    mut current: Option<Arc<dyn adapter::Endpoint>>,
    tx: VpnSender,
) {
    use std::time::Duration;
    use tokio::time::Instant;
    let budget = match &endpoint.kind {
        common::EndpointKind::OpenConnect(o) => Some(
            o.reconnect_timeout
                .as_deref()
                .and_then(common::parse_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(300)),
        ),
        _ => None,
    };
    let mut since = None;
    let mut delay = Duration::from_secs(1);
    loop {
        if let Some(node) = current.take() {
            let ended = node.wait_disconnected().await;
            tx.send_replace(None);
            let (Some(host), Some(owner)) = (host.upgrade(), owner.upgrade()) else {
                return;
            };
            if !owner.current(host.as_ref()) {
                return;
            }
            if let Err(error) = ended {
                vpn_error(host.as_ref(), &owner.tag, &error.to_string());
                tx.send_replace(Some(Err(error.to_string())));
                return;
            }
            host.record_endpoint_status(
                &owner.tag,
                adapter::EndpointStatus {
                    state: "connecting".into(),
                    ..Default::default()
                },
            );
            since = Some(Instant::now());
            delay = Duration::from_secs(1);
            // AnyConnect rekey should resume immediately. Other VPNs
            // wait before replacing a lost session.
            if budget.is_none() {
                tokio::time::sleep(delay).await;
            }
        }
        let (Some(host), Some(owner)) = (host.upgrade(), owner.upgrade()) else {
            return;
        };
        if !owner.current(host.as_ref()) {
            return;
        }
        let tag = &owner.tag;
        let connect = async {
            if let Some(broker) = &owner.broker {
                host.start_async_vpn(tag.clone(), endpoint.kind.clone(), broker.clone())
                    .await
            } else {
                host.build_endpoint(tag, &endpoint).await
            }
        };
        let remaining = || {
            budget
                .zip(since)
                .map(|(total, start)| total.saturating_sub(start.elapsed()))
        };
        let result = if let Some(left) = remaining() {
            if left.is_zero() {
                Err(msg("reconnect timeout exceeded"))
            } else {
                tokio::time::timeout(left, connect)
                    .await
                    .unwrap_or_else(|_| Err(msg("reconnect timeout exceeded")))
            }
        } else {
            connect.await
        };
        if !owner.current(host.as_ref()) {
            return;
        }
        match result {
            Ok((node, addresses, mtu)) => {
                owner.publish(host.as_ref(), &tx, node.clone(), addresses, mtu);
                current = Some(node);
            }
            Err(error) => {
                let message = error.to_string();
                let lower = message.to_ascii_lowercase();
                let terminal = [
                    "auth",
                    "certificate",
                    "rejected",
                    "invalid",
                    "unsupported",
                    "not supported",
                    "cancel",
                ]
                .iter()
                .any(|word| lower.contains(word));
                if since.is_none() || terminal || remaining().is_some_and(|left| left.is_zero()) {
                    vpn_error(host.as_ref(), tag, &message);
                    tx.send_replace(Some(Err(message)));
                    return;
                }
                tokio::time::sleep(remaining().map_or(delay, |left| left.min(delay))).await;
                delay = (delay * 2).min(Duration::from_secs(60));
            }
        }
    }
}

impl AsyncVpnEndpoint {
    fn current(&self, host: &dyn crate::host::TunnelHost) -> bool {
        !*self.stop.borrow()
            && self
                .broker
                .as_ref()
                .is_none_or(|b| host.vpn_auth_broker_current(&self.tag, b))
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
        self.broker.clone()
    }
    fn is_ready(&self) -> bool {
        self.ready_node().is_some()
    }
    fn wait_ready<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { self.wait_node().await.map(|_| ()) })
    }
    fn close<'a>(&'a self) -> adapter::BoxFuture<'a, ()> {
        Box::pin(async move {
            self.stop.send_replace(true);
            if let Some(node) = self.ready_node() {
                node.close().await;
            }
        })
    }
    fn preferred_domain(&self, domain: &str) -> bool {
        self.ready_node()
            .is_some_and(|node| node.preferred_domain(domain))
    }
    fn preferred_address(&self, network: &str, address: IpAddr) -> bool {
        self.ready_node()
            .is_some_and(|node| node.preferred_address(network, address))
    }
}

impl TunnelManager {
    /// Graceful endpoint teardown on shutdown (official
    /// endpoint Close): every started endpoint gets its
    /// protocol close (IKEv2 Delete on the current SA),
    /// concurrently and individually bounded so one stuck
    /// peer cannot hold shutdown. Endpoints never started
    /// (lazy registry) have no session to terminate.
    pub async fn close_endpoints(&self) {
        let nodes: Vec<Arc<dyn adapter::Endpoint>> = {
            let host = self.host();
            let clients = host.lock_endpoint_registry().await;
            clients.values()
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

    pub fn tun_options(&self, tag: &str) -> Option<common::TunOptions> {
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
    ) -> Result<HashMap<String, crate::tun::TunHandle>, CoreError> {
        self.scoped(Box::pin(self.start_tun_with_platform_entry(platform)))
            .await
    }

    async fn start_tun_with_platform_entry(
        self: &Arc<Self>,
        platform: Arc<dyn adapter::TunPlatform>,
    ) -> Result<HashMap<String, crate::tun::TunHandle>, CoreError> {
        let mut handles: HashMap<String, crate::tun::TunHandle> = HashMap::new();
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
        // Reject unsupported combinations before binding a redirect
        // listener, opening an interface, or consuming a host descriptor.
        for inbound in &self.options.inbounds {
            if let InboundKind::Tun(options) = &inbound.kind {
                crate::tun::check_tun_fields(
                    &inbound.tag,
                    options,
                    true,
                    platform.handled_fields(),
                )?;
                platform.validate_tun(&inbound.tag, options)?;
            }
        }
        for inbound in &self.options.inbounds {
            if let InboundKind::Tun(options) = &inbound.kind {
                let platform = platform.clone();
                let started = async {
                    // protocol/tun/inbound.go: route_*_set tags
                    // resolve against loaded rule-sets; mark
                    // mode cannot be disabled with them.
                    let (route_include, route_exclude) = self.host().route_address_set_prefixes(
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
                        logger: Some(self.host().logger()),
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
                        let udp_timeout = options.effective_udp_timeout();
                        let port = self
                            .host()
                            .start_auto_redirect_listeners(&inbound.tag, want_v6, udp_timeout)
                            .await?;
                        context.port = port;
                        // nfqueue pre-match judge (sing-tun
                        // AutoRedirectHandler.JudgeFlow).
                        // Weak: the nfqueue handler owns this
                        // closure; a strong manager clone
                        // would cycle engine -> platform
                        // state -> judge -> manager -> host
                        // and block teardown.
                        let manager = Arc::downgrade(self);
                        context.judge = Some(Arc::new(move |request| {
                            let manager = manager.clone();
                            Box::pin(async move {
                                match manager.upgrade() {
                                    Some(manager) => manager.judge_flow(&request).await,
                                    None => Err(common::msg(
                                        "auto_redirect judge: engine shutting down",
                                    )),
                                }
                            })
                        }));
                    }
                    let mut expanded;
                    let options = if platform.expand_route_sets() && !options.auto_redirect {
                        expanded = (**options).clone();
                        expanded.route_address.extend(route_include.iter().cloned());
                        expanded.route_exclude_address.extend(route_exclude.iter().cloned());
                        &expanded
                    } else {
                        options.as_ref()
                    };
                    platform.set_auto_redirect_context(context);
                    let (mut channel, bursts) = if !options.multi_queue
                        && matches!(options.effective_stack(), "" | "go")
                        && platform.supports_burst_ingress()
                    {
                        let (tx, rx) = tokio::sync::mpsc::channel(16);
                        let channel = platform.open_tun_batched(&inbound.tag, options, Some(tx))?;
                        (channel, Some(rx))
                    } else {
                        (platform.open_tun(&inbound.tag, options)?, None)
                    };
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
                                let Some(manager) = weak.upgrade() else {
                                    return;
                                };
                                let Ok(current) = manager
                                    .host()
                                    .route_address_set_prefixes(&include_tags, &exclude_tags)
                                else {
                                    continue;
                                };
                                if current != last {
                                    match platform
                                        .update_route_address_set(&current.0, &current.1)
                                    {
                                        Ok(()) => last = current,
                                        Err(error) => manager.log_tagged(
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
                        channel.memory_pressure = Some(self.host().oom_pressure());
                    }
                    let ctx: Arc<dyn DialContext> = self.host().dial_context()?;
                    crate::tun::start_tun_stack_batched(
                        ctx,
                        &inbound.tag,
                        options.clone(),
                        channel,
                        true,
                        platform.handled_fields(),
                        bursts,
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
    ) -> Result<crate::tun::TunHandle, CoreError> {
        self.scoped(Box::pin(self.start_tun_entry(tag, channel)))
            .await
    }

    async fn start_tun_entry(
        self: &Arc<Self>,
        tag: &str,
        mut channel: adapter::PacketChannel,
    ) -> Result<crate::tun::TunHandle, CoreError> {
        if channel.memory_pressure.is_none() {
            channel.memory_pressure = Some(self.host().oom_pressure());
        }
        let options = self
            .tun_options(tag)
            .ok_or_else(|| msg(format!("tun inbound not found: {tag}")))?;
        self.start_bridges()?;
        let ctx: Arc<dyn DialContext> = self.host().dial_context()?;
        crate::tun::start_tun_stack(ctx, tag, options, channel, false, &[]).await
    }

    pub fn endpoint_options(&self, tag: &str) -> Option<common::WireGuardOptions> {
        match &self.endpoint_clone(tag)?.kind {
            common::EndpointKind::WireGuard(options) => Some((**options).clone()),
            _ => None,
        }
    }

    /// Static or provider-injected endpoint by tag.
    pub fn endpoint_clone(&self, tag: &str) -> Option<common::Endpoint> {
        if let Some(endpoint) = self.options.endpoints.iter().find(|e| e.tag == tag) {
            return Some(endpoint.clone());
        }
        self.host().dynamic_endpoint_clone(tag)
    }

    pub fn is_endpoint(&self, tag: &str) -> bool {
        self.options.endpoints.iter().any(|e| e.tag == tag)
            || self.host().dynamic_endpoint_exists(tag)
    }

    /// Outbound kind by tag (static, provider-dynamic,
    /// implicit Compatible/direct), via the host
    /// contract.
    pub fn kind_clone(&self, tag: &str) -> Option<common::OutboundKind> {
        self.host().kind_clone(tag)
    }

    /// Lazily start (once) and return the endpoint node
    /// (adapter/endpoint/startup.go StartupCoordinator):
    /// a cold-start dial triggers the shared start or waits
    /// for the in-flight one; the registry lock is never
    /// held across construction, so an endpoint whose
    /// underlay detours through another endpoint starts
    /// that endpoint instead of deadlocking on the table.
    /// Circular startup dependencies (direct, transitive
    /// in one task chain, or concurrent wait-for cycles)
    /// fail fast with the cycle named. A startup-required
    /// dial (from inside another endpoint's construction)
    /// to an endpoint waiting on interactive auth fails
    /// fast instead of hanging startup.
    pub async fn endpoint_node(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<Arc<dyn adapter::Endpoint>, CoreError> {
        let host = self.host();
        {
            let mut clients = host.lock_endpoint_registry().await;
            if host.take_stale_endpoint(tag) {
                clients.remove(tag);
                host.remove_tailscale_node(tag);
                host.remove_vpn_auth_broker(tag);
            }
            if let Some(endpoint) = clients.get(tag) {
                return self.check_startup_auth(tag, endpoint);
            }
        }
        let building = current_building_stack();
        if building.iter().any(|entry| entry == tag) {
            let mut cycle = building.clone();
            cycle.push(tag.to_string());
            return Err(msg(format!(
                "circular endpoint startup dependency: {}",
                cycle.join(" -> ")
            )));
        }
        // Claim the start or join the in-flight one.
        enum Claim {
            Build(
                tokio::sync::watch::Sender<Option<Result<Arc<dyn adapter::Endpoint>, String>>>,
                tokio::sync::watch::Receiver<Option<Result<Arc<dyn adapter::Endpoint>, String>>>,
            ),
            Wait(tokio::sync::watch::Receiver<Option<Result<Arc<dyn adapter::Endpoint>, String>>>),
        }
        let claim = {
            let mut starts = self.endpoint_starts.lock().unwrap();
            if let Some(receiver) = starts.inflight.get(tag).cloned() {
                // Register the wait-for edge (builder ->
                // target) and reject cycles across tasks.
                if let Some(builder) = building.last() {
                    if let Some(path) = starts.wait_path(tag, builder) {
                        let mut cycle = vec![builder.clone()];
                        cycle.extend(path);
                        return Err(msg(format!(
                            "circular endpoint startup dependency: {}",
                            cycle.join(" -> ")
                        )));
                    }
                    starts
                        .waiting
                        .entry(builder.clone())
                        .or_default()
                        .push(tag.to_string());
                }
                Claim::Wait(receiver)
            } else {
                let (sender, receiver) = tokio::sync::watch::channel(None);
                starts.inflight.insert(tag.to_string(), receiver.clone());
                Claim::Build(sender, receiver)
            }
        };
        let (receiver, _edge_guard) = match claim {
            Claim::Wait(receiver) => {
                let guard = building.last().map(|builder| WaitEdgeGuard {
                    manager: Arc::downgrade(self),
                    builder: builder.clone(),
                    target: tag.to_string(),
                });
                (receiver, guard)
            }
            Claim::Build(sender, receiver) => {
                // The shared start runs in its own scoped
                // task: one caller's cancellation never
                // aborts startup for the other waiters.
                let manager = self.clone();
                let tag_owned = tag.to_string();
                let mut stack = building.clone();
                stack.push(tag.to_string());
                runtime::spawn_scoped(async move {
                    let result = BUILDING_STACK
                        .scope(stack, manager.build_endpoint_node(&tag_owned))
                        .await
                        .map_err(|error| error.to_string());
                    {
                        let mut starts = manager.endpoint_starts.lock().unwrap();
                        starts.inflight.remove(&tag_owned);
                        starts.waiting.remove(&tag_owned);
                    }
                    let _ = sender.send(Some(result));
                });
                (receiver, None)
            }
        };
        let mut receiver = receiver;
        let node = loop {
            match &*receiver.borrow_and_update() {
                Some(Ok(node)) => break node.clone(),
                Some(Err(error)) => return Err(msg(error.clone())),
                None => {}
            }
            if receiver.changed().await.is_err() {
                return Err(msg(format!("endpoint {tag}: start task ended")));
            }
        };
        self.check_startup_auth(tag, node)
    }

    /// Startup-required dials (from inside another
    /// endpoint's construction) fail fast on interactive
    /// auth instead of blocking startup on a user prompt
    /// (adapter/endpoint/startup.go
    /// ErrInteractiveAuthRequired).
    fn check_startup_auth(
        &self,
        tag: &str,
        node: Arc<dyn adapter::Endpoint>,
    ) -> Result<Arc<dyn adapter::Endpoint>, CoreError> {
        if !current_building_stack().is_empty() && !node.is_ready() {
            if let Some(broker) = node.auth_broker() {
                if broker.has_pending() {
                    return Err(msg(format!(
                        "interactive authentication required: endpoint {tag} is waiting for authentication"
                    )));
                }
            }
        }
        Ok(node)
    }

    /// Build and register one endpoint node. Runs at most
    /// once per tag at a time (single-flight claim in
    /// `endpoint_node`); the registry lock is taken only
    /// briefly to publish the finished node.
    async fn build_endpoint_node(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<Arc<dyn adapter::Endpoint>, CoreError> {
        let host = self.host();
        let endpoint = self
            .endpoint_clone(tag)
            .ok_or_else(|| msg(format!("unknown endpoint: {tag}")))?;
        let endpoint = &endpoint;
        // api Subscribe*Status record: connecting until the
        // synchronous tunnel setup returns.
        host.record_endpoint_status(
            tag,
            adapter::EndpointStatus {
                state: "connecting".into(),
                ..Default::default()
            },
        );
        if matches!(
            endpoint.kind,
            common::EndpointKind::OpenConnect(_)
                | common::EndpointKind::OpenVpnClient(_)
                | common::EndpointKind::IkeV2Client(_)
        ) {
            let mut first = None;
            let broker = if matches!(endpoint.kind, common::EndpointKind::IkeV2Client(_)) {
                // Preserve the synchronous initial IKE_AUTH and Delete hook.
                match host.build_endpoint(tag, endpoint).await {
                    Ok(built) => first = Some(built),
                    Err(error) => {
                        vpn_error(host.as_ref(), tag, &error.to_string());
                        return Err(error);
                    }
                }
                None
            } else {
                host.validate_async_vpn(tag, endpoint)?;
                let broker = adapter::AuthChallengeBroker::new();
                host.register_vpn_auth_broker(tag, broker.clone());
                Some(broker)
            };
            let (inner_tx, inner) = tokio::sync::watch::channel(None);
            let (stop, mut stopped) = tokio::sync::watch::channel(false);
            let placeholder = Arc::new(AsyncVpnEndpoint {
                tag: tag.into(),
                broker,
                inner,
                stop,
                keep_idle: Mutex::new(host.endpoint_keep_idle(tag)),
            });
            if let Some((node, addresses, mtu)) = &first {
                placeholder.publish(
                    host.as_ref(),
                    &inner_tx,
                    node.clone(),
                    addresses.clone(),
                    *mtu,
                );
            }
            host.lock_endpoint_registry()
                .await
                .insert(tag.into(), placeholder.clone());
            let owner = Arc::downgrade(&placeholder);
            let host = Arc::downgrade(&host);
            let endpoint = endpoint.clone();
            runtime::spawn_scoped(async move {
                tokio::select! {
                    biased;
                    _ = stopped.changed()=>{},
                    _ = supervise_vpn(owner,host,endpoint,first.map(|v|v.0),inner_tx)=>{},
                }
            });
            return Ok(placeholder);
        }
        let started = host.build_endpoint(tag, endpoint).await;
        let (node, addresses, mtu) = match started {
            Ok(started) => started,
            Err(error) => {
                host.record_endpoint_status(
                    tag,
                    adapter::EndpointStatus {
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
        host.record_endpoint_status(
            tag,
            adapter::EndpointStatus {
                state: "connected".into(),
                connected_since: common::unix_now(),
                addresses,
                dns,
                mtu,
                ..Default::default()
            },
        );
        // Reference-manager keep-idle policy at registration
        // (on-demand endpoints suspend when unreferenced).
        node.set_keep_idle_connections(host.endpoint_keep_idle(tag));
        {
            let mut clients = host.lock_endpoint_registry().await;
            clients.insert(tag.to_string(), node.clone());
        }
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
        let mut dynamic: Vec<String> = self.host().dynamic_endpoint_tags();
        dynamic.sort();
        tags.extend(dynamic);
        for tag in tags {
            self.endpoint_node(&tag).await?;
        }
        // Reference manager initial update (route/reference.go
        // Start at StartStateStarted): unreferenced on-demand
        // endpoints suspend, referenced ones stay up.
        self.host().update_references();
        Ok(())
    }

    pub async fn dial_endpoint(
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
            .host()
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

    pub async fn listen_packet_endpoint(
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
            host: self.host_weak(),
            resolver,
            inbound: tag.to_string(),
        }))
    }
}
