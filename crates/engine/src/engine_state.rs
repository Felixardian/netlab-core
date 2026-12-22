// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Rule UUID (route/rule/rule_abstract.go: uuid.NewString at
/// rule construction). Random v4 from /dev/urandom, with a
/// time/pid/counter hash fallback where urandom is unavailable.
pub(crate) fn new_rule_uuid() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut bytes = [0u8; 16];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut file| {
            use std::io::Read;
            file.read_exact(&mut bytes)
        })
        .is_ok();
    if !filled {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ ((std::process::id() as u64) << 32)
            ^ COUNTER.fetch_add(0x9e3779b97f4a7c15, Ordering::Relaxed);
        let mut state = seed | 1;
        for byte in &mut bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state >> 32) as u8;
        }
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Process find level (common/process FindLevel): 0 none,
/// 1 owner (process_name/package/user), 2 path
/// (process_path/process_path_regex, or route.find_process).
pub(crate) fn conditions_find_process_level(conditions: &option::Conditions) -> u8 {
    if !conditions.process_path.is_empty() || !conditions.process_path_regex.is_empty() {
        2
    } else if !conditions.process_name.is_empty()
        || !conditions.package_name.is_empty()
        || !conditions.package_name_regex.is_empty()
        || !conditions.user.is_empty()
        || !conditions.user_id.is_empty()
    {
        1
    } else {
        0
    }
}

pub(crate) fn rule_find_process_level(rule: &option::Rule) -> u8 {
    match rule {
        option::Rule::Default { conditions, .. } => conditions_find_process_level(conditions),
        option::Rule::Logical { rules, .. } => {
            rules.iter().map(rule_find_process_level).max().unwrap_or(0)
        }
    }
}

pub(crate) fn dns_rule_find_process_level(rule: &option::DnsRule) -> u8 {
    match rule {
        option::DnsRule::Default { conditions, .. } => conditions_find_process_level(conditions),
        option::DnsRule::Logical { rules, .. } => rules
            .iter()
            .map(dns_rule_find_process_level)
            .max()
            .unwrap_or(0),
    }
}

pub(crate) fn headless_find_process_level(rule: &option::HeadlessRule) -> u8 {
    match rule {
        option::HeadlessRule::Default(conditions) => conditions_find_process_level(conditions),
        option::HeadlessRule::Logical { rules, .. } => rules
            .iter()
            .map(headless_find_process_level)
            .max()
            .unwrap_or(0),
    }
}

pub(crate) fn rule_needs_gateway_mac(rule: &option::Rule) -> bool {
    match rule {
        option::Rule::Default { conditions, .. } => !conditions.gateway_mac_address.is_empty(),
        option::Rule::Logical { rules, .. } => rules.iter().any(rule_needs_gateway_mac),
    }
}

pub(crate) fn dns_rule_needs_gateway_mac(rule: &option::DnsRule) -> bool {
    match rule {
        option::DnsRule::Default { conditions, .. } => !conditions.gateway_mac_address.is_empty(),
        option::DnsRule::Logical { rules, .. } => rules.iter().any(dns_rule_needs_gateway_mac),
    }
}

/// Phase 3a (docs/architecture-phase3-audit.md §2/§5.1):
/// Engine's 97 fields split by ownership into domain State
/// sub-structures. Engine holds only the eight domain handles
/// plus instance-lifecycle/host-hook fields; every field
/// access goes through its domain handle, so each State can
/// move with its methods into its domain crate in Phase
/// 3b-3g. Pure move: field types, defaults, error and
/// concurrency/cancellation semantics unchanged.
pub struct Engine {
    pub(crate) dns: EngineDnsState,
    pub(crate) group: GroupState,
    pub(crate) route: RouteState,
    pub(crate) tunnel: TunnelState,
    pub(crate) proto_cache: ProtoCacheState,
    pub(crate) http_client: HttpClientState,
    pub(crate) service: ServiceState,
    pub(crate) platform: PlatformState,
    pub(crate) weak: Mutex<std::sync::Weak<Engine>>,
    pub(crate) options: Options,
    /// Per-box context scope (box.go service registrations):
    /// this engine's certificate store + NTP TimeService.
    /// Installed as the task-local current scope around
    /// engine entry points and propagated to spawned tasks
    /// via `runtime::spawn_scoped`; never shared with another
    /// engine in the same process.
    pub(crate) scope: runtime::EngineScope,
    /// Certificate store construction error from Engine::new
    /// (box.New eager-load gate), surfaced at start_services
    /// like `logger_error` because `new` is infallible.
    pub(crate) cert_store_error: Mutex<Option<String>>,
    pub(crate) logger: Arc<common::Logger>,
    pub(crate) logger_error: Mutex<Option<String>>,
    pub(crate) started_at: u64,
    /// Host platform interface present (libbox ffi): clash
    /// API /restart is not mounted then (clashapi/server.go
    /// PlatformInterface check).
    pub(crate) platform_host: AtomicBool,
    /// adapter.ConfigChecker (cmd_run.go registers it only for
    /// `sing-box run`): clash PUT /configs reload is mounted
    /// only when a checker is installed; the checker re-reads
    /// and prechecks the startup config files, then
    /// `config_reload_notify` wakes the run loop like SIGHUP
    /// (route/router.go Reload -> reloadChan).
    pub(crate) config_reload_checker: Mutex<Option<host::ConfigReloadChecker>>,
    pub(crate) config_reload_notify: Arc<tokio::sync::Notify>,
    pub(crate) clash_mode_hook: Mutex<Option<host::ClashModeHook>>,
    pub(crate) select_hook: Mutex<Option<host::SelectHook>>,
}

/// dns domain state (Phase 3a; 6 fields).
pub(crate) struct EngineDnsState {
    pub(crate) dns_state: dns::DnsState,
    /// DNS rule UUIDs + disabled state, same abstractRule
    /// mechanism (clash API lists DNS rules before route rules
    /// and PUT /rules/{uuid} searches both).
    pub(crate) dns_rule_uuids: Vec<String>,
    pub(crate) dns_rule_disabled: Vec<std::sync::atomic::AtomicBool>,
    /// resolved service per-link DNS state (SetLink* writes,
    /// resolved DNS transport reads; service/resolved).
    pub(crate) resolved_links: Arc<dns::ResolvedLinksState>,
    /// libbox LocalDNSTransport host callback (Android local DNS
    /// must not loop into the TUN through the system resolver).
    pub(crate) local_dns_transport: Mutex<Option<common::LocalDnsTransport>>,
    /// Host requires the platform local DNS transport (ffi sets
    /// this on Android); a local server without the callback
    /// then fails explicitly instead of self-looping.
    pub(crate) require_local_dns_transport: AtomicBool,
}

/// group domain state (Phase 3a; 18 fields).
pub(crate) struct GroupState {
    pub(crate) selections: Mutex<HashMap<String, String>>,
    /// Manual URLTest delays for selector/loadbalance groups
    /// (libbox URLTest probes any group; history shown in UI).
    pub(crate) manual_delays: Mutex<HashMap<String, HashMap<String, u16>>>,
    /// common/urltest HistoryStorage: last probe per tag,
    /// `Some((unix_ms, delay))` on success, `None` when the
    /// last probe failed (history deleted upstream; the
    /// tombstone keeps clash `alive` truthful). Absent =
    /// never probed.
    pub(crate) urltest_history: Mutex<HashMap<String, Option<(i64, u16)>>>,
    pub(crate) urltest: HashMap<String, Arc<urltest::UrlTestState>>,
    pub(crate) loadbalance: HashMap<String, Arc<urltest::LoadBalanceState>>,
    /// Existing connections per selector/urltest group, for
    /// interrupt_exist_connections (common/interrupt.Group).
    pub(crate) group_connections: Mutex<HashMap<String, Vec<GroupConnection>>>,
    /// Provider-injected nodes by full tag (`<provider>/<node>`).
    pub(crate) dynamic: Mutex<HashMap<String, option::Outbound>>,
    /// Provider-injected endpoints by full tag (adapter/provider
    /// DynamicEndpointManager; wireguard/masque/openvpn/openconnect/
    /// ikev2 client endpoints from subscriptions/inline providers).
    pub(crate) dynamic_endpoints: Mutex<HashMap<String, option::Endpoint>>,
    /// Provider endpoint tags whose running node must be dropped
    /// on next use (replaced/removed by a provider update; the
    /// update path is synchronous and cannot take wg_clients).
    pub(crate) stale_endpoints: Mutex<HashSet<String>>,
    pub(crate) providers_state: Mutex<HashMap<String, provider::ProviderState>>,
    pub(crate) providers_updating: Mutex<HashMap<String, std::time::Instant>>,
    pub(crate) providers_started: std::sync::atomic::AtomicBool,
    /// Set when start_providers finishes its initial load
    /// (success or failure); NTP first sync through a
    /// provider-dependent detour waits on this instead of
    /// resolving against not-yet-loaded provider nodes.
    /// Reset by close_providers for the next generation.
    pub(crate) providers_initial_loaded: std::sync::atomic::AtomicBool,
    pub(crate) providers_initial_notify: tokio::sync::Notify,
    /// Cancellation generation for provider background tasks and
    /// in-flight fetches (reF1nd remote.go ctx/cancel on Close).
    /// close_providers cancels the current generation; a later
    /// start_providers installs a fresh one, so tasks from the
    /// old generation stay cancelled and cannot write back
    /// nodes/cache after stop or reload.
    pub(crate) providers_cancel: Mutex<Arc<provider::ProviderCancel>>,
    /// Per-provider ticker reset signals: a successful manual
    /// update resets the remote update ticker (remote.go
    /// Update -> ticker.Reset).
    pub(crate) provider_ticker_resets: Mutex<HashMap<String, Arc<tokio::sync::Notify>>>,
    /// Join handles of provider background loops (update /
    /// watcher / health / initial retry), so close can join
    /// them instead of only cancelling and hoping.
    pub(crate) provider_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    pub(crate) provider_load_error: Mutex<Option<String>>,
}

/// route domain state (Phase 3a; 14 fields).
pub(crate) struct RouteState {
    pub(crate) geo_db: Mutex<geo::GeoDb>,
    pub(crate) rule_sets_state: ruleset::RuleSetsState,
    pub(crate) rule_sets_started: Mutex<bool>,
    /// Rule-set background lifecycle: one updater/watcher per
    /// tag per generation. A failed start cancels the
    /// generation (loops exit on the notify) and clears the
    /// registry, so a retry cannot stack duplicate updaters.
    pub(crate) rule_sets_generation: Mutex<u64>,
    pub(crate) rule_set_loops: Mutex<HashMap<String, u64>>,
    pub(crate) rule_sets_cancel: Mutex<Arc<tokio::sync::Notify>>,
    /// Per-tag fetch gate (official rule_set_remote.go
    /// fetchGate): concurrent refreshes queue, not reject.
    pub(crate) rule_sets_fetch_locks:
        Mutex<HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
    pub(crate) host_environment: Mutex<common::HostEnvironment>,
    /// Reject flood protection (route/rule/rule_action.go): trigger
    /// times per rule, keyed ("route"|"dns", rule index); after 50
    /// triggers in 30s the method is overwritten to drop unless
    /// the rule sets no_drop.
    pub(crate) reject_triggers:
        Mutex<HashMap<(&'static str, usize), std::collections::VecDeque<std::time::Instant>>>,
    /// Route rule UUIDs + disabled state (route/rule/
    /// rule_abstract.go abstractRule; clash API GET /rules and
    /// PUT /rules/{uuid} toggle). One entry per top-level rule.
    pub(crate) rule_uuids: Vec<String>,
    pub(crate) rule_disabled: Vec<std::sync::atomic::AtomicBool>,
    /// Static find-process level from route.find_process and
    /// route/DNS rule conditions (route/router.go NewRouter),
    /// plus the loaded rule-sets' level (updateRuleSetFindProcessLevel).
    pub(crate) static_find_process_level: u8,
    pub(crate) rule_set_find_process_level: std::sync::atomic::AtomicU8,
    /// Any route/DNS rule carries gateway_mac_address, so
    /// with_host_environment resolves the system gateway
    /// MACs (route/network_environment.go update loop).
    pub(crate) needs_gateway_mac: bool,
}

/// tunnel domain state (Phase 3a; 9 fields).
pub(crate) struct TunnelState {
    pub(crate) udp_sessions: Arc<udp::UdpSessions>,
    pub(crate) connections: Mutex<HashMap<String, Arc<services::ConnectionInfo>>>,
    pub(crate) connection_seq: AtomicU64,
    pub(crate) traffic_up: Arc<AtomicU64>,
    pub(crate) traffic_down: Arc<AtomicU64>,
    /// v2ray_api stats counters by v2ray counter name.
    pub(crate) stats_counters: Mutex<HashMap<String, Arc<AtomicU64>>>,
    /// Closed connections retained for observability recent
    /// queries (trafficcontrol closedConnections).
    pub(crate) recent_connections: Mutex<std::collections::VecDeque<Arc<services::ConnectionInfo>>>,
    /// Bridge outbound backends by tag (protocol/bridge),
    /// started before TUN inbounds.
    pub(crate) bridge_ports: Mutex<HashMap<String, Arc<dyn adapter::FlowPort>>>,
    pub(crate) bridge_started: Mutex<bool>,
}

/// proto_cache domain state (Phase 3a; 11 fields).
pub(crate) struct ProtoCacheState {
    pub(crate) anytls_clients: Mutex<HashMap<String, Arc<anytls::AnyTlsClient>>>,
    pub(crate) mux_clients: Mutex<HashMap<String, Arc<transport::mux::MuxClient>>>,
    pub(crate) vless_encryption:
        Mutex<HashMap<String, Option<Arc<proto::outbound::encryption::VlessEncryption>>>>,
    /// Per-inbound-tag VLESS decryption server instances; the
    /// ticket/session table must persist across connections.
    pub(crate) vless_decryption:
        Mutex<HashMap<String, Option<Arc<proto::outbound::encryption::VlessDecryption>>>>,
    pub(crate) ssh_clients: Mutex<HashMap<String, Arc<ssh::SshClient>>>,
    pub(crate) snell_clients: Mutex<HashMap<String, Arc<snell::SnellClient>>>,
    pub(crate) tor_clients:
        tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::OnceCell<Arc<tor::TorClient>>>>>,
    pub(crate) naive_clients: Mutex<HashMap<String, Arc<naive::NaiveClient>>>,
    pub(crate) quic_clients: Mutex<HashMap<String, Arc<quic::QuicCache>>>,
    pub(crate) wg_clients: tokio::sync::Mutex<HashMap<String, Arc<dyn adapter::Endpoint>>>,
    /// Concrete tailscale endpoints by tag (same allocations
    /// as in wg_clients) for the DNS transport / certificate
    /// provider downcast.
    pub(crate) tailscale_nodes: Mutex<HashMap<String, Arc<endpoint::tailscale::TailscaleEndpoint>>>,
}

/// http_client domain state (Phase 3a; 2 fields).
pub(crate) struct HttpClientState {
    pub(crate) http_clients: Mutex<HashMap<String, Arc<protocol::HttpClient>>>,
    /// Shared http_client transports by tag (common/httpclient
    /// manager sharedTransports + implicit default): connection
    /// pools, HTTP/2 fallback memory, HTTP/3 broken backoff.
    pub(crate) http_transports: Mutex<HashMap<String, Arc<http_client::SharedHttpTransport>>>,
}

/// service domain state (Phase 3a; 18 fields).
pub(crate) struct ServiceState {
    pub(crate) clash_mode: Mutex<String>,
    pub(crate) mode_list: Vec<String>,
    pub(crate) cache_file: Mutex<Option<Arc<services::CacheFile>>>,
    pub(crate) services_started: Mutex<bool>,
    pub(crate) clash_api_addr: Mutex<Option<SocketAddr>>,
    pub(crate) ntp_status: Mutex<services::NtpStatus>,
    /// Current NTP ticker generation's Close token (sing
    /// common/ntp Service.Close); None before start_ntp.
    pub(crate) ntp_close: Mutex<Option<Arc<services::NtpClose>>>,
    pub(crate) service_addrs: Mutex<HashMap<String, SocketAddr>>,
    pub(crate) ssm_states: Mutex<HashMap<String, Arc<service_runtime::SsmState>>>,
    pub(crate) oom_state: Arc<service_runtime::OomState>,
    pub(crate) credential_proxy_upstream: Mutex<HashMap<String, String>>,
    /// api Subscribe*Status endpoint records by tag.
    pub(crate) endpoint_status: Mutex<HashMap<String, service_runtime::EndpointStatusRecord>>,
    /// Interactive-auth brokers of running VPN client
    /// endpoints by tag (adapter.VPNAuthEndpoint); a pending
    /// challenge on the broker means auth-pending status.
    pub(crate) vpn_auth_brokers: Mutex<HashMap<String, Arc<adapter::AuthChallengeBroker>>>,
    /// Dynamic usbip devices provided via ProvideUSBDevices,
    /// by usbip-server service tag.
    pub(crate) usbip_dynamic: Mutex<HashMap<String, Arc<service_runtime::UsbipDynamicHost>>>,
    /// experimental.observability state, constructed at
    /// start_services when enabled (observability.New).
    pub(crate) observability: Mutex<Option<Arc<services::ObservabilityState>>>,
    pub(crate) restart_in_progress: AtomicBool,
    /// clash_api external UI download state (server.go
    /// lastEtag/lastUpdated + updateAccess).
    pub(crate) external_ui_state: Mutex<services::ExternalUiState>,
    pub(crate) external_ui_lock: tokio::sync::Mutex<()>,
}

/// platform domain state (Phase 3a; 7 fields).
pub(crate) struct PlatformState {
    /// common/netns manager state: construction error
    /// (box.New), holder command (`sing-box run` only),
    /// created unshare holders, Initialize-stage latch.
    pub(crate) netns_error: Mutex<Option<String>>,
    pub(crate) netns_holder_args: Mutex<Vec<String>>,
    pub(crate) netns_holders: Mutex<Vec<netns::NetnsHolder>>,
    pub(crate) netns_started: Mutex<bool>,
    /// Applied `set_system_proxy` guards (mixed/http inbounds,
    /// IN-17); restored in reverse order on stop/drop.
    pub(crate) system_proxies: Mutex<Vec<system_proxy::SystemProxyGuard>>,
    pub(crate) owner_finder: Mutex<Option<host::OwnerFinder>>,
    pub(crate) owner_cache: Mutex<HashMap<host::OwnerCacheKey, host::OwnerCacheValue>>,
}

// ---- group connection interruption (common/interrupt) ----
//
// selector.go SelectOutbound / urltest.go performUpdateCheck call
// interruptGroup.Interrupt(interruptExternalConnections) when the
// selection changes. common/interrupt.Group.Interrupt closes
// internal connections always and external ones only when the flag
// is set. External = routed inbound connections (route/route.go
// marks them); DNS client and adapter-internal dials are internal.
//
// Here every dial runs inside a GROUP_CHAIN task-local scope that
// records the selector/urltest groups resolved along the way; the
// resulting stream/packet conn is wrapped in an InterruptStream /
// InterruptPacket registered under each group. Interrupting sets
// the handle: reads see EOF, writes/sends fail, pending packet
// receives wake with an error.

pub(crate) struct GroupConnection {
    pub(crate) handle: std::sync::Weak<InterruptHandle>,
    pub(crate) external: bool,
}

pub(crate) struct InterruptHandle {
    pub(crate) closed: AtomicBool,
    pub(crate) notify: tokio::sync::Notify,
}

impl InterruptHandle {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            closed: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        })
    }
    pub(crate) fn interrupt(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

tokio::task_local! {
    /// (groups resolved in this dial, external flag). Arc<Mutex>
    /// keeps the scope Send across await points.
    pub(crate) static GROUP_CHAIN: Arc<Mutex<(Vec<String>, bool)>>;
}

tokio::task_local! {
    /// DNS exchange <-> dial recursion depth. A DNS detour dial
    /// resolves the node server through DNS, whose detour dials
    /// again...; each leg resets the detour `depth` parameter,
    /// so this task-local is the bound that actually stops a
    /// detour/domain_resolver cycle instead of recursing until
    /// every stage times out.
    pub(crate) static EXCHANGE_DIAL_DEPTH: usize;
}

pub(crate) const EXCHANGE_DIAL_MAX_DEPTH: usize = 48;

/// Run `future` one recursion level deeper; error explicitly
/// past the cap. `what` names the leg for the error message.
pub(crate) async fn with_exchange_dial_guard<F>(
    what: &str,
    future: F,
) -> Result<F::Output, CoreError>
where
    F: std::future::Future,
{
    let depth = EXCHANGE_DIAL_DEPTH.try_with(|d| *d).unwrap_or(0);
    if depth >= EXCHANGE_DIAL_MAX_DEPTH {
        return Err(msg(format!(
            "dns/dial recursion too deep (>{EXCHANGE_DIAL_MAX_DEPTH} at {what}): possible dns detour/domain_resolver cycle"
        )));
    }
    Ok(EXCHANGE_DIAL_DEPTH.scope(depth + 1, future).await)
}

pub(crate) fn group_chain_snapshot() -> Vec<String> {
    GROUP_CHAIN
        .try_with(|chain| chain.lock().unwrap().0.clone())
        .unwrap_or_default()
}

pub(crate) fn record_group_chain(tag: &str) {
    let _ = GROUP_CHAIN.try_with(|chain| {
        let mut chain = chain.lock().unwrap();
        if !chain.0.iter().any(|g| g == tag) {
            chain.0.push(tag.to_string());
        }
    });
}

pub(crate) struct InterruptStream {
    pub(crate) inner: BoxStream,
    pub(crate) handle: Arc<InterruptHandle>,
}

impl tokio::io::AsyncRead for InterruptStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.handle.is_closed() {
            return std::task::Poll::Ready(Ok(())); // EOF
        }
        // Register for interrupt wakeup; without this a switch
        // never wakes a blocked read (notify_waiters with no
        // registered waiter is lost).
        {
            let handle = self.handle.clone();
            let notified = handle.notify.notified();
            tokio::pin!(notified);
            if std::future::Future::poll(notified.as_mut(), cx).is_ready() || handle.is_closed() {
                return std::task::Poll::Ready(Ok(()));
            }
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for InterruptStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.handle.is_closed() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection interrupted by group switch",
            )));
        }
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
}

pub(crate) struct InterruptPacket {
    pub(crate) inner: PacketConn,
    pub(crate) handle: Arc<InterruptHandle>,
}

impl adapter::PacketConnection for InterruptPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return Err(msg("connection interrupted by group switch"));
            }
            self.inner.send_to(payload, dst).await
        })
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return Err(msg("connection interrupted by group switch"));
            }
            tokio::select! {
                _ = self.handle.notify.notified() => {
                    Err(msg("connection interrupted by group switch"))
                }
                result = self.inner.recv_from() => result,
            }
        })
    }
}

/// Packet connection through an endpoint that resolves domain
/// destinations first (common/dialer NewInnerDNSQueryOptions:
/// `inner_domain_resolver` forces the resolver for destinations
/// dialed through the endpoint; unset follows DNS route rules).
/// The inner stacks only accept IP destinations.
pub(crate) struct InnerResolvingPacket {
    pub(crate) inner: PacketConn,
    pub(crate) engine: std::sync::Weak<Engine>,
    pub(crate) resolver: Option<option::DomainResolver>,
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
            let engine = self.engine.upgrade().ok_or_else(|| msg("engine is gone"))?;
            let ips = engine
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
}

/// option/direct.go proxy_protocol: write PROXY protocol
/// v1 (text) or v2 (binary) header for the inbound source.
pub(crate) async fn write_proxy_protocol(
    stream: &mut BoxStream,
    version: u16,
    target: &Target,
    dst: Option<std::net::SocketAddr>,
) -> Result<(), CoreError> {
    let src_ip = target
        .meta
        .source_ip
        .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    let src_port = target.meta.source_port.unwrap_or(0);
    let (dst_ip, dst_port) = match dst {
        Some(addr) => (addr.ip(), addr.port()),
        None => (
            target
                .meta
                .destination_ips
                .first()
                .copied()
                .or_else(|| target.host.parse().ok())
                .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0])),
            target.port,
        ),
    };
    let header: Vec<u8> = match version {
        1 => match (src_ip, dst_ip) {
            (std::net::IpAddr::V4(_), std::net::IpAddr::V4(_)) => {
                format!("PROXY TCP4 {src_ip} {dst_ip} {src_port} {dst_port}\r\n").into_bytes()
            }
            (std::net::IpAddr::V6(_), std::net::IpAddr::V6(_)) => {
                format!("PROXY TCP6 {src_ip} {dst_ip} {src_port} {dst_port}\r\n").into_bytes()
            }
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        },
        _ => {
            let mut out = Vec::new();
            out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
            out.push(0x21); // version 2, PROXY command
            match (src_ip, dst_ip) {
                (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
                    out.push(0x11);
                    out.extend_from_slice(&12u16.to_be_bytes());
                    out.extend_from_slice(&src.octets());
                    out.extend_from_slice(&dst.octets());
                }
                (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
                    out.push(0x21);
                    out.extend_from_slice(&36u16.to_be_bytes());
                    out.extend_from_slice(&src.octets());
                    out.extend_from_slice(&dst.octets());
                }
                _ => {
                    out.push(0x00);
                    out.extend_from_slice(&0u16.to_be_bytes());
                    stream.write_all(&out).await?;
                    return Ok(());
                }
            }
            out.extend_from_slice(&src_port.to_be_bytes());
            out.extend_from_slice(&dst_port.to_be_bytes());
            out
        }
    };
    stream.write_all(&header).await?;
    Ok(())
}

/// HTTP outbound dial parts captured by the connect/http3
/// closures (protocol/http/outbound.go).
#[derive(Clone)]
pub(crate) struct HttpParts {
    pub(crate) server: String,
    pub(crate) server_port: u16,
    pub(crate) tls: Option<option::TlsOptions>,
    pub(crate) detour: Option<String>,
    pub(crate) domain_resolver: Option<option::DomainResolver>,
    pub(crate) quic: option::QuicOptions,
    pub(crate) h3_congestion_control: String,
    pub(crate) connection_rotation_interval: Option<std::time::Duration>,
}

/// Pre-match handoff for an accepted UDP flow:
/// (leaf, matched rule, groups, target).
pub(crate) type AcceptedUdp = (String, Option<usize>, Vec<String>, Option<Target>);

impl Drop for Engine {
    fn drop(&mut self) {
        tls::cert_provider::unregister_scope(self.scope.id());
        // IN-17 safety net: restore set_system_proxy even when
        // the host drops the engine without an explicit stop
        // (reload creates a fresh engine; restore only touches
        // values still equal to ours).
        // NTP Close hook: stop the ticker loop now rather
        // than at its next wake check.
        if let Ok(guard) = self.service.ntp_close.lock() {
            if let Some(close) = guard.as_ref() {
                close.close();
            }
        }
        if let Ok(mut guards) = self.platform.system_proxies.lock() {
            for guard in guards.drain(..).collect::<Vec<_>>().iter().rev() {
                guard.restore();
            }
        }
    }
}
