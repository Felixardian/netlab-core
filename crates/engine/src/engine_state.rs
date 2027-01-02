// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Phase 3a:
/// Engine's 97 fields split by ownership into domain State
/// sub-structures. Engine holds only the eight domain handles
/// plus instance-lifecycle/host-hook fields; every field
/// access goes through its domain handle, so each State can
/// move with its methods into its domain crate in Phase
/// 3b-3g. Pure move: field types, defaults, error and
/// concurrency/cancellation semantics unchanged.
pub struct Engine {
    pub(crate) trim_gate: Mutex<common::TrimGate>,
    pub(crate) dns: Arc<dns::DnsRouter>,
    pub(crate) group: Arc<group::GroupManager>,
    /// Provider-injected dynamic nodes, built/stored by
    /// the engine registry behind the group domain's
    /// factory interface (Phase 3d).
    pub(crate) dynamic_nodes: DynamicNodeRegistryState,
    pub(crate) route: Arc<route::RouteManager>,
    pub(crate) tunnel: Arc<tunnel::TunnelManager>,
    pub(crate) dial_gate: common::dial_gate::DialGate,
    pub(crate) proto_cache: ProtoCacheState,
    pub(crate) http_client: http_client::HttpClientState<protocol::HttpClient>,
    pub(crate) service: Arc<service::ServiceManager>,
    pub(crate) platform: PlatformState,
    pub(crate) weak: Mutex<std::sync::Weak<Engine>>,
    /// The one shared configuration snapshot: engine and
    /// the route/tunnel/service/dns domain managers all
    /// hold this same Arc (options are immutable after
    /// construct; formerly each manager deep-cloned the
    /// whole Options, four resident copies).
    pub(crate) options: Arc<Options>,
    /// Positions in options.outbounds sorted by tag, empty for small snapshots.
    pub(crate) static_outbound_order: Arc<[usize]>,
    /// Per-box context scope (box.go service registrations):
    /// this engine's certificate store + NTP TimeService.
    /// Installed as the task-local current scope around
    /// engine entry points and propagated to spawned tasks
    /// via `runtime::spawn_scoped`; never shared with another
    /// engine in the same process.
    pub(crate) scope: runtime::EngineScope,
    pub(crate) startup_claimed: std::sync::atomic::AtomicBool,
    /// Certificate store construction error from Engine::new
    /// (box.New eager-load gate), surfaced at start_services
    /// like `logger_error` because `new` is infallible.
    pub(crate) cert_store_error: Mutex<Option<String>>,
    pub(crate) logger: Arc<common::Logger>,
    pub(crate) logger_error: Mutex<Option<String>>,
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
    pub(crate) config_reload_checker: Mutex<Option<adapter::ConfigReloadChecker>>,
    pub(crate) config_reload_notify: Arc<tokio::sync::Notify>,
    pub(crate) clash_mode_hook: Mutex<Option<adapter::ClashModeHook>>,
    pub(crate) select_hook: Mutex<Option<adapter::SelectHook>>,
}

/// proto_cache domain state (Phase 3a; 11 fields).
pub(crate) struct ProtoCacheState {
    pub(crate) interface_history: Mutex<HashMap<String, Arc<net::socket::InterfaceHistory>>>,
    pub(crate) inbound_replay: adapter::InboundReplay,
    pub(crate) anytls_clients: Mutex<HashMap<String, Arc<anytls::AnyTlsClient>>>,
    pub(crate) mux_clients: Mutex<HashMap<String, Arc<transport::mux::MuxClient>>>,
    /// Pooled v2ray grpc/http/quic sessions by pool key
    /// (server + detour leaf + tls/transport/dialer identity),
    /// single-flight establishment; see
    /// transport::stream::pool. Keyed by identity rather than
    /// outbound tag because dial_transport_stream is shared by
    /// every protocol outbound (and sip003 v2ray-plugin): two
    /// outbounds with identical server/tls/transport/detour
    /// safely share one session, a selector switch changes
    /// the leaf and therefore the key.
    pub(crate) v2ray_pools: Mutex<HashMap<String, Arc<transport::stream::V2rayPool>>>,
    pub(crate) vless_encryption:
        Mutex<HashMap<String, Option<Arc<proto::outbound::encryption::VlessEncryption>>>>,
    /// Per-inbound-tag VLESS decryption server instances; the
    /// ticket/session table must persist across connections.
    pub(crate) vless_decryption:
        Mutex<HashMap<String, Option<Arc<proto::outbound::encryption::VlessDecryption>>>>,
    pub(crate) ssh_clients: Mutex<HashMap<String, Arc<ssh::SshClient>>>,
    pub(crate) snell_clients: Mutex<HashMap<String, Arc<snell::SnellClient>>>,
    pub(crate) tor_clients: tokio::sync::Mutex<
        HashMap<String, Arc<tokio::sync::OnceCell<Arc<proto::outbound::tor::TorClient>>>>,
    >,
    pub(crate) naive_clients: Mutex<HashMap<String, Arc<naive::NaiveClient>>>,
    pub(crate) quic_clients: Mutex<HashMap<String, Arc<quic::QuicCache>>>,
    pub(crate) wg_clients: tokio::sync::Mutex<HashMap<String, Arc<dyn adapter::Endpoint>>>,
    /// Concrete tailscale endpoints by tag (same allocations
    /// as in wg_clients) for the DNS transport / certificate
    /// provider downcast.
    pub(crate) tailscale_nodes: Mutex<HashMap<String, Arc<endpoint::tailscale::TailscaleEndpoint>>>,
    /// Concrete WireGuard endpoints by tag (same allocations
    /// as in wg_clients) so a derived peer-selection
    /// endpoint (`base[peer=p]`) builds from the shared
    /// base device instead of starting a second one.
    pub(crate) wg_nodes: Mutex<HashMap<String, Arc<endpoint::wireguard::WgEndpoint>>>,
    /// Lazy tailcat outbound clients by tag
    /// (protocol/tailscale/tailcat_outbound.go node cache).
    pub(crate) tailcat_clients: Mutex<HashMap<String, Arc<endpoint::tailcat::TailcatClient>>>,
    /// Running tailcat inbound servers by tag (kept alive;
    /// verify_client_inbound reads user keys from options).
    pub(crate) tailcat_servers: Mutex<HashMap<String, Arc<endpoint::tailcat::TailcatServer>>>,
}

/// platform domain state (Phase 3a; 7 fields).
pub(crate) struct PlatformState {
    /// common/netns manager state: construction error
    /// (box.New), holder command (`sing-box run` only),
    /// created unshare holders, Initialize-stage latch.
    pub(crate) netns_error: Mutex<Option<String>>,
    pub(crate) netns_holder_args: Mutex<Vec<String>>,
    pub(crate) netns_holders: Mutex<Vec<platform::netns::NetnsHolder>>,
    pub(crate) netns_started: Mutex<bool>,
    /// Applied `set_system_proxy` guards (mixed/http inbounds,
    /// IN-17); restored in reverse order on stop/drop.
    pub(crate) system_proxies: Mutex<Vec<platform::system_proxy::SystemProxyGuard>>,
    pub(crate) owner_finder: Mutex<Option<adapter::OwnerFinder>>,
    pub(crate) owner_generation: std::sync::atomic::AtomicU64,
    pub(crate) owner_cache: Mutex<HashMap<adapter::OwnerCacheKey, CachedOwner>>,
}

// Group connection interruption types and the
// GROUP_CHAIN task-local live in adapter::group
// (Phase 3d); the per-group connection table lives in
// the group crate. EXCHANGE_DIAL_DEPTH /
// with_exchange_dial_guard live in adapter (Phase 3c)
// so the dns crate and the engine dial path share one
// recursion depth (cap 48, unchanged).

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

impl Drop for Engine {
    fn drop(&mut self) {
        tls::cert_provider::unregister_scope(self.scope.id());
        // IN-17 safety net: restore set_system_proxy even when
        // the host drops the engine without an explicit stop
        // (reload creates a fresh engine; restore only touches
        // values still equal to ours).
        // NTP Close hook: stop the ticker loop now rather
        // than at its next wake check.
        self.service.close_ntp_if_unpoisoned();
        if let Ok(mut guards) = self.platform.system_proxies.lock() {
            for guard in guards.drain(..).collect::<Vec<_>>().iter().rev() {
                guard.restore();
            }
        }
    }
}

/// A hit promotes recency without extending the 200 ms ownership lifetime.
pub(crate) struct CachedOwner {
    pub(crate) result: adapter::OwnerCacheValue,
    pub(crate) last_used: std::time::Instant,
}
