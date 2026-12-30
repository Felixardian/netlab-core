//! Service domain state and assembly.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `service/` + `include/registry.go` service
//!   runtimes (see `service_runtime/`);
//!   `experimental/clashapi`, `experimental/cachefile`,
//!   `experimental/clashmode`, `common/ntp` (see
//!   `services/`); `common/certificate` providers —
//!   ACME / Cloudflare Origin CA / tailscale (see
//!   `cert_provider.rs`).

use crate::host::ServiceHost;
use crate::service_runtime::{EndpointStatusRecord, OomState, SsmState, UsbipDynamicHost};
use crate::services::{CacheFile, ExternalUiState, NtpClose, NtpStatus, ObservabilityState};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, Weak};

/// Service domain state (Phase 3a ServiceState, 18
/// fields, moved whole in Phase 3g-1) plus the
/// injected configuration snapshot, shared logger /
/// per-box scope handles, start timestamp and host
/// contract. The engine owns the manager and injects
/// itself weakly as [`ServiceHost`]; long-lived
/// service listener/background roots hold the host
/// strong for their lifetime, preserving the former
/// `Arc<Engine>` keep-alive semantics, while
/// weak-capture loops (NTP ticker, certificate
/// renewal, cache flush) keep their former
/// weak-engine exit behavior.
pub struct ServiceManager {
    pub(crate) clash_mode: Mutex<String>,
    pub(crate) mode_change: Mutex<()>,
    pub(crate) mode_list: Vec<String>,
    pub(crate) cache_file: Mutex<Option<Arc<CacheFile>>>,
    pub(crate) services_started: Mutex<bool>,
    pub(crate) clash_api_addr: Mutex<Option<SocketAddr>>,
    pub(crate) ntp_status: Mutex<NtpStatus>,
    /// Current NTP ticker generation's Close token
    /// (sing common/ntp Service.Close); None before
    /// start_ntp.
    pub(crate) ntp_close: Mutex<Option<Arc<NtpClose>>>,
    pub(crate) service_addrs: Mutex<HashMap<String, SocketAddr>>,
    pub(crate) ssm_states: Mutex<HashMap<String, Arc<SsmState>>>,
    pub(crate) oom_state: Arc<OomState>,
    pub(crate) credential_proxy_upstream: Mutex<HashMap<String, String>>,
    /// api Subscribe*Status endpoint records by tag.
    pub(crate) endpoint_status: Mutex<HashMap<String, EndpointStatusRecord>>,
    /// Interactive-auth brokers of running VPN client
    /// endpoints by tag (adapter.VPNAuthEndpoint); a
    /// pending challenge on the broker means
    /// auth-pending status.
    pub(crate) vpn_auth_brokers: Mutex<HashMap<String, Arc<adapter::AuthChallengeBroker>>>,
    /// Dynamic usbip devices provided via
    /// ProvideUSBDevices, by usbip-server service tag.
    pub(crate) usbip_dynamic: Mutex<HashMap<String, Arc<UsbipDynamicHost>>>,
    /// experimental.observability state, constructed
    /// at start_services when enabled
    /// (observability.New).
    pub(crate) observability: Mutex<Option<Arc<ObservabilityState>>>,
    pub(crate) restart_in_progress: AtomicBool,
    /// clash_api external UI download state (server.go
    /// lastEtag/lastUpdated + updateAccess).
    pub(crate) external_ui_state: Mutex<ExternalUiState>,
    pub(crate) external_ui_lock: tokio::sync::Mutex<()>,
    /// Configuration snapshot injected at assembly
    /// (transitional option dependency, registered in
    /// Cargo.toml; same shape as the other domain
    /// managers' snapshots).
    pub(crate) options: Arc<common::Options>,
    pub(crate) logger: Arc<common::Logger>,
    /// Per-box context scope (certificate store + NTP
    /// TimeService), shared handle injected at
    /// assembly; never shared with another engine.
    pub(crate) scope: runtime::EngineScope,
    pub(crate) started_at: u64,
    host: Mutex<Option<Weak<dyn ServiceHost>>>,
    self_weak: Mutex<Weak<ServiceManager>>,
}

impl ServiceManager {
    /// Assemble the service domain from the
    /// configuration snapshot and shared handles.
    /// `clash_mode`/`mode_list` are the engine's
    /// initial clashmode calculation
    /// (experimental/clashmode), `started_at` the
    /// engine construction timestamp.
    pub fn new(
        options: Arc<common::Options>,
        logger: Arc<common::Logger>,
        scope: runtime::EngineScope,
        clash_mode: String,
        mode_list: Vec<String>,
        started_at: u64,
    ) -> Arc<Self> {
        let manager = Arc::new(Self {
            clash_mode: Mutex::new(clash_mode),
            mode_change: Mutex::new(()),
            mode_list,
            cache_file: Mutex::new(None),
            services_started: Mutex::new(false),
            clash_api_addr: Mutex::new(None),
            ntp_status: Mutex::new(NtpStatus::default()),
            ntp_close: Mutex::new(None),
            service_addrs: Mutex::new(HashMap::new()),
            ssm_states: Mutex::new(HashMap::new()),
            oom_state: Arc::new(OomState::default()),
            credential_proxy_upstream: Mutex::new(HashMap::new()),
            endpoint_status: Mutex::new(HashMap::new()),
            vpn_auth_brokers: Mutex::new(HashMap::new()),
            usbip_dynamic: Mutex::new(HashMap::new()),
            observability: Mutex::new(None),
            restart_in_progress: AtomicBool::new(false),
            external_ui_state: Mutex::new(ExternalUiState::default()),
            external_ui_lock: tokio::sync::Mutex::new(()),
            options,
            logger,
            scope,
            started_at,
            host: Mutex::new(None),
            self_weak: Mutex::new(Weak::new()),
        });
        *manager.self_weak.lock().unwrap() = Arc::downgrade(&manager);
        manager
    }

    /// Install the host contract. Called by the
    /// engine once, immediately after its own Arc
    /// exists and before inline providers load, so no
    /// service work can observe a manager without a
    /// host.
    pub fn set_host(&self, host: Weak<dyn ServiceHost>) {
        *self.host.lock().unwrap() = Some(host);
    }

    /// The host contract. Panics only if the engine
    /// was dropped while detached service work still
    /// runs without holding the host strong — every
    /// long-lived root capture site holds it, as the
    /// former Arc<Engine> captures did.
    pub fn host(&self) -> Arc<dyn ServiceHost> {
        self.host
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade)
            .expect("service manager used after engine dropped")
    }

    /// Run `future` with the engine's per-box scope
    /// current (former Engine::scoped). The host is
    /// held strong for the whole future, as the former
    /// Arc<Engine> entry points kept the engine alive.
    pub(crate) async fn scoped<T>(
        &self,
        future: std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + '_>>,
    ) -> T {
        let host = self.host();
        let scope = self.scope.clone();
        runtime::with_engine_scope(
            scope,
            Box::pin(async move {
                let _host = host;
                future.await
            }),
        )
        .await
    }

    // -- Engine assembly records (tunnel host side) --

    /// Record one endpoint status transition (api
    /// Subscribe*Status records).
    pub fn record_endpoint_status(&self, tag: &str, record: EndpointStatusRecord) {
        self.endpoint_status
            .lock()
            .unwrap()
            .insert(tag.to_string(), record);
    }

    /// Recorded endpoint status snapshot by tag
    /// (api Subscribe*Status state query).
    pub fn endpoint_status_record(&self, tag: &str) -> Option<EndpointStatusRecord> {
        self.endpoint_status.lock().unwrap().get(tag).cloned()
    }

    pub fn register_vpn_auth_broker(&self, tag: &str, broker: Arc<adapter::AuthChallengeBroker>) {
        self.vpn_auth_brokers
            .lock()
            .unwrap()
            .insert(tag.to_string(), broker);
    }

    pub fn remove_vpn_auth_broker(&self, tag: &str) {
        self.vpn_auth_brokers.lock().unwrap().remove(tag);
    }

    pub fn vpn_auth_broker_current(
        &self,
        tag: &str,
        broker: &Arc<adapter::AuthChallengeBroker>,
    ) -> bool {
        self.vpn_auth_brokers
            .lock()
            .unwrap()
            .get(tag)
            .is_some_and(|registered| Arc::ptr_eq(registered, broker))
    }

    /// oom-killer pressure flag handle (endpoint
    /// keep-idle checks read it).
    pub fn oom_pressure_flag(&self) -> Arc<std::sync::atomic::AtomicU8> {
        self.oom_state.pressure.clone()
    }

    /// Arm the oom-killer growth-rate baseline at the next
    /// poll (detail batch 6; official timer_darwin.go arms
    /// it from the OS pressure callback — here the host
    /// critical-trim signal is that callback). No-op when
    /// no oom-killer service is running: the flag is simply
    /// consumed by the next loop that starts.
    pub fn arm_oom_baseline(&self) {
        self.oom_state
            .arm_baseline
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}
