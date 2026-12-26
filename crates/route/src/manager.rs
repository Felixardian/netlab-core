//! Route domain state and assembly surface.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `route/router.go`: NewRouter find-process level,
//!   rule-set lifecycle, host environment.
//! - `route/rule/rule_abstract.go`: rule UUID/disabled
//!   state (clash API toggle).
//! - `route/rule/rule_action.go`: reject flood
//!   protection window.

use crate::geo::GeoDb;
use crate::host::RouteHost;
use crate::ruleset::{RuleSetState, RuleSetsState};
use common::Options;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// Rule UUID (route/rule/rule_abstract.go: uuid.NewString
/// at rule construction). Random v4 from /dev/urandom,
/// with a time/pid/counter hash fallback where urandom is
/// unavailable.
pub fn new_rule_uuid() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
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
pub fn conditions_find_process_level(conditions: &common::Conditions) -> u8 {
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

pub fn rule_find_process_level(rule: &common::Rule) -> u8 {
    match rule {
        common::Rule::Default { conditions, .. } => conditions_find_process_level(conditions),
        common::Rule::Logical { rules, .. } => {
            rules.iter().map(rule_find_process_level).max().unwrap_or(0)
        }
    }
}

pub fn dns_rule_find_process_level(rule: &common::DnsRule) -> u8 {
    match rule {
        common::DnsRule::Default { conditions, .. } => conditions_find_process_level(conditions),
        common::DnsRule::Logical { rules, .. } => rules
            .iter()
            .map(dns_rule_find_process_level)
            .max()
            .unwrap_or(0),
    }
}

pub fn headless_find_process_level(rule: &common::HeadlessRule) -> u8 {
    match rule {
        common::HeadlessRule::Default(conditions) => conditions_find_process_level(conditions),
        common::HeadlessRule::Logical { rules, .. } => rules
            .iter()
            .map(headless_find_process_level)
            .max()
            .unwrap_or(0),
    }
}

pub fn rule_needs_gateway_mac(rule: &common::Rule) -> bool {
    match rule {
        common::Rule::Default { conditions, .. } => !conditions.gateway_mac_address.is_empty(),
        common::Rule::Logical { rules, .. } => rules.iter().any(rule_needs_gateway_mac),
    }
}

pub fn dns_rule_needs_gateway_mac(rule: &common::DnsRule) -> bool {
    match rule {
        common::DnsRule::Default { conditions, .. } => !conditions.gateway_mac_address.is_empty(),
        common::DnsRule::Logical { rules, .. } => rules.iter().any(dns_rule_needs_gateway_mac),
    }
}

/// Route domain state (Phase 3a RouteState, 14 fields,
/// moved whole in Phase 3e) plus the injected
/// configuration snapshot and host contract. The engine
/// owns the manager and injects itself weakly as
/// [`RouteHost`]; detached work that formerly captured
/// Arc<Engine> (rule-set initial loads, background
/// refresh) holds the host strong for its lifetime,
/// preserving the old keep-alive semantics, while
/// background loops hold the manager weakly and exit
/// when the engine is dropped, as before. The options
/// snapshot is the engine's immutable configuration
/// (transitional option dependency, Phase 3 audit §3):
/// route matching and the reference manager scan it
/// exactly as the former `impl Engine` code scanned
/// `Engine::options`.
pub struct RouteManager {
    pub(crate) options: Arc<Options>,
    /// Behind an Arc so matching clones the handle and
    /// drops the lock before walking the databases.
    pub(crate) geo_db: Mutex<Arc<GeoDb>>,
    pub(crate) rule_sets_state: RuleSetsState,
    pub(crate) rule_sets_started: Mutex<bool>,
    /// Rule-set background lifecycle: one updater/watcher
    /// per tag per generation. A failed start cancels the
    /// generation (loops exit on the notify) and clears
    /// the registry, so a retry cannot stack duplicate
    /// updaters.
    pub(crate) rule_sets_generation: Mutex<u64>,
    pub(crate) rule_set_loops: Mutex<HashMap<String, u64>>,
    pub(crate) rule_sets_cancel: Mutex<Arc<tokio::sync::Notify>>,
    /// Per-tag fetch gate (official rule_set_remote.go
    /// fetchGate): concurrent refreshes queue, not reject.
    pub(crate) rule_sets_fetch_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Boundedness batch 3: aggregate load concurrency
    /// cap. Initial loads and refreshes each hold a body
    /// plus its parsed compact form at peak; without a
    /// cap, N sets refreshing together multiply that
    /// peak by N. Two lanes keep startup parallelism
    /// while bounding the transient.
    pub(crate) rule_set_load_permits: Arc<tokio::sync::Semaphore>,
    /// Oversize rule-set inputs rejected (file/body/SRS
    /// plain/SavedBinary caps); previous rules stayed
    /// installed in every case.
    pub(crate) rule_set_oversize_rejected: AtomicU64,
    pub(crate) host_environment: Mutex<common::HostEnvironment>,
    /// Reject flood protection (route/rule/
    /// rule_action.go): trigger times per rule, keyed
    /// ("route"|"dns", rule index); after 50 triggers in
    /// 30s the method is overwritten to drop unless the
    /// rule sets no_drop.
    pub(crate) reject_triggers:
        Mutex<HashMap<(&'static str, usize), std::collections::VecDeque<std::time::Instant>>>,
    /// Triggers overwritten to `drop` by the flood window
    /// (route/rule/rule_action.go) without being recorded:
    /// the per-rule window itself is capped at 51 entries.
    pub(crate) reject_flood_dropped: AtomicU64,
    /// Route rule UUIDs + disabled state (route/rule/
    /// rule_abstract.go abstractRule; clash API GET
    /// /rules and PUT /rules/{uuid} toggle). One entry per
    /// top-level rule.
    pub(crate) rule_uuids: Vec<String>,
    pub(crate) rule_disabled: Vec<AtomicBool>,
    /// Static find-process level from route.find_process
    /// and route/DNS rule conditions (route/router.go
    /// NewRouter), plus the loaded rule-sets' level
    /// (updateRuleSetFindProcessLevel).
    pub(crate) static_find_process_level: u8,
    pub(crate) rule_set_find_process_level: AtomicU8,
    /// Any route/DNS rule carries gateway_mac_address, so
    /// with_host_environment resolves the system gateway
    /// MACs (route/network_environment.go update loop).
    pub(crate) needs_gateway_mac: bool,
    host: Mutex<Option<Weak<dyn RouteHost>>>,
}

impl RouteManager {
    /// Assemble the route domain from the configuration
    /// snapshot plus the rule UUID/disabled state and
    /// static find-process/gateway-MAC levels the engine
    /// computed from route+DNS rules at construction
    /// (route/router.go NewRouter). The geo databases
    /// load eagerly from the configured paths, as before.
    pub fn new(
        options: Arc<Options>,
        rule_uuids: Vec<String>,
        rule_disabled: Vec<AtomicBool>,
        static_find_process_level: u8,
        needs_gateway_mac: bool,
    ) -> Arc<Self> {
        let geo_db = GeoDb::load(
            options
                .route
                .geoip
                .as_ref()
                .map(|g| g.path.as_deref().unwrap_or("geoip.db")),
            options
                .route
                .geosite
                .as_ref()
                .map(|g| g.path.as_deref().unwrap_or("geosite.db")),
        );
        Arc::new(Self {
            options,
            geo_db: Mutex::new(Arc::new(geo_db)),
            rule_sets_state: Mutex::new(HashMap::new()),
            rule_sets_started: Mutex::new(false),
            rule_sets_generation: Mutex::new(0),
            rule_set_loops: Mutex::new(HashMap::new()),
            rule_sets_cancel: Mutex::new(Arc::new(tokio::sync::Notify::new())),
            rule_sets_fetch_locks: Mutex::new(HashMap::new()),
            rule_set_load_permits: Arc::new(tokio::sync::Semaphore::new(
                crate::ruleset::RULE_SET_LOAD_CONCURRENCY,
            )),
            rule_set_oversize_rejected: AtomicU64::new(0),
            host_environment: Mutex::new(common::HostEnvironment::default()),
            reject_triggers: Mutex::new(HashMap::new()),
            reject_flood_dropped: AtomicU64::new(0),
            rule_uuids,
            rule_disabled,
            static_find_process_level,
            rule_set_find_process_level: AtomicU8::new(0),
            needs_gateway_mac,
            host: Mutex::new(None),
        })
    }

    /// Hostless manager for the `rule-set match` CLI
    /// helper (match_headless): headless matching over a
    /// default configuration, exactly as the former code
    /// built a default engine. Host queries on that path
    /// (preferred_by DNS transports, bridge kind) degrade
    /// to empty/none, matching a default engine's answers.
    pub(crate) fn new_hostless() -> Arc<Self> {
        Self::new(
            Arc::new(Options::default()),
            Vec::new(),
            Vec::new(),
            0,
            false,
        )
    }

    /// Install the host contract. Called by the engine
    /// once, immediately after its own Arc exists and
    /// before inline rule-sets load, so no route work can
    /// observe a manager without a host.
    pub fn set_host(&self, host: Weak<dyn RouteHost>) {
        *self.host.lock().unwrap() = Some(host);
    }

    /// The host contract. Panics only if the engine was
    /// dropped while detached route work still runs
    /// without holding the host strong — every detached
    /// capture site holds it, as the former Arc<Engine>
    /// captures did; background loops use
    /// [`Self::host_opt`] and exit instead.
    pub fn host(&self) -> Arc<dyn RouteHost> {
        self.host_opt()
            .expect("route manager used after engine dropped")
    }

    pub(crate) fn host_opt(&self) -> Option<Arc<dyn RouteHost>> {
        self.host.lock().unwrap().as_ref().and_then(Weak::upgrade)
    }

    /// Run `future` with the engine's per-box scope
    /// current (former Engine::scoped). The host is held
    /// strong for the whole future, as the former
    /// Arc<Engine> entry points kept the engine alive.
    pub(crate) async fn scoped<T>(
        &self,
        future: std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + '_>>,
    ) -> T {
        let host = self.host();
        let scope = host.scope();
        runtime::with_engine_scope(
            scope,
            Box::pin(async move {
                let _host = host;
                future.await
            }),
        )
        .await
    }

    /// Tagged log point (former Engine::log_tagged shape).
    pub fn log_tagged(&self, level: common::LogLevel, tag: &str, message: impl Into<String>) {
        self.host().log_tagged(level, tag, message.into());
    }

    pub fn log_enabled(&self, level: common::LogLevel) -> bool {
        self.host().log_enabled(level)
    }

    /// Filter first, format only when emitted.
    pub fn log_tagged_lazy(
        &self,
        level: common::LogLevel,
        tag: &str,
        message: impl FnOnce() -> String,
    ) {
        if self.log_enabled(level) {
            self.log_tagged(level, tag, message());
        }
    }

    /// Inject host environment values (clash mode,
    /// network type, wifi, process/package/user) used by
    /// route/DNS conditions when a connection does not
    /// carry them.
    pub fn set_host_environment(&self, env: common::HostEnvironment) {
        *self.host_environment.lock().unwrap() = env;
    }

    /// Current host environment snapshot.
    pub fn host_environment(&self) -> common::HostEnvironment {
        self.host_environment.lock().unwrap().clone()
    }

    /// Any route/DNS rule needs gateway MAC resolution.
    pub fn needs_gateway_mac(&self) -> bool {
        self.needs_gateway_mac
    }

    /// route/router.go findProcessLevel / NeedFindProcess.
    pub fn find_process_level(&self) -> u8 {
        self.static_find_process_level
            .max(self.rule_set_find_process_level.load(Ordering::Relaxed))
    }

    /// route/router.go updateRuleSetFindProcessLevel:
    /// recompute from loaded rule-set metadata after a
    /// set loads/updates.
    pub fn update_rule_set_find_process_level(&self) {
        let level = {
            let state = self.rule_sets_state.lock().unwrap();
            state
                .values()
                .flat_map(|set| set.rules.iter())
                .map(headless_find_process_level)
                .max()
                .unwrap_or(0)
        };
        self.rule_set_find_process_level
            .store(level, Ordering::Relaxed);
    }

    /// Inline rule-sets hold their rules from
    /// construction (route/rule/rule_set_local.go inline
    /// load at NewRouter).
    pub fn load_inline_rule_sets(&self) {
        for set in &self.options.route.rule_sets {
            if let common::RuleSetKind::Inline { rules } = &set.kind {
                for tag in &set.tags {
                    if let Err(error) = self.install_rule_set(
                        tag,
                        RuleSetState {
                            // Shared compact Arc from the
                            // options snapshot: no second
                            // copy of the inline rules.
                            rules: rules.clone(),
                            loaded: true,
                            last_updated: Some(std::time::SystemTime::now()),
                            ..Default::default()
                        },
                    ) {
                        self.log_tagged(
                            common::LogLevel::Warn,
                            "router",
                            format!("rule-set {tag} load failed: {error}"),
                        );
                    }
                }
            }
        }
        self.update_rule_set_find_process_level();
    }

    /// route/rule/rule_abstract.go Disabled().
    pub fn rule_disabled(&self, index: usize) -> bool {
        self.rule_disabled
            .get(index)
            .is_some_and(|disabled| disabled.load(Ordering::Relaxed))
    }

    /// Route rule UUID by index (clash API GET /rules).
    pub fn rule_uuid(&self, index: usize) -> Option<&str> {
        self.rule_uuids.get(index).map(String::as_str)
    }

    /// abstractRule.ChangeStatus() route half: toggle by
    /// UUID, false when the UUID is not a route rule (the
    /// engine then tries DNS rules and recomputes
    /// references, as before).
    pub fn toggle_rule_status(&self, uuid: &str) -> bool {
        if let Some(index) = self.rule_uuids.iter().position(|known| known == uuid) {
            self.rule_disabled[index].fetch_xor(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Reload the geo databases from the configured
    /// paths (after the download step at start_services).
    pub fn reload_geo_db(&self) {
        *self.geo_db.lock().unwrap() = Arc::new(GeoDb::load(
            self.options
                .route
                .geoip
                .as_ref()
                .map(|g| g.path.as_deref().unwrap_or("geoip.db")),
            self.options
                .route
                .geosite
                .as_ref()
                .map(|g| g.path.as_deref().unwrap_or("geosite.db")),
        ));
    }

    /// (geoip database loaded, geosite database
    /// non-empty) for the start_services geo checks.
    pub fn geo_db_status(&self) -> (bool, bool) {
        let db = self.geo_db.lock().unwrap();
        (db.geoip.is_some(), !db.geosite.is_empty())
    }
}
