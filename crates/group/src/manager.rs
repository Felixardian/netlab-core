//! Group domain state and selection resolution.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `protocol/group/selector.go`: outboundSelect
//!   (explicit selection, then default, then first
//!   member), SelectOutbound interrupt + cache_file
//!   persistence, RealTag.
//! - `protocol/group/urltest.go` / `loadbalance.go`:
//!   per-network selection (see `urltest.rs`).
//! - `common/interrupt`: switching a selection interrupts
//!   existing connections — internal always, external
//!   (routed inbound) only with
//!   interrupt_exist_connections.
//! - Provider membership (SBR/reF1nd extension):
//!   `protocol/group/provider_members.go` (see
//!   `provider.rs`).

use crate::host::GroupHost;
use crate::loadbalance::LoadBalanceState;
use crate::provider::{ProviderCancel, ProviderState};
use crate::urltest::UrlTestState;
use adapter::{GroupConnectionRegistry, InterruptHandle};
use common::OutboundKind;
use common::{msg, CoreError};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, Weak};

/// One registered connection of a group
/// (common/interrupt.Group entry): weak handle plus the
/// internal/external classification fixed at dial time.
pub(crate) struct GroupConnection {
    pub(crate) handle: Weak<InterruptHandle>,
    pub(crate) external: bool,
}

/// Group domain state (Phase 3a GroupState, 18 fields,
/// moved whole in Phase 3d) plus the injected host
/// contract. The two dynamic-node maps are the one
/// transformation: installed provider nodes live in the
/// engine-owned registry behind the injected
/// registry/factory build interface
/// (`crate::host::DynamicNodeFactory`), so no
/// `common::Outbound`/`common::Endpoint` body is stored
/// in this crate; the remaining sixteen fields move
/// as-is. The engine owns the manager and injects itself
/// weakly as [`GroupHost`]; background loops hold the
/// manager weakly, exactly as they held the engine
/// weakly before.
pub struct GroupManager {
    pub(crate) probe_gate: common::dial_gate::DialGate,
    // Keep a temporarily absent preferred tag private. Public selections
    // still expose only members that can currently be used.
    network_paused: tokio::sync::watch::Sender<bool>,
    pub(crate) provider_selectors: Vec<String>,
    pub(crate) dormant: Mutex<HashMap<String, String>>,
    pub(crate) selections: Mutex<HashMap<String, String>>,
    // Keep the user preference separate from the live selection while
    // a provider member is absent. Serialize swaps with cache persistence.
    pub(crate) selector_change: Mutex<HashMap<String, String>>,
    /// Manual URLTest delays for selector/loadbalance groups
    /// (libbox URLTest probes any group; history shown in UI).
    pub(crate) manual_delays: Mutex<HashMap<String, HashMap<String, u16>>>,
    /// common/urltest HistoryStorage: last probe per tag,
    /// `Some((unix_ms, delay))` on success, `None` when the
    /// last probe failed (history deleted upstream; the
    /// tombstone keeps clash `alive` truthful). Absent =
    /// never probed.
    pub(crate) urltest_history: Mutex<HashMap<String, Option<(i64, u16)>>>,
    pub(crate) urltest: HashMap<String, Arc<UrlTestState>>,
    pub(crate) loadbalance: HashMap<String, Arc<LoadBalanceState>>,
    /// Existing connections per selector/urltest group, for
    /// interrupt_exist_connections (common/interrupt.Group).
    pub(crate) group_connections: Mutex<HashMap<String, Vec<GroupConnection>>>,
    /// Provider endpoint tags whose running node must be dropped
    /// on next use (replaced/removed by a provider update; the
    /// update path is synchronous and cannot take the
    /// engine's endpoint client table).
    pub(crate) stale_endpoints: Mutex<HashSet<String>>,
    pub(crate) promotions: Mutex<HashMap<String, crate::provider_cache::Promotion>>,
    pub(crate) providers_state: Mutex<HashMap<String, ProviderState>>,
    pub(crate) providers_updating: Mutex<HashMap<String, std::time::Instant>>,
    pub(crate) providers_started: AtomicBool,
    /// Set when start_providers finishes its initial load
    /// (success or failure); NTP first sync through a
    /// provider-dependent detour waits on this instead of
    /// resolving against not-yet-loaded provider nodes.
    /// Reset by close_providers for the next generation.
    pub(crate) providers_initial_loaded: AtomicBool,
    pub(crate) providers_initial_notify: tokio::sync::Notify,
    /// Cancellation generation for provider background tasks and
    /// in-flight fetches (reF1nd remote.go ctx/cancel on Close).
    /// close_providers cancels the current generation; a later
    /// start_providers installs a fresh one, so tasks from the
    /// old generation stay cancelled and cannot write back
    /// nodes/cache after stop or reload.
    pub(crate) providers_cancel: Mutex<Arc<ProviderCancel>>,
    /// Per-provider ticker reset signals: a successful manual
    /// update resets the remote update ticker (remote.go
    /// Update -> ticker.Reset).
    pub(crate) provider_ticker_resets: Mutex<HashMap<String, Arc<tokio::sync::Notify>>>,
    /// Join handles of provider background loops (update /
    /// watcher / health / initial retry), so close can join
    /// them instead of only cancelling and hoping.
    pub(crate) provider_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    pub(crate) provider_load_error: Mutex<Option<String>>,
    /// experimental.urltest_unified_delay (common/urltest
    /// unified delay extension), injected at assembly.
    pub(crate) urltest_unified_delay: bool,
    host: Mutex<Option<Weak<dyn GroupHost>>>,
}

impl GroupManager {
    /// Assemble the group domain from the configured
    /// outbounds (urltest/loadbalance group states are
    /// built from their kinds; the configuration itself
    /// is not stored).
    pub fn new(outbounds: &[common::Outbound], urltest_unified_delay: bool) -> Arc<Self> {
        Arc::new(Self {
            probe_gate: Default::default(),
            network_paused: tokio::sync::watch::Sender::new(false),
            provider_selectors: outbounds
                .iter()
                .filter_map(|o| match &o.kind {
                    OutboundKind::Selector { group, .. }
                        if group.use_all_providers || !group.providers.is_empty() =>
                    {
                        Some(o.tag.clone())
                    }
                    _ => None,
                })
                .collect(),
            dormant: Mutex::new(HashMap::new()),
            selections: Mutex::new(HashMap::new()),
            selector_change: Mutex::new(HashMap::new()),
            manual_delays: Mutex::new(HashMap::new()),
            urltest_history: Mutex::new(HashMap::new()),
            urltest: Self::build_urltest_states(outbounds),
            loadbalance: Self::build_loadbalance_states(outbounds),
            group_connections: Mutex::new(HashMap::new()),
            stale_endpoints: Mutex::new(HashSet::new()),
            promotions: Mutex::new(HashMap::new()),
            providers_state: Mutex::new(HashMap::new()),
            providers_updating: Mutex::new(HashMap::new()),
            providers_started: AtomicBool::new(false),
            providers_initial_loaded: AtomicBool::new(false),
            providers_initial_notify: tokio::sync::Notify::new(),
            providers_cancel: Mutex::new(Arc::new(ProviderCancel::new())),
            provider_ticker_resets: Mutex::new(HashMap::new()),
            provider_tasks: Mutex::new(Vec::new()),
            provider_load_error: Mutex::new(None),
            urltest_unified_delay,
            host: Mutex::new(None),
        })
    }

    pub fn reset_probe_backoff(&self) {
        self.probe_gate.clear();
    }

    pub fn set_network_paused(&self, paused: bool) {
        self.network_paused.send_if_modified(|current| {
            let changed = *current != paused;
            *current = paused;
            changed
        });
    }

    pub fn network_paused(&self) -> bool {
        *self.network_paused.borrow()
    }

    /// Subscribe before checking so a concurrent wake cannot be missed.
    /// Capture this scope's stop token so a later restart won't revive
    /// a dial parked on an earlier engine generation.
    pub async fn wait_network(&self) -> Result<(), CoreError> {
        if !self.network_paused() {
            return Ok(());
        }
        let cancel = self.host().scope().cancellation_token();
        let mut paused = self.network_paused.subscribe();
        tokio::select! {
            biased;
            _=cancel.cancelled()=>Err(common::msg("network wait cancelled")),
            wake=paused.wait_for(|paused| !*paused)=>wake.map(|_|()).map_err(|_|common::msg("network gate closed")),
        }
    }

    /// Install the host contract. Called by the engine
    /// once, immediately after its own Arc exists and
    /// before inline providers load, so no group work can
    /// observe a manager without a host.
    pub fn set_host(&self, host: Weak<dyn GroupHost>) {
        *self.host.lock().unwrap() = Some(host);
    }

    /// The host contract. Panics only if the engine was
    /// dropped while detached group work still runs
    /// without holding the host strong — every detached
    /// capture site holds it, as the former Arc<Engine>
    /// captures did; background loops use
    /// [`Self::host_opt`] and exit instead.
    pub fn host(&self) -> Arc<dyn GroupHost> {
        self.host_opt()
            .expect("group manager used after engine dropped")
    }

    pub(crate) fn host_opt(&self) -> Option<Arc<dyn GroupHost>> {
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

    /// Explicit selector selection by group, if any.
    pub fn selection(&self, group: &str) -> Option<String> {
        self.selections.lock().unwrap().get(group).cloned()
    }

    /// Merge restored selections (cache_file startup
    /// restore). An explicit selection already present
    /// (chosen while stopped, carried over the preview
    /// rebuild) is newer than the cache and wins; the
    /// cache only fills groups with no explicit choice.
    pub fn extend_selections(&self, restored: HashMap<String, String>) {
        let mut selections = self.selections.lock().unwrap();
        for (group, member) in restored {
            selections.entry(group).or_insert(member);
        }
    }

    /// Record one manual delay (clash single-node delay
    /// backfill); `None` clears the member's entry.
    pub fn record_manual_delay(&self, group: &str, member: &str, delay: Option<u16>) {
        let mut manual = self.manual_delays.lock().unwrap();
        match delay {
            Some(delay) => {
                manual
                    .entry(group.to_string())
                    .or_default()
                    .insert(member.to_string(), delay);
            }
            None => {
                if let Some(entry) = manual.get_mut(group) {
                    entry.remove(member);
                }
            }
        }
    }

    /// Known manual delay for a member from any group.
    pub fn manual_delay_any(&self, member: &str) -> Option<u16> {
        self.manual_delays
            .lock()
            .unwrap()
            .values()
            .find_map(|group| group.get(member).copied())
    }

    /// All manual delays, flattened (observability
    /// metrics; ordering/dedup is the caller's).
    pub fn manual_delays_flat(&self) -> Vec<(String, u16)> {
        let mut delays = Vec::new();
        for members in self.manual_delays.lock().unwrap().values() {
            for (tag, delay) in members {
                delays.push((tag.clone(), *delay));
            }
        }
        delays
    }

    /// URLTest history snapshot (observability metrics).
    pub fn urltest_history_snapshot(&self) -> HashMap<String, Option<(i64, u16)>> {
        self.urltest_history.lock().unwrap().clone()
    }

    /// Take the stale mark of a provider endpoint (its
    /// running node must be dropped before next use).
    pub fn take_stale_endpoint(&self, tag: &str) -> bool {
        self.stale_endpoints.lock().unwrap().remove(tag)
    }

    /// common/urltest HistoryStorage store/delete: success
    /// records (now, delay), failure leaves a tombstone so
    /// clash history empties and `alive` flips false.
    pub fn record_urltest_history(&self, tag: &str, delay: Option<u16>) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.urltest_history
            .lock()
            .unwrap()
            .insert(tag.to_string(), delay.map(|d| (now_ms, d)));
    }

    /// `None` outer = never probed; `Some(None)` = last probe
    /// failed; `Some(Some((unix_ms, delay)))` = last success.
    pub fn urltest_history_entry(&self, tag: &str) -> Option<Option<(i64, u16)>> {
        self.urltest_history.lock().unwrap().get(tag).copied()
    }

    /// protocol/group/selector.go SelectOutbound.
    pub fn select(&self, group: &str, member: &str) -> Result<(), CoreError> {
        let host = self.host();
        match host.kind_clone(group) {
            Some(OutboundKind::Selector {
                default,
                interrupt_exist_connections,
                group: providers,
                ..
            }) => {
                let mut missing = self.selector_change.lock().unwrap();
                let members = self.group_members(group);
                // Stopped/preview engine: providers have not
                // loaded, so provider nodes are absent from
                // members and selecting one (the normal
                // stopped-state node switch) always failed.
                // Accept it as an explicit pending selection,
                // same as cache restore; use sites filter by
                // current membership, so a stale name is inert
                // until its provider loads. Once providers are
                // loaded, membership is enforced as before.
                let pending_provider_member = !self.providers_initial_loaded()
                    && (providers.use_all_providers || !providers.providers.is_empty());
                if !members.iter().any(|m| m == member) && !pending_provider_member {
                    return Err(msg(format!("{member} is not a member of {group}")));
                }
                // selector.go SelectOutbound: swapping to the same
                // member returns without interrupting; a real
                // change interrupts existing connections (external
                // only with interrupt_exist_connections).
                {
                    let mut selections = self.selections.lock().unwrap();
                    let previous = selections
                        .get(group)
                        .filter(|m| members.contains(m))
                        .or_else(|| default.as_ref().filter(|d| members.contains(d)))
                        .or_else(|| members.first());
                    let same = previous.is_some_and(|tag| tag == member);
                    selections.insert(group.to_string(), member.to_string());
                    self.dormant.lock().unwrap().remove(group);
                    missing.remove(group);
                    if same {
                        // reF1nd sets preferredTag even on a no-op, but never
                        // persists, interrupts or sends a change notification.
                        return Ok(());
                    }
                }
                if !group.is_empty() {
                    host.cache_store_selected(group, member);
                }
                drop(missing);
                self.interrupt_group_connections(group, interrupt_exist_connections);
                self.log_tagged(
                    common::LogLevel::Info,
                    &common::instance_log_tag("outbound", "selector", group),
                    format!("selector {group} selected {member}"),
                );
                host.fire_select_hook(group, member);
                // Reference manager: selection change may
                // unreference an on-demand endpoint
                // (route/reference.go history/mode hooks).
                host.update_references();
                Ok(())
            }
            Some(_) => Err(msg(format!("{group} is not a selector"))),
            None => Err(msg(format!("unknown outbound: {group}"))),
        }
    }

    /// protocol/group/selector.go RealTag: follow group
    /// selections to the leaf (loadbalance keeps its own tag,
    /// it has no single selection).
    pub fn real_tag(&self, tag: &str) -> String {
        let host = self.host();
        let mut current = tag.to_string();
        let mut visited = std::collections::HashSet::new();
        while visited.insert(current.clone()) {
            match host.kind_clone(&current) {
                Some(OutboundKind::Selector { default, .. }) => {
                    let members = self.group_members(&current);
                    let picked = self
                        .selection(&current)
                        .filter(|m| members.contains(m))
                        .or_else(|| default.filter(|d| members.contains(d)))
                        .or_else(|| members.first().cloned());
                    match picked {
                        Some(next) => current = next,
                        None => return String::new(),
                    }
                }
                Some(OutboundKind::UrlTest { .. }) => {
                    let members = self.group_members(&current);
                    let picked = self
                        .urltest_selected(&current)
                        .filter(|m| members.contains(m))
                        .or_else(|| members.first().cloned());
                    match picked {
                        Some(next) => current = next,
                        None => return String::new(),
                    }
                }
                _ => return current,
            }
        }
        current
    }

    pub fn resolve_group(&self, tag: &str, depth: usize) -> Result<String, CoreError> {
        self.resolve_group_network(tag, depth, "tcp")
    }

    pub fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError> {
        self.resolve_group_network_key(tag, depth, network, None)
    }

    /// Resolve a group (or plain outbound/endpoint tag) to
    /// its current leaf. `key` = (source, destination host)
    /// for loadbalance consistent-hashing/sticky-sessions
    /// (getKey / getKeyWithSrcAndDst in
    /// protocol/group/loadbalance.go). Selector/urltest
    /// picks are recorded in the adapter GROUP_CHAIN
    /// scope for interrupt registration; loadbalance picks
    /// are not (unchanged).
    pub fn resolve_group_network_key(
        &self,
        tag: &str,
        _depth: usize,
        network: &str,
        key: Option<&(String, String)>,
    ) -> Result<String, CoreError> {
        self.resolve_group_path(tag, network, || key)
    }

    /// Materialize one key per path, and only when a load balancer needs it.
    pub fn resolve_group_for_target(
        &self,
        tag: &str,
        target: &common::Target,
    ) -> Result<String, CoreError> {
        let key = std::cell::OnceCell::new();
        self.resolve_group_path(tag, &target.network, || {
            Some(key.get_or_init(|| {
                let source = target
                    .meta
                    .source_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_default();
                let destination = if target.host.parse::<std::net::IpAddr>().is_ok() {
                    target
                        .meta
                        .sniffed_domain
                        .as_deref()
                        .filter(|name| !name.is_empty())
                        .unwrap_or(&target.host)
                } else {
                    &target.host
                };
                (
                    source,
                    destination.trim_end_matches('.').to_ascii_lowercase(),
                )
            }))
        })
    }

    fn resolve_group_path<'a>(
        &self,
        tag: &str,
        network: &str,
        key: impl Fn() -> Option<&'a (String, String)>,
    ) -> Result<String, CoreError> {
        // Dynamic provider members may change after startup validation.
        // A repeated active tag, never a hop count, terminates the walk.
        let mut current = tag;
        let mut picked;
        let mut path = Vec::new();
        let mut visited = std::collections::HashSet::new();
        loop {
            let tag = current;
            if !visited.insert(tag.to_owned()) {
                path.push(tag.to_owned());
                return Err(msg(format!(
                    "circular outbound dependency: {}",
                    path.join(" -> ")
                )));
            }
            let host = self.host();
            if host.is_endpoint(tag) {
                return Ok(tag.to_string());
            }
            let kind = host
                .kind_clone(tag)
                .ok_or_else(|| msg(format!("unknown outbound: {tag}")))?;
            path.push(tag.to_owned());
            picked = match &kind {
                OutboundKind::Selector { default, .. } => {
                    adapter::record_group_chain(tag);
                    // selector.go outboundSelect: explicit selection, then
                    // default, then first member (Compatible if empty).
                    let members = self.group_members(tag);
                    self.selection(tag)
                        .filter(|m| members.contains(m))
                        .or_else(|| default.clone().filter(|d| members.contains(d)))
                        .unwrap_or_else(|| members[0].clone())
                }
                OutboundKind::UrlTest { .. } => {
                    adapter::record_group_chain(tag);
                    let members = self.group_members(tag);
                    self.urltest_pick_network(tag, &members, network)
                }
                OutboundKind::LoadBalance { .. } => {
                    adapter::record_group_chain(tag);
                    let members = self.group_members(tag);
                    self.loadbalance_pick(tag, &members, network, key())
                }
                _ => return Ok(tag.to_string()),
            };
            current = &picked;
        }
    }

    /// common/interrupt.Group.Interrupt(flag): internal
    /// connections always close; external only when flag is set.
    pub fn interrupt_group_connections(&self, group: &str, interrupt_external: bool) {
        let mut handles = Vec::new();
        {
            let mut all = self.group_connections.lock().unwrap();
            if let Some(connections) = all.get_mut(group) {
                connections.retain(|conn| match conn.handle.upgrade() {
                    None => false,
                    Some(handle) => {
                        if !conn.external || interrupt_external {
                            handles.push(handle);
                            false
                        } else {
                            true
                        }
                    }
                });
            }
        }
        for handle in handles {
            handle.interrupt();
        }
    }
}

impl GroupConnectionRegistry for GroupManager {
    fn register_group_connection(
        &self,
        groups: &[String],
        external: bool,
    ) -> Option<Arc<InterruptHandle>> {
        if groups.is_empty() {
            return None;
        }
        let handle = InterruptHandle::new();
        let mut all = self.group_connections.lock().unwrap();
        for group in groups {
            let connections = all.entry(group.clone()).or_default();
            connections.retain(|conn| conn.handle.strong_count() > 0);
            connections.push(GroupConnection {
                handle: Arc::downgrade(&handle),
                external,
            });
        }
        Some(handle)
    }
}

impl adapter::ProviderMembers for GroupManager {
    fn group_members(&self, group: &str) -> Vec<String> {
        GroupManager::group_members(self, group)
    }
}

// Selector selections persistence, moved from `urltest.rs`
// (layout batch 5, pure move; audit: selections into manager).
impl GroupManager {
    /// Selector persistence for the SBR host interface: export current
    /// selections (only explicitly selected groups).
    pub fn selections(&self) -> HashMap<String, String> {
        self.selections.lock().unwrap().clone()
    }

    /// Restore selections atomically: validate every entry first
    /// (group exists, is a selector, member belongs), apply none on
    /// error.
    pub fn restore_selections(&self, selections: HashMap<String, String>) -> Result<(), CoreError> {
        let mut problems = Vec::new();
        for (group, member) in &selections {
            match self.host().kind_clone(group) {
                Some(OutboundKind::Selector { .. }) => {
                    if !self.group_members(group).contains(member) {
                        problems.push(format!("{member} is not a member of {group}"));
                    }
                }
                Some(_) => problems.push(format!("{group} is not a selector")),
                None => problems.push(format!("unknown outbound: {group}")),
            }
        }
        if !problems.is_empty() {
            return Err(msg(problems.join("; ")));
        }
        let mut missing = self.selector_change.lock().unwrap();
        missing.clear();
        self.dormant.lock().unwrap().clear();
        *self.selections.lock().unwrap() = selections;
        Ok(())
    }
}
