//! URLTest health checking + selector persistence.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `option/group.go`: Selector/URLTest option fields.
//! - `protocol/group/urltest.go`: defaults (interval 3m, tolerance 50,
//!   idle_timeout 30m via `constant/timeout.go`), Select tolerance logic,
//!   PostStart initial check, Touch-started ticker, idle ticker stop,
//!   batch concurrency 10, failed member history deletion.
//! - `common/urltest/urltest.go`: default link
//!   `https://www.gstatic.com/generate_204`, HEAD request, no redirect
//!   following, delay = whole probe in ms, timeout TCPTimeout (15s).
//!
//! TCP and UDP selections are separate (protocol/group/urltest.go
//! selectedOutboundTCP/selectedOutboundUDP, Select(network)
//! filters members by network support and applies tolerance
//! against the per-network current selection; the probe itself is
//! the same TCP HEAD probe, history keyed by the member's real
//! tag via selector.go RealTag).
//!
//! SBR extensions: `fallback` (option/group.go
//! URLTestFallbackOptions, protocol/group/urltest.go Select fallback
//! branch) and the loadbalance group (option/group.go
//! LoadBalanceOutboundOptions, protocol/group/loadbalance.go:
//! health-check url/interval/idle_timeout/ttl, round-robin over
//! alive members, nextFallback rotation when none is alive;
//! consistent-hashing (jumpHash over eTLD+1 key) and
//! sticky-sessions (src+dst key, TTL LRU) implemented; hash is
//! FNV-1a instead of Go maphash's per-process seed and eTLD+1
//! uses a built-in second-level suffix list instead of the full
//! public suffix list — bucket assignment differs from Go,
//! semantics match).
//!
//! interrupt_exist_connections (selector.go SelectOutbound,
//! urltest.go performUpdateCheck, common/interrupt): switching a
//! selector/urltest selection interrupts existing connections of
//! that group — internal connections always, external (routed
//! inbound) connections only when the flag is set. See lib.rs
//! group connection tracking.
//!
//! Nested groups recurse (protocol/group/urltest.go
//! urlTestBatch.test): a nested urltest/loadbalance group runs
//! its own check with its own link and updates its selection,
//! a nested selector recurses into its members with the
//! caller's link; checked tags dedupe within a batch (nested groups
//! start a fresh batch) and cycles resolve from history
//! via the checking flag instead of deadlocking.
//! Probe timing resets after the node handshake for the
//! lazy-header protocols (common/urltest/urltest.go
//! NeedHandshakeForWrite start reset; dial_leaf completes
//! the handshake here, so their delay is inner TLS + HEAD,
//! while direct/socks/http/QUIC leaves count the whole
//! probe as upstream).
//!
//! Official alignment (common/urltest/urltest.go URLTest,
//! protocol/group/urltest.go urlTestBatch.test): multiplex
//! outbounds get a KeepSession warm-up probe whose delay is
//! discarded and whose failure fails the probe, then the
//! measured probe; batch concurrency 10 per batch (nested
//! urltest/loadbalance groups occupy a parent slot, selector
//! members flatten into the parent batch); checking conflict
//! returns an empty result immediately; force=false skips
//! leaves with history fresher than the group interval;
//! cancelled (overall-deadline) probes do not delete history.
//! Clash group delay and provider health pass one overall
//! deadline: queueing counts, each probe gets
//! min(TCPTimeout 15s, remaining). No failure retry: one
//! warm-up (multiplex only) plus one measured pass.
//!
//! Deviations (explicit): KeepSession is approximated by the
//! existing pooled clients (anytls/mux/QUIC/snell/ssh/naive/
//! http pools retain the warmed session for the measured
//! pass; there is no per-probe keep-session flag to set).
//! Inner TLS hello follows Go defaults within rustls: no
//! ALPN, curve order X25519MLKEM768/X25519/P256/P384/P521
//! (aws-lc-rs provides the MLKEM hybrid share, p521 crate
//! group appended by the provider config). Result maps
//! return the group latency snapshot (including fresh-skipped
//! history) instead of only freshly probed members, for the
//! client UI; clash group delay filters to probed delays.

use crate::manager::GroupManager;
use common::{msg, CoreError};
use common::{parse_duration, OutboundKind};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct UrlTestState {
    pub(crate) url: String,
    pub(crate) interval: Duration,
    pub(crate) tolerance: u16,
    pub(crate) idle_timeout: Duration,
    pub(crate) interrupt_exist_connections: bool,
    pub(crate) fallback_enabled: bool,
    pub(crate) fallback_max_delay_ms: i64,
    pub(crate) selected_tcp: Mutex<Option<String>>,
    pub(crate) selected_udp: Mutex<Option<String>>,
    pub(crate) latencies: Mutex<HashMap<String, u16>>,
    pub(crate) clock: Arc<ProbeClock>,
    pub(crate) checking: AtomicBool,
    /// A forced recheck (interface switch) requested while
    /// a recheck task is already running: the task reruns
    /// instead of the request dying on the checking
    /// conflict (official CheckOutbounds(true) racing an
    /// in-flight check loses the second switch).
    pub(crate) recheck_pending: AtomicBool,
    /// Woken when `checking` clears, so a queued forced
    /// recheck waits for the in-flight run instead of
    /// returning the checking-conflict empty result.
    pub(crate) checking_done: tokio::sync::Notify,
}

/// RAII reset for `checking` (official protocol/group/urltest.go
/// checking Swap + defer Store(false)). Manual reset after
/// `.await` leaked the flag when the run future was cancelled
/// (runtime shutdown) or panicked.
pub(crate) struct CheckingGuard<'a>(
    pub(crate) &'a AtomicBool,
    pub(crate) &'a tokio::sync::Notify,
);
impl Drop for CheckingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
        self.1.notify_waiters();
    }
}

/// Traffic touches and retirement use the same lock, so a dial racing
/// the last tick either keeps that loop alive or starts the next one.
pub(crate) struct ProbeClock {
    demand: bool,
    inner: Mutex<ProbeState>,
}

struct ProbeState {
    active: Instant,
    running: bool,
    resume: bool,
}

impl ProbeClock {
    pub(crate) fn new(demand: bool) -> Arc<Self> {
        Arc::new(Self {
            demand,
            inner: Mutex::new(ProbeState {
                active: Instant::now(),
                running: false,
                resume: false,
            }),
        })
    }

    pub(crate) fn touch(self: &Arc<Self>) -> Option<LoopGuard> {
        let mut state = self.inner.lock().unwrap();
        state.active = Instant::now();
        if state.running {
            return None;
        }
        state.running = true;
        Some(LoopGuard {
            clock: self.clone(),
            resume: std::mem::take(&mut state.resume),
            checked: None,
            retired: false,
        })
    }
}

pub(crate) struct LoopGuard {
    clock: Arc<ProbeClock>,
    resume: bool,
    checked: Option<Instant>,
    retired: bool,
}

impl LoopGuard {
    pub(crate) fn first_deadline(&self, interval: Duration) -> tokio::time::Instant {
        // A cold group still waits one interval. Refresh a parked group
        // asynchronously on renewed demand, with the usual freshness check.
        tokio::time::Instant::now()
            + if self.resume {
                Duration::ZERO
            } else {
                interval
            }
    }

    pub(crate) fn due(&mut self, now: Instant, idle_timeout: Duration) -> bool {
        let mut state = self.clock.inner.lock().unwrap();
        if now.saturating_duration_since(state.active) > idle_timeout
            || (self.clock.demand && self.checked.is_some_and(|last| state.active <= last))
        {
            state.running = false;
            state.resume = self.clock.demand;
            self.retired = true;
            return false;
        }
        self.checked = Some(now);
        true
    }
}

impl Drop for LoopGuard {
    fn drop(&mut self) {
        // Also release a task cancelled before its first poll.
        if !self.retired {
            self.clock.inner.lock().unwrap().running = false;
        }
    }
}

#[test]
fn probe_clock_parks_only_implicit_schedules_and_restarts_once() {
    let interval = Duration::from_secs(180);
    let idle = Duration::from_secs(1800);
    for demand in [false, true] {
        let clock = ProbeClock::new(demand);
        let mut first = clock.touch().unwrap();
        assert!(!first.resume);
        assert!(clock.touch().is_none());
        let now = Instant::now();
        assert!(first.due(now + interval, idle));
        assert_eq!(first.due(now + interval * 2, idle), !demand);
        if !demand {
            assert!(!first.due(now + idle + interval, idle));
        }
        let next = clock.touch().unwrap();
        assert_eq!(next.resume, demand);
        drop(first);
        assert!(clock.touch().is_none());
        drop(next);
        assert!(clock.touch().is_some());
    }
}

impl UrlTestState {
    /// The checking flag (protocol/group/urltest.go
    /// checking): exposed for the checking-conflict
    /// regression test.
    #[doc(hidden)]
    pub fn checking_flag(&self) -> &AtomicBool {
        &self.checking
    }

    pub(crate) fn from_kind(kind: &OutboundKind) -> Option<Self> {
        let OutboundKind::UrlTest {
            url,
            interval,
            tolerance,
            idle_timeout,
            interrupt_exist_connections,
            fallback_enabled,
            fallback_max_delay,
            ..
        } = kind
        else {
            return None;
        };
        let dur = |v: &Option<String>, default_secs: u64| {
            v.as_deref()
                .and_then(parse_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(default_secs))
        };
        Some(Self {
            url: url
                .clone()
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into()),
            interval: dur(interval, 180),
            tolerance: tolerance.filter(|t| *t != 0).unwrap_or(50),
            idle_timeout: dur(idle_timeout, 1800),
            interrupt_exist_connections: *interrupt_exist_connections,
            fallback_enabled: *fallback_enabled,
            // NewURLTest: max_delay only read when fallback enabled.
            fallback_max_delay_ms: if *fallback_enabled {
                fallback_max_delay
                    .as_deref()
                    .and_then(parse_duration)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            } else {
                0
            },
            selected_tcp: Mutex::new(None),
            selected_udp: Mutex::new(None),
            latencies: Mutex::new(HashMap::new()),
            clock: ProbeClock::new(interval.is_none() && idle_timeout.is_none()),
            checking: AtomicBool::new(false),
            recheck_pending: AtomicBool::new(false),
            checking_done: tokio::sync::Notify::new(),
        })
    }
}

pub use crate::loadbalance::LoadBalanceState;
#[allow(unused_imports)]
use crate::probe::*;
pub use crate::probe::{
    history_delay, member_bucket, member_descriptor, member_multiplex_enabled, probe_error_summary,
    ProbeOutcome, ProbeOutcomes,
};

impl GroupManager {
    /// URLTest groups are checked at PostStart, as in
    /// `protocol/group/urltest.go`. The group-level fan-out is
    /// deliberately bounded so a configuration with many groups
    /// cannot create an unbounded startup dial storm. Each group
    /// still uses the existing per-batch member limit of ten.
    pub const URLTEST_STARTUP_CONCURRENCY: usize = 4;

    pub(crate) fn build_urltest_states(
        outbounds: &[common::Outbound],
    ) -> HashMap<String, Arc<UrlTestState>> {
        outbounds
            .iter()
            .filter_map(|o| UrlTestState::from_kind(&o.kind).map(|s| (o.tag.clone(), Arc::new(s))))
            .collect()
    }

    /// Select(network): stored per-network selection when valid,
    /// else recomputed from history (urltest_select with no current
    /// selection), else the first member supporting the network.
    pub(crate) fn urltest_pick_network(
        &self,
        tag: &str,
        members: &[String],
        network: &str,
    ) -> String {
        if let Some(state) = self.urltest.get(tag) {
            let selected = if network == "udp" {
                state.selected_udp.lock().unwrap().clone()
            } else {
                state.selected_tcp.lock().unwrap().clone()
            };
            if let Some(selected) = selected.filter(|m| members.contains(m)) {
                return selected;
            }
            let latencies = state.latencies.lock().unwrap().clone();
            if let Some(picked) = urltest_select(
                members,
                &latencies,
                None,
                state.tolerance,
                state.fallback_enabled,
                state.fallback_max_delay_ms,
                |m| self.host().member_supports_network(m, network),
            ) {
                return picked;
            }
        }
        members
            .iter()
            .find(|m| self.host().member_supports_network(m, network))
            .cloned()
            .unwrap_or_else(|| members[0].clone())
    }

    /// A6: protocol/group/urltest.go Touch — per-group, on
    /// that group's DialContext/ListenPacket/AttachConnection
    /// only. Touching every group on any dial kept every
    /// idle_timeout from ever expiring. `chain` is the group
    /// chain resolved for this dial; only urltest/loadbalance
    /// groups in it are touched (nested detour groups touch
    /// when their own leaf dial is entered, as upstream).
    pub fn urltest_touch_groups(self: &Arc<Self>, chain: &[String]) {
        for tag in chain {
            if let Some(state) = self.urltest.get(tag) {
                self.urltest_ensure_loop(tag.clone(), state.clone());
            }
            if let Some(state) = self.loadbalance.get(tag) {
                self.loadbalance_ensure_loop(tag.clone(), state.clone());
            }
        }
    }

    /// PostStart: mark started and run the initial URLTest checks.
    /// The checks are awaited so the first routed dial observes
    /// the measured selection. The Go PostStart launches its check
    /// asynchronously; this startup contract waits for the result.
    /// Only URLTest groups participate here. LoadBalance keeps its
    /// separate first-use/health-loop semantics from D03.
    pub async fn urltest_post_start(self: &Arc<Self>) {
        for state in self.urltest.values() {
            state.clock.inner.lock().unwrap().active = Instant::now();
        }
        for state in self.loadbalance.values() {
            state.clock.inner.lock().unwrap().active = Instant::now();
        }

        let Some(host) = self.host_opt() else {
            return;
        };
        let permits = Arc::new(tokio::sync::Semaphore::new(
            Self::URLTEST_STARTUP_CONCURRENCY,
        ));
        let mut tasks = Vec::with_capacity(self.urltest.len());
        for (tag, state) in &self.urltest {
            let weak = Arc::downgrade(self);
            let tag = tag.clone();
            let state = state.clone();
            let permits = permits.clone();
            let Some(task) = host.scope().spawn_scoped(async move {
                let Ok(_permit) = permits.acquire_owned().await else {
                    return;
                };
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                // PostStart uses force=false so a fresh persisted
                // history entry is reused without a duplicate dial.
                let _ = manager.urltest_run(&tag, &state, false, None, None).await;
            }) else {
                continue;
            };
            tasks.push(task);
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    /// outbound.Manager.CheckOutbounds(true) on interface
    /// switch (route/router.go ResetNetwork): every urltest
    /// group force-rechecks now, ignoring interval/fresh
    /// history. Synchronous entry (host callback thread may
    /// have no runtime): the recheck task spawns on the
    /// captured engine runtime. Concurrent switches
    /// coalesce through `recheck_pending` — a switch landing
    /// during an in-flight recheck queues exactly one more
    /// run instead of dying on the checking conflict, so
    /// the final selection always reflects the last network.
    pub fn check_outbounds_force(self: &Arc<Self>) {
        if self.network_paused() {
            return;
        }
        for (tag, state) in &self.urltest {
            if state.recheck_pending.swap(true, Ordering::SeqCst) {
                continue;
            }
            let Some(host) = self.host_opt() else {
                state.recheck_pending.store(false, Ordering::SeqCst);
                continue;
            };
            let weak = Arc::downgrade(self);
            let tag = tag.clone();
            let state = state.clone();
            let task_state = state.clone();
            let spawned = host.scope().spawn_scoped(async move {
                let state = task_state;
                let _host = host;
                loop {
                    state.recheck_pending.store(false, Ordering::SeqCst);
                    // Wait out any in-flight check (background
                    // loop or manual): its probes may predate
                    // the switch.
                    loop {
                        let notified = state.checking_done.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if !state.checking.load(Ordering::SeqCst) {
                            break;
                        }
                        notified.await;
                    }
                    let Some(manager) = weak.upgrade() else {
                        state.recheck_pending.store(false, Ordering::SeqCst);
                        return;
                    };
                    // InterfaceUpdated CheckOutbounds(true)
                    // does not Touch: no lastActive update, no
                    // ticker start (urltest.go InterfaceUpdated).
                    let _ = manager.urltest_run(&tag, &state, true, None, None).await;
                    if !state.recheck_pending.load(Ordering::SeqCst) {
                        return;
                    }
                }
            });
            if spawned.is_none() {
                // Engine not started / stopping: no recheck
                // task; the next switch retries.
                state.recheck_pending.store(false, Ordering::SeqCst);
            }
        }
    }

    pub(crate) fn urltest_ensure_loop(self: &Arc<Self>, tag: String, state: Arc<UrlTestState>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let Some(mut timer) = state.clock.touch() else {
            return;
        };
        // Weak: the loop must not keep the manager (and
        // through it the engine assembly) alive (strong Arc
        // here formed a manager<->loop cycle that only
        // idle_timeout eventually broke).
        let weak = Arc::downgrade(self);
        runtime::spawn_scoped(async move {
            // Preserve the deadline-anchored cadence while active.
            let mut deadline = timer.first_deadline(state.interval);
            loop {
                tokio::time::sleep_until(deadline).await;
                deadline = tokio::time::Instant::from_std(common::next_deadline(
                    deadline.into_std(),
                    state.interval,
                    std::time::Instant::now(),
                ));
                if !timer.due(Instant::now(), state.idle_timeout) {
                    return;
                }
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                let _ = manager.urltest_run(&tag, &state, false, None, None).await;
            }
        });
    }

    /// Manual trigger (official URLTest(ctx) / CheckOutbounds force).
    /// Returns member -> delay ms for reachable members.
    pub async fn urltest_check(
        self: &Arc<Self>,
        group: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        self.scoped(Box::pin(self.urltest_check_entry(group))).await
    }

    pub(crate) async fn urltest_check_entry(
        self: &Arc<Self>,
        group: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        if let Some(state) = self.urltest.get(group).cloned() {
            // Manual URLTest(ctx) is force=true with no overall
            // deadline (protocol/group/urltest.go URLTest).
            // It does not Touch: no lastActive update and no
            // ticker start, so a manual check alone does not
            // keep the group rechecking past idle_timeout.
            let (snapshot, _) = self.urltest_run(group, &state, true, None, None).await?;
            return Ok(snapshot);
        }
        // libbox URLTest(ctx, group): selector/loadbalance groups
        // probe every member too (daemon/started_service.go
        // URLTestOutbounds with the service ctx, force=true, no
        // overall deadline); delays are stored for the group
        // UI. Only a non-group outbound errors.
        match self.host().kind_clone(group) {
            Some(OutboundKind::Selector { .. } | OutboundKind::LoadBalance { .. }) => {}
            Some(_) => return Err(msg(format!("{group} is not a group"))),
            None => return Err(msg(format!("unknown outbound: {group}"))),
        }
        self.group_delay_deadline_entry(group, "https://www.gstatic.com/generate_204", None)
            .await
    }

    /// URLTest group state by tag, if configured.
    pub fn urltest_state(&self, group: &str) -> Option<Arc<UrlTestState>> {
        self.urltest.get(group).cloned()
    }

    pub fn manual_delays(&self, group: &str) -> HashMap<String, u16> {
        self.manual_delays
            .lock()
            .unwrap()
            .get(group)
            .cloned()
            .unwrap_or_default()
    }

    /// Configured health-check link of a urltest/loadbalance
    /// group. Clash getGroupDelay calls the group's own
    /// URLTest(ctx) for these (api_meta_group.go), so the
    /// panel query url is ignored and the group link —
    /// http included — is probed; only selector groups use
    /// the query url.
    pub fn group_test_link(&self, group: &str) -> Option<String> {
        if let Some(state) = self.urltest.get(group) {
            return Some(state.url.clone());
        }
        self.loadbalance.get(group).map(|s| s.url.clone())
    }

    pub fn urltest_latencies(&self, group: &str) -> HashMap<String, u16> {
        self.urltest
            .get(group)
            .map(|s| s.latencies.lock().unwrap().clone())
            .unwrap_or_default()
    }

    pub fn urltest_selected(&self, group: &str) -> Option<String> {
        self.urltest
            .get(group)
            .and_then(|s| s.selected_tcp.lock().unwrap().clone())
    }

    pub fn urltest_selected_udp(&self, group: &str) -> Option<String> {
        self.urltest
            .get(group)
            .and_then(|s| s.selected_udp.lock().unwrap().clone())
    }

    /// protocol/group/urltest.go URLTestGroup.urlTest: a
    /// checking conflict returns an empty result immediately
    /// (no waiting for the in-flight run). Returns the group
    /// latency snapshot plus per-member outcomes.
    pub async fn urltest_run(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<UrlTestState>,
        force: bool,
        deadline: Option<Instant>,
        on_result: Option<&ProbeCallback>,
    ) -> Result<(HashMap<String, u16>, ProbeOutcomes), CoreError> {
        if state.checking.swap(true, Ordering::SeqCst) {
            return Ok((HashMap::new(), HashMap::new()));
        }
        let _guard = CheckingGuard(&state.checking, &state.checking_done);
        let visited = Arc::new(Mutex::new([group.to_string()].into_iter().collect()));
        self.urltest_run_inner(group, state, force, deadline, on_result, &visited)
            .await
    }

    pub(crate) async fn urltest_run_inner(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<UrlTestState>,
        force: bool,
        deadline: Option<Instant>,
        on_result: Option<&ProbeCallback>,
        visited: &Arc<Mutex<std::collections::HashSet<String>>>,
    ) -> Result<(HashMap<String, u16>, ProbeOutcomes), CoreError> {
        if self.network_paused() {
            return Ok((HashMap::new(), HashMap::new()));
        }
        if !matches!(
            self.host().kind_clone(group),
            Some(OutboundKind::UrlTest { .. })
        ) {
            return Err(msg(format!("{group} is not a urltest group")));
        }
        let members = self.group_members(group);
        let state_cb = state.clone();
        let member_set: std::collections::HashSet<String> = members.iter().cloned().collect();
        let results = self
            .probe_members_inner(
                &members,
                &state.url,
                deadline,
                force,
                state.interval,
                &move |member, delay| {
                    if member_set.contains(member) {
                        let mut latencies = state_cb.latencies.lock().unwrap();
                        match delay {
                            Some(delay) => {
                                latencies.insert(member.to_string(), delay);
                            }
                            None => {
                                latencies.remove(member);
                            }
                        }
                    }
                    if let Some(on_result) = on_result {
                        on_result(member, delay);
                    }
                },
                visited,
            )
            .await;
        // Reconcile: success/fresh-skip stores, failure
        // deletes, cancellation keeps the previous latency
        // (and its history, handled in the batch collector).
        let mut latencies = state.latencies.lock().unwrap();
        for member in &members {
            match results.get(member) {
                Some(ProbeOutcome::Delay(delay)) => {
                    latencies.insert(member.clone(), *delay);
                }
                Some(ProbeOutcome::Skipped(Some(delay))) => {
                    latencies.insert(member.clone(), *delay);
                }
                Some(ProbeOutcome::Failed) => {
                    latencies.remove(member);
                }
                Some(ProbeOutcome::Skipped(None)) | None => {}
            }
        }
        let snapshot = latencies.clone();
        drop(latencies);
        // A batch consisting entirely of cancelled or gate-blocked
        // attempts has no new evidence for reselection/interruption.
        if results.is_empty() || results.values().any(|v| *v != ProbeOutcome::Skipped(None)) {
            self.urltest_perform_update_check(group, state, &members);
        }
        Ok((snapshot, results))
    }

    /// protocol/group/urltest.go performUpdateCheck: Select
    /// per network from current history/latencies; when the
    /// previous selection exists and changes, interrupt the
    /// group's existing connections (external ones only when
    /// interrupt_exist_connections is set) and refresh the
    /// reference graph (route/reference.go urltest history
    /// hook). Returns whether a selection was (re)stored.
    pub(crate) fn urltest_perform_update_check(
        &self,
        group: &str,
        state: &Arc<UrlTestState>,
        members: &[String],
    ) -> bool {
        let latencies = state.latencies.lock().unwrap().clone();
        let mut updated = false;
        let mut selected_any = false;
        for network in ["tcp", "udp"] {
            let selected_mutex = if network == "udp" {
                &state.selected_udp
            } else {
                &state.selected_tcp
            };
            let mut selected = selected_mutex.lock().unwrap();
            let current = selected.clone().filter(|m| members.contains(m));
            let picked = urltest_select(
                members,
                &latencies,
                current.as_deref(),
                state.tolerance,
                state.fallback_enabled,
                state.fallback_max_delay_ms,
                |m| self.host().member_supports_network(m, network),
            );
            if picked != *selected {
                if current.is_some() {
                    updated = true;
                }
                *selected = picked;
                selected_any = true;
            }
        }
        if updated {
            self.interrupt_group_connections(group, state.interrupt_exist_connections);
        }
        self.host().update_references();
        selected_any
    }

    /// A5 (route/conn.go deleteURLTestHistory +
    /// protocol/group/urltest.go DialContext/ListenPacket):
    /// a dial through a chain containing urltest groups
    /// failed (caller already excluded closed/canceled):
    /// delete the leaf's URL-test history and reselect every
    /// urltest group in the chain, innermost first
    /// (slices.Backward). Latency entries naming the leaf —
    /// directly or through a nested group whose real tag is
    /// the leaf — are removed so Select cannot keep the
    /// dead member as its tolerance baseline.
    pub fn urltest_dial_failed(&self, chain: &[String], leaf: &str) {
        let groups: Vec<String> = chain
            .iter()
            .filter(|tag| self.urltest.contains_key(*tag))
            .cloned()
            .collect();
        if groups.is_empty() {
            return;
        }
        self.record_urltest_history(leaf, None);
        for group in groups.iter().rev() {
            let Some(state) = self.urltest.get(group).cloned() else {
                continue;
            };
            let members = self.group_members(group);
            {
                let mut latencies = state.latencies.lock().unwrap();
                latencies.retain(|member, _| member != leaf && self.real_tag(member) != leaf);
            }
            self.urltest_perform_update_check(group, &state, &members);
        }
    }

    /// A9: drop urltest/loadbalance latencies naming
    /// removed provider nodes and reselect urltest groups
    /// from surviving members.
    pub(crate) fn prune_removed_group_members(&self, removed: &[String]) {
        let is_removed = |tag: &str| removed.iter().any(|r| r == tag);
        for state in self.loadbalance.values() {
            state
                .latencies
                .lock()
                .unwrap()
                .retain(|member, _| !is_removed(member));
        }
        for (group, state) in &self.urltest {
            state
                .latencies
                .lock()
                .unwrap()
                .retain(|member, _| !is_removed(member));
            let members = self.group_members(group);
            self.urltest_perform_update_check(group, state, &members);
        }
    }
}

/// protocol/group/urltest.go Select(network): the current selection
/// (when it has history) is the baseline; a candidate supporting
/// the network wins only if baseline_delay > candidate_delay +
/// tolerance. With no history at all (every member failed, history
/// deleted) the first member supporting the network is returned —
/// the previous selection is NOT kept.
///
/// SBR fallback branch (fallback_enabled): current selection and
/// tolerance are ignored; the first member in group order with
/// delay <= max_delay wins (max_delay <= 0 means any delay), except
/// a 0 delay does not break the scan; when every delay exceeds
/// max_delay the smallest delay wins.
pub(crate) fn urltest_select(
    members: &[String],
    latencies: &HashMap<String, u16>,
    current: Option<&str>,
    tolerance: u16,
    fallback_enabled: bool,
    fallback_max_delay_ms: i64,
    supports: impl Fn(&str) -> bool,
) -> Option<String> {
    if fallback_enabled {
        let mut best: Option<(&String, u16)> = None;
        for member in members {
            if !supports(member) {
                continue;
            }
            let Some(delay) = latencies.get(member) else {
                continue;
            };
            let delay = *delay;
            if fallback_max_delay_ms <= 0 || i64::from(delay) <= fallback_max_delay_ms {
                best = Some((member, delay));
                if delay != 0 {
                    break;
                }
            } else if best.is_none_or(|(_, best_delay)| delay < best_delay) {
                best = Some((member, delay));
            }
        }
        if let Some((member, _)) = best {
            return Some(member.clone());
        }
        return members.iter().find(|m| supports(m)).cloned();
    }
    let mut best: Option<(&String, u16)> = current
        .and_then(|m| latencies.get(m).map(|d| (m, *d)))
        .map(|(m, d)| {
            (
                members
                    .iter()
                    .find(|x| x.as_str() == m)
                    .unwrap_or(&members[0]),
                d,
            )
        });
    if best.is_none() {
        // No baseline history: first supporting member with history
        // becomes the baseline only through the tolerance scan
        // below; with no history at all Select returns the first
        // supporting member.
        if !members
            .iter()
            .any(|m| supports(m) && latencies.contains_key(m))
        {
            return members.iter().find(|m| supports(m)).cloned();
        }
    }
    for member in members {
        if !supports(member) {
            continue;
        }
        let Some(delay) = latencies.get(member) else {
            continue;
        };
        let wins = match best {
            None => true,
            Some((_, best_delay)) => best_delay > delay.saturating_add(tolerance),
        };
        if wins {
            best = Some((member, *delay));
        }
    }
    best.map(|(member, _)| member.clone())
}
