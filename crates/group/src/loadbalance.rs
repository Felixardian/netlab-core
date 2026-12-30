//! Split from `urltest.rs` (layout batch 5, pure move):
//! loadbalance group state and selection.

#[allow(unused_imports)]
use crate::manager::GroupManager;
#[allow(unused_imports)]
use crate::probe::*;
#[allow(unused_imports)]
use crate::urltest::{CheckingGuard, LoopGuard, UrlTestState};
#[allow(unused_imports)]
use common::{msg, CoreError, Target};
#[allow(unused_imports)]
use common::{parse_duration, OutboundKind, TlsOptions};
#[allow(unused_imports)]
use std::collections::HashMap;
#[allow(unused_imports)]
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[allow(unused_imports)]
use std::sync::{Arc, Mutex};
#[allow(unused_imports)]
use std::time::{Duration, Instant};
#[allow(unused_imports)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

impl GroupManager {
    // ---- loadbalance (protocol/group/loadbalance.go) ----

    pub(crate) fn build_loadbalance_states(
        outbounds: &[common::Outbound],
    ) -> HashMap<String, Arc<LoadBalanceState>> {
        outbounds
            .iter()
            .filter_map(|o| {
                LoadBalanceState::from_kind(&o.kind).map(|s| (o.tag.clone(), Arc::new(s)))
            })
            .collect()
    }

    pub(crate) fn loadbalance_ensure_loop(
        self: &Arc<Self>,
        tag: String,
        state: Arc<LoadBalanceState>,
    ) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if state.loop_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(self);
        runtime::spawn_scoped(async move {
            let _loop_guard = LoopGuard(&state.loop_started);
            // Touch ticker every interval, first check one
            // interval after Touch (no startup/first-dial
            // probe; see urltest_post_start deviation note);
            // stop when idle beyond idle_timeout. Weak like
            // urltest: no manager<->loop strong cycle.
            // Deadline-anchored cadence (detail batch 6,
            // same as urltest): probe duration does not
            // drift the period, missed beats skip.
            let mut deadline = tokio::time::Instant::now() + state.interval;
            loop {
                tokio::time::sleep_until(deadline).await;
                deadline = tokio::time::Instant::from_std(common::next_deadline(
                    deadline.into_std(),
                    state.interval,
                    std::time::Instant::now(),
                ));
                if state.last_active.lock().unwrap().elapsed() > state.idle_timeout {
                    return;
                }
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                let _ = manager
                    .loadbalance_run(&tag, &state, false, None, None)
                    .await;
            }
        });
    }

    /// Manual health-check trigger; returns member -> delay ms for
    /// reachable (alive) members.
    pub async fn loadbalance_check(
        self: &Arc<Self>,
        group: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        self.scoped(Box::pin(self.loadbalance_check_entry(group)))
            .await
    }

    pub(crate) async fn loadbalance_check_entry(
        self: &Arc<Self>,
        group: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        let state = self
            .loadbalance
            .get(group)
            .ok_or_else(|| msg(format!("{group} is not a loadbalance group")))?
            .clone();
        // Manual check does not Touch (see urltest_check).
        let (snapshot, _) = self
            .loadbalance_run(group, &state, true, None, None)
            .await?;
        Ok(snapshot)
    }

    pub fn loadbalance_latencies(&self, group: &str) -> HashMap<String, u16> {
        self.loadbalance
            .get(group)
            .map(|s| s.latencies.lock().unwrap().clone())
            .unwrap_or_default()
    }

    /// Same checking semantics as urltest: conflict returns
    /// empty immediately.
    pub(crate) async fn loadbalance_run(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<LoadBalanceState>,
        force: bool,
        deadline: Option<Instant>,
        on_result: Option<&ProbeCallback>,
    ) -> Result<(HashMap<String, u16>, ProbeOutcomes), CoreError> {
        if state.checking.swap(true, Ordering::SeqCst) {
            return Ok((HashMap::new(), HashMap::new()));
        }
        let _guard = CheckingGuard(&state.checking, &state.checking_done);
        let visited = Arc::new(Mutex::new([group.to_string()].into_iter().collect()));
        self.loadbalance_run_inner(group, state, force, deadline, on_result, &visited)
            .await
    }

    pub(crate) async fn loadbalance_run_inner(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<LoadBalanceState>,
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
            Some(OutboundKind::LoadBalance { .. })
        ) {
            return Err(msg(format!("{group} is not a loadbalance group")));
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
        Ok((latencies.clone(), results))
    }

    /// LoadBalanceGroup strategies (protocol/group/loadbalance.go):
    /// round-robin scan + nextFallback; consistent-hashing
    /// jumpHash(getKey) with 5 retries then full scan;
    /// sticky-sessions src+dst key pinned in a TTL cache
    /// (1000 entries), re-picked when the pinned member is gone
    /// or not alive. `key` = (source, destination host).
    pub(crate) fn loadbalance_pick(
        &self,
        tag: &str,
        members: &[String],
        network: &str,
        key: Option<&(String, String)>,
    ) -> String {
        let Some(state) = self.loadbalance.get(tag) else {
            return members[0].clone();
        };
        let latencies = state.latencies.lock().unwrap();
        let alive = |m: &String| {
            latencies.contains_key(m) && self.host().member_supports_network(m, network)
        };
        let any_alive = members.iter().any(&alive);
        if any_alive {
            match state.strategy.as_str() {
                "consistent-hashing" => {
                    let dst = key.map(|k| k.1.as_str()).unwrap_or("");
                    let mut hash = fnv1a64(&loadbalance_key(dst));
                    for _ in 0..5 {
                        let idx = jump_hash(hash, members.len() as i32) as usize;
                        if alive(&members[idx]) {
                            return members[idx].clone();
                        }
                        hash = hash.wrapping_add(1);
                    }
                    for member in members {
                        if alive(member) {
                            return member.clone();
                        }
                    }
                }
                "sticky-sessions" => {
                    let (src, dst) = key
                        .map(|k| (k.0.as_str(), k.1.as_str()))
                        .unwrap_or(("", ""));
                    let hash = fnv1a64(&format!("{src}{}", loadbalance_key(dst)));
                    {
                        let mut sticky = state.sticky.lock().unwrap();
                        sticky.retain(|_, (_, at)| at.elapsed() < state.ttl);
                        if let Some((pinned, at)) = sticky.get_mut(&hash) {
                            if members.contains(pinned) && alive(pinned) {
                                *at = Instant::now();
                                return pinned.clone();
                            }
                        }
                    }
                    // strategyStickySessions selectIndex mixes in
                    // time so a fresh pin is not deterministic.
                    // urltest.go Time: TimeFuncFromContext.
                    let seed = hash.wrapping_add(runtime::unix_now_nanos() as u64);
                    let mut picked = None;
                    for _ in 0..5 {
                        let idx = jump_hash(seed, members.len() as i32) as usize;
                        if alive(&members[idx]) {
                            picked = Some(members[idx].clone());
                            break;
                        }
                    }
                    let picked = picked
                        .or_else(|| members.iter().find(|m| alive(m)).cloned())
                        .unwrap_or_else(|| members[0].clone());
                    let mut sticky = state.sticky.lock().unwrap();
                    if sticky.len() >= 1000 {
                        if let Some(oldest) = sticky
                            .iter()
                            .min_by_key(|(_, (_, at))| *at)
                            .map(|(k, _)| *k)
                        {
                            sticky.remove(&oldest);
                        }
                    }
                    sticky.insert(hash, (picked.clone(), Instant::now()));
                    return picked;
                }
                _ => {
                    let mut index = state.rr_index.lock().unwrap();
                    for offset in 0..members.len() {
                        let i = (*index + offset) % members.len();
                        if alive(&members[i]) {
                            *index = (i + 1) % members.len();
                            return members[i].clone();
                        }
                    }
                }
            }
        }
        drop(latencies);
        let candidates: Vec<&String> = members
            .iter()
            .filter(|m| self.host().member_supports_network(m, network))
            .collect();
        if candidates.is_empty() {
            return members[0].clone();
        }
        let next =
            (state.fallback_index.fetch_add(1, Ordering::SeqCst) as usize + 1) % candidates.len();
        candidates[next].clone()
    }
}

/// protocol/group/loadbalance.go group state: health-check history
/// (alive = successful probe), round-robin index, fallback index.
pub(crate) fn fnv1a64(data: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in data.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// jumpHash (protocol/group/loadbalance.go, Google jump
/// consistent hash).
pub(crate) fn jump_hash(mut key: u64, buckets: i32) -> i32 {
    let (mut b, mut j) = (-1i64, 0i64);
    while j < i64::from(buckets) {
        b = j;
        key = key.wrapping_mul(2862933555777941757).wrapping_add(1);
        j = ((b + 1) as f64 * ((1i64 << 31) as f64 / ((key >> 33) + 1) as f64)) as i64;
    }
    b as i32
}

/// getKey: IP literal as-is, otherwise eTLD+1. Built-in
/// second-level suffix list instead of the full public suffix
/// list (deviation stated in the module doc).
pub(crate) fn loadbalance_key(host: &str) -> String {
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    const SECOND_LEVEL: &[&str] = &[
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "or.jp",
        "ne.jp", "com.cn", "net.cn", "org.cn", "gov.cn", "com.tw", "org.tw", "com.hk", "org.hk",
        "co.kr", "or.kr", "com.br", "com.mx", "co.in", "com.sg", "com.my", "co.nz", "co.za",
        "com.ar", "com.co", "com.pe", "com.ve", "com.tr", "com.pl", "com.ru", "com.ua",
    ];
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() <= 2 {
        return host.to_string();
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if SECOND_LEVEL.contains(&last_two.as_str()) {
        labels[labels.len() - 3..].join(".")
    } else {
        last_two
    }
}

pub struct LoadBalanceState {
    pub(crate) url: String,
    pub(crate) interval: Duration,
    pub(crate) idle_timeout: Duration,
    /// ttl: sticky-sessions lifetime (default 10m).
    pub(crate) ttl: Duration,
    pub(crate) strategy: String,
    pub(crate) sticky: Mutex<HashMap<u64, (String, Instant)>>,
    pub(crate) latencies: Mutex<HashMap<String, u16>>,
    pub(crate) last_active: Mutex<Instant>,
    pub(crate) checking: AtomicBool,
    pub(crate) loop_started: AtomicBool,
    pub(crate) checking_done: tokio::sync::Notify,
    pub(crate) rr_index: Mutex<usize>,
    pub(crate) fallback_index: AtomicU32,
}

impl LoadBalanceState {
    pub(crate) fn from_kind(kind: &OutboundKind) -> Option<Self> {
        let OutboundKind::LoadBalance {
            url,
            interval,
            idle_timeout,
            ttl,
            strategy,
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
            // NewLoadBalanceGroup: empty url defaults to the
            // generate_204 link.
            url: url
                .clone()
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into()),
            interval: dur(interval, 180),
            idle_timeout: dur(idle_timeout, 1800),
            ttl: dur(ttl, 600),
            strategy: strategy
                .clone()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "round-robin".into()),
            sticky: Mutex::new(HashMap::new()),
            latencies: Mutex::new(HashMap::new()),
            last_active: Mutex::new(Instant::now()),
            checking: AtomicBool::new(false),
            loop_started: AtomicBool::new(false),
            checking_done: tokio::sync::Notify::new(),
            rr_index: Mutex::new(0),
            fallback_index: AtomicU32::new(0),
        })
    }
}
