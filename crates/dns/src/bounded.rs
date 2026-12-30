// Resource boundedness batch 2 (DNS concurrency): every
// upstream exchange, optimistic refresh, singleflight
// waiter set and gate/pool map in the DNS layer has a hard
// bound with a counted overflow, instead of queueing or
// growing without limit under a query flood.
//
// Deviation (explicit, robustness only): official sing-box
// (dns/client.go, dns/transport/*.go) has no exchange
// concurrency cap — a flood spawns unbounded upstream
// exchanges (goroutines, dials, detour sessions). The caps
// below are internal constants, not configuration and not
// official semantics: excess exchanges fail fast with
// SERVFAIL (no queueing, so a saturated server cannot pile
// up waiters behind its own deadline), group members each
// take their own permit (a race cannot break the global
// bound), and the fakeip lease commit runs inside the
// permit like every other transport (no bypass).

#[allow(unused_imports)]
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

/// Concurrent upstream exchanges across all servers.
pub const DNS_EXCHANGE_GLOBAL_LIMIT: usize = 256;
/// Concurrent upstream exchanges per server tag.
pub const DNS_EXCHANGE_PER_SERVER_LIMIT: usize = 64;
/// Concurrent optimistic-cache background refreshes (each
/// owns a thread + runtime, so this also caps threads).
pub const DNS_OPTIMISTIC_REFRESH_LIMIT: usize = 16;
/// Waiters sharing one singleflight leader; excess queries
/// exchange solo (still exchange-gate bounded) instead of
/// piling onto one broadcast channel.
pub const DNS_SINGLEFLIGHT_FOLLOWER_LIMIT: usize = 64;
/// Times a singleflight follower whose leader failed (or
/// returned a non-cacheable rcode) may loop back and retry
/// upstream itself, with a small backoff, before surfacing
/// the leader's result. Bounds fast-failure rotation: without
/// it, N waiters on a SERVFAIL-ing server become N serial
/// upstream exchanges.
pub const DNS_SINGLEFLIGHT_FOLLOWER_RETRIES: usize = 3;
/// Distinct establishment-gate keys kept per gate map
/// (DoH + conn pools); idle gates are pruned at the cap
/// and an overflow key gets an ephemeral gate.
pub const DNS_GATE_MAP_CAP: usize = 128;
/// Distinct server identities kept per DoH pool map
/// (h1 idle streams / h2 sessions), aligned with the mux
/// pool cap in conn_pool.rs.
pub const DNS_DOH_POOL_CAP: usize = 64;
/// Distinct server tags with a tracked per-server
/// semaphore; idle entries are pruned at the cap and an
/// overflow tag shares one overflow semaphore.
const DNS_PER_SERVER_MAP_CAP: usize = 256;
/// In-flight platform local-DNS callbacks (spawn_blocking;
/// the permit is held by the blocking closure, so a caller
/// timeout does not free the slot while the host callback
/// still runs).
pub const DNS_LOCAL_PLATFORM_LIMIT: usize = 32;

/// Two-level exchange gate + optimistic-refresh gate +
/// overflow counters for one DNS router.
pub struct DnsBounded {
    global: Arc<tokio::sync::Semaphore>,
    global_limit: usize,
    per_server_limit: usize,
    per_server: Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>,
    per_server_overflow: Arc<tokio::sync::Semaphore>,
    refresh: Arc<tokio::sync::Semaphore>,
    refresh_limit: usize,
    gate_dropped_global: AtomicU64,
    gate_dropped_per_server: AtomicU64,
    refresh_dropped: AtomicU64,
    refresh_skipped_inflight: AtomicU64,
    follower_overflow: AtomicU64,
    follower_retry_exhausted: AtomicU64,
}

/// Held for the whole upstream exchange (dial + TLS +
/// read + fakeip lease commit); dropping releases both
/// levels.
pub struct ExchangePermit {
    _global: tokio::sync::OwnedSemaphorePermit,
    _per_server: tokio::sync::OwnedSemaphorePermit,
}

impl Default for DnsBounded {
    fn default() -> Self {
        Self::with_limits(
            DNS_EXCHANGE_GLOBAL_LIMIT,
            DNS_EXCHANGE_PER_SERVER_LIMIT,
            DNS_OPTIMISTIC_REFRESH_LIMIT,
        )
    }
}

impl DnsBounded {
    pub fn with_limits(global_limit: usize, per_server_limit: usize, refresh_limit: usize) -> Self {
        Self {
            global: Arc::new(tokio::sync::Semaphore::new(global_limit)),
            global_limit,
            per_server_limit,
            per_server: Mutex::new(HashMap::new()),
            per_server_overflow: Arc::new(tokio::sync::Semaphore::new(per_server_limit)),
            refresh: Arc::new(tokio::sync::Semaphore::new(refresh_limit)),
            refresh_limit,
            gate_dropped_global: AtomicU64::new(0),
            gate_dropped_per_server: AtomicU64::new(0),
            refresh_dropped: AtomicU64::new(0),
            refresh_skipped_inflight: AtomicU64::new(0),
            follower_overflow: AtomicU64::new(0),
            follower_retry_exhausted: AtomicU64::new(0),
        }
    }

    fn per_server_semaphore(&self, tag: &str) -> Arc<tokio::sync::Semaphore> {
        let mut map = self.per_server.lock().unwrap();
        if let Some(semaphore) = map.get(tag) {
            return semaphore.clone();
        }
        if map.len() >= DNS_PER_SERVER_MAP_CAP {
            // A cloned semaphore may be between lookup and try_acquire.
            // Its caller must not race a second budget for the same tag.
            map.retain(|_, sem| {
                Arc::strong_count(sem) > 1 || sem.available_permits() < self.per_server_limit
            });
        }
        if map.len() >= DNS_PER_SERVER_MAP_CAP {
            return self.per_server_overflow.clone();
        }
        let semaphore = Arc::new(tokio::sync::Semaphore::new(self.per_server_limit));
        map.insert(tag.to_string(), semaphore.clone());
        semaphore
    }

    /// Non-blocking two-level acquire: `None` (counted)
    /// means the caller SERVFAILs immediately instead of
    /// queueing behind a saturated server.
    pub fn try_acquire_exchange(&self, tag: &str) -> Option<ExchangePermit> {
        let global = match self.global.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                self.gate_dropped_global.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        match self.per_server_semaphore(tag).try_acquire_owned() {
            Ok(per_server) => Some(ExchangePermit {
                _global: global,
                _per_server: per_server,
            }),
            Err(_) => {
                self.gate_dropped_per_server.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Non-blocking optimistic-refresh acquire: `None`
    /// (counted) means the refresh is abandoned; the stale
    /// entry stays and a later hit retries.
    pub fn try_acquire_refresh(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        match self.refresh.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                self.refresh_dropped.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn note_refresh_skipped_inflight(&self) {
        self.refresh_skipped_inflight
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_follower_overflow(&self) {
        self.follower_overflow.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_follower_retry_exhausted(&self) {
        self.follower_retry_exhausted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Gate-local snapshot fields (DnsState::bounded_stats
    /// adds the map/inflight/pending depths).
    pub fn gate_stats(&self) -> DnsBoundedStats {
        let per_server = self.per_server.lock().unwrap();
        DnsBoundedStats {
            exchange_in_flight: self.global_limit - self.global.available_permits(),
            exchange_global_limit: self.global_limit,
            exchange_per_server_limit: self.per_server_limit,
            exchange_per_server_tracked: per_server.len(),
            exchange_per_server_max_in_flight: per_server
                .values()
                .map(|semaphore| self.per_server_limit - semaphore.available_permits())
                .max()
                .unwrap_or(0),
            gate_dropped_global: self.gate_dropped_global.load(Ordering::Relaxed),
            gate_dropped_per_server: self.gate_dropped_per_server.load(Ordering::Relaxed),
            refresh_in_flight: self.refresh_limit - self.refresh.available_permits(),
            refresh_limit: self.refresh_limit,
            refresh_dropped: self.refresh_dropped.load(Ordering::Relaxed),
            refresh_skipped_inflight: self.refresh_skipped_inflight.load(Ordering::Relaxed),
            follower_overflow: self.follower_overflow.load(Ordering::Relaxed),
            follower_retry_exhausted: self.follower_retry_exhausted.load(Ordering::Relaxed),
            ..DnsBoundedStats::default()
        }
    }
}

/// Observable boundedness snapshot (`service.memoryStats`
/// `dnsBounded`): gate drops, permit-lease depths,
/// singleflight inflight/followers and pooled-connection
/// pending counts, all read live.
#[derive(Debug, Clone, Copy, Default)]
pub struct DnsBoundedStats {
    pub exchange_in_flight: usize,
    pub exchange_global_limit: usize,
    pub exchange_per_server_limit: usize,
    pub exchange_per_server_tracked: usize,
    pub exchange_per_server_max_in_flight: usize,
    pub gate_dropped_global: u64,
    pub gate_dropped_per_server: u64,
    pub refresh_in_flight: usize,
    pub refresh_limit: usize,
    pub refresh_dropped: u64,
    pub refresh_skipped_inflight: u64,
    /// Singleflight leaders currently exchanging.
    pub singleflight_inflight: usize,
    /// Waiters currently sharing those leaders.
    pub singleflight_followers: usize,
    pub follower_overflow: u64,
    pub follower_retry_exhausted: u64,
    /// Optimistic refreshes currently dedup-tracked.
    pub refreshing: usize,
    pub local_platform_in_flight: usize,
    pub local_platform_limit: usize,
    pub local_platform_dropped: u64,
    pub doh_gates: usize,
    pub conn_gates: usize,
    pub doh_pool_keys: usize,
    pub doh_idle_connections: usize,
    pub doh_h2_sessions: usize,
    pub doh_h2_in_flight: usize,
    pub mux_pool_keys: usize,
    /// Queries registered on shared mux connections
    /// awaiting a response.
    pub mux_pending: usize,
}

/// Establishment gate for `key`, capped: at the cap, idle
/// (unlocked) gates are pruned first; a key that still
/// does not fit gets an ephemeral gate that is not
/// inserted (its establishment still runs, bounded by the
/// exchange gate, it just cannot single-flight against another overflow dial).
pub fn gate_for(
    map: &Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    key: &str,
) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = map.lock().unwrap();
    if let Some(gate) = map.get(key) {
        return gate.clone();
    }
    if map.len() >= DNS_GATE_MAP_CAP {
        prune_idle_gates(&mut map);
    }
    if map.len() >= DNS_GATE_MAP_CAP {
        return Arc::new(tokio::sync::Mutex::new(()));
    }
    let gate = Arc::new(tokio::sync::Mutex::new(()));
    map.insert(key.to_string(), gate.clone());
    gate
}

/// Drop gates nobody holds (a held gate is mid-dial and
/// must stay so followers keep single-flighting).
pub fn prune_idle_gates(map: &mut HashMap<String, Arc<tokio::sync::Mutex<()>>>) -> usize {
    let before = map.len();
    map.retain(|_, gate| Arc::strong_count(gate) > 1 || gate.try_lock().is_err());
    before - map.len()
}

/// Insert into a capped pool map: an existing key
/// replaces; at the cap the oldest evictable entries are
/// dropped until there is room; when nothing is evictable
/// the value is not inserted (`false`, caller drops it /
/// uses it unpooled).
pub fn insert_capped<K: Clone + Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    key: K,
    value: V,
    cap: usize,
    evictable: impl Fn(&V) -> bool,
    last_used: impl Fn(&V) -> Instant,
) -> bool {
    if map.contains_key(&key) || map.len() < cap {
        map.insert(key, value);
        return true;
    }
    while map.len() >= cap {
        let oldest = map
            .iter()
            .filter(|(_, entry)| evictable(entry))
            .min_by_key(|(_, entry)| last_used(entry))
            .map(|(key, _)| key.clone());
        match oldest {
            Some(victim) => {
                map.remove(&victim);
            }
            None => return false,
        }
    }
    map.insert(key, value);
    true
}

// -- platform local DNS (process-wide: host callbacks are
// per-process, and the blocking pool they run on is too) --

static LOCAL_PLATFORM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
    std::sync::OnceLock::new();
static LOCAL_PLATFORM_DROPPED: AtomicU64 = AtomicU64::new(0);

pub fn local_platform_semaphore() -> Arc<tokio::sync::Semaphore> {
    LOCAL_PLATFORM
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(DNS_LOCAL_PLATFORM_LIMIT)))
        .clone()
}

/// Non-blocking platform-callback acquire (counted drop).
pub fn local_platform_try_acquire() -> Option<tokio::sync::OwnedSemaphorePermit> {
    match local_platform_semaphore().try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => {
            LOCAL_PLATFORM_DROPPED.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

pub fn local_platform_in_flight() -> usize {
    DNS_LOCAL_PLATFORM_LIMIT - local_platform_semaphore().available_permits()
}

pub fn local_platform_dropped() -> u64 {
    LOCAL_PLATFORM_DROPPED.load(Ordering::Relaxed)
}

/// Run `f` on the blocking pool holding `permit` inside
/// the closure: dropping the returned future (caller
/// timeout) detaches the JoinHandle but the callback keeps
/// running — and keeps holding the permit — until it
/// actually returns, so the in-flight cap counts real
/// callbacks, not just un-timed-out callers.
pub async fn spawn_blocking_holding_permit<T, F>(
    permit: tokio::sync::OwnedSemaphorePermit,
    f: F,
) -> Result<T, tokio::task::JoinError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch114_pre_acquire_handles_cannot_split_a_live_gate() {
        let map = Mutex::new(HashMap::new());
        let held = gate_for(&map, "held");
        for i in 0..DNS_GATE_MAP_CAP {
            gate_for(&map, &i.to_string());
        }
        assert!(Arc::ptr_eq(&held, &gate_for(&map, "held")));
        let bounded = DnsBounded::with_limits(3, 1, 1);
        let pending = bounded.per_server_semaphore("a");
        for i in 0..DNS_PER_SERVER_MAP_CAP {
            bounded.per_server_semaphore(&i.to_string());
        }
        let _permit = pending.try_acquire_owned().unwrap();
        assert!(bounded.try_acquire_exchange("a").is_none());
        assert_eq!(bounded.gate_stats().gate_dropped_per_server, 1);
    }

    #[test]
    fn exchange_gate_two_levels_try_fail_counted() {
        let bounded = DnsBounded::with_limits(3, 2, 1);
        let _a1 = bounded.try_acquire_exchange("a").unwrap();
        let _a2 = bounded.try_acquire_exchange("a").unwrap();
        // Per-server level full for "a" while global has room.
        assert!(bounded.try_acquire_exchange("a").is_none());
        let _b1 = bounded.try_acquire_exchange("b").unwrap();
        // Global level full now.
        assert!(bounded.try_acquire_exchange("b").is_none());
        let stats = bounded.gate_stats();
        assert_eq!(stats.exchange_in_flight, 3);
        assert_eq!(stats.exchange_per_server_max_in_flight, 2);
        assert_eq!(stats.exchange_per_server_tracked, 2);
        assert_eq!(stats.gate_dropped_per_server, 1);
        assert_eq!(stats.gate_dropped_global, 1);
        // Releasing a permit reopens exactly one slot.
        drop(_a1);
        let _a3 = bounded.try_acquire_exchange("a").unwrap();
        assert_eq!(bounded.gate_stats().exchange_in_flight, 3);
    }

    #[test]
    fn refresh_gate_try_fail_counted() {
        let bounded = DnsBounded::with_limits(4, 4, 2);
        let _r1 = bounded.try_acquire_refresh().unwrap();
        let _r2 = bounded.try_acquire_refresh().unwrap();
        assert!(bounded.try_acquire_refresh().is_none());
        let stats = bounded.gate_stats();
        assert_eq!(stats.refresh_in_flight, 2);
        assert_eq!(stats.refresh_dropped, 1);
    }

    #[tokio::test]
    async fn gate_map_cap_prunes_idle_keeps_locked() {
        let map: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> = Mutex::new(HashMap::new());
        let held = gate_for(&map, "held");
        let _guard = held.lock().await;
        for index in 0..DNS_GATE_MAP_CAP + 40 {
            gate_for(&map, &format!("k{index}"));
        }
        let map_guard = map.lock().unwrap();
        assert!(map_guard.len() <= DNS_GATE_MAP_CAP, "{}", map_guard.len());
        assert!(map_guard.contains_key("held"), "locked gate pruned");
    }

    #[test]
    fn insert_capped_evicts_oldest_evictable_only() {
        let base = Instant::now();
        let mut map: HashMap<String, (Instant, bool)> = HashMap::new();
        for index in 0..3 {
            assert!(insert_capped(
                &mut map,
                format!("k{index}"),
                (base + Duration::from_secs(index), true),
                3,
                |entry| entry.1,
                |entry| entry.0,
            ));
        }
        // At cap: oldest evictable (k0) goes.
        assert!(insert_capped(
            &mut map,
            "k3".into(),
            (base + Duration::from_secs(3), true),
            3,
            |entry| entry.1,
            |entry| entry.0,
        ));
        assert!(!map.contains_key("k0") && map.contains_key("k3"));
        // Nothing evictable: not inserted, map unchanged.
        for entry in map.values_mut() {
            entry.1 = false;
        }
        assert!(!insert_capped(
            &mut map,
            "k4".into(),
            (base + Duration::from_secs(4), false),
            3,
            |entry| entry.1,
            |entry| entry.0,
        ));
        assert_eq!(map.len(), 3);
        // Existing key replaces even at cap.
        assert!(insert_capped(
            &mut map,
            "k3".into(),
            (base + Duration::from_secs(5), false),
            3,
            |entry| entry.1,
            |entry| entry.0,
        ));
    }

    // multi_thread: the test blocks on std channels while
    // the spawned caller must still run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocking_permit_held_past_caller_timeout() {
        // Batch 2 item 2: the permit lives in the
        // spawn_blocking closure, so a caller timeout does
        // not free the slot while the callback still runs.
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().try_acquire_owned().unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let call = tokio::spawn(async move {
            tokio::time::timeout(
                Duration::from_millis(50),
                spawn_blocking_holding_permit(permit, move || {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                    7
                }),
            )
            .await
        });
        started_rx.recv().unwrap();
        // Caller times out and its future is dropped...
        assert!(call.await.unwrap().is_err());
        // ...but the callback still holds the only permit.
        assert!(semaphore.clone().try_acquire_owned().is_err());
        let _ = release_tx.send(());
        // Once the callback returns, the slot frees.
        for _ in 0..100 {
            if semaphore.clone().try_acquire_owned().is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("permit never released after callback returned");
    }
}
