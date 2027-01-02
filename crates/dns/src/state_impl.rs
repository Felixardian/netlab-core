// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl DnsState {
    /// Hosts file lookup with hot reload (hosts_file.go
    /// File.Lookup/update): inside the 5s window a
    /// non-empty table is served as-is; past it, unchanged
    /// mtime+size extends the window, a changed file is
    /// re-read; stat/read failures keep the stale table.
    pub fn hosts_lookup(&self, path: &str, name: &str) -> Vec<IpAddr> {
        let canonical = canonical_name(name);
        let mut table = self.hosts.lock().unwrap();
        let entry = table.entry(path.to_string()).or_default();
        let now = Instant::now();
        if now < entry.expire && !entry.by_name.is_empty() {
            return entry.by_name.get(&canonical).cloned().unwrap_or_default();
        }
        let Ok(metadata) = std::fs::metadata(path) else {
            return entry.by_name.get(&canonical).cloned().unwrap_or_default();
        };
        let mod_time = metadata.modified().ok();
        if entry.loaded && entry.mod_time == mod_time && entry.size == metadata.len() {
            entry.expire = now + Duration::from_secs(5);
            return entry.by_name.get(&canonical).cloned().unwrap_or_default();
        }
        match std::fs::read_to_string(path) {
            Ok(content) => {
                entry.by_name = parse_hosts_content(&content);
                entry.mod_time = mod_time;
                entry.size = metadata.len();
                entry.expire = now + Duration::from_secs(5);
                entry.loaded = true;
                entry.by_name.get(&canonical).cloned().unwrap_or_default()
            }
            Err(_) => entry.by_name.get(&canonical).cloned().unwrap_or_default(),
        }
    }

    /// Current resolv.conf config (systemconfig.Source
    /// Configuration: recheck at most every 5s, reload on
    /// mtime change, `no-reload` pins it, an Equal reload
    /// keeps the previous snapshot).
    pub fn resolv_config(&self) -> Arc<ResolvConfig> {
        let mut guard = self.resolv.lock().unwrap();
        let now = Instant::now();
        if let Some(cache) = guard.as_mut() {
            if cache.config.no_reload || now < cache.checked + Duration::from_secs(5) {
                return cache.config.clone();
            }
            cache.checked = now;
            let mod_time = std::fs::metadata(RESOLV_CONF_PATH)
                .and_then(|metadata| metadata.modified())
                .ok();
            if mod_time == cache.mod_time {
                return cache.config.clone();
            }
            let config = read_resolv_config();
            if !config.equal(&cache.config) {
                cache.config = Arc::new(config);
            }
            cache.mod_time = mod_time;
            return cache.config.clone();
        }
        let mod_time = std::fs::metadata(RESOLV_CONF_PATH)
            .and_then(|metadata| metadata.modified())
            .ok();
        let cache = guard.insert(ResolvCache {
            config: Arc::new(read_resolv_config()),
            mod_time,
            checked: now,
            rotate_offset: 0,
        });
        cache.config.clone()
    }

    /// systemconfig Config.ServerOffset: only the raw
    /// exchange advances the rotate offset, once per
    /// exchange; Configuration/Signature reads do not.
    pub fn resolv_server_offset(&self, config: &ResolvConfig) -> usize {
        if !config.rotate {
            return 0;
        }
        let mut guard = self.resolv.lock().unwrap();
        match guard.as_mut() {
            Some(cache) => {
                let offset = cache.rotate_offset;
                cache.rotate_offset = cache.rotate_offset.wrapping_add(1);
                offset
            }
            None => 0,
        }
    }
}

impl Default for DnsState {
    fn default() -> Self {
        Self::new()
    }
}

/// A bounded copy. Never expose client subnet, environment, wire data or TXT.
#[derive(Debug)]
pub struct CacheRow {
    pub name: String,
    pub transport: String,
    pub qtype: u16,
    pub ttl: u64,
    pub answers: Vec<IpAddr>,
    pub rcode: u16,
}

impl DnsState {
    pub(super) fn observe_exchange(&self, elapsed: Duration, failed: bool) {
        // Keep status and milliseconds in one atomic to avoid torn samples.
        let ms = elapsed.as_millis().min(u32::MAX as u128) as u64;
        self.last_exchange.store(
            2 + (ms << 1) + u64::from(failed),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    pub fn last_exchange_sample(&self) -> Option<(u64, bool)> {
        let sample = self
            .last_exchange
            .load(std::sync::atomic::Ordering::Relaxed);
        (sample >= 2).then(|| ((sample >> 1) - 1, sample & 1 != 0))
    }

    /// Observe physical in-memory entries (including TTL=0). No cache_load:
    /// that would promote, expire, rotate or trigger refresh on inspected rows.
    pub fn inspect_cache(&self, offset: usize, limit: usize) -> (usize, Vec<CacheRow>) {
        let cache = self.cache.lock().unwrap();
        let now = Instant::now();
        let rows = cache
            .map
            .iter()
            .rev()
            .skip(offset)
            .take(limit.min(128))
            .map(|(key, entry)| CacheRow {
                name: key.name.chars().take(255).collect(),
                transport: key.transport.chars().take(96).collect(),
                qtype: key.qtype,
                ttl: entry.expiry.saturating_duration_since(now).as_secs(),
                answers: entry
                    .message
                    .answers
                    .iter()
                    .take(64)
                    .filter_map(|rr| rr.ip())
                    .take(8)
                    .collect(),
                rcode: entry.message.rcode(),
            })
            .collect();
        (cache.len(), rows)
    }

    pub fn new() -> Self {
        Self {
            last_exchange: std::sync::atomic::AtomicU64::new(0),
            cache: Mutex::new(LruCache::new(1024)),
            refreshing: Mutex::new(HashSet::new()),
            inflight: Mutex::new(HashMap::new()),
            bounded: DnsBounded::default(),
            fakeip: Mutex::new(FakeIpState::default()),
            hosts: Mutex::new(HashMap::new()),
            resolv: Mutex::new(None),
            reverse: Mutex::new(LruCache::new(1024)),
            dhcp: Mutex::new(HashMap::new()),
            ech: Mutex::new(EchCache::default()),
            doh_pool: Mutex::new(HashMap::new()),
            dial_gate: Default::default(),
            tls_gate: Default::default(),
            conn_pools: DnsConnPools::default(),
            doh_h2_pool: Mutex::new(HashMap::new()),
            doh_gates: Mutex::new(HashMap::new()),
            network_env: Mutex::new(None),
            legacy_mode: Mutex::new(None),
            resolved_client: Mutex::new(ResolvedClientState::default()),
        }
    }
    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        self.reverse_lookup_at(ip, Instant::now())
    }

    pub fn reverse_lookup_at(&self, ip: IpAddr, now: Instant) -> Option<String> {
        let mut reverse = self.reverse.lock().unwrap();
        let expired = reverse.peek(&ip).is_some_and(|entry| entry.expiry <= now);
        if expired {
            reverse.remove(&ip);
            return None;
        }
        reverse.get_mut(&ip).map(|entry| entry.domain.clone())
    }

    /// dns/router.go recordReverseMapping store step: an
    /// existing mapping for the same domain with at least as
    /// much lifetime left is kept (not shortened); anything
    /// else replaces it with the record's lifetime.
    pub fn record_reverse_at(&self, ip: IpAddr, domain: &str, lifetime: Duration, now: Instant) {
        let mut reverse = self.reverse.lock().unwrap();
        let keep = reverse.peek(&ip).is_some_and(|entry| {
            entry.domain == domain && entry.expiry.saturating_duration_since(now) >= lifetime
        });
        if keep {
            reverse.touch(&ip);
            return;
        }
        reverse.insert(
            ip,
            ReverseEntry {
                domain: domain.to_string(),
                expiry: now + lifetime,
            },
        );
    }

    /// dns/client.go loadResponseWithOptions (memory cache):
    /// fresh hits rewrite every TTL to the remaining lifetime,
    /// stale hits inside the optimistic window rewrite to 1
    /// and report `stale` so the caller refreshes in the
    /// background; expired entries past the window are
    /// removed. `serve_stale` is the per-query
    /// disable_optimistic_cache gate: a stale entry inside the
    /// window is kept for later queries but not served.
    /// disable_expire serves the stored TTLs untouched.
    /// Round-robin rotation applies to the returned clone.
    #[allow(clippy::too_many_arguments)]
    pub fn cache_load(
        &self,
        key: &CacheKey,
        now: Instant,
        disable_expire: bool,
        optimistic_window: Option<Duration>,
        serve_stale: bool,
        round_robin: bool,
    ) -> Option<(Message, bool)> {
        let mut cache = self.cache.lock().unwrap();
        let entry = cache.get_mut(key)?;
        if disable_expire {
            let mut response = entry.message.clone();
            if round_robin {
                apply_round_robin(&mut response, &mut entry.ipv4_index, &mut entry.ipv6_index);
            }
            return Some((response, false));
        }
        if now < entry.expiry {
            let remaining = entry.expiry.saturating_duration_since(now).as_secs();
            let mut response = entry.message.clone();
            if round_robin {
                apply_round_robin(&mut response, &mut entry.ipv4_index, &mut entry.ipv6_index);
            }
            normalize_ttl(&mut response, remaining.min(u64::from(u32::MAX)) as u32);
            return Some((response, false));
        }
        if let Some(window) = optimistic_window {
            if now < entry.expiry + window {
                if !serve_stale {
                    return None;
                }
                let mut response = entry.message.clone();
                if round_robin {
                    apply_round_robin(&mut response, &mut entry.ipv4_index, &mut entry.ipv6_index);
                }
                normalize_ttl(&mut response, 1);
                return Some((response, true));
            }
        }
        cache.remove(key);
        None
    }

    /// dns/client.go storeCache: TTL 0 stores nothing (even
    /// under disable_expire); the LRU bound is the configured
    /// capacity with its 1024 floor.
    pub fn cache_store(
        &self,
        key: &CacheKey,
        message: Message,
        time_to_live: u32,
        capacity: usize,
        now: Instant,
    ) {
        if time_to_live == 0 {
            return;
        }
        let mut cache = self.cache.lock().unwrap();
        cache.set_capacity(capacity);
        cache.insert(
            key.clone(),
            CachedEntry {
                expiry: now + Duration::from_secs(u64::from(time_to_live)),
                message,
                ipv4_index: 0,
                ipv6_index: 0,
            },
        );
    }

    /// Peek (no LRU touch, no rotation consumed) whether a
    /// cached answer contains an address matching `predicate`
    /// — the skip_fakeip guard against group/restored entries
    /// holding fake addresses.
    pub fn cache_answers_any(&self, key: &CacheKey, predicate: impl Fn(IpAddr) -> bool) -> bool {
        self.cache.lock().unwrap().peek(key).is_some_and(|entry| {
            entry
                .message
                .answers
                .iter()
                .filter_map(|record| record.ip())
                .any(&predicate)
        })
    }
    pub fn fakeip_reverse(&self, ip: IpAddr) -> Option<String> {
        self.fakeip.lock().unwrap().by_ip.get(&ip).cloned()
    }

    /// clashmode SetMode clears the DNS cache
    /// (experimental/clashmode/manager.go).
    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
        // dns/router.go ClearCache also purges the reverse
        // mapping table.
        self.reverse.lock().unwrap().clear();
        // Also drop singleflight entries: a leader cancelled
        // before the guard existed (or racing clear) must not
        // poison later queries. Live leaders still deliver to
        // their existing followers via the sender itself.
        self.inflight.lock().unwrap().clear();
        // Pooled DoH connections may ride a detour selection
        // that the mode switch just invalidated.
        self.doh_pool.lock().unwrap().clear();
        self.doh_h2_pool.lock().unwrap().clear();
        // Establishment gates belong to the pooled
        // connections just dropped; keeping them leaked
        // one entry per distinct pool key forever (batch
        // 2). A gate locked mid-dial is only unmapped:
        // its dial still completes and pools, followers
        // already holding the gate still single-flight.
        self.doh_gates.lock().unwrap().clear();
        self.conn_pools.clear();
    }

    /// dns/router.go ResetNetwork: transport Reset() drops
    /// pooled connections (DoH pool here) and the cached
    /// network environment is recomputed.
    pub fn reset_network(&self) {
        self.dial_gate.clear();
        self.tls_gate.clear();
        self.doh_pool.lock().unwrap().clear();
        self.doh_h2_pool.lock().unwrap().clear();
        self.doh_gates.lock().unwrap().clear();
        self.conn_pools.clear();
        *self.network_env.lock().unwrap() = None;
    }

    /// clash_api POST /cache/fakeip/flush.
    pub fn flush_fakeip(&self) {
        // dns/transport/fakeip Store.Reset: mappings drop
        // and allocation restarts from the range beginning
        // (first address network+2).
        let mut state = self.fakeip.lock().unwrap();
        state.by_domain.clear();
        state.by_ip.clear();
        state.lease_renewed.clear();
        state.next4 = 0;
        state.next6 = 0;
        // Batch 3: queries in flight across the flush
        // observe the epoch change and must not insert
        // or answer their pre-flush mapping.
        state.epoch = state.epoch.wrapping_add(1);
    }

    /// Restore persisted fakeip mappings (cache_file store_fakeip,
    /// experimental/cachefile/fakeip.go).
    /// Returns how many mappings were restored.
    pub fn restore_fakeip(&self, map: HashMap<String, String>, next4: u32, next6: u128) -> usize {
        let mut state = self.fakeip.lock().unwrap();
        let mut restored = 0;
        for (key, ip) in map {
            if let Ok(ip) = ip.parse::<IpAddr>() {
                // Snapshot keys are `domain#4` / `domain#6`;
                // plain domains (older cache files) infer the
                // family from the address.
                let (domain, qtype) = match key.rsplit_once('#') {
                    Some((domain, "4")) => (domain.to_string(), TYPE_A),
                    Some((domain, "6")) => (domain.to_string(), TYPE_AAAA),
                    _ => (key, if ip.is_ipv6() { TYPE_AAAA } else { TYPE_A }),
                };
                let key = (domain.trim_end_matches('.').to_string(), qtype);
                // Batch 3: a lease that committed after
                // recovery opened the barrier but before
                // this restore ran already inserted the
                // current mapping; never overwrite it
                // with the recovered snapshot.
                // An already committed lease wins in *both* index directions.
                // A mismatched family would strand a reverse-only address.
                if key.0.is_empty()
                    || (qtype == TYPE_A) != ip.is_ipv4()
                    || state.by_domain.contains_key(&key)
                    || state.by_ip.contains_key(&ip)
                {
                    continue;
                }
                state.by_domain.insert(key.clone(), ip);
                restored += 1;
                state.by_ip.insert(ip, key.0.clone());
                // Renewal due on first hit after restore:
                // the persisted lease may already be past
                // the threshold (or expired), and only the
                // adopt in the lease transaction can tell;
                // it rewrites allocated_ms only when due.
                // One group-committed adopt per restored
                // domain, then the clock runs normally.
                // Mapping epoch 0: renewal is already due
                // on first hit, and any recycle/clear
                // since restore bumps the cache epoch
                // past 0, so the hit revalidates either
                // way (batch 4).
                state.lease_renewed.insert(
                    key,
                    FakeIpLeaseClock {
                        renewed: None,
                        mapping_epoch: 0,
                    },
                );
            }
        }
        state.next4 = state.next4.max(next4);
        state.next6 = state.next6.max(next6);
        restored
    }

    /// Restore one persisted DNS cache entry (cache_file
    /// store_dns, experimental/cachefile/dns_cache.go).
    /// `expiry` may lie in the past: an entry expired
    /// inside the optimistic window (or any expired entry
    /// under disable_expire) is restored as stale, like
    /// upstream loadPersistentResponseWithOptions serving
    /// it after a restart instead of dropping it.
    pub fn restore_dns_cache(
        &self,
        key: CacheKey,
        expiry: Instant,
        message: Message,
        capacity: usize,
    ) {
        let mut cache = self.cache.lock().unwrap();
        cache.set_capacity(capacity);
        cache.insert(
            key,
            CachedEntry {
                expiry,
                message,
                ipv4_index: 0,
                ipv6_index: 0,
            },
        );
    }
}

// -- Memory statistics / cache clearing
// (service.memoryStats / service.clearMemoryCaches) --
//
// Estimates follow the shared methodology documented in
// common::rule_options: heap payload capacities plus
// inline struct/vec-slot sizes, excluding allocator and
// hash-node overhead (lower-bound estimates, not RSS).

/// Live DNS table sizes for `service.memoryStats`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DnsMemoryStats {
    pub cache_entries: usize,
    pub cache_capacity: usize,
    /// Response cache + reverse-mapping table estimate.
    pub cache_bytes_estimate: usize,
    pub fakeip_v4_used: usize,
    pub fakeip_bytes_estimate: usize,
    /// Boundedness gates/depths snapshot (batch 2).
    pub bounded: DnsBoundedStats,
}

/// What `DnsState::clear_memory_caches` dropped.
#[derive(Debug, Clone, Copy, Default)]
pub struct DnsCacheClearReport {
    pub cache_entries: usize,
    pub reverse_entries: usize,
    pub doh_idle_connections: usize,
    pub doh_h2_idle_sessions: usize,
    pub mux_idle_connections: usize,
    pub ech_entries: usize,
    /// Estimate of the cache/reverse/ECH heap dropped;
    /// idle pooled connections are counted above but their
    /// stream buffers are not measurable here, so this is
    /// a lower bound on what was released.
    pub released_bytes_estimate: usize,
}

fn cache_key_heap(key: &CacheKey) -> usize {
    key.transport.capacity()
        + key.name.capacity()
        + key
            .client_subnet
            .as_ref()
            .map_or(0, |subnet| subnet.capacity())
}

// Message and its optional EDNS value are inline in the cache node.
fn message_heap(message: &Message) -> usize {
    let mut total = message.questions.capacity() * std::mem::size_of::<Question>()
        + message
            .questions
            .iter()
            .map(|question| question.name.capacity())
            .sum::<usize>();
    for records in [&message.answers, &message.authority, &message.additional] {
        total += records.capacity() * std::mem::size_of::<Record>()
            + records
                .iter()
                .map(|record| record.name.capacity() + record.rdata.capacity())
                .sum::<usize>();
    }
    if let Some(edns) = &message.edns {
        total += edns.options.capacity() * std::mem::size_of::<(u16, Vec<u8>)>()
            + edns
                .options
                .iter()
                .map(|(_, value)| value.capacity())
                .sum::<usize>();
    }
    total
}

fn dns_cache_estimate(cache: &LruCache<CacheKey, CachedEntry>) -> usize {
    cache.storage_estimate()
        + cache
            .map
            .iter()
            .map(|(key, entry)| cache_key_heap(key) + message_heap(&entry.message))
            .sum::<usize>()
}

fn reverse_estimate(reverse: &LruCache<IpAddr, ReverseEntry>) -> usize {
    reverse.storage_estimate()
        + reverse
            .map
            .values()
            .map(|entry| entry.domain.capacity())
            .sum::<usize>()
}

impl DnsState {
    /// Boundedness snapshot (batch 2 item 6): gate drops
    /// and permit depths from `bounded`, plus live
    /// singleflight/refreshing/gate-map/pool-pending
    /// depths read from the tables themselves.
    pub fn bounded_stats(&self) -> DnsBoundedStats {
        let mut stats = self.bounded.gate_stats();
        {
            let inflight = self.inflight.lock().unwrap();
            stats.singleflight_inflight = inflight.len();
            stats.singleflight_followers = inflight.values().map(|entry| entry.followers).sum();
        }
        stats.refreshing = self.refreshing.lock().unwrap().len();
        stats.local_platform_in_flight = local_platform_in_flight();
        stats.local_platform_limit = DNS_LOCAL_PLATFORM_LIMIT;
        stats.local_platform_dropped = local_platform_dropped();
        stats.doh_gates = self.doh_gates.lock().unwrap().len();
        {
            let pool = self.doh_pool.lock().unwrap();
            stats.doh_pool_keys = pool.len();
            stats.doh_idle_connections = pool.values().map(Vec::len).sum();
        }
        {
            let pool = self.doh_h2_pool.lock().unwrap();
            stats.doh_h2_sessions = pool.len();
            stats.doh_h2_in_flight = pool
                .values()
                .map(|session| session.in_flight.load(std::sync::atomic::Ordering::SeqCst))
                .sum();
        }
        let (conn_gates, mux_pool_keys, mux_pending) = self.conn_pools.stats();
        stats.conn_gates = conn_gates;
        stats.mux_pool_keys = mux_pool_keys;
        stats.mux_pending = mux_pending;
        stats
    }

    pub fn memory_stats(&self) -> DnsMemoryStats {
        let (cache_entries, cache_capacity, cache_bytes) = {
            let cache = self.cache.lock().unwrap();
            (cache.map.len(), cache.capacity, dns_cache_estimate(&cache))
        };
        let reverse_bytes = reverse_estimate(&self.reverse.lock().unwrap());
        let (fakeip_v4_used, fakeip_bytes_estimate) = {
            let fakeip = self.fakeip.lock().unwrap();
            let used = fakeip.by_domain.values().filter(|ip| ip.is_ipv4()).count();
            let bytes = fakeip.by_domain.capacity()
                * (std::mem::size_of::<((String, u16), IpAddr)>() + 1)
                + fakeip
                    .by_domain
                    .keys()
                    .map(|(domain, _)| domain.capacity())
                    .sum::<usize>()
                + fakeip.by_ip.capacity() * (std::mem::size_of::<(IpAddr, String)>() + 1)
                + fakeip
                    .by_ip
                    .values()
                    .map(|domain| domain.capacity())
                    .sum::<usize>()
                + fakeip.lease_renewed.capacity()
                    * (std::mem::size_of::<((String, u16), Option<Instant>)>() + 1);
            (used, bytes)
        };
        DnsMemoryStats {
            cache_entries,
            cache_capacity,
            cache_bytes_estimate: cache_bytes + reverse_bytes,
            fakeip_v4_used,
            fakeip_bytes_estimate,
            bounded: self.bounded_stats(),
        }
    }

    /// Drop releasable DNS caches and idle pooled
    /// connections without touching in-flight work:
    /// response cache, reverse mapping, ECH config cache,
    /// idle DoH HTTP/1.1 streams, idle DoH h2 sessions
    /// (in-flight sessions stay), idle shared mux
    /// connections (pending queries stay). FakeIP
    /// mappings, singleflight leaders, hosts/DHCP/resolv
    /// state and configuration are not caches to drop
    /// here and are left alone.
    pub fn clear_memory_caches(&self) -> DnsCacheClearReport {
        let mut report = DnsCacheClearReport::default();
        {
            let mut cache = self.cache.lock().unwrap();
            report.cache_entries = cache.map.len();
            report.released_bytes_estimate += dns_cache_estimate(&cache);
            cache.clear();
        }
        {
            let mut reverse = self.reverse.lock().unwrap();
            report.reverse_entries = reverse.map.len();
            report.released_bytes_estimate += reverse_estimate(&reverse);
            reverse.clear();
        }
        {
            let mut ech = self.ech.lock().unwrap();
            report.ech_entries = ech.entries.len();
            report.released_bytes_estimate += ech.entries.capacity()
                * (std::mem::size_of::<(EchCacheKey, (Instant, Vec<u8>))>() + 1)
                + ech
                    .entries
                    .iter()
                    .map(|(key, (_, value))| {
                        let tag = match &key.owner {
                            EchOwner::Outbound(tag) => tag.capacity(),
                            _ => 0,
                        };
                        tag + key.name.capacity()
                            + key.inbound.capacity()
                            + key.server.as_ref().map_or(0, String::capacity)
                            + key.strategy.as_ref().map_or(0, String::capacity)
                            + key.client_subnet.as_ref().map_or(0, String::capacity)
                            + value.capacity()
                    })
                    .sum::<usize>();
            // Let existing callers finish, but fence off pre-clear writes.
            *ech = EchCache {
                generation: ech.generation.wrapping_add(1),
                ..Default::default()
            };
        }
        {
            let mut pool = self.doh_pool.lock().unwrap();
            report.doh_idle_connections = pool.values().map(Vec::len).sum();
            pool.clear();
            pool.shrink_to_fit();
        }
        {
            let mut pool = self.doh_h2_pool.lock().unwrap();
            let before = pool.len();
            pool.retain(|_, session| {
                session.in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0
            });
            report.doh_h2_idle_sessions = before - pool.len();
            pool.shrink_to_fit();
        }
        report.mux_idle_connections = self.conn_pools.clear_idle();
        // Idle establishment gates are releasable too
        // (locked mid-dial gates stay, batch 2).
        prune_idle_gates(&mut self.doh_gates.lock().unwrap());
        report
    }
}
