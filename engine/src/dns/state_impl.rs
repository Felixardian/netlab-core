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
    pub(crate) fn hosts_lookup(&self, path: &str, name: &str) -> Vec<IpAddr> {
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

    /// Current resolv.conf config plus the rotate offset
    /// (systemconfig.Source: recheck at most every 5s,
    /// reload on mtime change, `no-reload` pins it).
    pub(crate) fn resolv_config(&self) -> (Arc<ResolvConfig>, usize) {
        const RESOLV_CONF: &str = "/etc/resolv.conf";
        let mut guard = self.resolv.lock().unwrap();
        let now = Instant::now();
        if let Some(cache) = guard.as_mut() {
            if cache.config.no_reload || now < cache.checked + Duration::from_secs(5) {
                let offset = cache.rotate_offset;
                if cache.config.rotate {
                    cache.rotate_offset = cache.rotate_offset.wrapping_add(1);
                }
                return (cache.config.clone(), offset);
            }
            cache.checked = now;
            let mod_time = std::fs::metadata(RESOLV_CONF)
                .and_then(|metadata| metadata.modified())
                .ok();
            if mod_time == cache.mod_time {
                let offset = cache.rotate_offset;
                if cache.config.rotate {
                    cache.rotate_offset = cache.rotate_offset.wrapping_add(1);
                }
                return (cache.config.clone(), offset);
            }
            let config = std::fs::read_to_string(RESOLV_CONF)
                .map(|content| parse_resolv_conf(&content))
                .unwrap_or_default();
            cache.config = Arc::new(config);
            cache.mod_time = mod_time;
            let offset = cache.rotate_offset;
            if cache.config.rotate {
                cache.rotate_offset = cache.rotate_offset.wrapping_add(1);
            }
            return (cache.config.clone(), offset);
        }
        let mod_time = std::fs::metadata(RESOLV_CONF)
            .and_then(|metadata| metadata.modified())
            .ok();
        let config = std::fs::read_to_string(RESOLV_CONF)
            .map(|content| parse_resolv_conf(&content))
            .unwrap_or_default();
        let rotate = config.rotate;
        let cache = guard.insert(ResolvCache {
            config: Arc::new(config),
            mod_time,
            checked: now,
            rotate_offset: usize::from(rotate),
        });
        (cache.config.clone(), 0)
    }
}

impl Default for DnsState {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsState {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(LruCache::new(1024)),
            refreshing: Mutex::new(HashSet::new()),
            inflight: Mutex::new(HashMap::new()),
            fakeip: Mutex::new(FakeIpState::default()),
            hosts: Mutex::new(HashMap::new()),
            resolv: Mutex::new(None),
            reverse: Mutex::new(LruCache::new(1024)),
            dhcp: Mutex::new(HashMap::new()),
            ech: Mutex::new(HashMap::new()),
            doh_pool: Mutex::new(HashMap::new()),
            network_env: Mutex::new(None),
            legacy_mode: Mutex::new(None),
        }
    }
    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        self.reverse_lookup_at(ip, Instant::now())
    }

    pub(crate) fn reverse_lookup_at(&self, ip: IpAddr, now: Instant) -> Option<String> {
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
    pub(crate) fn record_reverse_at(
        &self,
        ip: IpAddr,
        domain: &str,
        lifetime: Duration,
        now: Instant,
    ) {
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
    pub(crate) fn cache_load(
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
    pub(crate) fn cache_store(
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
    pub(crate) fn cache_answers_any(
        &self,
        key: &CacheKey,
        predicate: impl Fn(IpAddr) -> bool,
    ) -> bool {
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
    }

    /// dns/router.go ResetNetwork: transport Reset() drops
    /// pooled connections (DoH pool here) and the cached
    /// network environment is recomputed.
    pub fn reset_network(&self) {
        self.doh_pool.lock().unwrap().clear();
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
        state.next4 = 0;
        state.next6 = 0;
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
                if state.by_domain.insert(key.clone(), ip).is_none() {
                    restored += 1;
                }
                state.by_ip.insert(ip, key.0);
            }
        }
        state.next4 = state.next4.max(next4);
        state.next6 = state.next6.max(next6);
        restored
    }

    pub fn fakeip_snapshot(&self) -> (HashMap<String, String>, u32, u128) {
        let state = self.fakeip.lock().unwrap();
        (
            state
                .by_domain
                .iter()
                .map(|((d, qtype), ip)| {
                    (
                        format!("{d}#{}", if *qtype == TYPE_AAAA { 6 } else { 4 }),
                        ip.to_string(),
                    )
                })
                .collect(),
            state.next4,
            state.next6,
        )
    }

    /// Restore one persisted DNS cache entry (cache_file
    /// store_dns, experimental/cachefile/dns_cache.go).
    /// `expiry` may lie in the past: an entry expired
    /// inside the optimistic window (or any expired entry
    /// under disable_expire) is restored as stale, like
    /// upstream loadPersistentResponseWithOptions serving
    /// it after a restart instead of dropping it.
    pub(crate) fn restore_dns_cache(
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
