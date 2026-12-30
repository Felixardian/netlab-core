// Memory statistics + releasable-cache clearing for the
// host memory page (`service.memoryStats` /
// `service.clearMemoryCaches`, hub-native; no official
// libbox counterpart). Every figure is read from the live
// domain state at call time — connection table, UDP NAT
// table, DNS cache/fakeip tables, route rule program and
// loaded rule-set storage — with the estimate methodology
// documented in common::rule_options. TUN dispatcher UDP
// flows live behind the ffi TUN handles, so the ffi layer
// adds those two components; slab buffer pools are
// pump-task-local with no shared handle and are neither
// reported nor clearable from here.

#[allow(unused_imports)]
use super::*;

/// Kernel memory snapshot. `fakeip_v4_capacity` is `None`
/// when no fakeip server configures an inet4 range (the
/// ffi layer then omits both fakeIpV4 fields).
#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryStats {
    pub connections: usize,
    pub nat_slots: usize,
    pub dns_cache_entries: usize,
    pub dns_cache_capacity: usize,
    pub route_rules: usize,
    pub rule_sets: usize,
    pub rule_set_bytes_estimate: usize,
    /// Oversize rule-set inputs rejected (batch 3 caps);
    /// previous rules stayed installed.
    pub rule_set_oversize_rejected: u64,
    pub fakeip_v4_used: usize,
    pub fakeip_v4_capacity: Option<u64>,
    pub fakeip_bytes_estimate: usize,
    pub connection_records_estimate: usize,
    /// UDP NAT table only; ffi adds the TUN dispatcher
    /// component when TUN inbounds are running.
    pub udp_state_estimate: usize,
    pub dns_cache_bytes_estimate: usize,
    pub rule_program_bytes_estimate: usize,
    /// DNS boundedness gates/depths (batch 2): gate
    /// drops, permit depths, singleflight/pending.
    pub dns_bounded: dns::DnsBoundedStats,
    /// Log ring/pending depths + drop/truncation/
    /// suppression/file-error/broadcast-lag counters
    /// (batch 4).
    pub log: common::LogStats,
}

/// What `Engine::clear_memory_caches` dropped. Idle
/// pooled connections are counted; their stream buffers
/// are not measurable, so `released_bytes_estimate`
/// covers only the measured caches/records (lower bound).
#[derive(Debug, Clone, Copy, Default)]
pub struct ClearMemoryCachesReport {
    pub dns_cache_entries: usize,
    pub dns_reverse_entries: usize,
    pub doh_idle_connections: usize,
    pub doh_h2_idle_sessions: usize,
    pub dns_mux_idle_connections: usize,
    pub ech_cache_entries: usize,
    pub http_transports: usize,
    pub http_idle_connections: usize,
    pub http_retired_sessions: usize,
    pub recent_connection_records: usize,
    pub owner_cache_entries: usize,
    pub released_bytes_estimate: usize,
    /// Global buffer-pool buffers released (detail batch 6;
    /// the broom now empties the pool too).
    pub pool_buffers_released: usize,
    /// Whether an allocator collect ran on this platform.
    pub allocator_collect: bool,
}

/// What `Engine::trim_memory` did at one graded level
/// (detail batch 6). `coalesced` means the gate suppressed
/// this call as a same-or-lower repeat inside the window;
/// nothing was touched.
#[derive(Debug, Clone, Copy, Default)]
pub struct TrimMemoryReport {
    pub level: Option<common::MemoryTrimLevel>,
    pub coalesced: bool,
    pub pool_buffers_released: usize,
    pub caches_cleared: bool,
    pub released_bytes_estimate: usize,
    pub allocator_collect: bool,
}

impl Engine {
    pub fn memory_stats(&self) -> MemoryStats {
        let dns = self.dns.dns_state.memory_stats();
        let (_loaded_sets, rule_set_bytes, rule_set_program) =
            self.route.rule_sets_memory_estimate();
        // Rule program: main route rules + DNS rules (both
        // live in the options snapshot) + loaded headless
        // rules' non-compact part. Inline definitions
        // share their compact Arc with the installed copy
        // (batch 3), so they are counted once below only
        // when not installed yet.
        let mut rule_program = rule_set_program
            + self
                .options
                .route
                .rules
                .iter()
                .map(|rule| rule.program_memory_bytes_estimate())
                .sum::<usize>()
            + self
                .options
                .dns
                .rules
                .iter()
                .map(|rule| rule.program_memory_bytes_estimate())
                .sum::<usize>();
        for set in &self.options.route.rule_sets {
            if let common::RuleSetKind::Inline { rules } = &set.kind {
                // The snapshot Arc and the installed Arc
                // are the same copy (batch 3): count the
                // program part once, from whichever side
                // holds it. Installed sets already counted
                // it in `rule_set_program` above.
                let shared_with_installed = set.tags.iter().any(|tag| {
                    self.route.rule_set_rules_allocation_id(tag)
                        == Some(
                            std::sync::Arc::as_ptr(rules) as *const common::HeadlessRule as usize
                        )
                });
                if !shared_with_installed {
                    rule_program += rules
                        .iter()
                        .map(|rule| rule.program_memory_bytes_estimate())
                        .sum::<usize>();
                }
            }
        }
        MemoryStats {
            connections: self.tunnel.connection_count(),
            nat_slots: self.tunnel.udp_session_count(),
            dns_cache_entries: dns.cache_entries,
            dns_cache_capacity: dns.cache_capacity,
            route_rules: self.options.route.rules.len(),
            rule_sets: self
                .options
                .route
                .rule_sets
                .iter()
                .map(|set| set.tags.len())
                .sum(),
            rule_set_bytes_estimate: rule_set_bytes,
            rule_set_oversize_rejected: self.route.rule_set_oversize_rejected(),
            fakeip_v4_used: dns.fakeip_v4_used,
            fakeip_v4_capacity: self.fakeip_v4_capacity(),
            fakeip_bytes_estimate: dns.fakeip_bytes_estimate,
            connection_records_estimate: self.tunnel.connection_records_estimate(),
            udp_state_estimate: self.tunnel.udp_state_estimate(),
            dns_cache_bytes_estimate: dns.cache_bytes_estimate,
            rule_program_bytes_estimate: rule_program,
            dns_bounded: dns.bounded,
            log: self.logger.stats(),
        }
    }

    /// Usable fakeip IPv4 addresses across the configured
    /// inet4 ranges (dns/transport/fakeip store.go: network
    /// and base+1 reserved, broadcast never allocated, so
    /// usable offsets are 2..=range_size-2). `None` when
    /// no fakeip server has an inet4 range. Multiple
    /// ranges share one allocation table; the capacity is
    /// the sum of the ranges' usable counts.
    fn fakeip_v4_capacity(&self) -> Option<u64> {
        let mut total: Option<u64> = None;
        for server in &self.options.dns.servers {
            if let common::DnsServerKind::FakeIp {
                inet4_range: Some(range),
                ..
            } = &server.kind
            {
                if let Some((_, prefix)) = range.split_once('/') {
                    if let Ok(prefix) = prefix.parse::<u32>() {
                        if prefix <= 32 {
                            let range_size = 1u64 << (32 - prefix);
                            let usable = range_size.saturating_sub(3);
                            total = Some(total.unwrap_or(0) + usable);
                        }
                    }
                }
            }
        }
        total
    }

    /// Drop releasable caches and idle pooled connections
    /// without affecting running connections or
    /// configuration: DNS response/reverse/ECH caches,
    /// idle DoH + DNS mux pooled connections, idle HTTP
    /// client pooled connections (busy sessions retire and
    /// drain), retained closed-connection records and the
    /// process-owner cache. FakeIP mappings, rule-sets,
    /// logs, urltest history and protocol session clients
    /// (anytls/mux/v2ray/ssh/quic/wireguard — stateful,
    /// may carry running connections) are not touched.
    pub fn clear_memory_caches(&self) -> ClearMemoryCachesReport {
        self.release_memory_caches(None)
    }

    fn release_memory_caches(&self, history_cutoff: Option<u64>) -> ClearMemoryCachesReport {
        let dns = self.dns.dns_state.clear_memory_caches();
        let (http_transports, http_idle, http_retired) =
            http_client::close_idle_transports(&self.http_client);
        let (recent_records, recent_bytes) = self.tunnel.cleanup_recent_connections(history_cutoff);
        let owner_entries = {
            let mut cache = self.platform.owner_cache.lock().unwrap();
            let entries = cache.len();
            cache.clear();
            cache.shrink_to_fit();
            entries
        };
        // Detail batch 6: the manual broom also empties
        // the global buffer pool and returns free allocator
        // pages (mi_collect on Android/mimalloc,
        // malloc_trim on Linux/glibc); previously neither
        // happened, so the broom's RSS effect stopped at
        // the caches it dropped.
        let pool_buffers_released =
            common::trim_buffer_pool_level(common::MemoryTrimLevel::Critical);
        let allocator_collect = common::allocator_collect(false);
        ClearMemoryCachesReport {
            pool_buffers_released,
            allocator_collect,
            dns_cache_entries: dns.cache_entries,
            dns_reverse_entries: dns.reverse_entries,
            doh_idle_connections: dns.doh_idle_connections,
            doh_h2_idle_sessions: dns.doh_h2_idle_sessions,
            dns_mux_idle_connections: dns.mux_idle_connections,
            ech_cache_entries: dns.ech_entries,
            http_transports,
            http_idle_connections: http_idle,
            http_retired_sessions: http_retired,
            recent_connection_records: recent_records,
            owner_cache_entries: owner_entries,
            released_bytes_estimate: dns.released_bytes_estimate + recent_bytes,
        }
    }

    /// Graded host memory-pressure trim (detail batch 6;
    /// Android onTrimMemory/onLowMemory via the FFI
    /// `service.trimMemory` hub method). Official libbox
    /// has no such entry — pressure there is oom-killer
    /// only (`service/oomkiller/timer.go`) — so this is a
    /// stated extension, graded to avoid thrash:
    /// Moderate releases pooled buffers to low-water only
    /// (no DNS flush, no collect); Low empties the pool,
    /// drops releasable caches and collects non-forced;
    /// Critical additionally forces the collect and arms
    /// the oom-killer growth-rate baseline (the
    /// timer_darwin.go pressure-callback analogue).
    /// Same-or-lower repeats inside the coalesce window
    /// are no-ops.
    pub fn trim_memory(&self, level: common::MemoryTrimLevel) -> TrimMemoryReport {
        // Darwin's pressure callback fans out to every live service.
        // Only coalesce repeated notifications to this engine.
        if !self
            .trim_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decide(level, std::time::Instant::now())
        {
            return TrimMemoryReport {
                level: Some(level),
                coalesced: true,
                ..Default::default()
            };
        }
        let pool_buffers_released = common::trim_buffer_pool_level(level);
        let mut report = TrimMemoryReport {
            level: Some(level),
            coalesced: false,
            pool_buffers_released,
            caches_cleared: false,
            released_bytes_estimate: 0,
            allocator_collect: false,
        };
        if level >= common::MemoryTrimLevel::Low {
            // clear_memory_caches empties the pool again
            // (already empty: releases 0) and collects
            // non-forced; Critical then forces a collect.
            let caches = self.release_memory_caches(self.service.recent_history_cutoff_ms());
            report.caches_cleared = true;
            report.released_bytes_estimate = caches.released_bytes_estimate;
            report.allocator_collect = caches.allocator_collect;
        }
        if level == common::MemoryTrimLevel::Critical {
            report.allocator_collect = common::allocator_collect(true) || report.allocator_collect;
            self.service.arm_oom_baseline();
        }
        report
    }
}
