// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceManager {
    /// Start log/cache_file/clash_api/ntp (official box.go service
    /// stages, simplified). Idempotent.
    pub async fn start_services(self: &Arc<Self>) -> Result<(), CoreError> {
        self.scoped(Box::pin(self.start_services_entry())).await
    }

    async fn start_services_entry(self: &Arc<Self>) -> Result<(), CoreError> {
        {
            let mut started = self.services_started.lock().unwrap();
            if *started {
                return Ok(());
            }
            *started = true;
        }
        let result = self.start_services_inner().await;
        if result.is_err() {
            // Do not latch on failure (e.g. cache.db lock
            // timeout): a same-engine retry would otherwise
            // report Ok with cache/clash_api never started.
            *self.services_started.lock().unwrap() = false;
        }
        result
    }

    async fn start_services_inner(self: &Arc<Self>) -> Result<(), CoreError> {
        if let Some(error) = self.host().logger_error() {
            return Err(msg(error));
        }
        // log factory Start: open file output, flush pending.
        self.logger.start().map_err(msg)?;
        // DNS transport creation / rule build stage errors
        // and warnings (fakeip default, speculative, ...).
        self.host().validate_dns_startup()?;
        // Internal services Initialize stage: the netns manager
        // stat-checks default namespaces and creates unshare
        // namespaces before anything dials or listens
        // (box.go startInternalServices(StartStateInitialize)).
        self.host().start_network_namespaces()?;
        // box.go: the certificate store was constructed and
        // registered in this engine's scope at Engine::new
        // (box.New); an eager-load failure fails startup here.
        if let Some(error) = self.host().cert_store_error() {
            return Err(msg(error));
        }
        let bad = self.unimplemented_services();
        if !bad.is_empty() {
            return Err(msg(format!(
                "unimplemented services/experimental: {}",
                bad.join("; ")
            )));
        }
        // common/httpclient manager Start: resolve (validate)
        // the default http client before anything downloads.
        self.host().start_http_client_manager()?;
        // box.go: certificate providers are created before
        // endpoints/inbounds and started with the components;
        // origin-ca/legacy-acme issuance may block here.
        self.start_certificate_providers().await?;
        self.start_observability();
        self.start_cache_file()?;
        for outbound in &self.options.outbounds {
            if let OutboundKind::Selector {
                default: Some(default),
                outbounds,
                group,
                ..
            } = &outbound.kind
            {
                if group.providers.is_empty()
                    && (!group.use_all_providers || self.options.providers.is_empty())
                    && !outbounds.contains(default)
                    && !self
                        .host()
                        .selection(&outbound.tag)
                        .is_some_and(|tag| outbounds.contains(&tag))
                {
                    return Err(msg(format!("default outbound not found: {default}")));
                }
            }
        }
        self.start_debug_http().await?;
        self.ensure_geo_databases().await?;
        self.start_service_runtimes().await?;
        if self.options.experimental.clash_api.is_some() {
            self.start_clash_api().await?;
        }
        self.start_v2ray_api().await?;
        if !self.options.ntp.enabled {
            // A box without NTP reads the system clock
            // (upstream: no TimeService registered). The
            // offset is per-engine scope state, so there is
            // nothing another box published to clear; reset
            // only this engine's (restart without NTP).
            self.scope.set_time_offset_nanos(None);
        }
        if self.options.ntp.enabled {
            // box.go start(): ntpService.Start() blocks on the
            // first sync before inbounds start; a sync failure
            // only logs (sing common/ntp Service.Start).
            self.start_ntp().await;
        }
        Ok(())
    }

    /// Legacy geoip/geosite: download missing databases (route
    /// geoip/geosite options) and refuse geo conditions without a
    /// loaded database instead of silently never matching.
    pub(crate) async fn ensure_geo_databases(self: &Arc<Self>) -> Result<(), CoreError> {
        for (kind, options, default_url, default_path) in [
            (
                "geoip",
                &self.options.route.geoip,
                "https://github.com/SagerNet/sing-geoip/releases/latest/download/geoip.db",
                "geoip.db",
            ),
            (
                "geosite",
                &self.options.route.geosite,
                "https://github.com/SagerNet/sing-geosite/releases/latest/download/geosite.db",
                "geosite.db",
            ),
        ] {
            let Some(options) = options else { continue };
            let path = options.path.as_deref().unwrap_or(default_path);
            if std::path::Path::new(path).exists() {
                continue;
            }
            let url = options.download_url.as_deref().unwrap_or(default_url);
            let client = self
                .host()
                .resolve_http_client(&None, options.download_detour.as_deref())?;
            // Bounded like the other resource downloads: a
            // hung geo download otherwise blocks the services
            // stage (and nativeStop queued behind nativeStart)
            // forever; the HTTP exchange has no overall deadline.
            let response = tokio::time::timeout(
                Duration::from_secs(60),
                self.host().http_get(url, None, "", &client),
            )
            .await
            .map_err(|_| msg(format!("download {kind} database: timed out after 60s")))?
            .map_err(|e| msg(format!("download {kind} database: {e}")))?;
            if response.status != 200 {
                return Err(msg(format!(
                    "download {kind} database: HTTP {}",
                    response.status
                )));
            }
            if let Some(parent) = std::path::Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| msg(format!("create {kind} database directory: {e}")))?;
                }
            }
            std::fs::write(path, &response.body)
                .map_err(|e| msg(format!("write {kind} database: {e}")))?;
        }
        self.host().reload_geo_db();
        fn rule_uses(rule: &common::Rule, geoip: bool) -> bool {
            match rule {
                common::Rule::Default { conditions, .. } => {
                    if geoip {
                        !conditions.geoip.is_empty() || !conditions.source_geoip.is_empty()
                    } else {
                        !conditions.geosite.is_empty()
                    }
                }
                common::Rule::Logical { rules, .. } => {
                    rules.iter().any(|rule| rule_uses(rule, geoip))
                }
            }
        }
        let uses_geoip = self
            .options
            .route
            .rules
            .iter()
            .any(|rule| rule_uses(rule, true));
        let uses_geosite = self
            .options
            .route
            .rules
            .iter()
            .any(|rule| rule_uses(rule, false));
        let (geoip_loaded, geosite_loaded) = self.host().geo_db_status();
        if uses_geoip && !geoip_loaded {
            return Err(msg(
                "geoip condition requires route.geoip database (missing or unreadable)",
            ));
        }
        if uses_geosite && !geosite_loaded {
            return Err(msg(
                "geosite condition requires route.geosite database (missing or unreadable)",
            ));
        }
        Ok(())
    }

    pub(crate) fn start_cache_file(self: &Arc<Self>) -> Result<(), CoreError> {
        let mut fakeip_range4 = None;
        let mut fakeip_range6 = None;
        let mut fakeip_tags: Vec<String> = Vec::new();
        // Batch 4: distinct ranges per family beyond the
        // first cannot be represented in the durable
        // store (one official metadata range pair);
        // collected for the startup warning below.
        let mut fakeip_range_conflicts: Vec<String> = Vec::new();
        for server in &self.options.dns.servers {
            if let common::DnsServerKind::FakeIp {
                inet4_range,
                inet6_range,
            } = &server.kind
            {
                fakeip_tags.push(server.tag.clone());
                for (range, chosen, v6) in [
                    (inet4_range, fakeip_range4, false),
                    (inet6_range, fakeip_range6, true),
                ] {
                    if let (Some(range), Some(chosen)) = (range, chosen) {
                        // Normalized network compare, matching
                        // the lease-time range check.
                        let normalized = |(base, prefix): (u128, u32), v6: bool| {
                            let bits = if v6 { 128 } else { 32 };
                            let host_bits = bits - prefix.min(bits);
                            let network = if host_bits >= 128 {
                                0
                            } else {
                                base & !((1u128 << host_bits) - 1)
                            };
                            (network, prefix)
                        };
                        let parsed = common::parse_cidr(range)
                            .map(|(base, prefix, v6)| normalized((base, prefix), v6));
                        let chosen_normalized = normalized(chosen, v6);
                        if parsed != Some(chosen_normalized)
                            && !fakeip_range_conflicts.contains(range)
                        {
                            fakeip_range_conflicts.push(range.clone());
                        }
                    }
                }
                if fakeip_range4.is_none() {
                    fakeip_range4 = inet4_range
                        .as_deref()
                        .and_then(common::parse_cidr)
                        .filter(|(_, _, v6)| !v6)
                        .map(|(base, prefix, _)| (base, prefix));
                }
                if fakeip_range6.is_none() {
                    fakeip_range6 = inet6_range
                        .as_deref()
                        .and_then(common::parse_cidr)
                        .filter(|(_, _, v6)| *v6)
                        .map(|(base, prefix, _)| (base, prefix));
                }
            }
        }
        let Some(options) = &self.options.experimental.cache_file else {
            if !fakeip_tags.is_empty() {
                for tag in &fakeip_tags {
                    self.log_tagged(
                        LogLevel::Warn,
                        &common::instance_log_tag("dns", "fakeip", tag),
                        "fakeip: cache_file store_fakeip not enabled; mappings will be lost on restart (in-flight fake addresses will have no domain mapping)",
                    );
                }
            }
            return Ok(());
        };
        if !options.enabled {
            if !fakeip_tags.is_empty() {
                for tag in &fakeip_tags {
                    self.log_tagged(
                        LogLevel::Warn,
                        &common::instance_log_tag("dns", "fakeip", tag),
                        "fakeip: cache_file store_fakeip not enabled; mappings will be lost on restart (in-flight fake addresses will have no domain mapping)",
                    );
                }
            }
            return Ok(());
        }
        if !options.store_fakeip {
            for tag in &fakeip_tags {
                self.log_tagged(
                    LogLevel::Warn,
                    &common::instance_log_tag("dns", "fakeip", tag),
                    "fakeip: cache_file store_fakeip not enabled; mappings will be lost on restart (in-flight fake addresses will have no domain mapping)",
                );
            }
        } else if !fakeip_range_conflicts.is_empty() {
            // Batch 4: leases for a non-primary range
            // fail closed (SERVFAIL) rather than allocate
            // into shared-cursor space recovery deletes.
            self.log_tagged(
                LogLevel::Warn,
                "cache-file",
                format!(
                    "fakeip: multiple distinct ranges configured; the durable store carries one range pair, leases for {} will fail; align the fakeip server ranges",
                    fakeip_range_conflicts.join(", ")
                ),
            );
        }
        // experimental/cachefile/cache.go New: default path
        // cache.db, buffer_size 0 -> 1MiB, store_rdrc
        // deprecated with rdrc_timeout default 7d.
        let path = options.path.clone().unwrap_or_else(|| "cache.db".into());
        let rdrc_timeout = if options.store_rdrc {
            self.log_tagged(
                LogLevel::Warn, "cache-file",
                "`store_rdrc` cache file option is deprecated in sing-box 1.14.0 and will be removed in sing-box 1.16.0, use `store_dns` instead",
            );
            options
                .rdrc_timeout
                .as_deref()
                .and_then(common::parse_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(7 * 24 * 3600))
        } else {
            Duration::ZERO
        };
        let registry_key = cache_registry_key(&path);
        // Hold the registry lock across check-open-insert:
        // two concurrent starts on the same path otherwise
        // both miss the registry, both open, and the loser
        // burns the 10x1s flock retries against this same
        // process (the exact lock timeout reuse exists to
        // avoid). Concurrent opens of different paths
        // serialize behind a slow open; starts are already
        // serialized by the host lifecycle lock in practice.
        let buffer_size = options
            .buffer_size
            .filter(|v| *v != 0)
            .unwrap_or(1024 * 1024);
        let flush_interval = options
            .flush_interval
            .as_deref()
            .and_then(common::parse_duration)
            .unwrap_or(Duration::ZERO);
        let (cache, fresh_cache) = {
            let mut registry = cache_registry().lock().unwrap();
            registry.retain(|_, entry| entry.strong_count() != 0);
            match registry.get(&registry_key).and_then(|weak| weak.upgrade()) {
                Some(cache) => {
                    // Reuse keeps the first opener's cache_id /
                    // store_* options. Say so when they differ
                    // instead of silently serving another
                    // profile's namespace settings.
                    let cache_id = options.cache_id.clone().unwrap_or_default();
                    let same_pool = !options.store_fakeip || {
                        let state = cache.state.lock().unwrap();
                        state.fakeip_range4 == fakeip_range4 && state.fakeip_range6 == fakeip_range6
                    };
                    if !same_pool
                        || cache.cache_id != cache_id
                        || cache.store_fakeip != options.store_fakeip
                        || cache.store_dns != options.store_dns
                        || cache.store_rdrc != options.store_rdrc
                        || cache.rdrc_timeout != rdrc_timeout
                        || cache.buffer_size != buffer_size as i64
                        || cache.flush_interval != flush_interval
                    {
                        return Err(msg("cache_file is already open with a different cache_id or storage options"));
                    }
                    (cache, false)
                }
                None => {
                    let cache = Arc::new(CacheFile::open(
                        path,
                        options.cache_id.clone().unwrap_or_default(),
                        options.store_fakeip,
                        options.store_dns,
                        options.store_rdrc,
                        rdrc_timeout,
                        buffer_size,
                        flush_interval,
                        self.logger.clone(),
                    )?);
                    cache.set_fakeip_ranges(fakeip_range4, fakeip_range6);
                    registry.insert(registry_key.clone(), Arc::downgrade(&cache));
                    (cache, true)
                }
            }
        };
        // Cache identity at startup: a fakeip/selector
        // count collapse between starts (device .71:
        // 452 mappings/cursor4=453 -> 6/7, generation
        // still 1) means a different file/namespace or an
        // externally cleared database — the cursor proof
        // never rewinds within one database. Log the
        // resolved path + cache_id + reopened/reused so
        // the next device log distinguishes those.
        // reopened=true only means this process opened
        // the file itself (previous engine dropped its
        // handle); it does NOT mean a new/empty file —
        // file_len/txid prove which image was served.
        self.log_tagged(
            LogLevel::Info,
            "cache-file",
            format!(
                "cache_file open path={} cache_id={:?} reopened={} file_len={} txid={} store_fakeip={} cwd={}",
                registry_key,
                cache.cache_id,
                fresh_cache,
                cache.db_file_len(),
                cache.db_txid(),
                cache.store_fakeip,
                std::env::current_dir()
                    .map(|dir| dir.display().to_string())
                    .unwrap_or_else(|_| "<unknown>".into())
            ),
        );
        // Batch 3 recovery barrier: close it before the
        // ranges change under a reused in-process cache
        // (queued leases from the previous engine fail,
        // in-flight ones are epoch-checked), and publish
        // the cache before load_fakeip so a DNS query
        // racing startup hits the closed barrier and
        // SERVFAILs instead of allocating ephemerally.
        // load_fakeip re-closes and then opens the
        // barrier once recovery proves consistency.
        if cache.store_fakeip {
            cache.begin_fakeip_barrier("startup recovery");
        }
        *self.cache_file.lock().unwrap() = Some(cache.clone());
        cache.stamp_migrated_fakeip();
        // clashmode Manager.Start: restore mode if still
        // listed (case-insensitive, cached spelling kept).
        if let Some(mode) = cache.load_mode() {
            if self.mode_list.iter().any(|m| m.eq_ignore_ascii_case(&mode)) {
                *self.clash_mode.lock().unwrap() = mode;
            }
        }
        // protocol/group/selector.go: restore selections. Do not
        // validate membership here: providers have not loaded yet
        // at service start, so provider-node selections looked
        // stale and were dropped (selection reset to default on
        // every restart/import). Use sites filter by current
        // membership, so a truly stale entry is inert.
        let mut restored = HashMap::new();
        for (group, member) in cache.load_selected() {
            if let Some(OutboundKind::Selector {
                outbounds,
                group: sources,
                ..
            }) = self.host().kind_clone(&group)
            {
                if !sources.use_all_providers
                    && sources.providers.is_empty()
                    && !outbounds.contains(&member)
                {
                    continue;
                }
                // An explicit selection made while stopped
                // (carried over the preview rebuild) is newer
                // than the cache: keep it and persist it now
                // that the cache is open, instead of letting
                // the stale cache value overwrite it.
                if let Some(explicit) = self.host().selection(&group) {
                    if explicit != member {
                        cache.store_selected(&group, &explicit);
                    }
                    continue;
                }
                restored.insert(group, member);
            }
        }
        if !restored.is_empty() {
            // Aggregate over selector groups; no single
            // instance owns this line. Values included so a
            // device log shows what actually restored
            // (count-only hid the .71 direct confusion).
            let mut pairs: Vec<String> = restored
                .iter()
                .map(|(group, member)| format!("{group}={member}"))
                .collect();
            pairs.sort();
            self.log_tagged(
                LogLevel::Info,
                "outbound/selector",
                format!(
                    "selector: restored {} selection(s) from cache_file: {}",
                    restored.len(),
                    pairs.join(", ")
                ),
            );
            self.host().extend_selections(restored);
        }
        if cache.store_fakeip {
            let (map, next4, next6) = cache.load_fakeip();
            let restored = self.host().dns_restore_fakeip(map, next4, next6);
            self.log_tagged(
                LogLevel::Info,
                "dns",
                format!(
                    "fakeip: restored {restored} mappings from cache_file path={} cache_id={:?}",
                    registry_key, cache.cache_id
                ),
            );
        }
        // store_dns entries are NOT restored wholesale
        // here: dns/client.go loadPersistentResponse is
        // per-key lazy, and the dns router fetches one
        // entry from the bucket on an in-memory miss
        // (load_persistent_dns_cache). The former restore
        // decoded the whole bucket into the LRU at startup
        // while the cache_file tree held the same entries
        // (double residency).
        // Fresh or reused: (re)spawn the flush/cleanup
        // loops into this generation. On reuse the previous
        // generation's loops were aborted by its stop, and
        // pending writes would otherwise never flush.
        cache.ensure_cache_loops();
        Ok(())
    }
}
