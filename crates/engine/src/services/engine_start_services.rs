// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// Start log/cache_file/clash_api/ntp (official box.go service
    /// stages, simplified). Idempotent.
    pub async fn start_services(self: &Arc<Self>) -> Result<(), CoreError> {
        self.scoped(Box::pin(self.start_services_entry())).await
    }

    async fn start_services_entry(self: &Arc<Self>) -> Result<(), CoreError> {
        {
            let mut started = self.service.services_started.lock().unwrap();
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
            *self.service.services_started.lock().unwrap() = false;
        }
        result
    }

    async fn start_services_inner(self: &Arc<Self>) -> Result<(), CoreError> {
        if let Some(error) = self.logger_error.lock().unwrap().clone() {
            return Err(msg(error));
        }
        // log factory Start: open file output, flush pending.
        self.logger.start().map_err(msg)?;
        // DNS transport creation / rule build stage errors
        // and warnings (fakeip default, speculative, ...).
        self.validate_dns_startup()?;
        // Internal services Initialize stage: the netns manager
        // stat-checks default namespaces and creates unshare
        // namespaces before anything dials or listens
        // (box.go startInternalServices(StartStateInitialize)).
        self.start_network_namespaces()?;
        // box.go: the certificate store was constructed and
        // registered in this engine's scope at Engine::new
        // (box.New); an eager-load failure fails startup here.
        if let Some(error) = self.cert_store_error.lock().unwrap().clone() {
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
        self.start_http_client_manager()?;
        // box.go: certificate providers are created before
        // endpoints/inbounds and started with the components;
        // origin-ca/legacy-acme issuance may block here.
        self.start_certificate_providers().await?;
        self.start_observability();
        self.start_cache_file()?;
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
            let client = self.resolve_http_client(&None, options.download_detour.as_deref())?;
            // Bounded like the other resource downloads: a
            // hung geo download otherwise blocks the services
            // stage (and nativeStop queued behind nativeStart)
            // forever; the HTTP exchange has no overall deadline.
            let response = tokio::time::timeout(
                Duration::from_secs(60),
                self.http_get(url, None, "", &client),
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
        *self.route.geo_db.lock().unwrap() = geo::GeoDb::load(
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
        );
        fn rule_uses(rule: &option::Rule, geoip: bool) -> bool {
            match rule {
                option::Rule::Default { conditions, .. } => {
                    if geoip {
                        !conditions.geoip.is_empty() || !conditions.source_geoip.is_empty()
                    } else {
                        !conditions.geosite.is_empty()
                    }
                }
                option::Rule::Logical { rules, .. } => {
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
        let db = self.route.geo_db.lock().unwrap();
        if uses_geoip && db.geoip.is_none() {
            return Err(msg(
                "geoip condition requires route.geoip database (missing or unreadable)",
            ));
        }
        if uses_geosite && db.geosite.is_empty() {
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
        for server in &self.options.dns.servers {
            if let option::DnsServerKind::FakeIp {
                inet4_range,
                inet6_range,
            } = &server.kind
            {
                fakeip_tags.push(server.tag.clone());
                if fakeip_range4.is_none() {
                    fakeip_range4 = inet4_range
                        .as_deref()
                        .and_then(option::parse_cidr)
                        .filter(|(_, _, v6)| !v6)
                        .map(|(base, prefix, _)| (base, prefix));
                }
                if fakeip_range6.is_none() {
                    fakeip_range6 = inet6_range
                        .as_deref()
                        .and_then(option::parse_cidr)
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
                .and_then(option::parse_duration)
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
        let (cache, fresh_cache) = {
            let mut registry = cache_registry().lock().unwrap();
            match registry.get(&registry_key).and_then(|weak| weak.upgrade()) {
                Some(cache) => {
                    // Reuse keeps the first opener's cache_id /
                    // store_* options. Say so when they differ
                    // instead of silently serving another
                    // profile's namespace settings.
                    let cache_id = options.cache_id.clone().unwrap_or_default();
                    if cache.cache_id != cache_id
                        || cache.store_fakeip != options.store_fakeip
                        || cache.store_dns != options.store_dns
                        || cache.store_rdrc != options.store_rdrc
                    {
                        self.log_tagged(
                            LogLevel::Warn,
                            "cache-file",
                            "reusing in-process cache_file with different cache_id/store options than configured; first opener's options win until it is dropped",
                        );
                    } else {
                        self.log_tagged(
                            LogLevel::Info,
                            "cache-file",
                            "reusing in-process cache_file instance (previous engine still holds the file lock)",
                        );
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
                        options.buffer_size.unwrap_or(0),
                        options
                            .flush_interval
                            .as_deref()
                            .and_then(option::parse_duration)
                            .unwrap_or(Duration::ZERO),
                        self.logger.clone(),
                    )?);
                    registry.insert(registry_key, Arc::downgrade(&cache));
                    (cache, true)
                }
            }
        };
        cache.set_fakeip_ranges(fakeip_range4, fakeip_range6);
        cache.stamp_migrated_fakeip();
        // clashmode Manager.Start: restore mode if still
        // listed (case-insensitive, cached spelling kept).
        if let Some(mode) = cache.load_mode() {
            if self
                .service
                .mode_list
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&mode))
            {
                *self.service.clash_mode.lock().unwrap() = mode;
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
            if matches!(self.kind_clone(&group), Some(OutboundKind::Selector { .. })) {
                restored.insert(group, member);
            }
        }
        if !restored.is_empty() {
            // Aggregate over selector groups; no single
            // instance owns this line.
            self.log_tagged(
                LogLevel::Info,
                "outbound/selector",
                format!(
                    "selector: restored {} selection(s) from cache_file",
                    restored.len()
                ),
            );
            self.group.selections.lock().unwrap().extend(restored);
        }
        if cache.store_fakeip {
            let (map, next4, next6) = cache.load_fakeip();
            let restored = self.dns.dns_state.restore_fakeip(map, next4, next6);
            self.log_tagged(
                LogLevel::Info,
                "dns",
                format!("fakeip: restored {restored} mappings from cache_file"),
            );
        }
        if cache.store_dns {
            let now = unix_now();
            // dns/client.go loadPersistentResponseWithOptions:
            // expired entries still serve after a restart
            // when disable_expire is set, or as stale
            // (TTL 1 + background refresh) inside the
            // optimistic window; only entries past both
            // are dropped.
            let optimistic_secs = self
                .optimistic_window()
                .map(|window| window.as_secs())
                .unwrap_or(0);
            for (bucket, qname, qtype, expire, raw) in cache.load_dns() {
                if expire <= now
                    && !self.options.dns.disable_expire
                    && now >= expire.saturating_add(optimistic_secs)
                {
                    continue;
                }
                let Ok(message) = crate::dns::Message::decode(&raw) else {
                    continue;
                };
                let Some(key) = crate::dns::parse_persistent_cache_key(&bucket, &qname, qtype)
                else {
                    continue;
                };
                let expiry = if expire > now {
                    Instant::now() + Duration::from_secs(expire - now)
                } else {
                    Instant::now()
                        .checked_sub(Duration::from_secs(now - expire))
                        .unwrap_or_else(Instant::now)
                };
                self.dns.dns_state.restore_dns_cache(
                    key,
                    expiry,
                    message,
                    crate::dns::cache_capacity(self.options.dns.cache_capacity),
                );
            }
        }
        if fresh_cache {
            cache.spawn_flush_loop();
            cache.start_cache_cleanup();
        }
        *self.service.cache_file.lock().unwrap() = Some(cache);
        Ok(())
    }
}
