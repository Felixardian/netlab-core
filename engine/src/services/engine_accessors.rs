// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub fn logger(&self) -> &Arc<Logger> {
        &self.logger
    }

    pub(crate) fn log(&self, level: LogLevel, message: impl Into<String>) {
        self.logger.log(level, message);
    }

    pub(crate) fn log_tagged(&self, level: LogLevel, tag: &str, message: impl Into<String>) {
        self.logger.log_tagged(level, tag, message);
    }

    /// Current clash mode (experimental/clashmode Manager.Mode).
    pub fn clash_mode(&self) -> String {
        self.clash_mode.lock().unwrap().clone()
    }

    pub fn clash_mode_list(&self) -> Vec<String> {
        self.mode_list.clone()
    }

    /// experimental/clashmode Manager.SetMode: unknown mode is a
    /// no-op, matching is case-insensitive, DNS cache is cleared
    /// and the mode persisted to cache_file when present.
    pub fn set_clash_mode(&self, new_mode: &str) {
        let canonical = self
            .mode_list
            .iter()
            .find(|m| m.eq_ignore_ascii_case(new_mode))
            .cloned();
        let Some(canonical) = canonical else {
            return;
        };
        {
            let mut mode = self.clash_mode.lock().unwrap();
            if *mode == canonical {
                return;
            }
            *mode = canonical.clone();
        }
        self.clear_dns_cache();
        if let Some(cache) = self.cache_file() {
            cache.store_mode(&canonical);
        }
        self.log(LogLevel::Info, format!("updated mode: {canonical}"));
        self.fire_clash_mode_hook(&canonical);
    }

    pub(crate) fn cache_file(&self) -> Option<Arc<CacheFile>> {
        self.cache_file.lock().unwrap().clone()
    }

    /// dns/router.go ClearCache: in-memory cache + reverse
    /// mapping, and the persistent dns_cache bucket through
    /// the client (dns/client.go ClearCache ->
    /// ClearDNSCache). Every caller (clash flush, mode
    /// switch, resolved FlushCaches, UI) goes through here
    /// so the persistent bucket is never left behind.
    pub fn clear_dns_cache(&self) {
        self.dns_state.clear_cache();
        if let Some(cache) = self.cache_file() {
            cache.clear_dns_cache();
        }
    }

    pub fn traffic_totals(&self) -> (u64, u64) {
        (
            self.traffic_up.load(Ordering::Relaxed),
            self.traffic_down.load(Ordering::Relaxed),
        )
    }

    pub fn ntp_status(&self) -> NtpStatus {
        self.ntp_status.lock().unwrap().clone()
    }

    /// Upstream TimeService.TimeFunc (sing `common/ntp`
    /// service.go): system time plus the last synced clock
    /// offset; plain system time before the first sync or when
    /// NTP is disabled. The offset is also published to
    /// `common::time` for the cross-crate consumers upstream
    /// wires via `ntp.TimeFuncFromContext` (TLS/REALITY/uTLS
    /// certificate validity + REALITY timestamps, vmess,
    /// shadowsocks-2022, urltest; IKEv2/MASQUE cert checks go
    /// through the same TLS verifier).
    pub fn time_now(&self) -> SystemTime {
        let offset_nanos = self.ntp_status.lock().unwrap().offset_nanos.unwrap_or(0);
        apply_offset(SystemTime::now(), offset_nanos)
    }

    /// Last synced clock offset in nanoseconds, if any.
    pub fn time_offset_nanos(&self) -> Option<i64> {
        self.ntp_status.lock().unwrap().offset_nanos
    }

    /// Bound clash_api address once started (external_controller
    /// may use port 0 in tests; upstream requires a real port).
    pub fn clash_api_addr(&self) -> Option<SocketAddr> {
        *self.clash_api_addr.lock().unwrap()
    }

    /// Everything configured whose runtime is not ported yet.
    /// Startup fails listing all of it (never silently accepted).
    pub(crate) fn unimplemented_services(&self) -> Vec<String> {
        let options = &self.options;
        let mut bad: Vec<String> = Vec::new();
        for service in &options.services {
            bad.extend(crate::service_runtime::service_unimplemented(
                options, service,
            ));
        }
        // certificate providers: acme + cloudflare-origin-ca
        // runtimes in engine::cert_provider; tailscale stays
        // explicit-error, and manager.Resolve / std_server
        // construction problems list here.
        bad.extend(crate::cert_provider::provider_problems(options));
        // http_clients: the default client is resolved at
        // start (start_http_client_manager); other clients are
        // lazy and an unused one never blocks startup
        // (upstream lazy manager).
        // network_namespaces: the manager is constructed in
        // Engine::new and started at the Initialize stage of
        // start_services (common/netns); nothing to reject here.
        // certificate store (system/mozilla/chrome/none +
        // custom roots/directories, hot reload) is
        // implemented in transport::cert_store and installed
        // in start_services; nothing to reject here.
        // ntp: enabled/detour/write_to_system/default server
        // are all implemented in start_ntp (sing common/ntp);
        // nothing to reject here.
        let exp = &options.experimental;
        // cache_file (bbolt buckets + pending buffer_size/
        // flush_interval), debug, observability and
        // urltest_unified_delay are implemented below.
        if let Some(debug) = &exp.debug {
            if debug.oom_killer.is_some() {
                // debug.go checkDebugOptions.
                bad.push(
                    "legacy oom_killer in debug options is removed, use oom-killer service instead"
                        .into(),
                );
            }
        }
        if let Some(obs) = &exp.observability {
            if obs.enabled {
                // observability.New validation texts.
                if obs.recent_connections > 100000 {
                    bad.push(
                        "create observability service: observability recent_connections must not exceed 100000"
                            .into(),
                    );
                }
                if obs.top_k_size > 1000 {
                    bad.push(
                        "create observability service: observability top_k_size must not exceed 1000"
                            .into(),
                    );
                }
            }
        }
        if let Some(api) = &exp.clash_api {
            if api.deprecated_cache_fields {
                // experimental/clashapi/server.go NewServer error text.
                bad.push(
                    "cache_file and related fields in Clash API is deprecated in sing-box 1.8.0, use experimental.cache_file instead."
                        .into(),
                );
            }
            // external_ui download runs in the background at
            // clash_api start and never blocks startup (see
            // module docs); without external_controller the
            // clash API (and its UI) is simply not served,
            // as upstream only constructs the server then.
        }
        // SBR deep processing (mitm/http_rewrite/scripts/modules)
        // runs in engine::processing; compile problems and a
        // missing CA fail startup listing all of them.
        if let Some(error) = &self.processing.compile_error {
            bad.push(format!("experimental processing: {error}"));
        }
        if exp.mitm.as_ref().is_some_and(|mitm| mitm.active()) && self.processing.ca().is_none() {
            bad.push("MITM needs a generated CA: set one via the host interface first".into());
        }
        bad
    }
}
