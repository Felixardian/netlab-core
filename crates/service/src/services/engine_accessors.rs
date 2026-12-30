// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceManager {
    pub fn logger(&self) -> &Arc<Logger> {
        &self.logger
    }

    pub fn log_tagged(&self, level: LogLevel, tag: &str, message: impl Into<String>) {
        self.logger.log_tagged(level, tag, message);
    }

    /// Per-instance logger tags (box.go logFactory.NewLogger):
    /// instance-owned log lines carry
    /// `<category>/<type>[<tag>]`, resolved from the configured
    /// instance (dynamic provider nodes included for
    /// outbounds/endpoints). Unknown tags fall back to the
    /// category/type the caller already knows via
    /// `common::instance_log_tag` at the call site; these
    /// helpers cover call sites that only hold the tag.
    pub fn inbound_log_tag(&self, tag: &str) -> String {
        match self.options.inbounds.iter().find(|i| i.tag == tag) {
            Some(inbound) => common::instance_log_tag("inbound", inbound.type_name(), tag),
            None => format!("inbound[{tag}]"),
        }
    }

    pub fn outbound_log_tag(&self, tag: &str) -> String {
        if let Some(kind) = self.host().kind_clone(tag) {
            return common::instance_log_tag("outbound", kind.type_name(), tag);
        }
        if self.options.endpoints.iter().any(|e| e.tag == tag)
            || self.host().dynamic_endpoint_exists(tag)
        {
            return self.endpoint_log_tag(tag);
        }
        format!("outbound[{tag}]")
    }

    pub(crate) fn endpoint_log_tag(&self, tag: &str) -> String {
        if let Some(endpoint) = self.options.endpoints.iter().find(|e| e.tag == tag) {
            return common::instance_log_tag("endpoint", endpoint.type_name(), tag);
        }
        if let Some(endpoint) = self.host().dynamic_endpoint_clone(tag) {
            return common::instance_log_tag("endpoint", endpoint.type_name(), tag);
        }
        format!("endpoint[{tag}]")
    }

    pub fn service_log_tag(&self, tag: &str) -> String {
        match self.options.services.iter().find(|s| s.tag == tag) {
            Some(service) => common::instance_log_tag("service", &service.service_type, tag),
            None => format!("service[{tag}]"),
        }
    }

    pub fn dns_server_log_tag(&self, tag: &str) -> String {
        match self.options.dns.servers.iter().find(|s| s.tag == tag) {
            Some(server) => common::instance_log_tag("dns", server.kind.type_name(), tag),
            None => format!("dns[{tag}]"),
        }
    }

    pub fn provider_log_tag(&self, tag: &str) -> String {
        match self.options.providers.iter().find(|p| p.tag == tag) {
            Some(provider) => common::instance_log_tag("provider", provider.type_name(), tag),
            None => format!("provider[{tag}]"),
        }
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
            .find(|m| m.as_str() == new_mode)
            .or_else(|| {
                self.mode_list
                    .iter()
                    .find(|m| m.eq_ignore_ascii_case(new_mode))
            })
            .cloned();
        let Some(canonical) = canonical else {
            return;
        };
        let change = self.mode_change.lock().unwrap();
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
        drop(change);
        self.log_tagged(
            LogLevel::Info,
            "clash-mode",
            format!("updated mode: {canonical}"),
        );
        self.host().fire_clash_mode_hook(&canonical);
        // Reference manager: clash-mode change re-evaluates
        // rule references (route/reference.go clashmode hook).
        self.host().update_references();
    }

    pub fn cache_file(&self) -> Option<Arc<CacheFile>> {
        self.cache_file.lock().unwrap().clone()
    }

    /// dns/router.go ClearCache: in-memory cache + reverse
    /// mapping, and the persistent dns_cache bucket through
    /// the client (dns/client.go ClearCache ->
    /// ClearDNSCache). Every caller (clash flush, mode
    /// switch, resolved FlushCaches, UI) goes through here
    /// so the persistent bucket is never left behind.
    pub fn clear_dns_cache(&self) {
        self.host().dns_clear_cache_state();
        if let Some(cache) = self.cache_file() {
            cache.clear_dns_cache();
        }
    }

    pub fn traffic_totals(&self) -> (u64, u64) {
        self.host().traffic_totals()
    }

    pub fn ntp_status(&self) -> NtpStatus {
        self.ntp_status.lock().unwrap().clone()
    }

    /// Upstream TimeService.TimeFunc (sing `common/ntp`
    /// service.go): system time plus the last synced clock
    /// offset; plain system time before the first sync or when
    /// NTP is disabled. The offset lives in this engine's
    /// `runtime::EngineScope` for the cross-crate consumers
    /// upstream wires via `ntp.TimeFuncFromContext`
    /// (TLS/REALITY/uTLS certificate validity + REALITY
    /// timestamps, vmess, shadowsocks-2022, urltest;
    /// IKEv2/MASQUE cert checks go through the same TLS
    /// verifier).
    pub fn time_now(&self) -> SystemTime {
        self.scope.time_now()
    }

    /// Last synced clock offset in nanoseconds, if any.
    pub fn time_offset_nanos(&self) -> Option<i64> {
        self.scope.time_offset_nanos()
    }

    /// Bound clash_api address once started (external_controller
    /// may use port 0 in tests; upstream requires a real port).
    pub fn clash_api_addr(&self) -> Option<SocketAddr> {
        *self.clash_api_addr.lock().unwrap()
    }

    /// Engine stop (close_tasks): the service tasks —
    /// clash_api listener included — are being aborted, so
    /// forget the started latch and the advertised
    /// clash_api address. Without this a same-engine
    /// restart saw services_started still set, skipped
    /// start_services as idempotent, and never rebound the
    /// clash_api listener while clash_api_addr kept
    /// pointing at the dead one.
    pub fn reset_services_for_restart(&self) {
        *self.services_started.lock().unwrap() = false;
        *self.clash_api_addr.lock().unwrap() = None;
        self.service_addrs.lock().unwrap().clear();
        // A stopped engine can outlive its runtime (diagnostics, callbacks).
        // Release its file ownership without holding the slot during flush.
        let cache = self.cache_file.lock().unwrap().take();
        drop(cache);
    }

    /// B-S3: listen addresses of started services, so stop
    /// can wait for their ports to free like inbound and
    /// clash_api ports.
    pub fn service_addrs(&self) -> Vec<SocketAddr> {
        self.service_addrs
            .lock()
            .unwrap()
            .values()
            .copied()
            .collect()
    }

    /// Everything configured whose runtime is not ported yet.
    /// Startup fails listing all of it (never silently accepted).
    pub fn unimplemented_services(&self) -> Vec<String> {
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
        // implemented in tls::cert_store, constructed
        // and installed into this engine's scope at
        // Engine::new; nothing to reject here.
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
            // external_ui downloads synchronously at clash_api
            // start (upstream; bounded only by the opt-in
            // external_ui_download_timeout); without
            // external_controller the
            // clash API (and its UI) is simply not served,
            // as upstream only constructs the server then.
        }
        bad
    }
}
