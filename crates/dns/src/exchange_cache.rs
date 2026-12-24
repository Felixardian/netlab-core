// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl DnsRouter {
    pub fn cache_key(
        &self,
        tag: &str,
        kind: &DnsServerKind,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> CacheKey {
        let question = &query.questions[0];
        CacheKey {
            transport: tag.to_string(),
            // dns/client.go newCacheKey embeds the Question
            // as-is: the name keeps its case, so case
            // variants are separate cache entries (and
            // separate persistent qnames), like upstream.
            name: question.name.clone(),
            qtype: question.qtype,
            qclass: question.qclass,
            client_subnet: self.effective_client_subnet(query, ctx),
            environment: self.transport_environment(kind),
        }
    }

    /// dns/router.go recordReverseMapping: successful
    /// responses only, never from the fakeip transport (and
    /// never a fake-range address, which a group wrapping a
    /// fakeip member would otherwise leak in), A/AAAA plus
    /// HTTPS ipv4/ipv6 hints, lifetime = max(record TTL, 1).
    /// Called for every exchange_via result, cache hits
    /// included, mirroring the router-level recording.
    pub fn record_reverse_mapping(
        &self,
        query: &Message,
        response: &Message,
        transport_is_fakeip: bool,
    ) {
        if !self.options.reverse_mapping
            || transport_is_fakeip
            || response.rcode() != 0
            || query.questions.is_empty()
        {
            return;
        }
        let question = &query.questions[0];
        let mut domain = question.name.trim_end_matches('.').to_string();
        if question.qtype == TYPE_HTTPS {
            // _443._https.example.com records as example.com.
            let lower = domain.to_ascii_lowercase();
            if let Some(at) = lower.find("._https.") {
                if domain[..at].starts_with('_') {
                    domain = domain[at + "._https.".len()..].to_string();
                }
            }
        }
        let now = Instant::now();
        for record in &response.answers {
            let lifetime = Duration::from_secs(u64::from(record.ttl.max(1)));
            for ip in record_addresses(record) {
                if self.is_fakeip_ip(ip) {
                    continue;
                }
                self.dns_state.record_reverse_at(ip, &domain, lifetime, now);
            }
        }
    }

    /// dns/client.go backgroundRefreshDNS: deduped by cache
    /// key, exchanges directly with the transport (no cache
    /// lookup, no singleflight) and writes the fresh response
    /// back through the normal store path, so the stale entry
    /// actually refreshes. Runs on its own thread with its
    /// own runtime: the exchange future is not Send (h3
    /// client), so it cannot tokio::spawn. The inbound tag is
    /// owned by the thread — no leaked strings.
    pub fn spawn_optimistic_refresh(
        self: &Arc<Self>,
        key: CacheKey,
        tag: String,
        query: Message,
        ctx: &QueryCtx<'_>,
    ) {
        {
            let mut refreshing = self.dns_state.refreshing.lock().unwrap();
            if !refreshing.insert(key.clone()) {
                return;
            }
        }
        let router = self.clone();
        // Detached thread: hold the host context strong, as
        // the former Arc<Engine> capture kept the engine
        // alive for the refresh exchange.
        let host = self.ctx();
        let inbound = ctx.inbound.to_string();
        let strategy = ctx.strategy.clone();
        let response_checker = ctx.response_checker.clone();
        let client_subnet = ctx.client_subnet.clone();
        let remove_client_subnet = ctx.remove_client_subnet;
        let rewrite_ttl = ctx.rewrite_ttl;
        let timeout = ctx.timeout.unwrap_or_else(|| self.dns_timeout());
        let refresh_key = key.clone();
        let spawned = std::thread::Builder::new()
            .name("dns-optimistic-refresh".into())
            .spawn(move || {
                let _host = host;
                let _guard = RefreshGuard {
                    router: router.clone(),
                    key: refresh_key.clone(),
                };
                let Some(server) = router
                    .options
                    .servers
                    .iter()
                    .find(|server| server.tag == tag)
                else {
                    return;
                };
                let refresh_ctx = QueryCtx {
                    inbound: &inbound,
                    server: None,
                    disable_cache: false,
                    rewrite_ttl,
                    skip_fakeip: false,
                    client_subnet,
                    remove_client_subnet,
                    disable_optimistic_cache: false,
                    timeout: Some(timeout),
                    deadline: None,
                    used_server: None,
                    lookup: false,
                    used_strategy: None,
                    strategy,
                    response_checker,
                    server_log_tag: None,
                };
                let deadline = tokio::time::Instant::now() + timeout;
                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    // Dedicated thread: carry this engine's
                    // scope so the refresh exchange verifies
                    // DoT/DoH/DoQ against its certificate
                    // store and NTP clock, not the system
                    // defaults.
                    let result = runtime.block_on(runtime::with_engine_scope_opt_local(
                        Some(router.ctx().scope()),
                        router.exchange_via_upstream(
                            &query,
                            &tag,
                            server,
                            &refresh_ctx,
                            &refresh_key,
                            true,
                            deadline,
                        ),
                    ));
                    if let Err(error) = result {
                        router.ctx().log_tagged_lazy(
                            common::LogLevel::Debug,
                            &router.ctx().dns_server_log_tag(&tag),
                            &|| {
                                format!(
                                    "optimistic refresh failed for {}: {error}",
                                    refresh_key.name
                                )
                            },
                        );
                    }
                }
            });
        if spawned.is_err() {
            self.dns_state.refreshing.lock().unwrap().remove(&key);
        }
    }

    /// Worst-case bound for one hijacked exchange: the largest
    /// configured per-exchange timeout (dns timeout or any rule
    /// action timeout) times the pipeline stages that can each
    /// spend it (evaluate actions + the terminal exchange),
    /// plus slack. The tun outer timeout uses this so it never
    /// cuts an exchange the DNS layer is still entitled to run.
    pub fn dns_hijack_timeout(&self) -> Duration {
        fn scan(rule: &DnsRule, base: &mut Duration, evaluates: &mut u32) {
            match rule {
                DnsRule::Default { action, .. } => scan_action(action, base, evaluates),
                DnsRule::Logical { rules, action, .. } => {
                    for rule in rules {
                        scan(rule, base, evaluates);
                    }
                    scan_action(action, base, evaluates);
                }
            }
        }
        fn scan_action(action: &DnsAction, base: &mut Duration, evaluates: &mut u32) {
            let options = match action {
                DnsAction::Route { options, .. } => Some(options),
                DnsAction::Evaluate { options, .. } => {
                    *evaluates += 1;
                    Some(options)
                }
                DnsAction::RouteOptions { options } => Some(options),
                _ => None,
            };
            if let Some((false, timeout)) = options
                .and_then(|o| o.timeout.as_deref())
                .and_then(parse_signed_timeout)
            {
                *base = (*base).max(timeout);
            }
        }
        let mut base = self.dns_timeout();
        let mut evaluates = 0;
        for rule in &self.options.rules {
            scan(rule, &mut base, &mut evaluates);
        }
        base * (evaluates + 1) + Duration::from_secs(2)
    }
}
