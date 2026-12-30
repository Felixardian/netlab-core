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

    /// Lazy persistent-cache load on an in-memory miss
    /// (dns/client.go loadPersistentResponseWithOptions):
    /// one entry is fetched from the cache_file bucket,
    /// decoded and inserted into the LRU, instead of the
    /// former startup restore that decoded every persisted
    /// entry into the LRU while the cache_file tree also
    /// held them all (double residency, and startup cost
    /// proportional to the whole bucket even for entries
    /// never queried again). Expiry rules match the old
    /// restore: expired entries still serve under
    /// disable_expire, or as stale inside the optimistic
    /// window; past both they are dropped here and the
    /// caller exchanges upstream. Returns true when an
    /// entry was inserted (the caller re-runs cache_load
    /// for TTL rewriting / stale handling).
    pub fn load_persistent_dns_cache(&self, key: &CacheKey) -> bool {
        self.load_persistent_dns_cache_with_ttl(key, None)
    }

    pub(super) fn load_persistent_dns_cache_with_ttl(
        &self,
        key: &CacheKey,
        rewrite: Option<u32>,
    ) -> bool {
        let Some((raw, expire)) = self.ctx().cache_load_dns_entry(
            &key.persistent_name(),
            &key.persistent_qname(),
            key.qtype,
        ) else {
            return false;
        };
        let now = common::unix_now();
        let optimistic_secs = self
            .optimistic_window()
            .map(|window| window.as_secs())
            .unwrap_or(0);
        if expire <= now
            && !self.options.dns.disable_expire
            && now >= expire.saturating_add(optimistic_secs)
        {
            return false;
        }
        let reject = || {
            self.ctx().cache_delete_dns_entry(
                &key.persistent_name(),
                &key.persistent_qname(),
                key.qtype,
                expire,
                &raw,
            );
            false
        };
        let Ok(mut message) = Message::decode(&raw) else {
            return reject();
        };
        let stored = compute_time_to_live(&message);
        let dns = &self.options.dns;
        let cap = rewrite.or_else(|| {
            (dns.max_cache_ttl != 0).then_some(dns.max_cache_ttl.max(dns.min_cache_ttl))
        });
        // dns/client.go loadPersistentResponseWithOptions: a record can be
        // too old under a tightened cap even when its remaining TTL is small.
        if let Some(cap) = cap {
            if dns.disable_expire {
                if rewrite.is_some() || stored > cap {
                    normalize_ttl(&mut message, cap);
                }
            } else if expire > now {
                let remaining = expire - now;
                if remaining > u64::from(cap) || remaining <= u64::from(stored.saturating_sub(cap))
                {
                    return reject();
                }
            }
        }
        let expiry = if expire > now {
            let Some(instant) = Instant::now().checked_add(Duration::from_secs(expire - now))
            else {
                return reject();
            };
            instant
        } else {
            Instant::now()
                .checked_sub(Duration::from_secs(now - expire))
                .unwrap_or_else(Instant::now)
        };
        self.dns_state.restore_dns_cache(
            key.clone(),
            expiry,
            message,
            cache_capacity(self.options.dns.cache_capacity),
        );
        true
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
        if !self.options.dns.reverse_mapping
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
        // Boundedness batch 2: a leader already exchanging
        // this key upstream will store the fresh response,
        // so a parallel refresh is a duplicate exchange.
        if self
            .dns_state
            .inflight
            .lock()
            .unwrap()
            .keys()
            .any(|(pending, _)| pending == &key)
        {
            self.dns_state.bounded.note_refresh_skipped_inflight();
            return;
        }
        {
            let mut refreshing = self.dns_state.refreshing.lock().unwrap();
            if !refreshing.insert(key.clone()) {
                return;
            }
        }
        // Global refresh cap (each refresh owns a thread +
        // runtime): try-fail abandons this refresh, the
        // stale entry stays for a later hit to retry.
        let Some(refresh_permit) = self.dns_state.bounded.try_acquire_refresh() else {
            self.dns_state.refreshing.lock().unwrap().remove(&key);
            return;
        };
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
                let _refresh_permit = refresh_permit;
                let _host = host;
                let _guard = RefreshGuard {
                    router: router.clone(),
                    key: refresh_key.clone(),
                };
                let Some(server) = router
                    .options
                    .dns
                    .servers
                    .iter()
                    .find(|server| server.tag == tag)
                else {
                    return;
                };
                let refresh_ctx = QueryCtx {
                    flow: None,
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
                // Recheck before exchanging: a leader may
                // have started after the spawn-time check.
                if router
                    .dns_state
                    .inflight
                    .lock()
                    .unwrap()
                    .keys()
                    .any(|(pending, _)| pending == &refresh_key)
                {
                    router.dns_state.bounded.note_refresh_skipped_inflight();
                    return;
                }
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
        for rule in &self.options.dns.rules {
            scan(rule, &mut base, &mut evaluates);
        }
        base * (evaluates + 1) + Duration::from_secs(2)
    }
}
