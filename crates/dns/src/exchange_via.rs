// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

tokio::task_local! {
    // Scoped to the polled transport future. Siblings in a group or A/AAAA
    // join do not inherit each other's path. Include the router identity.
    static ACTIVE_DNS: Vec<(usize, String)>;
}

// Holding a strong Sender while awaiting recv would keep a cancelled
// leader's channel alive. A dropped group loser must also return its slot.
struct FlightWaiter<'a> {
    router: &'a DnsRouter,
    key: &'a FlightKey,
    leader: tokio::sync::broadcast::WeakSender<FlightResult>,
}

impl Drop for FlightWaiter<'_> {
    fn drop(&mut self) {
        let Some(leader) = self.leader.upgrade() else {
            return;
        };
        let mut inflight = self.router.dns_state.inflight.lock().unwrap();
        if let Some(entry) = inflight.get_mut(self.key) {
            if entry.sender.same_channel(&leader) {
                entry.followers = entry.followers.saturating_sub(1);
            }
        }
    }
}

impl DnsRouter {
    /// Predefined action response, following a trailing
    /// CNAME through the rule pipeline for A/AAAA queries
    /// (dns/router.go followPredefinedCNAME, with the alias
    /// chain as loop protection).
    #[allow(clippy::too_many_arguments)]
    pub async fn predefined_response(
        self: &Arc<Self>,
        query: &Message,
        rcode: Option<u16>,
        answer: &[String],
        ns: &[String],
        extra: &[String],
        pending: &OwnedQueryCtx,
        alias_chain: &[String],
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        let mut resp = fixed_response(query, rcode.unwrap_or(0));
        for line in answer {
            resp.answers.push(parse_record_line(line, &question.name)?);
        }
        for line in ns {
            resp.authority
                .push(parse_record_line(line, &question.name)?);
        }
        for line in extra {
            resp.additional
                .push(parse_record_line(line, &question.name)?);
        }
        // dns/router.go Exchange records reverse mappings for
        // predefined responses too (transport is nil there,
        // not fakeip); Lookup does not record.
        if !pending.lookup {
            self.record_reverse_mapping(query, &resp, false);
        }
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return Ok(resp);
        }
        let Some(target) = find_last_cname_target(&question.name, &resp.answers, question.qtype)
        else {
            return Ok(resp);
        };
        let source = question.name.trim_end_matches('.').to_ascii_lowercase();
        if alias_chain.contains(&target) || target == source {
            self.log_tagged(
                common::LogLevel::Warn,
                "dns",
                format!("predefined CNAME alias loop detected: {source} -> {target}"),
            );
            return Ok(resp);
        }
        let follow_query = Message::query(rand_id(), &target, question.qtype);
        let mut follow_owned = pending.clone();
        follow_owned.disable_optimistic_cache = true;
        // followPredefinedCNAME exchanges with allowFakeIP
        // false.
        follow_owned.skip_fakeip = true;
        let follow_ctx = follow_owned.query_ctx();
        let mut chain = alias_chain.to_vec();
        chain.push(source);
        chain.push(target.clone());
        let follow = Box::pin(self.dns_exchange_ctx_inner(
            &follow_query,
            &follow_ctx,
            chain,
            pending.strategy.clone(),
        ))
        .await;
        let Ok(follow) = follow else {
            return Ok(resp);
        };
        if follow.rcode() != 0 || follow.answers.is_empty() {
            return Ok(resp);
        }
        for record in follow.answers {
            if record.rtype == question.qtype || record.rtype == TYPE_CNAME {
                resp.answers.push(record);
            }
        }
        Ok(resp)
    }

    pub fn default_dns_server(&self, skip_fakeip: bool) -> Option<String> {
        let is_fake = |tag: &str| {
            matches!(
                self.options
                    .dns
                    .servers
                    .iter()
                    .find(|s| s.tag == tag)
                    .map(|s| &s.kind),
                Some(DnsServerKind::FakeIp { .. })
            )
        };
        if let Some(final_tag) = &self.options.dns.final_server {
            if !(skip_fakeip && is_fake(final_tag)) {
                return Some(final_tag.clone());
            }
        }
        self.options
            .dns
            .servers
            .iter()
            .find(|s| !(skip_fakeip && matches!(s.kind, DnsServerKind::FakeIp { .. })))
            .map(|s| s.tag.clone())
    }

    pub async fn exchange_via(
        self: &Arc<Self>,
        query: &Message,
        tag: &str,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let result = adapter::with_exchange_dial_guard(
            &format!("dns exchange via {tag}"),
            Box::pin(self.exchange_via_inner(query, tag, ctx)),
        )
        .await?;
        if let Ok(response) = &result {
            if ctx.lookup {
                return result;
            }
            let transport_is_fakeip = self
                .options
                .dns
                .servers
                .iter()
                .find(|server| server.tag == tag)
                .is_some_and(|server| matches!(server.kind, DnsServerKind::FakeIp { .. }));
            self.record_reverse_mapping(query, response, transport_is_fakeip);
        }
        result
    }

    pub async fn exchange_via_inner(
        self: &Arc<Self>,
        query: &Message,
        tag: &str,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let server = self
            .options
            .dns
            .servers
            .iter()
            .find(|s| s.tag == tag)
            .ok_or_else(|| msg(format!("unknown dns server: {tag}")))?;
        if ctx.skip_fakeip && matches!(server.kind, DnsServerKind::FakeIp { .. }) {
            return match self.default_dns_server(true) {
                Some(other) if other != tag => {
                    Box::pin(self.exchange_via(query, &other, ctx)).await
                }
                _ => Err(msg("dns: only fakeip server available for real resolution")),
            };
        }
        if let Some(slot) = &ctx.used_server {
            *slot.lock().unwrap() = Some(tag.to_string());
        }
        // One total deadline for the whole exchange (resolve +
        // dial + TLS + read; group members share it), instead of
        // a fresh timeout per stage stacking past any outer
        // bound. Nested exchanges inherit the caller's deadline.
        let deadline = ctx.deadline.unwrap_or_else(|| {
            tokio::time::Instant::now() + ctx.timeout.unwrap_or_else(|| self.dns_timeout())
        });
        // FakeIP answers must never enter the DNS cache: the
        // fakeip transport keeps its own mapping table, and a
        // cached fake address served to real resolution
        // (skip_fakeip: direct dial, route resolve,
        // domain_resolver) would be dialed literally and time
        // out. The key always carries the transport tag
        // (independent_cache is a deprecated no-op upstream),
        // so other servers' answers cannot leak across either.
        let cacheable = !self.options.dns.disable_cache
            && !ctx.disable_cache
            && is_simple_request(query)
            && !matches!(server.kind, DnsServerKind::FakeIp { .. });
        let key = self.cache_key(tag, &server.kind, query, ctx);
        if cacheable {
            // A cached fake address (group wrapping a fakeip
            // member, or a store_dns entry restored from an
            // older cache file) must not satisfy real
            // resolution.
            let fake_cached = ctx.skip_fakeip
                && self
                    .dns_state
                    .cache_answers_any(&key, |ip| self.is_fakeip_ip(ip));
            if !fake_cached {
                let load = |router: &Self| {
                    router.dns_state.cache_load(
                        &key,
                        Instant::now(),
                        router.options.dns.disable_expire,
                        router.optimistic_window(),
                        !ctx.disable_optimistic_cache,
                        router.options.dns.round_robin_cache,
                    )
                };
                // In-memory miss: one lazy persistent-cache
                // fetch (store_dns bucket), then load again
                // so TTL rewriting / stale handling is the
                // same path as a memory hit. Entries never
                // queried again are never decoded or held in
                // the LRU.
                let loaded = load(self).or_else(|| {
                    if self.load_persistent_dns_cache_with_ttl(&key, ctx.rewrite_ttl) {
                        load(self)
                    } else {
                        None
                    }
                });
                if let Some((mut resp, stale)) = loaded {
                    // A persistent entry holding a fake
                    // address (group wrapping a fakeip
                    // member in an older cache file) must not
                    // satisfy real resolution either; it
                    // stays in the LRU for non-skip queries.
                    let fake_loaded = ctx.skip_fakeip
                        && resp
                            .answers
                            .iter()
                            .filter_map(|record| record.ip())
                            .any(|ip| self.is_fakeip_ip(ip));
                    if !fake_loaded {
                        resp.id = query.id;
                        // dns/client.go beginExchange: a cached
                        // response failing the address-limit
                        // checker is rejected (cached), and the
                        // legacy walk continues.
                        if let Some(checker) = &ctx.response_checker {
                            if !checker(&resp) {
                                return Err(msg(RESPONSE_REJECTED_CACHED));
                            }
                        }
                        if stale {
                            self.spawn_optimistic_refresh(
                                key.clone(),
                                tag.to_string(),
                                query.clone(),
                                ctx,
                            );
                        }
                        return Ok(resp);
                    }
                }
            }
        }
        // dns/client.go beginExchange: a stored RDRC
        // rejection for this transport/question rejects
        // before any upstream exchange (only with a
        // checker, cache enabled, and store_rdrc on).
        if cacheable && ctx.response_checker.is_some() {
            if let Some(question) = query.questions.first() {
                if self
                    .ctx()
                    .cache_rdrc_rejected(tag, &question.name, question.qtype)
                {
                    return Err(msg(RESPONSE_REJECTED_CACHED));
                }
            }
        }
        // Allow a cached bootstrap answer, but never subscribe to our own
        // flight or wait for a gate held by this dial path. beta.6
        // dns/client.go beginExchange checks the immediate transport;
        // keep the whole path for detour -> group -> member cycles.
        let router_id = Arc::as_ptr(self) as usize;
        if ACTIVE_DNS
            .try_with(|path| {
                path.iter()
                    .any(|(id, active)| *id == router_id && active == tag)
            })
            .unwrap_or(false)
        {
            return Err(msg(
                "dns: query loopback in transport (detour/domain_resolver cycle)",
            ));
        }
        // Singleflight dedup exactly where the cache applies
        // (official dns/client.go beginExchange: cacheLock is
        // taken only under !disableCache for a simple
        // request, at the client layer for every transport —
        // local/hosts/group included; fakeip stays excluded
        // with the cache above). disable_cache (global or
        // per-query) and non-simple requests exchange
        // upstream independently. Failures are not cached:
        // the next query exchanges upstream again.
        let dedup = cacheable;
        let flight_key: FlightKey = (key.clone(), ctx.timeout.filter(|t| !t.is_zero()));
        enum Flight {
            Leader(tokio::sync::broadcast::Sender<FlightResult>),
            Follower(
                tokio::sync::broadcast::Receiver<FlightResult>,
                tokio::sync::broadcast::WeakSender<FlightResult>,
            ),
            Solo,
        }
        // Follower retry, mirroring the official cacheLock
        // loop (dns/client.go beginExchange): waiters wake,
        // re-check the cache, and on a miss become the next
        // leader themselves. So a leader failure, a
        // non-cacheable rcode (SERVFAIL etc. — finishExchange
        // stores only NOERROR/NXDOMAIN), or a cancelled leader
        // (broadcast closed without a result) makes the
        // follower retry upstream instead of inheriting the
        // failure, bounded by its own deadline. A cacheable
        // success is shared directly.
        //
        // Boundedness batch 2 caps the official loop: at
        // most DNS_SINGLEFLIGHT_FOLLOWER_LIMIT waiters share
        // one leader (excess queries exchange solo, still
        // exchange-gate bounded), and a follower loops back
        // at most DNS_SINGLEFLIGHT_FOLLOWER_RETRIES times
        // with a small backoff before surfacing the leader
        // result — a fast-failing server otherwise turns N
        // waiters into N serial upstream exchanges.
        let mut follower_retries = 0usize;
        loop {
            let flight = if dedup {
                let mut inflight = self.dns_state.inflight.lock().unwrap();
                match inflight.get_mut(&flight_key) {
                    Some(entry) if entry.followers < DNS_SINGLEFLIGHT_FOLLOWER_LIMIT => {
                        entry.followers += 1;
                        Flight::Follower(entry.sender.subscribe(), entry.sender.downgrade())
                    }
                    Some(_) => {
                        self.dns_state.bounded.note_follower_overflow();
                        Flight::Solo
                    }
                    None => {
                        let (sender, _) = tokio::sync::broadcast::channel(1);
                        inflight.insert(
                            flight_key.clone(),
                            FlightEntry {
                                sender: sender.clone(),
                                followers: 0,
                            },
                        );
                        Flight::Leader(sender)
                    }
                }
            } else {
                Flight::Solo
            };
            if let Flight::Follower(mut receiver, leader) = flight {
                let waiter = FlightWaiter {
                    router: self,
                    key: &flight_key,
                    leader,
                };
                let outcome = tokio::time::timeout_at(deadline, receiver.recv()).await;
                drop(waiter);
                let retry = |router: &Self, retries: &mut usize| -> bool {
                    if tokio::time::Instant::now() >= deadline {
                        return false;
                    }
                    if *retries >= DNS_SINGLEFLIGHT_FOLLOWER_RETRIES {
                        router.dns_state.bounded.note_follower_retry_exhausted();
                        return false;
                    }
                    *retries += 1;
                    true
                };
                match outcome {
                    Ok(Ok(Ok(mut resp))) if matches!(resp.rcode(), 0 | 3) => {
                        resp.id = query.id;
                        if let Some(checker) = &ctx.response_checker {
                            if !checker(&resp) {
                                return Err(msg(RESPONSE_REJECTED_CACHED));
                            }
                        }
                        return Ok(resp);
                    }
                    // Non-cacheable rcode (incl. gate SERVFAIL).
                    Ok(Ok(Ok(mut resp))) => {
                        if !retry(self, &mut follower_retries) {
                            resp.id = query.id;
                            return Ok(resp);
                        }
                    }
                    Ok(Ok(Err(error))) => {
                        if !retry(self, &mut follower_retries) {
                            return Err(msg(error));
                        }
                    }
                    // Leader cancelled: loop and retry as / behind
                    // a fresh leader (guard removed its entry).
                    Ok(Err(_)) => {
                        if !retry(self, &mut follower_retries) {
                            return Err(msg(format!("dns: exchange via {tag} leader dropped")));
                        }
                    }
                    Err(_) => return Err(msg(format!("dns: exchange via {tag} timeout"))),
                }
                // Small backoff before re-entering, bounded
                // by the deadline, so a fast-failing leader
                // does not spin its waiters.
                let backoff = Duration::from_millis(10u64 << follower_retries.min(4));
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if !remaining.is_zero() {
                    tokio::time::sleep(backoff.min(remaining)).await;
                }
                continue;
            }
            let flight_guard = match &flight {
                Flight::Leader(sender) => Some(FlightGuard {
                    router: self.clone(),
                    key: flight_key.clone(),
                    sender: sender.clone(),
                }),
                _ => None,
            };
            let result = Box::pin(
                self.exchange_via_upstream(query, tag, server, ctx, &key, cacheable, deadline),
            )
            .await;
            // Retire this channel before waking waiters, just as on cancellation.
            // A cache clear may have installed another leader for the same key.
            drop(flight_guard);
            if let Flight::Leader(sender) = flight {
                let shared: FlightResult = match &result {
                    Ok(resp) => Ok(resp.clone()),
                    Err(error) => Err(error.to_string()),
                };
                let _ = sender.send(shared);
            }
            return result;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_via_upstream(
        self: &Arc<Self>,
        query: &Message,
        tag: &str,
        server: &common::DnsServer,
        ctx: &QueryCtx<'_>,
        key: &CacheKey,
        cacheable: bool,
        deadline: tokio::time::Instant,
    ) -> Result<Message, CoreError> {
        // Boundedness batch 2: two-level exchange gate
        // (global 256 / per-server 64, bounded.rs) at the
        // single upstream entry every transport passes —
        // group members take their own permits inside the
        // race and the fakeip lease commit runs under the
        // permit, so neither bypasses the bound. Try-fail
        // is an immediate SERVFAIL, never a queue. With a
        // response checker the legacy walk must continue
        // to the next rule instead, exactly like a checker
        // rejection — but without recording RDRC, since
        // overload is transient, not a rejected answer.
        let _exchange_permit = match self.dns_state.bounded.try_acquire_exchange(tag) {
            Some(permit) => permit,
            None if ctx.response_checker.is_some() => {
                return Err(msg(RESPONSE_REJECTED));
            }
            None => return Ok(query.response_to(2)),
        };
        // client_subnet EDNS ECS injection (option/dns.go
        // DNSClientOptions.client_subnet; action-level wins,
        // remove_client_subnet strips).
        let mut wire_query;
        let query = if ctx.remove_client_subnet {
            wire_query = query.clone();
            if let Some(edns) = &mut wire_query.edns {
                edns.options.retain(|(code, _)| *code != 8);
            }
            &wire_query
        } else if let Some(subnet) =
            ctx.client_subnet
                .as_deref()
                .or(self.options.dns.client_subnet.as_deref())
        {
            wire_query = query.clone();
            let edns = wire_query.edns.get_or_insert_with(|| Edns {
                udp_size: 1232,
                ..Default::default()
            });
            edns.options.retain(|(code, _)| *code != 8);
            // Inject the masked prefix so the wire ECS and
            // the cache-key subnet are the same value.
            let normalized = normalize_client_subnet(subnet);
            if let Some(ecs) = ecs_option(normalized.as_deref().unwrap_or(subnet)) {
                edns.options.push((8, ecs));
            }
            &wire_query
        } else {
            query
        };
        let mut sub_ctx = ctx.with_deadline(deadline);
        sub_ctx.server_log_tag = Some(self.ctx().dns_server_log_tag(tag));
        let mut path = ACTIVE_DNS.try_with(Clone::clone).unwrap_or_default();
        path.push((Arc::as_ptr(self) as usize, tag.to_owned()));
        let started = Instant::now();
        let exchange = tokio::time::timeout_at(
            deadline,
            ACTIVE_DNS.scope(path, self.transport_exchange(query, &server.kind, &sub_ctx)),
        )
        .await;
        self.dns_state
            .observe_exchange(started.elapsed(), !matches!(&exchange, Ok(Ok(_))));
        let mut resp = exchange.map_err(|_| msg(format!("dns: exchange via {tag} timeout")))??;
        resp.id = query.id;
        // dns/client.go exchangeToTransport strips only EDNS padding
        // before the response checker and before storing a cache copy.
        if let Some(opt) = &mut resp.edns {
            opt.options.retain(|(code, _)| *code != 12);
        }
        // dns/client.go finishExchange responseChecker: a
        // non-NOERROR/NXDOMAIN rcode or a checker failure
        // rejects the response, records RDRC (store_rdrc),
        // and keeps it out of the DNS cache; the legacy
        // walk then continues with the next rule.
        if let Some(checker) = &ctx.response_checker {
            let rejected = !matches!(resp.rcode(), 0 | 3) || !checker(&resp);
            if rejected {
                if cacheable && matches!(resp.rcode(), 0 | 3) {
                    if let Some(question) = query.questions.first() {
                        self.ctx()
                            .cache_store_rdrc(tag, &question.name, question.qtype);
                    }
                }
                return Err(msg(RESPONSE_REJECTED));
            }
        }
        // dns/client.go finishExchange: applyResponseOptions
        // (HTTPS hint stripping for ipv4_only/ipv6_only)
        // runs before storeCache and the persistent
        // dns_cache write, so the cached/persisted form is
        // the stripped one and a later query under a
        // different strategy hitting this entry sees it
        // as stored. Cache hits are not re-stripped.
        if query.questions.first().map_or(0, |q| q.qtype) == TYPE_HTTPS {
            let strategy = ctx
                .strategy
                .clone()
                .or_else(|| self.options.dns.strategy.clone());
            strip_https_hints(&mut resp, strategy.as_deref());
        }
        // TTLs are normalized across all sections on every
        // response (rewrite_ttl included), and NOERROR plus
        // NXDOMAIN (SOA negative TTL) are cacheable; other
        // rcodes are not stored. TTL 0 stores nothing.
        let time_to_live = effective_cache_ttl(
            &resp,
            self.options.dns.min_cache_ttl,
            self.options.dns.max_cache_ttl,
            ctx.rewrite_ttl,
        );
        normalize_ttl(&mut resp, time_to_live);
        if cacheable && matches!(resp.rcode(), 0 | 3) && time_to_live > 0 {
            if let Some(store_key) = finish_cache_key(key, self.transport_environment(&server.kind))
            {
                self.dns_state.cache_store(
                    &store_key,
                    resp.clone(),
                    time_to_live,
                    cache_capacity(self.options.dns.cache_capacity),
                    Instant::now(),
                );
                // cache_file store_dns persistence
                // (experimental/cachefile/dns_cache.go).
                self.ctx().cache_store_dns_entry(
                    &store_key.persistent_name(),
                    &store_key.persistent_qname(),
                    store_key.qtype,
                    common::unix_now() + u64::from(time_to_live),
                    &|| resp.encode(),
                );
            }
        }
        // finishExchange compares the response to the prepared request.
        // The cached transport answer is independent of this wire adjustment.
        if let Some(opt) = &mut resp.edns {
            match &query.edns {
                None => resp.edns = None,
                Some(request) if request.version < opt.version => {
                    opt.version = 0;
                    opt.extended_rcode = 0;
                    opt.flags &= 0x8000;
                    opt.options.clear();
                }
                _ => {}
            }
        }
        Ok(resp)
    }
}
