// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// adapter.DNSQueryOptions subset carried by a route
/// resolve action into Lookup.
#[derive(Debug, Clone, Default)]
pub struct ResolveQueryOptions {
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub client_subnet: Option<String>,
}

impl DnsRouter {
    /// FakeIP transport (dns/transport/fakeip fakeip.go
    /// Exchange): HTTPS/SVCB qtypes are empty NOERROR
    /// (official 98d6c00: clients probing ECH/SVCB must not
    /// fail the whole lookup; no fake address is minted),
    /// other non-IP qtypes and over-long domains error
    /// explicitly, a family without a configured range is
    /// empty NOERROR, and a server with no range at all
    /// (rejected at parse) errors here too.
    pub async fn exchange_fakeip(
        &self,
        query: &Message,
        inet4_range: Option<&str>,
        inet6_range: Option<&str>,
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        // TYPE_HTTPS=65, TYPE_SVCB=64 (dhcp_mdns_types).
        if matches!(question.qtype, 64 | 65) {
            return Ok(fixed_response(query, 0));
        }
        if inet4_range.is_none() && inet6_range.is_none() {
            return Err(msg(
                "at least one of inet4_range or inet6_range must be set",
            ));
        }
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return Err(CoreError::dns_no_reply(
                "only IP queries are supported by fakeip",
            ));
        }
        let (range, want_v6, bits) = if question.qtype == TYPE_A {
            (inet4_range, false, 32)
        } else {
            (inet6_range, true, 128)
        };
        let Some(range) = range else {
            return Ok(fixed_response(query, 0));
        };
        let name = if want_v6 {
            "inet6_range"
        } else {
            "inet4_range"
        };
        let (base, prefix) = match common::parse_cidr(range) {
            Some((base, prefix, is_v6)) if is_v6 == want_v6 => {
                if bits - prefix < 2 {
                    return Err(msg(format!("{name} must have at least 2 host bits")));
                }
                (base, prefix)
            }
            _ => return Err(msg(format!("invalid {name}: {range}"))),
        };
        let domain = question.name.trim_end_matches('.');
        if domain.len() > 255 {
            return Err(msg("domain name too long for fakeip"));
        }
        // In-memory hit (restored durable lease or
        // ephemeral allocation): answer immediately; a
        // hit writes nothing, except the batch 2 lease
        // renewal once per half-TTL threshold period.
        // Batch 3 clear race: capture the flush epoch;
        // if a flush lands while this query leases or
        // renews, the mapping must neither resurrect in
        // memory nor be answered (SERVFAIL, client
        // re-resolves into the cleared state).
        // Batch 4 mapping epoch: a hit inserted under an
        // older epoch may name an address a recycle,
        // clear, or recovery repair has since reassigned
        // or dropped (the in-memory eviction normally
        // happens when the new owner inserts, but a
        // cancelled ack or a second engine sharing the
        // cache leaves this table stale). Such a hit
        // revalidates through the lease path, exactly
        // like a renewal-due hit, except that a failed
        // revalidation SERVFAILs instead of answering a
        // possibly-recycled address.
        let mapping_epoch = self.ctx().cache_fakeip_mapping_epoch();
        let (hit, renewal_due, epoch_stale, epoch) = {
            let key = (domain.to_owned(), question.qtype);
            let state = self.dns_state.fakeip.lock().unwrap();
            let (hit, renewal_due, epoch_stale) = state.lookup_for_query(&key, mapping_epoch);
            (hit, renewal_due, epoch_stale, state.epoch)
        };
        let network = {
            let host_bits = bits.saturating_sub(prefix);
            if host_bits >= 128 {
                0
            } else {
                base & !((1u128 << host_bits) - 1)
            }
        };
        let ip = match hit {
            Some(ip) if renewal_due || epoch_stale => {
                // Renew the durable lease (adopt rewrites
                // allocated_ms) so an actively resolved
                // domain never expires / is never recycled.
                match self
                    .ctx()
                    .cache_lease_fakeip(domain, question.qtype, base, prefix, bits)
                    .await
                {
                    Some(Ok(leased)) => {
                        let current_epoch = self.ctx().cache_fakeip_mapping_epoch().unwrap_or(0);
                        if !self
                            .dns_state
                            .fakeip
                            .lock()
                            .unwrap()
                            .insert_leased_if_epoch(
                                domain,
                                question.qtype,
                                leased,
                                network,
                                epoch,
                                current_epoch,
                            )
                        {
                            return Ok(query.response_to(2));
                        }
                        leased
                    }
                    Some(Err(error)) => {
                        if epoch_stale {
                            // The address may have been
                            // recycled to another domain;
                            // answering the hit could strand
                            // the client on a mapping whose
                            // hold then fails. SERVFAIL and
                            // let the client re-resolve.
                            self.log_tagged(
                                common::LogLevel::Warn,
                                "dns",
                                format!("fakeip lease revalidation for {domain} failed: {error}"),
                            );
                            return Ok(query.response_to(2));
                        }
                        // The mapping is still persisted;
                        // answering the hit is not answering
                        // an unpersisted address. Log and
                        // retry at the next threshold.
                        self.log_tagged(
                            common::LogLevel::Warn,
                            "dns",
                            format!("fakeip lease renewal for {domain} failed: {error}"),
                        );
                        let mut state = self.dns_state.fakeip.lock().unwrap();
                        if state.epoch == epoch {
                            state.mark_lease_renewed(domain, question.qtype);
                        }
                        ip
                    }
                    None => {
                        let mut state = self.dns_state.fakeip.lock().unwrap();
                        if state.epoch == epoch {
                            state.mark_lease_renewed(domain, question.qtype);
                        }
                        ip
                    }
                }
            }
            Some(ip) => ip,
            None => {
                // Durable lease (store_fakeip): the address
                // is chosen and committed inside the cache
                // transaction; answer only after commit_ack.
                // Failure (commit error, queue full, pool
                // exhausted) is SERVFAIL, never an
                // unpersisted address.
                match self
                    .ctx()
                    .cache_lease_fakeip(domain, question.qtype, base, prefix, bits)
                    .await
                {
                    Some(Ok(ip)) => {
                        let current_epoch = self.ctx().cache_fakeip_mapping_epoch().unwrap_or(0);
                        if !self
                            .dns_state
                            .fakeip
                            .lock()
                            .unwrap()
                            .insert_leased_if_epoch(
                                domain,
                                question.qtype,
                                ip,
                                network,
                                epoch,
                                current_epoch,
                            )
                        {
                            return Ok(query.response_to(2));
                        }
                        ip
                    }
                    Some(Err(error)) => {
                        self.log_tagged(
                            common::LogLevel::Warn,
                            "dns",
                            format!("fakeip lease for {domain} failed: {error}"),
                        );
                        return Ok(query.response_to(2));
                    }
                    // No durable store: ephemeral in-memory
                    // allocation, official wrap-reuse shape.
                    None => {
                        let mut state = self.dns_state.fakeip.lock().unwrap();
                        if state.epoch != epoch {
                            return Ok(query.response_to(2));
                        }
                        state.allocate(domain, question.qtype, base, prefix, bits)
                    }
                }
            }
        };
        // A flush after the hit lookup / insert cleared
        // the mapping this answer would carry: SERVFAIL
        // instead of answering a cleared address.
        if self.dns_state.fakeip.lock().unwrap().epoch != epoch {
            return Ok(query.response_to(2));
        }
        let mut resp = fixed_response(query, 0);
        match ip {
            IpAddr::V4(ip) => resp.answers.push(Record::a(&question.name, 600, ip)),
            IpAddr::V6(ip) => resp.answers.push(Record::aaaa(&question.name, 600, ip)),
        }
        Ok(resp)
    }

    /// Whether `ip` falls in a configured fakeip range
    /// (dns/transport/fakeip inet4_range/inet6_range). Such an
    /// address is only dialable through its reverse domain
    /// mapping; dialing it literally always times out.
    pub fn is_fakeip_ip(&self, ip: IpAddr) -> bool {
        self.options
            .dns
            .servers
            .iter()
            .any(|server| match &server.kind {
                DnsServerKind::FakeIp {
                    inet4_range,
                    inet6_range,
                } => [inet4_range, inet6_range]
                    .into_iter()
                    .flatten()
                    .any(|range| cidr_match(std::slice::from_ref(range), ip)),
                _ => false,
            })
    }

    /// Resolve a domain to IPs through the DNS layer, honoring strategy
    /// (`dns/client.go` Lookup; constant/dns.go DomainStrategy).
    pub async fn resolve_domain(
        self: &Arc<Self>,
        domain: &str,
        server: Option<&str>,
        strategy: Option<&str>,
        inbound: &str,
        skip_fakeip: bool,
    ) -> Result<Vec<IpAddr>, CoreError> {
        Box::pin(self.resolve_domain_inner(
            domain,
            server,
            strategy,
            inbound,
            skip_fakeip,
            &mut Vec::new(),
            &ResolveQueryOptions::default(),
        ))
        .await
    }

    /// Lookup with explicit DNSQueryOptions (route resolve
    /// action: disable_cache / disable_optimistic_cache /
    /// rewrite_ttl / client_subnet, option/rule_action.go
    /// RouteActionResolve).
    pub async fn resolve_domain_with_options(
        self: &Arc<Self>,
        domain: &str,
        server: Option<&str>,
        strategy: Option<&str>,
        inbound: &str,
        skip_fakeip: bool,
        options: &ResolveQueryOptions,
    ) -> Result<Vec<IpAddr>, CoreError> {
        Box::pin(self.resolve_domain_inner(
            domain,
            server,
            strategy,
            inbound,
            skip_fakeip,
            &mut Vec::new(),
            options,
        ))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_domain_inner(
        self: &Arc<Self>,
        domain: &str,
        server: Option<&str>,
        strategy: Option<&str>,
        inbound: &str,
        skip_fakeip: bool,
        cname_chain: &mut Vec<String>,
        query_options: &ResolveQueryOptions,
    ) -> Result<Vec<IpAddr>, CoreError> {
        self.resolve_with_timeout(
            domain,
            server,
            strategy,
            inbound,
            skip_fakeip,
            cname_chain,
            query_options,
            None,
        )
        .await
    }

    /// Explicit lookup for a detoured proxy server. Pass the configured
    /// timeout into each query so it can override a shorter DNS default.
    pub async fn resolve_detour_server(
        self: &Arc<Self>,
        domain: &str,
        resolver: &common::DomainResolver,
        inbound: &str,
    ) -> Result<Vec<IpAddr>, CoreError> {
        self.resolve_dialer_server(domain, resolver, inbound, true)
            .await
    }

    /// Keep resolver-specific cache, subnet and timeout settings for both
    /// direct and detoured server lookups. The caller owns the fake-IP policy.
    pub async fn resolve_dialer_server(
        self: &Arc<Self>,
        domain: &str,
        resolver: &common::DomainResolver,
        inbound: &str,
        skip_fakeip: bool,
    ) -> Result<Vec<IpAddr>, CoreError> {
        let tag = resolver
            .server_tag()
            .ok_or_else(|| msg("missing explicit domain resolver"))?;
        let timeout = match resolver
            .timeout
            .as_deref()
            .and_then(common::parse_signed_timeout)
        {
            Some((true, _)) => return Err(msg(format!("dns: lookup {domain} via {tag}: timeout"))),
            Some((false, value)) if !value.is_zero() => Some(value),
            _ => None,
        };
        let options = ResolveQueryOptions {
            disable_cache: resolver.disable_cache,
            disable_optimistic_cache: resolver.disable_optimistic_cache,
            rewrite_ttl: resolver.rewrite_ttl,
            client_subnet: resolver.client_subnet.clone(),
        };
        Box::pin(self.resolve_with_timeout(
            domain,
            Some(tag),
            resolver.strategy.as_deref(),
            inbound,
            skip_fakeip,
            &mut Vec::new(),
            &options,
            timeout,
        ))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_with_timeout(
        self: &Arc<Self>,
        domain: &str,
        server: Option<&str>,
        strategy: Option<&str>,
        inbound: &str,
        skip_fakeip: bool,
        cname_chain: &mut Vec<String>,
        query_options: &ResolveQueryOptions,
        timeout: Option<Duration>,
    ) -> Result<Vec<IpAddr>, CoreError> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let domain = domain.trim_end_matches('.');
        if cname_chain
            .iter()
            .any(|seen| seen.eq_ignore_ascii_case(domain))
        {
            return Err(msg(format!(
                "dns: no addresses for {domain}: CNAME loop ({})",
                cname_chain.join(" -> ")
            )));
        }
        cname_chain.push(domain.to_ascii_lowercase());
        let strategy = strategy
            .or(self.options.dns.strategy.as_deref())
            .unwrap_or("");
        let (want4, want6) = match strategy {
            "ipv4_only" => (true, false),
            "ipv6_only" => (false, true),
            _ => (true, true),
        };
        // A and AAAA concurrently (dns/client.go Lookup): a
        // dead upstream otherwise costs one full timeout per
        // family in series before a dial can even start.
        let lookup = |qtype: u16, want: bool| {
            let engine = self.clone();
            let domain = domain.to_string();
            let server = server.map(str::to_string);
            let inbound = inbound.to_string();
            let strategy_override = (!strategy.is_empty()).then(|| strategy.to_string());
            let query_options = query_options.clone();
            async move {
                if !want {
                    return (
                        qtype,
                        Ok(Message::query(0, &domain, qtype).response_to(0)),
                        None,
                        None,
                    );
                }
                let query = Message::query(rand_id(), &domain, qtype);
                let used_server = Arc::new(Mutex::new(None));
                let used_strategy = Arc::new(Mutex::new(None));
                let ctx = QueryCtx {
                    server: server.as_deref(),
                    skip_fakeip,
                    used_server: Some(used_server.clone()),
                    lookup: true,
                    used_strategy: Some(used_strategy.clone()),
                    timeout,
                    disable_cache: query_options.disable_cache,
                    disable_optimistic_cache: query_options.disable_optimistic_cache,
                    rewrite_ttl: query_options.rewrite_ttl,
                    client_subnet: query_options.client_subnet.clone(),
                    ..QueryCtx::basic(&inbound)
                };
                let result = Box::pin(engine.dns_exchange_ctx_inner(
                    &query,
                    &ctx,
                    Vec::new(),
                    strategy_override,
                ))
                .await;
                let used = used_server.lock().unwrap().clone();
                let reported = used_strategy.lock().unwrap().clone();
                (qtype, result, used, reported)
            }
        };
        type LookupResult = (
            u16,
            Result<Message, CoreError>,
            Option<String>,
            Option<String>,
        );
        let mut a_fut = Box::pin(lookup(TYPE_A, want4));
        let mut aaaa_fut = Box::pin(lookup(TYPE_AAAA, want6));
        // dns/client.go Lookup: both families are awaited
        // (task.Group), however long the slower one takes;
        // a family error is only fatal when neither family
        // produced addresses.
        let (a_result, aaaa_result) = tokio::join!(&mut a_fut, &mut aaaa_fut);
        let results: Vec<LookupResult> = vec![a_result, aaaa_result];
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut last_err: Option<CoreError> = None;
        let mut cname_target: Option<String> = None;
        let mut empty_rcode: Option<u16> = None;
        let mut reported_strategy: Option<String> = None;
        for (qtype, result, used, reported) in results {
            if reported_strategy.is_none() {
                reported_strategy = reported;
            }
            match result {
                Ok(resp) => {
                    if resp.rcode() != 0 {
                        empty_rcode = Some(resp.rcode());
                    }
                    for rr in &resp.answers {
                        if let Some(ip) = rr.ip() {
                            if skip_fakeip && self.is_fakeip_ip(ip) {
                                continue;
                            }
                            match ip {
                                IpAddr::V4(_) => v4.push(ip),
                                IpAddr::V6(_) => v6.push(ip),
                            }
                        } else if cname_target.is_none() {
                            // Some recursive resolvers (observed
                            // with AliDNS DoH on provider node
                            // domains) answer A/AAAA with a bare
                            // CNAME and no address records; the
                            // chain must be chased explicitly or
                            // the dial fails "no addresses".
                            cname_target = rr.cname_target();
                        }
                    }
                }
                Err(e) => {
                    let log_tag = used
                        .as_deref()
                        .or(server)
                        .map(|tag| self.ctx().dns_server_log_tag(tag))
                        .unwrap_or_else(|| "dns".to_string());
                    self.log_tagged(
                        common::LogLevel::Warn,
                        &log_tag,
                        format!(
                            "lookup {domain} type {} via {} failed: {e}",
                            if qtype == TYPE_A { "A" } else { "AAAA" },
                            used.as_deref().or(server).unwrap_or("<no server reached>")
                        ),
                    );
                    last_err = Some(e);
                }
            }
        }
        // sortAddresses: explicit Lookup/global strategy
        // wins; otherwise a rule-action prefer_* reported by
        // the exchange orders the families (legacy mode
        // client.Lookup; action strategy is only legal there).
        let effective_strategy = if strategy.is_empty() {
            reported_strategy.as_deref().unwrap_or("")
        } else {
            strategy
        };
        let ordered = match effective_strategy {
            "prefer_ipv6" => [v6, v4].concat(),
            _ => [v4, v6].concat(),
        };
        if ordered.is_empty() {
            if let Some(target) = cname_target {
                if cname_chain.len() >= 8 {
                    return Err(msg(format!(
                        "dns: no addresses for {domain}: CNAME chain too long ({})",
                        cname_chain.join(" -> ")
                    )));
                }
                return Box::pin(self.resolve_with_timeout(
                    &target,
                    server,
                    Some(strategy),
                    inbound,
                    skip_fakeip,
                    cname_chain,
                    query_options,
                    timeout,
                ))
                .await
                .map_err(|e| {
                    msg(format!(
                        "dns: no addresses for {domain} (CNAME {target}): {e}"
                    ))
                });
            }
            return Err(match (last_err, empty_rcode) {
                (Some(e), _) => msg(format!("dns: no addresses for {domain}: {e}")),
                (None, Some(rcode)) => {
                    msg(format!("dns: no addresses for {domain}: rcode {rcode}"))
                }
                (None, None) => msg(format!(
                    "dns: no addresses for {domain}: empty answer via {}",
                    server.unwrap_or("<dns rules/final>")
                )),
            });
        }
        Ok(ordered)
    }
}
