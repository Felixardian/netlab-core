// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl DnsRouter {
    /// Exchange a raw DNS message through the rule pipeline
    /// (`dns/router.go` Exchange).
    pub async fn dns_exchange(
        self: &Arc<Self>,
        query: &Message,
        inbound: &str,
    ) -> Result<Message, CoreError> {
        self.dns_exchange_ctx(query, &QueryCtx::basic(inbound))
            .await
    }

    pub async fn dns_exchange_ctx(
        self: &Arc<Self>,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        // External entry only (inner recursion is follow-up
        // resolution, not a new query): the diagnostic sampler
        // compares this rate against upstream sends to spot a
        // DNS hijack loop.
        common::power::DNS_QUERY.inc();
        Box::pin(self.dns_exchange_ctx_inner(query, ctx, Vec::new(), None)).await
    }

    pub async fn dns_exchange_ctx_inner(
        self: &Arc<Self>,
        query: &Message,
        ctx: &QueryCtx<'_>,
        alias_chain: Vec<String>,
        // Lookup strategy (domain_resolver / resolve action):
        // wins over the global dns.strategy for the raw
        // exchange, below any rule-action strategy.
        strategy_override: Option<String>,
    ) -> Result<Message, CoreError> {
        let [question] = query.questions.as_slice() else {
            // dns/router.go prepareExchange rejects the whole message
            // before inspecting rules or consulting any upstream.
            return Ok(router_response(query, 0x8001));
        };
        // SBR dns/router.go: resolver discovery (_dns. SVCB)
        // rejected with empty success unless allowed.
        if !self.options.dns.allow_resolver_discovery
            && question.qtype == 64
            && question.name.len() > 5
            && question
                .name
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case("_dns."))
        {
            return Ok(router_response(query, 0x8080 | (query.flags & 0x0100)));
        }
        if let Some(tag) = ctx.server {
            // Forced transport (domain_resolver / route
            // resolve): the global strategy still applies to
            // the raw exchange (finalizeExchangeOptions).
            let mut owned = OwnedQueryCtx::from_ctx(ctx);
            owned.strategy = strategy_override;
            return self
                .launch_exchange(query, Some(tag.to_string()), owned)
                .await;
        }
        // Legacy DNS mode (dns/router.go exchangeLegacy):
        // address-limit rules pre-match, exchange through
        // their server under a responseChecker, and a
        // rejection (fresh or RDRC/cached) continues the
        // walk at the next rule.
        if self.legacy_dns_mode() {
            let mut pending = OwnedQueryCtx::from_ctx(ctx);
            pending.strategy = strategy_override;
            return self
                .dns_exchange_legacy(query, ctx, pending, &alias_chain)
                .await;
        }
        // dns/router.go walkDNSRules: evaluate launches
        // concurrently and scanning continues; rules binding
        // an evaluated response (match_response) wait for it,
        // race rules arm and commit as soon as their bound
        // response arrives and matches, a matched terminal
        // rule drains pending race rules first (speculative
        // route/evaluate launches ahead of that drain), and
        // route-options accumulates query options.
        let mut state = DnsWalkState {
            query: DnsQueryMetadata::from_query(query),
            flow: ctx.flow.clone(),
            ..Default::default()
        };
        let mut pending = OwnedQueryCtx::from_ctx(ctx);
        pending.strategy = strategy_override;
        let rules = &self.options.dns.rules;
        let mut idx = 0;
        loop {
            if idx >= rules.len() {
                if !state.armed.is_empty() {
                    if let Some(result) = self.drain_armed(query, &mut state, &alias_chain).await {
                        return result;
                    }
                    continue;
                }
                let tag = self.default_dns_server(ctx.skip_fakeip);
                return self.launch_exchange(query, tag, pending).await;
            }
            if self.dns_rule_disabled(idx) {
                idx += 1;
                continue;
            }
            let rule = &rules[idx];
            if rule.has_response_bindings() {
                poll_exchanges_once(state.entries.iter_mut().map(|entry| &mut entry.exchange))
                    .await;
                if rule.race() {
                    let binding_ids = state.binding_ids(rule);
                    let all_ready = binding_ids
                        .iter()
                        .all(|id| state.entries[*id].exchange.is_ready());
                    state.armed.push(ArmedDnsRule {
                        index: idx,
                        options: pending.clone(),
                        anon_id: state.anon_id,
                        binding_ids,
                    });
                    idx += 1;
                    if all_ready {
                        if let Some(result) =
                            self.sweep_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                    }
                    continue;
                }
                let binding_ids = state.binding_ids(rule);
                if let Some(result) = self
                    .await_bindings_or_race(query, &mut state, &binding_ids, &alias_chain)
                    .await
                {
                    return result;
                }
            } else if rule_needs_anonymous_wait(rule) {
                // respond without a tag binding, and legacy
                // address-filter rules (ip_cidr / ip_is_private
                // / rule_set without match_response), read the
                // anonymous evaluated response.
                if let Some(anon_id) = state.anon_id {
                    if let Some(result) = self
                        .await_bindings_or_race(query, &mut state, &[anon_id], &alias_chain)
                        .await
                    {
                        return result;
                    }
                }
            }
            if !self.dns_rule_matches(rule, question, ctx.inbound, &state, None) {
                idx += 1;
                continue;
            }
            match rule.action() {
                DnsAction::RouteOptions { options } => {
                    pending = pending.with_options(options);
                    idx += 1;
                }
                DnsAction::Evaluate {
                    server,
                    tag,
                    speculative,
                    options,
                } => {
                    if !state.armed.is_empty() && !speculative {
                        if let Some(result) =
                            self.drain_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                        continue;
                    }
                    let sub = pending.with_options(options);
                    let server_tag = server
                        .clone()
                        .or_else(|| self.default_dns_server(ctx.skip_fakeip));
                    let exchange = match &server_tag {
                        Some(tag) if self.is_fakeip_server(tag) => {
                            PendingExchange::failed(format!(
                                "dns rule[{idx}]: evaluate action cannot use fakeip server: {tag}"
                            ))
                        }
                        _ => {
                            PendingExchange::launched(self.launch_exchange(query, server_tag, sub))
                        }
                    };
                    let id = state.entries.len();
                    state.entries.push(EvalEntry {
                        tag: tag.clone(),
                        exchange,
                        error_logged: false,
                    });
                    match tag {
                        Some(tag) => {
                            state.named_ids.insert(tag.clone(), id);
                        }
                        None => state.anon_id = Some(id),
                    }
                    // Settle synchronous completions (cache
                    // hits) before scanning the next rule, and
                    // let earlier evaluates progress.
                    poll_exchanges_once(state.entries.iter_mut().map(|entry| &mut entry.exchange))
                        .await;
                    idx += 1;
                }
                DnsAction::Respond => {
                    if !state.armed.is_empty() {
                        if let Some(result) =
                            self.drain_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                        continue;
                    }
                    return respond_response(&state, rule, None);
                }
                DnsAction::Route {
                    server,
                    speculative,
                    options,
                } => {
                    if let Some(tag) = server {
                        if !self.dns_server_exists(tag) {
                            self.log_tagged(
                                common::LogLevel::Error,
                                "dns",
                                format!("transport not found: {tag}"),
                            );
                            idx += 1;
                            continue;
                        }
                        if ctx.skip_fakeip && self.is_fakeip_server(tag) {
                            // Lookup/follow path: fakeip routes
                            // are skipped, scanning continues
                            // (resolveDNSRoute dnsRouteStatusSkipped).
                            idx += 1;
                            continue;
                        }
                    }
                    if !state.armed.is_empty() {
                        if *speculative && state.terminal.is_none() {
                            let sub = pending.with_options(options);
                            let server_tag = server
                                .clone()
                                .or_else(|| self.default_dns_server(ctx.skip_fakeip));
                            let id = state.entries.len();
                            state.entries.push(EvalEntry {
                                tag: None,
                                exchange: PendingExchange::launched(
                                    self.launch_exchange(query, server_tag, sub),
                                ),
                                error_logged: false,
                            });
                            state.terminal = Some((idx, id));
                            poll_exchanges_once(
                                state.entries.iter_mut().map(|entry| &mut entry.exchange),
                            )
                            .await;
                        }
                        if let Some(result) =
                            self.drain_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                        continue;
                    }
                    if let Some((terminal_idx, entry_id)) = state.terminal {
                        if terminal_idx == idx {
                            return await_entry(&mut state, entry_id).await;
                        }
                    }
                    let sub = pending.with_options(options);
                    let server_tag = server
                        .clone()
                        .or_else(|| self.default_dns_server(ctx.skip_fakeip));
                    return self.launch_exchange(query, server_tag, sub).await;
                }
                DnsAction::Reject {
                    method,
                    no_drop,
                    rcode,
                } => {
                    if !state.armed.is_empty() {
                        if let Some(result) =
                            self.drain_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                        continue;
                    }
                    return self.reject_response(query, idx, *method, *no_drop, *rcode);
                }
                DnsAction::Predefined {
                    rcode,
                    answer,
                    ns,
                    extra,
                } => {
                    if !state.armed.is_empty() {
                        if let Some(result) =
                            self.drain_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                        continue;
                    }
                    return self
                        .predefined_response(
                            query,
                            *rcode,
                            answer,
                            ns,
                            extra,
                            &pending,
                            &alias_chain,
                        )
                        .await;
                }
            }
        }
    }

    /// dns/router.go exchangeLegacy + matchDNS: scan from
    /// the last rejected rule, accumulating route-options;
    /// address-limit rules are skipped for non-address
    /// queries and their exchange runs under
    /// addressLimitResponseCheck.
    pub async fn dns_exchange_legacy(
        self: &Arc<Self>,
        query: &Message,
        ctx: &QueryCtx<'_>,
        mut pending: OwnedQueryCtx,
        alias_chain: &[String],
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        let is_address_query = matches!(question.qtype, TYPE_A | TYPE_AAAA | TYPE_HTTPS);
        let metadata = DnsQueryMetadata::from_query(query);
        let rules = &self.options.dns.rules;
        let mut idx = 0;
        loop {
            if idx >= rules.len() {
                let tag = self.default_dns_server(ctx.skip_fakeip);
                return self.launch_exchange(query, tag, pending).await;
            }
            if self.dns_rule_disabled(idx) {
                idx += 1;
                continue;
            }
            let rule = &rules[idx];
            let with_limit = self.dns_rule_with_address_limit(rule);
            if with_limit && !is_address_query {
                idx += 1;
                continue;
            }
            let state = DnsWalkState {
                query: metadata,
                flow: ctx.flow.clone(),
                ..Default::default()
            };
            if !self.dns_rule_matches_mode(
                rule,
                question,
                ctx.inbound,
                &state,
                None,
                DnsMatchMode::LegacyPreMatch,
            ) {
                idx += 1;
                continue;
            }
            match rule.action() {
                DnsAction::RouteOptions { options } => {
                    pending = pending.with_options(options);
                    idx += 1;
                }
                DnsAction::Route {
                    server, options, ..
                } => {
                    if let Some(tag) = server {
                        if !self.dns_server_exists(tag) {
                            self.log_tagged(
                                common::LogLevel::Error,
                                "dns",
                                format!("transport not found: {tag}"),
                            );
                            idx += 1;
                            continue;
                        }
                        if ctx.skip_fakeip && self.is_fakeip_server(tag) {
                            idx += 1;
                            continue;
                        }
                    }
                    let mut sub = pending.with_options(options);
                    if with_limit {
                        let engine = self.clone();
                        let rule = rule.clone();
                        let question = question.clone();
                        let inbound = ctx.inbound.to_string();
                        let flow = ctx.flow.clone();
                        sub.response_checker = Some(Arc::new(move |response: &Message| {
                            let state = DnsWalkState {
                                query: metadata,
                                flow: flow.clone(),
                                ..Default::default()
                            };
                            engine.dns_rule_matches_mode(
                                &rule,
                                &question,
                                &inbound,
                                &state,
                                None,
                                DnsMatchMode::AddressLimit(response),
                            )
                        }));
                    }
                    let server_tag = server
                        .clone()
                        .or_else(|| self.default_dns_server(ctx.skip_fakeip));
                    let result = self.launch_exchange(query, server_tag, sub).await;
                    match result {
                        Err(error)
                            if with_limit
                                && matches!(
                                    error.to_string().as_str(),
                                    RESPONSE_REJECTED | RESPONSE_REJECTED_CACHED
                                ) =>
                        {
                            self.log_tagged_lazy(common::LogLevel::Debug, "dns", || {
                                format!("response rejected for {} via rule[{idx}]", question.name)
                            });
                            idx += 1;
                            continue;
                        }
                        other => return other,
                    }
                }
                DnsAction::Reject {
                    method,
                    no_drop,
                    rcode,
                } => {
                    return self.reject_response(query, idx, *method, *no_drop, *rcode);
                }
                DnsAction::Predefined {
                    rcode,
                    answer,
                    ns,
                    extra,
                } => {
                    return self
                        .predefined_response(
                            query,
                            *rcode,
                            answer,
                            ns,
                            extra,
                            &pending,
                            alias_chain,
                        )
                        .await;
                }
                // Evaluate/respond disable legacy mode, so
                // they cannot appear here.
                DnsAction::Evaluate { .. } | DnsAction::Respond => {
                    idx += 1;
                }
            }
        }
    }

    /// Launch one exchange as an owned future, applying the
    /// effective strategy (rule action, else global
    /// `dns.strategy`) to the raw query/response
    /// (dns/client.go beginExchange + applyResponseOptions).
    /// A `None` server is the no-servers local fallback.
    pub fn launch_exchange(
        self: &Arc<Self>,
        query: &Message,
        server: Option<String>,
        mut owned: OwnedQueryCtx,
    ) -> ExchangeFuture {
        let engine = self.clone();
        let query = query.clone();
        let strategy = owned
            .strategy
            .clone()
            .or_else(|| self.options.dns.strategy.clone());
        if let Some(slot) = &owned.used_strategy {
            *slot.lock().unwrap() = strategy.clone();
        }
        // Carry the effective strategy into exchange_via:
        // hint stripping happens there, before the response
        // is cached (dns/client.go finishExchange applies
        // response options before storeCache; a cache hit
        // is returned as stored, without re-applying).
        owned.strategy = strategy.clone();
        Box::pin(async move {
            let qtype = query.questions.first().map_or(0, |question| question.qtype);
            if strategy_rejects(strategy.as_deref(), qtype) {
                return Ok(fixed_response(&query, 0));
            }
            if server.is_none() {
                // Implicit local transport (box.go dns/local).
                owned.server_log_tag = Some("dns/local".to_string());
            }
            let ctx = owned.query_ctx();
            let mut response = match &server {
                Some(tag) => engine.exchange_via(&query, tag, &ctx).await?,
                None => {
                    engine
                        .exchange_local(&query, &[], None, false, &ctx)
                        .await?
                }
            };
            if server.is_none() {
                if let Some(checker) = &owned.response_checker {
                    if !matches!(response.rcode(), 0 | 3) || !checker(&response) {
                        return Err(msg(RESPONSE_REJECTED));
                    }
                }
            }
            engine.log_tagged_lazy(common::LogLevel::Debug, "dns", || {
                format!(
                    "exchange success for {} via server[{}] rcode={} answers={}",
                    query.questions.first().map_or("", |q| q.name.as_str()),
                    server.as_deref().unwrap_or("local"),
                    response.rcode(),
                    response.answers.len()
                )
            });
            if server.is_none() && qtype == TYPE_HTTPS {
                // No-servers local fallback bypasses
                // exchange_via (and its cache), so apply the
                // hint strip here.
                strip_https_hints(&mut response, strategy.as_deref());
            }
            Ok(response)
        })
    }

    /// Group member exchange; the owned ctx carries the
    /// group exchange's effective strategy (from_ctx), so
    /// member cache entries store the stripped form like
    /// the group entry does. A
    /// separate fn boundary also breaks the recursive
    /// future Send inference through transport_exchange.
    pub fn launch_member_exchange(
        self: &Arc<Self>,
        query: &Message,
        tag: String,
        mut owned: OwnedQueryCtx,
    ) -> ExchangeFuture {
        // The address-limit checker applies once at the
        // group transport (dns/client.go Exchange), not per
        // member; members race unchecked and the group
        // exchange_via checks the winning response.
        owned.response_checker = None;
        let engine = self.clone();
        let query = query.clone();
        Box::pin(async move {
            let ctx = owned.query_ctx();
            engine.exchange_via(&query, &tag, &ctx).await
        })
    }

    pub fn dns_server_exists(&self, tag: &str) -> bool {
        self.options
            .dns
            .servers
            .iter()
            .any(|server| server.tag == tag)
    }

    pub fn is_fakeip_server(&self, tag: &str) -> bool {
        self.options
            .dns
            .servers
            .iter()
            .any(|server| server.tag == tag && matches!(server.kind, DnsServerKind::FakeIp { .. }))
    }

    /// Sweep armed race rules whose bound responses all
    /// arrived, in arming order; a ready rule that matches
    /// commits immediately even if an earlier armed rule is
    /// still pending (dns/router.go sweepArmedDNSRules).
    /// Returns the committed result, if any.
    pub async fn sweep_armed(
        self: &Arc<Self>,
        query: &Message,
        state: &mut DnsWalkState,
        alias_chain: &[String],
    ) -> Option<Result<Message, CoreError>> {
        let question = &query.questions[0];
        let mut index = 0;
        while index < state.armed.len() {
            let armed = &state.armed[index];
            if !armed
                .binding_ids
                .iter()
                .all(|id| state.entries[*id].exchange.is_ready())
            {
                index += 1;
                continue;
            }
            let armed = state.armed.remove(index);
            let rule = &self.options.dns.rules[armed.index];
            if !self.dns_rule_matches(
                rule,
                question,
                &armed.options.inbound,
                state,
                Some(armed.anon_id),
            ) {
                continue;
            }
            match rule.action() {
                DnsAction::Respond => {
                    return Some(respond_response(state, rule, Some(armed.anon_id)));
                }
                DnsAction::Route {
                    server, options, ..
                } => {
                    if let Some(tag) = server {
                        if !self.dns_server_exists(tag) {
                            self.log_tagged(
                                common::LogLevel::Error,
                                "dns",
                                format!("transport not found: {tag}"),
                            );
                            continue;
                        }
                        if armed.options.skip_fakeip && self.is_fakeip_server(tag) {
                            continue;
                        }
                    }
                    let sub = armed.options.with_options(options);
                    let server_tag = server
                        .clone()
                        .or_else(|| self.default_dns_server(armed.options.skip_fakeip));
                    return Some(self.launch_exchange(query, server_tag, sub).await);
                }
                DnsAction::Reject {
                    method,
                    no_drop,
                    rcode,
                } => {
                    return Some(self.reject_response(
                        query,
                        armed.index,
                        *method,
                        *no_drop,
                        *rcode,
                    ));
                }
                DnsAction::Predefined {
                    rcode,
                    answer,
                    ns,
                    extra,
                } => {
                    return Some(
                        self.predefined_response(
                            query,
                            *rcode,
                            answer,
                            ns,
                            extra,
                            &armed.options,
                            alias_chain,
                        )
                        .await,
                    );
                }
                // Race requires a final action (validated);
                // anything else disarms without committing.
                _ => continue,
            }
        }
        None
    }

    /// dns/router.go settleDNSFutures: a failed evaluate is
    /// logged, not propagated; bound rules simply do not
    /// match its (missing) response.
    pub fn log_failed_entries(&self, query: &Message, state: &mut DnsWalkState) {
        for entry in &mut state.entries {
            if entry.error_logged {
                continue;
            }
            if let Some(Err(error)) = &entry.exchange.result {
                entry.error_logged = true;
                self.log_tagged(
                    common::LogLevel::Error,
                    "dns",
                    format!("exchange failed for {}: {error}", query.questions[0].name),
                );
            }
        }
    }

    /// Wait for armed race rules to resolve: sweep as bound
    /// responses arrive, return a committed result, or
    /// `None` once every armed rule missed.
    pub async fn drain_armed(
        self: &Arc<Self>,
        query: &Message,
        state: &mut DnsWalkState,
        alias_chain: &[String],
    ) -> Option<Result<Message, CoreError>> {
        loop {
            poll_exchanges_once(state.entries.iter_mut().map(|entry| &mut entry.exchange)).await;
            self.log_failed_entries(query, state);
            if let Some(result) = self.sweep_armed(query, state, alias_chain).await {
                return Some(result);
            }
            if state.armed.is_empty() {
                return None;
            }
            if state.entries.iter().all(|entry| entry.exchange.is_ready()) {
                // Armed rules bound to missing evaluates sweep
                // as ready above; never spin if state is
                // inconsistent.
                state.armed.clear();
                return None;
            }
            wait_any_exchange(state.entries.iter_mut().map(|entry| &mut entry.exchange)).await;
        }
    }

    /// Wait for the given bound entries, letting an armed
    /// race rule commit in the meantime. `Some` is that
    /// committed result; `None` means the bindings settled.
    pub async fn await_bindings_or_race(
        self: &Arc<Self>,
        query: &Message,
        state: &mut DnsWalkState,
        binding_ids: &[usize],
        alias_chain: &[String],
    ) -> Option<Result<Message, CoreError>> {
        loop {
            poll_exchanges_once(state.entries.iter_mut().map(|entry| &mut entry.exchange)).await;
            self.log_failed_entries(query, state);
            if !state.armed.is_empty() {
                if let Some(result) = self.sweep_armed(query, state, alias_chain).await {
                    return Some(result);
                }
            }
            if binding_ids
                .iter()
                .all(|id| state.entries[*id].exchange.is_ready())
            {
                return None;
            }
            wait_any_exchange(state.entries.iter_mut().map(|entry| &mut entry.exchange)).await;
        }
    }

    pub fn reject_response(
        &self,
        query: &Message,
        rule_index: usize,
        method: common::RejectMethod,
        no_drop: bool,
        rcode: Option<u16>,
    ) -> Result<Message, CoreError> {
        let method = self
            .ctx()
            .reject_effective_method("dns", rule_index, method, no_drop);
        if method == common::RejectMethod::Drop {
            return Err(CoreError::dns_no_reply("dns: query dropped by reject rule"));
        }
        // dns/router.go dnsRejectResponse: default reject
        // replies REFUSED (or the configured rcode); without
        // EDNS in the query an extended rcode (> 0xF)
        // downgrades to REFUSED, with EDNS it rides the OPT
        // extended-rcode byte (response_to).
        let mut rcode = rcode.or(self.options.dns.default_reject_rcode).unwrap_or(5);
        if query.edns.is_none() && rcode > 0x0f {
            rcode = 5;
        }
        if rcode == 5 {
            return Ok(router_response(query, 0x8005));
        }
        Ok(query.response_to(rcode))
    }
}
