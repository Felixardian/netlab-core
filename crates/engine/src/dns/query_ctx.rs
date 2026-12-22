// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Legacy address-limit response checker
/// (dns/router.go addressLimitResponseCheck): returns
/// false when the response is rejected for the matched
/// rule, continuing the legacy walk.
pub(crate) type ResponseChecker = Arc<dyn Fn(&Message) -> bool + Send + Sync>;

/// dns/client.go ErrResponseRejected /
/// ErrResponseRejectedCached, as exact error strings the
/// legacy walk matches on.
pub(crate) const RESPONSE_REJECTED: &str = "dns: response rejected";
pub(crate) const RESPONSE_REJECTED_CACHED: &str = "dns: response rejected (cached)";

pub struct QueryCtx<'a> {
    pub inbound: &'a str,
    /// Force a specific server tag (domain_resolver / route action).
    pub server: Option<&'a str>,
    pub disable_cache: bool,
    pub rewrite_ttl: Option<u32>,
    /// Skip fakeip servers (real resolution for direct dial).
    pub skip_fakeip: bool,
    pub client_subnet: Option<String>,
    pub remove_client_subnet: bool,
    pub disable_optimistic_cache: bool,
    pub timeout: Option<Duration>,
    /// Total exchange deadline (dial/TLS/read/group share it),
    /// set by exchange_via from `timeout`/dns timeout; nested
    /// exchanges inherit it instead of each getting a fresh
    /// per-stage timeout.
    pub deadline: Option<tokio::time::Instant>,
    /// Actual server tag the exchange reached, for failure
    /// logs (rule routing otherwise hides it behind a
    /// placeholder).
    pub used_server: Option<Arc<Mutex<Option<String>>>>,
    /// Lookup path (dns/router.go Lookup): no reverse-mapping
    /// recording, unlike Exchange.
    pub lookup: bool,
    /// Effective rule-action strategy the exchange ran with,
    /// reported back for Lookup family ordering (legacy mode
    /// client.Lookup sortAddresses).
    pub used_strategy: Option<Arc<Mutex<Option<String>>>>,
    /// Effective strategy for this exchange (rule action,
    /// else global `dns.strategy`), carried into
    /// exchange_via so HTTPS hints are stripped before the
    /// response enters the cache, mirroring
    /// dns/client.go finishExchange: applyResponseOptions
    /// runs before storeCache (and before the persistent
    /// dns_cache write), so a later unrestricted query
    /// hitting the same entry sees the stripped form,
    /// exactly like upstream.
    pub strategy: Option<String>,
    /// Legacy responseChecker for this exchange, if the
    /// matched rule has an address limit.
    pub response_checker: Option<ResponseChecker>,
    /// Per-instance logger tag of the DNS server this exchange
    /// reached (dns/<type>[<tag>], box.go), set by
    /// exchange_via_upstream; transport-owned log lines use
    /// it, router-owned lines keep "dns".
    pub server_log_tag: Option<String>,
}

impl<'a> QueryCtx<'a> {
    pub(crate) fn server_log_tag(&self) -> &str {
        self.server_log_tag.as_deref().unwrap_or("dns")
    }
    pub(crate) fn basic(inbound: &'a str) -> Self {
        Self {
            inbound,
            server: None,
            disable_cache: false,
            rewrite_ttl: None,
            skip_fakeip: false,
            client_subnet: None,
            remove_client_subnet: false,
            disable_optimistic_cache: false,
            timeout: None,
            deadline: None,
            used_server: None,
            lookup: false,
            used_strategy: None,
            strategy: None,
            response_checker: None,
            server_log_tag: None,
        }
    }
    pub(crate) fn with_deadline(&self, deadline: tokio::time::Instant) -> Self {
        Self {
            inbound: self.inbound,
            server: self.server,
            disable_cache: self.disable_cache,
            rewrite_ttl: self.rewrite_ttl,
            skip_fakeip: self.skip_fakeip,
            client_subnet: self.client_subnet.clone(),
            remove_client_subnet: self.remove_client_subnet,
            disable_optimistic_cache: self.disable_optimistic_cache,
            timeout: self.timeout,
            deadline: Some(deadline),
            used_server: self.used_server.clone(),
            lookup: self.lookup,
            used_strategy: self.used_strategy.clone(),
            strategy: self.strategy.clone(),
            response_checker: self.response_checker.clone(),
            server_log_tag: self.server_log_tag.clone(),
        }
    }
}

/// Owned form of `QueryCtx` plus the rule-action strategy,
/// for exchanges launched as concurrent futures (evaluate /
/// race / speculative / group members): each future owns its
/// context instead of borrowing the rule walk's stack frame.
/// The launching wrapper (`launch_exchange`) resolves the
/// effective strategy and passes it down through
/// `QueryCtx::strategy` so hint stripping happens inside
/// exchange_via, before caching.
#[derive(Clone)]
pub(crate) struct OwnedQueryCtx {
    pub(crate) inbound: String,
    pub(crate) server: Option<String>,
    pub(crate) disable_cache: bool,
    pub(crate) rewrite_ttl: Option<u32>,
    pub(crate) skip_fakeip: bool,
    pub(crate) client_subnet: Option<String>,
    pub(crate) remove_client_subnet: bool,
    pub(crate) disable_optimistic_cache: bool,
    pub(crate) timeout: Option<Duration>,
    pub(crate) deadline: Option<tokio::time::Instant>,
    pub(crate) used_server: Option<Arc<Mutex<Option<String>>>>,
    pub(crate) lookup: bool,
    pub(crate) used_strategy: Option<Arc<Mutex<Option<String>>>>,
    /// Rule-action strategy (AbstractDNSRouteActionOptions);
    /// `None` falls back to the global `dns.strategy`
    /// (dns/router.go finalizeExchangeOptions).
    pub(crate) strategy: Option<String>,
    pub(crate) response_checker: Option<ResponseChecker>,
    pub(crate) server_log_tag: Option<String>,
}

impl OwnedQueryCtx {
    pub(crate) fn from_ctx(ctx: &QueryCtx<'_>) -> Self {
        Self {
            inbound: ctx.inbound.to_string(),
            server: ctx.server.map(str::to_string),
            disable_cache: ctx.disable_cache,
            rewrite_ttl: ctx.rewrite_ttl,
            skip_fakeip: ctx.skip_fakeip,
            client_subnet: ctx.client_subnet.clone(),
            remove_client_subnet: ctx.remove_client_subnet,
            disable_optimistic_cache: ctx.disable_optimistic_cache,
            timeout: ctx.timeout,
            deadline: ctx.deadline,
            used_server: ctx.used_server.clone(),
            lookup: ctx.lookup,
            used_strategy: ctx.used_strategy.clone(),
            strategy: ctx.strategy.clone(),
            response_checker: ctx.response_checker.clone(),
            server_log_tag: ctx.server_log_tag.clone(),
        }
    }
    pub(crate) fn with_options(&self, options: &option::DnsActionOptions) -> Self {
        Self {
            inbound: self.inbound.clone(),
            server: self.server.clone(),
            disable_cache: self.disable_cache || options.disable_cache,
            rewrite_ttl: options.rewrite_ttl.or(self.rewrite_ttl),
            skip_fakeip: self.skip_fakeip,
            client_subnet: options
                .client_subnet
                .clone()
                .or_else(|| self.client_subnet.clone()),
            // dns/router.go applyDNSRouteOptions: setting a
            // client subnet clears remove_client_subnet and
            // vice versa; the later action wins.
            remove_client_subnet: if options.remove_client_subnet {
                true
            } else if options.client_subnet.is_some() {
                false
            } else {
                self.remove_client_subnet
            },
            disable_optimistic_cache: self.disable_optimistic_cache
                || options.disable_optimistic_cache,
            // An action timeout overrides only when > 0;
            // 0/negative keep the inherited (dns) timeout.
            timeout: options
                .timeout
                .as_deref()
                .and_then(parse_signed_timeout)
                .filter(|(negative, magnitude)| !negative && !magnitude.is_zero())
                .map(|(_, magnitude)| magnitude)
                .or(self.timeout),
            deadline: self.deadline,
            used_server: self.used_server.clone(),
            lookup: self.lookup,
            used_strategy: self.used_strategy.clone(),
            // Action strategy wins over the accumulated one;
            // as_is (None) leaves it unchanged, mirroring
            // matchDNS only assigning a non-AsIS strategy.
            strategy: options.strategy.clone().or_else(|| self.strategy.clone()),
            response_checker: self.response_checker.clone(),
            server_log_tag: self.server_log_tag.clone(),
        }
    }
    pub(crate) fn query_ctx(&self) -> QueryCtx<'_> {
        QueryCtx {
            inbound: &self.inbound,
            server: self.server.as_deref(),
            disable_cache: self.disable_cache,
            rewrite_ttl: self.rewrite_ttl,
            skip_fakeip: self.skip_fakeip,
            client_subnet: self.client_subnet.clone(),
            remove_client_subnet: self.remove_client_subnet,
            disable_optimistic_cache: self.disable_optimistic_cache,
            timeout: self.timeout,
            deadline: self.deadline,
            used_server: self.used_server.clone(),
            lookup: self.lookup,
            used_strategy: self.used_strategy.clone(),
            strategy: self.strategy.clone(),
            response_checker: self.response_checker.clone(),
            server_log_tag: self.server_log_tag.clone(),
        }
    }
}

/// dns/client.go beginExchange: ipv4_only rejects AAAA and
/// ipv6_only rejects A with an empty NOERROR response,
/// before cache or transport.
pub(crate) fn strategy_rejects(strategy: Option<&str>, qtype: u16) -> bool {
    matches!(
        (strategy, qtype),
        (Some("ipv4_only"), TYPE_AAAA) | (Some("ipv6_only"), TYPE_A)
    )
}

/// dns/client.go applyResponseOptions: for HTTPS answers,
/// ipv4_only strips ipv6hint (SvcParam 6) and ipv6_only
/// strips ipv4hint (SvcParam 4).
pub(crate) fn strip_https_hints(response: &mut Message, strategy: Option<&str>) {
    let strip_key: u16 = match strategy {
        Some("ipv4_only") => 6,
        Some("ipv6_only") => 4,
        _ => return,
    };
    for record in &mut response.answers {
        if record.rtype != TYPE_HTTPS || record.rdata.len() < 3 {
            continue;
        }
        let priority = u16::from_be_bytes([record.rdata[0], record.rdata[1]]);
        if priority == 0 {
            continue;
        }
        let Ok((_, mut pos)) = decode_name(&record.rdata, 2) else {
            continue;
        };
        let mut rebuilt = record.rdata[..pos].to_vec();
        let mut changed = false;
        while pos + 4 <= record.rdata.len() {
            let key = u16::from_be_bytes([record.rdata[pos], record.rdata[pos + 1]]);
            let len = u16::from_be_bytes([record.rdata[pos + 2], record.rdata[pos + 3]]) as usize;
            if pos + 4 + len > record.rdata.len() {
                // Malformed tail: keep the record untouched.
                rebuilt = record.rdata.clone();
                changed = false;
                break;
            }
            if key == strip_key {
                changed = true;
            } else {
                rebuilt.extend_from_slice(&record.rdata[pos..pos + 4 + len]);
            }
            pos += 4 + len;
        }
        if changed {
            record.rdata = rebuilt;
        }
    }
}

pub(crate) type ExchangeFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Message, CoreError>> + Send + 'static>,
>;

/// One launched exchange (evaluate / speculative terminal /
/// group member) polled in-task: exchange futures are not
/// `Send` (h3 client), so concurrency is cooperative polling
/// rather than spawning, exactly like the A/AAAA lookup race.
/// (completion instant, sequence) ordering key.
pub(crate) type CompletionKey = (Option<Instant>, u64);

pub(crate) struct PendingExchange {
    pub(crate) fut: Option<ExchangeFuture>,
    pub(crate) result: Option<Result<Message, String>>,
    /// When this exchange completed, for first-by-completion
    /// error selection (group all-fail). Cooperative polling
    /// observes completions in scan order, which is config
    /// order when several members finish between two scans;
    /// the wake timestamp below records when the future
    /// actually signalled readiness, so ordering survives
    /// executor delay between completion and scan.
    pub(crate) completed_at: Option<Instant>,
    /// Monotonic tiebreak for equal timestamps (synchronous
    /// completions in the same poll keep poll order).
    pub(crate) completed_seq: u64,
    last_wake: Arc<Mutex<Option<Instant>>>,
}

static EXCHANGE_COMPLETION_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_completion_seq() -> u64 {
    EXCHANGE_COMPLETION_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Waker wrapper recording the last readiness signal time
/// before forwarding to the parent waker.
struct WakeRecorder {
    parent: std::task::Waker,
    last_wake: Arc<Mutex<Option<Instant>>>,
}

impl std::task::Wake for WakeRecorder {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        *self.last_wake.lock().unwrap() = Some(Instant::now());
        self.parent.wake_by_ref();
    }
}

impl PendingExchange {
    pub(crate) fn launched(fut: ExchangeFuture) -> Self {
        Self {
            fut: Some(fut),
            result: None,
            completed_at: None,
            completed_seq: 0,
            last_wake: Arc::new(Mutex::new(None)),
        }
    }
    pub(crate) fn failed(error: String) -> Self {
        Self {
            fut: None,
            result: Some(Err(error)),
            completed_at: Some(Instant::now()),
            completed_seq: next_completion_seq(),
            last_wake: Arc::new(Mutex::new(None)),
        }
    }
    pub(crate) fn is_ready(&self) -> bool {
        self.result.is_some()
    }
    /// Ordering key for first-completed selection.
    pub(crate) fn completion_key(&self) -> CompletionKey {
        (self.completed_at, self.completed_seq)
    }
    pub(crate) fn poll_once(&mut self, cx: &mut std::task::Context<'_>) {
        if self.result.is_some() {
            return;
        }
        if let Some(fut) = &mut self.fut {
            let recorder = Arc::new(WakeRecorder {
                parent: cx.waker().clone(),
                last_wake: self.last_wake.clone(),
            });
            let waker = std::task::Waker::from(recorder);
            let mut cx = std::task::Context::from_waker(&waker);
            if let std::task::Poll::Ready(result) = fut.as_mut().poll(&mut cx) {
                self.completed_at =
                    Some(self.last_wake.lock().unwrap().unwrap_or_else(Instant::now));
                self.completed_seq = next_completion_seq();
                self.result = Some(result.map_err(|error| error.to_string()));
                self.fut = None;
            }
        }
    }
    pub(crate) fn response(&self) -> Option<&Message> {
        match &self.result {
            Some(Ok(response)) => Some(response),
            _ => None,
        }
    }
}

/// Poll every pending exchange once (settles synchronous
/// completions such as cache hits, mirroring the official
/// ExchangeAsync callback firing during launch).
pub(crate) async fn poll_exchanges_once<'a>(
    exchanges: impl IntoIterator<Item = &'a mut PendingExchange>,
) {
    let mut exchanges: Vec<&mut PendingExchange> = exchanges.into_iter().collect();
    std::future::poll_fn(|cx| {
        for exchange in exchanges.iter_mut() {
            exchange.poll_once(cx);
        }
        std::task::Poll::Ready(())
    })
    .await;
}

/// Wait until at least one pending exchange completes.
/// Returns immediately when none are pending.
pub(crate) async fn wait_any_exchange<'a>(
    exchanges: impl IntoIterator<Item = &'a mut PendingExchange>,
) {
    let mut exchanges: Vec<&mut PendingExchange> = exchanges.into_iter().collect();
    if exchanges.iter().all(|exchange| exchange.is_ready()) {
        return;
    }
    std::future::poll_fn(|cx| {
        let mut any_ready = false;
        for exchange in exchanges.iter_mut() {
            let was_ready = exchange.is_ready();
            exchange.poll_once(cx);
            any_ready |= !was_ready && exchange.is_ready();
        }
        if any_ready || exchanges.iter().all(|exchange| exchange.is_ready()) {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

/// One launched evaluate (or speculative terminal) exchange
/// in a rule walk.
pub(crate) struct EvalEntry {
    #[allow(dead_code)]
    pub(crate) tag: Option<String>,
    pub(crate) exchange: PendingExchange,
    pub(crate) error_logged: bool,
}

/// A race rule waiting for its bound responses
/// (dns/router.go dnsArmedRule): the options snapshot and
/// anonymous evaluate identity are captured at arm time.
pub(crate) struct ArmedDnsRule {
    pub(crate) index: usize,
    pub(crate) options: OwnedQueryCtx,
    pub(crate) anon_id: Option<usize>,
    pub(crate) binding_ids: Vec<usize>,
}

/// Rule-walk state (dns/router.go dnsRuleWalkState).
#[derive(Default)]
pub(crate) struct DnsWalkState {
    pub(crate) entries: Vec<EvalEntry>,
    pub(crate) anon_id: Option<usize>,
    pub(crate) named_ids: HashMap<String, usize>,
    pub(crate) armed: Vec<ArmedDnsRule>,
    /// Speculative terminal route already launched:
    /// (rule index, entry id).
    pub(crate) terminal: Option<(usize, usize)>,
}

impl DnsWalkState {
    pub(crate) fn binding_ids(&self, rule: &DnsRule) -> Vec<usize> {
        let mut ids = Vec::new();
        for tag in rule.match_response_tags() {
            if let Some(id) = self.named_ids.get(&tag) {
                if !ids.contains(id) {
                    ids.push(*id);
                }
            }
        }
        if rule.match_response_anonymous() {
            if let Some(id) = self.anon_id {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        ids
    }
    pub(crate) fn entry_response(&self, id: Option<usize>) -> Option<&Message> {
        id.and_then(|id| self.entries.get(id))
            .and_then(|entry| entry.exchange.response())
    }
}

/// `respond` result: the tagged evaluated response when the
/// rule binds a tag, else the anonymous one (captured at arm
/// time for race rules).
pub(crate) fn respond_response(
    state: &DnsWalkState,
    rule: &DnsRule,
    anon_override: Option<Option<usize>>,
) -> Result<Message, CoreError> {
    let response = match rule {
        DnsRule::Default { response, .. } if response.tag().is_some() => state
            .named_ids
            .get(response.tag().unwrap())
            .copied()
            .and_then(|id| state.entry_response(Some(id))),
        _ => state.entry_response(anon_override.unwrap_or(state.anon_id)),
    };
    response.cloned().ok_or_else(|| {
        msg("dns: respond action requires an evaluated response from a preceding evaluate action")
    })
}

/// Await a launched entry's result (speculative terminal).
pub(crate) async fn await_entry(
    state: &mut DnsWalkState,
    entry_id: usize,
) -> Result<Message, CoreError> {
    if let Some(result) = &state.entries[entry_id].exchange.result {
        return result.clone().map_err(msg);
    }
    let fut = state.entries[entry_id]
        .exchange
        .fut
        .take()
        .expect("pending entry has a future");
    let result = fut.await;
    state.entries[entry_id].exchange.result = Some(
        result
            .as_ref()
            .map(|resp| resp.clone())
            .map_err(|e| e.to_string()),
    );
    result
}

/// Rules that read the anonymous evaluated response without
/// an explicit `match_response` binding: `respond` (implicit
/// anonymous) and legacy address-filter conditions
/// (ip_cidr / ip_is_private / rule_set).
pub(crate) fn rule_needs_anonymous_wait(rule: &DnsRule) -> bool {
    if matches!(rule.action(), DnsAction::Respond) && rule.match_response_tags().is_empty() {
        return true;
    }
    fn legacy_address_fields(rule: &DnsRule) -> bool {
        match rule {
            DnsRule::Default {
                conditions,
                response,
                ..
            } => {
                !response.is_enabled()
                    && (!conditions.ip_cidr.is_empty()
                        || conditions.ip_is_private
                        || !conditions.rule_set.is_empty())
            }
            DnsRule::Logical { rules, .. } => rules.iter().any(legacy_address_fields),
        }
    }
    legacy_address_fields(rule)
}

/// dns/router.go findLastCNAMETarget: walk the CNAME chain
/// from the question name; empty when there is no chain, it
/// loops, or the final name already carries an address
/// record of the query type.
pub(crate) fn find_last_cname_target(name: &str, records: &[Record], qtype: u16) -> Option<String> {
    let canonical = |value: &str| value.trim_end_matches('.').to_ascii_lowercase();
    let mut current = canonical(name);
    let mut visited = HashSet::from([current.clone()]);
    loop {
        let mut found = false;
        for record in records {
            if record.rtype == TYPE_CNAME && canonical(&record.name) == current {
                let target = canonical(&record.cname_target()?);
                if !visited.insert(target.clone()) {
                    return None;
                }
                current = target;
                found = true;
                break;
            }
        }
        if !found {
            break;
        }
    }
    if current == canonical(name) {
        return None;
    }
    for record in records {
        if canonical(&record.name) != current {
            continue;
        }
        if (record.rtype == TYPE_A && qtype == TYPE_A)
            || (record.rtype == TYPE_AAAA && qtype == TYPE_AAAA)
        {
            return None;
        }
    }
    Some(current)
}
