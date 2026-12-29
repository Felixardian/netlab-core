// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;
pub use common::{
    OwnedQueryCtx, QueryCtx, ResponseChecker, RESPONSE_REJECTED, RESPONSE_REJECTED_CACHED,
};

/// dns/client.go beginExchange: ipv4_only rejects AAAA and
/// ipv6_only rejects A with an empty NOERROR response,
/// before cache or transport.
pub fn strategy_rejects(strategy: Option<&str>, qtype: u16) -> bool {
    matches!(
        (strategy, qtype),
        (Some("ipv4_only"), TYPE_AAAA) | (Some("ipv6_only"), TYPE_A)
    )
}

/// dns/client.go applyResponseOptions: for HTTPS answers,
/// ipv4_only strips ipv6hint (SvcParam 6) and ipv6_only
/// strips ipv4hint (SvcParam 4).
pub fn strip_https_hints(response: &mut Message, strategy: Option<&str>) {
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

pub type ExchangeFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Message, CoreError>> + Send + 'static>,
>;

/// One launched exchange (evaluate / speculative terminal /
/// group member) polled in-task: exchange futures are not
/// `Send` (h3 client), so concurrency is cooperative polling
/// rather than spawning, exactly like the A/AAAA lookup race.
/// (completion instant, sequence) ordering key.
pub type CompletionKey = (Option<Instant>, u64);

pub struct PendingExchange {
    pub fut: Option<ExchangeFuture>,
    pub result: Option<Result<Message, String>>,
    /// When this exchange completed, for first-by-completion
    /// error selection (group all-fail). Cooperative polling
    /// observes completions in scan order, which is config
    /// order when several members finish between two scans;
    /// the wake timestamp below records when the future
    /// actually signalled readiness, so ordering survives
    /// executor delay between completion and scan.
    pub completed_at: Option<Instant>,
    /// Monotonic tiebreak for equal timestamps (synchronous
    /// completions in the same poll keep poll order).
    pub completed_seq: u64,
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
    pub fn launched(fut: ExchangeFuture) -> Self {
        Self {
            fut: Some(fut),
            result: None,
            completed_at: None,
            completed_seq: 0,
            last_wake: Arc::new(Mutex::new(None)),
        }
    }
    pub fn failed(error: String) -> Self {
        Self {
            fut: None,
            result: Some(Err(error)),
            completed_at: Some(Instant::now()),
            completed_seq: next_completion_seq(),
            last_wake: Arc::new(Mutex::new(None)),
        }
    }
    pub fn is_ready(&self) -> bool {
        self.result.is_some()
    }
    /// Ordering key for first-completed selection.
    pub fn completion_key(&self) -> CompletionKey {
        (self.completed_at, self.completed_seq)
    }
    pub fn poll_once(&mut self, cx: &mut std::task::Context<'_>) {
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
    pub fn response(&self) -> Option<&Message> {
        match &self.result {
            Some(Ok(response)) => Some(response),
            _ => None,
        }
    }
}

/// Poll every pending exchange once (settles synchronous
/// completions such as cache hits, mirroring the official
/// ExchangeAsync callback firing during launch).
pub async fn poll_exchanges_once<'a>(exchanges: impl IntoIterator<Item = &'a mut PendingExchange>) {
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
pub async fn wait_any_exchange<'a>(exchanges: impl IntoIterator<Item = &'a mut PendingExchange>) {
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
pub struct EvalEntry {
    #[allow(dead_code)]
    pub tag: Option<String>,
    pub exchange: PendingExchange,
    pub error_logged: bool,
}

/// A race rule waiting for its bound responses
/// (dns/router.go dnsArmedRule): the options snapshot and
/// anonymous evaluate identity are captured at arm time.
pub struct ArmedDnsRule {
    pub index: usize,
    pub options: OwnedQueryCtx,
    pub anon_id: Option<usize>,
    pub binding_ids: Vec<usize>,
}

/// dns/router.go prepareExchange takes the DO bit and ECS from
/// the incoming query. Internal lookups have neither.
#[derive(Clone, Copy, Default)]
pub struct DnsQueryMetadata {
    pub dnssec: bool,
    pub subnet: Option<common::rule_options::QuerySubnet>,
}

impl DnsQueryMetadata {
    pub fn from_query(query: &Message) -> Self {
        Self {
            dnssec: query
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags & 0x8000 != 0),
            subnet: client_subnet_from_message(query)
                .as_deref()
                .and_then(common::rule_options::QuerySubnet::parse),
        }
    }
}

/// Rule-walk state (dns/router.go dnsRuleWalkState).
#[derive(Default)]
pub struct DnsWalkState {
    pub query: DnsQueryMetadata,
    pub flow: Option<Arc<Target>>,
    pub entries: Vec<EvalEntry>,
    pub anon_id: Option<usize>,
    pub named_ids: HashMap<String, usize>,
    pub armed: Vec<ArmedDnsRule>,
    /// Speculative terminal route already launched:
    /// (rule index, entry id).
    pub terminal: Option<(usize, usize)>,
}

impl DnsWalkState {
    pub fn binding_ids(&self, rule: &DnsRule) -> Vec<usize> {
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
    pub fn entry_response(&self, id: Option<usize>) -> Option<&Message> {
        id.and_then(|id| self.entries.get(id))
            .and_then(|entry| entry.exchange.response())
    }
}

/// `respond` result: the tagged evaluated response when the
/// rule binds a tag, else the anonymous one (captured at arm
/// time for race rules).
pub fn respond_response(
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
pub async fn await_entry(state: &mut DnsWalkState, entry_id: usize) -> Result<Message, CoreError> {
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
pub fn rule_needs_anonymous_wait(rule: &DnsRule) -> bool {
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
pub fn find_last_cname_target(name: &str, records: &[Record], qtype: u16) -> Option<String> {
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
