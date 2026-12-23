// Hub: the session/message layer every host talks to.
//
// Organization mirrors the Concord ffi crate's split
// (abi/callback/dart/hub) and its session semantics — a host
// opens a session, sends one JSON message per call, and gets
// responses and events back through a receiver — reimplemented
// for this kernel's surface: the method set is the former
// `sbffi_*` functions (see hub_methods.rs), dispatch is
// synchronous on a per-request thread because the underlying
// operations block (start/stop/urltest/refresh), and reverse
// platform calls (protect/openTun/local DNS) stay C callbacks
// registered once via `sbffi_hub_set_platform_host`, exactly
// like Concord keeps its platform host outside the hub.
//
// Wire format (JSON-RPC 2.0 shaped):
//   request:      {"jsonrpc":"2.0","id":<any>,"method":"service.status","params":{...}}
//   response:     {"jsonrpc":"2.0","id":<same>,"result":<any>}
//   error:        {"jsonrpc":"2.0","id":<same|null>,"error":{"code":<int>,"message":...,"data":{"kind":...,"legacy_code":...}}}
//   notification: {"jsonrpc":"2.0","method":"events.log","params":{...}}   (no id)
// A request without an id is a notification: it runs, no
// response is sent. `$/cancel` with params {"id":<id>} marks
// an in-flight request cancelled; the blocking operation
// itself cannot be interrupted, but its response is dropped.

#[allow(unused_imports)]
use super::*;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, OnceLock};

/// Largest single message a host may send (configs included).
pub(crate) const MAX_MESSAGE: usize = 64 * 1024 * 1024;
/// Most requests one session may have in flight at once;
/// further requests are answered `unavailable` immediately.
pub(crate) const MAX_INFLIGHT: usize = 64;
/// Most sessions one process may hold at once; each owns a
/// delivery thread, so an unbounded open loop is an
/// unbounded thread loop. Further opens return 0 (the
/// receiver is dropped, running its release callback).
pub(crate) const MAX_SESSIONS: usize = 64;
/// Most dispatch threads across all sessions. Per session
/// the bound is MAX_INFLIGHT (notifications included: they
/// used to bypass the in-flight map entirely and spawn a
/// thread per message without limit, E9).
pub(crate) const MAX_DISPATCH_THREADS: usize = 256;
/// Most of one session's dispatch slots notifications (no
/// id) may occupy, so a notification flood cannot starve
/// requests on the same session. Excess notifications are
/// dropped; excess requests are answered `unavailable`.
pub(crate) const MAX_NOTIFICATION_DISPATCH: usize = 16;
/// Most requests in one JSON-RPC batch message; a batch
/// runs sequentially on one dispatch thread.
pub(crate) const MAX_BATCH: usize = 64;
/// Most outgoing messages queued for one session's receiver.
/// Events past the bound are dropped; a response past the
/// bound ends the session (the host is not consuming), so a
/// slow receiver can neither block the engine nor grow
/// memory without limit.
pub(crate) const MAX_OUTBOX_MESSAGES: usize = 1024;
/// Most outgoing bytes queued for one session's receiver.
pub(crate) const MAX_OUTBOX_BYTES: usize = 64 * 1024 * 1024;

/// Event topics a session can subscribe to with `events.watch`.
pub(crate) const EVENT_TOPICS: &[&str] = &[
    "log",
    "clash_mode",
    "select",
    "status",
    "script_notification",
];

/// Where one session's outgoing messages go. Returning `false`
/// says the host is gone: the session ends and its
/// subscriptions are dropped.
///
/// Delivery contract (binding): `deliver` runs serially on
/// the session's own delivery thread, in enqueue order, with
/// no kernel lock held. It may reenter the hub
/// (`sbffi_hub_send` / `sbffi_hub_close` on any session,
/// including its own): such calls only enqueue and return.
/// It must not block waiting for another message on its own
/// session — that message is queued behind this delivery.
/// Blocking in `deliver` delays only this session's queue;
/// senders, the engine, and other sessions never wait on it.
pub trait Receiver: Send + 'static {
    fn deliver(&mut self, message: Vec<u8>) -> bool;
}

/// A dispatch failure. `kind` is the stable machine-readable
/// class; `legacy_code` is the `SBFFI_*` code the deprecated
/// C shim returns for the same failure.
#[derive(Debug)]
pub(crate) struct HubError {
    pub(crate) kind: &'static str,
    pub(crate) message: String,
    pub(crate) legacy_code: i32,
}

impl HubError {
    pub(crate) fn new(kind: &'static str, message: impl Into<String>, legacy_code: i32) -> Self {
        HubError {
            kind,
            message: message.into(),
            legacy_code,
        }
    }

    pub(crate) fn invalid_params(message: impl Into<String>) -> Self {
        Self::new("invalid_params", message, SBFFI_INVALID)
    }

    pub(crate) fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new("invalid_argument", message, SBFFI_INVALID)
    }

    /// A panic caught at the dispatch boundary. The request
    /// still gets exactly one response (this error) and its
    /// in-flight slot is released; the session goes on.
    pub(crate) fn internal_panic(method: &str, payload: &(dyn std::any::Any + Send)) -> Self {
        Self::new(
            "internal",
            format!(
                "internal panic in dispatch of {method}: {}",
                crate::panic_message(payload)
            ),
            SBFFI_ERROR,
        )
    }

    /// JSON-RPC code by kind (E15): the standard codes for
    /// parse/invalid-request/method-not-found/invalid-params
    /// (`invalid_argument` is a params-class failure: null
    /// or unknown handle, unknown enum value) and internal
    /// error; server-error range for the hub-specific
    /// unavailable/payload/cancelled kinds. `legacy_code`
    /// stays the shim's SBFFI_* code for the same failure.
    fn rpc_code(&self) -> i64 {
        match self.kind {
            "parse_error" => -32700,
            "invalid_request" => -32600,
            "method_not_found" => -32601,
            "invalid_params" | "invalid_argument" => -32602,
            "unavailable" => -32000,
            "payload_too_large" => -32001,
            "cancelled" => -32002,
            _ => -32603,
        }
    }

    fn to_value(&self) -> Value {
        json!({
            "code": self.rpc_code(),
            "message": self.message,
            "data": {"kind": self.kind, "legacy_code": self.legacy_code},
        })
    }
}

pub(crate) type HubResult = Result<Value, HubError>;

/// Non-JSON call context: the session a message arrived on
/// (None for the deprecated C shim calling dispatch directly)
/// plus the raw pointers only the shim can supply (service /
/// task handles it was handed as C pointers, the per-create
/// platform callbacks struct and the script notification
/// handler function pointer). Hub hosts pass
/// handle ids in params and register the platform host once.
#[derive(Default)]
pub(crate) struct CallCtx {
    pub(crate) session: Option<Arc<Session>>,
    pub(crate) raw_service: usize,
    pub(crate) raw_task: usize,
    pub(crate) platform_callbacks: Option<SbPlatformCallbacks>,
    pub(crate) script_handler: Option<(Option<SbScriptNotificationFn>, usize)>,
}

/// One session's outgoing queue. The session's delivery
/// thread is the sole owner of the receiver and the only
/// thread that calls it; everyone else only enqueues here,
/// so no lock is ever held across a host callback and a
/// slow receiver blocks only its own queue.
struct Outbox {
    state: Mutex<OutboxState>,
    ready: Condvar,
}

struct OutboxState {
    queue: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    closed: bool,
}

impl Outbox {
    fn new() -> Arc<Outbox> {
        Arc::new(Outbox {
            state: Mutex::new(OutboxState {
                queue: VecDeque::new(),
                queued_bytes: 0,
                closed: false,
            }),
            ready: Condvar::new(),
        })
    }

    fn is_closed(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    /// Enqueue a response/control message. `false` = the
    /// session is closed, or the queue is full and the
    /// session has been ended rather than dropping a
    /// response silently or blocking the sender.
    fn enqueue(&self, message: Vec<u8>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return false;
        }
        if state.queue.len() >= MAX_OUTBOX_MESSAGES
            || state.queued_bytes + message.len() > MAX_OUTBOX_BYTES
        {
            state.closed = true;
            state.queue.clear();
            state.queued_bytes = 0;
            self.ready.notify_all();
            return false;
        }
        state.queued_bytes += message.len();
        state.queue.push_back(message);
        self.ready.notify_one();
        true
    }

    /// Enqueue an event notification. Events are lossy under
    /// backpressure: past the bound the event is dropped and
    /// the session stays alive. `false` only when closed.
    fn enqueue_event(&self, message: Vec<u8>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return false;
        }
        if state.queue.len() < MAX_OUTBOX_MESSAGES
            && state.queued_bytes + message.len() <= MAX_OUTBOX_BYTES
        {
            state.queued_bytes += message.len();
            state.queue.push_back(message);
            self.ready.notify_one();
        }
        true
    }

    /// End the session: queued messages are discarded, the
    /// delivery thread exits after any delivery already in
    /// progress, and the receiver (with its release callback)
    /// is dropped on that thread.
    fn shutdown(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.queue.clear();
        state.queued_bytes = 0;
        self.ready.notify_all();
    }

    /// Next message for the delivery thread, or `None` once
    /// the session is closed and the queue discarded.
    fn next(&self) -> Option<Vec<u8>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if state.closed {
                return None;
            }
            if let Some(message) = state.queue.pop_front() {
                state.queued_bytes -= message.len();
                return Some(message);
            }
            state = self.ready.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

pub(crate) struct Session {
    id: u64,
    outbox: Arc<Outbox>,
    topics: Mutex<HashSet<String>>,
    inflight: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// Dispatch threads currently running for this session
    /// (total, of which notifications). Reserved in
    /// `Hub::send` before spawning, so the thread count is
    /// bounded before the fact, not checked after spawn.
    dispatch: Mutex<(usize, usize)>,
    /// Status ticker generation: starting a ticker bumps
    /// it (replacing any previous ticker, E10), unwatched
    /// status bumps it again so the sleeping ticker exits
    /// without delivering.
    ticker_generation: AtomicU64,
    /// Optional service filter for event delivery (E11):
    /// when set, only events naming this service handle
    /// are delivered to the session. None = all services
    /// (the historical broadcast).
    service_filter: Mutex<Option<u64>>,
}

/// RAII dispatch slot: one per running dispatch thread.
struct DispatchPermit {
    session: Arc<Session>,
    notification: bool,
}

impl Drop for DispatchPermit {
    fn drop(&mut self) {
        let mut dispatch = self
            .session
            .dispatch
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        dispatch.0 -= 1;
        if self.notification {
            dispatch.1 -= 1;
        }
        drop(dispatch);
        DISPATCH_THREADS.fetch_sub(1, Ordering::SeqCst);
    }
}

static DISPATCH_THREADS: AtomicUsize = AtomicUsize::new(0);

use std::sync::atomic::AtomicUsize;

impl Session {
    /// Create a session and start its delivery thread, which
    /// takes sole ownership of `receiver`. `None` when the
    /// thread cannot be spawned (the receiver is dropped,
    /// running its release callback).
    fn start(id: u64, mut receiver: Box<dyn Receiver>) -> Option<Arc<Session>> {
        let outbox = Outbox::new();
        let session = Arc::new(Session {
            id,
            outbox: outbox.clone(),
            topics: Mutex::new(HashSet::new()),
            inflight: Mutex::new(HashMap::new()),
            dispatch: Mutex::new((0, 0)),
            ticker_generation: AtomicU64::new(0),
            service_filter: Mutex::new(None),
        });
        let spawned = std::thread::Builder::new()
            .name(format!("sbffi-hub-deliver-{id}"))
            .spawn(move || loop {
                let Some(message) = outbox.next() else {
                    return;
                };
                // No lock is held here: the receiver may
                // reenter the hub, and however long it blocks,
                // only this session's queue waits. A panicking
                // receiver ends the session like a `false`
                // return instead of leaving a zombie queue.
                let delivered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    receiver.deliver(message)
                }));
                if !matches!(delivered, Ok(true)) {
                    outbox.shutdown();
                    hub().close(id);
                    return;
                }
            });
        match spawned {
            Ok(_) => Some(session),
            Err(_) => None,
        }
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.outbox.is_closed()
    }

    /// Queue one response/control message for delivery;
    /// never blocks on the receiver. `false` when the
    /// session is closed or its queue overflowed (which
    /// ends the session).
    pub(crate) fn deliver(&self, message: Vec<u8>) -> bool {
        self.outbox.enqueue(message)
    }

    /// Queue one event notification; dropped under
    /// backpressure instead of blocking or ending the
    /// session. `false` only when the session is closed.
    pub(crate) fn deliver_event(&self, message: Vec<u8>) -> bool {
        self.outbox.enqueue_event(message)
    }

    fn shutdown(&self) {
        self.stop_ticker();
        self.outbox.shutdown();
    }

    /// Reserve one dispatch slot (per-session and global
    /// bounds). `None` = at a bound; the caller answers
    /// `unavailable` (request) or drops (notification)
    /// instead of spawning another thread.
    fn try_acquire_dispatch(self: &Arc<Self>, notification: bool) -> Option<DispatchPermit> {
        {
            let mut dispatch = self.dispatch.lock().unwrap_or_else(|e| e.into_inner());
            if dispatch.0 >= MAX_INFLIGHT
                || (notification && dispatch.1 >= MAX_NOTIFICATION_DISPATCH)
            {
                return None;
            }
            dispatch.0 += 1;
            if notification {
                dispatch.1 += 1;
            }
        }
        if DISPATCH_THREADS.fetch_add(1, Ordering::SeqCst) >= MAX_DISPATCH_THREADS {
            DISPATCH_THREADS.fetch_sub(1, Ordering::SeqCst);
            let mut dispatch = self.dispatch.lock().unwrap_or_else(|e| e.into_inner());
            dispatch.0 -= 1;
            if notification {
                dispatch.1 -= 1;
            }
            return None;
        }
        Some(DispatchPermit {
            session: self.clone(),
            notification,
        })
    }

    /// Claim the next status-ticker generation, retiring
    /// any ticker still running for this session.
    pub(crate) fn next_ticker_generation(&self) -> u64 {
        self.ticker_generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub(crate) fn ticker_is_current(&self, generation: u64) -> bool {
        self.ticker_generation.load(Ordering::SeqCst) == generation
    }

    /// Retire the current status ticker, if any.
    pub(crate) fn stop_ticker(&self) {
        self.ticker_generation.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn topics(&self) -> Vec<String> {
        let mut topics: Vec<String> = self
            .topics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect();
        topics.sort();
        topics
    }

    pub(crate) fn set_topics(&self, add: &[String], remove: &[String]) {
        let mut topics = self.topics.lock().unwrap_or_else(|e| e.into_inner());
        for topic in add {
            topics.insert(topic.clone());
        }
        for topic in remove {
            topics.remove(topic);
        }
    }

    pub(crate) fn wants(&self, topic: &str) -> bool {
        let topics = self.topics.lock().unwrap_or_else(|e| e.into_inner());
        topics.contains(topic) || topics.contains("*")
    }

    pub(crate) fn set_service_filter(&self, filter: Option<u64>) {
        *self
            .service_filter
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = filter;
    }

    pub(crate) fn service_filter(&self) -> Option<u64> {
        *self
            .service_filter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Topic subscription plus service filter (E11): a
    /// filtered session only receives events naming its
    /// service; events naming no service go only to
    /// unfiltered sessions.
    pub(crate) fn wants_event(&self, topic: &str, service: Option<u64>) -> bool {
        if !self.wants(topic) {
            return false;
        }
        match self.service_filter() {
            None => true,
            Some(filter) => service == Some(filter),
        }
    }
}

/// The sessions of this process. One hub per process, like
/// the one-service-per-process shape libbox registers.
pub struct Hub {
    sessions: Mutex<HashMap<u64, Arc<Session>>>,
    next: AtomicU64,
}

static HUB: OnceLock<Hub> = OnceLock::new();

pub fn hub() -> &'static Hub {
    HUB.get_or_init(|| Hub {
        sessions: Mutex::new(HashMap::new()),
        next: AtomicU64::new(0),
    })
}

impl Hub {
    /// Open a session delivering to `receiver` on its own
    /// delivery thread. The id is never 0; 0 means the
    /// delivery thread could not be spawned and the
    /// receiver was dropped (release ran).
    pub fn open(&self, receiver: Box<dyn Receiver>) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let Some(session) = Session::start(id, receiver) else {
            return 0;
        };
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if sessions.len() >= MAX_SESSIONS {
            // At the bound: end the just-started session
            // (receiver dropped, release runs) rather than
            // growing delivery threads without limit.
            drop(sessions);
            session.shutdown();
            return 0;
        }
        sessions.insert(id, session);
        id
    }

    pub(crate) fn session(&self, id: u64) -> Option<Arc<Session>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
    }

    /// Queue one message on a session. Returns `false` when
    /// the session does not exist or has already shut down
    /// (receiver gone / outbox overflow): accepting the
    /// message then would run dispatch and drop the
    /// response, leaving the host waiter hanging with no
    /// signal to reopen (E8). Dispatch runs on its own
    /// thread per request so a blocking method (urltest,
    /// start) never stalls other requests or event delivery
    /// on the same session; the response is delivered through
    /// the receiver when it completes.
    pub fn send(&self, session_id: u64, message: &[u8]) -> bool {
        let Some(session) = self.session(session_id) else {
            return false;
        };
        if session.is_closed() {
            self.close(session_id);
            return false;
        }
        if message.len() > MAX_MESSAGE {
            let error = HubError::new(
                "payload_too_large",
                format!(
                    "message of {} bytes exceeds the {MAX_MESSAGE}-byte limit",
                    message.len()
                ),
                SBFFI_INVALID,
            );
            respond_error(&session, &Value::Null, &error);
            return true;
        }
        let notification = !message_has_top_level_id(message);
        let Some(permit) = session.try_acquire_dispatch(notification) else {
            // At a dispatch bound: never spawn. A request is
            // answered `unavailable` under its own id; a
            // notification is dropped (lossy under overload,
            // like events past the outbox bound).
            if !notification {
                let id = serde_json::from_slice::<Value>(message)
                    .ok()
                    .and_then(|value| value.get("id").cloned())
                    .unwrap_or(Value::Null);
                respond_error(
                    &session,
                    &id,
                    &HubError::new(
                        "unavailable",
                        "dispatch thread bound reached; retry later",
                        SBFFI_ERROR,
                    ),
                );
            }
            return true;
        };
        let message = message.to_vec();
        let spawned = std::thread::Builder::new()
            .name(format!("sbffi-hub-dispatch-{}", session.id))
            .spawn(move || {
                let _permit = permit;
                handle_message(&session, &message);
            });
        if spawned.is_err() {
            // Thread creation itself failed (resource
            // exhaustion): the permit already dropped with
            // the closure. Refuse the message so the host
            // sees the failure instead of waiting forever
            // for a response that will never come.
            return false;
        }
        true
    }

    /// End a session: subscriptions drop, queued and
    /// in-flight responses are discarded. Never blocks on
    /// the receiver; a delivery already in progress finishes
    /// first, then the receiver is dropped (release runs) on
    /// the delivery thread. Closing twice is harmless, and
    /// closing from inside the receiver is safe.
    pub fn close(&self, session_id: u64) {
        if let Some(session) = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            session.shutdown();
        }
    }

    fn snapshot_sessions(&self) -> Vec<Arc<Session>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }
}

/// Whether a JSON message object carries a top-level `id`
/// key (request) or not (notification), without parsing the
/// whole message on the caller's thread. Only the bound
/// classification in `Hub::send` uses this; dispatch parses
/// the message properly. Malformed input reports `true`
/// (request) so it still gets its parse-error response
/// subject to the total bound.
fn message_has_top_level_id(bytes: &[u8]) -> bool {
    fn skip_ws(bytes: &[u8], mut at: usize) -> usize {
        while at < bytes.len() && matches!(bytes[at], b' ' | b'\t' | b'\n' | b'\r') {
            at += 1;
        }
        at
    }
    fn skip_string(bytes: &[u8], mut at: usize) -> Option<usize> {
        // bytes[at] == '"'
        at += 1;
        while at < bytes.len() {
            match bytes[at] {
                b'\\' => at += 2,
                b'"' => return Some(at + 1),
                _ => at += 1,
            }
        }
        None
    }
    fn skip_value(bytes: &[u8], at: usize) -> Option<usize> {
        let at = skip_ws(bytes, at);
        match *bytes.get(at)? {
            b'"' => skip_string(bytes, at),
            b'{' | b'[' => {
                let mut depth = 0usize;
                let mut at = at;
                while at < bytes.len() {
                    match bytes[at] {
                        b'"' => at = skip_string(bytes, at)?,
                        b'{' | b'[' => {
                            depth += 1;
                            at += 1;
                        }
                        b'}' | b']' => {
                            depth -= 1;
                            at += 1;
                            if depth == 0 {
                                return Some(at);
                            }
                        }
                        _ => at += 1,
                    }
                }
                None
            }
            _ => {
                let mut at = at;
                while at < bytes.len() && !matches!(bytes[at], b',' | b'}' | b']') {
                    at += 1;
                }
                Some(at)
            }
        }
    }
    let mut at = skip_ws(bytes, 0);
    if bytes.get(at) != Some(&b'{') {
        return true;
    }
    at += 1;
    loop {
        at = skip_ws(bytes, at);
        match bytes.get(at) {
            Some(b'}') => return false,
            Some(b'"') => {}
            _ => return true,
        }
        let key_start = at;
        let Some(key_end) = skip_string(bytes, at) else {
            return true;
        };
        // Decode the key only if it could be "id" (plain or
        // \u-escaped); other keys are skipped by length.
        let raw = &bytes[key_start + 1..key_end - 1];
        if raw == b"id" {
            return true;
        }
        if raw.contains(&b'\\') {
            if let Ok(key) = serde_json::from_slice::<String>(&bytes[key_start..key_end]) {
                if key == "id" {
                    return true;
                }
            }
        }
        at = skip_ws(bytes, key_end);
        if bytes.get(at) != Some(&b':') {
            return true;
        }
        let Some(next) = skip_value(bytes, at + 1) else {
            return true;
        };
        at = skip_ws(bytes, next);
        match bytes.get(at) {
            Some(b',') => at += 1,
            Some(b'}') => return false,
            _ => return true,
        }
    }
}

fn id_key(id: &Value) -> String {
    // String ids compare by value, numeric ids as written
    // (7 and 7.0 are two ids), matching Concord's session.
    match id {
        Value::String(text) => format!("s:{text}"),
        other => format!("v:{other}"),
    }
}

fn respond_error(session: &Session, id: &Value, error: &HubError) {
    let message = json!({"jsonrpc": "2.0", "id": id, "error": error.to_value()});
    if !session.deliver(message.to_string().into_bytes()) {
        hub().close(session.id);
    }
}

/// Emit an event notification to every subscribed session.
/// Enqueue-only: a log sink calling this on an engine
/// worker never blocks on a host receiver, however slow;
/// events past a session's queue bound are dropped.
pub(crate) fn emit_event(topic: &str, params: Value) {
    let message = json!({
        "jsonrpc": "2.0",
        "method": format!("events.{topic}"),
        "params": params,
    })
    .to_string()
    .into_bytes();
    let service = params.get("service").and_then(Value::as_u64);
    for session in hub().snapshot_sessions() {
        if session.wants_event(topic, service) && !session.deliver_event(message.clone()) {
            hub().close(session.id);
        }
    }
}

fn handle_message(session: &Arc<Session>, bytes: &[u8]) {
    handle_message_with(session, bytes, crate::hub_methods::dispatch);
}

fn handle_message_with(
    session: &Arc<Session>,
    bytes: &[u8],
    dispatch: impl Fn(&str, &Value, &CallCtx) -> HubResult,
) {
    let parsed: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(error) => {
            respond_error(
                session,
                &Value::Null,
                &HubError::new(
                    "parse_error",
                    format!("message is not valid JSON: {error}"),
                    SBFFI_INVALID,
                ),
            );
            return;
        }
    };
    // JSON-RPC batch (E16): an array of request objects,
    // answered by one array message holding the responses
    // of the non-notification entries, in order. An empty
    // or oversized batch is one invalid_request response.
    if let Some(batch) = parsed.as_array() {
        if batch.is_empty() || batch.len() > MAX_BATCH {
            respond_error(
                session,
                &Value::Null,
                &HubError::new(
                    "invalid_request",
                    format!("batch must hold 1..={MAX_BATCH} requests"),
                    SBFFI_INVALID,
                ),
            );
            return;
        }
        let mut responses = Vec::new();
        for entry in batch {
            handle_one(session, entry, &dispatch, &mut responses);
        }
        if !responses.is_empty()
            && !session.deliver(Value::Array(responses).to_string().into_bytes())
        {
            hub().close(session.id);
        }
        return;
    }
    let mut responses = Vec::new();
    handle_one(session, &parsed, &dispatch, &mut responses);
    for response in responses {
        if !session.deliver(response.to_string().into_bytes()) {
            hub().close(session.id);
            return;
        }
    }
}

fn error_response(id: &Value, error: &HubError) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": error.to_value()})
}

fn invalid_request(message: impl Into<String>) -> HubError {
    HubError::new("invalid_request", message, SBFFI_INVALID)
}

/// A JSON-RPC id: string, integer, or null. Booleans,
/// objects, arrays and fractional numbers are invalid.
fn valid_id(id: &Value) -> bool {
    match id {
        Value::Null | Value::String(_) => true,
        Value::Number(number) => number.is_i64() || number.is_u64(),
        _ => false,
    }
}

/// Handle one request object, pushing its response (if
/// any) onto `responses`. Protocol surface (E16):
/// `jsonrpc` must be exactly "2.0", only
/// jsonrpc/id/method/params keys, id string/integer/null,
/// method a non-empty string (`rpc.*` is reserved and
/// method_not_found), params an object or null (named
/// parameters only). A notification (no id) runs and
/// never responds, including on error. `$/cancel` with an
/// id responds `{"cancelled": bool}`.
fn handle_one(
    session: &Arc<Session>,
    parsed: &Value,
    dispatch: &impl Fn(&str, &Value, &CallCtx) -> HubResult,
    responses: &mut Vec<Value>,
) {
    let Some(object) = parsed.as_object() else {
        responses.push(error_response(
            &Value::Null,
            &invalid_request("message must be a JSON object"),
        ));
        return;
    };
    let raw_id = object.get("id").cloned();
    let id = match &raw_id {
        Some(id) if valid_id(id) => Some(id.clone()),
        Some(_) => {
            responses.push(error_response(
                &Value::Null,
                &invalid_request("id must be a string, integer, or null"),
            ));
            return;
        }
        None => None,
    };
    let reply_id = id.clone().unwrap_or(Value::Null);
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        if id.is_some() {
            responses.push(error_response(
                &reply_id,
                &invalid_request("jsonrpc must be \"2.0\""),
            ));
        }
        return;
    }
    for key in object.keys() {
        if !matches!(key.as_str(), "jsonrpc" | "id" | "method" | "params") {
            if id.is_some() {
                responses.push(error_response(
                    &reply_id,
                    &invalid_request(format!("unknown request field: {key}")),
                ));
            }
            return;
        }
    }
    let Some(method) = object
        .get("method")
        .and_then(Value::as_str)
        .filter(|method| !method.is_empty())
        .map(str::to_string)
    else {
        if id.is_some() {
            responses.push(error_response(
                &reply_id,
                &invalid_request("message has no method"),
            ));
        }
        return;
    };
    let params = object.get("params").cloned().unwrap_or_else(|| json!({}));
    if !params.is_object() && !params.is_null() {
        if id.is_some() {
            responses.push(error_response(
                &reply_id,
                &HubError::invalid_params("params must be an object (named parameters)"),
            ));
        }
        return;
    }

    if method == "$/cancel" {
        let target = params.get("id").filter(|target| valid_id(target));
        match target {
            Some(target) => {
                let cancelled = {
                    let inflight = session.inflight.lock().unwrap_or_else(|e| e.into_inner());
                    match inflight.get(&id_key(target)) {
                        Some(flag) => {
                            flag.store(true, Ordering::SeqCst);
                            true
                        }
                        None => false,
                    }
                };
                if id.is_some() {
                    responses.push(json!({
                        "jsonrpc": "2.0",
                        "id": reply_id,
                        "result": {"cancelled": cancelled},
                    }));
                }
            }
            None => {
                if id.is_some() {
                    responses.push(error_response(
                        &reply_id,
                        &HubError::invalid_params("$/cancel params must hold a valid id"),
                    ));
                }
            }
        }
        return;
    }
    if method.starts_with("rpc.") {
        if id.is_some() {
            responses.push(error_response(
                &reply_id,
                &HubError::new(
                    "method_not_found",
                    format!("unknown method: {method}"),
                    SBFFI_INVALID,
                ),
            ));
        }
        return;
    }

    // Register in-flight before dispatch: duplicate ids are
    // refused with a null id, the first request untouched;
    // past MAX_INFLIGHT the request is answered unavailable
    // under its own id and never runs.
    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Some(id) = &id {
        let mut inflight = session.inflight.lock().unwrap_or_else(|e| e.into_inner());
        let key = id_key(id);
        if inflight.contains_key(&key) {
            drop(inflight);
            responses.push(error_response(
                &Value::Null,
                &invalid_request("a request with this id is already in flight on this session"),
            ));
            return;
        }
        if inflight.len() >= MAX_INFLIGHT {
            drop(inflight);
            responses.push(error_response(
                id,
                &HubError::new(
                    "unavailable",
                    format!("session already has {MAX_INFLIGHT} requests in flight"),
                    SBFFI_ERROR,
                ),
            ));
            return;
        }
        inflight.insert(key, cancel_flag.clone());
    }

    // The in-flight slot is owned by this guard: it is
    // released on every exit path, including a panic in
    // dispatch or in responding, so a panicking request can
    // neither leak its id nor eat into MAX_INFLIGHT forever.
    let mut inflight_guard = id.as_ref().map(|id| InflightGuard {
        session: session.clone(),
        key: Some(id_key(id)),
    });
    let ctx = CallCtx {
        session: Some(session.clone()),
        ..Default::default()
    };
    // Dispatch itself is panic-guarded (hub_methods); catch
    // again here so this layer's contract — a request with
    // an id always gets exactly one response — holds even
    // if that guard is ever bypassed.
    let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch(&method, &params, &ctx)
    })) {
        Ok(result) => result,
        Err(payload) => Err(HubError::internal_panic(&method, &*payload)),
    };

    if let Some(id) = &id {
        if let Some(guard) = &mut inflight_guard {
            guard.release();
        }
        if !cancel_flag.load(Ordering::SeqCst) && !session.is_closed() {
            responses.push(match result {
                Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
                Err(error) => error_response(id, &error),
            });
        }
    }
}

/// RAII owner of one session in-flight slot.
struct InflightGuard {
    session: Arc<Session>,
    key: Option<String>,
}

impl InflightGuard {
    fn release(&mut self) {
        if let Some(key) = self.key.take() {
            self.session
                .inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.release();
    }
}

// ---------------------------------------------------------------------
// Handle registry: services and tasks are named by u64 ids on
// the hub; the C shim resolves its raw pointers through the
// same registry, so destroy can wait for in-flight calls to
// drain instead of freeing under them (the drain the JNI
// layer used to do per handle).
//
// Ownership and concurrency rules (binding):
// - Between `register_handle` and `retire_handle` the
//   registry is the sole owner of the pointer. The host
//   holds only the id (hub) or the raw pointer as a borrowed
//   token (shim); it never frees the pointee itself.
// - `acquire_handle` either takes an in-flight slot before
//   retire marks the entry retired — retire then waits for
//   that slot's guard to drop — or it fails. Checking
//   `retired` and incrementing `in_flight` happen under the
//   entry state lock, the same lock retire marks `retired`
//   under, so there is no window where retire can observe a
//   zero count while an acquisition is still landing.
// - Exactly one `retire_handle` call claims destruction
//   (removing the id from the registry); it marks the entry
//   retired, waits for the in-flight count to drain to
//   zero, and returns the pointer. Only that caller frees
//   the pointee, exactly once. Every later acquire/retire
//   on the id fails, so a second destroy cannot double-free.
// - Re-registering a pointer that is still registered (the
//   address was reused) supersedes the old entry: the old
//   id stops acquiring and can no longer retire/free, while
//   guards already held on it still drain normally.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HandleKind {
    Service,
    WarpTask,
    HttpTask,
    RuleSetUpdateTask,
}

struct HandleState {
    in_flight: usize,
    retired: bool,
}

struct HandleEntry {
    ptr: usize,
    kind: HandleKind,
    state: Mutex<HandleState>,
    drained: Condvar,
}

impl HandleEntry {
    fn mark_retired(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).retired = true;
    }
}

pub(crate) struct InFlightGuard(Arc<HandleEntry>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        state.in_flight -= 1;
        if state.in_flight == 0 {
            self.0.drained.notify_all();
        }
    }
}

struct Registry {
    by_id: HashMap<u64, Arc<HandleEntry>>,
    by_ptr: HashMap<usize, u64>,
    next: u64,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            by_id: HashMap::new(),
            by_ptr: HashMap::new(),
            next: 0,
        })
    })
}

/// Reserve the next handle id without registering it:
/// nothing can acquire or retire a reserved id. Creators
/// that must finish wiring the object (event sink, hub
/// handle) before anyone can reach it reserve first,
/// wire, then `register_handle_with_id` (E12) — the old
/// order registered first, so a guessed sequential id
/// could start the service before its sink was installed
/// and its logs were lost for that engine generation.
pub(crate) fn reserve_handle_id() -> u64 {
    let mut registry = registry().lock().unwrap_or_else(|e| e.into_inner());
    registry.next += 1;
    registry.next
}

#[cfg(test)]
pub(crate) fn register_handle(ptr: usize, kind: HandleKind) -> u64 {
    let id = reserve_handle_id();
    register_handle_with_id(ptr, kind, id);
    id
}

pub(crate) fn register_handle_with_id(ptr: usize, kind: HandleKind, id: u64) {
    let mut registry = registry().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(old_id) = registry.by_ptr.get(&ptr).copied() {
        if let Some(old) = registry.by_id.remove(&old_id) {
            old.mark_retired();
        }
    }
    if let Some(old) = registry.by_id.remove(&id) {
        old.mark_retired();
    }
    registry.by_id.insert(
        id,
        Arc::new(HandleEntry {
            ptr,
            kind,
            state: Mutex::new(HandleState {
                in_flight: 0,
                retired: false,
            }),
            drained: Condvar::new(),
        }),
    );
    registry.by_ptr.insert(ptr, id);
}

fn handle_id_of_ptr(ptr: usize) -> Option<u64> {
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .by_ptr
        .get(&ptr)
        .copied()
}

/// Acquire an in-flight slot on a handle id. `None` = unknown
/// id, wrong kind, or already retired for destroy. While the
/// guard lives, retire cannot return, so the pointer stays
/// valid for the whole call.
pub(crate) fn acquire_handle(id: u64, kind: HandleKind) -> Option<(usize, InFlightGuard)> {
    let entry = registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .by_id
        .get(&id)
        .cloned()?;
    if entry.kind != kind {
        return None;
    }
    let mut state = entry.state.lock().unwrap_or_else(|e| e.into_inner());
    if state.retired {
        return None;
    }
    state.in_flight += 1;
    drop(state);
    Some((entry.ptr, InFlightGuard(entry)))
}

/// Same, resolved from a raw pointer (C shim path). The
/// pointer is only a lookup token: unknown, retired, or
/// wrong-kind pointers acquire nothing.
pub(crate) fn acquire_handle_ptr(ptr: usize, kind: HandleKind) -> Option<InFlightGuard> {
    let id = handle_id_of_ptr(ptr)?;
    let (acquired, guard) = acquire_handle(id, kind)?;
    if acquired != ptr {
        return None;
    }
    Some(guard)
}

/// Same, resolved from a raw pointer (C shim destroy). An
/// unknown, already-destroyed, or wrong-kind pointer
/// retires nothing and must not be freed by the caller.
pub(crate) fn retire_handle_ptr(ptr: usize, kind: HandleKind) -> Option<usize> {
    let id = handle_id_of_ptr(ptr)?;
    let retired = retire_handle(id, kind)?;
    if retired != ptr {
        return None;
    }
    Some(retired)
}

/// Retire a handle for destroy: claim destruction, refuse
/// new acquisitions, then wait for in-flight calls to drain.
/// Returns the pointer the caller must free (exactly once),
/// or `None` for an unknown id / wrong kind / a handle
/// another destroy already claimed.
pub(crate) fn retire_handle(id: u64, kind: HandleKind) -> Option<usize> {
    let entry = {
        let mut registry = registry().lock().unwrap_or_else(|e| e.into_inner());
        let entry = registry.by_id.get(&id)?.clone();
        if entry.kind != kind {
            return None;
        }
        registry.by_id.remove(&id);
        if registry.by_ptr.get(&entry.ptr) == Some(&id) {
            registry.by_ptr.remove(&entry.ptr);
        }
        entry
    };
    let mut state = entry.state.lock().unwrap_or_else(|e| e.into_inner());
    state.retired = true;
    while state.in_flight > 0 {
        state = entry.drained.wait(state).unwrap_or_else(|e| e.into_inner());
    }
    Some(entry.ptr)
}

// ---------------------------------------------------------------------
// Platform host + adopted TUN descriptors.
// ---------------------------------------------------------------------

static PLATFORM_HOST: OnceLock<Mutex<Option<SbPlatformCallbacks>>> = OnceLock::new();

fn platform_host_slot() -> &'static Mutex<Option<SbPlatformCallbacks>> {
    PLATFORM_HOST.get_or_init(|| Mutex::new(None))
}

/// Register (or clear, with `None`) the process-wide platform
/// host callbacks `service.create` uses unless params say
/// `"platform":"none"`. The host keeps `user_data` alive
/// while any service created with it exists.
pub fn set_platform_host(callbacks: Option<SbPlatformCallbacks>) {
    *platform_host_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = callbacks;
}

pub(crate) fn platform_host() -> Option<SbPlatformCallbacks> {
    *platform_host_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[cfg(unix)]
static ADOPTED_FDS: OnceLock<Mutex<HashMap<u64, Arc<std::os::fd::OwnedFd>>>> = OnceLock::new();
#[cfg(unix)]
static NEXT_FD_HANDLE: AtomicU64 = AtomicU64::new(0);
/// Most adopted descriptors waiting for `tun.adoptFd`;
/// past the bound `adopt_fd` refuses (and closes) the
/// descriptor instead of leaking fds without limit (E17).
#[cfg(unix)]
pub(crate) const MAX_ADOPTED_FDS: usize = 64;

#[cfg(unix)]
fn adopted_fds() -> &'static Mutex<HashMap<u64, Arc<std::os::fd::OwnedFd>>> {
    ADOPTED_FDS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Take ownership of a TUN descriptor the host opened; the
/// returned handle is named by `tun.adoptFd`. Ownership
/// moves to the kernel: the descriptor is closed when the
/// service it was adopted into is destroyed, when released
/// with `tun.releaseFd`, or when refused here (0 return).
/// A descriptor number that is already adopted is refused
/// WITHOUT closing: the host passed the same fd twice and
/// closing would kill the first adoption (and possibly a
/// reused fd).
#[cfg(unix)]
pub fn adopt_fd(fd: std::os::fd::OwnedFd) -> u64 {
    use std::os::fd::AsRawFd;
    // Validate the number is a live descriptor (E22): an
    // already-closed fd adopted as-is would later close
    // whatever reused the number. Refused WITHOUT closing,
    // like the duplicate case. fcntl(F_GETFD) is the
    // cheapest liveness probe; libc is not a direct ffi
    // dependency, so declare it.
    unsafe extern "C" {
        #[link_name = "fcntl"]
        fn libc_fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    const F_GETFD: i32 = 1;
    // SAFETY: fcntl with F_GETFD takes no extra argument
    // and only queries descriptor flags.
    if unsafe { libc_fcntl(fd.as_raw_fd(), F_GETFD) } < 0 {
        std::mem::forget(fd);
        return 0;
    }
    let mut adopted = adopted_fds().lock().unwrap_or_else(|e| e.into_inner());
    if adopted
        .values()
        .any(|held| held.as_raw_fd() == fd.as_raw_fd())
    {
        std::mem::forget(fd);
        return 0;
    }
    if adopted.len() >= MAX_ADOPTED_FDS {
        drop(adopted);
        drop(fd);
        return 0;
    }
    let id = NEXT_FD_HANDLE.fetch_add(1, Ordering::Relaxed) + 1;
    adopted.insert(id, Arc::new(fd));
    id
}

#[cfg(unix)]
pub(crate) fn take_adopted_fd(id: u64) -> Option<Arc<std::os::fd::OwnedFd>> {
    adopted_fds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id)
}

/// Put a taken descriptor back (tun.adoptFd validation
/// failed): the host can retry with a correct tag or
/// release it, instead of the fd vanishing into a service
/// that will never use it.
#[cfg(unix)]
pub(crate) fn restore_adopted_fd(id: u64, fd: Arc<std::os::fd::OwnedFd>) {
    adopted_fds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, fd);
}

/// Release a pending adopted descriptor, closing it.
/// `false` = unknown handle.
#[cfg(unix)]
pub(crate) fn release_adopted_fd(id: u64) -> bool {
    take_adopted_fd(id).is_some()
}

/// The raw pointer behind a handle id, for the C shim
/// returning `SbService*` / task pointers to legacy hosts.
pub(crate) fn handle_ptr(id: u64) -> Option<usize> {
    let entry = registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .by_id
        .get(&id)
        .cloned()?;
    if entry
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retired
    {
        return None;
    }
    Some(entry.ptr)
}

#[cfg(test)]
mod handle_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Barrier;

    /// Ownership rule: once `retire_handle` returns, the
    /// caller may free the pointer, so no acquisition may
    /// succeed (or still be held) after that point. Hammer
    /// acquire from many threads while retiring: an
    /// acquisition that observes the retired flag while
    /// holding its guard proves retire returned under it.
    #[test]
    fn acquire_never_succeeds_after_retire_returns() {
        for round in 0..200u32 {
            let ptr = Box::into_raw(Box::new(round)) as usize;
            let id = register_handle(ptr, HandleKind::HttpTask);
            let retired = Arc::new(AtomicBool::new(false));
            let violation = Arc::new(AtomicBool::new(false));
            let barrier = Arc::new(Barrier::new(17));
            let mut threads = Vec::new();
            for _ in 0..16 {
                let retired = retired.clone();
                let violation = violation.clone();
                let barrier = barrier.clone();
                threads.push(std::thread::spawn(move || {
                    barrier.wait();
                    while let Some((acquired, _guard)) = acquire_handle(id, HandleKind::HttpTask) {
                        assert_eq!(acquired, ptr);
                        // Retire cannot return while this
                        // guard is held, so the flag must
                        // stay clear for the whole hold.
                        for _ in 0..2000 {
                            if retired.load(Ordering::SeqCst) {
                                violation.store(true, Ordering::SeqCst);
                                break;
                            }
                            std::hint::spin_loop();
                        }
                    }
                }));
            }
            barrier.wait();
            std::thread::sleep(std::time::Duration::from_micros(200));
            let freed = retire_handle(id, HandleKind::HttpTask);
            retired.store(true, Ordering::SeqCst);
            for thread in threads {
                thread.join().unwrap();
            }
            assert_eq!(freed, Some(ptr), "round {round}");
            // SAFETY: retired above and every guard dropped.
            drop(unsafe { Box::from_raw(ptr as *mut u32) });
            assert!(
                !violation.load(Ordering::SeqCst),
                "round {round}: acquisition held after retire returned (UAF window)"
            );
        }
    }

    #[test]
    fn retire_waits_for_guards_and_claims_destroy_once() {
        let ptr = Box::into_raw(Box::new(7u32)) as usize;
        let id = register_handle(ptr, HandleKind::Service);
        // Wrong kind neither acquires nor retires.
        assert!(acquire_handle(id, HandleKind::HttpTask).is_none());
        assert!(retire_handle(id, HandleKind::HttpTask).is_none());
        let (acquired, guard) = acquire_handle(id, HandleKind::Service).unwrap();
        assert_eq!(acquired, ptr);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let retirer = std::thread::spawn(move || {
            let freed = retire_handle(id, HandleKind::Service);
            done_tx.send(freed).unwrap();
        });
        // Retire must not return (and so the pointer must not
        // be freed) while the guard is held.
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "retire returned while a guard was held"
        );
        drop(guard);
        assert_eq!(
            done_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            Some(ptr)
        );
        retirer.join().unwrap();
        // Destroy is claimed exactly once; later acquire and
        // retire both fail instead of touching freed memory.
        assert!(acquire_handle(id, HandleKind::Service).is_none());
        assert!(retire_handle(id, HandleKind::Service).is_none());
        // SAFETY: retired above and every guard dropped.
        drop(unsafe { Box::from_raw(ptr as *mut u32) });
    }

    /// E12: a reserved id is unreachable until the creator
    /// finishes wiring and registers it.
    #[test]
    fn reserved_id_is_unreachable_until_registered() {
        let ptr = Box::into_raw(Box::new(11u32)) as usize;
        let id = reserve_handle_id();
        assert!(
            acquire_handle(id, HandleKind::Service).is_none(),
            "reserved id must not be acquirable"
        );
        assert!(
            retire_handle(id, HandleKind::Service).is_none(),
            "reserved id must not be retirable"
        );
        register_handle_with_id(ptr, HandleKind::Service, id);
        let (acquired, guard) = acquire_handle(id, HandleKind::Service).unwrap();
        assert_eq!(acquired, ptr);
        drop(guard);
        assert_eq!(retire_handle(id, HandleKind::Service), Some(ptr));
        // SAFETY: retired above and every guard dropped.
        drop(unsafe { Box::from_raw(ptr as *mut u32) });
    }

    #[test]
    fn reregistering_a_pointer_supersedes_the_old_id() {
        let ptr = Box::into_raw(Box::new(9u32)) as usize;
        let old_id = register_handle(ptr, HandleKind::HttpTask);
        let new_id = register_handle(ptr, HandleKind::HttpTask);
        assert_ne!(old_id, new_id);
        assert!(acquire_handle(old_id, HandleKind::HttpTask).is_none());
        assert!(retire_handle(old_id, HandleKind::HttpTask).is_none());
        let (acquired, guard) = acquire_handle(new_id, HandleKind::HttpTask).unwrap();
        assert_eq!(acquired, ptr);
        drop(guard);
        assert_eq!(retire_handle(new_id, HandleKind::HttpTask), Some(ptr));
        // SAFETY: retired above and every guard dropped.
        drop(unsafe { Box::from_raw(ptr as *mut u32) });
    }
}

#[cfg(test)]
mod dispatch_panic_tests {
    use super::*;

    struct Collect(Arc<Mutex<Vec<Value>>>);

    impl Receiver for Collect {
        fn deliver(&mut self, message: Vec<u8>) -> bool {
            self.0
                .lock()
                .unwrap()
                .push(serde_json::from_slice(&message).unwrap());
            true
        }
    }

    fn wait_inbox(inbox: &Arc<Mutex<Vec<Value>>>, count: usize) -> Vec<Value> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            {
                let inbox = inbox.lock().unwrap();
                if inbox.len() >= count {
                    return inbox.clone();
                }
            }
            assert!(std::time::Instant::now() < deadline, "delivery timeout");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn test_session() -> (Arc<Session>, Arc<Mutex<Vec<Value>>>) {
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let session = Session::start(u64::MAX, Box::new(Collect(inbox.clone()))).unwrap();
        (session, inbox)
    }

    #[test]
    fn panicking_dispatch_still_responds_and_releases_inflight() {
        let (session, inbox) = test_session();
        handle_message_with(
            &session,
            br#"{"jsonrpc":"2.0","id":7,"method":"boom","params":{}}"#,
            |_, _, _| panic!("kaboom"),
        );
        {
            let inbox = wait_inbox(&inbox, 1);
            assert_eq!(inbox.len(), 1, "exactly one response: {inbox:?}");
            assert_eq!(inbox[0]["id"], 7);
            assert_eq!(inbox[0]["error"]["data"]["kind"], "internal");
            assert_eq!(inbox[0]["error"]["data"]["legacy_code"], SBFFI_ERROR);
            assert!(
                inbox[0]["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("kaboom"),
                "{}",
                inbox[0]
            );
        }
        assert!(
            session.inflight.lock().unwrap().is_empty(),
            "in-flight slot leaked after panic"
        );
        // The same id is immediately reusable (not refused as
        // a duplicate) and the session keeps working.
        handle_message_with(
            &session,
            br#"{"jsonrpc":"2.0","id":7,"method":"core.hello","params":{}}"#,
            |_, _, _| Ok(json!({"ok": true})),
        );
        let inbox = wait_inbox(&inbox, 2);
        assert_eq!(inbox.len(), 2);
        assert_eq!(inbox[1]["id"], 7);
        assert_eq!(inbox[1]["result"], json!({"ok": true}));
    }

    #[test]
    fn panicking_notification_sends_no_response_and_leaks_nothing() {
        let (session, inbox) = test_session();
        handle_message_with(
            &session,
            br#"{"jsonrpc":"2.0","method":"boom","params":{}}"#,
            |_, _, _| panic!("kaboom"),
        );
        assert!(inbox.lock().unwrap().is_empty());
        assert!(session.inflight.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod outbox_tests {
    use super::*;
    use std::sync::mpsc::channel;

    struct Blocked {
        entered: std::sync::mpsc::Sender<()>,
        unblock: Mutex<std::sync::mpsc::Receiver<()>>,
        dropped: Arc<AtomicBool>,
        seen: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Receiver for Blocked {
        fn deliver(&mut self, message: Vec<u8>) -> bool {
            self.seen.lock().unwrap().push(message);
            let _ = self.entered.send(());
            let _ = self.unblock.lock().unwrap().recv();
            true
        }
    }

    impl Drop for Blocked {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !check() {
            assert!(std::time::Instant::now() < deadline, "timeout: {what}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn slow_receiver_events_drop_and_response_overflow_ends_session() {
        let (entered_tx, entered) = channel::<()>();
        let (unblock_tx, unblock_rx) = channel::<()>();
        let dropped = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let session = Session::start(
            u64::MAX - 1,
            Box::new(Blocked {
                entered: entered_tx,
                unblock: Mutex::new(unblock_rx),
                dropped: dropped.clone(),
                seen: seen.clone(),
            }),
        )
        .unwrap();
        // First message occupies the delivery thread.
        assert!(session.deliver(b"first".to_vec()));
        entered
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        // Fill the queue with events: enqueue never blocks,
        // events past the bound drop, session stays alive.
        for _ in 0..MAX_OUTBOX_MESSAGES + 100 {
            assert!(session.deliver_event(b"event".to_vec()));
        }
        assert!(!session.is_closed());
        // A response that cannot queue ends the session
        // explicitly instead of blocking or dropping silently.
        assert!(!session.deliver(b"response".to_vec()));
        assert!(session.is_closed());
        assert!(!session.deliver_event(b"event".to_vec()));
        // Release the blocked delivery: the queue was
        // discarded, the receiver is dropped (release runs).
        let _ = unblock_tx.send(());
        wait_until("receiver dropped", || dropped.load(Ordering::SeqCst));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    struct Gone(Arc<AtomicBool>);

    impl Receiver for Gone {
        fn deliver(&mut self, _message: Vec<u8>) -> bool {
            false
        }
    }

    impl Drop for Gone {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct Panics(Arc<AtomicBool>);

    impl Receiver for Panics {
        fn deliver(&mut self, _message: Vec<u8>) -> bool {
            panic!("receiver boom");
        }
    }

    impl Drop for Panics {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn receiver_false_or_panic_ends_session_and_drops_receiver() {
        let gone_dropped = Arc::new(AtomicBool::new(false));
        let panic_dropped = Arc::new(AtomicBool::new(false));
        let receivers: Vec<Box<dyn Receiver>> = vec![
            Box::new(Gone(gone_dropped.clone())),
            Box::new(Panics(panic_dropped.clone())),
        ];
        for (index, receiver) in receivers.into_iter().enumerate() {
            let session = Session::start(u64::MAX - 2 - index as u64, receiver).unwrap();
            assert!(session.deliver(b"hello".to_vec()));
            wait_until("session closed by receiver", || session.is_closed());
            assert!(!session.deliver(b"again".to_vec()));
        }
        wait_until("gone receiver dropped", || {
            gone_dropped.load(Ordering::SeqCst)
        });
        wait_until("panicking receiver dropped", || {
            panic_dropped.load(Ordering::SeqCst)
        });
    }

    struct Accept;

    impl Receiver for Accept {
        fn deliver(&mut self, _message: Vec<u8>) -> bool {
            true
        }
    }

    /// E8: sending on a session whose outbox already shut
    /// down (receiver gone / overflow) must return false so
    /// the host reopens, instead of accepting the message,
    /// running dispatch, and dropping the response — which
    /// left the host waiter hanging with no signal.
    #[test]
    fn send_to_closed_session_returns_false() {
        let hub = Hub {
            sessions: Mutex::new(HashMap::new()),
            next: AtomicU64::new(0),
        };
        let id = hub.open(Box::new(Accept));
        assert_ne!(id, 0);
        let session = hub.session(id).expect("session registered");
        session.shutdown();
        assert!(
            !hub.send(
                id,
                br#"{"jsonrpc":"2.0","id":1,"method":"core.version","params":{}}"#
            ),
            "send to closed session must refuse"
        );
        assert!(hub.session(id).is_none(), "closed session unregistered");
    }
}

#[cfg(test)]
mod dispatch_bound_tests {
    use super::*;

    struct Accept;
    impl Receiver for Accept {
        fn deliver(&mut self, _message: Vec<u8>) -> bool {
            true
        }
    }

    /// E9: sessions each own a delivery thread; opening
    /// without limit was an unbounded thread loop.
    #[test]
    fn session_open_is_bounded() {
        let hub = Hub {
            sessions: Mutex::new(HashMap::new()),
            next: AtomicU64::new(0),
        };
        let mut ids = Vec::new();
        for _ in 0..MAX_SESSIONS {
            let id = hub.open(Box::new(Accept));
            assert_ne!(id, 0, "open within the bound");
            ids.push(id);
        }
        assert_eq!(
            hub.open(Box::new(Accept)),
            0,
            "open past MAX_SESSIONS must refuse instead of spawning another delivery thread"
        );
        for id in ids {
            hub.close(id);
        }
    }

    #[test]
    fn top_level_id_scan() {
        assert!(message_has_top_level_id(br#"{"id":1,"method":"x"}"#));
        assert!(!message_has_top_level_id(
            br#"{"method":"x","params":{"id":1}}"#
        ));
        assert!(!message_has_top_level_id(
            br#"{"method":"x","params":{"config":"\"id\": 1"}}"#
        ));
        assert!(message_has_top_level_id(
            br#"{"method":"x","params":{},"id":"a"}"#
        ));
        assert!(message_has_top_level_id(br#"{"\u0069d":1}"#));
        assert!(message_has_top_level_id(b"not json"));
        assert!(!message_has_top_level_id(b"{}"));
    }

    struct Collect(Arc<Mutex<Vec<Value>>>);
    impl Receiver for Collect {
        fn deliver(&mut self, message: Vec<u8>) -> bool {
            self.0
                .lock()
                .unwrap()
                .push(serde_json::from_slice(&message).unwrap());
            true
        }
    }

    /// E9: notifications bypassed MAX_INFLIGHT and spawned
    /// one thread per message without limit. Block dispatch
    /// on the service lock, flood writeLog notifications,
    /// then release: only MAX_NOTIFICATION_DISPATCH may run.
    #[test]
    fn notification_flood_is_bounded() {
        let ctx = CallCtx::default();
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let session_id = hub().open(Box::new(Collect(inbox.clone())));
        assert_ne!(session_id, 0);
        let session = hub().session(session_id).unwrap();
        let watch_ctx = CallCtx {
            session: Some(session),
            ..Default::default()
        };
        // Create through the session so the service gets
        // its event sink (log pushes), as on the real hub.
        let created = crate::hub_methods::dispatch(
            "service.create",
            &json!({"config": "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}", "platform": "none"}),
            &watch_ctx,
        )
        .expect("service.create");
        let service_id = created["service"].as_u64().unwrap();
        crate::hub_methods::dispatch("service.start", &json!({"service": service_id}), &ctx)
            .expect("service.start");

        crate::hub_methods::dispatch("events.watch", &json!({"topics": ["log"]}), &watch_ctx)
            .expect("events.watch");

        // Hold the service lock so every dispatch thread
        // that starts blocks inside writeLog.
        let ptr = handle_ptr(service_id).unwrap();
        // SAFETY: service created above, not yet destroyed.
        let service = unsafe { &*(ptr as *const SbService) };
        let inner = service.inner.lock().unwrap();
        for index in 0..40 {
            let message = json!({
                "jsonrpc": "2.0",
                "method": "service.writeLog",
                "params": {"service": service_id, "level": 4, "message": format!("flood-{index}")},
            })
            .to_string();
            assert!(hub().send(session_id, message.as_bytes()));
        }
        // Let spawned threads reach the lock.
        std::thread::sleep(Duration::from_millis(500));
        drop(inner);

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let count_logs = |inbox: &Arc<Mutex<Vec<Value>>>| {
            inbox
                .lock()
                .unwrap()
                .iter()
                .filter(|message| {
                    message["method"] == "events.log"
                        && message["params"]["message"]
                            .as_str()
                            .is_some_and(|text| text.contains("flood-"))
                })
                .count()
        };
        while count_logs(&inbox) < MAX_NOTIFICATION_DISPATCH {
            assert!(std::time::Instant::now() < deadline, "log events timeout");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Settle: any excess notification that was spawned
        // would deliver its log within this window.
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            count_logs(&inbox),
            MAX_NOTIFICATION_DISPATCH,
            "notification flood ran past the dispatch bound"
        );
        hub().close(session_id);
        crate::hub_methods::dispatch("service.destroy", &json!({"service": service_id}), &ctx)
            .expect("service.destroy");
    }
}

#[cfg(test)]
mod jsonrpc_tests {
    use super::*;

    struct Collect(Arc<Mutex<Vec<Value>>>);
    impl Receiver for Collect {
        fn deliver(&mut self, message: Vec<u8>) -> bool {
            self.0
                .lock()
                .unwrap()
                .push(serde_json::from_slice(&message).unwrap());
            true
        }
    }

    fn session() -> (Arc<Session>, Arc<Mutex<Vec<Value>>>) {
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let session = Session::start(u64::MAX - 100, Box::new(Collect(inbox.clone()))).unwrap();
        (session, inbox)
    }

    fn wait(inbox: &Arc<Mutex<Vec<Value>>>, count: usize) -> Vec<Value> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            {
                let inbox = inbox.lock().unwrap();
                if inbox.len() >= count {
                    return inbox.clone();
                }
            }
            assert!(std::time::Instant::now() < deadline, "delivery timeout");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn ok_dispatch(_: &str, _: &Value, _: &CallCtx) -> HubResult {
        Ok(json!({"ok": true}))
    }

    /// E16: the wire surface accepted any jsonrpc value,
    /// any id type, extra fields, rpc.* methods and array
    /// params, and had no batch form.
    #[test]
    fn jsonrpc_surface_is_validated() {
        let (session, inbox) = session();
        for (message, kind) in [
            (
                r#"{"jsonrpc":"1.0","id":1,"method":"x"}"#,
                "invalid_request",
            ),
            (r#"{"id":1,"method":"x"}"#, "invalid_request"),
            (
                r#"{"jsonrpc":"2.0","id":true,"method":"x"}"#,
                "invalid_request",
            ),
            (
                r#"{"jsonrpc":"2.0","id":1.5,"method":"x"}"#,
                "invalid_request",
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"x","extra":1}"#,
                "invalid_request",
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"rpc.discover"}"#,
                "method_not_found",
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"x","params":[1]}"#,
                "invalid_params",
            ),
        ] {
            let before = inbox.lock().unwrap().len();
            handle_message_with(&session, message.as_bytes(), ok_dispatch);
            let inbox = wait(&inbox, before + 1);
            assert_eq!(
                inbox[before]["error"]["data"]["kind"], kind,
                "{message} -> {}",
                inbox[before]
            );
        }
        // $/cancel as a request responds; as a notification
        // it does not.
        let before = inbox.lock().unwrap().len();
        handle_message_with(
            &session,
            br#"{"jsonrpc":"2.0","id":9,"method":"$/cancel","params":{"id":12345}}"#,
            ok_dispatch,
        );
        let got = wait(&inbox, before + 1);
        assert_eq!(got[before]["result"], json!({"cancelled": false}));
    }

    #[test]
    fn jsonrpc_batch_answers_non_notifications_in_order() {
        let (session, inbox) = session();
        handle_message_with(
            &session,
            br#"[
                {"jsonrpc":"2.0","id":1,"method":"a"},
                {"jsonrpc":"2.0","method":"b"},
                {"jsonrpc":"2.0","id":"two","method":"c"}
            ]"#,
            ok_dispatch,
        );
        let got = wait(&inbox, 1);
        let batch = got[0].as_array().expect("batch response is an array");
        assert_eq!(batch.len(), 2, "{batch:?}");
        assert_eq!(batch[0]["id"], 1);
        assert_eq!(batch[1]["id"], "two");
        // Empty batch: one invalid_request, not an array.
        handle_message_with(&session, b"[]", ok_dispatch);
        let got = wait(&inbox, 2);
        assert_eq!(got[1]["error"]["data"]["kind"], "invalid_request");
    }
}
