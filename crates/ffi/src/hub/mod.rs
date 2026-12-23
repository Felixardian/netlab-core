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

mod adopted_fd;
mod dispatch;
mod jsonrpc;
mod outbox;
mod platform_host;
mod registry;
mod session;

#[cfg(unix)]
pub use adopted_fd::adopt_fd;
#[cfg(unix)]
#[allow(unused_imports)]
pub(crate) use adopted_fd::{
    release_adopted_fd, restore_adopted_fd, take_adopted_fd, MAX_ADOPTED_FDS,
};
#[cfg(test)]
use dispatch::handle_message_with;
use jsonrpc::{handle_one, message_has_top_level_id, respond_error};
use outbox::Outbox;
pub(crate) use platform_host::platform_host;
pub use platform_host::set_platform_host;
#[cfg(test)]
pub(crate) use registry::register_handle;
pub(crate) use registry::{
    acquire_handle, acquire_handle_ptr, handle_ptr, register_handle_with_id, reserve_handle_id,
    retire_handle, retire_handle_ptr, HandleKind, InFlightGuard,
};
pub(crate) use session::Session;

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

    pub(super) fn to_value(&self) -> Value {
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
}

impl Hub {
    fn snapshot_sessions(&self) -> Vec<Arc<Session>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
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
