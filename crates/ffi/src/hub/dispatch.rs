#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

impl Hub {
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
        // VPN lifecycle reports execute inline on the sender
        // thread: they are tiny, take no service lock, and
        // must neither be refused at the dispatch bound (a
        // lost STOPPING leaves the protect gate Running
        // until native stop) nor land out of order behind
        // other dispatch threads (a RUNNING issued before
        // STOPPING on the same thread must apply first).
        if is_vpn_lifecycle_message(message) {
            handle_message(&session, message);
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
}

fn handle_message(session: &Arc<Session>, bytes: &[u8]) {
    handle_message_with(session, bytes, crate::hub_methods::dispatch);
}

pub(super) fn handle_message_with(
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
    if let Value::Array(batch) = parsed {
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
    handle_one(session, parsed, &dispatch, &mut responses);
    for response in responses {
        if !session.deliver(response.to_string().into_bytes()) {
            hub().close(session.id);
            return;
        }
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

    #[test]
    fn vpn_lifecycle_message_detection() {
        assert!(is_vpn_lifecycle_message(
            br#"{"id":1,"method":"service.setVpnLifecycle","params":{"state":3}}"#
        ));
        assert!(!is_vpn_lifecycle_message(
            br#"{"id":1,"method":"service.start","params":{"config":"service.setVpnLifecycle"}}"#
        ));
        assert!(!is_vpn_lifecycle_message(
            b"not json service.setVpnLifecycle"
        ));
        let large = format!(
            "{{\"method\":\"service.setVpnLifecycle\",\"pad\":\"{}\"}}",
            "x".repeat(5000)
        );
        assert!(!is_vpn_lifecycle_message(large.as_bytes()));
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

/// True only for a small JSON-RPC message whose method is
/// exactly `service.setVpnLifecycle`. The size cap and
/// substring pre-check keep large config messages (which may
/// contain the string) off this path; the parse verifies.
fn is_vpn_lifecycle_message(message: &[u8]) -> bool {
    const METHOD: &[u8] = b"service.setVpnLifecycle";
    if message.len() > 4096 || !message.windows(METHOD.len()).any(|window| window == METHOD) {
        return false;
    }
    serde_json::from_slice::<Value>(message)
        .ok()
        .and_then(|value| {
            value
                .get("method")
                .and_then(Value::as_str)
                .map(|method| method == "service.setVpnLifecycle")
        })
        .unwrap_or(false)
}
