#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

// ---------------------------------------------------------------------
// Hub-native methods.
// ---------------------------------------------------------------------

pub(super) fn events_watch(params: &Value, ctx: &CallCtx, watch: bool) -> HubResult {
    let session = ctx.session.as_ref().ok_or_else(|| {
        HubError::new(
            "unavailable",
            "events.watch requires a hub session",
            SBFFI_ERROR,
        )
    })?;
    let topics: Vec<String> = params
        .get("topics")
        .and_then(Value::as_array)
        .ok_or_else(|| HubError::invalid_params("param topics must be an array of strings"))?
        .iter()
        .map(|topic| {
            topic
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| HubError::invalid_params("param topics must be strings"))
        })
        .collect::<Result<_, _>>()?;
    for topic in &topics {
        if topic != "*" && !EVENT_TOPICS.contains(&topic.as_str()) {
            return Err(HubError::invalid_params(format!(
                "unknown event topic: {topic} (available: {})",
                EVENT_TOPICS.join(", ")
            )));
        }
    }
    // Service filter (E11): absent leaves the current
    // filter, null clears it, a handle id sets it. Anything
    // else is invalid_params instead of silently ignored.
    let service_filter = match params.get("service") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(value) => Some(Some(value.as_u64().ok_or_else(|| {
            HubError::invalid_params("param service must be a handle id or null")
        })?)),
    };
    if watch {
        // interval_ms is validated, not silently defaulted
        // or clamped (E14).
        if let Some(interval) = params.get("interval_ms") {
            match interval.as_u64() {
                Some(ms) if (200..=60_000).contains(&ms) => {}
                _ => {
                    return Err(HubError::invalid_params(
                        "param interval_ms must be an integer in 200..=60000",
                    ))
                }
            }
        }
        // A status ticker needs a service to report on;
        // without one it could only emit one error event
        // and die (E10). `*` alone does not start a ticker.
        if topics.iter().any(|t| t == "status")
            && params.get("service").and_then(Value::as_u64).is_none()
        {
            return Err(HubError::invalid_params(
                "param service (handle id) is required for the status topic",
            ));
        }
        if let Some(filter) = service_filter {
            session.set_service_filter(filter);
        }
        session.set_topics(&topics, &[]);
        if topics.iter().any(|t| t == "status")
            || (topics.iter().any(|t| t == "*")
                && params.get("service").and_then(Value::as_u64).is_some())
        {
            start_status_ticker(params, session.clone())?;
        }
    } else {
        if let Some(filter) = service_filter {
            session.set_service_filter(filter);
        }
        session.set_topics(&[], &topics);
        if !session.wants("status") {
            session.stop_ticker();
        }
    }
    Ok(json!({"topics": session.topics(), "service": session.service_filter()}))
}

/// Periodic `events.status` push (status + traffic totals)
/// for one session, replacing any previous ticker. Stops
/// when the session closes, the topic is unwatched, or the
/// service goes away (one error event, then silence).
pub(super) fn start_status_ticker(params: &Value, session: Arc<crate::hub::Session>) -> HubResult {
    let service = params.get("service").and_then(Value::as_u64).unwrap_or(0);
    let interval_ms = params
        .get("interval_ms")
        .and_then(Value::as_u64)
        .unwrap_or(1000)
        .clamp(200, 60_000);
    // Replacing is the contract: claiming a new generation
    // retires every earlier ticker for this session, so
    // repeated events.watch calls cannot accumulate
    // duplicate status pushes (E10).
    let generation = session.next_ticker_generation();
    let spawned = std::thread::Builder::new()
        .name(format!("sbffi-hub-status-{}", session.id()))
        .spawn(move || loop {
            std::thread::sleep(Duration::from_millis(interval_ms));
            if session.is_closed()
                || !session.ticker_is_current(generation)
                || !session.wants("status")
            {
                return;
            }
            let ctx = CallCtx {
                session: Some(session.clone()),
                ..Default::default()
            };
            match dispatch("service.status", &json!({"service": service}), &ctx) {
                Ok(Value::String(text)) => {
                    // Replaced/unwatched while the status
                    // call ran: do not deliver a stale push.
                    if !session.ticker_is_current(generation) {
                        return;
                    }
                    let status: Value =
                        serde_json::from_str(&text).unwrap_or_else(|_| json!({"text": text}));
                    let message = json!({
                        "jsonrpc": "2.0",
                        "method": "events.status",
                        "params": {"service": service, "status": status},
                    });
                    if !session.deliver_event(message.to_string().into_bytes()) {
                        crate::hub::hub().close(session.id());
                        return;
                    }
                }
                Ok(_) => return,
                Err(error) => {
                    if !session.ticker_is_current(generation) {
                        return;
                    }
                    let message = json!({
                        "jsonrpc": "2.0",
                        "method": "events.status",
                        "params": {"service": service, "error": error.message},
                    });
                    let _ = session.deliver_event(message.to_string().into_bytes());
                    // One error event, then silence until the
                    // host watches again: drop the explicit
                    // topic so `topics` reflects reality.
                    session.set_topics(&[], &["status".to_string()]);
                    return;
                }
            }
        });
    match spawned {
        Ok(_) => Ok(json!({})),
        Err(error) => Err(HubError::new(
            "unavailable",
            format!("status ticker thread could not be spawned: {error}"),
            SBFFI_ERROR,
        )),
    }
}

#[cfg(test)]
mod status_ticker_tests {
    use super::*;
    use crate::hub::{hub, Receiver};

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

    fn status_events(inbox: &Arc<Mutex<Vec<Value>>>) -> usize {
        inbox
            .lock()
            .unwrap()
            .iter()
            .filter(|message| message["method"] == "events.status")
            .count()
    }

    /// E10: repeated events.watch(status) accumulated one
    /// ticker per call, multiplying status pushes; unwatch
    /// did not retire them reliably either.
    #[test]
    fn repeated_status_watch_replaces_ticker() {
        let ctx = CallCtx::default();
        let created = dispatch(
            "service.create",
            &json!({"config": "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}", "platform": "none"}),
            &ctx,
        )
        .expect("service.create");
        let service_id = created["service"].as_u64().unwrap();

        let inbox = Arc::new(Mutex::new(Vec::new()));
        let session_id = hub().open(Box::new(Collect(inbox.clone())));
        assert_ne!(session_id, 0);
        let session = hub().session(session_id).unwrap();
        let watch_ctx = CallCtx {
            session: Some(session),
            ..Default::default()
        };
        // Status without a service is refused up front
        // instead of one error event then silence.
        assert!(
            dispatch("events.watch", &json!({"topics": ["status"]}), &watch_ctx).is_err(),
            "status watch without service must error"
        );
        for _ in 0..3 {
            dispatch(
                "events.watch",
                &json!({"topics": ["status"], "service": service_id, "interval_ms": 200}),
                &watch_ctx,
            )
            .expect("events.watch status");
        }
        std::thread::sleep(Duration::from_millis(1050));
        let count = status_events(&inbox);
        assert!(
            (3..=8).contains(&count),
            "one ticker at 200ms for ~1s should push ~5 events, got {count} (ticker accumulation)"
        );
        dispatch("events.unwatch", &json!({"topics": ["status"]}), &watch_ctx)
            .expect("events.unwatch status");
        // A push already in flight may land; then silence.
        std::thread::sleep(Duration::from_millis(300));
        let settled = status_events(&inbox);
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(
            status_events(&inbox),
            settled,
            "status pushes continued after unwatch"
        );
        hub().close(session_id);
        dispatch("service.destroy", &json!({"service": service_id}), &ctx)
            .expect("service.destroy");
    }
}

#[cfg(test)]
mod event_filter_tests {
    use super::*;
    use crate::hub::{hub, Receiver};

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

    fn log_events(inbox: &Arc<Mutex<Vec<Value>>>) -> usize {
        inbox
            .lock()
            .unwrap()
            .iter()
            .filter(|message| message["method"] == "events.log")
            .count()
    }

    /// E11: events were broadcast to every subscribed
    /// session regardless of service; a session watching
    /// one service received every other service's logs.
    #[test]
    fn events_are_filtered_by_service() {
        let mut sessions = Vec::new();
        for service in [111u64, 222] {
            let inbox = Arc::new(Mutex::new(Vec::new()));
            let session_id = hub().open(Box::new(Collect(inbox.clone())));
            assert_ne!(session_id, 0);
            let ctx = CallCtx {
                session: Some(hub().session(session_id).unwrap()),
                ..Default::default()
            };
            let result = dispatch(
                "events.watch",
                &json!({"topics": ["log"], "service": service}),
                &ctx,
            )
            .expect("events.watch with service filter");
            assert_eq!(result["service"], service);
            sessions.push((session_id, inbox));
        }
        emit_event(
            "log",
            json!({"service": 111, "level": 4, "message": "for-111"}),
        );
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            log_events(&sessions[0].1),
            1,
            "filtered session gets its service"
        );
        assert_eq!(
            log_events(&sessions[1].1),
            0,
            "session filtered to another service must not receive the event"
        );
        // Clearing the filter (service: null) restores the
        // broadcast for that session.
        let ctx = CallCtx {
            session: Some(hub().session(sessions[1].0).unwrap()),
            ..Default::default()
        };
        dispatch(
            "events.watch",
            &json!({"topics": ["log"], "service": null}),
            &ctx,
        )
        .expect("events.watch clearing filter");
        emit_event(
            "log",
            json!({"service": 111, "level": 4, "message": "for-all"}),
        );
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            log_events(&sessions[1].1),
            1,
            "cleared filter receives broadcast"
        );
        // A wrong-typed service is invalid_params, not
        // silently ignored.
        assert!(
            dispatch(
                "events.watch",
                &json!({"topics": ["log"], "service": "111"}),
                &ctx,
            )
            .is_err(),
            "string service filter must error"
        );
        for (session_id, _) in sessions {
            hub().close(session_id);
        }
    }
}
