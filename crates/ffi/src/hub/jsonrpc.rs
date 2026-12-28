#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

/// Whether a JSON message object carries a top-level `id`
/// key (request) or not (notification), without parsing the
/// whole message on the caller's thread. Only the bound
/// classification in `Hub::send` uses this; dispatch parses
/// the message properly. Malformed input reports `true`
/// (request) so it still gets its parse-error response
/// subject to the total bound.
pub(super) fn message_has_top_level_id(bytes: &[u8]) -> bool {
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

pub(super) fn respond_error(session: &Session, id: &Value, error: &HubError) {
    let message = json!({"jsonrpc": "2.0", "id": id, "error": error.to_value()});
    if !session.deliver(message.to_string().into_bytes()) {
        hub().close(session.id);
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
pub(super) fn handle_one(
    session: &Arc<Session>,
    parsed: Value,
    dispatch: &impl Fn(&str, &Value, &CallCtx) -> HubResult,
    responses: &mut Vec<Value>,
) {
    let Value::Object(mut object) = parsed else {
        responses.push(error_response(
            &Value::Null,
            &invalid_request("message must be a JSON object"),
        ));
        return;
    };
    // Dispatch is synchronous within this message. Borrow the parsed fields
    // here; the in-flight keys and queued response still own their data.
    let id = match object.get("id") {
        Some(id) if valid_id(id) => Some(id),
        Some(_) => {
            responses.push(error_response(
                &Value::Null,
                &invalid_request("id must be a string, integer, or null"),
            ));
            return;
        }
        None => None,
    };
    let reply_id = id.unwrap_or(&Value::Null);
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        if id.is_some() {
            responses.push(error_response(
                reply_id,
                &invalid_request("jsonrpc must be \"2.0\""),
            ));
        }
        return;
    }
    for key in object.keys() {
        if !matches!(key.as_str(), "jsonrpc" | "id" | "method" | "params") {
            if id.is_some() {
                responses.push(error_response(
                    reply_id,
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
    else {
        if id.is_some() {
            responses.push(error_response(
                reply_id,
                &invalid_request("message has no method"),
            ));
        }
        return;
    };
    let empty = json!({});
    let params = object.get("params").unwrap_or(&empty);
    if !params.is_object() && !params.is_null() {
        if id.is_some() {
            responses.push(error_response(
                reply_id,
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
                        reply_id,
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
                reply_id,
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
    if let Some(id) = id {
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
    let mut inflight_guard = id.map(|id| InflightGuard {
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
        dispatch(method, params, &ctx)
    })) {
        Ok(result) => result,
        Err(payload) => Err(HubError::internal_panic(method, &*payload)),
    };

    if let Some(id) = id {
        if let Some(guard) = &mut inflight_guard {
            guard.release();
        }
        if !cancel_flag.load(Ordering::SeqCst) && !session.is_closed() {
            responses.push(match result {
                Ok(result) => {
                    // Reuse the validated envelope and move the result instead of
                    // serializing it back into a new Value. Never echo request fields.
                    object.retain(|name, _| matches!(name.as_str(), "jsonrpc" | "id"));
                    object.insert("result".into(), result);
                    Value::Object(object)
                }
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

    #[test]
    fn successful_replies_keep_only_protocol_fields_and_owned_result() {
        let (session, inbox) = session();
        let payload = json!({"items": [null, 1, {"text": "λ\n\""}], "method": "nested"});
        let requests = json!([
            {"params":{"private_marker":"omit"},"id":"α\n\"","method":"read","jsonrpc":"2.0"},
            {"method":"read","jsonrpc":"2.0","id":null,"params":null},
            {"jsonrpc":"2.0","method":"notify","params":{}},
            {"jsonrpc":"2.0","id":u64::MAX,"method":"read"},
            {"jsonrpc":"2.0","id":-7,"method":"read","params":{"nested":[1,2]}}
        ]);
        handle_message_with(
            &session,
            &serde_json::to_vec(&requests).unwrap(),
            |_, _, _| Ok(payload.clone()),
        );
        let got = wait(&inbox, 1);
        let expected = [json!("α\n\""), Value::Null, json!(u64::MAX), json!(-7)]
            .into_iter()
            .map(|id| json!({"jsonrpc":"2.0","id":id,"result":payload}))
            .collect::<Vec<_>>();
        assert_eq!(got, vec![Value::Array(expected)]);
        assert!(session.inflight.lock().unwrap().is_empty());
    }
}
