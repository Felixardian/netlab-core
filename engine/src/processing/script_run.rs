// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Processing {
    /// Resolve embedded source, a named resource (embedded or
    /// file/URL) or a file/URL script_path through the resource
    /// store. Load failures are explicit errors; callers skip
    /// the script and preserve the original message (SBR).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn script_source(
        &self,
        dial: Option<&ScriptDial>,
        source: &str,
        resource: &str,
        script_path: &str,
        interval: i64,
        debug: bool,
    ) -> Result<String, CoreError> {
        if !source.is_empty() {
            return Ok(source.to_string());
        }
        let spec = if !script_path.is_empty() {
            compile_resource(script_path, true, debug, interval)?
        } else {
            let scripts = self
                .scripts
                .as_ref()
                .ok_or_else(|| msg("scripts not enabled"))?;
            let entry = scripts
                .resources
                .get(resource)
                .ok_or_else(|| msg(format!("unknown script resource {resource:?}")))?;
            if entry.data_type != "file" {
                let data = decode_resource_data(entry)?;
                return String::from_utf8(data).map_err(|_| msg("script resource is not UTF-8"));
            }
            let interval = if interval > 0 {
                interval
            } else {
                entry.update_interval
            };
            compile_resource(&entry.data, true, debug, interval)?
        };
        let skip_verify = self
            .mitm
            .as_ref()
            .is_some_and(|m| m.skip_server_cert_verify);
        let data = self
            .resources
            .load(&spec, dial.cloned(), skip_verify)
            .map_err(|e| msg(format!("script loading: {e}")))?;
        String::from_utf8(data).map_err(|_| msg("script resource is not UTF-8"))
    }

    /// Run one script invocation on a dedicated thread (the
    /// QuickJS Runtime/Context are created and used only there;
    /// the synchronous rquickjs API has no parallel feature).
    /// `dial` routes $httpClient through
    /// the engine outbound graph.
    pub fn run_script(
        &self,
        invocation: ScriptInvocation,
        dial: Option<ScriptDial>,
        note: &mut dyn FnMut(&str),
    ) -> Result<ScriptResult, CoreError> {
        let notifications = Arc::new(Mutex::new(Vec::new()));
        let logs = Arc::new(Mutex::new(Vec::new()));
        let host = Arc::new(ScriptHost {
            store: self.store.clone(),
            namespace: invocation.storage_namespace.clone(),
            default_key: invocation.storage_key.clone(),
            notifications: notifications.clone(),
            logs: logs.clone(),
            http_policy: invocation.http_client.clone(),
            http_requests: Mutex::new(0),
            dial,
            skip_verify: self
                .mitm
                .as_ref()
                .is_some_and(|m| m.skip_server_cert_verify),
            done: Mutex::new(None),
            timers: Mutex::new(Vec::new()),
            next_timer: Mutex::new(1),
            http_tx: Mutex::new(None),
            http_pending: AtomicU64::new(0),
            cookies: Arc::new(Mutex::new(HashMap::new())),
        });
        let label = invocation.label.clone();
        let timeout = invocation.timeout_ms;
        let (tx, rx) = std::sync::mpsc::channel();
        let host_thread = host.clone();
        std::thread::spawn(move || {
            let result = run_script_thread(invocation, host_thread);
            let _ = tx.send(result);
        });
        let wait = if timeout > 0 {
            Duration::from_millis(timeout as u64)
        } else {
            Duration::from_secs(3600)
        };
        let result = match rx.recv_timeout(wait) {
            Ok(result) => result,
            Err(_) => Err(msg(format!("{label}: script timed out after {timeout}ms"))),
        };
        for (level, message) in logs.lock().unwrap().iter() {
            note(&format!("{label}: {message}"));
            let _ = level;
        }
        let posted: Vec<Notification> = notifications.lock().unwrap().iter().cloned().collect();
        self.notifications
            .lock()
            .unwrap()
            .extend(posted.iter().cloned());
        if let Some(notifier) = self.script_notifier.lock().unwrap().clone() {
            for notification in &posted {
                notifier(notification.clone());
            }
        }
        self.store_flush();
        result
    }
}

pub(crate) fn headers_json(message: &HttpMessage, host: Option<&str>) -> serde_json::Value {
    // Framing headers are owned by the transport and not exposed
    // to scripts (they also cannot be set via $done).
    let mut list: Vec<(String, String)> = message
        .headers
        .iter()
        .filter(|(n, _)| {
            !matches!(
                n.to_ascii_lowercase().as_str(),
                "content-length"
                    | "transfer-encoding"
                    | "trailer"
                    | "connection"
                    | "proxy-connection"
                    | "upgrade"
            )
        })
        .cloned()
        .collect();
    if let Some(host) = host {
        list.retain(|(n, _)| !n.eq_ignore_ascii_case("host"));
        list.push(("Host".into(), host.to_string()));
    }
    list.sort_by(|a, b| a.0.cmp(&b.0));
    serde_json::Value::Array(
        list.into_iter()
            .map(|(n, v)| serde_json::json!([n, v]))
            .collect(),
    )
}

pub(crate) fn run_script_thread(
    invocation: ScriptInvocation,
    host: Arc<ScriptHost>,
) -> Result<ScriptResult, CoreError> {
    let runtime = rquickjs::Runtime::new()
        .map_err(|error| msg(format!("{}: create JS runtime: {error}", invocation.label)))?;
    // goja Interrupt semantics: JS execution is interrupted at
    // the invocation deadline instead of abandoning a spinning
    // thread. Waiting on timers/$httpClient is still bounded by
    // the caller's recv_timeout in run_script.
    let interrupted = Arc::new(AtomicBool::new(false));
    if invocation.timeout_ms > 0 {
        let deadline =
            std::time::Instant::now() + Duration::from_millis(invocation.timeout_ms as u64);
        let flag = interrupted.clone();
        runtime.set_interrupt_handler(Some(Box::new(move || {
            if std::time::Instant::now() >= deadline {
                flag.store(true, Ordering::Relaxed);
                true
            } else {
                false
            }
        })));
    }
    let context = rquickjs::Context::full(&runtime)
        .map_err(|error| msg(format!("{}: create JS context: {error}", invocation.label)))?;
    context
        .with(|ctx| -> Result<(), String> {
            let register = |name: &str, result: rquickjs::Result<()>| {
                result.map_err(|error| format!("register {name}: {error}"))
            };
            let h = host.clone();
            register(
                "__sb_done",
                register_native(&ctx, "__sb_done", move |text: String| {
                    *h.done.lock().unwrap() =
                        Some(serde_json::from_str(&text).unwrap_or(serde_json::Value::Null));
                }),
            )?;
            let h = host.clone();
            register(
                "__sb_log",
                register_native(&ctx, "__sb_log", move |level: String, message: String| {
                    h.logs.lock().unwrap().push((level, message));
                }),
            )?;
            let h = host.clone();
            register(
                "__sb_store_read",
                register_native(
                    &ctx,
                    "__sb_store_read",
                    move |key: Option<String>| -> Option<String> {
                        let key = key.unwrap_or_else(|| h.default_key.clone());
                        let full = format!("{}\u{1}{key}", h.namespace);
                        h.store.lock().unwrap().get(&full).cloned()
                    },
                ),
            )?;
            let h = host.clone();
            register(
                "__sb_store_write",
                register_native(
                    &ctx,
                    "__sb_store_write",
                    move |data: Option<String>, key: Option<String>| -> bool {
                        let key = key.unwrap_or_else(|| h.default_key.clone());
                        let full = format!("{}\u{1}{key}", h.namespace);
                        let mut store = h.store.lock().unwrap();
                        match data {
                            None => {
                                store.remove(&full);
                            }
                            Some(data) => {
                                store.insert(full, data);
                            }
                        }
                        true
                    },
                ),
            )?;
            let h = host.clone();
            register(
                "__sb_notify",
                register_native(&ctx, "__sb_notify", move |text: String| {
                    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                    let get = |key: &str| {
                        value
                            .get(key)
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default()
                            .to_string()
                    };
                    h.notifications.lock().unwrap().push((
                        get("title"),
                        get("subtitle"),
                        get("body"),
                        get("url"),
                    ));
                    h.logs.lock().unwrap().push((
                        "info".into(),
                        format!(
                            "[notification] {}",
                            [get("title"), get("subtitle"), get("body")]
                                .into_iter()
                                .filter(|s| !s.trim().is_empty())
                                .collect::<Vec<_>>()
                                .join(" \u{b7} ")
                        ),
                    ));
                }),
            )?;
            register(
                "__sb_ungzip",
                register_native(&ctx, "__sb_ungzip", |text: String| -> Option<String> {
                    let data = option::base64_decode_strict(&text)?;
                    let mut decoder = flate2::read::GzDecoder::new(&data[..]);
                    let mut out = Vec::new();
                    decoder.read_to_end(&mut out).ok()?;
                    Some(base64_encode(&out))
                }),
            )?;
            let h = host.clone();
            register(
                "__sb_http",
                register_native(
                    &ctx,
                    "__sb_http",
                    move |method: String, options: String, id: f64| {
                        // Async $httpClient: a worker thread does
                        // the IO, the callback returns to this
                        // script thread's event loop
                        // (script_http.go semantics).
                        let options: serde_json::Value =
                            serde_json::from_str(&options).unwrap_or_default();
                        let id = id as u64;
                        let host = h.clone();
                        host.http_pending.fetch_add(1, Ordering::Relaxed);
                        std::thread::spawn(move || {
                            let result = script_http(&host, &method, &options);
                            host.http_pending.fetch_sub(1, Ordering::Relaxed);
                            if let Some(tx) = host.http_tx.lock().unwrap().clone() {
                                let _ = tx.send((id, result));
                            }
                        });
                    },
                ),
            )?;
            let h = host.clone();
            register(
                "__sb_timer",
                register_native(
                    &ctx,
                    "__sb_timer",
                    move |delay: f64, interval: bool| -> u32 {
                        let delay = (delay.max(0.0) as u64).max(1);
                        let mut next = h.next_timer.lock().unwrap();
                        let id = *next;
                        *next += 1;
                        h.timers.lock().unwrap().push(TimerState {
                            id,
                            due: std::time::Instant::now() + Duration::from_millis(delay),
                            delay_ms: delay,
                            interval,
                        });
                        id as u32
                    },
                ),
            )?;
            let h = host.clone();
            register(
                "__sb_clear_timer",
                register_native(&ctx, "__sb_clear_timer", move |id: f64| {
                    let id = id as u64;
                    h.timers.lock().unwrap().retain(|t| t.id != id);
                }),
            )?;
            Ok(())
        })
        .map_err(|error| msg(format!("{}: {error}", invocation.label)))?;

    // Globals ($environment/$script/$network/$argument/$request/
    // $response + extras), mirroring script.go executeScript.
    let mut globals = serde_json::Map::new();
    globals.insert(
        "$environment".into(),
        serde_json::json!({"surge-version": "SBR", "system": "Android", "language": "en"}),
    );
    globals.insert(
        "$script".into(),
        serde_json::json!({
            "name": invocation.label,
            "type": invocation.kind,
            "binaryBodyMode": invocation.binary_body,
            "startTime": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64(),
            "sessionID": format!("{:x}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos()),
        }),
    );
    globals.insert("$network".into(), invocation.network.clone());
    if !invocation.argument.is_empty() {
        globals.insert(
            "$argument".into(),
            serde_json::Value::String(invocation.argument.clone()),
        );
    }
    let body_value = |body: &[u8]| -> serde_json::Value {
        if invocation.binary_body {
            serde_json::json!({"__sb_b64": base64_encode(body)})
        } else {
            serde_json::Value::String(String::from_utf8_lossy(body).into_owned())
        }
    };
    if let Some(request) = &invocation.request {
        let host = parse_url(&request.url)
            .map(|u| authority_of(&u))
            .unwrap_or_default();
        let mut value = serde_json::Map::new();
        value.insert("url".into(), serde_json::Value::String(request.url.clone()));
        value.insert(
            "method".into(),
            serde_json::Value::String(request.method.clone()),
        );
        value.insert(
            "headers".into(),
            serde_json::json!({"__sb_headers": headers_json(request, Some(&host)), "full": invocation.full_headers}),
        );
        value.insert("id".into(), serde_json::Value::String(String::new()));
        if invocation.response.is_none() && invocation.requires_body && !request.body.is_empty() {
            value.insert("body".into(), body_value(&request.body));
        }
        globals.insert("$request".into(), serde_json::Value::Object(value));
    }
    if let Some(response) = &invocation.response {
        let mut value = serde_json::Map::new();
        value.insert("status".into(), serde_json::Value::from(response.status));
        value.insert(
            "headers".into(),
            serde_json::json!({"__sb_headers": headers_json(response, None), "full": invocation.full_headers}),
        );
        if invocation.requires_body && !response.body.is_empty() {
            value.insert("body".into(), body_value(&response.body));
        }
        globals.insert("$response".into(), serde_json::Value::Object(value));
    }
    for (name, value) in &invocation.extra_globals {
        globals.insert(name.clone(), value.clone());
    }
    let setup = format!(
        "var __sb_globals={};\nfor(var k in __sb_globals){{globalThis[k]=__sb_globals[k];}}\n\
         ['$request','$response'].forEach(function(name){{\
           var v=globalThis[name]; if(!v)return;\
           if(v.headers&&v.headers.__sb_headers)v.headers=__sb_headers_obj(v.headers.__sb_headers,v.headers.full);\
           if(v.body&&typeof v.body==='object'&&v.body.__sb_b64)v.body=__sb_b64decode(v.body.__sb_b64);\
         }});\
         if(globalThis.$message&&$message.body&&typeof $message.body==='object'&&$message.body.__sb_b64)$message.body=__sb_b64decode($message.body.__sb_b64);",
        serde_json::Value::Object(globals)
    );
    if let Err(e) = eval_js(&context, SCRIPT_PRELUDE) {
        return Err(msg(format!("{}: prelude: {e}", invocation.label)));
    }
    if let Err(e) = eval_js(&context, &setup) {
        return Err(msg(format!("{}: setup: {e}", invocation.label)));
    }
    // HTTP completions return on this channel; timers and
    // callbacks share one event loop on the script thread.
    let (http_tx, http_rx) = std::sync::mpsc::channel::<(u64, serde_json::Value)>();
    *host.http_tx.lock().unwrap() = Some(http_tx);
    let mut outcome = eval_and_drain(&runtime, &context, &host, &invocation.source);
    while host.done.lock().unwrap().is_none() {
        let now = std::time::Instant::now();
        let next_due = host.timers.lock().unwrap().iter().map(|t| t.due).min();
        let pending = host.http_pending.load(Ordering::Relaxed);
        if next_due.is_none() && pending == 0 {
            break;
        }
        let wait = match next_due {
            Some(due) => due.saturating_duration_since(now),
            None => Duration::from_millis(50),
        };
        if pending > 0 {
            match http_rx.recv_timeout(wait) {
                Ok((id, result)) => {
                    let call = format!(
                        "__sb_http_callback({id}, {})",
                        serde_json::Value::String(result.to_string())
                    );
                    outcome = eval_and_drain(&runtime, &context, &host, &call);
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    if next_due.is_none() {
                        break;
                    }
                }
            }
        } else if wait > Duration::ZERO {
            std::thread::sleep(wait);
        }
        // Run due timers in due-time, then registration order.
        // Intervals re-arm from callback completion (no burst
        // catch-up), matching script_timers.go.
        loop {
            if host.done.lock().unwrap().is_some() {
                break;
            }
            let due_timer = {
                let mut timers = host.timers.lock().unwrap();
                timers.sort_by_key(|t| (t.due, t.id));
                match timers.first() {
                    Some(timer) if timer.due <= std::time::Instant::now() => {
                        let (id, delay_ms, interval) = (timer.id, timer.delay_ms, timer.interval);
                        if !interval {
                            timers.remove(0);
                        }
                        Some((id, delay_ms, interval))
                    }
                    _ => None,
                }
            };
            let Some((id, delay_ms, interval)) = due_timer else {
                break;
            };
            outcome = eval_and_drain(&runtime, &context, &host, &format!("__sb_run_timer({id})"));
            if interval {
                let mut timers = host.timers.lock().unwrap();
                if let Some(timer) = timers.iter_mut().find(|t| t.id == id) {
                    timer.due = std::time::Instant::now() + Duration::from_millis(delay_ms.max(1));
                }
            }
        }
    }
    let done = host.done.lock().unwrap().clone();
    match done {
        Some(value) => decode_script_result(&value, &invocation),
        None if interrupted.load(Ordering::Relaxed) => Err(msg(format!(
            "{}: script timed out after {}ms",
            invocation.label, invocation.timeout_ms
        ))),
        None => match outcome {
            Ok(()) => Err(msg(format!(
                "{}: script must call $done()",
                invocation.label
            ))),
            Err(e) => Err(msg(format!("{}: {e}", invocation.label))),
        },
    }
}

pub(crate) fn decode_script_body(value: &serde_json::Value) -> Result<Vec<u8>, CoreError> {
    match value {
        serde_json::Value::String(text) => Ok(text.clone().into_bytes()),
        serde_json::Value::Object(map) => map
            .get("__sb_b64")
            .and_then(serde_json::Value::as_str)
            .and_then(option::base64_decode_strict)
            .ok_or_else(|| msg("script body must be a string")),
        _ => Err(msg("script body must be a string")),
    }
}

pub(crate) fn decode_script_headers(
    value: &serde_json::Value,
) -> Result<Vec<(String, String)>, CoreError> {
    let mut headers = Vec::new();
    match value {
        serde_json::Value::Object(map) => {
            for (name, value) in map {
                let text = value
                    .as_str()
                    .ok_or_else(|| msg("script header value must be a string"))?;
                headers.push((canonical_header(name), text.to_string()));
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                let field = item
                    .get("field")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| msg("full_headers entries need field and value"))?;
                let text = item
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| msg("script header value must be a string"))?;
                headers.push((canonical_header(field), text.to_string()));
            }
        }
        _ => return Err(msg("script headers must be an object or array")),
    }
    for (name, _) in &headers {
        if option::protected_rewrite_header(name) {
            return Err(msg(format!("script cannot change framing header {name}")));
        }
    }
    Ok(headers)
}

/// `script.go` decodeScriptResult.
pub(crate) fn decode_script_result(
    value: &serde_json::Value,
    invocation: &ScriptInvocation,
) -> Result<ScriptResult, CoreError> {
    let mut result = ScriptResult::default();
    if value.is_null() {
        return Ok(result);
    }
    let object = value
        .as_object()
        .ok_or_else(|| msg("$done expects an object"))?;
    if invocation.stream {
        // script_stream.go: only body/drop/abort/inject.
        for key in object.keys() {
            if !matches!(key.as_str(), "body" | "drop" | "abort" | "inject") {
                return Err(msg(format!("unsupported stream $done field {key:?}")));
            }
        }
        if let Some(field) = object.get("body") {
            result.body = Some(decode_script_body(field)?);
        }
        if let Some(field) = object.get("drop") {
            result.drop = field
                .as_bool()
                .ok_or_else(|| msg("drop must be a boolean"))?;
        }
        if let Some(field) = object.get("abort") {
            result.abort = field
                .as_bool()
                .ok_or_else(|| msg("abort must be a boolean"))?;
        }
        if let Some(field) = object.get("inject") {
            let items = field
                .as_array()
                .ok_or_else(|| msg("inject must be an array"))?;
            for item in items {
                let direction = item
                    .get("direction")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if !matches!(direction.as_str(), "" | "client" | "server") {
                    return Err(msg(format!("invalid inject direction {direction:?}")));
                }
                let opcode = item
                    .get("opcode")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(-1);
                if !(-1..=15).contains(&opcode) {
                    return Err(msg("inject opcode out of range"));
                }
                let body = item
                    .get("body")
                    .map(decode_script_body)
                    .transpose()?
                    .unwrap_or_default();
                result.injects.push((direction, opcode as u8, body));
                // opcode -1 (inherit) is stored as 0xFF sentinel
                // via wrapping; normalize below.
                if opcode < 0 {
                    let last = result.injects.last_mut().unwrap();
                    last.1 = 0xFF;
                }
            }
        }
        return Ok(result);
    }
    let is_response = invocation.response.is_some();
    for key in object.keys() {
        let allowed = match key.as_str() {
            "headers" | "body" | "abort" => true,
            "url" | "method" | "response" => !is_response,
            "status" => is_response,
            _ => false,
        };
        if !allowed {
            return Err(msg(format!("unsupported $done field {key:?}")));
        }
    }
    if let Some(abort) = object.get("abort") {
        result.abort = abort
            .as_bool()
            .ok_or_else(|| msg("abort must be a boolean"))?;
    }
    for key in ["url", "method"] {
        if let Some(field) = object.get(key) {
            let text = field
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| msg(format!("invalid script {key}")))?;
            if key == "url" {
                result.url = Some(text.to_string());
            } else {
                result.method = Some(text.to_string());
            }
        }
    }
    if let Some(field) = object.get("status") {
        let status = field
            .as_i64()
            .filter(|s| (200..=999).contains(s))
            .ok_or_else(|| msg("script status must be an integer between 200 and 999"))?;
        result.status = Some(status as u16);
    }
    if let Some(field) = object.get("body") {
        if !invocation.requires_body {
            return Err(msg("returning body requires requires_body=true"));
        }
        result.body = Some(decode_script_body(field)?);
    }
    if let Some(field) = object.get("headers") {
        result.headers = Some(decode_script_headers(field)?);
    }
    if let Some(field) = object.get("response") {
        let mock = field
            .as_object()
            .ok_or_else(|| msg("script response must be an object"))?;
        for key in mock.keys() {
            if !matches!(key.as_str(), "status" | "headers" | "body") {
                return Err(msg(format!("unsupported mock response field {key:?}")));
            }
        }
        let status = mock
            .get("status")
            .map(|v| {
                v.as_i64()
                    .filter(|s| (200..=999).contains(s))
                    .map(|s| s as u16)
                    .ok_or_else(|| msg("script status must be an integer between 200 and 999"))
            })
            .transpose()?
            .unwrap_or(200);
        let headers = mock
            .get("headers")
            .map(decode_script_headers)
            .transpose()?
            .unwrap_or_default();
        let body = mock
            .get("body")
            .map(decode_script_body)
            .transpose()?
            .unwrap_or_default();
        result.response = Some(local_response(status, headers, body));
    }
    Ok(result)
}
