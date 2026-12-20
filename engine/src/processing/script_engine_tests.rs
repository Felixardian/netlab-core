use super::*;

fn run(source: &str, timeout_ms: i64, requires_body: bool) -> Result<ScriptResult, CoreError> {
    let host = Arc::new(ScriptHost {
        store: Arc::new(Mutex::new(HashMap::new())),
        namespace: "test".into(),
        default_key: "default".into(),
        notifications: Arc::new(Mutex::new(Vec::new())),
        logs: Arc::new(Mutex::new(Vec::new())),
        http_policy: None,
        http_requests: Mutex::new(0),
        dial: None,
        skip_verify: false,
        done: Mutex::new(None),
        timers: Mutex::new(Vec::new()),
        next_timer: Mutex::new(1),
        http_tx: Mutex::new(None),
        http_pending: AtomicU64::new(0),
        cookies: Arc::new(Mutex::new(HashMap::new())),
    });
    run_script_thread(
        ScriptInvocation {
            label: "test".into(),
            kind: "generic".into(),
            source: source.into(),
            argument: String::new(),
            timeout_ms,
            binary_body: false,
            request: None,
            response: None,
            requires_body,
            full_headers: false,
            http_client: None,
            storage_namespace: "test".into(),
            storage_key: "default".into(),
            extra_globals: Vec::new(),
            network: serde_json::json!({}),
            stream: false,
        },
        host,
    )
}

#[test]
fn promise_store_and_timer() {
    run(
        "$persistentStore.write('v', 'k');\
         Promise.resolve().then(() => {\
           if ($persistentStore.read('k') !== 'v') throw new Error('store');\
           if ($persistentStore.read('missing') !== null) throw new Error('null');\
           setTimeout(() => $done({}), 1);\
         });",
        5000,
        false,
    )
    .unwrap();
}

#[test]
fn async_await_done_body() {
    let result = run(
        "(async () => { await Promise.resolve(); $done({body: 'ok'}); })();",
        5000,
        true,
    )
    .unwrap();
    assert_eq!(result.body.as_deref(), Some(b"ok".as_slice()));
}

#[test]
fn error_and_missing_done_surface() {
    let error = run("throw new Error('boom');", 5000, false).unwrap_err();
    assert!(error.to_string().contains("boom"), "{error}");
    let error = run("1 + 1;", 5000, false).unwrap_err();
    assert!(error.to_string().contains("must call $done()"), "{error}");
}

#[test]
fn runaway_script_is_interrupted_at_timeout() {
    let error = run("while (true) {}", 100, false).unwrap_err();
    assert!(
        error.to_string().contains("script timed out after 100ms"),
        "{error}"
    );
}
