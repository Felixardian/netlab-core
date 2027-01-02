//! Hub-mode tests: session message dispatch through the C
//! callback entries, event subscriptions, handle lifecycle,
//! adopted TUN descriptors, and the deprecated shim
//! forwarding through the same dispatch.

use serde_json::{json, Value};
use singbox_ffi::*;
use std::ffi::{c_char, c_void, CString};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Mutex;
use std::time::Duration;

struct Client {
    session: u64,
    inbox: Receiver<Value>,
    events: Mutex<Vec<Value>>,
    next_id: AtomicU64,
    // Keeps the sender box alive until release runs.
    _sender: *mut Sender<Value>,
}

unsafe extern "C" fn deliver(user_data: *mut c_void, data: *const u8, len: usize) -> bool {
    // SAFETY: user_data is the boxed Sender from Client::open.
    let sender = unsafe { &*(user_data as *const Sender<Value>) };
    // SAFETY: bytes valid for the call.
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    let value: Value = serde_json::from_slice(bytes).expect("hub message is JSON");
    sender.send(value).is_ok()
}

unsafe extern "C" fn release(user_data: *mut c_void) {
    // SAFETY: the box from Client::open, released once.
    drop(unsafe { Box::from_raw(user_data as *mut Sender<Value>) });
}

impl Client {
    fn open() -> Client {
        let (sender, inbox) = channel();
        let sender = Box::into_raw(Box::new(sender));
        // SAFETY: callbacks + user_data per contract.
        let session =
            unsafe { sbffi_hub_open_callback(Some(deliver), sender as *mut c_void, Some(release)) };
        assert_ne!(session, 0);
        Client {
            session,
            inbox,
            events: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(0),
            _sender: sender,
        }
    }

    fn send_raw(&self, text: &str) {
        // SAFETY: text bytes valid for the call.
        let ok = unsafe { sbffi_hub_send(self.session, text.as_ptr(), text.len()) };
        assert_eq!(ok, 1, "hub send refused");
    }

    /// Next message, stashing events; panics on timeout.
    fn next_response(&self, id: u64) -> Value {
        loop {
            let message = self
                .inbox
                .recv_timeout(Duration::from_secs(30))
                .expect("hub response timeout");
            if message.get("method").is_some() {
                self.events.lock().unwrap().push(message);
                continue;
            }
            if message["id"].as_u64() == Some(id) || message["id"].is_null() {
                return message;
            }
        }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, Value> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        self.send_raw(
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string(),
        );
        let response = self.next_response(id);
        if let Some(error) = response.get("error") {
            Err(error.clone())
        } else {
            Ok(response["result"].clone())
        }
    }

    fn call_ok(&self, method: &str, params: Value) -> Value {
        self.call(method, params)
            .unwrap_or_else(|error| panic!("{method} failed: {error}"))
    }

    fn wait_event(&self, topic: &str) -> Value {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            {
                let mut events = self.events.lock().unwrap();
                if let Some(index) = events
                    .iter()
                    .position(|e| e["method"] == format!("events.{topic}"))
                {
                    return events.remove(index);
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "event {topic} timeout"
            );
            match self.inbox.recv_timeout(Duration::from_millis(200)) {
                Ok(message) => self.events.lock().unwrap().push(message),
                Err(_) => continue,
            }
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        sbffi_hub_close(self.session);
    }
}

const CONFIG: &str = r#"{
  "log": {"level": "info"},
  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}],
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "block", "tag": "block"},
    {"type": "selector", "tag": "sel", "outbounds": ["direct", "block"], "default": "direct"}
  ],
  "route": {"rules": [{"clash_mode": ["Global"], "outbound": "block"}], "final": "sel"},
  "experimental": {"clash_api": {"external_controller": "127.0.0.1:0", "default_mode": "Rule"}}
}"#;

#[test]
fn hub_hello_and_protocol_errors() {
    let client = Client::open();
    let hello = client.call_ok("core.hello", json!({}));
    let methods: Vec<&str> = hello["methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    // Advertised methods only: the 16 removed-processing
    // stubs dispatch but are not advertised (see
    // UNADVERTISED_REMOVED_METHODS). Hub-native additions
    // include service.tailscaleStatus, service.stunTest,
    // service.resetNetwork and the nine remote.* methods.
    assert_eq!(methods.len(), 97, "{methods:?}");
    for removed in [
        "config.describeModule",
        "service.mitmGenerateCa",
        "service.processingStatus",
        "ui.generateCaptureCa",
        "ui.stopCapture",
    ] {
        assert!(!methods.contains(&removed), "{removed} still advertised");
    }
    for expected in [
        "service.create",
        "service.fetchRouted",
        "service.memoryStats",
        "service.clearMemoryCaches",
        "service.trimMemory",
        "service.fetchViaOutbound",
        "service.urlTest",
        "service.stunTest",
        "service.tailscaleStatus",
        "service.resetNetwork",
        "ui.dnsCache",
        "ui.addConfigNodes",
        "warpTask.register",
        "remote.connect",
        "remote.snapshot",
        "remote.disconnect",
        "events.watch",
        "tun.adoptFd",
        "core.freeString",
    ] {
        assert!(methods.contains(&expected), "missing {expected}");
    }
    assert_eq!(hello["hub_version"], 1);

    let version = client.call_ok("core.version", json!({}));
    assert!(version["version"].as_str().unwrap().contains("sing-box"));
    let abi = client.call_ok("core.abiVersion", json!({}));
    assert_eq!(abi["abi_version"], 4);
    assert_eq!(client.call_ok("core.freeString", json!({})), json!({}));

    // Unknown method / bad params / unimplemented feature.
    let error = client.call("service.nope", json!({})).unwrap_err();
    assert_eq!(error["data"]["kind"], "method_not_found");
    let error = client.call("config.check", json!({})).unwrap_err();
    assert_eq!(error["data"]["kind"], "invalid_params");
    assert_eq!(error["data"]["legacy_code"], 2);
    let error = client
        .call(
            "core.unimplemented",
            json!({"feature": "network quality test"}),
        )
        .unwrap_err();
    assert!(error["message"]
        .as_str()
        .unwrap()
        .contains("not implemented"));

    // Parse error answers with a null id; session goes on.
    client.send_raw("{not json");
    let response = client.next_response(0);
    assert!(response["id"].is_null());
    assert_eq!(response["error"]["data"]["kind"], "parse_error");
    client.call_ok("core.hello", json!({}));

    // Notification (no id) runs without a response.
    client.send_raw(&json!({"method": "core.hello", "params": {}}).to_string());
    client.call_ok("core.version", json!({}));
}

#[test]
fn hub_config_and_ui_document_methods() {
    let client = Client::open();
    client.call_ok("config.check", json!({"config": CONFIG}));
    let formatted = client.call_ok("config.format", json!({"config": CONFIG}));
    assert!(formatted.as_str().unwrap().contains("\"inbounds\""));
    let has_tun = client.call_ok("config.hasTunInbound", json!({"config": CONFIG}));
    assert_eq!(has_tun["value"], false);
    let needs = client.call_ok("config.needsMitmCa", json!({"config": CONFIG}));
    assert_eq!(needs["value"], false);
    assert_eq!(
        client.call_ok("config.modules", json!({"config": CONFIG})),
        json!("[]")
    );

    let default_config = client.call_ok("ui.defaultConfig", json!({}));
    client.call_ok(
        "config.check",
        json!({"config": default_config.as_str().unwrap()}),
    );
    let providers = client.call_ok("ui.listConfigProviders", json!({"config": CONFIG}));
    assert!(providers.as_str().is_some());
    let lan = client.call_ok(
        "ui.setLanProxyEnabled",
        json!({"config": CONFIG, "enabled": false, "initial_port": 0}),
    );
    assert!(lan.as_str().is_some());
    let listeners = client.call_ok(
        "ui.readLanProxyListeners",
        json!({"config": CONFIG, "interface_addresses": "[]"}),
    );
    assert!(listeners.as_str().is_some());
    client.call_ok("ui.removeRetiredCaptureOptions", json!({"config": CONFIG}));
    // base64 of "{}" decodes as a profile document or errors
    // explicitly; either proves the bytes path.
    match client.call("ui.decodeProfileContent", json!({"data_base64": "e30="})) {
        Ok(_) => {}
        Err(error) => assert_ne!(error["data"]["kind"], "method_not_found"),
    }
    let error = client
        .call("ui.decodeProfileContent", json!({"data_base64": "!!"}))
        .unwrap_err();
    assert_eq!(error["data"]["kind"], "invalid_params");

    // Removed processing surface: explicit errors, inert
    // where the shim was inert.
    for (method, params) in [
        ("service.mitmGenerateCa", json!({})),
        (
            "config.describeModule",
            json!({"config": CONFIG, "id": "x"}),
        ),
        ("config.modulePanels", json!({"config": CONFIG})),
        (
            "ui.generateCaptureCa",
            json!({"public_key_der_base64": "AA=="}),
        ),
        (
            "ui.describeProfileModule",
            json!({"config": CONFIG, "id": "x"}),
        ),
        ("ui.describeProfileModulePanels", json!({"config": CONFIG})),
    ] {
        let error = client.call(method, params).unwrap_err();
        assert!(
            error["message"].as_str().unwrap().contains("removed"),
            "{method}: {error}"
        );
    }
    client.call_ok("ui.stopCapture", json!({}));
    let capture = client.call_ok("ui.readCaptureStatus", json!({"service": 0}));
    assert!(capture.as_str().unwrap().contains("\"active\":false"));
    let processing = client.call_ok("service.processingStatus", json!({"service": 0}));
    assert!(processing.as_str().unwrap().contains("\"active\":false"));
}

#[test]
fn hub_service_lifecycle_and_events() {
    let client = Client::open();
    client.call_ok(
        "events.watch",
        json!({"topics": ["log", "clash_mode", "select"]}),
    );
    let error = client
        .call("events.watch", json!({"topics": ["bogus"]}))
        .unwrap_err();
    assert_eq!(error["data"]["kind"], "invalid_params");

    let created = client.call_ok(
        "service.create",
        json!({"config": CONFIG, "platform": "none"}),
    );
    let service = created["service"].as_u64().unwrap();
    assert_ne!(service, 0);
    client.call_ok(
        "service.setWorkingDirectory",
        json!({"service": service, "directory": std::env::temp_dir().to_string_lossy()}),
    );
    client.call_ok("service.start", json!({"service": service}));
    // Double start errors explicitly, like the shim did.
    assert!(client
        .call("service.start", json!({"service": service}))
        .is_err());

    let status: Value = serde_json::from_str(
        client
            .call_ok("service.status", json!({"service": service}))
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(status["started_at"].as_i64().unwrap() > 0);
    let started = client.call_ok("service.startedAt", json!({"service": service}));
    assert!(started["started_at"].as_i64().unwrap() > 0);

    let groups: Value = serde_json::from_str(
        client
            .call_ok("service.groups", json!({"service": service}))
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(groups.as_array().unwrap().iter().any(|g| g["tag"] == "sel"));
    client.call_ok("service.outbounds", json!({"service": service}));
    client.call_ok("service.providers", json!({"service": service}));
    client.call_ok("service.ruleSets", json!({"service": service}));
    let connections: Value = serde_json::from_str(
        client
            .call_ok("service.connections", json!({"service": service}))
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        status["connections"].as_u64().unwrap() as usize,
        connections.as_array().unwrap().len()
    );
    // Memory page snapshot: live counts from engine state;
    // no TUN/fakeip in this config, so those fields are
    // omitted rather than fabricated.
    let memory: Value = serde_json::from_str(
        client
            .call_ok("service.memoryStats", json!({"service": service}))
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(memory["routeRules"], 1, "{memory}");
    assert_eq!(memory["ruleSets"], 0, "{memory}");
    assert!(memory["connections"].is_number(), "{memory}");
    assert!(memory["natSlots"].is_number(), "{memory}");
    assert!(
        memory["dnsCacheCapacity"].as_u64().unwrap() >= 1024,
        "{memory}"
    );
    assert!(memory["logBounded"]["ringEntries"].is_number(), "{memory}");
    assert!(memory["logBounded"]["ringEvicted"].is_number(), "{memory}");
    assert!(
        memory["logBounded"]["fileWriteErrors"].is_number(),
        "{memory}"
    );
    assert!(memory.get("udpFlows").is_none(), "{memory}");
    assert!(memory.get("fakeIpV4Used").is_none(), "{memory}");
    assert!(memory.get("sharedIdleBufferBytes").is_none(), "{memory}");
    let cleared: Value = serde_json::from_str(
        client
            .call_ok("service.clearMemoryCaches", json!({"service": service}))
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(cleared["releasedBytesEstimate"].is_number(), "{cleared}");
    let memory: Value = serde_json::from_str(
        client
            .call_ok("service.memoryStats", json!({"service": service}))
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(memory["dnsCacheEntries"], 0, "{memory}");
    client.call_ok("service.closeConnections", json!({"service": service}));
    client.call_ok("ui.listProviders", json!({"service": service}));
    client.call_ok("ui.listDnsTransports", json!({"service": service}));
    let page: Value = serde_json::from_str(
        client
            .call_ok("ui.dnsCache", json!({"service": service, "limit": 0}))
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(page["entries"], json!([]));
    assert_eq!(page["total"], 0);
    for bad in [
        json!({"service":service,"limit":129}),
        json!({"service":service,"offset":-1}),
    ] {
        assert!(client.call("ui.dnsCache", bad).is_err());
    }
    client.call_ok("ui.clearDnsCache", json!({"service": service}));
    let route = client.call_ok(
        "ui.testRouteMatch",
        json!({"service": service, "request": "{\"target\":\"example.com\"}"}),
    );
    assert!(route.as_str().is_some());

    // Selector switch pushes a select event.
    client.call_ok(
        "service.selectOutbound",
        json!({"service": service, "group": "sel", "member": "block"}),
    );
    let event = client.wait_event("select");
    assert_eq!(event["params"]["group"], "sel");
    assert_eq!(event["params"]["member"], "block");
    assert_eq!(event["params"]["service"], service);
    client.call_ok(
        "service.selectOutbound",
        json!({"service": service, "group": "sel", "member": "direct"}),
    );
    let _ = client.wait_event("select");

    // Clash mode switch pushes clash_mode; query agrees.
    client.call_ok(
        "service.setClashMode",
        json!({"service": service, "mode": "Global"}),
    );
    let event = client.wait_event("clash_mode");
    assert_eq!(event["params"]["mode"], "Global");
    let clash: Value = serde_json::from_str(
        client
            .call_ok("service.clashMode", json!({"service": service}))
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(clash["mode"], "Global");
    client.call_ok(
        "service.setClashMode",
        json!({"service": service, "mode": "Rule"}),
    );
    let _ = client.wait_event("clash_mode");

    // Host log injection arrives as a log event.
    client.call_ok(
        "service.writeLog",
        json!({"service": service, "level": 4, "message": "hub says hi"}),
    );
    loop {
        let event = client.wait_event("log");
        if event["params"]["message"]
            .as_str()
            .unwrap()
            .contains("hub says hi")
        {
            break;
        }
    }
    client.call_ok("service.clearLogs", json!({"service": service}));
    client.call_ok("service.refreshPlatformState", json!({"service": service}));
    client.call_ok("service.resetNetwork", json!({"service": service}));
    client.call_ok(
        "service.updateHostEnvironment",
        json!({"service": service, "environment_json": "{}"}),
    );
    client.call_ok(
        "service.updateDefaultInterface",
        json!({"service": service, "interface_name": "lo", "interface_index": 1,
               "interface_type": 3, "is_expensive": false, "is_constrained": false}),
    );
    // Inert removed-processing calls still succeed.
    client.call_ok(
        "service.setMitmCa",
        json!({"service": service, "cert_pem": "", "key_pem": ""}),
    );
    client.call_ok(
        "service.setProcessingDirectory",
        json!({"service": service, "directory": "/tmp"}),
    );
    client.call_ok(
        "service.notifyScriptEvent",
        json!({"service": service, "event": "boot"}),
    );
    let handler = client.call_ok(
        "ui.setScriptNotificationHandler",
        json!({"service": service}),
    );
    assert_eq!(handler["topic"], "script_notification");
    let error = client
        .call(
            "service.runScriptTask",
            json!({"service": service, "kind": "cron", "index": 0}),
        )
        .unwrap_err();
    assert!(error["message"].as_str().unwrap().contains("removed"));

    // Status subscription pushes periodic events.status.
    client.call_ok(
        "events.watch",
        json!({"topics": ["status"], "service": service, "interval_ms": 200}),
    );
    let event = client.wait_event("status");
    assert_eq!(event["params"]["service"], service);
    assert!(event["params"]["status"]["traffic_up"].is_number());
    client.call_ok("events.unwatch", json!({"topics": ["status"]}));

    client.call_ok("service.stop", json!({"service": service}));
    client.call_ok("service.destroy", json!({"service": service}));
    // Destroyed handle is unknown now, not a crash.
    let error = client
        .call("service.status", json!({"service": service}))
        .unwrap_err();
    assert_eq!(error["data"]["kind"], "invalid_argument");
    // Destroying 0 is the legacy NULL no-op.
    client.call_ok("service.destroy", json!({"service": 0}));
}

#[test]
fn hub_task_handles() {
    let client = Client::open();
    let warp = client.call_ok("warpTask.create", json!({}))["task"]
        .as_u64()
        .unwrap();
    assert_ne!(warp, 0);
    client.call_ok("warpTask.close", json!({"task": warp}));
    client.call_ok("warpTask.destroy", json!({"task": warp}));
    let error = client
        .call("warpTask.close", json!({"task": warp}))
        .unwrap_err();
    assert_eq!(error["data"]["kind"], "invalid_argument");

    let http = client.call_ok("httpTask.create", json!({}))["task"]
        .as_u64()
        .unwrap();
    client.call_ok("httpTask.close", json!({"task": http}));
    client.call_ok("httpTask.destroy", json!({"task": http}));
}

#[cfg(unix)]
#[test]
fn hub_adopt_fd_tun_start() {
    let client = Client::open();
    let config = r#"{
      "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/24"], "mtu": 1500}],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let created = client.call_ok(
        "service.create",
        json!({"config": config, "platform": "none"}),
    );
    let service = created["service"].as_u64().unwrap();

    // Without an adopted fd or open_tun callback, start
    // errors explicitly.
    let error = client
        .call("service.start", json!({"service": service}))
        .unwrap_err();
    assert!(
        error["message"].as_str().unwrap().contains("open_tun"),
        "{error}"
    );

    let (host, kernel) = std::os::unix::net::UnixDatagram::pair().expect("socketpair");
    use std::os::fd::IntoRawFd;
    let fd_handle = sbffi_hub_adopt_fd(kernel.into_raw_fd());
    assert_ne!(fd_handle, 0);
    client.call_ok(
        "tun.adoptFd",
        json!({"service": service, "tag": "tun-in", "fd_handle": fd_handle}),
    );
    client.call_ok("service.start", json!({"service": service}));
    client.call_ok("service.stop", json!({"service": service}));
    client.call_ok("service.destroy", json!({"service": service}));
    drop(host);
}

#[test]
fn shim_forwards_through_hub_dispatch() {
    // The deprecated C surface still works and shares the
    // hub handle registry: a shim-created service can be
    // named by id from a hub session and vice versa.
    let config = CString::new(CONFIG).unwrap();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: C shim contract.
    let service = unsafe { sbffi_service_create(config.as_ptr(), std::ptr::null(), &mut err) };
    assert!(!service.is_null());
    // SAFETY: C shim contract.
    let code = unsafe { sbffi_service_start(service, &mut err) };
    assert_eq!(code, SBFFI_OK);
    let mut out: *mut c_char = std::ptr::null_mut();
    // SAFETY: C shim contract.
    let code = unsafe { sbffi_status(service, &mut out, &mut err) };
    assert_eq!(code, SBFFI_OK);
    assert!(!out.is_null());
    // SAFETY: out came from the shim.
    unsafe { sbffi_free_string(out) };
    // SAFETY: C shim contract.
    unsafe { sbffi_service_destroy(service) };
    // NULL destroy stays a no-op.
    // SAFETY: C shim contract.
    unsafe { sbffi_service_destroy(std::ptr::null_mut()) };
}

#[test]
fn hub_every_method_dispatches() {
    // Smoke: every advertised method routes to an
    // implementation (empty params may fail validation or
    // the operation itself, but never method_not_found).
    let client = Client::open();
    let hello = client.call_ok("core.hello", json!({}));
    let methods: Vec<String> = hello["methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_string())
        .collect();
    for method in methods {
        if let Err(error) = client.call(&method, json!({})) {
            assert_ne!(
                error["data"]["kind"], "method_not_found",
                "{method} did not dispatch"
            );
        }
    }
}

#[test]
fn shim_raw_pointers_are_validated_through_the_registry() {
    // The shim's raw pointers are borrowed tokens naming a
    // registry entry, never ownership: unknown, destroyed,
    // or wrong-kind pointers must error / no-op instead of
    // being dereferenced or freed.
    let mut err: *mut c_char = std::ptr::null_mut();
    let mut task: *mut SbHttpTask = std::ptr::null_mut();
    // SAFETY: C shim contract.
    let code = unsafe { sbffi_ui_http_task_create(&mut task, &mut err) };
    assert_eq!(code, SBFFI_OK);
    assert!(!task.is_null());

    // Wrong kind: a task pointer is not a service. Status
    // must refuse it, and destroying it as a service must
    // not free it.
    let mut out: *mut c_char = std::ptr::null_mut();
    // SAFETY: deliberately wrong-kind pointer; the shim must
    // reject it through the registry, not dereference it.
    let code = unsafe { sbffi_status(task as *mut SbService, &mut out, &mut err) };
    assert_eq!(code, SBFFI_INVALID);
    if !err.is_null() {
        // SAFETY: err came from the shim.
        unsafe { sbffi_free_string(err) };
        err = std::ptr::null_mut();
    }
    // SAFETY: wrong-kind destroy must be a no-op.
    unsafe { sbffi_service_destroy(task as *mut SbService) };

    // A foreign allocation the registry never issued:
    // destroying it must not free memory we still own.
    let foreign = Box::into_raw(Box::new(0x5a5au64));
    // SAFETY: foreign pointer; registry must reject it.
    unsafe { sbffi_ui_http_task_destroy(foreign as *mut SbHttpTask) };
    // SAFETY: still ours if the shim did not free it.
    assert_eq!(unsafe { *foreign }, 0x5a5a);
    // SAFETY: reclaiming our own allocation exactly once.
    drop(unsafe { Box::from_raw(foreign) });

    // Destroy once for real; a second destroy and any later
    // use are refused, not double-free / use-after-free.
    // SAFETY: C shim contract.
    unsafe { sbffi_ui_http_task_destroy(task) };
    // SAFETY: double destroy must be a no-op.
    unsafe { sbffi_ui_http_task_destroy(task) };
    let url = CString::new("https://example.com/").unwrap();
    let ua = CString::new("test").unwrap();
    // SAFETY: use after destroy must be refused.
    let code = unsafe {
        sbffi_ui_http_task_profile_get(task, url.as_ptr(), ua.as_ptr(), &mut out, &mut err)
    };
    assert_eq!(code, SBFFI_INVALID);
    if !err.is_null() {
        // SAFETY: err came from the shim.
        unsafe { sbffi_free_string(err) };
        err = std::ptr::null_mut();
    }

    // Same for services: use-after-destroy and double
    // destroy through the shim are refused / no-op.
    let config = CString::new(CONFIG).unwrap();
    // SAFETY: C shim contract.
    let service = unsafe { sbffi_service_create(config.as_ptr(), std::ptr::null(), &mut err) };
    assert!(!service.is_null());
    // SAFETY: C shim contract.
    unsafe { sbffi_service_destroy(service) };
    // SAFETY: double destroy must be a no-op.
    unsafe { sbffi_service_destroy(service) };
    // SAFETY: use after destroy must be refused.
    let code = unsafe { sbffi_status(service, &mut out, &mut err) };
    assert_eq!(code, SBFFI_INVALID);
    if !err.is_null() {
        // SAFETY: err came from the shim.
        unsafe { sbffi_free_string(err) };
    }
}

// --- E5: session delivery must not hold a lock across the
// host receiver, and a slow receiver must not block senders.

struct ReentrantState {
    session: std::sync::atomic::AtomicU64,
    reentered: std::sync::atomic::AtomicBool,
    inbox: Sender<Value>,
    released: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

unsafe extern "C" fn reentrant_deliver(
    user_data: *mut c_void,
    data: *const u8,
    len: usize,
) -> bool {
    // SAFETY: user_data is the boxed ReentrantState.
    let state = unsafe { &*(user_data as *const ReentrantState) };
    // SAFETY: bytes valid for the call.
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    let value: Value = serde_json::from_slice(bytes).expect("hub message is JSON");
    let _ = state.inbox.send(value);
    if !state
        .reentered
        .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        // Reenter the hub synchronously from inside the
        // receiver: an oversized message is answered
        // payload_too_large on this very call stack, which
        // must enqueue behind the current delivery instead
        // of deadlocking on a delivery lock.
        let oversize = vec![b'x'; 64 * 1024 * 1024 + 1];
        let session = state.session.load(std::sync::atomic::Ordering::SeqCst);
        // SAFETY: oversize buffer valid for the call.
        let ok = unsafe { sbffi_hub_send(session, oversize.as_ptr(), oversize.len()) };
        assert_eq!(ok, 1);
    }
    true
}

unsafe extern "C" fn reentrant_release(user_data: *mut c_void) {
    // SAFETY: the boxed ReentrantState, released once.
    let state = unsafe { Box::from_raw(user_data as *mut ReentrantState) };
    state
        .released
        .store(true, std::sync::atomic::Ordering::SeqCst);
}

#[test]
fn hub_receiver_may_reenter_hub_send() {
    let (inbox_tx, inbox) = channel::<Value>();
    let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let state = Box::into_raw(Box::new(ReentrantState {
        session: std::sync::atomic::AtomicU64::new(0),
        reentered: std::sync::atomic::AtomicBool::new(false),
        inbox: inbox_tx,
        released: released.clone(),
    }));
    // SAFETY: callbacks + user_data per contract.
    let session = unsafe {
        sbffi_hub_open_callback(
            Some(reentrant_deliver),
            state as *mut c_void,
            Some(reentrant_release),
        )
    };
    assert_ne!(session, 0);
    // SAFETY: state lives until release runs.
    unsafe { &*state }
        .session
        .store(session, std::sync::atomic::Ordering::SeqCst);
    let hello =
        json!({"jsonrpc": "2.0", "id": 1, "method": "core.hello", "params": {}}).to_string();
    // SAFETY: hello bytes valid for the call.
    assert_eq!(
        unsafe { sbffi_hub_send(session, hello.as_ptr(), hello.len()) },
        1
    );
    let first = inbox
        .recv_timeout(Duration::from_secs(10))
        .expect("hello response (reentrant receiver deadlocked?)");
    assert_eq!(first["id"], 1);
    let second = inbox
        .recv_timeout(Duration::from_secs(10))
        .expect("payload_too_large from reentrant send");
    assert!(second["id"].is_null());
    assert_eq!(second["error"]["data"]["kind"], "payload_too_large");
    // Session still alive and ordered after the reentry.
    let version =
        json!({"jsonrpc": "2.0", "id": 2, "method": "core.version", "params": {}}).to_string();
    // SAFETY: version bytes valid for the call.
    assert_eq!(
        unsafe { sbffi_hub_send(session, version.as_ptr(), version.len()) },
        1
    );
    let third = inbox
        .recv_timeout(Duration::from_secs(10))
        .expect("version response");
    assert_eq!(third["id"], 2);
    sbffi_hub_close(session);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !released.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(std::time::Instant::now() < deadline, "release never ran");
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct SlowState {
    inbox: Sender<Value>,
    entered: Sender<()>,
    unblock: Mutex<Receiver<()>>,
    blocked_once: std::sync::atomic::AtomicBool,
    released: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

unsafe extern "C" fn slow_deliver(user_data: *mut c_void, data: *const u8, len: usize) -> bool {
    // SAFETY: user_data is the boxed SlowState.
    let state = unsafe { &*(user_data as *const SlowState) };
    // SAFETY: bytes valid for the call.
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    let value: Value = serde_json::from_slice(bytes).expect("hub message is JSON");
    if !state
        .blocked_once
        .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        let _ = state.entered.send(());
        // Block inside the receiver until the test lets go.
        let _ = state.unblock.lock().unwrap().recv();
    }
    let _ = state.inbox.send(value);
    true
}

unsafe extern "C" fn slow_release(user_data: *mut c_void) {
    // SAFETY: the boxed SlowState, released once.
    let state = unsafe { Box::from_raw(user_data as *mut SlowState) };
    state
        .released
        .store(true, std::sync::atomic::Ordering::SeqCst);
}

#[test]
fn hub_slow_receiver_blocks_only_its_own_session() {
    let (inbox_tx, inbox) = channel::<Value>();
    let (entered_tx, entered) = channel::<()>();
    let (unblock_tx, unblock_rx) = channel::<()>();
    let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let state = Box::into_raw(Box::new(SlowState {
        inbox: inbox_tx,
        entered: entered_tx,
        unblock: Mutex::new(unblock_rx),
        blocked_once: std::sync::atomic::AtomicBool::new(false),
        released: released.clone(),
    }));
    // SAFETY: callbacks + user_data per contract.
    let session = unsafe {
        sbffi_hub_open_callback(Some(slow_deliver), state as *mut c_void, Some(slow_release))
    };
    assert_ne!(session, 0);
    let hello =
        json!({"jsonrpc": "2.0", "id": 1, "method": "core.hello", "params": {}}).to_string();
    // SAFETY: hello bytes valid for the call.
    assert_eq!(
        unsafe { sbffi_hub_send(session, hello.as_ptr(), hello.len()) },
        1
    );
    entered
        .recv_timeout(Duration::from_secs(10))
        .expect("receiver never entered");

    // While this session's receiver is blocked, an oversized
    // send (answered synchronously on the caller's stack)
    // must return promptly instead of queueing behind the
    // receiver lock.
    let (done_tx, done) = channel::<i32>();
    std::thread::spawn(move || {
        let oversize = vec![b'x'; 64 * 1024 * 1024 + 1];
        // SAFETY: oversize buffer valid for the call.
        let ok = unsafe { sbffi_hub_send(session, oversize.as_ptr(), oversize.len()) };
        let _ = done_tx.send(ok);
    });
    let prompt = done.recv_timeout(Duration::from_secs(5));
    if prompt.is_err() {
        let _ = unblock_tx.send(());
        panic!("oversized send blocked behind slow receiver");
    }
    assert_eq!(prompt.unwrap(), 1);

    // Another session is unaffected.
    let other = Client::open();
    other.call_ok("core.hello", json!({}));

    // Close returns promptly; release runs once the blocked
    // delivery returns and the delivery thread exits.
    sbffi_hub_close(session);
    let _ = unblock_tx.send(());
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !released.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(std::time::Instant::now() < deadline, "release never ran");
        std::thread::sleep(Duration::from_millis(10));
    }
    // The blocked hello response was delivered before close
    // discarded the queued oversize error.
    let first = inbox
        .recv_timeout(Duration::from_secs(5))
        .expect("hello response after unblock");
    assert_eq!(first["id"], 1);
}

#[test]
fn hub_generation_belongs_to_the_operation_handle() {
    let client = Client::open();
    let create = || {
        client.call_ok(
            "service.create",
            json!({"config": r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#, "platform":"none"}),
        )["service"].as_u64().unwrap()
    };
    let generation = |method: &str, service: u64| {
        let result = client.call_ok(method, json!({"service": service}));
        let value: Value = if method == "service.status" {
            serde_json::from_str(result.as_str().unwrap()).unwrap()
        } else {
            result
        };
        value["generation"].as_u64().unwrap()
    };
    let (a, b, idle) = (create(), create(), create());
    let first = generation("service.start", a);
    assert!(first > 0);
    assert_eq!(generation("service.status", a), first);
    let second = generation("service.start", b);
    assert!(second > first);
    assert_eq!(generation("service.status", b), second);
    for (handle, expected) in [(a, first), (a, first), (idle, 0), (b, second)] {
        assert_eq!(generation("service.stop", handle), expected);
        assert_eq!(generation("service.status", handle), expected);
    }
    for handle in [a, b, idle] {
        client.call_ok("service.destroy", json!({"service": handle}));
    }
}

#[test]
fn config_p1_local_rule_failure_keeps_the_running_service() {
    let client = Client::open();
    let base = json!({"outbounds":[{"type":"direct","tag":"out"}]}).to_string();
    let created = client.call_ok("service.create", json!({"config":base,"platform":"none"}));
    let service = created["service"].as_u64().unwrap();
    let handle = json!({"service":service});
    client.call_ok("service.start", handle.clone());
    let start_time = || {
        client.call_ok("service.startedAt", handle.clone())["started_at"]
            .as_i64()
            .unwrap()
    };
    let first = start_time();
    assert!(first > 0);
    let dir = std::env::temp_dir().join(format!("local-rules-{}-{}", std::process::id(), first));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("rules.json");
    let candidate = json!({
        "outbounds":[{"type":"direct","tag":"out"}],
        "route":{"rule_set":[{"type":"local","tag":"probe","format":"source","path":file}]}
    })
    .to_string();
    for truncated in [false, true] {
        if truncated {
            std::fs::write(&file, br#"{"version":"#).unwrap();
        }
        assert!(client
            .call("config.check", json!({"config":candidate}))
            .is_err());
        for method in ["service.reload", "service.start"] {
            assert!(client
                .call(method, json!({"service":service,"config":candidate}))
                .is_err());
            assert_eq!(start_time(), first);
        }
    }
    std::fs::write(&file, br#"{"version":3,"rules":[{"domain":"probe.test"}]}"#).unwrap();
    client.call_ok("config.check", json!({"config":candidate}));
    client.call_ok(
        "service.reload",
        json!({"service":service,"config":candidate}),
    );
    client.call_ok("service.destroy", handle);
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
