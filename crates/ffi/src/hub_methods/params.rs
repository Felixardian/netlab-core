#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

/// Documented params per method (ffi/README.md method
/// table). Unknown params are invalid_params instead of
/// silently ignored (E14): a typo'd key used to run the
/// method with defaults. Inert/removed methods are exempt
/// (their params are ignored entirely, E13), as are
/// unknown methods (method_not_found).
pub(super) fn allowed_params(method: &str) -> Option<&'static [&'static str]> {
    Some(match method {
        "config.check" => &["config"],
        "config.format" => &["config"],
        "config.hasTunInbound" => &["config"],
        "config.modules" => &["config"],
        "config.needsMitmCa" => &["config"],
        "core.abiVersion" => &[],
        "core.freeString" => &[],
        "core.hello" => &[],
        "core.unimplemented" => &["feature"],
        "core.version" => &[],
        "events.unwatch" => &["topics", "service"],
        "events.watch" => &["topics", "service", "interval_ms"],
        "httpTask.close" => &["task"],
        "httpTask.create" => &[],
        "httpTask.destroy" => &["task"],
        "httpTask.profileGet" => &["task", "url", "user_agent"],
        "remote.clear_logs" => &[],
        "remote.close_all_connections" => &[],
        "remote.close_connection" => &["id"],
        "remote.connect" => &["url", "secret"],
        "remote.disconnect" => &[],
        "remote.select" => &["group", "outbound"],
        "remote.set_mode" => &["mode"],
        "remote.snapshot" => &[],
        "remote.urltest" => &["group"],
        "ruleSetUpdateTask.close" => &["task"],
        "ruleSetUpdateTask.destroy" => &["task"],
        "ruleSetUpdateTask.join" => &["task"],
        "ruleSetUpdateTask.run" => &["task"],
        "service.clashMode" => &["service"],
        "service.clearLogs" => &["service"],
        "service.clearMemoryCaches" => &["service"],
        "service.closeConnection" => &["service", "id"],
        "service.closeConnections" => &["service"],
        "service.connections" => &["service"],
        "service.create" => &["config", "platform"],
        "service.destroy" => &["service"],
        "service.groups" => &["service"],
        "service.logs" => &["service"],
        "service.memoryStats" => &["service"],
        "service.outbounds" => &["service"],
        "service.providerHealthCheck" => &["service", "tag"],
        "service.providers" => &["service"],
        "service.refreshPlatformState" => &["service"],
        "service.refreshProvider" => &["service", "tag"],
        "service.refreshRuleSet" => &["service", "tag"],
        "service.reload" => &["service", "config"],
        "service.resetNetwork" => &["service"],
        "service.ruleSets" => &["service"],
        "service.selectOutbound" => &["service", "group", "member"],
        "service.sendNotification" => &[
            "service",
            "identifier",
            "type_name",
            "type_id",
            "title",
            "body",
            "open_url",
        ],
        "service.setClashMode" => &["service", "mode"],
        "service.setVpnLifecycle" => &["service", "state", "routes_withdrawn", "generation"],
        "service.setWorkingDirectory" => &["service", "directory"],
        "service.start" => &["service", "config"],
        "service.startedAt" => &["service"],
        "service.status" => &["service"],
        "service.stunTest" => &["service", "server", "outbound"],
        "service.tailscaleStatus" => &["service"],
        "service.stop" => &["service"],
        "service.trimMemory" => &["service", "level"],
        "service.updateDefaultInterface" => &[
            "service",
            "interface_name",
            "interface_index",
            "interface_type",
            "is_expensive",
            "is_constrained",
        ],
        "service.updateHostEnvironment" => &["service", "environment_json"],
        "service.fetchRouted" => &["service", "url"],
        "service.fetchViaOutbound" => &["service", "outbound", "url"],
        "service.urlTest" => &["service", "group"],
        "service.writeLog" => &["service", "level", "message"],
        "tun.adoptFd" => &["service", "tag", "fd_handle"],
        "tun.releaseFd" => &["fd_handle"],
        "ui.addConfigNodes" => &["config", "nodes", "default_profile"],
        "ui.applyProviderSubscription" => &["config", "provider", "groups"],
        "ui.applySubscriptionNodes" => {
            &["config", "subscription", "previous_tags", "default_profile"]
        }
        "ui.dnsCache" => &["service", "offset", "limit"],
        "ui.clearDnsCache" => &["service"],
        "ui.decodeProfileContent" => &["data_base64"],
        "ui.defaultConfig" => &[],
        "ui.listConfigProviders" => &["config"],
        "ui.listDnsTransports" => &["service"],
        "ui.listProviders" => &["service"],
        "ui.parseNodes" => &["content"],
        "ui.preserveConfigNodes" => &["previous", "edited"],
        "ui.probeEndpoint" => &["service", "request"],
        "ui.queryDns" => &["service", "request"],
        "ui.readLanProxyListeners" => &["config", "interface_addresses"],
        "ui.removeConfigNodes" => &["config", "tags", "default_profile"],
        "ui.removeProviderSubscription" => &["config", "tag"],
        "ui.removeRetiredCaptureOptions" => &["config"],
        "ui.retainSubscriptionNodes" => &["config", "tags"],
        "ui.ruleSetUpdateTaskCreate" => &["service", "tag"],
        "ui.serviceWarpTaskCreate" => &["service"],
        "ui.setConfigNode" => &["config", "tag", "node"],
        "ui.setLanProxyEnabled" => &["config", "enabled", "initial_port"],
        "ui.testRouteMatch" => &["service", "request"],
        "ui.updateProvider" => &["service", "tag"],
        "warpTask.close" => &["task"],
        "warpTask.create" => &[],
        "warpTask.destroy" => &["task"],
        "warpTask.register" => &["task", "name", "http_version"],
        "warpTask.registerWireGuard" => &["task", "name"],
        _ => return None,
    })
}

pub(super) fn validate_params(method: &str, params: &Value) -> Result<(), HubError> {
    let Some(allowed) = allowed_params(method) else {
        return Ok(());
    };
    let Some(object) = params.as_object() else {
        return Ok(());
    };
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(HubError::invalid_params(format!(
                "unknown param {key} for method {method} (allowed: {})",
                if allowed.is_empty() {
                    "none".to_string()
                } else {
                    allowed.join(", ")
                }
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Param conversion. Missing/wrong-typed params are
// invalid_params (legacy code 2), like a null C argument.
// ---------------------------------------------------------------------

pub(super) fn p_cstring(params: &Value, key: &str) -> Result<CString, HubError> {
    let text = params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| HubError::invalid_params(format!("param {key} must be a string")))?;
    // A NUL in a string param used to be silently
    // rewritten to a space, mutating configs/messages
    // (E14); reject it instead.
    if text.contains('\0') {
        return Err(HubError::invalid_params(format!(
            "param {key} contains a NUL character"
        )));
    }
    CString::new(text)
        .map_err(|_| HubError::invalid_params(format!("param {key} is not valid text")))
}

/// String param where missing/null means empty (the impl
/// treats a null C string as empty); a wrong type is still
/// invalid_params.
pub(super) fn p_cstring_or_empty(params: &Value, key: &str) -> Result<CString, HubError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(CString::default()),
        Some(_) => p_cstring(params, key),
    }
}

pub(super) fn p_i32(params: &Value, key: &str) -> Result<i32, HubError> {
    match params.get(key) {
        // Booleans are not integers here: accepting `true`
        // for an index/port silently mutated the param
        // (E14). Boolean-ish fields take 0/1 like the shim.
        Some(value) => value
            .as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .ok_or_else(|| HubError::invalid_params(format!("param {key} must be an integer"))),
        None => Err(HubError::invalid_params(format!(
            "param {key} must be an integer"
        ))),
    }
}

/// Boolean-ish field: hosts send JSON booleans (SBR
/// is_expensive/routes_withdrawn/enabled/default_profile),
/// the shim sends
/// 0/1 integers; both are the documented shape, anything
/// else is invalid_params (E14 refinement).
/// Optional unsigned param (absent/null = None, the
/// legacy untagged form); a present non-unsigned value is
/// invalid, never silently dropped.
pub(super) fn p_opt_u64(params: &Value, key: &str) -> Result<Option<u64>, HubError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            HubError::invalid_params(format!("param {key} must be an unsigned integer"))
        }),
    }
}

pub(super) fn p_bool_i32(params: &Value, key: &str) -> Result<i32, HubError> {
    match params.get(key) {
        Some(Value::Bool(value)) => Ok(i32::from(*value)),
        _ => p_i32(params, key),
    }
}

pub(super) fn p_bytes(params: &Value, key: &str) -> Result<Vec<u8>, HubError> {
    let text = params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| HubError::invalid_params(format!("param {key} must be a base64 string")))?;
    base64_decode(text)
        .ok_or_else(|| HubError::invalid_params(format!("param {key} is not valid base64")))
}

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub(super) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    // Strict padding (E14): `=` only as the final one or
    // two bytes. Interior padding (`AB=C`, `AB==CD==`) used
    // to decode into silently mutated bytes.
    let padding = bytes.iter().rev().take_while(|b| **b == b'=').count();
    if padding > 2 || bytes[..bytes.len() - padding].contains(&b'=') {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let chunk_padding = if index == bytes.len() / 4 - 1 {
            padding
        } else {
            0
        };
        let mut acc: u32 = 0;
        for byte in chunk {
            let digit = if *byte == b'=' { 0 } else { value(*byte)? };
            acc = (acc << 6) | digit;
        }
        out.push((acc >> 16) as u8);
        if chunk_padding < 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk_padding < 1 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------
// Handle resolution. Hub hosts name handles by id in params
// (`service` / `task`); the shim passes its raw pointer in
// the call context. The raw pointer is only a borrowed
// token naming a registry entry (see the ownership rules in
// hub/registry.rs): it is validated through the registry exactly
// like an id, and an unknown, destroyed, or wrong-kind
// pointer is invalid_argument here — never dereferenced and
// never freed. Either way the call holds an in-flight slot
// so destroy drains instead of freeing under it. A missing/0
// id (or a null shim pointer) resolves to a null pointer and
// the impl decides (some are inert with no service, most
// error invalid_argument exactly like a null C handle).
// ---------------------------------------------------------------------

pub(super) fn resolve_handle(
    params: &Value,
    key: &str,
    raw: usize,
    kind: HandleKind,
) -> Result<(usize, Option<crate::hub::InFlightGuard>), HubError> {
    if raw != 0 {
        return acquire_handle_ptr(raw, kind)
            .map(|guard| (raw, Some(guard)))
            .ok_or_else(|| {
                HubError::invalid_argument(format!("unknown or destroyed {key} handle"))
            });
    }
    match params.get(key) {
        None | Some(Value::Null) => Ok((0, None)),
        Some(value) => {
            let id = value.as_u64().ok_or_else(|| {
                HubError::invalid_params(format!("param {key} must be a handle id"))
            })?;
            if id == 0 {
                return Ok((0, None));
            }
            acquire_handle(id, kind)
                .map(|(ptr, guard)| (ptr, Some(guard)))
                .ok_or_else(|| HubError::invalid_argument(format!("unknown {key} handle: {id}")))
        }
    }
}

pub(super) fn resolve_task(
    params: &Value,
    ctx: &CallCtx,
    kind: HandleKind,
) -> Result<(usize, Option<crate::hub::InFlightGuard>), HubError> {
    resolve_handle(params, "task", ctx.raw_task, kind)
}

pub(super) fn destroy_task(params: &Value, ctx: &CallCtx, kind: HandleKind) -> HubResult {
    // Resolve the target first so it can be cancelled
    // before retire waits for in-flight calls to drain
    // (E21): retiring first meant destroy blocked behind
    // a running register/profileGet/run it could not
    // cancel, and the operation ran to completion.
    enum Target {
        None,
        Raw(usize),
        Id(u64),
    }
    let target = if ctx.raw_task != 0 {
        Target::Raw(ctx.raw_task)
    } else {
        match params.get("task") {
            None | Some(Value::Null) => Target::None,
            Some(value) => {
                let id = value
                    .as_u64()
                    .ok_or_else(|| HubError::invalid_params("param task must be a handle id"))?;
                if id == 0 {
                    Target::None
                } else {
                    Target::Id(id)
                }
            }
        }
    };
    let ptr = match target {
        Target::None => 0,
        Target::Raw(raw) => {
            // Acquire (validates through the registry),
            // cancel, release our slot, then retire: retire
            // drains the now-cancelled in-flight call.
            let guard = acquire_handle_ptr(raw, kind)
                .ok_or_else(|| HubError::invalid_argument("unknown or destroyed task handle"))?;
            // SAFETY: acquired above, so the pointer is a
            // live task of this kind for the guard's life.
            unsafe { close_task(raw, kind) };
            drop(guard);
            retire_handle_ptr(raw, kind)
                .ok_or_else(|| HubError::invalid_argument("unknown or destroyed task handle"))?
        }
        Target::Id(id) => {
            let (raw, guard) = acquire_handle(id, kind)
                .ok_or_else(|| HubError::invalid_argument(format!("unknown task handle: {id}")))?;
            // SAFETY: acquired above, so the pointer is a
            // live task of this kind for the guard's life.
            unsafe { close_task(raw, kind) };
            drop(guard);
            retire_handle(id, kind)
                .ok_or_else(|| HubError::invalid_argument(format!("unknown task handle: {id}")))?
        }
    };
    if ptr != 0 {
        // SAFETY: retired above; destroyed exactly once.
        // The impl destroy cancels again (idempotent) for
        // direct/shim-created paths.
        unsafe {
            match kind {
                HandleKind::WarpTask => impl_ui_warp_task_destroy(ptr as *mut SbWarpTask),
                HandleKind::HttpTask => impl_ui_http_task_destroy(ptr as *mut SbHttpTask),
                HandleKind::RuleSetUpdateTask => {
                    impl_ui_rule_set_update_task_destroy(ptr as *mut SbRuleSetUpdateTask)
                }
                HandleKind::Service => unreachable!(),
            }
        }
    }
    Ok(json!({}))
}

/// Cancel a task through its close entry point. The caller
/// holds an in-flight guard on the handle, so `ptr` is a
/// live task of `kind`.
pub(super) unsafe fn close_task(ptr: usize, kind: HandleKind) {
    // SAFETY: caller contract above.
    unsafe {
        match kind {
            HandleKind::WarpTask => impl_ui_warp_task_close(ptr as *mut SbWarpTask),
            HandleKind::HttpTask => impl_ui_http_task_close(ptr as *mut SbHttpTask),
            HandleKind::RuleSetUpdateTask => {
                impl_ui_rule_set_update_task_close(ptr as *mut SbRuleSetUpdateTask)
            }
            HandleKind::Service => unreachable!(),
        }
    }
}

#[cfg(test)]
mod empty_param_tests {
    use super::*;

    /// E13: inert/removed methods accepted null/empty
    /// params at the impl layer; hub dispatch regressed by
    /// validating params the impl never reads.
    #[test]
    fn inert_and_removed_methods_accept_empty_params() {
        let ctx = CallCtx::default();
        for method in [
            "service.notifyScriptEvent",
            "service.setMitmCa",
            "service.setProcessingDirectory",
            "ui.setScriptNotificationHandler",
        ] {
            dispatch(method, &json!({}), &ctx)
                .unwrap_or_else(|error| panic!("{method} with empty params: {}", error.message));
            dispatch(
                method,
                &json!({"service": 999_999, "event": null, "cert_pem": null, "key_pem": null, "directory": null}),
                &ctx,
            )
            .unwrap_or_else(|error| panic!("{method} with null params: {}", error.message));
        }
        for method in ["service.processingStatus", "ui.readCaptureStatus"] {
            let result = dispatch(method, &json!({"service": 999_999}), &ctx)
                .unwrap_or_else(|error| panic!("{method}: {}", error.message));
            assert!(
                result.as_str().unwrap().contains("\"active\":false"),
                "{method} inactive shape: {result}"
            );
        }
        // Removed methods error with the removal message
        // (legacy SBFFI_ERROR), not invalid_params, even
        // with empty params.
        for method in [
            "config.describeModule",
            "config.modulePanels",
            "service.runScriptTask",
            "ui.describeProfileModule",
            "ui.describeProfileModulePanels",
            "ui.generateCaptureCa",
        ] {
            let error = dispatch(method, &json!({}), &ctx)
                .expect_err(&format!("{method} must error as removed"));
            assert_eq!(error.legacy_code, SBFFI_ERROR, "{method} legacy code");
            assert!(
                error.message.contains("removed"),
                "{method} message: {}",
                error.message
            );
        }
    }

    /// E13: sendNotification null fields are empty strings
    /// at the impl layer; dispatch must not reject them.
    /// With no host callback the error is about the missing
    /// callback, not the params.
    #[test]
    fn send_notification_null_fields_are_empty() {
        let ctx = CallCtx::default();
        let created = dispatch(
            "service.create",
            &json!({"config": "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}", "platform": "none"}),
            &ctx,
        )
        .expect("service.create");
        let service_id = created["service"].as_u64().unwrap();
        let error = dispatch(
            "service.sendNotification",
            &json!({"service": service_id, "type_id": 1}),
            &ctx,
        )
        .expect_err("no send_notification callback registered");
        assert!(
            error.message.contains("send_notification callback"),
            "error should name the missing callback, got: {}",
            error.message
        );
        dispatch("service.destroy", &json!({"service": service_id}), &ctx)
            .expect("service.destroy");
    }
}

#[cfg(test)]
mod param_strictness_tests {
    use super::*;

    /// E14: params were silently mutated (NUL -> space,
    /// bool -> int, platform typo -> host, interval
    /// clamped/defaulted, interior base64 padding decoded)
    /// or ignored (unknown keys, wrong-typed destroy).
    #[test]
    fn params_are_not_silently_mutated_or_ignored() {
        let ctx = CallCtx::default();
        // Unknown param.
        let error = dispatch(
            "config.check",
            &json!({"config": "{}", "confg": "{}"}),
            &ctx,
        )
        .expect_err("unknown param must error");
        assert_eq!(error.kind, "invalid_params");
        assert!(error.message.contains("confg"), "{}", error.message);
        // NUL in a string param.
        assert!(
            dispatch("config.check", &json!({"config": "{}\u{0}"}), &ctx).is_err(),
            "NUL in config must error, not become a space"
        );
        // Bool where an integer belongs.
        assert!(
            dispatch(
                "service.writeLog",
                &json!({"service": 0, "level": true, "message": "x"}),
                &ctx,
            )
            .is_err(),
            "bool level must error"
        );
        // Boolean-ish default_profile: SBR sends a JSON
        // boolean, the shim sends 0/1; both must work
        // (node import failed with "must be an integer").
        for default_profile in [json!(false), json!(true), json!(0), json!(1)] {
            dispatch(
                "ui.addConfigNodes",
                &json!({"config": "{}", "nodes": "[]", "default_profile": default_profile}),
                &ctx,
            )
            .unwrap_or_else(|error| panic!("default_profile {default_profile}: {}", error.message));
        }
        assert!(
            dispatch(
                "ui.addConfigNodes",
                &json!({"config": "{}", "nodes": "[]", "default_profile": "yes"}),
                &ctx,
            )
            .is_err(),
            "string default_profile must error"
        );
        // Platform typo.
        let error = dispatch(
            "service.create",
            &json!({"config": "{}", "platform": "nonee"}),
            &ctx,
        )
        .expect_err("platform typo must error");
        assert_eq!(error.kind, "invalid_params");
        // Wrong-typed destroy handle (used to silently
        // succeed and leak the service).
        assert!(
            dispatch("service.destroy", &json!({"service": "1"}), &ctx).is_err(),
            "string service destroy must error"
        );
        assert!(
            dispatch("httpTask.destroy", &json!({"task": "1"}), &ctx).is_err(),
            "string task destroy must error"
        );
        // Interior base64 padding.
        assert!(
            dispatch(
                "ui.decodeProfileContent",
                &json!({"data_base64": "AB=C"}),
                &ctx
            )
            .is_err(),
            "interior base64 padding must error"
        );
        assert_eq!(base64_decode("aGk="), Some(b"hi".to_vec()));
        assert_eq!(base64_decode("aGk"), None);
        // interval_ms out of range / wrong type (needs a
        // session; validation runs before topic changes).
        let inbox_session = crate::hub::hub().open(Box::new(NullReceiver));
        assert_ne!(inbox_session, 0);
        let watch_ctx = CallCtx {
            session: Some(crate::hub::hub().session(inbox_session).unwrap()),
            ..Default::default()
        };
        for interval in [json!(100), json!(60_001), json!("1000")] {
            assert!(
                dispatch(
                    "events.watch",
                    &json!({"topics": ["status"], "service": 1, "interval_ms": interval}),
                    &watch_ctx,
                )
                .is_err(),
                "interval_ms {interval} must error"
            );
        }
        crate::hub::hub().close(inbox_session);
    }

    struct NullReceiver;
    impl crate::hub::Receiver for NullReceiver {
        fn deliver(&mut self, _message: Vec<u8>) -> bool {
            true
        }
    }
}

#[cfg(test)]
mod task_destroy_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// E21: task destroy only dropped the handle Arc; the
    /// task's cancelled flag stayed false, so work holding
    /// its own Arc (in-flight register/profileGet) ran on
    /// ownerless, and hub destroy blocked in retire behind
    /// the very call it should cancel.
    #[test]
    fn destroy_cancels_http_and_warp_tasks() {
        let ctx = CallCtx::default();
        let created = dispatch("httpTask.create", &json!({}), &ctx).expect("httpTask.create");
        let id = created["task"].as_u64().unwrap();
        let (ptr, guard) = acquire_handle(id, HandleKind::HttpTask).unwrap();
        // SAFETY: acquired above; flag cloned before destroy.
        let flag = unsafe { &*(ptr as *mut SbHttpTask) }.task.cancelled_flag();
        drop(guard);
        assert!(!flag.load(Ordering::SeqCst));
        dispatch("httpTask.destroy", &json!({"task": id}), &ctx).expect("httpTask.destroy");
        assert!(
            flag.load(Ordering::SeqCst),
            "http task destroy must cancel the task"
        );

        let created = dispatch("warpTask.create", &json!({}), &ctx).expect("warpTask.create");
        let id = created["task"].as_u64().unwrap();
        let (ptr, guard) = acquire_handle(id, HandleKind::WarpTask).unwrap();
        // SAFETY: acquired above; flag cloned before destroy.
        let flag = unsafe { &*(ptr as *mut SbWarpTask) }.task.cancelled_flag();
        drop(guard);
        dispatch("warpTask.destroy", &json!({"task": id}), &ctx).expect("warpTask.destroy");
        assert!(
            flag.load(Ordering::SeqCst),
            "warp task destroy must cancel the task"
        );
    }

    #[test]
    fn destroy_cancels_rule_set_task() {
        let ctx = CallCtx::default();
        let state = Arc::new(Mutex::new(RuleSetTaskState {
            cancelled: false,
            done: false,
            error: None,
            handle: None,
        }));
        let task = Box::new(SbRuleSetUpdateTask {
            state: state.clone(),
            used: std::sync::atomic::AtomicBool::new(false),
        });
        let id = crate::hub::register_handle(
            Box::into_raw(task) as usize,
            HandleKind::RuleSetUpdateTask,
        );
        dispatch("ruleSetUpdateTask.destroy", &json!({"task": id}), &ctx)
            .expect("ruleSetUpdateTask.destroy");
        assert!(
            state.lock().unwrap().cancelled,
            "rule-set task destroy must set cancelled before joining"
        );
    }
}

#[cfg(test)]
mod log_surface_tests {
    use super::*;

    /// E23: writeLog accepted panic/fatal levels (which
    /// panic/exit the process in the logger), and there
    /// was no way to read buffered logs back (the ring
    /// stayed empty without a clash_api controller).
    #[test]
    fn write_log_rejects_panic_fatal_and_logs_round_trip() {
        let ctx = CallCtx::default();
        let created = dispatch(
            "service.create",
            &json!({
                "config": "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}",
                "platform": "none"
            }),
            &ctx,
        )
        .expect("service.create");
        let service_id = created["service"].as_u64().unwrap();
        dispatch("service.start", &json!({"service": service_id}), &ctx).expect("service.start");
        for level in [0, 1] {
            assert!(
                dispatch(
                    "service.writeLog",
                    &json!({"service": service_id, "level": level, "message": "boom"}),
                    &ctx,
                )
                .is_err(),
                "writeLog level {level} must be refused"
            );
        }
        dispatch(
            "service.writeLog",
            &json!({"service": service_id, "level": 4, "message": "e23-marker"}),
            &ctx,
        )
        .expect("service.writeLog info");
        let logs =
            dispatch("service.logs", &json!({"service": service_id}), &ctx).expect("service.logs");
        let text = logs.as_str().expect("logs result is JSON text");
        assert!(text.contains("e23-marker"), "logs: {text}");
        // Batch 4: boundedness metadata rides along.
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert!(parsed["logs"].is_array(), "{parsed}");
        assert!(parsed["metadata"]["ringEntries"].is_number(), "{parsed}");
        assert!(parsed["metadata"]["truncated"].is_number(), "{parsed}");
        assert!(
            parsed["metadata"]["broadcastLagged"].is_number(),
            "{parsed}"
        );
        dispatch("service.clearLogs", &json!({"service": service_id}), &ctx)
            .expect("service.clearLogs");
        let logs = dispatch("service.logs", &json!({"service": service_id}), &ctx)
            .expect("service.logs after clear");
        assert!(
            !logs.as_str().unwrap().contains("e23-marker"),
            "clearLogs must empty the ring"
        );
        dispatch("service.destroy", &json!({"service": service_id}), &ctx)
            .expect("service.destroy");
    }
}

#[cfg(test)]
mod stun_test_tests {
    use super::*;

    /// `service.stunTest` is advertised in `core.hello`
    /// and its params are validated explicitly: unknown
    /// keys, wrong types and malformed servers are
    /// `invalid_params` before any service lookup, while
    /// well-formed params reach handle resolution (an
    /// unknown service is `invalid_argument`, never a
    /// silent default run).
    #[test]
    fn stun_test_registered_and_params_validated() {
        let ctx = CallCtx::default();
        let hello = dispatch("core.hello", &json!({}), &ctx).expect("core.hello");
        let methods = hello["methods"].as_array().expect("methods array");
        assert!(
            methods.iter().any(|m| m == "service.stunTest"),
            "core.hello must advertise service.stunTest: {hello}"
        );
        // Unknown param key.
        let error = dispatch(
            "service.stunTest",
            &json!({"service": 0, "sever": "stun.example.com"}),
            &ctx,
        )
        .expect_err("unknown param must error");
        assert_eq!(error.kind, "invalid_params");
        // Wrong-typed server/outbound.
        for params in [
            json!({"service": 0, "server": 3478}),
            json!({"service": 0, "outbound": true}),
        ] {
            let error = dispatch("service.stunTest", &params, &ctx)
                .expect_err("wrong-typed param must error");
            assert_eq!(error.kind, "invalid_params", "{params}");
        }
        // Malformed servers: scheme, whitespace, empty
        // host, out-of-range/non-numeric port, bare IPv6,
        // unclosed bracket.
        for server in [
            "stun://stun.example.com:3478",
            "stun.example.com :3478",
            ":3478",
            "stun.example.com:0",
            "stun.example.com:65536",
            "stun.example.com:abc",
            "::1",
            "[::1",
            "[::1]x",
        ] {
            let error = dispatch(
                "service.stunTest",
                &json!({"service": 0, "server": server}),
                &ctx,
            )
            .expect_err("malformed server must error");
            assert_eq!(error.kind, "invalid_params", "{server}: {}", error.message);
        }
        // Well-formed shapes (incl. omitted/null/empty =
        // defaults) pass validation and fail only at the
        // unknown service handle.
        for params in [
            json!({"service": 999_999}),
            json!({"service": 999_999, "server": null, "outbound": null}),
            json!({"service": 999_999, "server": "", "outbound": ""}),
            json!({"service": 999_999, "server": "stun.example.com"}),
            json!({"service": 999_999, "server": "stun.example.com:3478", "outbound": "direct"}),
            json!({"service": 999_999, "server": "[2001:db8::1]:3478"}),
            json!({"service": 999_999, "server": "[2001:db8::1]"}),
        ] {
            let error = dispatch("service.stunTest", &params, &ctx)
                .expect_err("unknown service must error");
            assert_eq!(
                error.kind, "invalid_argument",
                "{params}: {}",
                error.message
            );
        }
        // No service at all: explicit error, not a run
        // against some implicit engine.
        assert!(
            dispatch("service.stunTest", &json!({}), &ctx).is_err(),
            "stunTest without a service must error"
        );
    }
}

#[cfg(test)]
mod removed_advertisement_tests {
    use super::*;

    /// The removed-processing stubs are no longer
    /// advertised in `core.hello`, but `dispatch` still
    /// accepts them (shim ABI / explicit REMOVED errors,
    /// not `method_not_found`). The working migration
    /// transform `ui.removeRetiredCaptureOptions` stays
    /// advertised.
    #[test]
    fn removed_processing_methods_not_advertised_but_still_dispatch() {
        let ctx = CallCtx::default();
        let hello = dispatch("core.hello", &json!({}), &ctx).expect("core.hello");
        let methods: Vec<&str> = hello["methods"]
            .as_array()
            .expect("methods array")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for method in UNADVERTISED_REMOVED_METHODS {
            assert!(
                !methods.contains(method),
                "{method} must not be advertised: {methods:?}"
            );
        }
        assert!(
            methods.contains(&"ui.removeRetiredCaptureOptions"),
            "working migration transform stays advertised"
        );
        // Still dispatched with the explicit removal error.
        let error = dispatch("config.describeModule", &json!({}), &ctx)
            .expect_err("removed stub must error");
        assert_ne!(error.kind, "method_not_found");
        assert!(error.message.contains("removed"), "{}", error.message);
        // Inactive status shape still answers.
        let status = dispatch("service.processingStatus", &json!({"service": 0}), &ctx)
            .expect("processingStatus inactive shape");
        assert!(
            status.as_str().unwrap().contains("\"active\":false"),
            "{status}"
        );
    }
}

#[cfg(test)]
mod batch109 {
    use super::*;

    #[test]
    fn configured_start_replaces_instance_and_rejects_old_terminal() {
        let ctx = CallCtx::default();
        let config = r#"{"outbounds":[{"type":"direct","tag":"local"}]}"#;
        let service = dispatch(
            "service.create",
            &json!({"config": config, "platform":"none"}),
            &ctx,
        )
        .unwrap()["service"]
            .as_u64()
            .unwrap();
        let call = |method| dispatch(method, &json!({"service":service}), &ctx);
        let start = || {
            dispatch(
                "service.start",
                &json!({"service":service,"config":config}),
                &ctx,
            )
        };
        let result = (|| {
            let first = start()?["generation"].as_u64().unwrap();
            let next = start()?["generation"].as_u64().unwrap();
            assert!(next > first && first > 0);
            for lifecycle in [
                ::platform::VpnLifecycle::Stopping,
                ::platform::VpnLifecycle::Stopped,
                ::platform::VpnLifecycle::Revoked,
            ] {
                assert!(!::platform::set_vpn_lifecycle(
                    ::platform::VpnProtectState {
                        generation: first,
                        routes_withdrawn: true,
                        lifecycle
                    }
                ));
                assert_eq!(::platform::vpn_generation(), next);
            }
            assert!(call("service.startedAt")?["started_at"].as_i64().unwrap() > 0);
            call("service.stop")?;
            call("service.stop")?;
            assert_eq!(call("service.startedAt")?["started_at"], 0);
            assert!(call("service.start")?["generation"].as_u64().unwrap() > next);
            Ok::<(), HubError>(())
        })();
        call("service.destroy").unwrap();
        result.unwrap();
    }

    #[test]
    fn daemon_reload_invalid_config_stops_old_instance_before_parse() {
        let ctx = CallCtx::default();
        let config = r#"{"outbounds":[{"type":"direct","tag":"local"}]}"#;
        let service = dispatch(
            "service.create",
            &json!({"config":config,"platform":"none"}),
            &ctx,
        )
        .unwrap()["service"]
            .as_u64()
            .unwrap();
        let call = |method| dispatch(method, &json!({"service":service}), &ctx).unwrap();
        let first = call("service.start")["generation"].as_u64().unwrap();
        let reload = |config| {
            dispatch(
                "service.reload",
                &json!({"service":service,"config":config}),
                &ctx,
            )
        };
        assert!(reload("{").is_err());
        let after = call("service.startedAt");
        let new = reload(config).unwrap()["generation"].as_u64().unwrap();
        call("service.destroy");
        assert_eq!(after["started_at"], 0);
        assert!(new > first);
    }
}
