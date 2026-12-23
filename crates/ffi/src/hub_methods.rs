// Hub method dispatch: every former `sbffi_*` function is a
// method here (the mapping table is in ffi/README.md), plus
// the hub-native `core.hello`, `events.watch`/`unwatch` and
// `tun.adoptFd`. This is the single implementation entry:
// the deprecated C shim in shim.rs builds the same params
// and calls `dispatch`, so there is no second implementation
// to drift.
//
// Result shapes: a method whose C form returned a JSON/text
// string through an out-parameter returns that exact string
// as the result (payloads are byte-identical to the shim's;
// hosts parse it as before). Handle-creating methods return
// `{"service": <id>}` / `{"task": <id>}`; boolean outs return
// `{"value": <bool>}`; void methods return `{}`.

#[allow(unused_imports)]
use super::*;
use crate::hub::{
    acquire_handle, acquire_handle_ptr, emit_event, platform_host, register_handle_with_id,
    reserve_handle_id, retire_handle, retire_handle_ptr, CallCtx, HandleKind, HubError, HubResult,
    EVENT_TOPICS, MAX_BATCH, MAX_DISPATCH_THREADS, MAX_INFLIGHT, MAX_MESSAGE,
    MAX_NOTIFICATION_DISPATCH, MAX_SESSIONS,
};

/// Every method `dispatch` accepts, for `core.hello` and
/// the smoke tests.
pub(crate) const METHODS: &[&str] = &[
    "config.check",
    "config.describeModule",
    "config.format",
    "config.hasTunInbound",
    "config.modulePanels",
    "config.modules",
    "config.needsMitmCa",
    "core.abiVersion",
    "core.freeString",
    "core.hello",
    "core.unimplemented",
    "core.version",
    "events.unwatch",
    "events.watch",
    "httpTask.close",
    "httpTask.create",
    "httpTask.destroy",
    "httpTask.profileGet",
    "ruleSetUpdateTask.close",
    "ruleSetUpdateTask.destroy",
    "ruleSetUpdateTask.join",
    "ruleSetUpdateTask.run",
    "service.clashMode",
    "service.clearLogs",
    "service.closeConnection",
    "service.closeConnections",
    "service.connections",
    "service.create",
    "service.destroy",
    "service.groups",
    "service.logs",
    "service.mitmGenerateCa",
    "service.notifyScriptEvent",
    "service.outbounds",
    "service.processingStatus",
    "service.providerHealthCheck",
    "service.providers",
    "service.refreshPlatformState",
    "service.refreshProvider",
    "service.refreshRuleSet",
    "service.reload",
    "service.ruleSets",
    "service.runScriptTask",
    "service.selectOutbound",
    "service.sendNotification",
    "service.setClashMode",
    "service.setMitmCa",
    "service.setProcessingDirectory",
    "service.setVpnLifecycle",
    "service.setWorkingDirectory",
    "service.start",
    "service.startedAt",
    "service.status",
    "service.stop",
    "service.updateDefaultInterface",
    "service.updateHostEnvironment",
    "service.urlTest",
    "service.writeLog",
    "tun.adoptFd",
    "tun.releaseFd",
    "ui.addConfigNodes",
    "ui.applyProviderSubscription",
    "ui.applySubscriptionNodes",
    "ui.clearDnsCache",
    "ui.decodeProfileContent",
    "ui.defaultConfig",
    "ui.describeProfileModule",
    "ui.describeProfileModulePanels",
    "ui.generateCaptureCa",
    "ui.listConfigProviders",
    "ui.listDnsTransports",
    "ui.listProviders",
    "ui.parseNodes",
    "ui.preserveConfigNodes",
    "ui.probeEndpoint",
    "ui.queryDns",
    "ui.readCaptureStatus",
    "ui.readLanProxyListeners",
    "ui.removeConfigNodes",
    "ui.removeProviderSubscription",
    "ui.removeRetiredCaptureOptions",
    "ui.retainSubscriptionNodes",
    "ui.ruleSetUpdateTaskCreate",
    "ui.serviceWarpTaskCreate",
    "ui.setConfigNode",
    "ui.setLanProxyEnabled",
    "ui.setScriptNotificationHandler",
    "ui.stopCapture",
    "ui.testRouteMatch",
    "ui.updateProvider",
    "warpTask.close",
    "warpTask.create",
    "warpTask.destroy",
    "warpTask.register",
    "warpTask.registerWireGuard",
];

/// The single dispatch entry for hub sessions, the C shim,
/// and internal callers (status ticker). It never panics
/// across its boundary: a panic in a method becomes an
/// `internal` HubError (legacy SBFFI_ERROR for the shim)
/// instead of killing the request thread with no response,
/// unwinding into C, or leaking the session in-flight slot.
/// State a panicking method may have left behind stays
/// owned by the registries (handles retire/free exactly
/// once); at worst a created handle leaks, never dangles.
pub(crate) fn dispatch(method: &str, params: &Value, ctx: &CallCtx) -> HubResult {
    install_crash_hook();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch_inner(method, params, ctx)
    })) {
        Ok(result) => result,
        Err(payload) => Err(HubError::internal_panic(method, &*payload)),
    }
}

/// Documented params per method (ffi/README.md method
/// table). Unknown params are invalid_params instead of
/// silently ignored (E14): a typo'd key used to run the
/// method with defaults. Inert/removed methods are exempt
/// (their params are ignored entirely, E13), as are
/// unknown methods (method_not_found).
fn allowed_params(method: &str) -> Option<&'static [&'static str]> {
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
        "ruleSetUpdateTask.close" => &["task"],
        "ruleSetUpdateTask.destroy" => &["task"],
        "ruleSetUpdateTask.join" => &["task"],
        "ruleSetUpdateTask.run" => &["task"],
        "service.clashMode" => &["service"],
        "service.clearLogs" => &["service"],
        "service.closeConnection" => &["service", "id"],
        "service.closeConnections" => &["service"],
        "service.connections" => &["service"],
        "service.create" => &["config", "platform"],
        "service.destroy" => &["service"],
        "service.groups" => &["service"],
        "service.logs" => &["service"],
        "service.outbounds" => &["service"],
        "service.providerHealthCheck" => &["service", "tag"],
        "service.providers" => &["service"],
        "service.refreshPlatformState" => &["service"],
        "service.refreshProvider" => &["service", "tag"],
        "service.refreshRuleSet" => &["service", "tag"],
        "service.reload" => &["service", "config"],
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
        "service.setVpnLifecycle" => &["service", "state", "routes_withdrawn"],
        "service.setWorkingDirectory" => &["service", "directory"],
        "service.start" => &["service"],
        "service.startedAt" => &["service"],
        "service.status" => &["service"],
        "service.stop" => &["service"],
        "service.updateDefaultInterface" => &[
            "service",
            "interface_name",
            "interface_index",
            "interface_type",
            "is_expensive",
            "is_constrained",
        ],
        "service.updateHostEnvironment" => &["service", "environment_json"],
        "service.urlTest" => &["service", "group"],
        "service.writeLog" => &["service", "level", "message"],
        "tun.adoptFd" => &["service", "tag", "fd_handle"],
        "tun.releaseFd" => &["fd_handle"],
        "ui.addConfigNodes" => &["config", "nodes", "default_profile"],
        "ui.applyProviderSubscription" => &["config", "provider", "groups"],
        "ui.applySubscriptionNodes" => {
            &["config", "subscription", "previous_tags", "default_profile"]
        }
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

fn validate_params(method: &str, params: &Value) -> Result<(), HubError> {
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

fn dispatch_inner(method: &str, params: &Value, ctx: &CallCtx) -> HubResult {
    if !params.is_object() && !params.is_null() {
        return Err(HubError::invalid_params("params must be an object"));
    }
    let empty = json!({});
    let params = if params.is_null() { &empty } else { params };
    validate_params(method, params)?;
    match method {
        "core.hello" => Ok(json!({
            "version": cstr_to_string(impl_version()).unwrap_or_default(),
            "abi_version": SBFFI_ABI_VERSION,
            "hub_version": 1,
            "methods": METHODS,
            "event_topics": EVENT_TOPICS,
            "limits": {
                "max_message": MAX_MESSAGE,
                "max_inflight": MAX_INFLIGHT,
                "max_sessions": MAX_SESSIONS,
                "max_dispatch_threads": MAX_DISPATCH_THREADS,
                "max_notification_dispatch": MAX_NOTIFICATION_DISPATCH,
                "max_batch": MAX_BATCH,
            },
        })),
        "events.watch" => events_watch(params, ctx, true),
        "events.unwatch" => events_watch(params, ctx, false),
        "tun.adoptFd" => tun_adopt_fd(params, ctx),
        "tun.releaseFd" => tun_release_fd(params),
        "config.check" => {
            let config = p_cstring(params, "config")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_check_config(config.as_ptr(), &mut err) };
            finish_void(code, err)
        }
        "config.describeModule" => {
            // Removed extension: the impl ignores config/id
            // and always errors REMOVED_PROCESSING, including
            // for null/empty params (E13).
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: null args are the impl's ignored inputs.
            let code = unsafe {
                impl_describe_module(std::ptr::null(), std::ptr::null(), &mut out, &mut err)
            };
            finish_string(code, out, err)
        }
        "config.format" => {
            let config = p_cstring(params, "config")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_format_config(config.as_ptr(), &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "config.hasTunInbound" => {
            let config = p_cstring(params, "config")?;
            let mut out_scalar: i32 = 0;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_has_tun_inbound(config.as_ptr(), &mut out_scalar, &mut err) };
            finish_bool(code, out_scalar, err)
        }
        "config.modulePanels" => {
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: removed extension; config is ignored.
            let code = unsafe { impl_module_panels(std::ptr::null(), &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "config.modules" => {
            let config = p_cstring(params, "config")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_modules(config.as_ptr(), &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "config.needsMitmCa" => {
            let config = p_cstring(params, "config")?;
            let mut out_scalar: i32 = 0;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_needs_mitm_ca(config.as_ptr(), &mut out_scalar, &mut err) };
            finish_bool(code, out_scalar, err)
        }
        "core.abiVersion" => Ok(json!({"abi_version": impl_abi_version()})),
        "core.freeString" => {
            // Hub messages are owned by the receiver;
            // there is no string to free.
            Ok(json!({}))
        }
        "core.unimplemented" => {
            let feature = p_cstring(params, "feature")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_unimplemented(feature.as_ptr(), &mut err) };
            finish_void(code, err)
        }
        "core.version" => Ok(
            json!({"version": cstr_to_string(impl_version()).unwrap_or_default(),
                      "abi_version": SBFFI_ABI_VERSION}),
        ),
        "httpTask.close" => {
            let (task, _guard) = resolve_task(params, ctx, HandleKind::HttpTask)?;
            // SAFETY: args converted above; out/err are local slots.
            unsafe { impl_ui_http_task_close(task as *mut SbHttpTask) };
            Ok(json!({}))
        }
        "httpTask.create" => {
            let reserved = reserve_handle_id();
            let mut out_task: *mut SbHttpTask = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_ui_http_task_create(&mut out_task, &mut err) };
            finish_task_reserved(code, out_task as usize, err, HandleKind::HttpTask, reserved)
        }
        "httpTask.destroy" => destroy_task(params, ctx, HandleKind::HttpTask),
        "httpTask.profileGet" => {
            let (task, _guard) = resolve_task(params, ctx, HandleKind::HttpTask)?;
            let url = p_cstring(params, "url")?;
            let user_agent = p_cstring(params, "user_agent")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_http_task_profile_get(
                    task as *mut SbHttpTask,
                    url.as_ptr(),
                    user_agent.as_ptr(),
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ruleSetUpdateTask.close" => {
            let (task, _guard) = resolve_task(params, ctx, HandleKind::RuleSetUpdateTask)?;
            // SAFETY: args converted above; out/err are local slots.
            unsafe { impl_ui_rule_set_update_task_close(task as *mut SbRuleSetUpdateTask) };
            Ok(json!({}))
        }
        "ruleSetUpdateTask.destroy" => destroy_task(params, ctx, HandleKind::RuleSetUpdateTask),
        "ruleSetUpdateTask.join" => {
            let (task, _guard) = resolve_task(params, ctx, HandleKind::RuleSetUpdateTask)?;
            // SAFETY: args converted above; out/err are local slots.
            unsafe { impl_ui_rule_set_update_task_join(task as *mut SbRuleSetUpdateTask) };
            Ok(json!({}))
        }
        "ruleSetUpdateTask.run" => {
            let (task, _guard) = resolve_task(params, ctx, HandleKind::RuleSetUpdateTask)?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_rule_set_update_task_run(task as *mut SbRuleSetUpdateTask, &mut err)
            };
            finish_void(code, err)
        }
        "service.clashMode" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_clash_mode(service, &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.clearLogs" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_clear_logs(service, &mut err) };
            finish_void(code, err)
        }
        "service.closeConnection" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let id = p_cstring(params, "id")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_close_connection(service, id.as_ptr(), &mut err) };
            finish_void(code, err)
        }
        "service.closeConnections" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_close_connections(service, &mut err) };
            finish_void(code, err)
        }
        "service.connections" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_connections(service, &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.create" => {
            let config = p_cstring(params, "config")?;
            let callbacks = create_callbacks(params, ctx)?;
            let callbacks_ptr = callbacks
                .as_ref()
                .map_or(std::ptr::null(), |c| c as *const SbPlatformCallbacks);
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; err is a local out slot.
            let (created, code) =
                unsafe { impl_service_create_with_code(config.as_ptr(), callbacks_ptr, &mut err) };
            finish_service_create(created, code, err, ctx)
        }
        "service.destroy" => destroy_service(params, ctx),
        "service.groups" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_groups(service, &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.logs" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_logs(service, &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.mitmGenerateCa" => {
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_mitm_generate_ca(&mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.notifyScriptEvent" => {
            // Inert (scripts removed): service/event ignored,
            // null/empty params accepted as before (E13).
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: null args are the impl's ignored inputs.
            let code = unsafe {
                impl_notify_script_event(std::ptr::null_mut(), std::ptr::null(), &mut err)
            };
            finish_void(code, err)
        }
        "service.outbounds" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_outbounds(service, &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.processingStatus" => {
            // Inactive shape regardless of service (removed
            // extension); an unknown/absent service is not
            // an error here (E13).
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: null service is the impl's ignored input.
            let code = unsafe { impl_processing_status(std::ptr::null_mut(), &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.providerHealthCheck" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let tag = p_cstring(params, "tag")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code =
                unsafe { impl_provider_health_check(service, tag.as_ptr(), &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.providers" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_providers(service, &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.refreshPlatformState" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_refresh_platform_state(service, &mut err) };
            finish_void(code, err)
        }
        "service.refreshProvider" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let tag = p_cstring(params, "tag")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_refresh_provider(service, tag.as_ptr(), &mut err) };
            finish_void(code, err)
        }
        "service.refreshRuleSet" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let tag = p_cstring(params, "tag")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_refresh_rule_set(service, tag.as_ptr(), &mut err) };
            finish_void(code, err)
        }
        "service.reload" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let config = p_cstring(params, "config")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_service_reload(service, config.as_ptr(), &mut err) };
            finish_void(code, err)
        }
        "service.ruleSets" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_rule_sets(service, &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.runScriptTask" => {
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: removed extension; args are ignored.
            let code = unsafe {
                impl_run_script_task(std::ptr::null_mut(), std::ptr::null(), 0, &mut err)
            };
            finish_void(code, err)
        }
        "service.selectOutbound" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let group = p_cstring(params, "group")?;
            let member = p_cstring(params, "member")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code =
                unsafe { impl_select_outbound(service, group.as_ptr(), member.as_ptr(), &mut err) };
            finish_void(code, err)
        }
        "service.sendNotification" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            // The impl treats null notification fields as
            // empty strings (libbox passthrough); missing/
            // null params keep that meaning (E13).
            let identifier = p_cstring_or_empty(params, "identifier")?;
            let type_name = p_cstring_or_empty(params, "type_name")?;
            let type_id = p_i32(params, "type_id")?;
            let title = p_cstring_or_empty(params, "title")?;
            let body = p_cstring_or_empty(params, "body")?;
            let open_url = p_cstring_or_empty(params, "open_url")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_send_notification(
                    service,
                    identifier.as_ptr(),
                    type_name.as_ptr(),
                    type_id,
                    title.as_ptr(),
                    body.as_ptr(),
                    open_url.as_ptr(),
                    &mut err,
                )
            };
            finish_void(code, err)
        }
        "service.setClashMode" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mode = p_cstring(params, "mode")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_set_clash_mode(service, mode.as_ptr(), &mut err) };
            finish_void(code, err)
        }
        "service.setMitmCa" => {
            // Inert: hosts that unconditionally install a CA
            // still start; null/empty PEMs accepted (E13).
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: null args are the impl's ignored inputs.
            let code = unsafe {
                impl_service_set_mitm_ca(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    &mut err,
                )
            };
            finish_void(code, err)
        }
        "service.setProcessingDirectory" => {
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: inert; directory is ignored.
            let code = unsafe {
                impl_service_set_processing_directory(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    &mut err,
                )
            };
            finish_void(code, err)
        }
        "service.setVpnLifecycle" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let state = p_i32(params, "state")?;
            let routes_withdrawn = p_bool_i32(params, "routes_withdrawn")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code =
                unsafe { impl_set_vpn_lifecycle(service, state, routes_withdrawn, &mut err) };
            finish_void(code, err)
        }
        "service.setWorkingDirectory" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let directory = p_cstring(params, "directory")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_service_set_working_directory(service, directory.as_ptr(), &mut err)
            };
            finish_void(code, err)
        }
        "service.start" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_service_start(service, &mut err) };
            finish_void(code, err)
        }
        "service.startedAt" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out_scalar: i64 = 0;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_service_started_at(service, &mut out_scalar, &mut err) };
            finish_started_at(code, out_scalar, err)
        }
        "service.status" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_status(service, &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.stop" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_service_stop(service, &mut err) };
            finish_void(code, err)
        }
        "service.updateDefaultInterface" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let interface_name = p_cstring(params, "interface_name")?;
            let interface_index = p_i32(params, "interface_index")?;
            let interface_type = p_i32(params, "interface_type")?;
            let is_expensive = p_bool_i32(params, "is_expensive")?;
            let is_constrained = p_bool_i32(params, "is_constrained")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_update_default_interface(
                    service,
                    interface_name.as_ptr(),
                    interface_index,
                    interface_type,
                    is_expensive,
                    is_constrained,
                    &mut err,
                )
            };
            finish_void(code, err)
        }
        "service.updateHostEnvironment" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let environment_json = p_cstring(params, "environment_json")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_update_host_environment(service, environment_json.as_ptr(), &mut err)
            };
            finish_void(code, err)
        }
        "service.urlTest" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let group = p_cstring(params, "group")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_urltest(service, group.as_ptr(), &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "service.writeLog" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let level = p_i32(params, "level")?;
            let message = p_cstring(params, "message")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_write_log(service, level, message.as_ptr(), &mut err) };
            finish_void(code, err)
        }
        "ui.addConfigNodes" => {
            let config = p_cstring(params, "config")?;
            let nodes = p_cstring(params, "nodes")?;
            let default_profile = p_i32(params, "default_profile")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_add_config_nodes(
                    config.as_ptr(),
                    nodes.as_ptr(),
                    default_profile,
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.applyProviderSubscription" => {
            let config = p_cstring(params, "config")?;
            let provider = p_cstring(params, "provider")?;
            let groups = p_cstring(params, "groups")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_apply_provider_subscription(
                    config.as_ptr(),
                    provider.as_ptr(),
                    groups.as_ptr(),
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.applySubscriptionNodes" => {
            let config = p_cstring(params, "config")?;
            let subscription = p_cstring(params, "subscription")?;
            let previous_tags = p_cstring(params, "previous_tags")?;
            let default_profile = p_i32(params, "default_profile")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_apply_subscription_nodes(
                    config.as_ptr(),
                    subscription.as_ptr(),
                    previous_tags.as_ptr(),
                    default_profile,
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.clearDnsCache" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_service_ui_clear_dns_cache(service, &mut err) };
            finish_void(code, err)
        }
        "ui.decodeProfileContent" => {
            let data = p_bytes(params, "data_base64")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_decode_profile_content(data.as_ptr(), data.len(), &mut out, &mut err)
            };
            finish_string(code, out, err)
        }
        "ui.defaultConfig" => {
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_ui_default_config(&mut out, &mut err) };
            finish_string(code, out, err)
        }
        "ui.describeProfileModule" => {
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: removed extension; args are ignored.
            let code = unsafe {
                impl_ui_describe_profile_module(
                    std::ptr::null(),
                    std::ptr::null(),
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.describeProfileModulePanels" => {
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: removed extension; config is ignored.
            let code = unsafe {
                impl_ui_describe_profile_module_panels(std::ptr::null(), &mut out, &mut err)
            };
            finish_string(code, out, err)
        }
        "ui.generateCaptureCa" => {
            // Removed extension: no CA is generated and the
            // key/signer params are ignored, including
            // null/empty ones (E13).
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: null args are the impl's ignored inputs.
            let code = unsafe {
                impl_ui_generate_capture_ca(
                    std::ptr::null(),
                    0,
                    None,
                    std::ptr::null_mut(),
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.listConfigProviders" => {
            let config = p_cstring(params, "config")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code =
                unsafe { impl_ui_list_config_providers(config.as_ptr(), &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "ui.listDnsTransports" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_service_ui_list_dns_transports(service, &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "ui.listProviders" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_service_ui_list_providers(service, &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "ui.parseNodes" => {
            let content = p_cstring(params, "content")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_ui_parse_nodes(content.as_ptr(), &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "ui.preserveConfigNodes" => {
            let previous = p_cstring(params, "previous")?;
            let edited = p_cstring(params, "edited")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_preserve_config_nodes(
                    previous.as_ptr(),
                    edited.as_ptr(),
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.probeEndpoint" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let request = p_cstring(params, "request")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_service_ui_probe_endpoint(service, request.as_ptr(), &mut out, &mut err)
            };
            finish_string(code, out, err)
        }
        "ui.queryDns" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let request = p_cstring(params, "request")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code =
                unsafe { impl_service_ui_query_dns(service, request.as_ptr(), &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "ui.readCaptureStatus" => {
            // Inactive shape with or without a service
            // (removed extension, E13).
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: null service selects the inactive shape.
            let code =
                unsafe { impl_ui_read_capture_status(std::ptr::null_mut(), &mut out, &mut err) };
            finish_string(code, out, err)
        }
        "ui.readLanProxyListeners" => {
            let config = p_cstring(params, "config")?;
            let interface_addresses = p_cstring(params, "interface_addresses")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_read_lan_proxy_listeners(
                    config.as_ptr(),
                    interface_addresses.as_ptr(),
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.removeConfigNodes" => {
            let config = p_cstring(params, "config")?;
            let tags = p_cstring(params, "tags")?;
            let default_profile = p_i32(params, "default_profile")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_remove_config_nodes(
                    config.as_ptr(),
                    tags.as_ptr(),
                    default_profile,
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.removeProviderSubscription" => {
            let config = p_cstring(params, "config")?;
            let tag = p_cstring(params, "tag")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_remove_provider_subscription(
                    config.as_ptr(),
                    tag.as_ptr(),
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.removeRetiredCaptureOptions" => {
            let config = p_cstring(params, "config")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_remove_retired_capture_options(config.as_ptr(), &mut out, &mut err)
            };
            finish_string(code, out, err)
        }
        "ui.retainSubscriptionNodes" => {
            let config = p_cstring(params, "config")?;
            let tags = p_cstring(params, "tags")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_retain_subscription_nodes(
                    config.as_ptr(),
                    tags.as_ptr(),
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.ruleSetUpdateTaskCreate" => {
            let reserved = reserve_handle_id();
            let (service, _guard) = resolve_service(params, ctx)?;
            let tag = p_cstring(params, "tag")?;
            let mut out_task: *mut SbRuleSetUpdateTask = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_service_ui_rule_set_update_task_create(
                    service,
                    tag.as_ptr(),
                    &mut out_task,
                    &mut err,
                )
            };
            finish_task_reserved(
                code,
                out_task as usize,
                err,
                HandleKind::RuleSetUpdateTask,
                reserved,
            )
        }
        "ui.serviceWarpTaskCreate" => {
            let reserved = reserve_handle_id();
            let (service, _guard) = resolve_service(params, ctx)?;
            let mut out_task: *mut SbWarpTask = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code =
                unsafe { impl_service_ui_warp_task_create(service, &mut out_task, &mut err) };
            finish_task_reserved(code, out_task as usize, err, HandleKind::WarpTask, reserved)
        }
        "ui.setConfigNode" => {
            let config = p_cstring(params, "config")?;
            let tag = p_cstring(params, "tag")?;
            let node = p_cstring(params, "node")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_set_config_node(
                    config.as_ptr(),
                    tag.as_ptr(),
                    node.as_ptr(),
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.setLanProxyEnabled" => {
            let config = p_cstring(params, "config")?;
            let enabled = p_bool_i32(params, "enabled")?;
            let initial_port = p_i32(params, "initial_port")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_set_lan_proxy_enabled(
                    config.as_ptr(),
                    enabled,
                    initial_port,
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "ui.setScriptNotificationHandler" => set_script_notification_handler(params, ctx),
        "ui.stopCapture" => {
            // SAFETY: args converted above; out/err are local slots.
            let code = impl_ui_stop_capture();
            finish_code(code)
        }
        "ui.testRouteMatch" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let request = p_cstring(params, "request")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_service_ui_test_route_match(service, request.as_ptr(), &mut out, &mut err)
            };
            finish_string(code, out, err)
        }
        "ui.updateProvider" => {
            let (service, _guard) = resolve_service(params, ctx)?;
            let tag = p_cstring(params, "tag")?;
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_service_ui_update_provider(service, tag.as_ptr(), &mut err) };
            finish_void(code, err)
        }
        "warpTask.close" => {
            let (task, _guard) = resolve_task(params, ctx, HandleKind::WarpTask)?;
            // SAFETY: args converted above; out/err are local slots.
            unsafe { impl_ui_warp_task_close(task as *mut SbWarpTask) };
            Ok(json!({}))
        }
        "warpTask.create" => {
            let reserved = reserve_handle_id();
            let mut out_task: *mut SbWarpTask = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe { impl_ui_warp_task_create(&mut out_task, &mut err) };
            finish_task_reserved(code, out_task as usize, err, HandleKind::WarpTask, reserved)
        }
        "warpTask.destroy" => destroy_task(params, ctx, HandleKind::WarpTask),
        "warpTask.register" => {
            let (task, _guard) = resolve_task(params, ctx, HandleKind::WarpTask)?;
            let name = p_cstring(params, "name")?;
            let http_version = p_i32(params, "http_version")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_warp_task_register(
                    task as *mut SbWarpTask,
                    name.as_ptr(),
                    http_version,
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        "warpTask.registerWireGuard" => {
            let (task, _guard) = resolve_task(params, ctx, HandleKind::WarpTask)?;
            let name = p_cstring(params, "name")?;
            let mut out: *mut c_char = std::ptr::null_mut();
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args converted above; out/err are local slots.
            let code = unsafe {
                impl_ui_warp_task_register_wireguard(
                    task as *mut SbWarpTask,
                    name.as_ptr(),
                    &mut out,
                    &mut err,
                )
            };
            finish_string(code, out, err)
        }
        _ => Err(HubError::new(
            "method_not_found",
            format!("unknown method: {method}"),
            SBFFI_INVALID,
        )),
    }
}

// ---------------------------------------------------------------------
// Param conversion. Missing/wrong-typed params are
// invalid_params (legacy code 2), like a null C argument.
// ---------------------------------------------------------------------

fn p_cstring(params: &Value, key: &str) -> Result<CString, HubError> {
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
fn p_cstring_or_empty(params: &Value, key: &str) -> Result<CString, HubError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(CString::default()),
        Some(_) => p_cstring(params, key),
    }
}

fn p_i32(params: &Value, key: &str) -> Result<i32, HubError> {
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
/// is_expensive/routes_withdrawn/enabled), the shim sends
/// 0/1 integers; both are the documented shape, anything
/// else is invalid_params (E14 refinement).
fn p_bool_i32(params: &Value, key: &str) -> Result<i32, HubError> {
    match params.get(key) {
        Some(Value::Bool(value)) => Ok(i32::from(*value)),
        _ => p_i32(params, key),
    }
}

fn p_bytes(params: &Value, key: &str) -> Result<Vec<u8>, HubError> {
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

fn base64_decode(text: &str) -> Option<Vec<u8>> {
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
// hub.rs): it is validated through the registry exactly
// like an id, and an unknown, destroyed, or wrong-kind
// pointer is invalid_argument here — never dereferenced and
// never freed. Either way the call holds an in-flight slot
// so destroy drains instead of freeing under it. A missing/0
// id (or a null shim pointer) resolves to a null pointer and
// the impl decides (some are inert with no service, most
// error invalid_argument exactly like a null C handle).
// ---------------------------------------------------------------------

fn resolve_handle(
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

fn resolve_service(
    params: &Value,
    ctx: &CallCtx,
) -> Result<(*mut SbService, Option<crate::hub::InFlightGuard>), HubError> {
    let (ptr, guard) = resolve_handle(params, "service", ctx.raw_service, HandleKind::Service)?;
    Ok((ptr as *mut SbService, guard))
}

fn resolve_task(
    params: &Value,
    ctx: &CallCtx,
    kind: HandleKind,
) -> Result<(usize, Option<crate::hub::InFlightGuard>), HubError> {
    resolve_handle(params, "task", ctx.raw_task, kind)
}

fn destroy_service(params: &Value, ctx: &CallCtx) -> HubResult {
    let ptr = if ctx.raw_service != 0 {
        retire_handle_ptr(ctx.raw_service, HandleKind::Service)
            .ok_or_else(|| HubError::invalid_argument("unknown or destroyed service handle"))?
    } else {
        // A wrong-typed service param used to resolve to
        // "no service" and destroy silently succeeded,
        // leaking the service (E14).
        match params.get("service") {
            None | Some(Value::Null) => 0,
            Some(value) => {
                let id = value
                    .as_u64()
                    .ok_or_else(|| HubError::invalid_params("param service must be a handle id"))?;
                if id == 0 {
                    0
                } else {
                    retire_handle(id, HandleKind::Service).ok_or_else(|| {
                        HubError::invalid_argument(format!("unknown service handle: {id}"))
                    })?
                }
            }
        }
    };
    if ptr != 0 {
        // SAFETY: retired above, so no dispatch call is using
        // it; destroyed exactly once.
        unsafe { impl_service_destroy(ptr as *mut SbService) };
    }
    Ok(json!({}))
}

fn destroy_task(params: &Value, ctx: &CallCtx, kind: HandleKind) -> HubResult {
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
unsafe fn close_task(ptr: usize, kind: HandleKind) {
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

// ---------------------------------------------------------------------
// Result finishing: capture the impl's out/err slots. The
// error kind mirrors the legacy code (2 = invalid_argument,
// anything else = error) and the message is the impl's own.
// ---------------------------------------------------------------------

fn take_out_string(ptr: *mut c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let text = cstr_to_string(ptr).unwrap_or_default();
    // SAFETY: ptr came from write_out in the impl.
    unsafe { impl_free_string(ptr) };
    text
}

/// Map an impl failure code to a hub error (E15):
/// SBFFI_INVALID is `invalid_argument`, everything else
/// (including a bogus SBFFI_OK from a null task pointer)
/// is `error` with legacy SBFFI_ERROR — never legacy 0,
/// which the shim would read as success.
fn finish_error(code: i32, err: *mut c_char) -> HubError {
    let message = take_out_string(err);
    let message = if message.is_empty() {
        format!("sing-box ffi error (code {code})")
    } else {
        message
    };
    if code == SBFFI_INVALID {
        HubError::invalid_argument(message)
    } else {
        HubError::new("error", message, SBFFI_ERROR)
    }
}

fn finish_void(code: i32, err: *mut c_char) -> HubResult {
    if code == SBFFI_OK {
        take_out_string(err);
        Ok(json!({}))
    } else {
        Err(finish_error(code, err))
    }
}

fn finish_code(code: i32) -> HubResult {
    if code == SBFFI_OK {
        Ok(json!({}))
    } else {
        Err(finish_error(code, std::ptr::null_mut()))
    }
}

fn finish_string(code: i32, out: *mut c_char, err: *mut c_char) -> HubResult {
    if code == SBFFI_OK {
        take_out_string(err);
        Ok(Value::String(take_out_string(out)))
    } else {
        take_out_string(out);
        Err(finish_error(code, err))
    }
}

fn finish_bool(code: i32, value: i32, err: *mut c_char) -> HubResult {
    if code == SBFFI_OK {
        take_out_string(err);
        Ok(json!({"value": value != 0}))
    } else {
        Err(finish_error(code, err))
    }
}

fn finish_started_at(code: i32, value: i64, err: *mut c_char) -> HubResult {
    if code == SBFFI_OK {
        take_out_string(err);
        Ok(json!({"started_at": value}))
    } else {
        Err(finish_error(code, err))
    }
}

/// Register a just-created task under an id reserved
/// before creation, so the task (a rule-set update starts
/// fetching inside create) is never reachable through a
/// guessed id before its creator returns (E12).
fn finish_task_reserved(
    code: i32,
    ptr: usize,
    err: *mut c_char,
    kind: HandleKind,
    id: u64,
) -> HubResult {
    if code == SBFFI_OK && ptr != 0 {
        take_out_string(err);
        register_handle_with_id(ptr, kind, id);
        Ok(json!({"task": id}))
    } else {
        Err(finish_error(code, err))
    }
}

fn create_callbacks(
    params: &Value,
    ctx: &CallCtx,
) -> Result<Option<SbPlatformCallbacks>, HubError> {
    if let Some(callbacks) = ctx.platform_callbacks {
        return Ok(Some(callbacks));
    }
    // Only "none" (no platform) and "host"/absent (the
    // registered platform host) are meaningful; a typo
    // used to silently fall back to the host (E14).
    match params.get("platform") {
        None | Some(Value::Null) => Ok(platform_host()),
        Some(Value::String(value)) if value == "none" => Ok(None),
        Some(Value::String(value)) if value == "host" => Ok(platform_host()),
        Some(other) => Err(HubError::invalid_params(format!(
            "param platform must be \"none\" or \"host\", got {other}"
        ))),
    }
}

fn finish_service_create(
    created: *mut SbService,
    code: i32,
    err: *mut c_char,
    ctx: &CallCtx,
) -> HubResult {
    if created.is_null() {
        return Err(finish_error(code, err));
    }
    take_out_string(err);
    // Wire the hub handle and event sink BEFORE registering
    // (E12): ids are sequential, so registering first let
    // another caller guess the id and start the service
    // before the sink existed — ensure_engine then installed
    // hooks without it and that generation's log/mode/select
    // pushes were lost. A reserved id cannot be acquired.
    let id = reserve_handle_id();
    // Hub-created services push log/clash_mode/select as
    // events to subscribed sessions; shim-created services
    // keep the platform callbacks' on_* fields. Record the
    // handle id either way so event params can name it.
    // SAFETY: just created, not yet shared.
    let service = unsafe { &*created };
    {
        let mut inner = service.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.hub_handle = id;
        if ctx.session.is_some() {
            inner.event_sink = Some(Arc::new(move |topic: &str, mut params: Value| {
                if let Some(object) = params.as_object_mut() {
                    object.insert("service".to_string(), json!(id));
                }
                emit_event(topic, params);
            }));
        }
    }
    register_handle_with_id(created as usize, HandleKind::Service, id);
    Ok(json!({"service": id}))
}

fn set_script_notification_handler(_params: &Value, ctx: &CallCtx) -> HubResult {
    // The impl records the handler process-globally and
    // ignores the service (scripts removed); an absent or
    // unknown service is not an error (E13).
    match ctx.script_handler {
        // Shim path: record the C handler exactly as before
        // (scripts are removed; it never fires).
        Some((handler, user_data)) => {
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: args from the shim; err is a local slot.
            let code = unsafe {
                impl_ui_set_script_notification_handler(
                    std::ptr::null_mut(),
                    handler,
                    user_data as *mut c_void,
                    &mut err,
                )
            };
            finish_void(code, err)
        }
        // Hub path: script notifications are the
        // `script_notification` event topic; subscribing is
        // events.watch. Nothing to register here.
        None => Ok(json!({"topic": "script_notification"})),
    }
}

// ---------------------------------------------------------------------
// Hub-native methods.
// ---------------------------------------------------------------------

fn events_watch(params: &Value, ctx: &CallCtx, watch: bool) -> HubResult {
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
fn start_status_ticker(params: &Value, session: Arc<crate::hub::Session>) -> HubResult {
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

fn tun_adopt_fd(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    if service.is_null() {
        return Err(HubError::invalid_argument("null service handle"));
    }
    let tag = params
        .get("tag")
        .and_then(Value::as_str)
        .filter(|tag| !tag.is_empty())
        .ok_or_else(|| HubError::invalid_params("param tag must be a non-empty string"))?
        .to_string();
    let fd_handle = params
        .get("fd_handle")
        .and_then(Value::as_u64)
        .ok_or_else(|| HubError::invalid_params("param fd_handle must be a handle id"))?;
    #[cfg(unix)]
    {
        let fd = crate::hub::take_adopted_fd(fd_handle)
            .ok_or_else(|| HubError::invalid_argument(format!("unknown fd handle: {fd_handle}")))?;
        // SAFETY: resolved above and held by the in-flight
        // guard for the duration of this call.
        let service = unsafe { &*service };
        let mut inner = service.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Validate before attaching (E17): adopting into a
        // running service would silently take effect only
        // at the next start, and a tag naming no TUN
        // inbound would hold the fd unused until destroy.
        // On refusal the descriptor goes back to the
        // pending pool for retry/release.
        if inner.started_at.is_some() {
            drop(inner);
            crate::hub::restore_adopted_fd(fd_handle, fd);
            return Err(HubError::new(
                "unavailable",
                "tun.adoptFd requires a stopped service; the descriptor stays pending",
                SBFFI_ERROR,
            ));
        }
        let known_tag = option::parse(&inner.config).is_ok_and(|options| {
            options.inbounds.iter().any(|inbound| {
                inbound.tag == tag && matches!(inbound.kind, option::InboundKind::Tun(_))
            })
        });
        if !known_tag {
            drop(inner);
            crate::hub::restore_adopted_fd(fd_handle, fd);
            return Err(HubError::invalid_argument(format!(
                "no tun inbound with tag {tag} in this service config; descriptor stays pending"
            )));
        }
        let replaced = inner.adopted_tun_fds.insert(tag.clone(), fd).is_some();
        Ok(json!({"tag": tag, "replaced": replaced}))
    }
    #[cfg(not(unix))]
    {
        let _ = (tag, fd_handle);
        Err(HubError::new(
            "unavailable",
            "tun.adoptFd is only available on unix hosts",
            SBFFI_ERROR,
        ))
    }
}

/// Release a pending adopted descriptor without attaching
/// it (closes the fd). Gives hosts an exit for descriptors
/// adopted but never used (E17).
fn tun_release_fd(params: &Value) -> HubResult {
    let fd_handle = params
        .get("fd_handle")
        .and_then(Value::as_u64)
        .ok_or_else(|| HubError::invalid_params("param fd_handle must be a handle id"))?;
    #[cfg(unix)]
    {
        if crate::hub::release_adopted_fd(fd_handle) {
            Ok(json!({"released": true}))
        } else {
            Err(HubError::invalid_argument(format!(
                "unknown fd handle: {fd_handle}"
            )))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fd_handle;
        Err(HubError::new(
            "unavailable",
            "tun.releaseFd is only available on unix hosts",
            SBFFI_ERROR,
        ))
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
mod error_mapping_tests {
    use super::*;

    /// E15: one failure, one mapping — kind, legacy code
    /// and JSON-RPC code agree across hub and shim.
    #[test]
    fn error_mapping_is_consistent() {
        let ctx = CallCtx::default();
        // Unknown method.
        let error = dispatch("no.suchMethod", &json!({}), &ctx).expect_err("unknown method");
        assert_eq!(error.kind, "method_not_found");
        assert_eq!(error.legacy_code, SBFFI_INVALID);
        // Missing param shape.
        let error = dispatch("config.check", &json!({}), &ctx).expect_err("missing config");
        assert_eq!(error.kind, "invalid_params");
        assert_eq!(error.legacy_code, SBFFI_INVALID);
        // Config content error: error/1, not invalid.
        let error = dispatch("config.check", &json!({"config": "not json"}), &ctx)
            .expect_err("bad config content");
        assert_eq!(error.kind, "error");
        assert_eq!(error.legacy_code, SBFFI_ERROR);
        // Unknown handle: invalid_argument/2.
        let error = dispatch("service.status", &json!({"service": 999_999}), &ctx)
            .expect_err("unknown handle");
        assert_eq!(error.kind, "invalid_argument");
        assert_eq!(error.legacy_code, SBFFI_INVALID);
        // Unknown clash mode: invalid_argument/2 (was
        // flattened to error/1 by with_service).
        let created = dispatch(
            "service.create",
            &json!({"config": "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}", "platform": "none"}),
            &ctx,
        )
        .expect("service.create");
        let service_id = created["service"].as_u64().unwrap();
        let error = dispatch(
            "service.setClashMode",
            &json!({"service": service_id, "mode": "no-such-mode"}),
            &ctx,
        )
        .expect_err("unknown clash mode");
        assert_eq!(error.kind, "invalid_argument", "{}", error.message);
        assert_eq!(error.legacy_code, SBFFI_INVALID);
        dispatch("service.destroy", &json!({"service": service_id}), &ctx)
            .expect("service.destroy");
        // A null task pointer with an OK code is an error
        // with legacy SBFFI_ERROR, never legacy 0 (which
        // the shim would read as success).
        let error = finish_task_reserved(
            SBFFI_OK,
            0,
            std::ptr::null_mut(),
            HandleKind::HttpTask,
            reserve_handle_id(),
        )
        .expect_err("null task must error");
        assert_eq!(error.kind, "error");
        assert_eq!(error.legacy_code, SBFFI_ERROR);
    }
}

#[cfg(all(test, unix))]
mod adopt_fd_tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0i32; 2];
        // SAFETY: pipe writes two valid fds into the array.
        assert_eq!(unsafe { libc_pipe(&mut fds) }, 0);
        // SAFETY: both fds came from pipe and are owned here.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    // libc is not a direct ffi dependency; declare pipe(2).
    unsafe extern "C" {
        #[link_name = "pipe"]
        fn libc_pipe(fds: *mut [i32; 2]) -> i32;
    }

    /// E17: adopted descriptors had no bound, no release
    /// path, duplicate adoption double-closed, and
    /// tun.adoptFd silently held fds for unknown tags or
    /// running services.
    #[test]
    fn adopt_fd_lifecycle() {
        let ctx = CallCtx::default();
        // Duplicate adoption of the same fd number is
        // refused without closing the first adoption.
        let (read_end, write_end) = pipe();
        let raw = write_end.as_raw_fd();
        let handle = crate::hub::adopt_fd(write_end);
        assert_ne!(handle, 0);
        // SAFETY: deliberately re-adopt the same number;
        // adopt_fd must forget this duplicate, not close it.
        let duplicate = unsafe { OwnedFd::from_raw_fd(raw) };
        assert_eq!(crate::hub::adopt_fd(duplicate), 0, "duplicate fd refused");
        // The first adoption is still open: releasing it
        // through the hub works exactly once.
        dispatch("tun.releaseFd", &json!({"fd_handle": handle}), &ctx).expect("tun.releaseFd");
        assert!(
            dispatch("tun.releaseFd", &json!({"fd_handle": handle}), &ctx).is_err(),
            "second release must error"
        );
        drop(read_end);

        // Unknown tag: refused, descriptor stays pending
        // and can then be released.
        let created = dispatch(
            "service.create",
            &json!({
                "config": "{\"inbounds\":[{\"type\":\"tun\",\"tag\":\"tun-in\",\"address\":[\"172.19.0.1/30\"]}],\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}",
                "platform": "none"
            }),
            &ctx,
        )
        .expect("service.create");
        let service_id = created["service"].as_u64().unwrap();
        let (read_end, write_end) = pipe();
        let handle = crate::hub::adopt_fd(write_end);
        assert_ne!(handle, 0);
        assert!(
            dispatch(
                "tun.adoptFd",
                &json!({"service": service_id, "tag": "no-such-tag", "fd_handle": handle}),
                &ctx,
            )
            .is_err(),
            "unknown tun tag must error"
        );
        let result = dispatch(
            "tun.adoptFd",
            &json!({"service": service_id, "tag": "tun-in", "fd_handle": handle}),
            &ctx,
        )
        .expect("tun.adoptFd after refusal (descriptor stayed pending)");
        assert_eq!(result["replaced"], false);
        drop(read_end);
        dispatch("service.destroy", &json!({"service": service_id}), &ctx)
            .expect("service.destroy");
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
