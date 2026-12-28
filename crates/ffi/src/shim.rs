// Deprecated `sbffi_*` C surface: a compatibility shim over
// hub dispatch, kept so existing C hosts keep linking while
// they move to `sbffi_hub_*` (ffi/README.md has the method
// mapping). Every function builds the method's params and
// calls `hub_methods::dispatch` — there is no second
// implementation. New hosts must not use these; they will be
// removed once no host links them.
//
// Handle pointers handed to shim functions are borrowed
// tokens naming registry entries (hub/registry.rs ownership rules):
// dispatch validates them through the registry, so unknown,
// destroyed, or wrong-kind pointers error instead of being
// dereferenced or freed.
//
// The three exceptions that do not dispatch: `sbffi_version`
// / `sbffi_abi_version` return static values, and
// `sbffi_free_string` frees strings this shim handed out
// (hub messages are owned by the receiver instead).

#[allow(unused_imports)]
use super::*;
use crate::hub::{retire_handle, CallCtx, HandleKind};
use crate::hub_methods::{base64_encode, dispatch};

fn shim_string(ptr: *const c_char) -> Value {
    if ptr.is_null() {
        Value::Null
    } else {
        match cstr_to_string(ptr) {
            Ok(text) => Value::String(text),
            Err(_) => Value::Null,
        }
    }
}

fn shim_bytes(ptr: *const u8, len: usize) -> Value {
    if ptr.is_null() && len > 0 {
        return Value::Null;
    }
    let bytes = if len == 0 {
        &[][..]
    } else {
        // SAFETY: caller contract — len readable bytes.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    };
    Value::String(base64_encode(bytes))
}

fn shim_void(result: crate::hub::HubResult, err_out: *mut *mut c_char) -> i32 {
    match result {
        Ok(_) => SBFFI_OK,
        Err(error) => fail(err_out, error.legacy_code, error.message),
    }
}

fn shim_code(result: crate::hub::HubResult) -> i32 {
    match result {
        Ok(_) => SBFFI_OK,
        Err(error) => error.legacy_code,
    }
}

fn shim_string_out(
    result: crate::hub::HubResult,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    match result {
        Ok(Value::String(text)) => {
            write_out(out, &text);
            SBFFI_OK
        }
        Ok(_) => fail(
            err_out,
            SBFFI_ERROR,
            "internal error: hub result is not a string",
        ),
        Err(error) => fail(err_out, error.legacy_code, error.message),
    }
}

fn shim_bool_out(result: crate::hub::HubResult, out: *mut i32, err_out: *mut *mut c_char) -> i32 {
    match result {
        Ok(value) => match value["value"].as_bool() {
            Some(flag) => {
                if !out.is_null() {
                    // SAFETY: caller-provided out pointer.
                    unsafe { *out = i32::from(flag) };
                }
                SBFFI_OK
            }
            None => fail(
                err_out,
                SBFFI_ERROR,
                "internal error: hub result has no boolean value",
            ),
        },
        Err(error) => fail(err_out, error.legacy_code, error.message),
    }
}

fn shim_i64_out(
    result: crate::hub::HubResult,
    key: &str,
    out: *mut i64,
    err_out: *mut *mut c_char,
) -> i32 {
    match result {
        Ok(value) => match value[key].as_i64() {
            Some(number) => {
                if !out.is_null() {
                    // SAFETY: caller-provided out pointer.
                    unsafe { *out = number };
                }
                SBFFI_OK
            }
            None => fail(
                err_out,
                SBFFI_ERROR,
                "internal error: hub result has no integer value",
            ),
        },
        Err(error) => fail(err_out, error.legacy_code, error.message),
    }
}

/// Destroy a task dispatch just created and registered when
/// the shim cannot hand it to the host (null `out_task`, or
/// the registry no longer resolves it). Without this the
/// registered task leaks: the host never received a pointer,
/// so nothing can ever destroy it (E3), and a rule-set
/// update task would keep fetching ownerless.
fn destroy_created_task(id: u64, kind: HandleKind) {
    if let Some(ptr) = retire_handle(id, kind) {
        // SAFETY: retired above, so no dispatch call is using
        // it; destroyed exactly once.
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
}

fn shim_task_out(
    result: crate::hub::HubResult,
    out_task: *mut *mut c_void,
    err_out: *mut *mut c_char,
    kind: HandleKind,
) -> i32 {
    match result {
        Ok(value) => {
            let id = value["task"].as_u64().unwrap_or(0);
            if out_task.is_null() {
                destroy_created_task(id, kind);
                return fail(err_out, SBFFI_INVALID, "null out_task argument");
            }
            let Some(ptr) = crate::hub::handle_ptr(id) else {
                destroy_created_task(id, kind);
                return fail(err_out, SBFFI_ERROR, "created task handle did not resolve");
            };
            // SAFETY: caller-provided out pointer.
            unsafe { *out_task = ptr as *mut c_void };
            SBFFI_OK
        }
        Err(error) => fail(err_out, error.legacy_code, error.message),
    }
}

/// Reject a null `out_task` before dispatch creates (and, for
/// rule-set updates, starts) the task at all.
fn shim_task_precheck(out_task: *mut *mut c_void, err_out: *mut *mut c_char) -> Option<i32> {
    if out_task.is_null() {
        Some(fail(err_out, SBFFI_INVALID, "null out_task argument"))
    } else {
        None
    }
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `core.abiVersion`). Forwards through hub dispatch.
#[no_mangle]
pub extern "C" fn sbffi_abi_version() -> u32 {
    impl_abi_version()
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `config.check`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_check_config(
    config: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("config.check", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.clashMode`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_clash_mode(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.clashMode", &params, &ctx);
    shim_string_out(result, out_json, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.clearLogs`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_clear_logs(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.clearLogs", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.closeConnection`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_close_connection(
    service: *mut SbService,
    id: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"id": shim_string(id)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.closeConnection", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.closeConnections`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_close_connections(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.closeConnections", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.connections`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_connections(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.connections", &params, &ctx);
    shim_string_out(result, out_json, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `config.describeModule`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_describe_module(
    config: *const c_char,
    id: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config), "id": shim_string(id)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("config.describeModule", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `config.format`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_format_config(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("config.format", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `core.freeString`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_free_string(ptr: *mut c_char) {
    // Strings handed out by this shim still come
    // from write_out and are freed the same way.
    // SAFETY: ptr came from a shim out-parameter.
    unsafe { impl_free_string(ptr) }
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.groups`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_groups(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.groups", &params, &ctx);
    shim_string_out(result, out_json, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `config.hasTunInbound`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_has_tun_inbound(
    config: *const c_char,
    out_has_tun: *mut i32,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("config.hasTunInbound", &params, &ctx);
    shim_bool_out(result, out_has_tun, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.mitmGenerateCa`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_mitm_generate_ca(
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("service.mitmGenerateCa", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `config.modulePanels`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_module_panels(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("config.modulePanels", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `config.modules`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_modules(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("config.modules", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `config.needsMitmCa`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_needs_mitm_ca(
    config: *const c_char,
    out_needs: *mut i32,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("config.needsMitmCa", &params, &ctx);
    shim_bool_out(result, out_needs, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.notifyScriptEvent`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_notify_script_event(
    service: *mut SbService,
    event: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"event": shim_string(event)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.notifyScriptEvent", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.outbounds`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_outbounds(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.outbounds", &params, &ctx);
    shim_string_out(result, out_json, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.processingStatus`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_processing_status(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.processingStatus", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.providerHealthCheck`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_provider_health_check(
    service: *mut SbService,
    tag: *const c_char,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"tag": shim_string(tag)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.providerHealthCheck", &params, &ctx);
    shim_string_out(result, out_json, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.providers`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_providers(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.providers", &params, &ctx);
    shim_string_out(result, out_json, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.refreshPlatformState`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_refresh_platform_state(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.refreshPlatformState", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.refreshProvider`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_refresh_provider(
    service: *mut SbService,
    tag: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"tag": shim_string(tag)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.refreshProvider", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.refreshRuleSet`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_refresh_rule_set(
    service: *mut SbService,
    tag: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"tag": shim_string(tag)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.refreshRuleSet", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.ruleSets`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_rule_sets(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.ruleSets", &params, &ctx);
    shim_string_out(result, out_json, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.runScriptTask`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_run_script_task(
    service: *mut SbService,
    kind: *const c_char,
    index: i32,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"kind": shim_string(kind), "index": index});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.runScriptTask", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.selectOutbound`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_select_outbound(
    service: *mut SbService,
    group: *const c_char,
    member: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"group": shim_string(group), "member": shim_string(member)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.selectOutbound", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.sendNotification`). Forwards through hub dispatch.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn sbffi_send_notification(
    service: *mut SbService,
    identifier: *const c_char,
    type_name: *const c_char,
    type_id: i32,
    title: *const c_char,
    body: *const c_char,
    open_url: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"identifier": shim_string(identifier), "type_name": shim_string(type_name), "type_id": type_id, "title": shim_string(title), "body": shim_string(body), "open_url": shim_string(open_url)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.sendNotification", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.create`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_create(
    config: *const c_char,
    callbacks: *const SbPlatformCallbacks,
    err_out: *mut *mut c_char,
) -> *mut SbService {
    let params = json!({"config": shim_string(config)});
    let platform_callbacks = if callbacks.is_null() {
        Some(SbPlatformCallbacks::default())
    } else {
        // SAFETY: caller contract; struct is copied.
        Some(unsafe { *callbacks })
    };
    let ctx = CallCtx {
        platform_callbacks,
        ..Default::default()
    };
    let result = dispatch("service.create", &params, &ctx);
    match result {
        Ok(value) => match value["service"].as_u64().and_then(crate::hub::handle_ptr) {
            Some(ptr) => ptr as *mut SbService,
            None => {
                write_out(err_out, "created service handle did not resolve");
                std::ptr::null_mut()
            }
        },
        Err(error) => {
            write_out(err_out, &error.message);
            std::ptr::null_mut()
        }
    }
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.destroy`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_destroy(service: *mut SbService) {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.destroy", &params, &ctx);
    let _ = result;
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.reload`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_reload(
    service: *mut SbService,
    config: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.reload", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.setMitmCa`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_mitm_ca(
    service: *mut SbService,
    cert_pem: *const c_char,
    key_pem: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"cert_pem": shim_string(cert_pem), "key_pem": shim_string(key_pem)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.setMitmCa", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.setProcessingDirectory`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_processing_directory(
    service: *mut SbService,
    directory: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"directory": shim_string(directory)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.setProcessingDirectory", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.setWorkingDirectory`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_working_directory(
    service: *mut SbService,
    directory: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"directory": shim_string(directory)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.setWorkingDirectory", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.start`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_start(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.start", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.startedAt`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_started_at(
    service: *mut SbService,
    out_started_at: *mut i64,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.startedAt", &params, &ctx);
    shim_i64_out(result, "started_at", out_started_at, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.stop`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_stop(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.stop", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.clearDnsCache`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_clear_dns_cache(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("ui.clearDnsCache", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.listDnsTransports`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_list_dns_transports(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("ui.listDnsTransports", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.listProviders`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_list_providers(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("ui.listProviders", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.probeEndpoint`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_probe_endpoint(
    service: *mut SbService,
    request: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"request": shim_string(request)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("ui.probeEndpoint", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.queryDns`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_query_dns(
    service: *mut SbService,
    request: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"request": shim_string(request)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("ui.queryDns", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.ruleSetUpdateTaskCreate`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_rule_set_update_task_create(
    service: *mut SbService,
    tag: *const c_char,
    out_task: *mut *mut SbRuleSetUpdateTask,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"tag": shim_string(tag)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    if let Some(code) = shim_task_precheck(out_task as *mut *mut c_void, err_out) {
        return code;
    }
    let result = dispatch("ui.ruleSetUpdateTaskCreate", &params, &ctx);
    shim_task_out(
        result,
        out_task as *mut *mut c_void,
        err_out,
        HandleKind::RuleSetUpdateTask,
    )
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.testRouteMatch`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_test_route_match(
    service: *mut SbService,
    request: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"request": shim_string(request)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("ui.testRouteMatch", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.updateProvider`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_update_provider(
    service: *mut SbService,
    tag: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"tag": shim_string(tag)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("ui.updateProvider", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.serviceWarpTaskCreate`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_warp_task_create(
    service: *mut SbService,
    out_task: *mut *mut SbWarpTask,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    if let Some(code) = shim_task_precheck(out_task as *mut *mut c_void, err_out) {
        return code;
    }
    let result = dispatch("ui.serviceWarpTaskCreate", &params, &ctx);
    shim_task_out(
        result,
        out_task as *mut *mut c_void,
        err_out,
        HandleKind::WarpTask,
    )
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.setClashMode`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_set_clash_mode(
    service: *mut SbService,
    mode: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"mode": shim_string(mode)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.setClashMode", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.setVpnLifecycle`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_set_vpn_lifecycle(
    service: *mut SbService,
    state: i32,
    routes_withdrawn: i32,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"state": state, "routes_withdrawn": routes_withdrawn});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.setVpnLifecycle", &params, &ctx);
    shim_void(result, err_out)
}

/// Generation-tagged VPN lifecycle report: `generation`
/// is the value from `service.status` / the start result
/// for the instance this report belongs to; late reports
/// from older generations are ignored. Forwards through
/// hub dispatch (`service.setVpnLifecycle`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_set_vpn_lifecycle_generation(
    service: *mut SbService,
    state: i32,
    routes_withdrawn: i32,
    generation: i64,
    err_out: *mut *mut c_char,
) -> i32 {
    let params =
        json!({"state": state, "routes_withdrawn": routes_withdrawn, "generation": generation});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.setVpnLifecycle", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.status`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_status(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.status", &params, &ctx);
    shim_string_out(result, out_json, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.addConfigNodes`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_add_config_nodes(
    config: *const c_char,
    nodes: *const c_char,
    default_profile: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config), "nodes": shim_string(nodes), "default_profile": default_profile});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.addConfigNodes", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.applyProviderSubscription`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_apply_provider_subscription(
    config: *const c_char,
    provider: *const c_char,
    groups: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config), "provider": shim_string(provider), "groups": shim_string(groups)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.applyProviderSubscription", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.applySubscriptionNodes`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_apply_subscription_nodes(
    config: *const c_char,
    subscription: *const c_char,
    previous_tags: *const c_char,
    default_profile: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config), "subscription": shim_string(subscription), "previous_tags": shim_string(previous_tags), "default_profile": default_profile});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.applySubscriptionNodes", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.decodeProfileContent`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_decode_profile_content(
    data: *const u8,
    data_len: usize,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"data_base64": shim_bytes(data, data_len)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.decodeProfileContent", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.defaultConfig`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_default_config(
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.defaultConfig", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.describeProfileModule`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_describe_profile_module(
    config: *const c_char,
    id: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config), "id": shim_string(id)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.describeProfileModule", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.describeProfileModulePanels`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_describe_profile_module_panels(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.describeProfileModulePanels", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.generateCaptureCa`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_generate_capture_ca(
    public_key_der: *const u8,
    public_key_len: usize,
    sign: Option<SbCaptureSignFn>,
    user_data: *mut c_void,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"public_key_der_base64": shim_bytes(public_key_der, public_key_len)});
    // Removed method (E13): sign/user_data are ignored,
    // dispatch always errors with the removal message.
    let _ = (sign, user_data);
    let ctx = CallCtx::default();
    let result = dispatch("ui.generateCaptureCa", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `httpTask.close`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_close(task: *mut SbHttpTask) {
    let params = json!({});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("httpTask.close", &params, &ctx);
    let _ = result;
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `httpTask.create`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_create(
    out_task: *mut *mut SbHttpTask,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        ..Default::default()
    };
    if let Some(code) = shim_task_precheck(out_task as *mut *mut c_void, err_out) {
        return code;
    }
    let result = dispatch("httpTask.create", &params, &ctx);
    shim_task_out(
        result,
        out_task as *mut *mut c_void,
        err_out,
        HandleKind::HttpTask,
    )
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `httpTask.destroy`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_destroy(task: *mut SbHttpTask) {
    let params = json!({});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("httpTask.destroy", &params, &ctx);
    let _ = result;
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `httpTask.profileGet`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_profile_get(
    task: *mut SbHttpTask,
    url: *const c_char,
    user_agent: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"url": shim_string(url), "user_agent": shim_string(user_agent)});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("httpTask.profileGet", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.listConfigProviders`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_list_config_providers(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.listConfigProviders", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.parseNodes`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_parse_nodes(
    content: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"content": shim_string(content)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.parseNodes", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.preserveConfigNodes`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_preserve_config_nodes(
    previous: *const c_char,
    edited: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"previous": shim_string(previous), "edited": shim_string(edited)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.preserveConfigNodes", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.readCaptureStatus`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_read_capture_status(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("ui.readCaptureStatus", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.readLanProxyListeners`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_read_lan_proxy_listeners(
    config: *const c_char,
    interface_addresses: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config), "interface_addresses": shim_string(interface_addresses)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.readLanProxyListeners", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.removeConfigNodes`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_remove_config_nodes(
    config: *const c_char,
    tags: *const c_char,
    default_profile: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config), "tags": shim_string(tags), "default_profile": default_profile});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.removeConfigNodes", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.removeProviderSubscription`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_remove_provider_subscription(
    config: *const c_char,
    tag: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config), "tag": shim_string(tag)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.removeProviderSubscription", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.removeRetiredCaptureOptions`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_remove_retired_capture_options(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.removeRetiredCaptureOptions", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.retainSubscriptionNodes`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_retain_subscription_nodes(
    config: *const c_char,
    tags: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"config": shim_string(config), "tags": shim_string(tags)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.retainSubscriptionNodes", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ruleSetUpdateTask.close`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_rule_set_update_task_close(task: *mut SbRuleSetUpdateTask) {
    let params = json!({});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("ruleSetUpdateTask.close", &params, &ctx);
    let _ = result;
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ruleSetUpdateTask.destroy`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_rule_set_update_task_destroy(task: *mut SbRuleSetUpdateTask) {
    let params = json!({});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("ruleSetUpdateTask.destroy", &params, &ctx);
    let _ = result;
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ruleSetUpdateTask.join`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_rule_set_update_task_join(task: *mut SbRuleSetUpdateTask) {
    let params = json!({});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("ruleSetUpdateTask.join", &params, &ctx);
    let _ = result;
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ruleSetUpdateTask.run`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_rule_set_update_task_run(
    task: *mut SbRuleSetUpdateTask,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("ruleSetUpdateTask.run", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.setConfigNode`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_set_config_node(
    config: *const c_char,
    tag: *const c_char,
    node: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params =
        json!({"config": shim_string(config), "tag": shim_string(tag), "node": shim_string(node)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.setConfigNode", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.setLanProxyEnabled`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_set_lan_proxy_enabled(
    config: *const c_char,
    enabled: i32,
    initial_port: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params =
        json!({"config": shim_string(config), "enabled": enabled, "initial_port": initial_port});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.setLanProxyEnabled", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.setScriptNotificationHandler`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_set_script_notification_handler(
    service: *mut SbService,
    callback: Option<SbScriptNotificationFn>,
    user_data: *mut c_void,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        raw_service: service as usize,
        script_handler: Some((callback, user_data as usize)),
        ..Default::default()
    };
    let result = dispatch("ui.setScriptNotificationHandler", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `ui.stopCapture`). Forwards through hub dispatch.
#[no_mangle]
pub extern "C" fn sbffi_ui_stop_capture() -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("ui.stopCapture", &params, &ctx);
    shim_code(result)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `warpTask.close`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_close(task: *mut SbWarpTask) {
    let params = json!({});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("warpTask.close", &params, &ctx);
    let _ = result;
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `warpTask.create`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_create(
    out_task: *mut *mut SbWarpTask,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({});
    let ctx = CallCtx {
        ..Default::default()
    };
    if let Some(code) = shim_task_precheck(out_task as *mut *mut c_void, err_out) {
        return code;
    }
    let result = dispatch("warpTask.create", &params, &ctx);
    shim_task_out(
        result,
        out_task as *mut *mut c_void,
        err_out,
        HandleKind::WarpTask,
    )
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `warpTask.destroy`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_destroy(task: *mut SbWarpTask) {
    let params = json!({});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("warpTask.destroy", &params, &ctx);
    let _ = result;
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `warpTask.register`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_register(
    task: *mut SbWarpTask,
    name: *const c_char,
    http_version: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"name": shim_string(name), "http_version": http_version});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("warpTask.register", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `warpTask.registerWireGuard`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_register_wireguard(
    task: *mut SbWarpTask,
    name: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"name": shim_string(name)});
    let ctx = CallCtx {
        raw_task: task as usize,
        ..Default::default()
    };
    let result = dispatch("warpTask.registerWireGuard", &params, &ctx);
    shim_string_out(result, out, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `core.unimplemented`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_unimplemented(
    feature: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"feature": shim_string(feature)});
    let ctx = CallCtx {
        ..Default::default()
    };
    let result = dispatch("core.unimplemented", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.updateDefaultInterface`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_update_default_interface(
    service: *mut SbService,
    interface_name: *const c_char,
    interface_index: i32,
    interface_type: i32,
    is_expensive: i32,
    is_constrained: i32,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"interface_name": shim_string(interface_name), "interface_index": interface_index, "interface_type": interface_type, "is_expensive": is_expensive, "is_constrained": is_constrained});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.updateDefaultInterface", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.updateHostEnvironment`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_update_host_environment(
    service: *mut SbService,
    environment_json: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"environment_json": shim_string(environment_json)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.updateHostEnvironment", &params, &ctx);
    shim_void(result, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.urlTest`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_urltest(
    service: *mut SbService,
    group: *const c_char,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"group": shim_string(group)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.urlTest", &params, &ctx);
    shim_string_out(result, out_json, err_out)
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `core.version`). Forwards through hub dispatch.
#[no_mangle]
pub extern "C" fn sbffi_version() -> *const c_char {
    // Static string; the hub form is core.version.
    impl_version()
}

/// Deprecated: use the hub (`sbffi_hub_*`, method
/// `service.writeLog`). Forwards through hub dispatch.
#[no_mangle]
pub unsafe extern "C" fn sbffi_write_log(
    service: *mut SbService,
    level: i32,
    message: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let params = json!({"level": level, "message": shim_string(message)});
    let ctx = CallCtx {
        raw_service: service as usize,
        ..Default::default()
    };
    let result = dispatch("service.writeLog", &params, &ctx);
    shim_void(result, err_out)
}

#[cfg(test)]
mod shim_task_out_tests {
    use super::*;
    use crate::hub::acquire_handle;

    /// E3: a null `out_task` must not leak the task dispatch
    /// already created and registered — the host got no
    /// pointer, so nothing could ever destroy it.
    #[test]
    fn null_out_task_does_not_leak_created_task() {
        let created =
            dispatch("httpTask.create", &json!({}), &CallCtx::default()).expect("httpTask.create");
        let id = created["task"].as_u64().expect("task id");
        let mut err: *mut c_char = std::ptr::null_mut();
        let code = shim_task_out(
            Ok(json!({ "task": id })),
            std::ptr::null_mut(),
            &mut err,
            HandleKind::HttpTask,
        );
        assert_eq!(code, SBFFI_INVALID);
        assert!(
            acquire_handle(id, HandleKind::HttpTask).is_none(),
            "task {id} still registered after null out_task (leaked)"
        );
        if !err.is_null() {
            // SAFETY: error string handed out by the shim.
            unsafe { sbffi_free_string(err) };
        }
    }

    /// The public shim entries reject a null `out_task`
    /// before dispatch, so no task is created at all (the
    /// service variants would otherwise start a fetch).
    #[test]
    fn shim_task_creates_reject_null_out_task() {
        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: null out_task is the case under test; the
        // service pointer is never reached past the precheck.
        let codes = unsafe {
            [
                sbffi_ui_http_task_create(std::ptr::null_mut(), &mut err),
                sbffi_ui_warp_task_create(std::ptr::null_mut(), &mut err),
                sbffi_service_ui_warp_task_create(
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut err,
                ),
            ]
        };
        assert_eq!(codes, [SBFFI_INVALID; 3]);
        if !err.is_null() {
            // SAFETY: error string handed out by the shim.
            unsafe { sbffi_free_string(err) };
        }
    }
}
