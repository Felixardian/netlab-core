#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

pub(super) fn service_clash_mode(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_clash_mode(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_clear_logs(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_clear_logs(service, &mut err) };
    finish_void(code, err)
}

pub(super) fn service_create(params: &Value, ctx: &CallCtx) -> HubResult {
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

pub(super) fn service_groups(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_groups(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_logs(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_logs(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_refresh_platform_state(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_refresh_platform_state(service, &mut err) };
    finish_void(code, err)
}

pub(super) fn service_reload(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let config = p_cstring(params, "config")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_reload(service, config.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn service_select_outbound(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let group = p_cstring(params, "group")?;
    let member = p_cstring(params, "member")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_select_outbound(service, group.as_ptr(), member.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn service_send_notification(params: &Value, ctx: &CallCtx) -> HubResult {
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

pub(super) fn service_set_clash_mode(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mode = p_cstring(params, "mode")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_set_clash_mode(service, mode.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn service_set_vpn_lifecycle(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let state = p_i32(params, "state")?;
    let routes_withdrawn = p_bool_i32(params, "routes_withdrawn")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_set_vpn_lifecycle(service, state, routes_withdrawn, &mut err) };
    finish_void(code, err)
}

pub(super) fn service_set_working_directory(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let directory = p_cstring(params, "directory")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_set_working_directory(service, directory.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn service_start(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_start(service, &mut err) };
    finish_void(code, err)
}

pub(super) fn service_started_at(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out_scalar: i64 = 0;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_started_at(service, &mut out_scalar, &mut err) };
    finish_started_at(code, out_scalar, err)
}

pub(super) fn service_stop(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_stop(service, &mut err) };
    finish_void(code, err)
}

pub(super) fn service_update_default_interface(params: &Value, ctx: &CallCtx) -> HubResult {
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

pub(super) fn service_update_host_environment(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let environment_json = p_cstring(params, "environment_json")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code =
        unsafe { impl_update_host_environment(service, environment_json.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn service_url_test(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let group = p_cstring(params, "group")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_urltest(service, group.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_fetch_via_outbound(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let outbound = p_cstring(params, "outbound")?;
    let url = p_cstring(params, "url")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe {
        impl_fetch_via_outbound(service, outbound.as_ptr(), url.as_ptr(), &mut out, &mut err)
    };
    finish_string(code, out, err)
}

pub(super) fn service_fetch_routed(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let url = p_cstring(params, "url")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_fetch_routed(service, url.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_write_log(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let level = p_i32(params, "level")?;
    let message = p_cstring(params, "message")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_write_log(service, level, message.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn resolve_service(
    params: &Value,
    ctx: &CallCtx,
) -> Result<(*mut SbService, Option<crate::hub::InFlightGuard>), HubError> {
    let (ptr, guard) = resolve_handle(params, "service", ctx.raw_service, HandleKind::Service)?;
    Ok((ptr as *mut SbService, guard))
}

pub(super) fn destroy_service(params: &Value, ctx: &CallCtx) -> HubResult {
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

pub(super) fn create_callbacks(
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
