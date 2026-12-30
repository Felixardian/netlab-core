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

pub(super) fn service_reset_network(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_reset_network(service, &mut err) };
    finish_void(code, err)
}

pub(super) fn service_reload(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let config = p_cstring(params, "config")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let (code, generation) = unsafe {
        if ctx.raw_service != 0 {
            impl_service_reload_with_generation(service, config.as_ptr(), &mut err)
        } else {
            impl_configured_start(service, config.as_ptr(), &mut err, false)
        }
    };
    finish_generation(code, err, generation)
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
    // Optional generation tag (absent = legacy untagged
    // report from an old host, still applied).
    let generation = p_opt_u64(params, "generation")?.unwrap_or(0);
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let (code, accepted) = unsafe {
        impl_set_vpn_lifecycle_gen(service, state, routes_withdrawn, generation, &mut err)
    };
    finish_void(code, err)?;
    Ok(json!({"accepted": accepted}))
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
    if params.get("config").is_some() {
        return service_reload(params, ctx);
    }
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let (code, generation) = unsafe { impl_service_start_with_generation(service, &mut err) };
    finish_generation(code, err, generation)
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
    let (code, generation) = unsafe { impl_service_stop_with_generation(service, &mut err) };
    finish_generation(code, err, generation)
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

/// `service.stunTest` (hub-native): params
/// `{service, server?, outbound?}`; missing/null/empty
/// `server` = api default STUN server, missing/null/empty
/// `outbound` = default outbound. Result is the JSON text
/// documented on `impl_stun_test`. Params are validated
/// before the service handle resolves so a malformed
/// server is `invalid_params` even with no service.
pub(super) fn service_stun_test(params: &Value, ctx: &CallCtx) -> HubResult {
    let server = p_cstring_or_empty(params, "server")?;
    validate_stun_server(server.to_str().unwrap_or_default())?;
    let outbound = p_cstring_or_empty(params, "outbound")?;
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe {
        impl_stun_test(
            service,
            server.as_ptr(),
            outbound.as_ptr(),
            &mut out,
            &mut err,
        )
    };
    finish_string(code, out, err)
}

/// Explicit `server` shape check: `host`, `host:port`, or
/// bracketed IPv6 `[addr]` / `[addr]:port`. The api layer
/// parses leniently (an out-of-range port silently fell
/// back to 3478, a bare IPv6 address was mis-split into
/// host/port); reject those here instead of mutating the
/// request (E14). Empty is the documented default.
fn validate_stun_server(server: &str) -> Result<(), HubError> {
    if server.is_empty() {
        return Ok(());
    }
    let invalid = |reason: &str| {
        HubError::invalid_params(format!(
            "param server must be host, host:port or [ipv6]:port ({reason}): {server}"
        ))
    };
    if server.chars().any(char::is_whitespace) || server.contains("://") {
        return Err(invalid("no whitespace or scheme"));
    }
    let check_port = |port: &str| -> Result<(), HubError> {
        match port.parse::<u32>() {
            Ok(1..=65535) if port.bytes().all(|b| b.is_ascii_digit()) => Ok(()),
            _ => Err(invalid("port must be 1-65535")),
        }
    };
    if let Some(rest) = server.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            return Err(invalid("missing closing bracket"));
        };
        if addr.is_empty() {
            return Err(invalid("empty host"));
        }
        return match tail.strip_prefix(':') {
            Some(port) => check_port(port),
            None if tail.is_empty() => Ok(()),
            None => Err(invalid("unexpected text after bracket")),
        };
    }
    match server.split_once(':') {
        None => Ok(()),
        Some((host, port)) => {
            if host.is_empty() {
                return Err(invalid("empty host"));
            }
            if port.contains(':') {
                return Err(invalid("IPv6 addresses need brackets"));
            }
            check_port(port)
        }
    }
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
    // Do not hold lifecycle serialization while draining: an in-flight
    // stop may itself be queued on it. Reject direct reentry before unlink.
    if ctx.raw_service != 0
        || params
            .get("service")
            .and_then(Value::as_u64)
            .is_some_and(|id| id != 0)
    {
        crate::service::check_lifecycle_reentry()
            .map_err(|message| HubError::new("error", message, SBFFI_ERROR))?;
    }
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
        unsafe { destroy_retired_service(ptr as *mut SbService) }
            .map_err(|message| HubError::new("error", message, SBFFI_ERROR))?;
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

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn reentrant_destroy_leaves_service_registered() {
        let ctx = CallCtx::default();
        let created = dispatch(
            "service.create",
            &json!({"config":"{}", "platform":"none"}),
            &ctx,
        )
        .unwrap();
        let params = json!({"service": created["service"]});
        let outer = crate::service::acquire_lifecycle("test", std::ptr::null_mut()).unwrap();
        let error = dispatch("service.destroy", &params, &ctx).unwrap_err();
        assert!(error.message.contains("reentrant"));
        drop(outer);
        dispatch("service.destroy", &params, &ctx).unwrap();
        assert!(dispatch("service.destroy", &params, &ctx).is_err());
    }
}
