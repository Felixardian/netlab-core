#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

pub(super) fn service_close_connection(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let id = p_cstring(params, "id")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_close_connection(service, id.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn service_close_connections(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_close_connections(service, &mut err) };
    finish_void(code, err)
}

pub(super) fn service_connections(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_connections(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_outbounds(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_outbounds(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_provider_health_check(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let tag = p_cstring(params, "tag")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_provider_health_check(service, tag.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_providers(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_providers(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_refresh_provider(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let tag = p_cstring(params, "tag")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_refresh_provider(service, tag.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn service_refresh_rule_set(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let tag = p_cstring(params, "tag")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_refresh_rule_set(service, tag.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn service_rule_sets(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_rule_sets(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_status(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_status(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_tailscale_status(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_tailscale_status(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_memory_stats(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_memory_stats(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

/// Host memory-pressure trim (detail batch 6): params
/// `{service, level}` where level is the Android
/// TRIM_MEMORY_* constant from onTrimMemory (onLowMemory
/// hosts pass 80). Unknown levels error explicitly.
pub(super) fn service_trim_memory(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let level = params.get("level").and_then(Value::as_i64).ok_or_else(|| {
        HubError::invalid_params(
            "service.trimMemory: level (Android TRIM_MEMORY_* integer) required",
        )
    })?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_trim_memory(service, level, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_clear_memory_caches(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_clear_memory_caches(service, &mut out, &mut err) };
    finish_string(code, out, err)
}
