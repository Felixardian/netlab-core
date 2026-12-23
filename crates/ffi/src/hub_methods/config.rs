#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

pub(super) fn core_hello(_params: &Value, _ctx: &CallCtx) -> HubResult {
    Ok(json!({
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
        }))
}

pub(super) fn config_check(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_check_config(config.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn config_describe_module(_params: &Value, _ctx: &CallCtx) -> HubResult {
    // Removed extension: the impl ignores config/id
    // and always errors REMOVED_PROCESSING, including
    // for null/empty params (E13).
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: null args are the impl's ignored inputs.
    let code =
        unsafe { impl_describe_module(std::ptr::null(), std::ptr::null(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn config_format(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_format_config(config.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn config_has_tun_inbound(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let mut out_scalar: i32 = 0;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_has_tun_inbound(config.as_ptr(), &mut out_scalar, &mut err) };
    finish_bool(code, out_scalar, err)
}

pub(super) fn config_module_panels(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: removed extension; config is ignored.
    let code = unsafe { impl_module_panels(std::ptr::null(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn config_modules(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_modules(config.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn config_needs_mitm_ca(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let mut out_scalar: i32 = 0;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_needs_mitm_ca(config.as_ptr(), &mut out_scalar, &mut err) };
    finish_bool(code, out_scalar, err)
}

pub(super) fn core_abi_version(_params: &Value, _ctx: &CallCtx) -> HubResult {
    Ok(json!({"abi_version": impl_abi_version()}))
}

pub(super) fn core_free_string(_params: &Value, _ctx: &CallCtx) -> HubResult {
    // Hub messages are owned by the receiver;
    // there is no string to free.
    Ok(json!({}))
}

pub(super) fn core_unimplemented(params: &Value, _ctx: &CallCtx) -> HubResult {
    let feature = p_cstring(params, "feature")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_unimplemented(feature.as_ptr(), &mut err) };
    finish_void(code, err)
}

pub(super) fn core_version(_params: &Value, _ctx: &CallCtx) -> HubResult {
    Ok(
        json!({"version": cstr_to_string(impl_version()).unwrap_or_default(),
              "abi_version": SBFFI_ABI_VERSION}),
    )
}
