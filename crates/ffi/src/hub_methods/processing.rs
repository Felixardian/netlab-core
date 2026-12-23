#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

pub(super) fn service_mitm_generate_ca(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_mitm_generate_ca(&mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_notify_script_event(_params: &Value, _ctx: &CallCtx) -> HubResult {
    // Inert (scripts removed): service/event ignored,
    // null/empty params accepted as before (E13).
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: null args are the impl's ignored inputs.
    let code =
        unsafe { impl_notify_script_event(std::ptr::null_mut(), std::ptr::null(), &mut err) };
    finish_void(code, err)
}

pub(super) fn service_processing_status(_params: &Value, _ctx: &CallCtx) -> HubResult {
    // Inactive shape regardless of service (removed
    // extension); an unknown/absent service is not
    // an error here (E13).
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: null service is the impl's ignored input.
    let code = unsafe { impl_processing_status(std::ptr::null_mut(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn service_run_script_task(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: removed extension; args are ignored.
    let code = unsafe { impl_run_script_task(std::ptr::null_mut(), std::ptr::null(), 0, &mut err) };
    finish_void(code, err)
}

pub(super) fn service_set_mitm_ca(_params: &Value, _ctx: &CallCtx) -> HubResult {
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

pub(super) fn service_set_processing_directory(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: inert; directory is ignored.
    let code = unsafe {
        impl_service_set_processing_directory(std::ptr::null_mut(), std::ptr::null(), &mut err)
    };
    finish_void(code, err)
}

pub(super) fn ui_describe_profile_module(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: removed extension; args are ignored.
    let code = unsafe {
        impl_ui_describe_profile_module(std::ptr::null(), std::ptr::null(), &mut out, &mut err)
    };
    finish_string(code, out, err)
}

pub(super) fn ui_describe_profile_module_panels(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: removed extension; config is ignored.
    let code =
        unsafe { impl_ui_describe_profile_module_panels(std::ptr::null(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_generate_capture_ca(_params: &Value, _ctx: &CallCtx) -> HubResult {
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

pub(super) fn ui_read_capture_status(_params: &Value, _ctx: &CallCtx) -> HubResult {
    // Inactive shape with or without a service
    // (removed extension, E13).
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: null service selects the inactive shape.
    let code = unsafe { impl_ui_read_capture_status(std::ptr::null_mut(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_remove_retired_capture_options(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code =
        unsafe { impl_ui_remove_retired_capture_options(config.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_stop_capture(_params: &Value, _ctx: &CallCtx) -> HubResult {
    // SAFETY: args converted above; out/err are local slots.
    let code = impl_ui_stop_capture();
    finish_code(code)
}

pub(super) fn set_script_notification_handler(_params: &Value, ctx: &CallCtx) -> HubResult {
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
