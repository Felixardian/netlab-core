#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

pub(super) fn http_task_close(params: &Value, ctx: &CallCtx) -> HubResult {
    let (task, _guard) = resolve_task(params, ctx, HandleKind::HttpTask)?;
    // SAFETY: args converted above; out/err are local slots.
    unsafe { impl_ui_http_task_close(task as *mut SbHttpTask) };
    Ok(json!({}))
}

pub(super) fn http_task_create(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let reserved = reserve_handle_id();
    let mut out_task: *mut SbHttpTask = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_ui_http_task_create(&mut out_task, &mut err) };
    finish_task_reserved(code, out_task as usize, err, HandleKind::HttpTask, reserved)
}

pub(super) fn http_task_profile_get(params: &Value, ctx: &CallCtx) -> HubResult {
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

pub(super) fn ui_decode_profile_content(params: &Value, _ctx: &CallCtx) -> HubResult {
    let data = p_bytes(params, "data_base64")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code =
        unsafe { impl_ui_decode_profile_content(data.as_ptr(), data.len(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_read_lan_proxy_listeners(params: &Value, _ctx: &CallCtx) -> HubResult {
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

pub(super) fn ui_set_lan_proxy_enabled(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let enabled = p_bool_i32(params, "enabled")?;
    let initial_port = p_i32(params, "initial_port")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe {
        impl_ui_set_lan_proxy_enabled(config.as_ptr(), enabled, initial_port, &mut out, &mut err)
    };
    finish_string(code, out, err)
}

pub(super) fn warp_task_close(params: &Value, ctx: &CallCtx) -> HubResult {
    let (task, _guard) = resolve_task(params, ctx, HandleKind::WarpTask)?;
    // SAFETY: args converted above; out/err are local slots.
    unsafe { impl_ui_warp_task_close(task as *mut SbWarpTask) };
    Ok(json!({}))
}

pub(super) fn warp_task_create(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let reserved = reserve_handle_id();
    let mut out_task: *mut SbWarpTask = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_ui_warp_task_create(&mut out_task, &mut err) };
    finish_task_reserved(code, out_task as usize, err, HandleKind::WarpTask, reserved)
}

pub(super) fn warp_task_register(params: &Value, ctx: &CallCtx) -> HubResult {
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

pub(super) fn warp_task_register_wire_guard(params: &Value, ctx: &CallCtx) -> HubResult {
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
