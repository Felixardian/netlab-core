#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

pub(super) fn rule_set_update_task_close(params: &Value, ctx: &CallCtx) -> HubResult {
    let (task, _guard) = resolve_task(params, ctx, HandleKind::RuleSetUpdateTask)?;
    // SAFETY: args converted above; out/err are local slots.
    unsafe { impl_ui_rule_set_update_task_close(task as *mut SbRuleSetUpdateTask) };
    Ok(json!({}))
}

pub(super) fn rule_set_update_task_join(params: &Value, ctx: &CallCtx) -> HubResult {
    let (task, _guard) = resolve_task(params, ctx, HandleKind::RuleSetUpdateTask)?;
    // SAFETY: args converted above; out/err are local slots.
    unsafe { impl_ui_rule_set_update_task_join(task as *mut SbRuleSetUpdateTask) };
    Ok(json!({}))
}

pub(super) fn rule_set_update_task_run(params: &Value, ctx: &CallCtx) -> HubResult {
    let (task, _guard) = resolve_task(params, ctx, HandleKind::RuleSetUpdateTask)?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code =
        unsafe { impl_ui_rule_set_update_task_run(task as *mut SbRuleSetUpdateTask, &mut err) };
    finish_void(code, err)
}

pub(super) fn ui_dns_cache(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let number = |key: &str, default: usize, max: usize| match params.get(key) {
        None => Ok(default),
        Some(value) => value
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n <= max)
            .ok_or_else(|| HubError::invalid_params("ui.dnsCache: invalid offset or limit")),
    };
    let offset = number("offset", 0, usize::MAX)?;
    let limit = number("limit", 128, 128)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    let code = with_running_engine(service, &mut err, &mut out, |engine, _| {
        Ok(Some(engine.ui_dns_cache(offset, limit)))
    });
    finish_string(code, out, err)
}

pub(super) fn ui_clear_dns_cache(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_ui_clear_dns_cache(service, &mut err) };
    finish_void(code, err)
}

pub(super) fn ui_list_dns_transports(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_ui_list_dns_transports(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_list_providers(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_ui_list_providers(service, &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_probe_endpoint(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let request = p_cstring(params, "request")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code =
        unsafe { impl_service_ui_probe_endpoint(service, request.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_query_dns(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let request = p_cstring(params, "request")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_ui_query_dns(service, request.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_rule_set_update_task_create(params: &Value, ctx: &CallCtx) -> HubResult {
    let reserved = reserve_handle_id();
    let (service, _guard) = resolve_service(params, ctx)?;
    let tag = p_cstring(params, "tag")?;
    let mut out_task: *mut SbRuleSetUpdateTask = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe {
        impl_service_ui_rule_set_update_task_create(service, tag.as_ptr(), &mut out_task, &mut err)
    };
    finish_task_reserved(
        code,
        out_task as usize,
        err,
        HandleKind::RuleSetUpdateTask,
        reserved,
    )
}

pub(super) fn ui_service_warp_task_create(params: &Value, ctx: &CallCtx) -> HubResult {
    let reserved = reserve_handle_id();
    let (service, _guard) = resolve_service(params, ctx)?;
    let mut out_task: *mut SbWarpTask = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_ui_warp_task_create(service, &mut out_task, &mut err) };
    finish_task_reserved(code, out_task as usize, err, HandleKind::WarpTask, reserved)
}

pub(super) fn ui_test_route_match(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let request = p_cstring(params, "request")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code =
        unsafe { impl_service_ui_test_route_match(service, request.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_update_provider(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    let tag = p_cstring(params, "tag")?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_service_ui_update_provider(service, tag.as_ptr(), &mut err) };
    finish_void(code, err)
}
