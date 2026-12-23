#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

pub(super) fn ui_add_config_nodes(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let nodes = p_cstring(params, "nodes")?;
    let default_profile = p_bool_i32(params, "default_profile")?;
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

pub(super) fn ui_apply_provider_subscription(params: &Value, _ctx: &CallCtx) -> HubResult {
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

pub(super) fn ui_apply_subscription_nodes(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let subscription = p_cstring(params, "subscription")?;
    let previous_tags = p_cstring(params, "previous_tags")?;
    let default_profile = p_bool_i32(params, "default_profile")?;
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

pub(super) fn ui_default_config(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_ui_default_config(&mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_list_config_providers(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_ui_list_config_providers(config.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_parse_nodes(params: &Value, _ctx: &CallCtx) -> HubResult {
    let content = p_cstring(params, "content")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe { impl_ui_parse_nodes(content.as_ptr(), &mut out, &mut err) };
    finish_string(code, out, err)
}

pub(super) fn ui_preserve_config_nodes(params: &Value, _ctx: &CallCtx) -> HubResult {
    let previous = p_cstring(params, "previous")?;
    let edited = p_cstring(params, "edited")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe {
        impl_ui_preserve_config_nodes(previous.as_ptr(), edited.as_ptr(), &mut out, &mut err)
    };
    finish_string(code, out, err)
}

pub(super) fn ui_remove_config_nodes(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let tags = p_cstring(params, "tags")?;
    let default_profile = p_bool_i32(params, "default_profile")?;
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

pub(super) fn ui_remove_provider_subscription(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let tag = p_cstring(params, "tag")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe {
        impl_ui_remove_provider_subscription(config.as_ptr(), tag.as_ptr(), &mut out, &mut err)
    };
    finish_string(code, out, err)
}

pub(super) fn ui_retain_subscription_nodes(params: &Value, _ctx: &CallCtx) -> HubResult {
    let config = p_cstring(params, "config")?;
    let tags = p_cstring(params, "tags")?;
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: args converted above; out/err are local slots.
    let code = unsafe {
        impl_ui_retain_subscription_nodes(config.as_ptr(), tags.as_ptr(), &mut out, &mut err)
    };
    finish_string(code, out, err)
}

pub(super) fn ui_set_config_node(params: &Value, _ctx: &CallCtx) -> HubResult {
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
