// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- SBR ui_* config-document transforms (batches 1-2) ----
//
// libbox equivalents: GetUIDefaultConfig, ParseUINodes,
// AddUIConfigNodes, SetUIConfigNode, RemoveUIConfigNodes,
// PreserveUIConfigNodes (batch 1), ApplyUISubscriptionNodes,
// RetainUISubscriptionNodes, ApplyUIProviderSubscription,
// RemoveUIProviderSubscription, ListUIConfigProviders (batch 2)
// (experimental/libbox/ui_nodes*.go, ui_providers.go).
// String results mirror gomobile StringBox.value; the add result
// is JSON {"config","added","skipped"} mirroring
// UIConfigNodeUpdate fields and the subscription result JSON
// {"config","tags","added","skipped","warnings"} mirroring
// UISubscriptionNodeUpdate. Remaining ui_* transforms (LAN/WARP,
// capture migration, modules editing) are not ported yet; see
// crates/ffi/README.md.

pub(crate) fn ui_string(
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
    result: Result<String, String>,
) -> i32 {
    match result {
        Ok(text) => {
            write_out(out, &text);
            SBFFI_OK
        }
        Err(message) => fail(err_out, SBFFI_ERROR, message),
    }
}

/// libbox `GetUIDefaultConfig`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_default_config(
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        write_out(out, engine::ui_nodes::default_config());
        SBFFI_OK
    })
}

/// libbox `ParseUINodes`: result JSON
/// {"format","nodes","skipped","hint"}.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_parse_nodes(
    content: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match cstr_to_string(content) {
        Ok(content) => ui_string(out, err_out, engine::ui_nodes::parse_nodes(&content)),
        Err(message) => fail(err_out, SBFFI_INVALID, message),
    })
}

/// libbox `AddUIConfigNodes`: out JSON
/// {"config","added","skipped"}.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_add_config_nodes(
    config: *const c_char,
    nodes: *const c_char,
    default_profile: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (config, nodes) = match (cstr_to_string(config), cstr_to_string(nodes)) {
            (Ok(config), Ok(nodes)) => (config, nodes),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        match engine::ui_nodes::add_config_nodes(&config, &nodes, default_profile != 0) {
            Ok(update) => {
                let text = json!({
                    "config": update.config,
                    "added": update.added,
                    "skipped": update.skipped,
                })
                .to_string();
                write_out(out, &text);
                SBFFI_OK
            }
            Err(message) => fail(err_out, SBFFI_ERROR, message),
        }
    })
}

/// libbox `SetUIConfigNode`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_set_config_node(
    config: *const c_char,
    tag: *const c_char,
    node: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let args = (
            cstr_to_string(config),
            cstr_to_string(tag),
            cstr_to_string(node),
        );
        let (config, tag, node) = match args {
            (Ok(config), Ok(tag), Ok(node)) => (config, tag, node),
            (Err(message), _, _) | (_, Err(message), _) | (_, _, Err(message)) => {
                return fail(err_out, SBFFI_INVALID, message)
            }
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::set_config_node(&config, &tag, &node),
        )
    })
}

/// libbox `RemoveUIConfigNodes` (tags is a JSON name array).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_remove_config_nodes(
    config: *const c_char,
    tags: *const c_char,
    default_profile: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (config, tags) = match (cstr_to_string(config), cstr_to_string(tags)) {
            (Ok(config), Ok(tags)) => (config, tags),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::remove_config_nodes(&config, &tags, default_profile != 0),
        )
    })
}

/// libbox `PreserveUIConfigNodes`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_preserve_config_nodes(
    previous: *const c_char,
    edited: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (previous, edited) = match (cstr_to_string(previous), cstr_to_string(edited)) {
            (Ok(previous), Ok(edited)) => (previous, edited),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::preserve_config_nodes(&previous, &edited),
        )
    })
}

/// libbox `ApplyUISubscriptionNodes`: out JSON
/// {"config","tags","added","skipped","warnings"}
/// (UISubscriptionNodeUpdate; tags is a JSON name array string).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_apply_subscription_nodes(
    config: *const c_char,
    subscription: *const c_char,
    previous_tags: *const c_char,
    default_profile: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let args = (
            cstr_to_string(config),
            cstr_to_string(subscription),
            cstr_to_string(previous_tags),
        );
        let (config, subscription, previous_tags) = match args {
            (Ok(config), Ok(subscription), Ok(previous_tags)) => {
                (config, subscription, previous_tags)
            }
            (Err(message), _, _) | (_, Err(message), _) | (_, _, Err(message)) => {
                return fail(err_out, SBFFI_INVALID, message)
            }
        };
        match engine::ui_nodes::apply_subscription_nodes(
            &config,
            &subscription,
            &previous_tags,
            default_profile != 0,
        ) {
            Ok(update) => {
                let text = json!({
                    "config": update.config,
                    "tags": update.tags,
                    "added": update.added,
                    "skipped": update.skipped,
                    "warnings": update.warnings,
                })
                .to_string();
                write_out(out, &text);
                SBFFI_OK
            }
            Err(message) => fail(err_out, SBFFI_ERROR, message),
        }
    })
}

/// libbox `RetainUISubscriptionNodes` (tags is a JSON name array).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_retain_subscription_nodes(
    config: *const c_char,
    tags: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (config, tags) = match (cstr_to_string(config), cstr_to_string(tags)) {
            (Ok(config), Ok(tags)) => (config, tags),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::retain_subscription_nodes(&config, &tags),
        )
    })
}

/// libbox `ApplyUIProviderSubscription` (groups is a JSON name
/// array of the checked groups).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_apply_provider_subscription(
    config: *const c_char,
    provider: *const c_char,
    groups: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let args = (
            cstr_to_string(config),
            cstr_to_string(provider),
            cstr_to_string(groups),
        );
        let (config, provider, groups) = match args {
            (Ok(config), Ok(provider), Ok(groups)) => (config, provider, groups),
            (Err(message), _, _) | (_, Err(message), _) | (_, _, Err(message)) => {
                return fail(err_out, SBFFI_INVALID, message)
            }
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::apply_provider_subscription(&config, &provider, &groups),
        )
    })
}

/// libbox `RemoveUIProviderSubscription`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_remove_provider_subscription(
    config: *const c_char,
    tag: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (config, tag) = match (cstr_to_string(config), cstr_to_string(tag)) {
            (Ok(config), Ok(tag)) => (config, tag),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::remove_provider_subscription(&config, &tag),
        )
    })
}

/// libbox `ListUIConfigProviders`: out JSON
/// {"providers":[...],"groups":[...]} read from the document.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_list_config_providers(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match cstr_to_string(config) {
        Ok(config) => ui_string(
            out,
            err_out,
            engine::ui_nodes::list_config_providers(&config),
        ),
        Err(message) => fail(err_out, SBFFI_INVALID, message),
    })
}
