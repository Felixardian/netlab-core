// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- SBR ui_* transforms (batches 1-2) ----

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiDefaultConfig(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiDefaultConfig_impl(env, _class)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiDefaultConfig_impl(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    call_json(&mut env, |out, err| unsafe {
        sbffi_ui_default_config(out, err)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiParseNodes(
    env: JNIEnv,
    _class: JClass,
    content: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiParseNodes_impl(env, _class, content)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiParseNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    content: JString,
) -> jstring {
    let Some(content) = java_string(&mut env, &content) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&content, |content| unsafe {
            sbffi_ui_parse_nodes(content, out, err)
        })
    })
}

/// Returns JSON {"config","added","skipped"}.
#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiAddConfigNodes(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    nodes: JString,
    default_profile: jboolean,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiAddConfigNodes_impl(
            env,
            _class,
            config,
            nodes,
            default_profile,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiAddConfigNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    nodes: JString,
    default_profile: jboolean,
) -> jstring {
    let (Some(config), Some(nodes)) = (
        java_string(&mut env, &config),
        java_string(&mut env, &nodes),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&nodes, |nodes| unsafe {
                sbffi_ui_add_config_nodes(config, nodes, i32::from(default_profile != 0), out, err)
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiSetConfigNode(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    tag: JString,
    node: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiSetConfigNode_impl(
            env, _class, config, tag, node,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiSetConfigNode_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    tag: JString,
    node: JString,
) -> jstring {
    let (Some(config), Some(tag), Some(node)) = (
        java_string(&mut env, &config),
        java_string(&mut env, &tag),
        java_string(&mut env, &node),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&tag, |tag| {
                with_cstring(&node, |node| unsafe {
                    sbffi_ui_set_config_node(config, tag, node, out, err)
                })
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveConfigNodes(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    tags: JString,
    default_profile: jboolean,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveConfigNodes_impl(
            env,
            _class,
            config,
            tags,
            default_profile,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveConfigNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    tags: JString,
    default_profile: jboolean,
) -> jstring {
    let (Some(config), Some(tags)) = (java_string(&mut env, &config), java_string(&mut env, &tags))
    else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&tags, |tags| unsafe {
                sbffi_ui_remove_config_nodes(
                    config,
                    tags,
                    i32::from(default_profile != 0),
                    out,
                    err,
                )
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiPreserveConfigNodes(
    env: JNIEnv,
    _class: JClass,
    previous: JString,
    edited: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiPreserveConfigNodes_impl(
            env, _class, previous, edited,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiPreserveConfigNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    previous: JString,
    edited: JString,
) -> jstring {
    let (Some(previous), Some(edited)) = (
        java_string(&mut env, &previous),
        java_string(&mut env, &edited),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&previous, |previous| {
            with_cstring(&edited, |edited| unsafe {
                sbffi_ui_preserve_config_nodes(previous, edited, out, err)
            })
        })
    })
}

/// Returns JSON {"config","tags","added","skipped","warnings"}.
#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiApplySubscriptionNodes(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    subscription: JString,
    previous_tags: JString,
    default_profile: jboolean,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiApplySubscriptionNodes_impl(
            env,
            _class,
            config,
            subscription,
            previous_tags,
            default_profile,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiApplySubscriptionNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    subscription: JString,
    previous_tags: JString,
    default_profile: jboolean,
) -> jstring {
    let (Some(config), Some(subscription), Some(previous_tags)) = (
        java_string(&mut env, &config),
        java_string(&mut env, &subscription),
        java_string(&mut env, &previous_tags),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&subscription, |subscription| {
                with_cstring(&previous_tags, |previous_tags| unsafe {
                    sbffi_ui_apply_subscription_nodes(
                        config,
                        subscription,
                        previous_tags,
                        i32::from(default_profile != 0),
                        out,
                        err,
                    )
                })
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiRetainSubscriptionNodes(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    tags: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiRetainSubscriptionNodes_impl(
            env, _class, config, tags,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiRetainSubscriptionNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    tags: JString,
) -> jstring {
    let (Some(config), Some(tags)) = (java_string(&mut env, &config), java_string(&mut env, &tags))
    else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&tags, |tags| unsafe {
                sbffi_ui_retain_subscription_nodes(config, tags, out, err)
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiApplyProviderSubscription(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    provider: JString,
    groups: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiApplyProviderSubscription_impl(
            env, _class, config, provider, groups,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiApplyProviderSubscription_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    provider: JString,
    groups: JString,
) -> jstring {
    let (Some(config), Some(provider), Some(groups)) = (
        java_string(&mut env, &config),
        java_string(&mut env, &provider),
        java_string(&mut env, &groups),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&provider, |provider| {
                with_cstring(&groups, |groups| unsafe {
                    sbffi_ui_apply_provider_subscription(config, provider, groups, out, err)
                })
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveProviderSubscription(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    tag: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveProviderSubscription_impl(
            env, _class, config, tag,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveProviderSubscription_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    tag: JString,
) -> jstring {
    let (Some(config), Some(tag)) = (java_string(&mut env, &config), java_string(&mut env, &tag))
    else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&tag, |tag| unsafe {
                sbffi_ui_remove_provider_subscription(config, tag, out, err)
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiListConfigProviders(
    env: JNIEnv,
    _class: JClass,
    config: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiListConfigProviders_impl(env, _class, config)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiListConfigProviders_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
) -> jstring {
    let Some(config) = java_string(&mut env, &config) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| unsafe {
            sbffi_ui_list_config_providers(config, out, err)
        })
    })
}
