// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- SBR ui_* batch 3 ----

pub(crate) fn java_bytes(env: &mut JNIEnv, array: &::jni::objects::JByteArray) -> Option<Vec<u8>> {
    env.convert_byte_array(array).ok()
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiSetLanProxyEnabled(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    enabled: jboolean,
    initial_port: jint,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiSetLanProxyEnabled_impl(
            env,
            _class,
            config,
            enabled,
            initial_port,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiSetLanProxyEnabled_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    enabled: jboolean,
    initial_port: jint,
) -> jstring {
    let Some(config) = java_string(&mut env, &config) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| unsafe {
            sbffi_ui_set_lan_proxy_enabled(config, i32::from(enabled != 0), initial_port, out, err)
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiReadLanProxyListeners(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    interface_addresses: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiReadLanProxyListeners_impl(
            env,
            _class,
            config,
            interface_addresses,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiReadLanProxyListeners_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    interface_addresses: JString,
) -> jstring {
    let (Some(config), Some(addresses)) = (
        java_string(&mut env, &config),
        java_string(&mut env, &interface_addresses),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&addresses, |addresses| unsafe {
                sbffi_ui_read_lan_proxy_listeners(config, addresses, out, err)
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveRetiredCaptureOptions(
    env: JNIEnv,
    _class: JClass,
    config: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveRetiredCaptureOptions_impl(
            env, _class, config,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveRetiredCaptureOptions_impl(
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
            sbffi_ui_remove_retired_capture_options(config, out, err)
        })
    })
}

/// Returns ProfileContent JSON.
#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiDecodeProfileContent(
    env: JNIEnv,
    _class: JClass,
    data: ::jni::objects::JByteArray,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiDecodeProfileContent_impl(env, _class, data)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiDecodeProfileContent_impl(
    mut env: JNIEnv,
    _class: JClass,
    data: ::jni::objects::JByteArray,
) -> jstring {
    let Some(data) = java_bytes(&mut env, &data) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| unsafe {
        sbffi_ui_decode_profile_content(data.as_ptr(), data.len(), out, err)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskCreate(
    env: JNIEnv,
    _class: JClass,
) -> jlong {
    jni_guard(env.get_raw() as usize, 0, move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskCreate_impl(env, _class)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskCreate_impl(
    mut env: JNIEnv,
    _class: JClass,
) -> jlong {
    let mut task: *mut SbWarpTask = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    let code = unsafe { sbffi_ui_warp_task_create(&mut task, &mut err) };
    if code != SBFFI_OK {
        throw(&mut env, &cstr(err));
        unsafe { sbffi_free_string(err) };
        return 0;
    }
    task as usize as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskRegister(
    env: JNIEnv,
    _class: JClass,
    task: jlong,
    name: JString,
    http_version: jint,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskRegister_impl(
            env,
            _class,
            task,
            name,
            http_version,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskRegister_impl(
    mut env: JNIEnv,
    _class: JClass,
    task: jlong,
    name: JString,
    http_version: jint,
) -> jstring {
    let Some(name) = java_string(&mut env, &name) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&name, |name| unsafe {
            sbffi_ui_warp_task_register(
                task as usize as *mut SbWarpTask,
                name,
                http_version,
                out,
                err,
            )
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskRegisterWireGuard(
    env: JNIEnv,
    _class: JClass,
    task: jlong,
    name: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskRegisterWireGuard_impl(
            env, _class, task, name,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskRegisterWireGuard_impl(
    mut env: JNIEnv,
    _class: JClass,
    task: jlong,
    name: JString,
) -> jstring {
    let Some(name) = java_string(&mut env, &name) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&name, |name| unsafe {
            sbffi_ui_warp_task_register_wireguard(task as usize as *mut SbWarpTask, name, out, err)
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskClose(
    env: JNIEnv,
    _class: JClass,
    task: jlong,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskClose_impl(env, _class, task)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskClose_impl(
    _env: JNIEnv,
    _class: JClass,
    task: jlong,
) {
    unsafe { sbffi_ui_warp_task_close(task as usize as *mut SbWarpTask) };
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskDestroy(
    env: JNIEnv,
    _class: JClass,
    task: jlong,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskDestroy_impl(env, _class, task)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskDestroy_impl(
    _env: JNIEnv,
    _class: JClass,
    task: jlong,
) {
    unsafe { sbffi_ui_warp_task_destroy(task as usize as *mut SbWarpTask) };
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskCreate(
    env: JNIEnv,
    _class: JClass,
) -> jlong {
    jni_guard(env.get_raw() as usize, 0, move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskCreate_impl(env, _class)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskCreate_impl(
    mut env: JNIEnv,
    _class: JClass,
) -> jlong {
    let mut task: *mut SbHttpTask = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    let code = unsafe { sbffi_ui_http_task_create(&mut task, &mut err) };
    if code != SBFFI_OK {
        throw(&mut env, &cstr(err));
        unsafe { sbffi_free_string(err) };
        return 0;
    }
    task as usize as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskProfileGet(
    env: JNIEnv,
    _class: JClass,
    task: jlong,
    url: JString,
    user_agent: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskProfileGet_impl(
            env, _class, task, url, user_agent,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskProfileGet_impl(
    mut env: JNIEnv,
    _class: JClass,
    task: jlong,
    url: JString,
    user_agent: JString,
) -> jstring {
    let (Some(url), Some(user_agent)) = (
        java_string(&mut env, &url),
        java_string(&mut env, &user_agent),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&url, |url| {
            with_cstring(&user_agent, |user_agent| unsafe {
                sbffi_ui_http_task_profile_get(
                    task as usize as *mut SbHttpTask,
                    url,
                    user_agent,
                    out,
                    err,
                )
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskClose(
    env: JNIEnv,
    _class: JClass,
    task: jlong,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskClose_impl(env, _class, task)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskClose_impl(
    _env: JNIEnv,
    _class: JClass,
    task: jlong,
) {
    unsafe { sbffi_ui_http_task_close(task as usize as *mut SbHttpTask) };
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskDestroy(
    env: JNIEnv,
    _class: JClass,
    task: jlong,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskDestroy_impl(env, _class, task)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskDestroy_impl(
    _env: JNIEnv,
    _class: JClass,
    task: jlong,
) {
    unsafe { sbffi_ui_http_task_destroy(task as usize as *mut SbHttpTask) };
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiDescribeProfileModule(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    id: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiDescribeProfileModule_impl(
            env, _class, config, id,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiDescribeProfileModule_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    id: JString,
) -> jstring {
    let (Some(config), Some(id)) = (java_string(&mut env, &config), java_string(&mut env, &id))
    else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&id, |id| unsafe {
                sbffi_ui_describe_profile_module(config, id, out, err)
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiDescribeProfileModulePanels(
    env: JNIEnv,
    _class: JClass,
    config: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiDescribeProfileModulePanels_impl(
            env, _class, config,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiDescribeProfileModulePanels_impl(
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
            sbffi_ui_describe_profile_module_panels(config, out, err)
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiStopCapture(
    env: JNIEnv,
    _class: JClass,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiStopCapture_impl(env, _class)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiStopCapture_impl(
    _env: JNIEnv,
    _class: JClass,
) {
    sbffi_ui_stop_capture();
}
