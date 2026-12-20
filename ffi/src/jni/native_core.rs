// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeVersion(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeVersion_impl(env, _class)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeVersion_impl(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string(cstr(sbffi_version()))
        .map(|value| value.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeCheckConfig(
    env: JNIEnv,
    _class: JClass,
    config: JString,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeCheckConfig_impl(env, _class, config)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeCheckConfig_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
) {
    let Some(config) = java_string(&mut env, &config) else {
        throw(&mut env, "null config");
        return;
    };
    call_void(&mut env, |err| {
        with_cstring(&config, |config| unsafe { sbffi_check_config(config, err) })
    });
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeCreate(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    callbacks: JObject,
) -> jlong {
    jni_guard(env.get_raw() as usize, 0, move || {
        Java_com_sbr_box_core_SingBoxNative_nativeCreate_impl(env, _class, config, callbacks)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeCreate_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    callbacks: JObject,
) -> jlong {
    let Some(config) = java_string(&mut env, &config) else {
        throw(&mut env, "null config");
        return 0;
    };
    let (platform, state_ptr) = if callbacks.is_null() {
        (SbPlatformCallbacks::default(), 0usize)
    } else {
        let vm = match env.get_java_vm() {
            Ok(vm) => vm,
            Err(error) => {
                throw(&mut env, &format!("get JavaVM: {error}"));
                return 0;
            }
        };
        let object = match env.new_global_ref(&callbacks) {
            Ok(object) => object,
            Err(error) => {
                throw(&mut env, &format!("global ref callbacks: {error}"));
                return 0;
            }
        };
        let state = Box::into_raw(Box::new(JniCallbacks { vm, object }));
        let platform = SbPlatformCallbacks {
            user_data: state as *mut c_void,
            protect_socket: Some(jni_protect),
            open_tun: Some(jni_open_tun),
            get_interfaces: Some(jni_get_interfaces),
            read_wifi_state: Some(jni_read_wifi),
            find_connection_owner: Some(jni_find_owner),
            send_notification: Some(jni_send_notification),
            cancel_notification: None,
            clear_dns_cache: Some(jni_clear_dns_cache),
            on_log: Some(jni_on_log),
            on_clash_mode: Some(jni_on_clash_mode),
            on_select: Some(jni_on_select),
            local_dns_raw: Some(jni_local_dns_raw),
            local_dns_exchange: Some(jni_local_dns_exchange),
            local_dns_lookup: Some(jni_local_dns_lookup),
        };
        (platform, state as usize)
    };
    let mut err: *mut c_char = std::ptr::null_mut();
    let handle = with_cstring(&config, |config| unsafe {
        sbffi_service_create(config, &platform, &mut err)
    });
    if handle.is_null() {
        if state_ptr != 0 {
            // SAFETY: state box not yet handed to a live service.
            drop(unsafe { Box::from_raw(state_ptr as *mut JniCallbacks) });
        }
        let message = if err.is_null() {
            "create service failed".to_string()
        } else {
            let message = cstr(err);
            // SAFETY: err from sbffi out-parameter.
            unsafe { sbffi_free_string(err) };
            message
        };
        throw(&mut env, &message);
        return 0;
    }
    let handle_value = handle as usize as i64;
    if state_ptr != 0 {
        registry().lock().unwrap().insert(handle_value, state_ptr);
    }
    handle_value as jlong
}
