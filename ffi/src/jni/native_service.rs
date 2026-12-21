// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

macro_rules! jni_void {
    ($name:ident, $call:expr) => {
        #[no_mangle]
        pub extern "system" fn $name(mut env: JNIEnv, _class: JClass, handle: jlong) {
            jni_guard(env.get_raw() as usize, (), move || {
                let Some(_in_flight) = acquire_handle(handle) else {
                    throw(&mut env, "service destroyed");
                    return;
                };
                let call: unsafe extern "C" fn(*mut SbService, *mut *mut c_char) -> i32 = $call;
                call_void(&mut env, |err| unsafe { call(service(handle), err) });
            })
        }
    };
}

jni_void!(
    Java_com_sbr_box_core_SingBoxNative_nativeStart,
    sbffi_service_start
);
jni_void!(
    Java_com_sbr_box_core_SingBoxNative_nativeStop,
    sbffi_service_stop
);
jni_void!(
    Java_com_sbr_box_core_SingBoxNative_nativeCloseConnections,
    sbffi_close_connections
);
jni_void!(
    Java_com_sbr_box_core_SingBoxNative_nativeClearLogs,
    sbffi_clear_logs
);
jni_void!(
    Java_com_sbr_box_core_SingBoxNative_nativeRefreshPlatformState,
    sbffi_refresh_platform_state
);

macro_rules! jni_json {
    ($name:ident, $call:expr) => {
        #[no_mangle]
        pub extern "system" fn $name(mut env: JNIEnv, _class: JClass, handle: jlong) -> jstring {
            jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
                let Some(_in_flight) = acquire_handle(handle) else {
                    throw(&mut env, "service destroyed");
                    return std::ptr::null_mut();
                };
                let call: unsafe extern "C" fn(
                    *mut SbService,
                    *mut *mut c_char,
                    *mut *mut c_char,
                ) -> i32 = $call;
                call_json(&mut env, |out, err| unsafe {
                    call(service(handle), out, err)
                })
            })
        }
    };
}

jni_json!(
    Java_com_sbr_box_core_SingBoxNative_nativeClashMode,
    sbffi_clash_mode
);
jni_json!(
    Java_com_sbr_box_core_SingBoxNative_nativeGroups,
    sbffi_groups
);
jni_json!(
    Java_com_sbr_box_core_SingBoxNative_nativeOutbounds,
    sbffi_outbounds
);
jni_json!(
    Java_com_sbr_box_core_SingBoxNative_nativeProviders,
    sbffi_providers
);
jni_json!(
    Java_com_sbr_box_core_SingBoxNative_nativeRuleSets,
    sbffi_rule_sets
);
jni_json!(
    Java_com_sbr_box_core_SingBoxNative_nativeConnections,
    sbffi_connections
);
jni_json!(
    Java_com_sbr_box_core_SingBoxNative_nativeStatus,
    sbffi_status
);
jni_json!(
    Java_com_sbr_box_core_SingBoxNative_nativeProcessingStatus,
    sbffi_processing_status
);

macro_rules! jni_string_arg {
    ($name:ident, $call:expr) => {
        #[no_mangle]
        pub extern "system" fn $name(mut env: JNIEnv, _class: JClass, handle: jlong, arg: JString) {
            jni_guard(env.get_raw() as usize, (), move || {
                let Some(_in_flight) = acquire_handle(handle) else {
                    throw(&mut env, "service destroyed");
                    return;
                };
                let Some(arg) = java_string(&mut env, &arg) else {
                    throw(&mut env, "null argument");
                    return;
                };
                let call: unsafe extern "C" fn(
                    *mut SbService,
                    *const c_char,
                    *mut *mut c_char,
                ) -> i32 = $call;
                call_void(&mut env, |err| {
                    with_cstring(&arg, |arg| unsafe { call(service(handle), arg, err) })
                });
            })
        }
    };
}

jni_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeReload,
    sbffi_service_reload
);
jni_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeSetClashMode,
    sbffi_set_clash_mode
);
jni_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeRefreshProvider,
    sbffi_refresh_provider
);
jni_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeRefreshRuleSet,
    sbffi_refresh_rule_set
);
jni_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeCloseConnection,
    sbffi_close_connection
);
jni_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeUpdateHostEnvironment,
    sbffi_update_host_environment
);
jni_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeSetProcessingDirectory,
    sbffi_service_set_processing_directory
);
jni_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeSetWorkingDirectory,
    sbffi_service_set_working_directory
);
jni_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeNotifyScriptEvent,
    sbffi_notify_script_event
);

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeDestroy(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeDestroy_impl(env, _class, handle)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeDestroy_impl(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    // Remove first: concurrent calls fail fast. Wait for
    // in-flight calls (incl. blocking protect callbacks)
    // to drain, then destroy, then free callbacks.
    let Some(state_ptr) = retire_handle(handle) else {
        return;
    };
    // SAFETY: handle from nativeCreate, in-flight drained.
    unsafe { sbffi_service_destroy(service(handle)) };
    if state_ptr != 0 {
        // SAFETY: callbacks no longer fire after destroy.
        drop(unsafe { Box::from_raw(state_ptr as *mut JniCallbacks) });
    }
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeSelectOutbound(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    group: JString,
    member: JString,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        let Some(_in_flight) = acquire_handle(handle) else {
            return;
        };
        Java_com_sbr_box_core_SingBoxNative_nativeSelectOutbound_impl(
            env, _class, handle, group, member,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeSelectOutbound_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    group: JString,
    member: JString,
) {
    let (Some(group), Some(member)) = (
        java_string(&mut env, &group),
        java_string(&mut env, &member),
    ) else {
        throw(&mut env, "null argument");
        return;
    };
    call_void(&mut env, |err| {
        with_cstring(&group, |group| {
            with_cstring(&member, |member| unsafe {
                sbffi_select_outbound(service(handle), group, member, err)
            })
        })
    });
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUrlTest(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    group: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        let Some(_in_flight) = acquire_handle(handle) else {
            return std::ptr::null_mut();
        };
        Java_com_sbr_box_core_SingBoxNative_nativeUrlTest_impl(env, _class, handle, group)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUrlTest_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    group: JString,
) -> jstring {
    let Some(group) = java_string(&mut env, &group) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&group, |group| unsafe {
            sbffi_urltest(service(handle), group, out, err)
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeProviderHealthCheck(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    tag: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        let Some(_in_flight) = acquire_handle(handle) else {
            return std::ptr::null_mut();
        };
        Java_com_sbr_box_core_SingBoxNative_nativeProviderHealthCheck_impl(env, _class, handle, tag)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeProviderHealthCheck_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    tag: JString,
) -> jstring {
    let Some(tag) = java_string(&mut env, &tag) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&tag, |tag| unsafe {
            sbffi_provider_health_check(service(handle), tag, out, err)
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUpdateDefaultInterface(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    name: JString,
    index: jint,
    interface_type: jint,
    expensive: jboolean,
    constrained: jboolean,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        let Some(_in_flight) = acquire_handle(handle) else {
            return;
        };
        Java_com_sbr_box_core_SingBoxNative_nativeUpdateDefaultInterface_impl(
            env,
            _class,
            handle,
            name,
            index,
            interface_type,
            expensive,
            constrained,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUpdateDefaultInterface_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    name: JString,
    index: jint,
    interface_type: jint,
    expensive: jboolean,
    constrained: jboolean,
) {
    let Some(name) = java_string(&mut env, &name) else {
        throw(&mut env, "null argument");
        return;
    };
    call_void(&mut env, |err| {
        with_cstring(&name, |name| unsafe {
            sbffi_update_default_interface(
                service(handle),
                name,
                index,
                interface_type,
                i32::from(expensive != 0),
                i32::from(constrained != 0),
                err,
            )
        })
    });
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeSetVpnLifecycle(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    state: jint,
    routes_withdrawn: jboolean,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        let Some(_in_flight) = acquire_handle(handle) else {
            return;
        };
        Java_com_sbr_box_core_SingBoxNative_nativeSetVpnLifecycle_impl(
            env,
            _class,
            handle,
            state,
            routes_withdrawn,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeSetVpnLifecycle_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    state: jint,
    routes_withdrawn: jboolean,
) {
    // No service lock in sbffi_set_vpn_lifecycle: safe from
    // inside openTun and while start/stop blocks another
    // thread. Handle may be 0 before nativeCreate.
    call_void(&mut env, |err| unsafe {
        sbffi_set_vpn_lifecycle(
            service(handle),
            state,
            i32::from(routes_withdrawn != 0),
            err,
        )
    });
}
