// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- ui_* runtime diagnostics (running service) ----

macro_rules! jni_ui_json {
    ($name:ident, $impl_name:ident, $call:expr) => {
        #[no_mangle]
        pub extern "system" fn $name(env: JNIEnv, _class: JClass, handle: jlong) -> jstring {
            jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
                $impl_name(env, _class, handle)
            })
        }

        #[allow(non_snake_case)]
        fn $impl_name(mut env: JNIEnv, _class: JClass, handle: jlong) -> jstring {
            let call: unsafe extern "C" fn(
                *mut SbService,
                *mut *mut c_char,
                *mut *mut c_char,
            ) -> i32 = $call;
            call_json(&mut env, |out, err| unsafe {
                call(service(handle), out, err)
            })
        }
    };
}

jni_ui_json!(
    Java_com_sbr_box_core_SingBoxNative_nativeUiListProviders,
    Java_com_sbr_box_core_SingBoxNative_nativeUiListProviders_impl,
    sbffi_service_ui_list_providers
);
jni_ui_json!(
    Java_com_sbr_box_core_SingBoxNative_nativeUiListDnsTransports,
    Java_com_sbr_box_core_SingBoxNative_nativeUiListDnsTransports_impl,
    sbffi_service_ui_list_dns_transports
);

macro_rules! jni_ui_string_arg {
    ($name:ident, $impl_name:ident, $call:expr, json) => {
        #[no_mangle]
        pub extern "system" fn $name(
            env: JNIEnv,
            _class: JClass,
            handle: jlong,
            arg: JString,
        ) -> jstring {
            jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
                $impl_name(env, _class, handle, arg)
            })
        }

        #[allow(non_snake_case)]
        fn $impl_name(mut env: JNIEnv, _class: JClass, handle: jlong, arg: JString) -> jstring {
            let Some(arg) = java_string(&mut env, &arg) else {
                throw(&mut env, "null argument");
                return std::ptr::null_mut();
            };
            let call: unsafe extern "C" fn(
                *mut SbService,
                *const c_char,
                *mut *mut c_char,
                *mut *mut c_char,
            ) -> i32 = $call;
            call_json(&mut env, |out, err| {
                with_cstring(&arg, |arg| unsafe { call(service(handle), arg, out, err) })
            })
        }
    };
    ($name:ident, $impl_name:ident, $call:expr, void) => {
        #[no_mangle]
        pub extern "system" fn $name(env: JNIEnv, _class: JClass, handle: jlong, arg: JString) {
            jni_guard(env.get_raw() as usize, (), move || {
                $impl_name(env, _class, handle, arg)
            })
        }

        #[allow(non_snake_case)]
        fn $impl_name(mut env: JNIEnv, _class: JClass, handle: jlong, arg: JString) {
            let Some(arg) = java_string(&mut env, &arg) else {
                throw(&mut env, "null argument");
                return;
            };
            let call: unsafe extern "C" fn(*mut SbService, *const c_char, *mut *mut c_char) -> i32 =
                $call;
            call_void(&mut env, |err| {
                with_cstring(&arg, |arg| unsafe { call(service(handle), arg, err) })
            });
        }
    };
}

jni_ui_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeUiUpdateProvider,
    Java_com_sbr_box_core_SingBoxNative_nativeUiUpdateProvider_impl,
    sbffi_service_ui_update_provider,
    void
);
jni_ui_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeUiQueryDns,
    Java_com_sbr_box_core_SingBoxNative_nativeUiQueryDns_impl,
    sbffi_service_ui_query_dns,
    json
);
jni_ui_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeUiTestRouteMatch,
    Java_com_sbr_box_core_SingBoxNative_nativeUiTestRouteMatch_impl,
    sbffi_service_ui_test_route_match,
    json
);
jni_ui_string_arg!(
    Java_com_sbr_box_core_SingBoxNative_nativeUiProbeEndpoint,
    Java_com_sbr_box_core_SingBoxNative_nativeUiProbeEndpoint_impl,
    sbffi_service_ui_probe_endpoint,
    json
);

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiClearDnsCache(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiClearDnsCache_impl(env, _class, handle)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiClearDnsCache_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    call_void(&mut env, |err| unsafe {
        sbffi_service_ui_clear_dns_cache(service(handle), err)
    });
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskCreate(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    tag: JString,
) -> jlong {
    jni_guard(env.get_raw() as usize, 0, move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskCreate_impl(
            env, _class, handle, tag,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskCreate_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    tag: JString,
) -> jlong {
    let Some(tag) = java_string(&mut env, &tag) else {
        throw(&mut env, "null argument");
        return 0;
    };
    let mut task: *mut SbRuleSetUpdateTask = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    let code = with_cstring(&tag, |tag| unsafe {
        sbffi_service_ui_rule_set_update_task_create(service(handle), tag, &mut task, &mut err)
    });
    if code != SBFFI_OK {
        throw(&mut env, &cstr(err));
        unsafe { sbffi_free_string(err) };
        return 0;
    }
    task as usize as jlong
}

macro_rules! jni_ui_task {
    ($name:ident, $impl_name:ident, $call:expr) => {
        #[no_mangle]
        pub extern "system" fn $name(env: JNIEnv, _class: JClass, task: jlong) {
            jni_guard(env.get_raw() as usize, (), move || {
                $impl_name(env, _class, task)
            })
        }

        #[allow(non_snake_case)]
        fn $impl_name(_env: JNIEnv, _class: JClass, task: jlong) {
            let call: unsafe extern "C" fn(*mut SbRuleSetUpdateTask) = $call;
            // SAFETY: task handle from nativeUiRuleSetUpdateTaskCreate.
            unsafe { call(task as usize as *mut SbRuleSetUpdateTask) };
        }
    };
}

jni_ui_task!(
    Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskClose,
    Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskClose_impl,
    sbffi_ui_rule_set_update_task_close
);
jni_ui_task!(
    Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskJoin,
    Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskJoin_impl,
    sbffi_ui_rule_set_update_task_join
);
jni_ui_task!(
    Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskDestroy,
    Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskDestroy_impl,
    sbffi_ui_rule_set_update_task_destroy
);

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskRun(
    env: JNIEnv,
    _class: JClass,
    task: jlong,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskRun_impl(env, _class, task)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskRun_impl(
    mut env: JNIEnv,
    _class: JClass,
    task: jlong,
) {
    call_void(&mut env, |err| unsafe {
        sbffi_ui_rule_set_update_task_run(task as usize as *mut SbRuleSetUpdateTask, err)
    });
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiServiceWarpTaskCreate(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlong {
    jni_guard(env.get_raw() as usize, 0, move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiServiceWarpTaskCreate_impl(env, _class, handle)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiServiceWarpTaskCreate_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlong {
    let mut task: *mut SbWarpTask = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    let code = unsafe { sbffi_service_ui_warp_task_create(service(handle), &mut task, &mut err) };
    if code != SBFFI_OK {
        throw(&mut env, &cstr(err));
        unsafe { sbffi_free_string(err) };
        return 0;
    }
    task as usize as jlong
}
