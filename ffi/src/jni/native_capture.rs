// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// handle 0 = no service (inactive status shape).
#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiReadCaptureStatus(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiReadCaptureStatus_impl(env, _class, handle)
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiReadCaptureStatus_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    call_json(&mut env, |out, err| unsafe {
        sbffi_ui_read_capture_status(service(handle), out, err)
    })
}

pub(crate) unsafe extern "C" fn jni_capture_sign(
    user_data: *mut c_void,
    digest: *const u8,
    digest_len: usize,
    sig_buf: *mut u8,
    sig_cap: usize,
    sig_len: *mut usize,
) -> i32 {
    let Some(cb) = callbacks_from(user_data) else {
        return 1;
    };
    // SAFETY: digest_len readable bytes per callback contract.
    let digest = unsafe { std::slice::from_raw_parts(digest, digest_len) }.to_vec();
    let signature = cb.with_env(|env, obj| {
        let array = env.byte_array_from_slice(&digest).ok()?;
        let value = env
            .call_method(obj, "sign", "([B)[B", &[JValue::Object(&array)])
            .ok()?;
        let object = value.l().ok()?;
        if object.is_null() {
            return None;
        }
        env.convert_byte_array(&::jni::objects::JByteArray::from(object))
            .ok()
    });
    match signature {
        Some(signature) if !signature.is_empty() && signature.len() <= sig_cap => {
            // SAFETY: sig_buf has sig_cap bytes per contract.
            unsafe {
                std::ptr::copy_nonoverlapping(signature.as_ptr(), sig_buf, signature.len());
                *sig_len = signature.len();
            }
            0
        }
        _ => 1,
    }
}

/// signer: object with `fun sign(digest: ByteArray): ByteArray`
/// (libbox UICaptureSigner; Android Keystore NONEwithECDSA).
/// Returns the CA certificate PEM.
#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiGenerateCaptureCa(
    env: JNIEnv,
    _class: JClass,
    public_key_der: ::jni::objects::JByteArray,
    signer: JObject,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiGenerateCaptureCa_impl(
            env,
            _class,
            public_key_der,
            signer,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiGenerateCaptureCa_impl(
    mut env: JNIEnv,
    _class: JClass,
    public_key_der: ::jni::objects::JByteArray,
    signer: JObject,
) -> jstring {
    let Some(der) = java_bytes(&mut env, &public_key_der) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    if signer.is_null() {
        throw(&mut env, "null signer");
        return std::ptr::null_mut();
    }
    let vm = match env.get_java_vm() {
        Ok(vm) => vm,
        Err(error) => {
            throw(&mut env, &format!("get JavaVM: {error}"));
            return std::ptr::null_mut();
        }
    };
    let object = match env.new_global_ref(&signer) {
        Ok(object) => object,
        Err(error) => {
            throw(&mut env, &format!("global ref signer: {error}"));
            return std::ptr::null_mut();
        }
    };
    let state = Box::into_raw(Box::new(JniCallbacks { vm, object }));
    let result = call_json(&mut env, |out, err| unsafe {
        sbffi_ui_generate_capture_ca(
            der.as_ptr(),
            der.len(),
            Some(jni_capture_sign),
            state as *mut c_void,
            out,
            err,
        )
    });
    // SAFETY: signer state only used during the call above.
    drop(unsafe { Box::from_raw(state) });
    result
}

pub(crate) static JNI_SCRIPT_HANDLER: StdMutex<Option<usize>> = StdMutex::new(None);

pub(crate) unsafe extern "C" fn jni_script_notification(
    user_data: *mut c_void,
    title: *const c_char,
    subtitle: *const c_char,
    body: *const c_char,
    url: *const c_char,
) {
    if let Some(cb) = callbacks_from(user_data) {
        let fields = [cstr(title), cstr(subtitle), cstr(body), cstr(url)];
        cb.with_env(|env, obj| {
            let strings: Vec<JString> = fields
                .iter()
                .map(|field| env.new_string(field))
                .collect::<Result<_, _>>()
                .ok()?;
            env.call_method(
                obj,
                "onScriptNotification",
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
                &[
                    JValue::Object(&strings[0]),
                    JValue::Object(&strings[1]),
                    JValue::Object(&strings[2]),
                    JValue::Object(&strings[3]),
                ],
            )
            .ok()
            .map(|_| ())
        });
    }
}

/// handler: object with `fun onScriptNotification(title: String,
/// subtitle: String, body: String, url: String)`, or null to
/// clear. handle 0 = no service yet (global registration).
#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiSetScriptNotificationHandler(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    handler: JObject,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiSetScriptNotificationHandler_impl(
            env, _class, handle, handler,
        )
    })
}

#[allow(non_snake_case)]
pub(crate) fn Java_com_sbr_box_core_SingBoxNative_nativeUiSetScriptNotificationHandler_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    handler: JObject,
) {
    let mut registry = JNI_SCRIPT_HANDLER.lock().unwrap();
    if let Some(previous) = registry.take() {
        // SAFETY: previous handler state box, replaced now.
        drop(unsafe { Box::from_raw(previous as *mut JniCallbacks) });
    }
    if handler.is_null() {
        call_void(&mut env, |err| unsafe {
            sbffi_ui_set_script_notification_handler(
                service(handle),
                None,
                std::ptr::null_mut(),
                err,
            )
        });
        return;
    }
    let vm = match env.get_java_vm() {
        Ok(vm) => vm,
        Err(error) => {
            throw(&mut env, &format!("get JavaVM: {error}"));
            return;
        }
    };
    let object = match env.new_global_ref(&handler) {
        Ok(object) => object,
        Err(error) => {
            throw(&mut env, &format!("global ref handler: {error}"));
            return;
        }
    };
    let state = Box::into_raw(Box::new(JniCallbacks { vm, object }));
    *registry = Some(state as usize);
    drop(registry);
    call_void(&mut env, |err| unsafe {
        sbffi_ui_set_script_notification_handler(
            service(handle),
            Some(jni_script_notification),
            state as *mut c_void,
            err,
        )
    });
}
