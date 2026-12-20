// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn throw(env: &mut JNIEnv, message: &str) {
    let _ = env.throw_new("java/lang/IllegalStateException", message);
}

/// Panic guard for every JNI entry point: a panic must never
/// unwind across the JNI boundary (that aborts the process).
/// On panic, throw IllegalStateException and return `default`.
/// `env_raw` is `JNIEnv::get_raw` captured before the body moves
/// the env; the same thread's env pointer stays valid for the
/// duration of the native call.
pub(crate) fn jni_guard<R>(env_raw: usize, default: R, body: impl FnOnce() -> R) -> R {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(value) => value,
        Err(payload) => {
            // SAFETY: env_raw came from this call's JNIEnv.
            if let Ok(mut env) = unsafe { JNIEnv::from_raw(env_raw as *mut ::jni::sys::JNIEnv) } {
                throw(
                    &mut env,
                    &format!(
                        "internal panic in sing-box jni: {}",
                        super::panic_message(&*payload)
                    ),
                );
            }
            default
        }
    }
}

pub(crate) fn java_string(env: &mut JNIEnv, value: &JString) -> Option<String> {
    env.get_string(value).ok().map(|text| text.into())
}

/// Call an sbffi function returning (code, out_json, err) and map
/// to a Java string / exception.
pub(crate) fn call_json(
    env: &mut JNIEnv,
    body: impl FnOnce(*mut *mut c_char, *mut *mut c_char) -> i32,
) -> jstring {
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    let code = body(&mut out, &mut err);
    if code != SBFFI_OK {
        let message = if err.is_null() {
            format!("sing-box ffi error (code {code})")
        } else {
            let message = cstr(err);
            // SAFETY: err from sbffi out-parameter.
            unsafe { sbffi_free_string(err) };
            message
        };
        throw(env, &message);
        return std::ptr::null_mut();
    }
    let text = if out.is_null() {
        String::new()
    } else {
        let text = cstr(out);
        // SAFETY: out from sbffi out-parameter.
        unsafe { sbffi_free_string(out) };
        text
    };
    env.new_string(text)
        .map(|value| value.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

pub(crate) fn call_void(env: &mut JNIEnv, body: impl FnOnce(*mut *mut c_char) -> i32) {
    let mut err: *mut c_char = std::ptr::null_mut();
    let code = body(&mut err);
    if code != SBFFI_OK {
        let message = if err.is_null() {
            format!("sing-box ffi error (code {code})")
        } else {
            let message = cstr(err);
            // SAFETY: err from sbffi out-parameter.
            unsafe { sbffi_free_string(err) };
            message
        };
        throw(env, &message);
    }
}

pub(crate) fn service(handle: jlong) -> *mut SbService {
    handle as usize as *mut SbService
}

pub(crate) fn with_cstring<R>(text: &str, body: impl FnOnce(*const c_char) -> R) -> R {
    let cstring = CString::new(text.replace('\0', " ")).unwrap_or_default();
    body(cstring.as_ptr())
}
