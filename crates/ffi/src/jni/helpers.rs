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
