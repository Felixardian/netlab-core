//! Android JNI thin layer over the hub
//! (`#[cfg(target_os = "android")]` only; desktop builds
//! never link the `jni` crate). The `sbffi_jni_check` cfg
//! lets host CI type-check this layer without an NDK:
//! `RUSTFLAGS="--cfg sbffi_jni_check" cargo check -p sing-box-ffi`.
//!
//! Kotlin side (SBR client, not in this repo): five external
//! functions on `com.sbr.box.core.SingBoxNative` —
//! `nativeHubOpen(receiver)`, `nativeHubSend(session, json)`,
//! `nativeHubClose(session)`,
//! `nativeHubSetPlatformHost(callbacks)`,
//! `nativeHubAdoptFd(fd)` — where the receiver implements
//! `fun onMessage(message: String): Boolean` and the
//! platform callbacks object implements the protect/openTun/
//! interfaces/wifi/owner/notification/local-DNS methods
//! resolved by name in callbacks.rs, plus
//! `tailscaleSeal(aad, input): ByteArray?` /
//! `tailscaleOpen(aad, input): ByteArray?` (host keystore
//! storage crypto for the native Tailscale identity). Everything else is a
//! hub method (ffi/README.md); log/clash-mode/select pushes
//! arrive as `events.*` notifications on the session.
//!
//! Callbacks and receiver deliveries run on kernel worker
//! threads (attached to the JVM per call, daemon-attached);
//! Kotlin objects are held via global references.

use super::*;
use ::jni::objects::{GlobalRef, JClass, JObject, JObjectArray, JString, JValue};
use ::jni::sys::{jboolean, jint, jlong};
use ::jni::{JNIEnv, JavaVM};

mod callbacks;
mod helpers;
mod hub_jni;
mod keystore;

#[allow(unused_imports)]
pub use callbacks::*;
#[allow(unused_imports)]
pub use helpers::*;
#[allow(unused_imports)]
pub use hub_jni::*;

/// Restore the OS thread name after a JNI daemon attach.
/// `attach_current_thread_as_daemon` passes null attach args,
/// so ART renames the thread comm to `Thread-N`; the CPU
/// sampler then cannot attribute busy workers (the .110
/// sample showed four anonymous Thread-xx at 20-60% each).
/// Called after every attach (cheap, idempotent) so a thread
/// renamed by an earlier attach also recovers.
pub(crate) fn restore_thread_name() {
    let name = std::thread::current()
        .name()
        .unwrap_or("sb-worker")
        .to_string();
    // comm is 15 visible chars; truncate on a char boundary.
    let mut truncated = String::new();
    for ch in name.chars() {
        if truncated.len() + ch.len_utf8() > 15 {
            break;
        }
        truncated.push(ch);
    }
    if truncated.is_empty() {
        return;
    }
    if let Ok(c_name) = std::ffi::CString::new(truncated) {
        // SAFETY: pthread_self is the calling thread and
        // c_name is a valid NUL-terminated string that
        // outlives the call. Failure only loses the label.
        unsafe {
            extern "C" {
                fn pthread_self() -> usize;
                fn pthread_setname_np(thread: usize, name: *const std::ffi::c_char) -> i32;
            }
            let _ = pthread_setname_np(pthread_self(), c_name.as_ptr());
        }
    }
}
