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
