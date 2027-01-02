// JNI hub entries: the whole Android surface. Kotlin opens
// a session with a receiver object, sends JSON messages, and
// registers its platform callbacks once; everything else is
// a hub method (see ffi/README.md).

use super::*;
use crate::hub::Receiver;
use std::os::fd::FromRawFd;

/// Session receiver backed by a Kotlin object with
/// `fun onMessage(message: String): Boolean`. Called
/// serially on the session's delivery thread; attaches as
/// daemon like the platform callbacks so the thread stays
/// attached.
pub(crate) struct JniReceiver {
    vm: JavaVM,
    object: GlobalRef,
}

impl Receiver for JniReceiver {
    fn deliver(&mut self, message: Vec<u8>) -> bool {
        let Ok(text) = String::from_utf8(message) else {
            return false;
        };
        let Ok(mut env) = self.vm.attach_current_thread_as_daemon() else {
            eprintln!("sing-box jni: hub receiver attach failed");
            return false;
        };
        restore_thread_name();
        let result = (|| {
            let text = env.new_string(&text).ok()?;
            env.call_method(
                self.object.as_obj(),
                "onMessage",
                "(Ljava/lang/String;)Z",
                &[JValue::Object(&text)],
            )
            .ok()
            .and_then(|value| value.z().ok())
        })();
        if env.exception_check().unwrap_or(false) {
            // Log and keep the session: one throwing handler
            // must not silently end message delivery.
            let description = env
                .exception_occurred()
                .ok()
                .and_then(|throwable| {
                    let _ = env.exception_clear();
                    env.call_method(&throwable, "toString", "()Ljava/lang/String;", &[])
                        .ok()
                        .and_then(|value| value.l().ok())
                        .and_then(|object| {
                            if object.is_null() {
                                None
                            } else {
                                env.get_string(&JString::from(object))
                                    .ok()
                                    .map(String::from)
                            }
                        })
                })
                .unwrap_or_else(|| "unknown Java exception".to_string());
            let _ = env.exception_clear();
            eprintln!("sing-box jni: hub receiver threw: {description}");
            return true;
        }
        result.unwrap_or(false)
    }
}

fn global_ref(env: &mut JNIEnv, object: &JObject, what: &str) -> Option<(JavaVM, GlobalRef)> {
    let vm = match env.get_java_vm() {
        Ok(vm) => vm,
        Err(error) => {
            throw(env, &format!("get JavaVM: {error}"));
            return None;
        }
    };
    match env.new_global_ref(object) {
        Ok(object) => Some((vm, object)),
        Err(error) => {
            throw(env, &format!("global ref {what}: {error}"));
            None
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeHubOpen(
    env: JNIEnv,
    _class: JClass,
    receiver: JObject,
) -> jlong {
    jni_guard(env.get_raw() as usize, 0, move || {
        let mut env = env;
        if receiver.is_null() {
            throw(&mut env, "null hub receiver");
            return 0;
        }
        let Some((vm, object)) = global_ref(&mut env, &receiver, "hub receiver") else {
            return 0;
        };
        crate::hub::hub().open(Box::new(JniReceiver { vm, object })) as jlong
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeHubSend(
    env: JNIEnv,
    _class: JClass,
    session: jlong,
    message: JString,
) -> jboolean {
    jni_guard(env.get_raw() as usize, 0, move || {
        let mut env = env;
        let Some(message) = java_string(&mut env, &message) else {
            throw(&mut env, "null hub message");
            return 0;
        };
        if crate::hub::hub().send(session as u64, message.as_bytes()) {
            1
        } else {
            0
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeHubClose(
    env: JNIEnv,
    _class: JClass,
    session: jlong,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        crate::hub::hub().close(session as u64);
    })
}

/// Register the Kotlin platform callbacks as the process
/// platform host. Replacing a registration leaks the previous
/// callbacks box on purpose: services created with it may
/// still hold its user_data, and registrations happen per
/// CommandServer lifetime, so the leak is bounded and safer
/// than freeing under a live service. Log/clash-mode/select
/// pushes are hub events, not platform callbacks, so those
/// struct fields stay null.
#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeHubSetPlatformHost(
    env: JNIEnv,
    _class: JClass,
    callbacks: JObject,
) {
    jni_guard(env.get_raw() as usize, (), move || {
        let mut env = env;
        if callbacks.is_null() {
            crate::hub::set_platform_host(None);
            return;
        }
        let Some((vm, object)) = global_ref(&mut env, &callbacks, "platform callbacks") else {
            return;
        };
        let storage = keystore::select(&mut env, &callbacks);
        let state = Box::into_raw(Box::new(JniCallbacks {
            vm,
            object,
            storage,
        }));
        crate::hub::set_platform_host(Some(SbPlatformCallbacks {
            user_data: state as *mut c_void,
            protect_socket: Some(jni_protect),
            open_tun: Some(jni_open_tun),
            get_interfaces: Some(jni_get_interfaces),
            read_wifi_state: Some(jni_read_wifi),
            find_connection_owner: Some(jni_find_owner),
            send_notification: Some(jni_send_notification),
            cancel_notification: None,
            clear_dns_cache: Some(jni_clear_dns_cache),
            on_log: None,
            on_clash_mode: None,
            on_select: None,
            local_dns_raw: Some(jni_local_dns_raw),
            local_dns_exchange: Some(jni_local_dns_exchange),
            local_dns_lookup: Some(jni_local_dns_lookup),
            tailscale_seal: storage.map(|_| jni_tailscale_seal as crate::abi::TailscaleStorageFn),
            tailscale_open: storage.map(|_| jni_tailscale_open as crate::abi::TailscaleStorageFn),
        }));
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeHubAdoptFd(
    env: JNIEnv,
    _class: JClass,
    fd: jint,
) -> jlong {
    jni_guard(env.get_raw() as usize, 0, move || {
        if fd < 0 {
            return 0;
        }
        // SAFETY: the host passes the descriptor on and
        // nothing else closes it.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        crate::hub::adopt_fd(fd) as jlong
    })
}
