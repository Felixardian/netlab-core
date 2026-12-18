//! Android JNI thin layer over the C-ABI surface
//! (`#[cfg(target_os = "android")]` only; desktop builds never
//! link the `jni` crate).
//!
//! Kotlin side (SBR client, not in this repo):
//!
//! ```kotlin
//! package com.sbr.box.core
//!
//! interface PlatformCallbacks {
//!     fun protectSocket(fd: Int): Boolean
//!     fun openTun(tag: String, optionsJson: String): Int // fd or -1
//!     fun getInterfacesJson(): String?
//!     fun readWifiState(): Array<String>? // [ssid, bssid]
//!     fun findConnectionOwnerJson(ipProtocol: Int, source: String,
//!         sourcePort: Int, destination: String,
//!         destinationPort: Int): String?
//!     fun sendNotification(identifier: String, typeName: String,
//!         typeId: Int, title: String, body: String,
//!         openUrl: String): Boolean
//!     fun clearDnsCache()
//!     // LocalDNSTransport (libbox): null raw = unavailable;
//!     // lookup returns newline-separated addresses.
//!     fun localDnsRaw(): Boolean?
//!     fun localDnsExchange(query: ByteArray): ByteArray?
//!     fun localDnsLookup(network: String, domain: String): String?
//!     fun onLog(level: Int, message: String)
//!     fun onClashMode(mode: String)
//!     fun onSelect(group: String, member: String)
//! }
//!
//! object SingBoxNative {
//!     init { System.loadLibrary("singbox_ffi") }
//!     external fun nativeVersion(): String
//!     external fun nativeCheckConfig(config: String) // throws
//!     external fun nativeCreate(config: String,
//!         callbacks: PlatformCallbacks?): Long
//!     external fun nativeStart(handle: Long)
//!     external fun nativeStop(handle: Long)
//!     external fun nativeReload(handle: Long, config: String)
//!     external fun nativeDestroy(handle: Long)
//!     external fun nativeSelectOutbound(handle: Long,
//!         group: String, member: String)
//!     external fun nativeUrlTest(handle: Long, group: String): String
//!     external fun nativeSetClashMode(handle: Long, mode: String)
//!     external fun nativeClashMode(handle: Long): String
//!     external fun nativeGroups(handle: Long): String
//!     external fun nativeOutbounds(handle: Long): String
//!     external fun nativeProviders(handle: Long): String
//!     external fun nativeRefreshProvider(handle: Long, tag: String)
//!     external fun nativeRuleSets(handle: Long): String
//!     external fun nativeRefreshRuleSet(handle: Long, tag: String)
//!     external fun nativeConnections(handle: Long): String
//!     external fun nativeStatus(handle: Long): String
//!     external fun nativeUpdateHostEnvironment(handle: Long, json: String)
//!     external fun nativeRefreshPlatformState(handle: Long)
//!     external fun nativeUpdateDefaultInterface(handle: Long,
//!         name: String, index: Int, type: Int,
//!         expensive: Boolean, constrained: Boolean)
//!     // SBR ui_* transforms (batches 1-2); add returns JSON
//!     // {"config","added","skipped"}, subscription apply returns
//!     // {"config","tags","added","skipped","warnings"}.
//!     external fun nativeUiDefaultConfig(): String
//!     external fun nativeUiParseNodes(content: String): String
//!     external fun nativeUiAddConfigNodes(config: String,
//!         nodes: String, defaultProfile: Boolean): String
//!     external fun nativeUiSetConfigNode(config: String,
//!         tag: String, node: String): String
//!     external fun nativeUiRemoveConfigNodes(config: String,
//!         tags: String, defaultProfile: Boolean): String
//!     external fun nativeUiPreserveConfigNodes(previous: String,
//!         edited: String): String
//!     external fun nativeUiApplySubscriptionNodes(config: String,
//!         subscription: String, previousTags: String,
//!         defaultProfile: Boolean): String
//!     external fun nativeUiRetainSubscriptionNodes(config: String,
//!         tags: String): String
//!     external fun nativeUiApplyProviderSubscription(
//!         config: String, provider: String, groups: String): String
//!     external fun nativeUiRemoveProviderSubscription(
//!         config: String, tag: String): String
//!     external fun nativeUiListConfigProviders(config: String): String
//!     // SBR ui_* batch 3.
//!     external fun nativeUiSetLanProxyEnabled(config: String,
//!         enabled: Boolean, initialPort: Int): String
//!     external fun nativeUiReadLanProxyListeners(config: String,
//!         interfaceAddressesJson: String): String
//!     external fun nativeUiRemoveRetiredCaptureOptions(
//!         config: String): String
//!     external fun nativeUiDecodeProfileContent(
//!         data: ByteArray): String // ProfileContent JSON
//!     external fun nativeUiWarpTaskCreate(): Long
//!     external fun nativeUiWarpTaskRegister(task: Long,
//!         name: String, httpVersion: Int): String
//!     external fun nativeUiWarpTaskRegisterWireGuard(task: Long,
//!         name: String): String
//!     external fun nativeUiWarpTaskClose(task: Long)
//!     external fun nativeUiWarpTaskDestroy(task: Long)
//!     external fun nativeUiHttpTaskCreate(): Long
//!     external fun nativeUiHttpTaskProfileGet(task: Long,
//!         url: String, userAgent: String): String
//!     external fun nativeUiHttpTaskClose(task: Long)
//!     external fun nativeUiHttpTaskDestroy(task: Long)
//!     external fun nativeUiDescribeProfileModule(config: String,
//!         id: String): String
//!     external fun nativeUiDescribeProfileModulePanels(
//!         config: String): String
//!     external fun nativeUiStopCapture()
//!     external fun nativeUiReadCaptureStatus(handle: Long): String
//!     external fun nativeUiGenerateCaptureCa(
//!         publicKeyDer: ByteArray, signer: CaptureSigner): String
//!     external fun nativeUiSetScriptNotificationHandler(
//!         handle: Long, handler: ScriptNotificationHandler?)
//!     // SBR ui_* runtime diagnostics (running service).
//!     external fun nativeUiListProviders(handle: Long): String
//!     external fun nativeUiUpdateProvider(handle: Long, tag: String)
//!     external fun nativeUiRuleSetUpdateTaskCreate(
//!         handle: Long, tag: String): Long
//!     external fun nativeUiRuleSetUpdateTaskRun(task: Long)
//!     external fun nativeUiRuleSetUpdateTaskClose(task: Long)
//!     external fun nativeUiRuleSetUpdateTaskJoin(task: Long)
//!     external fun nativeUiRuleSetUpdateTaskDestroy(task: Long)
//!     external fun nativeUiServiceWarpTaskCreate(handle: Long): Long
//!     external fun nativeUiListDnsTransports(handle: Long): String
//!     external fun nativeUiClearDnsCache(handle: Long)
//!     external fun nativeUiQueryDns(handle: Long,
//!         request: String): String
//!     external fun nativeUiTestRouteMatch(handle: Long,
//!         request: String): String
//!     external fun nativeUiProbeEndpoint(handle: Long,
//!         request: String): String
//! }
//!
//! interface CaptureSigner { fun sign(digest: ByteArray): ByteArray }
//! interface ScriptNotificationHandler {
//!     fun onScriptNotification(title: String, subtitle: String,
//!         body: String, url: String)
//! }
//! ```
//!
//! Errors throw `IllegalStateException` with the kernel message.
//! Callbacks run on kernel worker threads (attached to the JVM
//! per call); the Kotlin object is held via a global reference
//! until `nativeDestroy`.

use super::*;
use ::jni::objects::{GlobalRef, JClass, JObject, JObjectArray, JString, JValue};
use ::jni::sys::{jboolean, jint, jlong, jstring};
use ::jni::{JNIEnv, JavaVM};
use std::collections::HashMap;
use std::sync::Mutex as StdMutex;

struct JniCallbacks {
    vm: JavaVM,
    object: GlobalRef,
}

fn registry() -> &'static StdMutex<HashMap<i64, usize>> {
    static REGISTRY: std::sync::OnceLock<StdMutex<HashMap<i64, usize>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| StdMutex::new(HashMap::new()))
}

impl JniCallbacks {
    fn with_env<R>(&self, body: impl FnOnce(&mut JNIEnv, &JObject) -> Option<R>) -> Option<R> {
        // Daemon attach: callbacks (protectSocket on every TCP/UDP
        // dial) run on the kernel's 4 tokio workers; the scoped
        // attach_current_thread detached after every call, and
        // attach/detach is expensive enough to stall dials under
        // urltest bursts. Daemon-attached workers stay attached
        // and detach automatically on thread exit (runtime is
        // recreated per start/stop).
        let mut env = match self.vm.attach_current_thread_as_daemon() {
            Ok(env) => env,
            Err(error) => {
                eprintln!("sing-box jni: attach_current_thread failed: {error}");
                return None;
            }
        };
        let result = body(&mut env, self.object.as_obj());
        if env.exception_check().unwrap_or(false) {
            // Never silently clear: log the exception (class +
            // message via Throwable.toString) and report failure
            // to the caller as None.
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
                                    .map(|text| String::from(text))
                            }
                        })
                })
                .unwrap_or_else(|| "unknown Java exception".to_string());
            let _ = env.exception_clear();
            eprintln!("sing-box jni: platform callback threw: {description}");
            return None;
        }
        result
    }

    fn call_bool(&self, method: &str, sig: &str, args: &[JValue]) -> Option<bool> {
        self.with_env(|env, obj| {
            env.call_method(obj, method, sig, args)
                .ok()
                .and_then(|value| value.z().ok())
        })
    }

    fn call_void(&self, method: &str, sig: &str, args: &[JValue]) {
        self.with_env(|env, obj| env.call_method(obj, method, sig, args).ok().map(|_| ()));
    }

    fn call_string(&self, method: &str, sig: &str, args: &[JValue]) -> Option<String> {
        self.with_env(|env, obj| {
            let value = env.call_method(obj, method, sig, args).ok()?;
            let object = value.l().ok()?;
            if object.is_null() {
                return None;
            }
            let text: String = env.get_string(&JString::from(object)).ok()?.into();
            Some(text)
        })
    }
}

fn callbacks_from(user_data: *mut c_void) -> Option<&'static JniCallbacks> {
    if user_data.is_null() {
        None
    } else {
        // SAFETY: user_data is the Box<JniCallbacks> created in
        // nativeCreate, alive until nativeDestroy.
        Some(unsafe { &*(user_data as *const JniCallbacks) })
    }
}

fn cstr(ptr: *const c_char) -> String {
    cstr_to_string(ptr).unwrap_or_default()
}

fn write_buffer(text: &str, buf: *mut c_char, cap: i32) -> i32 {
    let needed = text.len() as i32 + 1;
    if !buf.is_null() && cap >= needed {
        // SAFETY: caller buffer of cap bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(text.as_ptr(), buf as *mut u8, text.len());
            *buf.add(text.len()) = 0;
        }
    }
    needed
}

unsafe extern "C" fn jni_protect(user_data: *mut c_void, fd: i32) -> i32 {
    match callbacks_from(user_data)
        .and_then(|cb| cb.call_bool("protectSocket", "(I)Z", &[JValue::Int(fd)]))
    {
        Some(true) => 0,
        _ => 1,
    }
}

unsafe extern "C" fn jni_open_tun(
    user_data: *mut c_void,
    tag: *const c_char,
    options_json: *const c_char,
    out_fd: *mut i32,
) -> i32 {
    let Some(cb) = callbacks_from(user_data) else {
        return 1;
    };
    let tag = cstr(tag);
    let options = cstr(options_json);
    let fd = cb.with_env(|env, obj| {
        let tag = env.new_string(&tag).ok()?;
        let options = env.new_string(&options).ok()?;
        env.call_method(
            obj,
            "openTun",
            "(Ljava/lang/String;Ljava/lang/String;)I",
            &[JValue::Object(&tag), JValue::Object(&options)],
        )
        .ok()
        .and_then(|value| value.i().ok())
    });
    match fd {
        Some(fd) if fd >= 0 => {
            if !out_fd.is_null() {
                // SAFETY: caller out pointer.
                unsafe { *out_fd = fd };
            }
            0
        }
        _ => 1,
    }
}

unsafe extern "C" fn jni_get_interfaces(user_data: *mut c_void, buf: *mut c_char, cap: i32) -> i32 {
    match callbacks_from(user_data)
        .and_then(|cb| cb.call_string("getInterfacesJson", "()Ljava/lang/String;", &[]))
    {
        Some(text) => write_buffer(&text, buf, cap),
        None => -1,
    }
}

unsafe extern "C" fn jni_read_wifi(
    user_data: *mut c_void,
    ssid_buf: *mut c_char,
    ssid_cap: i32,
    bssid_buf: *mut c_char,
    bssid_cap: i32,
) -> i32 {
    let Some(cb) = callbacks_from(user_data) else {
        return 1;
    };
    let pair = cb.with_env(|env, obj| {
        let value = env
            .call_method(obj, "readWifiState", "()[Ljava/lang/String;", &[])
            .ok()?;
        let object = value.l().ok()?;
        if object.is_null() {
            return None;
        }
        let array = JObjectArray::from(object);
        let mut out = Vec::new();
        for index in 0..2 {
            let element = env.get_object_array_element(&array, index).ok()?;
            if element.is_null() {
                out.push(String::new());
            } else {
                let text: String = env.get_string(&JString::from(element)).ok()?.into();
                out.push(text);
            }
        }
        Some(out)
    });
    match pair {
        Some(pair) if pair.len() == 2 => {
            write_buffer(&pair[0], ssid_buf, ssid_cap);
            write_buffer(&pair[1], bssid_buf, bssid_cap);
            0
        }
        _ => 1,
    }
}

unsafe extern "C" fn jni_find_owner(
    user_data: *mut c_void,
    ip_protocol: i32,
    source: *const c_char,
    source_port: i32,
    destination: *const c_char,
    destination_port: i32,
    buf: *mut c_char,
    cap: i32,
) -> i32 {
    let Some(cb) = callbacks_from(user_data) else {
        return 0;
    };
    let source = cstr(source);
    let destination = cstr(destination);
    let text = cb.with_env(|env, obj| {
        let source = env.new_string(&source).ok()?;
        let destination = env.new_string(&destination).ok()?;
        let value = env
            .call_method(
                obj,
                "findConnectionOwnerJson",
                "(ILjava/lang/String;ILjava/lang/String;I)Ljava/lang/String;",
                &[
                    JValue::Int(ip_protocol),
                    JValue::Object(&source),
                    JValue::Int(source_port),
                    JValue::Object(&destination),
                    JValue::Int(destination_port),
                ],
            )
            .ok()?;
        let object = value.l().ok()?;
        if object.is_null() {
            return None;
        }
        let text: String = env.get_string(&JString::from(object)).ok()?.into();
        Some(text)
    });
    match text {
        Some(text) => write_buffer(&text, buf, cap),
        None => 0,
    }
}

unsafe extern "C" fn jni_send_notification(
    user_data: *mut c_void,
    identifier: *const c_char,
    type_name: *const c_char,
    type_id: i32,
    title: *const c_char,
    body: *const c_char,
    open_url: *const c_char,
) -> i32 {
    let Some(cb) = callbacks_from(user_data) else {
        return 1;
    };
    let fields = [
        cstr(identifier),
        cstr(type_name),
        cstr(title),
        cstr(body),
        cstr(open_url),
    ];
    let ok = cb.with_env(|env, obj| {
        let strings: Vec<JString> = fields
            .iter()
            .map(|field| env.new_string(field))
            .collect::<Result<_, _>>()
            .ok()?;
        env.call_method(
            obj,
            "sendNotification",
            "(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;)Z",
            &[
                JValue::Object(&strings[0]),
                JValue::Object(&strings[1]),
                JValue::Int(type_id),
                JValue::Object(&strings[2]),
                JValue::Object(&strings[3]),
                JValue::Object(&strings[4]),
            ],
        )
        .ok()
        .and_then(|value| value.z().ok())
    });
    if ok == Some(true) {
        0
    } else {
        1
    }
}

unsafe extern "C" fn jni_clear_dns_cache(user_data: *mut c_void) {
    if let Some(cb) = callbacks_from(user_data) {
        cb.call_void("clearDnsCache", "()V", &[]);
    }
}

unsafe extern "C" fn jni_on_log(user_data: *mut c_void, level: i32, message: *const c_char) {
    if let Some(cb) = callbacks_from(user_data) {
        let message = cstr(message);
        cb.with_env(|env, obj| {
            let message = env.new_string(&message).ok()?;
            env.call_method(
                obj,
                "onLog",
                "(ILjava/lang/String;)V",
                &[JValue::Int(level), JValue::Object(&message)],
            )
            .ok()
            .map(|_| ())
        });
    }
}

unsafe extern "C" fn jni_on_clash_mode(user_data: *mut c_void, mode: *const c_char) {
    if let Some(cb) = callbacks_from(user_data) {
        let mode = cstr(mode);
        cb.with_env(|env, obj| {
            let mode = env.new_string(&mode).ok()?;
            env.call_method(
                obj,
                "onClashMode",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&mode)],
            )
            .ok()
            .map(|_| ())
        });
    }
}

unsafe extern "C" fn jni_on_select(
    user_data: *mut c_void,
    group: *const c_char,
    member: *const c_char,
) {
    if let Some(cb) = callbacks_from(user_data) {
        let group = cstr(group);
        let member = cstr(member);
        cb.with_env(|env, obj| {
            let group = env.new_string(&group).ok()?;
            let member = env.new_string(&member).ok()?;
            env.call_method(
                obj,
                "onSelect",
                "(Ljava/lang/String;Ljava/lang/String;)V",
                &[JValue::Object(&group), JValue::Object(&member)],
            )
            .ok()
            .map(|_| ())
        });
    }
}

unsafe extern "C" fn jni_local_dns_raw(user_data: *mut c_void) -> i32 {
    let Some(cb) = callbacks_from(user_data) else {
        return -1;
    };
    let raw = cb.with_env(|env, obj| {
        let value = env
            .call_method(obj, "localDnsRaw", "()Ljava/lang/Boolean;", &[])
            .ok()?;
        let object = value.l().ok()?;
        if object.is_null() {
            return Some(-1);
        }
        env.call_method(&object, "booleanValue", "()Z", &[])
            .ok()
            .and_then(|value| value.z().ok())
            .map(|raw| if raw { 1 } else { 0 })
    });
    raw.unwrap_or(-1)
}

unsafe extern "C" fn jni_local_dns_exchange(
    user_data: *mut c_void,
    query: *const u8,
    query_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let Some(cb) = callbacks_from(user_data) else {
        return 1;
    };
    if query.is_null() || out_len.is_null() {
        return 1;
    }
    // SAFETY: caller buffer contract.
    let query = unsafe { std::slice::from_raw_parts(query, query_len) }.to_vec();
    let response = cb.with_env(|env, obj| {
        let array = env.byte_array_from_slice(&query).ok()?;
        let value = env
            .call_method(obj, "localDnsExchange", "([B)[B", &[JValue::Object(&array)])
            .ok()?;
        let object = value.l().ok()?;
        if object.is_null() {
            return None;
        }
        env.convert_byte_array(&::jni::objects::JByteArray::from(object))
            .ok()
    });
    let Some(response) = response else {
        return 1;
    };
    // SAFETY: caller out pointer.
    unsafe { *out_len = response.len() };
    if response.len() > out_cap {
        return 2;
    }
    if out_buf.is_null() {
        return 1;
    }
    // SAFETY: caller buffer of out_cap bytes.
    unsafe { std::ptr::copy_nonoverlapping(response.as_ptr(), out_buf, response.len()) };
    0
}

unsafe extern "C" fn jni_local_dns_lookup(
    user_data: *mut c_void,
    network: *const c_char,
    domain: *const c_char,
    buf: *mut c_char,
    cap: i32,
) -> i32 {
    let Some(cb) = callbacks_from(user_data) else {
        return -1;
    };
    let network = cstr(network);
    let domain = cstr(domain);
    let text = cb.with_env(|env, obj| {
        let network = env.new_string(&network).ok()?;
        let domain = env.new_string(&domain).ok()?;
        let value = env
            .call_method(
                obj,
                "localDnsLookup",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&network), JValue::Object(&domain)],
            )
            .ok()?;
        let object = value.l().ok()?;
        if object.is_null() {
            return None;
        }
        let text: String = env.get_string(&JString::from(object)).ok()?.into();
        Some(text)
    });
    match text {
        Some(text) => write_buffer(&text, buf, cap),
        None => -1,
    }
}

fn throw(env: &mut JNIEnv, message: &str) {
    let _ = env.throw_new("java/lang/IllegalStateException", message);
}

/// Panic guard for every JNI entry point: a panic must never
/// unwind across the JNI boundary (that aborts the process).
/// On panic, throw IllegalStateException and return `default`.
/// `env_raw` is `JNIEnv::get_raw` captured before the body moves
/// the env; the same thread's env pointer stays valid for the
/// duration of the native call.
fn jni_guard<R>(env_raw: usize, default: R, body: impl FnOnce() -> R) -> R {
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

fn java_string(env: &mut JNIEnv, value: &JString) -> Option<String> {
    env.get_string(value).ok().map(|text| text.into())
}

/// Call an sbffi function returning (code, out_json, err) and map
/// to a Java string / exception.
fn call_json(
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

fn call_void(env: &mut JNIEnv, body: impl FnOnce(*mut *mut c_char) -> i32) {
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

fn service(handle: jlong) -> *mut SbService {
    handle as usize as *mut SbService
}

fn with_cstring<R>(text: &str, body: impl FnOnce(*const c_char) -> R) -> R {
    let cstring = CString::new(text.replace('\0', " ")).unwrap_or_default();
    body(cstring.as_ptr())
}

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
fn Java_com_sbr_box_core_SingBoxNative_nativeVersion_impl(env: JNIEnv, _class: JClass) -> jstring {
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
fn Java_com_sbr_box_core_SingBoxNative_nativeCheckConfig_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeCreate_impl(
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

macro_rules! jni_void {
    ($name:ident, $call:expr) => {
        #[no_mangle]
        pub extern "system" fn $name(mut env: JNIEnv, _class: JClass, handle: jlong) {
            jni_guard(env.get_raw() as usize, (), move || {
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
fn Java_com_sbr_box_core_SingBoxNative_nativeDestroy_impl(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    // SAFETY: handle from nativeCreate, destroyed once.
    unsafe { sbffi_service_destroy(service(handle)) };
    if let Some(state_ptr) = registry().lock().unwrap().remove(&handle) {
        // SAFETY: callbacks no longer fire after service destroy.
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
        Java_com_sbr_box_core_SingBoxNative_nativeSelectOutbound_impl(
            env, _class, handle, group, member,
        )
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeSelectOutbound_impl(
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
        Java_com_sbr_box_core_SingBoxNative_nativeUrlTest_impl(env, _class, handle, group)
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUrlTest_impl(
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
        Java_com_sbr_box_core_SingBoxNative_nativeProviderHealthCheck_impl(env, _class, handle, tag)
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeProviderHealthCheck_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUpdateDefaultInterface_impl(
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

// ---- SBR ui_* transforms (batches 1-2) ----

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiDefaultConfig(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiDefaultConfig_impl(env, _class)
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiDefaultConfig_impl(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    call_json(&mut env, |out, err| unsafe {
        sbffi_ui_default_config(out, err)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiParseNodes(
    env: JNIEnv,
    _class: JClass,
    content: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiParseNodes_impl(env, _class, content)
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiParseNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    content: JString,
) -> jstring {
    let Some(content) = java_string(&mut env, &content) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&content, |content| unsafe {
            sbffi_ui_parse_nodes(content, out, err)
        })
    })
}

/// Returns JSON {"config","added","skipped"}.
#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiAddConfigNodes(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    nodes: JString,
    default_profile: jboolean,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiAddConfigNodes_impl(
            env,
            _class,
            config,
            nodes,
            default_profile,
        )
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiAddConfigNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    nodes: JString,
    default_profile: jboolean,
) -> jstring {
    let (Some(config), Some(nodes)) = (
        java_string(&mut env, &config),
        java_string(&mut env, &nodes),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&nodes, |nodes| unsafe {
                sbffi_ui_add_config_nodes(config, nodes, i32::from(default_profile != 0), out, err)
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiSetConfigNode(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    tag: JString,
    node: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiSetConfigNode_impl(
            env, _class, config, tag, node,
        )
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiSetConfigNode_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    tag: JString,
    node: JString,
) -> jstring {
    let (Some(config), Some(tag), Some(node)) = (
        java_string(&mut env, &config),
        java_string(&mut env, &tag),
        java_string(&mut env, &node),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&tag, |tag| {
                with_cstring(&node, |node| unsafe {
                    sbffi_ui_set_config_node(config, tag, node, out, err)
                })
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveConfigNodes(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    tags: JString,
    default_profile: jboolean,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveConfigNodes_impl(
            env,
            _class,
            config,
            tags,
            default_profile,
        )
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveConfigNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    tags: JString,
    default_profile: jboolean,
) -> jstring {
    let (Some(config), Some(tags)) = (java_string(&mut env, &config), java_string(&mut env, &tags))
    else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&tags, |tags| unsafe {
                sbffi_ui_remove_config_nodes(
                    config,
                    tags,
                    i32::from(default_profile != 0),
                    out,
                    err,
                )
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiPreserveConfigNodes(
    env: JNIEnv,
    _class: JClass,
    previous: JString,
    edited: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiPreserveConfigNodes_impl(
            env, _class, previous, edited,
        )
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiPreserveConfigNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    previous: JString,
    edited: JString,
) -> jstring {
    let (Some(previous), Some(edited)) = (
        java_string(&mut env, &previous),
        java_string(&mut env, &edited),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&previous, |previous| {
            with_cstring(&edited, |edited| unsafe {
                sbffi_ui_preserve_config_nodes(previous, edited, out, err)
            })
        })
    })
}

/// Returns JSON {"config","tags","added","skipped","warnings"}.
#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiApplySubscriptionNodes(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    subscription: JString,
    previous_tags: JString,
    default_profile: jboolean,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiApplySubscriptionNodes_impl(
            env,
            _class,
            config,
            subscription,
            previous_tags,
            default_profile,
        )
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiApplySubscriptionNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    subscription: JString,
    previous_tags: JString,
    default_profile: jboolean,
) -> jstring {
    let (Some(config), Some(subscription), Some(previous_tags)) = (
        java_string(&mut env, &config),
        java_string(&mut env, &subscription),
        java_string(&mut env, &previous_tags),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&subscription, |subscription| {
                with_cstring(&previous_tags, |previous_tags| unsafe {
                    sbffi_ui_apply_subscription_nodes(
                        config,
                        subscription,
                        previous_tags,
                        i32::from(default_profile != 0),
                        out,
                        err,
                    )
                })
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiRetainSubscriptionNodes(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    tags: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiRetainSubscriptionNodes_impl(
            env, _class, config, tags,
        )
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiRetainSubscriptionNodes_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    tags: JString,
) -> jstring {
    let (Some(config), Some(tags)) = (java_string(&mut env, &config), java_string(&mut env, &tags))
    else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&tags, |tags| unsafe {
                sbffi_ui_retain_subscription_nodes(config, tags, out, err)
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiApplyProviderSubscription(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    provider: JString,
    groups: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiApplyProviderSubscription_impl(
            env, _class, config, provider, groups,
        )
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiApplyProviderSubscription_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    provider: JString,
    groups: JString,
) -> jstring {
    let (Some(config), Some(provider), Some(groups)) = (
        java_string(&mut env, &config),
        java_string(&mut env, &provider),
        java_string(&mut env, &groups),
    ) else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&provider, |provider| {
                with_cstring(&groups, |groups| unsafe {
                    sbffi_ui_apply_provider_subscription(config, provider, groups, out, err)
                })
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveProviderSubscription(
    env: JNIEnv,
    _class: JClass,
    config: JString,
    tag: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveProviderSubscription_impl(
            env, _class, config, tag,
        )
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveProviderSubscription_impl(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    tag: JString,
) -> jstring {
    let (Some(config), Some(tag)) = (java_string(&mut env, &config), java_string(&mut env, &tag))
    else {
        throw(&mut env, "null argument");
        return std::ptr::null_mut();
    };
    call_json(&mut env, |out, err| {
        with_cstring(&config, |config| {
            with_cstring(&tag, |tag| unsafe {
                sbffi_ui_remove_provider_subscription(config, tag, out, err)
            })
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_sbr_box_core_SingBoxNative_nativeUiListConfigProviders(
    env: JNIEnv,
    _class: JClass,
    config: JString,
) -> jstring {
    jni_guard(env.get_raw() as usize, std::ptr::null_mut(), move || {
        Java_com_sbr_box_core_SingBoxNative_nativeUiListConfigProviders_impl(env, _class, config)
    })
}

#[allow(non_snake_case)]
fn Java_com_sbr_box_core_SingBoxNative_nativeUiListConfigProviders_impl(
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
            sbffi_ui_list_config_providers(config, out, err)
        })
    })
}

// ---- SBR ui_* batch 3 ----

fn java_bytes(env: &mut JNIEnv, array: &::jni::objects::JByteArray) -> Option<Vec<u8>> {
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiSetLanProxyEnabled_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiReadLanProxyListeners_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiRemoveRetiredCaptureOptions_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiDecodeProfileContent_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskCreate_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskRegister_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskRegisterWireGuard_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskClose_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiWarpTaskDestroy_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskCreate_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskProfileGet_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskClose_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiHttpTaskDestroy_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiDescribeProfileModule_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiDescribeProfileModulePanels_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiStopCapture_impl(_env: JNIEnv, _class: JClass) {
    sbffi_ui_stop_capture();
}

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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiReadCaptureStatus_impl(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    call_json(&mut env, |out, err| unsafe {
        sbffi_ui_read_capture_status(service(handle), out, err)
    })
}

unsafe extern "C" fn jni_capture_sign(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiGenerateCaptureCa_impl(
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

static JNI_SCRIPT_HANDLER: StdMutex<Option<usize>> = StdMutex::new(None);

unsafe extern "C" fn jni_script_notification(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiSetScriptNotificationHandler_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiClearDnsCache_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskCreate_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiRuleSetUpdateTaskRun_impl(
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
fn Java_com_sbr_box_core_SingBoxNative_nativeUiServiceWarpTaskCreate_impl(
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
