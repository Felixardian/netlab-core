// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) struct JniCallbacks {
    pub(crate) vm: JavaVM,
    pub(crate) object: GlobalRef,
}

/// Live service handles with in-flight call counts.
/// nativeDestroy removes the handle first (new calls fail
/// fast instead of dereferencing a freed pointer), then
/// waits for in-flight calls to drain before destroying
/// the service and freeing the callbacks object. Callbacks
/// (protect/openTun) run on kernel workers during in-flight
/// calls; they must not call nativeDestroy synchronously.
pub(crate) struct HandleState {
    pub(crate) callbacks: usize,
    in_flight: StdMutex<usize>,
    drained: std::sync::Condvar,
}

pub(crate) struct InFlightGuard(std::sync::Arc<HandleState>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut count = self.0.in_flight.lock().unwrap();
        *count -= 1;
        if *count == 0 {
            self.0.drained.notify_all();
        }
    }
}

pub(crate) fn registry() -> &'static StdMutex<HashMap<i64, std::sync::Arc<HandleState>>> {
    static REGISTRY: std::sync::OnceLock<StdMutex<HashMap<i64, std::sync::Arc<HandleState>>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| StdMutex::new(HashMap::new()))
}

pub(crate) fn register_handle(handle: i64, callbacks: usize) {
    registry().lock().unwrap().insert(
        handle,
        std::sync::Arc::new(HandleState {
            callbacks,
            in_flight: StdMutex::new(0),
            drained: std::sync::Condvar::new(),
        }),
    );
}

/// Acquire an in-flight slot; None = handle destroyed/unknown.
pub(crate) fn acquire_handle(handle: i64) -> Option<InFlightGuard> {
    let state = registry().lock().unwrap().get(&handle).cloned()?;
    *state.in_flight.lock().unwrap() += 1;
    Some(InFlightGuard(state))
}

/// Remove handle and wait for in-flight drain. Returns the
/// callbacks pointer to free after service destroy.
pub(crate) fn retire_handle(handle: i64) -> Option<usize> {
    let state = registry().lock().unwrap().remove(&handle)?;
    let mut count = state.in_flight.lock().unwrap();
    while *count > 0 {
        count = state.drained.wait(count).unwrap();
    }
    Some(state.callbacks)
}

impl JniCallbacks {
    pub(crate) fn with_env<R>(
        &self,
        body: impl FnOnce(&mut JNIEnv, &JObject) -> Option<R>,
    ) -> Option<R> {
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

    pub(crate) fn call_bool(&self, method: &str, sig: &str, args: &[JValue]) -> Option<bool> {
        self.with_env(|env, obj| {
            env.call_method(obj, method, sig, args)
                .ok()
                .and_then(|value| value.z().ok())
        })
    }

    pub(crate) fn call_void(&self, method: &str, sig: &str, args: &[JValue]) {
        self.with_env(|env, obj| env.call_method(obj, method, sig, args).ok().map(|_| ()));
    }

    pub(crate) fn call_string(&self, method: &str, sig: &str, args: &[JValue]) -> Option<String> {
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

pub(crate) fn callbacks_from(user_data: *mut c_void) -> Option<&'static JniCallbacks> {
    if user_data.is_null() {
        None
    } else {
        // SAFETY: user_data is the Box<JniCallbacks> created in
        // nativeCreate, alive until nativeDestroy.
        Some(unsafe { &*(user_data as *const JniCallbacks) })
    }
}

pub(crate) fn cstr(ptr: *const c_char) -> String {
    cstr_to_string(ptr).unwrap_or_default()
}

pub(crate) fn write_buffer(text: &str, buf: *mut c_char, cap: i32) -> i32 {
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

pub(crate) unsafe extern "C" fn jni_protect(
    user_data: *mut c_void,
    fd: i32,
    destination: *const c_char,
) -> i32 {
    let Some(cb) = callbacks_from(user_data) else {
        return 1;
    };
    let destination = if destination.is_null() {
        None
    } else {
        Some(cstr(destination))
    };
    let result = cb.with_env(|env, obj| {
        let destination = match &destination {
            Some(text) => env.new_string(text).ok()?.into(),
            None => JObject::null(),
        };
        env.call_method(
            obj,
            "protectSocket",
            "(ILjava/lang/String;)Z",
            &[JValue::Int(fd), JValue::Object(&destination)],
        )
        .ok()
        .and_then(|value| value.z().ok())
    });
    match result {
        Some(true) => 0,
        _ => 1,
    }
}

pub(crate) unsafe extern "C" fn jni_open_tun(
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

pub(crate) unsafe extern "C" fn jni_get_interfaces(
    user_data: *mut c_void,
    buf: *mut c_char,
    cap: i32,
) -> i32 {
    match callbacks_from(user_data)
        .and_then(|cb| cb.call_string("getInterfacesJson", "()Ljava/lang/String;", &[]))
    {
        Some(text) => write_buffer(&text, buf, cap),
        None => -1,
    }
}

pub(crate) unsafe extern "C" fn jni_read_wifi(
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

pub(crate) unsafe extern "C" fn jni_find_owner(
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

pub(crate) unsafe extern "C" fn jni_send_notification(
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

pub(crate) unsafe extern "C" fn jni_clear_dns_cache(user_data: *mut c_void) {
    if let Some(cb) = callbacks_from(user_data) {
        cb.call_void("clearDnsCache", "()V", &[]);
    }
}

pub(crate) unsafe extern "C" fn jni_on_log(
    user_data: *mut c_void,
    level: i32,
    message: *const c_char,
) {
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

pub(crate) unsafe extern "C" fn jni_on_clash_mode(user_data: *mut c_void, mode: *const c_char) {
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

pub(crate) unsafe extern "C" fn jni_on_select(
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

pub(crate) unsafe extern "C" fn jni_local_dns_raw(user_data: *mut c_void) -> i32 {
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

pub(crate) unsafe extern "C" fn jni_local_dns_exchange(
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

pub(crate) unsafe extern "C" fn jni_local_dns_lookup(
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
