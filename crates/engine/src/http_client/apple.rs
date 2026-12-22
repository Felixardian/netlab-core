// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- engine "apple" (official common/httpclient
// apple_transport_darwin.go + apple_transport_stub.go,
// common/tls/system_client.go ValidateSystemTLSOptions) ----
//
// Darwin: real URLSession transport. URLSession cannot take
// a custom dialer, so like official, requests go through a
// loopback SOCKS5 bridge whose target connections are dialed
// by http_dial_tcp (detour / domain_resolver / default
// outbound honored). Deviations (explicit):
// - bridge is per round trip, official keeps one per
//   transport (performance only);
// - tls.certificate / certificate_path (user anchors),
//   certificate_sha256 / certificate_public_key_sha256
//   (pinned SPKI) and certificate_pin_sha256 are supported
//   by official system TLS but not ported here yet; they
//   error explicitly instead of being silently ignored.
// Non-Apple: official stub error.

/// Official newAppleSessionConfig + ValidateSystemTLSOptions
/// validation, shared by all platforms so the error surface
/// matches even where the transport cannot run.
pub(crate) fn validate_apple_client(client: &HttpClient) -> Result<(), CoreError> {
    match client.version {
        0 | 2 => {}
        1 => return Err(msg("HTTP/1.1 is unsupported in Apple HTTP engine")),
        3 => return Err(msg("HTTP/3 is unsupported in Apple HTTP engine")),
        version => return Err(msg(format!("unknown HTTP version: {version}"))),
    }
    if client.disable_version_fallback {
        return Err(msg(
            "disable_version_fallback is unsupported in Apple HTTP engine",
        ));
    }
    if client
        .connection_rotation_interval
        .as_deref()
        .and_then(option::parse_duration)
        .is_some_and(|d| !d.is_zero())
    {
        return Err(msg(
            "connection_rotation_interval is unsupported in Apple HTTP engine",
        ));
    }
    let quic = &client.quic;
    if quic.idle_timeout.is_some()
        || quic.keep_alive_period.is_some()
        || quic.stream_receive_window.is_some()
        || quic.connection_receive_window.is_some()
        || quic.max_concurrent_streams != 0
    {
        return Err(msg("HTTP/2 options are unsupported in Apple HTTP engine"));
    }
    if quic.initial_packet_size != 0 || quic.disable_path_mtu_discovery {
        return Err(msg("QUIC options are unsupported in Apple HTTP engine"));
    }
    if let Some(tls) = &client.tls {
        validate_apple_tls(tls)?;
    }
    Ok(())
}

fn validate_apple_tls(tls: &option::TlsOptions) -> Result<(), CoreError> {
    let unsupported = |what: &str| msg(format!("{what} is unsupported in Apple HTTP engine"));
    if !tls.engine.is_empty() {
        return Err(unsupported("tls.engine"));
    }
    if !tls.alpn.is_empty() {
        return Err(unsupported("tls.alpn"));
    }
    if tls.reality.is_some() {
        return Err(unsupported("reality"));
    }
    if tls.utls.is_some() {
        return Err(unsupported("utls"));
    }
    if tls.ech.as_ref().is_some_and(|ech| ech.enabled) {
        return Err(unsupported("ech"));
    }
    if tls.disable_sni {
        return Err(unsupported("disable_sni"));
    }
    if !tls.cipher_suites.is_empty() {
        return Err(unsupported("cipher_suites"));
    }
    if !tls.curve_preferences.is_empty() {
        return Err(unsupported("curve_preferences"));
    }
    if !tls.client_certificate.is_empty()
        || !tls.client_certificate_path.is_empty()
        || !tls.client_key.is_empty()
        || !tls.client_key_path.is_empty()
    {
        return Err(unsupported("client certificate"));
    }
    if tls.fragment || tls.record_fragment || tls.disorder_fragment {
        return Err(unsupported("tls fragment"));
    }
    if tls.kernel_tx || tls.kernel_rx {
        return Err(unsupported("ktls"));
    }
    if !tls.spoof.is_empty() {
        return Err(unsupported("spoof"));
    }
    // Supported by official system TLS, not ported yet:
    // explicit instead of silently ignored.
    if !tls.certificate.is_empty() || !tls.certificate_path.is_empty() {
        return Err(msg(
            "tls.certificate user anchors are not yet supported in Apple HTTP engine (sing-box-rust)",
        ));
    }
    if !tls.certificate_sha256.is_empty() {
        return Err(msg(
            "tls.certificate_sha256 pinning is not yet supported in Apple HTTP engine (sing-box-rust)",
        ));
    }
    if !tls.certificate_public_key_sha256.is_empty() {
        return Err(msg(
            "tls.certificate_public_key_sha256 pinning is not yet supported in Apple HTTP engine (sing-box-rust)",
        ));
    }
    if !tls.certificate_pin_sha256.is_empty() {
        return Err(msg(
            "tls.certificate_pin_sha256 pinning is not yet supported in Apple HTTP engine (sing-box-rust)",
        ));
    }
    if !tls.certificate_server_name.is_empty() {
        return Err(msg(
            "tls.certificate_server_name is not yet supported in Apple HTTP engine (sing-box-rust)",
        ));
    }
    for version in [&tls.min_version, &tls.max_version] {
        if !version.is_empty() && tls_version_code(version).is_none() {
            return Err(msg(format!("unknown TLS version: {version}")));
        }
    }
    Ok(())
}

/// NSURLSessionConfiguration tls{Minimum,Maximum}Supported
/// ProtocolVersion raw values (tls_protocol_version_t).
pub(crate) fn tls_version_code(version: &str) -> Option<u16> {
    match version {
        "1.0" => Some(0x0301),
        "1.1" => Some(0x0302),
        "1.2" => Some(0x0303),
        "1.3" => Some(0x0304),
        _ => None,
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
)))]
impl Engine {
    pub(crate) async fn apple_round_trip(
        self: &Arc<Self>,
        _client: &HttpClient,
        _spec: &RequestSpec,
    ) -> Result<HttpResponse, CoreError> {
        Err(msg(
            "Apple HTTP engine is not available on non-Apple platforms",
        ))
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
mod darwin {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::{c_char, c_void, CString};
    use std::sync::Mutex;

    // Minimal Objective-C runtime FFI (no new crates).
    type Id = *mut c_void;
    type Sel = *mut c_void;
    type Class = *mut c_void;
    type Imp = *mut c_void;

    #[link(name = "Foundation", kind = "framework")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> Class;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend(receiver: Id, selector: Sel, ...) -> Id;
        fn objc_allocateClassPair(superclass: Class, name: *const c_char, extra: usize) -> Class;
        fn class_addMethod(class: Class, selector: Sel, imp: Imp, types: *const c_char) -> bool;
        fn objc_registerClassPair(class: Class);
    }

    unsafe fn class(name: &str) -> Class {
        let name = CString::new(name).unwrap();
        objc_getClass(name.as_ptr())
    }

    unsafe fn sel(name: &str) -> Sel {
        let name = CString::new(name).unwrap();
        sel_registerName(name.as_ptr())
    }

    unsafe fn ns_string(text: &str) -> Id {
        let alloc = objc_msgSend(class("NSString") as Id, sel("alloc"));
        let bytes = CString::new(text).unwrap_or_default();
        objc_msgSend(alloc, sel("initWithUTF8String:"), bytes.as_ptr())
    }

    unsafe fn ns_string_to_string(value: Id) -> String {
        if value.is_null() {
            return String::new();
        }
        let utf8 = objc_msgSend(value, sel("UTF8String")) as *const c_char;
        if utf8.is_null() {
            return String::new();
        }
        std::ffi::CStr::from_ptr(utf8)
            .to_string_lossy()
            .into_owned()
    }

    struct TaskState {
        body: Vec<u8>,
        insecure: bool,
        done: Option<Result<(u16, Vec<(String, String)>), String>>,
        notify: Option<tokio::sync::oneshot::Sender<()>>,
    }

    fn task_states() -> &'static Mutex<HashMap<usize, TaskState>> {
        static STATES: std::sync::OnceLock<Mutex<HashMap<usize, TaskState>>> =
            std::sync::OnceLock::new();
        STATES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    // Delegate callbacks. Signatures follow
    // NSURLSessionDataDelegate / NSURLSessionTaskDelegate /
    // NSURLSessionDelegate.

    extern "C" fn did_receive_data(_self: Id, _cmd: Sel, _session: Id, task: Id, data: Id) {
        unsafe {
            let length = objc_msgSend(data, sel("length")) as usize;
            let bytes = objc_msgSend(data, sel("bytes")) as *const u8;
            if length == 0 || bytes.is_null() {
                return;
            }
            let chunk = std::slice::from_raw_parts(bytes, length);
            if let Some(state) = task_states().lock().unwrap().get_mut(&(task as usize)) {
                if state.body.len().saturating_add(chunk.len()) <= MAX_HTTP_RESPONSE_BODY + 1 {
                    state.body.extend_from_slice(chunk);
                } else if state.body.len() <= MAX_HTTP_RESPONSE_BODY {
                    // Sentinel past the cap: finish_response
                    // rejects instead of growing unbounded.
                    state.body.resize(MAX_HTTP_RESPONSE_BODY + 1, 0);
                }
            }
        }
    }

    extern "C" fn did_complete(_self: Id, _cmd: Sel, _session: Id, task: Id, error: Id) {
        unsafe {
            let result = if error.is_null() {
                let response = objc_msgSend(task, sel("response"));
                let status = objc_msgSend(response, sel("statusCode")) as usize as u16;
                let fields = objc_msgSend(response, sel("allHeaderFields"));
                let keys = objc_msgSend(fields, sel("allKeys"));
                let count = objc_msgSend(keys, sel("count")) as usize;
                let mut headers = Vec::new();
                for index in 0..count {
                    let key = objc_msgSend(keys, sel("objectAtIndex:"), index);
                    let value = objc_msgSend(fields, sel("objectForKey:"), key);
                    headers.push((
                        ns_string_to_string(key).to_ascii_lowercase(),
                        ns_string_to_string(value),
                    ));
                }
                Ok((status, headers))
            } else {
                let description = objc_msgSend(error, sel("localizedDescription"));
                Err(ns_string_to_string(description))
            };
            let mut states = task_states().lock().unwrap();
            if let Some(state) = states.get_mut(&(task as usize)) {
                state.done = Some(result);
                if let Some(notify) = state.notify.take() {
                    let _ = notify.send(());
                }
            }
        }
    }

    extern "C" fn will_redirect(
        _self: Id,
        _cmd: Sel,
        _session: Id,
        _task: Id,
        _response: Id,
        _request: Id,
        completion: Id,
    ) {
        // completion(nil): never auto-follow; the engine
        // redirect policy handles 3xx like the Go transport.
        unsafe {
            type Block = *mut c_void;
            let invoke: extern "C" fn(Block, Id) = {
                let ptr = *(completion as *const *const c_void).add(2);
                std::mem::transmute(ptr)
            };
            invoke(completion, std::ptr::null_mut());
        }
    }

    extern "C" fn did_receive_challenge(
        _self: Id,
        _cmd: Sel,
        _session: Id,
        task: Id,
        challenge: Id,
        completion: Id,
    ) {
        unsafe {
            // NSURLSessionAuthChallengeDisposition:
            // UseCredential = 0, PerformDefaultHandling = 1.
            let insecure = task_states()
                .lock()
                .unwrap()
                .get(&(task as usize))
                .is_some_and(|state| state.insecure);
            let protection = objc_msgSend(challenge, sel("protectionSpace"));
            let method = ns_string_to_string(objc_msgSend(protection, sel("authenticationMethod")));
            let (disposition, credential): (usize, Id) =
                if insecure && method == "NSURLAuthenticationMethodServerTrust" {
                    let trust = objc_msgSend(protection, sel("serverTrust"));
                    let credential = objc_msgSend(
                        class("NSURLCredential") as Id,
                        sel("credentialForTrust:"),
                        trust,
                    );
                    (0, credential)
                } else {
                    (1, std::ptr::null_mut())
                };
            type Block = *mut c_void;
            let invoke: extern "C" fn(Block, usize, Id) = {
                let ptr = *(completion as *const *const c_void).add(2);
                std::mem::transmute(ptr)
            };
            invoke(completion, disposition, credential);
        }
    }

    fn delegate_class() -> Class {
        static CLASS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *CLASS.get_or_init(|| unsafe {
            let superclass = class("NSObject");
            let name = CString::new("SbAppleSessionDelegate").unwrap();
            let cls = objc_allocateClassPair(superclass, name.as_ptr(), 0);
            let types = CString::new("v@:@@@").unwrap();
            class_addMethod(
                cls,
                sel("URLSession:dataTask:didReceiveData:"),
                did_receive_data as Imp,
                types.as_ptr(),
            );
            class_addMethod(
                cls,
                sel("URLSession:task:didCompleteWithError:"),
                did_complete as Imp,
                types.as_ptr(),
            );
            let types = CString::new("v@:@@@@@").unwrap();
            class_addMethod(
                cls,
                sel("URLSession:task:willPerformHTTPRedirection:newRequest:completionHandler:"),
                will_redirect as Imp,
                types.as_ptr(),
            );
            class_addMethod(
                cls,
                sel("URLSession:task:didReceiveChallenge:completionHandler:"),
                did_receive_challenge as Imp,
                types.as_ptr(),
            );
            objc_registerClassPair(cls);
            cls as usize
        }) as Class
    }

    /// One SOCKS5 connection from URLSession, relayed to a
    /// target dialed through the engine (detour honored).
    async fn socks_bridge(
        engine: Arc<Engine>,
        client: HttpClient,
        listener: tokio::net::TcpListener,
        username: String,
        password: String,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut greeting = [0u8; 2];
        if stream.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
            return;
        }
        let mut methods = vec![0u8; greeting[1] as usize];
        if stream.read_exact(&mut methods).await.is_err() {
            return;
        }
        if stream.write_all(&[5, 2]).await.is_err() {
            return;
        }
        let mut auth_head = [0u8; 2];
        if stream.read_exact(&mut auth_head).await.is_err() || auth_head[0] != 1 {
            return;
        }
        let mut user = vec![0u8; auth_head[1] as usize];
        if stream.read_exact(&mut user).await.is_err() {
            return;
        }
        let mut pass_len = [0u8; 1];
        if stream.read_exact(&mut pass_len).await.is_err() {
            return;
        }
        let mut pass = vec![0u8; pass_len[0] as usize];
        if stream.read_exact(&mut pass).await.is_err() {
            return;
        }
        if user != username.as_bytes() || pass != password.as_bytes() {
            let _ = stream.write_all(&[1, 1]).await;
            return;
        }
        if stream.write_all(&[1, 0]).await.is_err() {
            return;
        }
        let mut head = [0u8; 4];
        if stream.read_exact(&mut head).await.is_err() || head[0] != 5 || head[1] != 1 {
            return;
        }
        let host = match head[3] {
            1 => {
                let mut ip = [0u8; 4];
                if stream.read_exact(&mut ip).await.is_err() {
                    return;
                }
                std::net::Ipv4Addr::from(ip).to_string()
            }
            3 => {
                let mut len = [0u8; 1];
                if stream.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut name = vec![0u8; len[0] as usize];
                if stream.read_exact(&mut name).await.is_err() {
                    return;
                }
                String::from_utf8_lossy(&name).into_owned()
            }
            4 => {
                let mut ip = [0u8; 16];
                if stream.read_exact(&mut ip).await.is_err() {
                    return;
                }
                std::net::Ipv6Addr::from(ip).to_string()
            }
            _ => return,
        };
        let mut port = [0u8; 2];
        if stream.read_exact(&mut port).await.is_err() {
            return;
        }
        let port = u16::from_be_bytes(port);
        let (mut target, _) = match engine.http_dial_tcp(&client, &host, port, None).await {
            Ok(target) => target,
            Err(_) => {
                let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return;
            }
        };
        if stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .is_err()
        {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
    }

    impl Engine {
        pub(crate) async fn apple_round_trip(
            self: &Arc<Self>,
            client: &HttpClient,
            spec: &RequestSpec,
        ) -> Result<HttpResponse, CoreError> {
            validate_apple_client(client)?;
            if header_value(&spec.headers, "Upgrade").is_some()
                || header_value(&spec.headers, "Connection")
                    .is_some_and(|v| v.eq_ignore_ascii_case("upgrade"))
            {
                return Err(msg(
                    "HTTP upgrade requests are unsupported in Apple HTTP engine",
                ));
            }
            if spec.url.scheme != "http" && spec.url.scheme != "https" {
                return Err(msg(format!(
                    "unsupported protocol scheme \"{}\"",
                    spec.url.scheme
                )));
            }
            if spec.url.scheme == "https" {
                if let Some(server_name) = client
                    .tls
                    .as_ref()
                    .and_then(|tls| tls.server_name.as_deref())
                    .filter(|name| !name.is_empty())
                {
                    if !server_name.eq_ignore_ascii_case(&spec.url.host) {
                        return Err(msg(
                            "tls.server_name is unsupported in Apple HTTP engine unless it matches request host",
                        ));
                    }
                }
            }
            let (effective_headers_list, _host_override, client_accept_encoding) =
                effective_headers(client, spec)?;
            // SOCKS5 bridge for this round trip.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| msg(format!("apple http socks bridge: {e}")))?;
            let bridge_port = listener
                .local_addr()
                .map_err(|e| msg(e.to_string()))?
                .port();
            let username = format!("sb-{}", std::process::id());
            let password = {
                let mut seed = [0u8; 8];
                if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
                    use std::io::Read as _;
                    let _ = file.read_exact(&mut seed);
                }
                format!("{:016x}", u64::from_le_bytes(seed))
            };
            let bridge = runtime::spawn_scoped(socks_bridge(
                self.clone(),
                client.clone(),
                listener,
                username.clone(),
                password.clone(),
            ));
            let insecure = client.tls.as_ref().is_some_and(|tls| tls.insecure);
            let (notify_tx, notify_rx) = tokio::sync::oneshot::channel::<()>();
            let task_id = unsafe {
                // Ephemeral configuration, no cookie storage.
                let config = objc_msgSend(
                    class("NSURLSessionConfiguration") as Id,
                    sel("ephemeralSessionConfiguration"),
                );
                objc_msgSend(
                    config,
                    sel("setHTTPCookieStorage:"),
                    std::ptr::null_mut::<c_void>(),
                );
                if let Some(tls) = &client.tls {
                    if let Some(code) = tls_version_code(&tls.min_version) {
                        objc_msgSend(
                            config,
                            sel("setTLSMinimumSupportedProtocolVersion:"),
                            code as usize,
                        );
                    }
                    if let Some(code) = tls_version_code(&tls.max_version) {
                        objc_msgSend(
                            config,
                            sel("setTLSMaximumSupportedProtocolVersion:"),
                            code as usize,
                        );
                    }
                }
                // connectionProxyDictionary: SOCKS5 bridge.
                let proxy = objc_msgSend(
                    objc_msgSend(class("NSMutableDictionary") as Id, sel("alloc")),
                    sel("init"),
                );
                let set = |key: &str, value: Id| {
                    objc_msgSend(proxy, sel("setObject:forKey:"), value, ns_string(key));
                };
                let number = |value: usize| {
                    objc_msgSend(
                        class("NSNumber") as Id,
                        sel("numberWithUnsignedLong:"),
                        value,
                    )
                };
                set("SOCKSEnable", number(1));
                set("SOCKSProxy", ns_string("127.0.0.1"));
                set("SOCKSPort", number(bridge_port as usize));
                set("SOCKSUser", ns_string(&username));
                set("SOCKSPassword", ns_string(&password));
                objc_msgSend(config, sel("setConnectionProxyDictionary:"), proxy);
                let delegate = objc_msgSend(
                    objc_msgSend(delegate_class() as Id, sel("alloc")),
                    sel("init"),
                );
                // delegateQueue nil: session creates a serial
                // queue (official apple_transport_darwin.m);
                // mainQueue would need an NSRunLoop.
                let session = objc_msgSend(
                    class("NSURLSession") as Id,
                    sel("sessionWithConfiguration:delegate:delegateQueue:"),
                    config,
                    delegate,
                    std::ptr::null_mut::<c_void>(),
                );
                let url = objc_msgSend(
                    class("NSURL") as Id,
                    sel("URLWithString:"),
                    ns_string(&spec.url.raw),
                );
                if url.is_null() {
                    bridge.abort();
                    return Err(msg(format!("parse {}: invalid URL", spec.url.raw)));
                }
                let request = objc_msgSend(
                    objc_msgSend(class("NSMutableURLRequest") as Id, sel("alloc")),
                    sel("initWithURL:"),
                    url,
                );
                objc_msgSend(request, sel("setHTTPMethod:"), ns_string(&spec.method));
                for (name, values) in &effective_headers_list {
                    if name.eq_ignore_ascii_case("host")
                        || name.eq_ignore_ascii_case("content-length")
                    {
                        continue;
                    }
                    for value in values {
                        objc_msgSend(
                            request,
                            sel("addValue:forHTTPHeaderField:"),
                            ns_string(value),
                            ns_string(name),
                        );
                    }
                }
                if let Some(userinfo) = &spec.url.userinfo {
                    objc_msgSend(
                        request,
                        sel("addValue:forHTTPHeaderField:"),
                        ns_string(&format!(
                            "Basic {}",
                            common::base64_encode(userinfo.as_bytes())
                        )),
                        ns_string("Authorization"),
                    );
                }
                if let Some(body) = &spec.body {
                    let data = objc_msgSend(
                        class("NSData") as Id,
                        sel("dataWithBytes:length:"),
                        body.as_ptr(),
                        body.len(),
                    );
                    objc_msgSend(request, sel("setHTTPBody:"), data);
                }
                let task = objc_msgSend(session, sel("dataTaskWithRequest:"), request);
                task_states().lock().unwrap().insert(
                    task as usize,
                    TaskState {
                        body: Vec::new(),
                        insecure,
                        done: None,
                        notify: Some(notify_tx),
                    },
                );
                objc_msgSend(task, sel("resume"));
                task as usize
            };
            let _ = notify_rx.await;
            bridge.abort();
            let state = task_states().lock().unwrap().remove(&task_id);
            let Some(state) = state else {
                return Err(msg("apple http: task state lost"));
            };
            let (status, headers) = state
                .done
                .unwrap_or_else(|| Err("apple http: no result".into()))
                .map_err(msg)?;
            let header = |name: &str| {
                headers
                    .iter()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.clone())
            };
            let mut response = HttpResponse {
                status,
                reason: String::new(),
                etag: header("etag").unwrap_or_default(),
                location: header("location"),
                subscription: None,
                body: state.body,
                headers: headers.clone(),
                // URLSession already decompresses; do not let
                // finish_response decode again.
                content_encoding: String::new(),
            };
            finish_response(&mut response, client_accept_encoding)?;
            Ok(response)
        }
    }
}
