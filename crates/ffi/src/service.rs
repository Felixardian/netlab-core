// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceInner {
    pub(crate) fn ensure_engine(&mut self) -> Result<Arc<Engine>, String> {
        if let Some(engine) = &self.engine {
            return Ok(engine.clone());
        }
        let options = option::parse(&self.config).map_err(|e| e.to_string())?;
        let engine = Engine::new(options);
        // libbox host: a platform interface is present, so
        // clash API /restart stays unmounted (clashapi
        // server.go PlatformInterface check).
        engine.set_platform_host(true);
        self.install_hooks(&engine);
        self.install_local_dns(&engine);
        engine.set_host_environment(self.host_environment.clone());
        self.engine = Some(engine.clone());
        Ok(engine)
    }

    pub(crate) fn install_hooks(&self, engine: &Arc<Engine>) {
        let callbacks = self.callbacks;
        // Hub-created services push these as events to
        // subscribed sessions; the platform callbacks' on_*
        // fields are then ignored. Shim-created services
        // (no event sink) keep the C callbacks.
        if let Some(sink) = &self.event_sink {
            let log_sink = sink.clone();
            engine
                .logger()
                .set_host_sink(Some(Arc::new(move |level, message| {
                    log_sink("log", json!({"level": level as i32, "message": message}));
                })));
            let mode_sink = sink.clone();
            engine.set_clash_mode_hook(Some(Arc::new(move |mode| {
                mode_sink("clash_mode", json!({"mode": mode}));
            })));
            let select_sink = sink.clone();
            engine.set_select_hook(Some(Arc::new(move |group, member| {
                select_sink("select", json!({"group": group, "member": member}));
            })));
        } else {
            if let Some(on_log) = callbacks.on_log {
                let user_data = callbacks.user_data as usize;
                engine
                    .logger()
                    .set_host_sink(Some(Arc::new(move |level, message| {
                        if let Ok(cmessage) = CString::new(message.replace('\0', " ")) {
                            // SAFETY: host contract (user_data outlives service).
                            unsafe {
                                on_log(user_data as *mut c_void, level as i32, cmessage.as_ptr())
                            };
                        }
                    })));
            }
            if let Some(on_clash_mode) = callbacks.on_clash_mode {
                let user_data = callbacks.user_data as usize;
                engine.set_clash_mode_hook(Some(Arc::new(move |mode| {
                    if let Ok(cmode) = CString::new(mode) {
                        // SAFETY: host contract.
                        unsafe { on_clash_mode(user_data as *mut c_void, cmode.as_ptr()) };
                    }
                })));
            }
            if let Some(on_select) = callbacks.on_select {
                let user_data = callbacks.user_data as usize;
                engine.set_select_hook(Some(Arc::new(move |group, member| {
                    if let (Ok(cgroup), Ok(cmember)) = (CString::new(group), CString::new(member)) {
                        // SAFETY: host contract.
                        unsafe {
                            on_select(user_data as *mut c_void, cgroup.as_ptr(), cmember.as_ptr())
                        };
                    }
                })));
            }
        }
        if let Some(find_owner) = callbacks.find_connection_owner {
            let user_data = callbacks.user_data as usize;
            engine.set_owner_finder(Some(Arc::new(
                move |ip_protocol, source, source_port, destination, destination_port| {
                    let source_c = CString::new(source).ok()?;
                    let destination_c = CString::new(destination).ok()?;
                    let text = call_buffer_callback(user_data as *mut c_void, |user, buf, cap| {
                        // SAFETY: host callback contract.
                        unsafe {
                            find_owner(
                                user,
                                ip_protocol,
                                source_c.as_ptr(),
                                source_port,
                                destination_c.as_ptr(),
                                destination_port,
                                buf,
                                cap,
                            )
                        }
                    })
                    .ok()??;
                    let value: Value = serde_json::from_str(&text).ok()?;
                    Some(ConnectionOwner {
                        user_id: value["user_id"].as_i64().unwrap_or(-1) as i32,
                        user_name: value["user_name"].as_str().unwrap_or_default().to_string(),
                        process_path: value["process_path"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string(),
                        package_names: value["package_names"]
                            .as_array()
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(|item| item.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                },
            )));
        }
    }

    pub(crate) fn install_local_dns(&self, engine: &Arc<Engine>) {
        let callbacks = self.callbacks;
        engine.set_require_local_dns_transport(cfg!(target_os = "android"));
        let Some(raw_fn) = callbacks.local_dns_raw else {
            engine.set_local_dns_transport(None);
            return;
        };
        // SAFETY: host callback contract.
        let raw_code = unsafe { raw_fn(callbacks.user_data) };
        if raw_code < 0 {
            engine.set_local_dns_transport(None);
            return;
        }
        let user_data = callbacks.user_data as usize;
        let exchange = callbacks.local_dns_exchange.map(|exchange_fn| {
            Arc::new(move |query: &[u8]| -> Result<Vec<u8>, String> {
                let mut cap = 4096usize;
                for _ in 0..2 {
                    let mut buf = vec![0u8; cap];
                    let mut out_len = 0usize;
                    // SAFETY: host callback contract; buffers live
                    // for the call.
                    let code = unsafe {
                        exchange_fn(
                            user_data as *mut c_void,
                            query.as_ptr(),
                            query.len(),
                            buf.as_mut_ptr(),
                            buf.len(),
                            &mut out_len,
                        )
                    };
                    match code {
                        0 => {
                            if out_len > buf.len() {
                                return Err(
                                    "LocalDNSTransport exchange returned oversized length".into()
                                );
                            }
                            buf.truncate(out_len);
                            return Ok(buf);
                        }
                        2 if out_len > cap && out_len <= 65535 => cap = out_len,
                        _ => {
                            return Err(format!("LocalDNSTransport exchange failed (code {code})"))
                        }
                    }
                }
                Err("LocalDNSTransport exchange buffer size keeps growing".into())
            }) as common::LocalDnsExchangeFn
        });
        let lookup = callbacks.local_dns_lookup.map(|lookup_fn| {
            Arc::new(
                move |network: &str, domain: &str| -> Result<Vec<std::net::IpAddr>, String> {
                    let network_c =
                        CString::new(network).map_err(|_| "invalid network".to_string())?;
                    let domain_c =
                        CString::new(domain).map_err(|_| "invalid domain".to_string())?;
                    let text = call_buffer_callback(user_data as *mut c_void, |user, buf, cap| {
                        // SAFETY: host callback contract.
                        unsafe { lookup_fn(user, network_c.as_ptr(), domain_c.as_ptr(), buf, cap) }
                    })?
                    .unwrap_or_default();
                    let mut addrs = Vec::new();
                    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                        addrs.push(line.parse::<std::net::IpAddr>().map_err(|_| {
                            format!("LocalDNSTransport lookup returned invalid address: {line}")
                        })?);
                    }
                    Ok(addrs)
                },
            ) as common::LocalDnsLookupFn
        });
        engine.set_local_dns_transport(Some(common::LocalDnsTransport {
            raw: raw_code != 0,
            exchange,
            lookup,
        }));
    }

    /// Install this service's protector, remembering the exact
    /// Arc for ownership-aware clearing. With no callback the
    /// slot is left alone: another live service's protector must
    /// not be cleared by this service starting without one.
    pub(crate) fn install_protector(&mut self) {
        self.clear_own_protector();
        if let Some(protect) = self.callbacks.protect_socket {
            let user_data = self.callbacks.user_data as usize;
            let protector: ::platform::SocketProtector = Arc::new(move |fd, destination| {
                let destination = destination
                    .map(|ip| std::ffi::CString::new(ip.to_string()).unwrap_or_default());
                let destination_ptr = destination
                    .as_ref()
                    .map_or(std::ptr::null(), |text| text.as_ptr());
                // SAFETY: host callback contract; the CString
                // lives for the call.
                let code = unsafe { protect(user_data as *mut c_void, fd, destination_ptr) };
                if code == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("host protect_socket failed for fd {fd} (code {code})"),
                    ))
                }
            });
            ::platform::set_socket_protector(Some(protector.clone()));
            self.installed_protector = Some(protector);
        }
    }

    pub(crate) fn clear_own_protector(&mut self) {
        if let Some(protector) = self.installed_protector.take() {
            ::platform::clear_socket_protector_if(&protector);
        }
    }

    pub(crate) fn start(&mut self) -> Result<(), String> {
        // Reopen the operation gate a previous stop closed;
        // with_running_engine still refuses until started_at
        // is set at the end of a successful start.
        self.running_ops.reopen();
        if self.started_at.is_some() {
            return Err("startup stage pre-start: service is already started".to_string());
        }
        // libbox SetupOptions.WorkingPath (filemanager.BasePath):
        // relative cache paths (./source/*.json provider/rule-set
        // caches, cache.db) resolve under it. Android process cwd
        // is "/", so without this every relative cache save fails.
        if let Some(directory) = &self.working_directory {
            std::fs::create_dir_all(directory)
                .map_err(|e| format!("startup stage working-directory: create failed: {e}"))?;
            std::env::set_current_dir(directory)
                .map_err(|e| format!("startup stage working-directory: set failed: {e}"))?;
        }
        let engine = self
            .ensure_engine()
            .map_err(|e| format!("startup stage engine-create: {e}"))?;
        engine.logger().log_tagged(
            common::LogLevel::Info, "ffi",
            format!(
                "startup pre-start ok config_bytes={} working_directory={} protect_callback={} open_tun_callback={}",
                self.config.len(),
                self.working_directory.is_some(),
                self.callbacks.protect_socket.is_some(),
                self.callbacks.open_tun.is_some()
            ),
        );
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .thread_name("singbox-ffi")
            .build()
            .map_err(|e| format!("startup stage runtime: create failed: {e}"))?;
        self.install_protector();
        // R5: a host that reports VPN lifecycle gets Starting
        // for the start window, preserving its routes-capture
        // knowledge (first start: routes absent, provider
        // downloads dial direct; reload over a live TUN:
        // routes capture, protect required). The host flips
        // to Running inside open_tun after establish. Hosts
        // that never report (Unmanaged) are untouched.
        let vpn_state = ::platform::vpn_lifecycle();
        if vpn_state.lifecycle != ::platform::VpnLifecycle::Unmanaged {
            ::platform::set_vpn_lifecycle(::platform::VpnProtectState {
                lifecycle: ::platform::VpnLifecycle::Starting,
                routes_withdrawn: vpn_state.routes_withdrawn,
            });
        }
        engine.logger().log_tagged(
            common::LogLevel::Info,
            "ffi",
            if self.installed_protector.is_some() {
                "platform: socket protector registered (host protect_socket)"
            } else {
                "platform: no socket protector registered (host gave no protect_socket callback)"
            },
        );
        self.refresh_platform_state_locked(&engine);
        let platform: Arc<dyn adapter::TunPlatform> = Arc::new(CallbackTunPlatform {
            callbacks: self.callbacks,
            #[cfg(unix)]
            adopted_tun_fds: self.adopted_tun_fds.clone(),
        });
        let start_stage = std::time::Instant::now();
        let result = runtime.block_on(engine.start_with_platform(Some(platform)));
        engine.logger().log_tagged(
            common::LogLevel::Info,
            "ffi",
            format!(
                "ffi start total: {}ms ({})",
                start_stage.elapsed().as_millis(),
                if result.is_ok() { "ok" } else { "failed" }
            ),
        );
        match result {
            Ok((addrs, tun_handles)) => {
                self.listen_addrs = addrs;
                self.tun_handles = tun_handles;
                self.runtime = Some(runtime);
                self.started_at = Some(unix_now());
                Ok(())
            }
            Err(error) => {
                // R5: failed start fails closed. Routes are
                // only as withdrawn as the host last confirmed
                // (a TUN established before the failure keeps
                // capturing until the host closes it and
                // reports Stopped + withdrawn).
                let vpn_state = ::platform::vpn_lifecycle();
                if vpn_state.lifecycle != ::platform::VpnLifecycle::Unmanaged {
                    ::platform::set_vpn_lifecycle(::platform::VpnProtectState {
                        lifecycle: ::platform::VpnLifecycle::Stopped,
                        routes_withdrawn: vpn_state.routes_withdrawn
                            && vpn_state.lifecycle != ::platform::VpnLifecycle::Running,
                    });
                }
                self.clear_own_protector();
                ::platform::set_auto_detect_interface(false);
                ::platform::set_bind_interface(None);
                ::platform::set_default_mark(0);
                // A start that failed after binding clash_api/TUN
                // (e.g. a later inbound failed) must release the
                // controller port before returning, or the next
                // start attempt fails Address already in use
                // against this half-started instance.
                let held: Vec<std::net::SocketAddr> = engine.clash_api_addr().into_iter().collect();
                engine.close_ntp();
                runtime.block_on(async {
                    // Join provider loops, then cancel + drain
                    // every registered task before the runtime
                    // goes away.
                    engine.close_providers_joined(Duration::from_secs(2)).await;
                    engine.close_tasks();
                    engine.wait_tasks(Duration::from_secs(2)).await;
                });
                runtime.shutdown_timeout(Duration::from_secs(3));
                wait_listen_ports_free(&held, Duration::from_secs(2));
                // A failed start leaves a half-started engine;
                // drop it so the next start is clean (libbox
                // StartOrReloadService builds a new instance).
                self.engine = None;
                Err(error.to_string())
            }
        }
    }

    pub(crate) fn stop(&mut self) {
        // E6: close the with_running_engine gate and wait for
        // in-flight operations (urltest, refresh, DNS query,
        // probes — they run with the service lock dropped)
        // before tearing the runtime/engine down under them.
        // Bounded: a wedged operation must not hang stop
        // forever; a timeout is logged here and surfaced to
        // the caller by the E7 stop report.
        if !self.running_ops.close_and_wait(Duration::from_secs(30)) {
            eprintln!(
                "sing-box ffi: stop timed out waiting for {} running-engine operation(s) to drain",
                self.running_ops.in_flight()
            );
        }
        // R5: refuse new dials from the moment stop begins
        // (host-managed lifecycle only). The host confirms
        // routes withdrawn after closing the TUN fd and
        // reports Stopped + withdrawn; until then the gate
        // stays closed.
        let vpn_state = ::platform::vpn_lifecycle();
        if vpn_state.lifecycle != ::platform::VpnLifecycle::Unmanaged {
            ::platform::set_vpn_lifecycle(::platform::VpnProtectState {
                lifecycle: ::platform::VpnLifecycle::Stopping,
                routes_withdrawn: vpn_state.routes_withdrawn,
            });
        }
        // Bounded stop: tun shutdown + runtime drain share a
        // hard budget so the host UI thread calling stop never
        // waits on stuck connections/downloads/tasks.
        let stop_stage = std::time::Instant::now();
        // Listener addresses this instance held (clash_api 9090 +
        // inbound listeners). Runtime shutdown only signals the
        // workers; their tasks (and sockets) are dropped
        // asynchronously, so a reload/restart binding the same
        // ports immediately after stop returned raced its own
        // previous instance and failed Address already in use.
        let mut held_addrs: Vec<std::net::SocketAddr> =
            self.listen_addrs.values().copied().collect();
        if let Some(addr) = self
            .engine
            .as_ref()
            .and_then(|engine| engine.clash_api_addr())
        {
            held_addrs.push(addr);
        }
        // Cancel provider fetches/loops first: a stalled
        // subscription fetch must not hold stop (or write its
        // cache over the next instance's) while the runtime
        // drains.
        if let Some(engine) = &self.engine {
            engine.close_ntp();
        }
        if let Some(runtime) = self.runtime.take() {
            // Close entrances/services first, join provider
            // loops, then cancel the task generation and wait
            // bounded for it to drain; runtime shutdown last.
            if let Some(engine) = &self.engine {
                let engine = engine.clone();
                runtime.block_on(async move {
                    engine.close_providers_joined(Duration::from_secs(2)).await;
                });
            }
            // Graceful endpoint teardown (IKEv2 Delete on
            // the current SA) before the runtime drains, so
            // the peer drops the SA now instead of at DPD
            // timeout. Bounded like the tun shutdown below.
            if let Some(engine) = &self.engine {
                let engine = engine.clone();
                runtime.block_on(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(3), engine.close_endpoints())
                        .await;
                });
            }
            let handles: Vec<_> = self.tun_handles.drain().map(|(_, handle)| handle).collect();
            if !handles.is_empty() {
                runtime.block_on(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(2), async move {
                        for handle in handles {
                            handle.shutdown().await;
                        }
                    })
                    .await;
                });
            }
            if let Some(engine) = &self.engine {
                let engine = engine.clone();
                runtime.block_on(async move {
                    engine.close_tasks();
                    engine.wait_tasks(Duration::from_secs(2)).await;
                });
            }
            runtime.shutdown_timeout(Duration::from_secs(2));
            wait_listen_ports_free(&held_addrs, Duration::from_secs(2));
        } else {
            self.tun_handles.clear();
        }
        self.clear_own_protector();
        // R5: kernel stop alone does not prove the host TUN
        // routes are gone, so Stopped keeps routes_withdrawn
        // only when the host had already confirmed absence
        // (proxy/no-TUN). Otherwise direct stays blocked
        // until the host reports Stopped + withdrawn after
        // closing the TUN fd. Reload re-enters start() right
        // after, which moves Stopped -> Starting preserving
        // this flag (capture-active reload requires protect).
        let vpn_state = ::platform::vpn_lifecycle();
        if vpn_state.lifecycle != ::platform::VpnLifecycle::Unmanaged {
            ::platform::set_vpn_lifecycle(::platform::VpnProtectState {
                lifecycle: ::platform::VpnLifecycle::Stopped,
                routes_withdrawn: vpn_state.routes_withdrawn,
            });
        }
        ::platform::set_auto_detect_interface(false);
        ::platform::set_bind_interface(None);
        ::platform::set_default_mark(0);
        ::platform::set_default_interface(::platform::DefaultInterface::default());
        self.listen_addrs.clear();
        self.started_at = None;
        if let Some(engine) = &self.engine {
            engine.logger().log_tagged(
                common::LogLevel::Info,
                "ffi",
                format!("ffi stop total: {}ms", stop_stage.elapsed().as_millis()),
            );
        }
        // CloseService destroys the instance; selections persist
        // only through cache_file (upstream behavior).
        self.engine = None;
    }

    /// Pull wifi state + interface list from the host into the
    /// engine host environment (libbox ReadWIFIState /
    /// GetInterfaces; upstream monitors push instead — the host
    /// calls sbffi_refresh_platform_state on network change, or
    /// sbffi_update_default_interface for the monitor event).
    pub(crate) fn refresh_platform_state_locked(&mut self, engine: &Arc<Engine>) {
        let mut env = self.host_environment.clone();
        if let Some(read_wifi) = self.callbacks.read_wifi_state {
            let mut ssid = vec![0u8; 256];
            let mut bssid = vec![0u8; 256];
            // SAFETY: host callback contract.
            let code = unsafe {
                read_wifi(
                    self.callbacks.user_data,
                    ssid.as_mut_ptr() as *mut c_char,
                    ssid.len() as i32,
                    bssid.as_mut_ptr() as *mut c_char,
                    bssid.len() as i32,
                )
            };
            if code == 0 {
                let read = |buf: &[u8]| {
                    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
                    String::from_utf8_lossy(&buf[..end]).to_string()
                };
                let ssid = read(&ssid);
                let bssid = read(&bssid);
                env.wifi_ssid = if ssid.is_empty() { None } else { Some(ssid) };
                env.wifi_bssid = if bssid.is_empty() { None } else { Some(bssid) };
            }
        }
        if let Some(get_interfaces) = self.callbacks.get_interfaces {
            if let Ok(Some(text)) =
                call_buffer_callback(self.callbacks.user_data, |user, buf, cap| {
                    // SAFETY: host callback contract.
                    unsafe { get_interfaces(user, buf, cap) }
                })
            {
                if let Ok(Value::Array(interfaces)) = serde_json::from_str::<Value>(&text) {
                    let mut addresses = Vec::new();
                    for interface in &interfaces {
                        if let Some(items) = interface["addresses"].as_array() {
                            for item in items {
                                if let Some(text) = item.as_str() {
                                    let ip_text = text.split('/').next().unwrap_or(text);
                                    if let Ok(ip) = ip_text.parse() {
                                        addresses.push(ip);
                                    }
                                }
                            }
                        }
                    }
                    if !addresses.is_empty() {
                        env.interface_addresses = addresses;
                    }
                    let host_interfaces: Vec<::platform::HostInterface> = interfaces
                        .iter()
                        .filter_map(|interface| {
                            let name = interface["name"].as_str()?.to_string();
                            let interface_type = match &interface["type"] {
                                Value::String(text) => text.clone(),
                                Value::Number(n) => match n.as_i64() {
                                    Some(0) => "wifi".into(),
                                    Some(1) => "cellular".into(),
                                    Some(2) => "ethernet".into(),
                                    _ => "other".into(),
                                },
                                _ => "other".into(),
                            };
                            Some(::platform::HostInterface {
                                name,
                                interface_type,
                            })
                        })
                        .collect();
                    if !host_interfaces.is_empty() {
                        ::platform::set_host_interfaces(host_interfaces);
                    }
                }
            }
        }
        let wifi_changed = self.host_environment.wifi_ssid != env.wifi_ssid
            || self.host_environment.wifi_bssid != env.wifi_bssid;
        self.host_environment = env.clone();
        engine.set_host_environment(env);
        if wifi_changed {
            // Network change: route ResetNetwork.
            engine.reset_network();
        }
    }
}

pub(crate) fn service_ref<'a>(service: *mut SbService) -> Result<&'a SbService, String> {
    if service.is_null() {
        return Err("null service handle".to_string());
    }
    // SAFETY: handle from sbffi_service_create, not yet destroyed.
    Ok(unsafe { &*service })
}

pub(crate) fn with_service(
    service: *mut SbService,
    err_out: *mut *mut c_char,
    body: impl FnOnce(&mut ServiceInner) -> Result<Option<String>, String>,
    out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let service = match service_ref(service) {
            Ok(service) => service,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let mut inner = service.inner.lock().unwrap_or_else(|e| e.into_inner());
        match body(&mut inner) {
            Ok(Some(text)) => {
                write_out(out, &text);
                SBFFI_OK
            }
            Ok(None) => SBFFI_OK,
            Err(message) => fail(err_out, SBFFI_ERROR, message),
        }
    })
}
