// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// The service that currently owns process-global
/// platform state, by ServiceInner address (stable while
/// boxed). One running service per process is the
/// supported shape; a new start claims ownership, and
/// only the owner clears globals on stop/failure (E19).
static ACTIVE_SERVICE: Mutex<Option<usize>> = Mutex::new(None);

impl ServiceInner {
    fn claim_globals(&mut self) {
        *ACTIVE_SERVICE.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(self as *const Self as usize);
        self.globals_claimed = true;
    }

    fn owns_globals(&self) -> bool {
        self.globals_claimed
            && *ACTIVE_SERVICE.lock().unwrap_or_else(|e| e.into_inner())
                == Some(self as *const Self as usize)
    }

    /// Release the claim; returns whether this service was
    /// the owner (and so may clear the globals).
    fn release_globals(&mut self) -> bool {
        let owned = self.owns_globals();
        if owned {
            *ACTIVE_SERVICE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        self.globals_claimed = false;
        owned
    }

    fn restore_cwd(&mut self) {
        if let Some(previous) = self.previous_cwd.take() {
            // Only move back if the process is still in
            // this service's working directory; the host or
            // another service may have moved it since.
            let still_ours = match (&self.working_directory, std::env::current_dir()) {
                (Some(directory), Ok(current)) => {
                    let directory = std::path::Path::new(directory);
                    current == directory
                        || std::fs::canonicalize(&current).ok()
                            == std::fs::canonicalize(directory).ok()
                }
                _ => false,
            };
            if still_ours {
                let _ = std::env::set_current_dir(previous);
            }
        }
    }

    /// Engine for snapshots and pre-start selection. A
    /// preview engine is built on first use so groups/
    /// outbounds/status work while stopped, but it must
    /// not probe the host (local_dns_raw) or otherwise act
    /// like a started service (E18): local-DNS installation
    /// is deferred to start, which rebuilds the engine.
    pub(crate) fn ensure_engine(&mut self) -> Result<Arc<Engine>, String> {
        if let Some(engine) = &self.engine {
            return Ok(engine.clone());
        }
        self.build_engine(true)
    }

    /// Engine for start: a preview engine is dropped and
    /// rebuilt (carrying clash mode and selector choices
    /// over), so the running generation gets fresh hooks,
    /// a fresh host gate, and the local-DNS probe exactly
    /// once at start.
    pub(crate) fn ensure_engine_for_start(&mut self) -> Result<Arc<Engine>, String> {
        if self.engine_preview {
            if let Some(preview) = self.engine.take() {
                let mode = preview.clash_mode();
                let selections: Vec<(String, String)> = preview
                    .groups_info()
                    .into_iter()
                    .filter_map(|group| group.selected.map(|member| (group.tag, member)))
                    .collect();
                if let Some(gate) = &self.host_gate {
                    gate.close();
                }
                drop(preview);
                let engine = self.build_engine(false)?;
                if engine.clash_mode() != mode {
                    engine.set_clash_mode(&mode);
                }
                for (group, member) in selections {
                    let _ = engine.select(&group, &member);
                }
                return Ok(engine);
            }
        }
        if let Some(engine) = &self.engine {
            return Ok(engine.clone());
        }
        self.build_engine(false)
    }

    fn build_engine(&mut self, preview: bool) -> Result<Arc<Engine>, String> {
        let options = option::parse(&self.config).map_err(|e| e.to_string())?;
        let engine = Engine::new(options);
        // libbox host: a platform interface is present, so
        // clash API /restart stays unmounted (clashapi
        // server.go PlatformInterface check).
        engine.set_platform_host(true);
        // The hub log surface (events.log / service.logs /
        // clearLogs) reads the observable ring; without a
        // clash_api controller it would stay empty (E23).
        engine.logger().set_observable(true);
        // Fresh host-callback gate for this engine
        // generation (E7); stop closes it after teardown.
        let gate = HostGate::new();
        self.host_gate = Some(gate.clone());
        self.install_hooks(&engine, &gate);
        if !preview {
            self.install_local_dns(&engine, &gate);
        }
        engine.set_host_environment(self.host_environment.clone());
        self.engine = Some(engine.clone());
        self.engine_preview = preview;
        Ok(engine)
    }

    pub(crate) fn install_hooks(&self, engine: &Arc<Engine>, gate: &Arc<HostGate>) {
        let callbacks = self.callbacks;
        // Hub-created services push these as events to
        // subscribed sessions; the platform callbacks' on_*
        // fields are then ignored. Shim-created services
        // (no event sink) keep the C callbacks.
        if let Some(sink) = &self.event_sink {
            let log_sink = sink.clone();
            let log_gate = gate.clone();
            engine
                .logger()
                .set_host_sink(Some(Arc::new(move |level, message| {
                    if log_gate.is_alive() {
                        log_sink("log", json!({"level": level as i32, "message": message}));
                    }
                })));
            let mode_sink = sink.clone();
            let mode_gate = gate.clone();
            engine.set_clash_mode_hook(Some(Arc::new(move |mode| {
                if mode_gate.is_alive() {
                    mode_sink("clash_mode", json!({"mode": mode}));
                }
            })));
            let select_sink = sink.clone();
            let select_gate = gate.clone();
            engine.set_select_hook(Some(Arc::new(move |group, member| {
                if select_gate.is_alive() {
                    select_sink("select", json!({"group": group, "member": member}));
                }
            })));
        } else {
            if let Some(on_log) = callbacks.on_log {
                let user_data = callbacks.user_data as usize;
                let log_gate = gate.clone();
                engine
                    .logger()
                    .set_host_sink(Some(Arc::new(move |level, message| {
                        if !log_gate.is_alive() {
                            return;
                        }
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
                let mode_gate = gate.clone();
                engine.set_clash_mode_hook(Some(Arc::new(move |mode| {
                    if !mode_gate.is_alive() {
                        return;
                    }
                    if let Ok(cmode) = CString::new(mode) {
                        // SAFETY: host contract.
                        unsafe { on_clash_mode(user_data as *mut c_void, cmode.as_ptr()) };
                    }
                })));
            }
            if let Some(on_select) = callbacks.on_select {
                let user_data = callbacks.user_data as usize;
                let select_gate = gate.clone();
                engine.set_select_hook(Some(Arc::new(move |group, member| {
                    if !select_gate.is_alive() {
                        return;
                    }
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
            let owner_gate = gate.clone();
            engine.set_owner_finder(Some(Arc::new(
                move |ip_protocol, source, source_port, destination, destination_port| {
                    if !owner_gate.is_alive() {
                        return None;
                    }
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

    pub(crate) fn install_local_dns(&self, engine: &Arc<Engine>, gate: &Arc<HostGate>) {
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
        let exchange_gate = gate.clone();
        let exchange = callbacks.local_dns_exchange.map(|exchange_fn| {
            Arc::new(move |query: &[u8]| -> Result<Vec<u8>, String> {
                // spawn_blocking callers cannot be cancelled;
                // after stop this must not reach the host (E7).
                if !exchange_gate.is_alive() {
                    return Err("service stopped; host local DNS not called".into());
                }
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
        let lookup_gate = gate.clone();
        let lookup = callbacks.local_dns_lookup.map(|lookup_fn| {
            Arc::new(
                move |network: &str, domain: &str| -> Result<Vec<std::net::IpAddr>, String> {
                    if !lookup_gate.is_alive() {
                        return Err("service stopped; host local DNS not called".into());
                    }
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
            // A residual dial may hold this protector Arc past
            // stop (the slot is cleared, clones are not): the
            // gate keeps it from calling the host (E7) and
            // fails closed like a protect failure.
            let gate = self.host_gate.clone();
            let protector: ::platform::SocketProtector = Arc::new(move |fd, destination| {
                if let Some(gate) = &gate {
                    if !gate.is_alive() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("service stopped; host protect_socket not called for fd {fd}"),
                        ));
                    }
                }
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
        // Already-started is checked before reopening the
        // operation gate or claiming globals (E20): a
        // redundant start must not reopen a gate stop
        // closed, nor steal ownership from the running
        // generation.
        if self.started_at.is_some() {
            return Err("startup stage pre-start: service is already started".to_string());
        }
        self.claim_globals();
        // Reopen the operation gate a previous stop closed;
        // with_running_engine still refuses until started_at
        // is set at the end of a successful start.
        self.running_ops.reopen();
        let result = self.start_attempt();
        if result.is_err() {
            self.rollback_failed_start();
        }
        result
    }

    /// Uniform rollback for every start failure stage
    /// (E20): working-directory, engine-create, runtime
    /// and engine-start failures all leave the same
    /// stopped state — gate closed, no engine/runtime/
    /// listen state, protector and owned globals cleared,
    /// host gate closed, cwd restored — so a retry starts
    /// from a clean slate. Idempotent over the engine-
    /// start teardown, which already did most of this.
    fn rollback_failed_start(&mut self) {
        self.running_ops.close();
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(2));
        }
        self.clear_own_protector();
        if self.owns_globals() {
            let vpn_state = ::platform::vpn_lifecycle();
            if vpn_state.lifecycle != ::platform::VpnLifecycle::Unmanaged {
                ::platform::set_vpn_lifecycle(::platform::VpnProtectState {
                    lifecycle: ::platform::VpnLifecycle::Stopped,
                    routes_withdrawn: vpn_state.routes_withdrawn
                        && vpn_state.lifecycle != ::platform::VpnLifecycle::Running,
                });
            }
            ::platform::set_auto_detect_interface(false);
            ::platform::set_bind_interface(None);
            ::platform::set_default_mark(0);
            ::platform::set_default_interface(::platform::DefaultInterface::default());
        }
        self.listen_addrs.clear();
        self.tun_handles.clear();
        self.started_at = None;
        self.engine = None;
        self.engine_preview = false;
        if let Some(gate) = &self.host_gate {
            gate.close();
        }
        self.release_globals();
        self.restore_cwd();
    }

    fn start_attempt(&mut self) -> Result<(), String> {
        // libbox SetupOptions.WorkingPath (filemanager.BasePath):
        // relative cache paths (./source/*.json provider/rule-set
        // caches, cache.db) resolve under it. Android process cwd
        // is "/", so without this every relative cache save fails.
        if let Some(directory) = &self.working_directory {
            std::fs::create_dir_all(directory)
                .map_err(|e| format!("startup stage working-directory: create failed: {e}"))?;
            if self.previous_cwd.is_none() {
                self.previous_cwd = std::env::current_dir().ok();
            }
            std::env::set_current_dir(directory)
                .map_err(|e| format!("startup stage working-directory: set failed: {e}"))?;
        }
        let engine = self
            .ensure_engine_for_start()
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
            host_gate: self.host_gate.clone(),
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
                let owned_globals = self.owns_globals();
                let vpn_state = ::platform::vpn_lifecycle();
                if owned_globals && vpn_state.lifecycle != ::platform::VpnLifecycle::Unmanaged {
                    ::platform::set_vpn_lifecycle(::platform::VpnProtectState {
                        lifecycle: ::platform::VpnLifecycle::Stopped,
                        routes_withdrawn: vpn_state.routes_withdrawn
                            && vpn_state.lifecycle != ::platform::VpnLifecycle::Running,
                    });
                }
                self.clear_own_protector();
                if owned_globals {
                    ::platform::set_auto_detect_interface(false);
                    ::platform::set_bind_interface(None);
                    ::platform::set_default_mark(0);
                }
                // A start that failed after binding clash_api/TUN
                // (e.g. a later inbound failed) must release the
                // controller port before returning, or the next
                // start attempt fails Address already in use
                // against this half-started instance.
                let mut held: Vec<std::net::SocketAddr> =
                    engine.clash_api_addr().into_iter().collect();
                held.extend(engine.service_addrs());
                engine.close_ntp();
                // E7: bounded-wait timeouts are reported in
                // the start error, never silently ignored.
                let mut timeouts: Vec<String> = Vec::new();
                let (providers_joined, tasks_drained) = runtime.block_on(async {
                    // Join provider loops, then cancel + drain
                    // every registered task before the runtime
                    // goes away.
                    let providers_joined =
                        engine.close_providers_joined(Duration::from_secs(2)).await;
                    engine.close_tasks();
                    let tasks_drained = engine.wait_tasks(Duration::from_secs(2)).await;
                    (providers_joined, tasks_drained)
                });
                if !providers_joined {
                    timeouts.push("provider loops timed out joining (2s)".to_string());
                }
                if !tasks_drained {
                    timeouts.push(format!(
                        "engine tasks timed out draining (2s, {} still registered)",
                        engine.task_count()
                    ));
                }
                runtime.shutdown_timeout(Duration::from_secs(3));
                if !wait_listen_ports_free(&held, Duration::from_secs(2)) {
                    timeouts.push("listen ports timed out freeing (2s)".to_string());
                }
                // Residual work must not call the host after
                // this failed start returns (E7).
                if let Some(gate) = &self.host_gate {
                    gate.close();
                }
                // A failed start leaves a half-started engine;
                // drop it so the next start is clean (libbox
                // StartOrReloadService builds a new instance).
                self.engine = None;
                self.engine_preview = false;
                self.release_globals();
                self.restore_cwd();
                if timeouts.is_empty() {
                    Err(error.to_string())
                } else {
                    Err(format!(
                        "{error}; teardown incomplete: {}",
                        timeouts.join("; ")
                    ))
                }
            }
        }
    }

    /// Stop the service. Returns the bounded-wait stages
    /// that timed out (empty = clean teardown). A non-empty
    /// report means residual work may still exist; it is
    /// logged here, the host gate is closed so it cannot
    /// call into the host/session, and the caller surfaces
    /// it instead of silently ignoring the timeout (E7).
    pub(crate) fn stop(&mut self) -> Vec<String> {
        let mut timeouts: Vec<String> = Vec::new();
        // E6: close the with_running_engine gate and wait for
        // in-flight operations (urltest, refresh, DNS query,
        // probes — they run with the service lock dropped)
        // before tearing the runtime/engine down under them.
        // Bounded: a wedged operation must not hang stop
        // forever; a timeout is reported (E7).
        if !self.running_ops.close_and_wait(Duration::from_secs(30)) {
            timeouts.push(format!(
                "running-engine operations timed out draining (30s, {} still in flight)",
                self.running_ops.in_flight()
            ));
        }
        // R5: refuse new dials from the moment stop begins
        // (host-managed lifecycle only). The host confirms
        // routes withdrawn after closing the TUN fd and
        // reports Stopped + withdrawn; until then the gate
        // stays closed.
        // Only the service that claimed the globals may
        // move them (E19): stopping a never-started or
        // superseded service leaves the running service's
        // lifecycle/interface state untouched.
        let owned_globals = self.owns_globals();
        let vpn_state = ::platform::vpn_lifecycle();
        if owned_globals && vpn_state.lifecycle != ::platform::VpnLifecycle::Unmanaged {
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
        // B-S3: service listen ports too. The task drain
        // normally releases them before stop returns
        // (reproduced: immediate rebind succeeds), but they
        // were not in the explicit wait list, so a drain
        // timeout could return without ever checking them.
        if let Some(engine) = &self.engine {
            held_addrs.extend(engine.service_addrs());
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
                let joined = runtime.block_on(async move {
                    engine.close_providers_joined(Duration::from_secs(2)).await
                });
                if !joined {
                    timeouts.push("provider loops timed out joining (2s)".to_string());
                }
            }
            // Graceful endpoint teardown (IKEv2 Delete on
            // the current SA) before the runtime drains, so
            // the peer drops the SA now instead of at DPD
            // timeout. Bounded like the tun shutdown below.
            if let Some(engine) = &self.engine {
                let engine = engine.clone();
                let closed = runtime.block_on(async move {
                    tokio::time::timeout(Duration::from_secs(3), engine.close_endpoints())
                        .await
                        .is_ok()
                });
                if !closed {
                    timeouts.push("endpoint teardown timed out (3s)".to_string());
                }
            }
            let handles: Vec<_> = self.tun_handles.drain().map(|(_, handle)| handle).collect();
            if !handles.is_empty() {
                let shut = runtime.block_on(async move {
                    tokio::time::timeout(Duration::from_secs(2), async move {
                        for handle in handles {
                            handle.shutdown().await;
                        }
                    })
                    .await
                    .is_ok()
                });
                if !shut {
                    timeouts.push("tun shutdown timed out (2s)".to_string());
                }
            }
            if let Some(engine) = &self.engine {
                let engine = engine.clone();
                let drain_engine = engine.clone();
                let drained = runtime.block_on(async move {
                    drain_engine.close_tasks();
                    drain_engine.wait_tasks(Duration::from_secs(2)).await
                });
                if !drained {
                    timeouts.push(format!(
                        "engine tasks timed out draining (2s, {} still registered)",
                        engine.task_count()
                    ));
                }
            }
            // TaskTracker zero is not silence: spawn_blocking
            // and detached-thread work (local-DNS callbacks,
            // DNS optimistic refresh, xhttp packet-up, TUN
            // pumps, tailscale sidecar calls) is not
            // tracker-registered and may outlive this bounded
            // shutdown. The host gate closed below is what
            // keeps such residual work from calling host
            // callbacks / the event session / open_tun after
            // stop/destroy returns (E7 lifecycle review).
            runtime.shutdown_timeout(Duration::from_secs(2));
            if !wait_listen_ports_free(&held_addrs, Duration::from_secs(2)) {
                timeouts.push("listen ports timed out freeing (2s)".to_string());
            }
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
        if owned_globals && vpn_state.lifecycle != ::platform::VpnLifecycle::Unmanaged {
            ::platform::set_vpn_lifecycle(::platform::VpnProtectState {
                lifecycle: ::platform::VpnLifecycle::Stopped,
                routes_withdrawn: vpn_state.routes_withdrawn,
            });
        }
        if owned_globals {
            ::platform::set_auto_detect_interface(false);
            ::platform::set_bind_interface(None);
            ::platform::set_default_mark(0);
            ::platform::set_default_interface(::platform::DefaultInterface::default());
        }
        self.release_globals();
        self.restore_cwd();
        self.listen_addrs.clear();
        self.started_at = None;
        if let Some(engine) = &self.engine {
            engine.logger().log_tagged(
                common::LogLevel::Info,
                "ffi",
                format!("ffi stop total: {}ms", stop_stage.elapsed().as_millis()),
            );
            for timeout in &timeouts {
                engine.logger().log_tagged(
                    common::LogLevel::Warn,
                    "ffi",
                    format!("stop teardown incomplete: {timeout}"),
                );
            }
        }
        for timeout in &timeouts {
            eprintln!("sing-box ffi: stop teardown incomplete: {timeout}");
        }
        // CloseService destroys the instance; selections persist
        // only through cache_file (upstream behavior).
        self.engine = None;
        self.engine_preview = false;
        // From here residual work (tasks past the bounded
        // waits, spawn_blocking, detached threads) must not
        // call host callbacks, the event sink/session, the
        // protector, or open_tun: destroy may free user_data
        // as soon as stop returns (E7).
        if let Some(gate) = &self.host_gate {
            gate.close();
        }
        timeouts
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

/// Impl-layer error with its legacy code (E15 mapping:
/// SBFFI_INVALID for caller-argument failures — null/
/// unknown handle, unknown enum/mode, malformed fields;
/// SBFFI_ERROR for runtime/state failures and config
/// content errors). Plain strings convert to SBFFI_ERROR.
pub(crate) struct FfiError {
    pub(crate) code: i32,
    pub(crate) message: String,
}

impl FfiError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        FfiError {
            code: SBFFI_INVALID,
            message: message.into(),
        }
    }
}

impl From<String> for FfiError {
    fn from(message: String) -> Self {
        FfiError {
            code: SBFFI_ERROR,
            message,
        }
    }
}

pub(crate) fn with_service(
    service: *mut SbService,
    err_out: *mut *mut c_char,
    body: impl FnOnce(&mut ServiceInner) -> Result<Option<String>, FfiError>,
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
            Err(error) => fail(err_out, error.code, error.message),
        }
    })
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    unsafe extern "C" fn count_log(user_data: *mut c_void, _level: i32, _message: *const c_char) {
        // SAFETY: user_data is the AtomicUsize the test leaked
        // for the service lifetime and reclaims after destroy.
        unsafe { &*(user_data as *const AtomicUsize) }.fetch_add(1, Ordering::SeqCst);
    }

    fn started_service(callbacks: SbPlatformCallbacks) -> *mut SbService {
        let config = CString::new(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();
        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: config/callbacks/err valid for the call.
        let service = unsafe { impl_service_create(config.as_ptr(), &callbacks, &mut err) };
        assert!(!service.is_null(), "service create failed");
        // SAFETY: service from create, err valid.
        assert_eq!(unsafe { impl_service_start(service, &mut err) }, SBFFI_OK);
        service
    }

    /// E7: work that outlives stop/destroy (spawn_blocking,
    /// detached threads, tasks past the bounded waits) must
    /// not call host callbacks afterwards — the host may
    /// already have freed user_data.
    #[test]
    fn residual_work_cannot_call_host_after_stop() {
        let counter = Box::into_raw(Box::new(AtomicUsize::new(0)));
        let callbacks = SbPlatformCallbacks {
            user_data: counter as *mut c_void,
            on_log: Some(count_log),
            ..Default::default()
        };
        let service = started_service(callbacks);
        // SAFETY: service from create, not yet destroyed.
        let engine = unsafe { &*service }
            .inner
            .lock()
            .unwrap()
            .engine
            .clone()
            .expect("engine installed");
        engine
            .logger()
            .log_tagged(common::LogLevel::Info, "test", "before stop");
        // SAFETY: counter outlives the service (reclaimed below).
        let before = unsafe { &*counter }.load(Ordering::SeqCst);
        assert!(before > 0, "host log callback fires while running");

        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: service from create, err valid.
        assert_eq!(unsafe { impl_service_stop(service, &mut err) }, SBFFI_OK);
        // Snapshot after stop returns: its own teardown logs
        // legitimately reached the host during stop.
        // SAFETY: counter outlives the service (reclaimed below).
        let before = unsafe { &*counter }.load(Ordering::SeqCst);
        // Simulate a residual task/thread logging after stop
        // returned (and, in destroy, after the handle freed).
        engine
            .logger()
            .log_tagged(common::LogLevel::Info, "test", "after stop");
        // SAFETY: counter still owned by the test.
        let after = unsafe { &*counter }.load(Ordering::SeqCst);
        assert_eq!(after, before, "host callback fired after stop returned");

        // SAFETY: service destroyed once; then reclaim counter.
        unsafe { impl_service_destroy(service) };
        drop(unsafe { Box::from_raw(counter) });
    }

    unsafe extern "C" fn count_local_dns_raw(user_data: *mut c_void) -> i32 {
        // SAFETY: user_data is the AtomicUsize the test
        // leaked for the service lifetime.
        unsafe { &*(user_data as *const AtomicUsize) }.fetch_add(1, Ordering::SeqCst);
        -1
    }

    /// E18: a read-only snapshot on a stopped service
    /// built the engine and probed the host local-DNS
    /// callback; that side effect belongs to start.
    /// Pre-start selector choices carry over the rebuild.
    #[test]
    fn snapshot_preview_does_not_probe_host() {
        let counter = Box::into_raw(Box::new(AtomicUsize::new(0)));
        let callbacks = SbPlatformCallbacks {
            user_data: counter as *mut c_void,
            local_dns_raw: Some(count_local_dns_raw),
            ..Default::default()
        };
        let config = CString::new(
            r#"{"outbounds":[{"type":"direct","tag":"a"},{"type":"direct","tag":"b"},
                {"type":"selector","tag":"sel","outbounds":["a","b"],"default":"a"}]}"#,
        )
        .unwrap();
        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: config/callbacks/err valid for the call.
        let service = unsafe { impl_service_create(config.as_ptr(), &callbacks, &mut err) };
        assert!(!service.is_null(), "service create failed");
        // Snapshot + pre-start selection (preview engine).
        let mut out: *mut c_char = std::ptr::null_mut();
        // SAFETY: service from create, out/err valid.
        assert_eq!(
            unsafe { impl_status(service, &mut out, &mut err) },
            SBFFI_OK
        );
        // SAFETY: out string handed out by the impl.
        unsafe { impl_free_string(out) };
        let group = CString::new("sel").unwrap();
        let member = CString::new("b").unwrap();
        // SAFETY: service/strings/err valid for the call.
        assert_eq!(
            unsafe { impl_select_outbound(service, group.as_ptr(), member.as_ptr(), &mut err) },
            SBFFI_OK
        );
        // SAFETY: counter outlives the service.
        assert_eq!(
            unsafe { &*counter }.load(Ordering::SeqCst),
            0,
            "snapshot/selection probed the host local-DNS callback"
        );
        // SAFETY: service from create, err valid.
        assert_eq!(unsafe { impl_service_start(service, &mut err) }, SBFFI_OK);
        // SAFETY: counter outlives the service.
        assert!(
            unsafe { &*counter }.load(Ordering::SeqCst) >= 1,
            "start must install local DNS (probe the host)"
        );
        // Selection survived the preview rebuild.
        let mut out: *mut c_char = std::ptr::null_mut();
        // SAFETY: service from create, out/err valid.
        assert_eq!(
            unsafe { impl_groups(service, &mut out, &mut err) },
            SBFFI_OK
        );
        // SAFETY: out string handed out by the impl.
        let groups = unsafe { CStr::from_ptr(out) }.to_string_lossy().to_string();
        assert!(groups.contains("\"selected\":\"b\""), "groups: {groups}");
        // SAFETY: out from impl; service destroyed once.
        unsafe {
            impl_free_string(out);
            impl_service_destroy(service);
        }
        drop(unsafe { Box::from_raw(counter) });
    }

    /// E19: stopping a never-started service cleared the
    /// running service's process-global platform state.
    #[test]
    fn stopping_never_started_service_keeps_running_globals() {
        let config = CString::new(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();
        let callbacks = SbPlatformCallbacks::default();
        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: config/callbacks/err valid for the calls.
        let running = unsafe { impl_service_create(config.as_ptr(), &callbacks, &mut err) };
        assert!(!running.is_null());
        // SAFETY: running from create, err valid.
        assert_eq!(unsafe { impl_service_start(running, &mut err) }, SBFFI_OK);
        ::platform::set_vpn_lifecycle(::platform::VpnProtectState {
            lifecycle: ::platform::VpnLifecycle::Running,
            routes_withdrawn: false,
        });
        // SAFETY: config/callbacks/err valid for the call.
        let idle = unsafe { impl_service_create(config.as_ptr(), &callbacks, &mut err) };
        assert!(!idle.is_null());
        // SAFETY: idle from create; destroyed once (stop
        // runs inside destroy).
        unsafe { impl_service_destroy(idle) };
        assert_eq!(
            ::platform::vpn_lifecycle().lifecycle,
            ::platform::VpnLifecycle::Running,
            "destroying a never-started service moved the running service's lifecycle"
        );
        // SAFETY: running destroyed once.
        unsafe { impl_service_destroy(running) };
        assert_eq!(
            ::platform::vpn_lifecycle().lifecycle,
            ::platform::VpnLifecycle::Stopped,
            "the owning service's stop must clear the lifecycle"
        );
    }

    /// E20: a failed start left the running-operations
    /// gate open (and, on early stages, the engine and
    /// globals claim behind), so the stopped service was
    /// not in the same state as after a clean stop.
    #[test]
    fn failed_start_rolls_back_to_stopped_state() {
        // Hold the listen port so engine start fails.
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = blocker.local_addr().unwrap().port();
        let config = CString::new(format!(
            r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":{port}}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
        ))
        .unwrap();
        let callbacks = SbPlatformCallbacks::default();
        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: config/callbacks/err valid for the call.
        let service = unsafe { impl_service_create(config.as_ptr(), &callbacks, &mut err) };
        assert!(!service.is_null(), "service create failed");
        // SAFETY: service from create, err valid.
        assert_ne!(
            unsafe { impl_service_start(service, &mut err) },
            SBFFI_OK,
            "start on a held port must fail"
        );
        // SAFETY: service from create, not yet destroyed.
        {
            let inner = unsafe { &*service }.inner.lock().unwrap();
            assert!(inner.started_at.is_none(), "started_at left set");
            assert!(inner.engine.is_none(), "half-started engine left behind");
            assert!(inner.runtime.is_none(), "runtime left behind");
            assert!(
                inner.running_ops.try_acquire().is_none(),
                "running-operations gate left open after failed start"
            );
            assert!(!inner.globals_claimed, "globals claim left behind");
        }
        // Reload with a good config starts cleanly.
        drop(blocker);
        let good = CString::new(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();
        // SAFETY: service/config/err valid for the call.
        assert_eq!(
            unsafe { impl_service_reload(service, good.as_ptr(), &mut err) },
            SBFFI_OK,
            "reload after failed start must succeed"
        );
        // SAFETY: service destroyed once.
        unsafe { impl_service_destroy(service) };
    }

    /// B-S3 (待验证): stop must not return while a service
    /// listen port is still held — an immediate restart
    /// binding the same fixed port must succeed.
    #[test]
    fn stop_releases_service_listen_port() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = CString::new(format!(
            r#"{{"services":[{{"type":"api","tag":"api","listen":"127.0.0.1","listen_port":{port}}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
        ))
        .unwrap();
        let callbacks = SbPlatformCallbacks::default();
        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: config/callbacks/err valid for the call.
        let service = unsafe { impl_service_create(config.as_ptr(), &callbacks, &mut err) };
        assert!(!service.is_null(), "service create failed");
        // SAFETY: service from create, err valid.
        assert_eq!(unsafe { impl_service_start(service, &mut err) }, SBFFI_OK);
        // Port is held while running.
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", port)).is_err(),
            "service port should be held while running"
        );
        // SAFETY: service from create, err valid.
        assert_eq!(unsafe { impl_service_stop(service, &mut err) }, SBFFI_OK);
        // Immediately rebind: stop must have waited for the
        // service listener to release the port.
        let rebound = std::net::TcpListener::bind(("127.0.0.1", port));
        assert!(
            rebound.is_ok(),
            "service port still held after stop returned: {:?}",
            rebound.err()
        );
        drop(rebound);
        // SAFETY: service destroyed once.
        unsafe { impl_service_destroy(service) };
    }

    /// E7: a bounded-wait timeout in stop must surface as an
    /// error, not be silently ignored.
    #[test]
    fn stop_timeout_is_reported_not_ignored() {
        let service = started_service(SbPlatformCallbacks::default());
        // SAFETY: service from create, not yet destroyed.
        let engine = unsafe { &*service }
            .inner
            .lock()
            .unwrap()
            .engine
            .clone()
            .expect("engine installed");
        // A task wedged in a blocking poll: abort cannot
        // interrupt it, so wait_tasks times out. Wait until
        // it is actually inside the sleep first — aborting
        // before the first poll would drop it cleanly.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let spawned = engine.scope().spawn_scoped(async move {
            let _ = entered_tx.send(());
            std::thread::sleep(Duration::from_secs(5));
        });
        assert!(spawned.is_some(), "scoped task spawned");
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("wedged task entered");

        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: service from create, err valid.
        let code = unsafe { impl_service_stop(service, &mut err) };
        assert_ne!(code, SBFFI_OK, "stop silently ignored its drain timeout");
        assert!(!err.is_null(), "stop timeout carries an error message");
        // SAFETY: err string handed out by the impl.
        let message = unsafe { CStr::from_ptr(err) }.to_string_lossy().to_string();
        assert!(
            message.contains("timed out"),
            "error names the timeout: {message}"
        );
        // SAFETY: err from impl, freed once; service once.
        unsafe {
            impl_free_string(err);
            impl_service_destroy(service);
        }
    }
}
