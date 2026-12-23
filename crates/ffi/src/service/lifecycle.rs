#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use crate::*;

/// The service that currently owns process-global
/// platform state, by ServiceInner address (stable while
/// boxed). One running service per process is the
/// supported shape; a new start claims ownership, and
/// only the owner clears globals on stop/failure (E19).
static ACTIVE_SERVICE: Mutex<Option<usize>> = Mutex::new(None);

impl ServiceInner {
    pub(super) fn claim_globals(&mut self) {
        *ACTIVE_SERVICE.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(self as *const Self as usize);
        self.globals_claimed = true;
    }

    pub(super) fn owns_globals(&self) -> bool {
        self.globals_claimed
            && *ACTIVE_SERVICE.lock().unwrap_or_else(|e| e.into_inner())
                == Some(self as *const Self as usize)
    }

    /// Release the claim; returns whether this service was
    /// the owner (and so may clear the globals).
    pub(super) fn release_globals(&mut self) -> bool {
        let owned = self.owns_globals();
        if owned {
            *ACTIVE_SERVICE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        self.globals_claimed = false;
        owned
    }

    pub(super) fn restore_cwd(&mut self) {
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
    pub(super) fn rollback_failed_start(&mut self) {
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

    pub(super) fn start_attempt(&mut self) -> Result<(), String> {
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
        // E6: close the with_running_engine gate immediately so
        // no new operation starts, but do NOT wait for in-flight
        // operations (urltest, refresh, DNS query, probes — they
        // run with the service lock dropped) yet. The drain used
        // to run first (up to 30s), ahead of TUN shutdown: the
        // host closes its TUN fd and stopSelf()s on its own 5s
        // bound, but the kernel's dup of the TUN fd stayed open
        // for the whole drain, so the VPN interface and the
        // status-bar icon outlived the stop whenever the user
        // stopped during a speed test / exit-IP fetch. TUN
        // shutdown now runs first (below); the drain still
        // completes before the runtime/engine is torn down
        // under the operations.
        self.running_ops.close();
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
            // TUN first: closing the kernel's dup of the TUN fd
            // is what actually destroys the VPN interface (the
            // host already closed its own handle), so it must
            // not wait behind provider/endpoint joins or the
            // running-ops drain below.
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
            // Cancel engine tasks before the drain: stop must
            // interrupt a running speed test, not wait it out.
            // Probe/flow/UDP tasks abort here, which also drops
            // their TUN egress sender clones so the fd pumps
            // close the kernel dup promptly (VPN icon). The
            // engine/runtime stay alive for the drain below
            // (E6); only their spawned work is cancelled.
            if let Some(engine) = &self.engine {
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
            // E6 drain: in-flight with_running_engine operations
            // finish (bounded) before the runtime/engine is torn
            // down under them. A wedged operation must not hang
            // stop forever; a timeout is reported (E7).
            if !self.running_ops.close_and_wait(Duration::from_secs(30)) {
                timeouts.push(format!(
                    "running-engine operations timed out draining (30s, {} still in flight)",
                    self.running_ops.in_flight()
                ));
            }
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
            // No runtime: still drain in-flight operations
            // before the engine is dropped below (E6).
            if !self.running_ops.close_and_wait(Duration::from_secs(30)) {
                timeouts.push(format!(
                    "running-engine operations timed out draining (30s, {} still in flight)",
                    self.running_ops.in_flight()
                ));
            }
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
