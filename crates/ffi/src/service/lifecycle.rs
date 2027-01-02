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

/// The running engine, weakly held, for host events
/// that must not take the service lock
/// (`service.setVpnLifecycle` revoked -> ResetNetwork:
/// the host may report it while start/stop holds the
/// lock, and the service handle may be null). Set on
/// start success, cleared at stop/rollback entry so a
/// revoked report during teardown cannot reset an
/// engine that is going away.
static ACTIVE_ENGINE: Mutex<Option<std::sync::Weak<Engine>>> = Mutex::new(None);

/// Global start/stop/reload/destroy serialization,
/// mirroring official `daemon.StartedService.lifecycleAccess`
/// (daemon/started_service.go; libbox
/// experimental/libbox/command_server.go
/// StartOrReloadService/CloseService delegate to it).
/// Waiting, not erroring, when another thread holds it: a
/// restart issued while the previous stop is still in its
/// bounded drains must queue behind it, not fail or claim
/// the process globals mid-teardown (the device
/// restart-no-network race). The one explicit error is a
/// reentrant call from a host callback on the holding
/// thread, which would otherwise deadlock; reload's
/// stop+start run under a single guard and never re-enter.
struct LifecycleState {
    starting: Option<(usize, runtime::CancellationToken)>,
    owner: Option<std::thread::ThreadId>,
    waiting: std::collections::VecDeque<std::thread::ThreadId>,
}
static LIFECYCLE: Mutex<LifecycleState> = Mutex::new(LifecycleState {
    starting: None,
    owner: None,
    waiting: std::collections::VecDeque::new(),
});
static RELEASED: std::sync::Condvar = std::sync::Condvar::new();

const REENTRANT: &str = "reentrant service lifecycle call from a host callback; queue start/stop/reload/destroy to a host thread";

/// Check before irrevocably retiring a handle. The outer call may itself
/// own an in-flight reference and cannot drain while its callback waits.
pub(crate) fn check_lifecycle_reentry() -> Result<(), String> {
    if LIFECYCLE.lock().unwrap_or_else(|e| e.into_inner()).owner
        == Some(std::thread::current().id())
    {
        return Err(REENTRANT.into());
    }
    Ok(())
}

pub(crate) struct LifecycleGuard {
    pub(crate) cancel: runtime::CancellationToken,
    operation: &'static str,
    acquired: std::time::Instant,
    queued_ms: u128,
}

pub(crate) fn acquire_lifecycle(
    operation: &'static str,
    service: *mut SbService,
) -> Result<LifecycleGuard, String> {
    let queued = std::time::Instant::now();
    let me = std::thread::current().id();
    let mut state = LIFECYCLE.lock().unwrap_or_else(|e| e.into_inner());
    if state.owner == Some(me) {
        return Err(REENTRANT.into());
    }
    // daemon/started_service.go interruptStart runs before locking.
    // Only the specific instance being replaced or stopped is eligible.
    if operation != "start" {
        if let Some((id, cancel)) = &state.starting {
            if *id == service as usize {
                cancel.cancel();
            }
        }
    }
    state.waiting.push_back(me);
    while state.owner.is_some() || state.waiting.front() != Some(&me) {
        let (next, elapsed) = RELEASED
            .wait_timeout(state, Duration::from_secs(30))
            .unwrap_or_else(|e| e.into_inner());
        state = next;
        if elapsed.timed_out() {
            drop(state);
            eprintln!(
                "sing-box ffi: lifecycle op={operation} still_queued_ms={}",
                queued.elapsed().as_millis()
            );
            state = LIFECYCLE.lock().unwrap_or_else(|e| e.into_inner());
        }
    }
    state.waiting.pop_front();
    state.owner = Some(me);
    let cancel = runtime::CancellationToken::new();
    if matches!(operation, "start" | "reload") {
        state.starting = Some((service as usize, cancel.clone()));
    }
    let acquired = std::time::Instant::now();
    Ok(LifecycleGuard {
        cancel,
        operation,
        acquired,
        queued_ms: acquired.duration_since(queued).as_millis(),
    })
}

impl Drop for LifecycleGuard {
    fn drop(&mut self) {
        let mut state = LIFECYCLE.lock().unwrap_or_else(|e| e.into_inner());
        state.owner = None;
        state.starting = None;
        drop(state);
        RELEASED.notify_all();
        eprintln!(
            "sing-box ffi: lifecycle op={} queued_ms={} held_ms={}",
            self.operation,
            self.queued_ms,
            self.acquired.elapsed().as_millis()
        );
    }
}

// One budget for cooperative waits, not a deadline for callbacks, lock
// contention, or destruction. Never detach work to manufacture a timeout.
const DRAIN_BUDGET: Duration = Duration::from_secs(30);

fn remaining_drain(elapsed: Duration, cap: Duration) -> Duration {
    DRAIN_BUDGET.saturating_sub(elapsed).min(cap)
}

/// Gate transitions log through the engine logger so they
/// reach the host/device log ring; eprintln is invisible
/// on Android. Registered before the claim/start (build
/// time for a fresh engine, claim time for a preview) so
/// claim + openTun Running reports are captured — entries
/// queue in the logger's pre-start pending and flush when
/// it starts. Cleared only after teardown completes, so
/// the Stopping/Stopped writes are captured too.
pub(crate) fn register_gate_logger(engine: &Arc<Engine>) {
    ::platform::set_gate_logger(Some(engine.logger().clone()));
}

pub(crate) fn clear_gate_logger(engine: Option<&Arc<Engine>>) {
    if let Some(engine) = engine {
        ::platform::clear_gate_logger(engine.logger());
    }
}

pub(crate) fn register_active_engine(engine: &Arc<Engine>) {
    *ACTIVE_ENGINE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(engine));
    register_gate_logger(engine);
}

pub(crate) fn clear_active_engine(engine: Option<&Arc<Engine>>) {
    let mut slot = ACTIVE_ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let ours = match (&*slot, engine) {
        (Some(weak), Some(engine)) => weak
            .upgrade()
            .is_some_and(|active| Arc::ptr_eq(&active, engine)),
        (Some(weak), None) => weak.upgrade().is_none(),
        (None, _) => false,
    };
    if ours {
        *slot = None;
    }
    // The gate logger deliberately survives this: it is
    // cleared after teardown (stop/rollback tail), not at
    // stop entry, or the teardown transitions log nowhere.
}

/// ResetNetwork on the running engine, if any. Takes
/// no service lock; safe from host lifecycle callbacks.
pub(crate) fn reset_active_engine_network() {
    let engine = ACTIVE_ENGINE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|weak| weak.upgrade());
    if let Some(engine) = engine {
        engine.reset_network();
    }
}

use ::platform::host::{vpn_teardown, VpnLifecycle, VpnStartIntent};

impl ServiceInner {
    pub(super) fn claim_globals(&mut self, intent: VpnStartIntent) -> Result<(), String> {
        // Never steal ownership or consume a generation on a rejected start.
        self.generation = intent.claim()?;
        *ACTIVE_SERVICE.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(self as *const Self as usize);
        self.globals_claimed = true;
        Ok(())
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
    pub(crate) fn start(
        &mut self,
        intent: VpnStartIntent,
        config: Option<ServiceConfig>,
        cancel: &runtime::CancellationToken,
    ) -> Result<(), String> {
        // Already-started is checked before reopening the
        // operation gate or claiming globals (E20): a
        // redundant start must not reopen a gate stop
        // closed, nor steal ownership from the running
        // generation.
        if self.started_at.is_some() {
            return Err("startup stage pre-start: service is already started".to_string());
        }
        // Capture the claim's own gate line: register the
        // existing (preview) engine's logger before claiming.
        // A fresh engine registers at build time instead.
        if let Some(engine) = &self.engine {
            register_gate_logger(engine);
        }
        if let Err(error) = self.claim_globals(intent) {
            clear_gate_logger(self.engine.as_ref());
            return Err(error);
        }
        if let Some(config) = config {
            self.config = config;
        }
        // Reopen the operation gate a previous stop closed;
        // with_running_engine still refuses until started_at
        // is set at the end of a successful start.
        self.running_ops.reopen();
        if let Err(mut error) = self.start_attempt(intent, cancel) {
            // Keep ownership until every stage, including global state,
            // adopted fds, endpoints and the working directory, is unwound.
            let engine = self.engine.clone();
            if let Some(engine) = &engine {
                engine.group_manager().finish_provider_start(false);
            }
            let timeouts = self.stop_for_reload(Some(intent));
            clear_gate_logger(engine.as_ref());
            if !timeouts.is_empty() {
                error.push_str(&format!("; teardown incomplete: {}", timeouts.join("; ")));
            }
            return Err(error);
        }
        // A stop may arrive inside an engine/platform callback after
        // the claim. Drain the started engine without publishing a
        // successful start or replacing the host's terminal state.
        if cancel.is_cancelled() || !intent.is_current(self.generation) {
            let engine = self.engine.clone();
            if let Some(engine) = &engine {
                engine.group_manager().finish_provider_start(false);
            }
            let timeouts = self.stop_for_reload(Some(intent));
            clear_gate_logger(engine.as_ref());
            let mut reason = "VPN start cancelled during startup".to_string();
            if !timeouts.is_empty() {
                reason.push_str(&format!("; teardown incomplete: {}", timeouts.join("; ")));
            }
            return Err(reason);
        }
        if let (Some(runtime), Some(engine)) = (&self.runtime, &self.engine) {
            runtime.block_on(engine.finish_provider_start(true));
        }
        Ok(())
    }

    pub(super) fn start_attempt(
        &mut self,
        intent: VpnStartIntent,
        cancel: &runtime::CancellationToken,
    ) -> Result<(), String> {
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
        // The claim's own gate line may have landed in a
        // preview/old logger that never flushes to the host;
        // snapshot the claimed gate state into this engine's
        // log so every start is attributable on device.
        let gate = ::platform::vpn_lifecycle();
        engine.logger().log_tagged(
            common::LogLevel::Info,
            "gate",
            format!(
                "claim snapshot state={:?} generation={} routes_withdrawn={}",
                gate.lifecycle, gate.generation, gate.routes_withdrawn
            ),
        );
        engine.logger().log_tagged(
            common::LogLevel::Info, "ffi",
            format!(
                "startup pre-start ok config_bytes={} working_directory={} protect_callback={} open_tun_callback={}",
                self.config.bytes,
                self.working_directory.is_some(),
                self.callbacks.protect_socket.is_some(),
                self.callbacks.open_tun.is_some()
            ),
        );
        // Numbered worker names (sb-w0..): the CPU sampler
        // attributes busy threads by comm, and four identical
        // names cannot tell a single hot worker from all four.
        // JNI attach renames comm to Thread-N on Android; the
        // jni layer restores this name after every attach.
        let worker_seq = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .thread_name_fn(move || {
                let n = worker_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                format!("sb-w{n}")
            })
            .build()
            .map_err(|e| format!("startup stage runtime: create failed: {e}"))?;
        self.install_protector();
        self.install_storage_crypto();
        // Starting was published atomically at claim. Never restore
        // it over a host stop received while preparing this engine.
        if !intent.is_current(self.generation) {
            return Err("VPN start cancelled before engine startup".to_string());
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
        // Adopted TUN descriptors are single-use: this
        // start consumes them (the platform removes each
        // tag on open), so a later start can never dup a
        // descriptor the host already closed after the
        // previous stop/revoke. The host re-adopts (or
        // answers open_tun) for every start.
        let platform: Arc<dyn adapter::TunPlatform> = Arc::new(CallbackTunPlatform {
            vpn_start: (intent, self.generation),
            callbacks: self.callbacks,
            host_gate: self.host_gate.clone(),
            #[cfg(unix)]
            adopted_tun_fds: Mutex::new(std::mem::take(&mut self.adopted_tun_fds)),
        });
        // Interface discovery calls into the host and may have
        // overlapped a stop. Drop any adopted fds without starting.
        if !intent.is_current(self.generation) {
            return Err("VPN start cancelled during platform refresh".to_string());
        }
        let start_stage = std::time::Instant::now();
        let result = runtime.block_on(engine.start_managed(Some(platform), cancel));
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
                if !cancel.is_cancelled() && intent.is_current(self.generation) {
                    register_active_engine(&engine);
                }
                Ok(())
            }
            Err(error) => {
                self.runtime = Some(runtime);
                Err(error.to_string())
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
        self.stop_for_reload(None)
    }

    pub(crate) fn stop_for_reload(&mut self, intent: Option<VpnStartIntent>) -> Vec<String> {
        // A revoked report during teardown must not reset
        // the engine that is going away.
        clear_active_engine(self.engine.as_ref());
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
        // Close the host gate and clear our protector at
        // stop entry, not after the bounded drains: residual
        // tasks/threads past those drains must not call host
        // callbacks or dial through this generation's
        // protector while teardown runs (or after it, when a
        // newer generation owns the globals). Teardown logs
        // still land in the engine log ring; only the host
        // callback is muted. Graceful endpoint teardown
        // sends on existing sockets, and new dials are
        // refused by the Stopping gate below regardless.
        if let Some(gate) = &self.host_gate {
            gate.close();
        }
        self.clear_own_protector();
        self.clear_own_storage_crypto();
        // R5: refuse new dials from the moment stop begins
        // (host-managed lifecycle only). The host confirms
        // routes withdrawn after closing the TUN fd and
        // reports Stopped + withdrawn; until then the gate
        // stays closed.
        // Only the service that claimed the globals may
        // move them (E19): stopping a never-started or
        // superseded service leaves the running service's
        // lifecycle/interface state untouched.
        if self.owns_globals() {
            vpn_teardown(self.generation, VpnLifecycle::Stopping, intent);
        }
        let stop_stage = std::time::Instant::now();
        let budget = |seconds| remaining_drain(stop_stage.elapsed(), Duration::from_secs(seconds));
        let mut phases = Vec::with_capacity(8);
        let mut last = stop_stage;
        let mut mark = |phase: &'static str| {
            let now = std::time::Instant::now();
            phases.push((phase, now.duration_since(last).as_millis()));
            last = now;
        };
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
            // Cancel fetch contexts before waiting for host operations. A
            // provider/rule-set refresh is an in-flight operation, and
            // waiting first made stop inherit its full network timeout.
            engine.close_providers();
            engine.close_rule_sets();
            engine.close_ntp();
            engine.close_all_connections();
            engine.stop_system_proxies();
        }
        if let Some(runtime) = self.runtime.take() {
            // TUN first: closing the kernel's dup of the TUN fd
            // is what actually destroys the VPN interface (the
            // host already closed its own handle), so it must
            // not wait behind provider/endpoint joins or the
            // running-ops drain below.
            let handles: Vec<_> = self.tun_handles.drain().map(|(_, handle)| handle).collect();
            if !handles.is_empty() {
                let shut = runtime.block_on(async {
                    tokio::time::timeout(budget(2), async {
                        for handle in handles {
                            handle.shutdown().await;
                        }
                    })
                    .await
                    .is_ok()
                });
                if !shut {
                    timeouts.push("tun shutdown timed out (2s cap)".to_string());
                }
            }
            mark("tun");
            // Cancel engine tasks before the drain: stop must
            // interrupt a running speed test, not wait it out.
            // Probe/flow/UDP tasks abort here, which also drops
            // their TUN egress sender clones so the fd pumps
            // close the kernel dup promptly (VPN icon). The
            // engine/runtime stay alive for the drain below
            // (E6); only their spawned work is cancelled.
            if let Some(engine) = &self.engine {
                let drain_engine = engine.clone();
                let drained = runtime.block_on(async {
                    drain_engine.close_tasks();
                    drain_engine.wait_tasks(budget(2)).await
                });
                if !drained {
                    timeouts.push(format!(
                        "engine tasks timed out draining (2s cap, {} still registered: {})",
                        engine.task_count(),
                        engine.scope().residual_task_labels().join(", ")
                    ));
                }
            }
            mark("tasks");
            // E6 drain: in-flight with_running_engine operations
            // finish (bounded) before the runtime/engine is torn
            // down under them. A wedged operation must not hang
            // stop forever; a timeout is reported (E7).
            if !self.running_ops.close_and_wait(budget(30)) {
                timeouts.push(format!(
                    "running-engine operations timed out draining (30s shared budget, {} still in flight)",
                    self.running_ops.in_flight()
                ));
            }
            mark("ops");
            // Close entrances/services first, join provider
            // loops, then cancel the task generation and wait
            // bounded for it to drain; runtime shutdown last.
            if let Some(engine) = &self.engine {
                let engine = engine.clone();
                let joined =
                    runtime.block_on(async { engine.close_providers_joined(budget(2)).await });
                if !joined {
                    timeouts.push("provider loops timed out joining (2s cap)".to_string());
                }
            }
            mark("providers");
            // Graceful endpoint teardown (IKEv2 Delete on
            // the current SA) before the runtime drains, so
            // the peer drops the SA now instead of at DPD
            // timeout. Bounded like the tun shutdown below.
            if let Some(engine) = &self.engine {
                let engine = engine.clone();
                let closed = runtime.block_on(async {
                    tokio::time::timeout(budget(3), engine.close_endpoints())
                        .await
                        .is_ok()
                });
                if !closed {
                    timeouts.push("endpoint teardown timed out (3s cap)".to_string());
                }
            }
            mark("endpoints");
            if let Some(engine) = &self.engine {
                let engine = engine.clone();
                let drain_engine = engine.clone();
                let drained = runtime.block_on(async {
                    drain_engine.close_tasks();
                    drain_engine.wait_tasks(budget(2)).await
                });
                if !drained {
                    timeouts.push(format!(
                        "engine tasks timed out draining (2s cap, {} still registered: {})",
                        engine.task_count(),
                        engine.scope().residual_task_labels().join(", ")
                    ));
                }
            }
            mark("tasks_final");
            if let Some(engine) = &self.engine {
                engine.shutdown_bridges();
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
            runtime.shutdown_timeout(budget(2));
            mark("runtime");
            if !wait_listen_ports_free(&held_addrs, budget(2)) {
                timeouts.push("listen ports timed out freeing (2s cap)".to_string());
            }
            mark("ports");
        } else {
            self.tun_handles.clear();
            // No runtime: still drain in-flight operations
            // before the engine is dropped below (E6).
            if !self.running_ops.close_and_wait(budget(30)) {
                timeouts.push(format!(
                    "running-engine operations timed out draining (30s shared budget, {} still in flight)",
                    self.running_ops.in_flight()
                ));
            }
            mark("ops");
        }
        self.clear_own_protector();
        self.clear_own_storage_crypto();
        // R5: kernel stop alone does not prove the host TUN
        // routes are gone, so Stopped keeps routes_withdrawn
        // only when the host had already confirmed absence
        // (proxy/no-TUN). Otherwise direct stays blocked
        // until the host reports Stopped + withdrawn after
        // closing the TUN fd. Reload re-enters start() right
        // after, which moves Stopped -> Starting preserving
        // this flag (capture-active reload requires protect).
        // Re-check ownership here, not the entry capture: the
        // bounded drains above can outlive the host's stop
        // wait, and a newer service may have claimed the
        // globals and reported Running meanwhile. Clearing
        // with the stale bool flipped the gate to
        // Stopped/not-withdrawn (every new dial blocked) and
        // wiped the new generation's interface slots, which
        // nothing re-publishes until the next network event
        // (device report 2026-12-28: restart after stop had
        // no network until process death).
        let owned_globals = self.owns_globals();
        // Always attempt the terminal Stopped write, even
        // when the entry Stopping write was refused because
        // the host had already reported Stopping: gating
        // this on began_stop left the gate stuck in
        // Stopping exactly when the missing Stopped was needed.
        // vpn_teardown's own guards (generation watermark,
        // host_stop intent delta) still stop a superseded
        // service or a host-cancelled reload from writing.
        let tail_accepted =
            owned_globals && vpn_teardown(self.generation, VpnLifecycle::Stopped, intent);
        if owned_globals {
            ::platform::set_auto_detect_interface(false);
            ::platform::set_bind_interface(None);
            ::platform::set_default_mark(0);
            ::platform::set_default_interface(::platform::DefaultInterface::default());
            ::platform::set_host_interfaces(Vec::new());
        }
        self.release_globals();
        self.restore_cwd();
        self.listen_addrs.clear();
        self.started_at = None;
        // Network state belongs to the run that just
        // ended: the next start re-derives it (refresh at
        // start / host pushes) instead of matching rules
        // against the previous network, and adopted TUN
        // descriptors never survive into a later start.
        self.network_paused = false;
        self.host_environment.clear_network_fields();
        #[cfg(unix)]
        self.adopted_tun_fds.clear();
        let summary = format!(
            "ffi stop total: {}ms generation={} owner={owned_globals} tail_accepted={tail_accepted} timeouts={} stages_ms={phases:?}",
            stop_stage.elapsed().as_millis(), self.generation, timeouts.len()
        );
        eprintln!("sing-box ffi: {summary}");
        if let Some(engine) = &self.engine {
            engine
                .logger()
                .log_tagged(common::LogLevel::Info, "ffi", summary);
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
        // Gate logger unregister after teardown, not at stop
        // entry. A reload (intent present) keeps it so the
        // next claim's gate line is captured until the new
        // engine registers its own at build time.
        if intent.is_none() || !timeouts.is_empty() {
            clear_gate_logger(self.engine.as_ref());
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

    #[test]
    fn batch109_no_network_waits_wakes_and_cancels() {
        let service = started_service(SbPlatformCallbacks::default());
        let engine = unsafe { &*service }
            .inner
            .lock()
            .unwrap()
            .engine
            .clone()
            .unwrap();
        let mut err = std::ptr::null_mut();
        let update = |index, err: &mut *mut c_char| {
            let name = CString::new("synthetic").unwrap();
            assert_eq!(
                unsafe {
                    impl_update_default_interface(service, name.as_ptr(), index, 0, 0, 0, err)
                },
                SBFFI_OK
            );
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = common::Target {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            network: "tcp".into(),
            inbound: "fixture".into(),
            meta: Default::default(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        update(2, &mut err);
        update(-1, &mut err);
        update(-1, &mut err);
        let mut dial = Box::pin(engine.dial_via("direct", &target));
        let wait = Duration::from_millis(80);
        let blocked = rt.block_on(async { tokio::time::timeout(wait, &mut dial).await.is_err() });
        eprintln!("offline tcp_wait={blocked}");
        update(4, &mut err);
        if blocked {
            rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(2), &mut dial)
                    .await
                    .unwrap()
                    .unwrap()
            });
        }
        update(-1, &mut err);
        let mut udp = target.clone();
        udp.network = "udp".into();
        let mut packet = Box::pin(engine.listen_packet_via("direct", &udp));
        let waiting = rt.block_on(async { tokio::time::timeout(wait, &mut packet).await.is_err() });
        assert_eq!(unsafe { impl_service_stop(service, &mut err) }, SBFFI_OK);
        if waiting {
            assert!(rt
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(2), &mut packet)
                        .await
                        .unwrap()
                })
                .is_err());
        }
        unsafe { impl_service_destroy(service) };
        assert!(
            blocked && waiting,
            "network loss must gate new TCP and UDP work"
        );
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
            generation: 0,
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

    /// Start during another service's stop serializes
    /// behind it (official lifecycleAccess): the new
    /// generation must not claim the globals mid-teardown
    /// (device report 2026-12-28: restart after stop, no
    /// network). Late host reports tagged with the old
    /// generation are then ignored.
    #[test]
    fn start_serializes_behind_stop() {
        let config = CString::new(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();
        let callbacks = SbPlatformCallbacks::default();
        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: config/callbacks/err valid for the calls.
        let old = unsafe { impl_service_create(config.as_ptr(), &callbacks, &mut err) };
        assert!(!old.is_null());
        // SAFETY: old from create, err valid.
        assert_eq!(unsafe { impl_service_start(old, &mut err) }, SBFFI_OK);
        // SAFETY: old from create, not yet destroyed.
        let old_generation = unsafe { &*old }.inner.lock().unwrap().generation;
        assert!(old_generation > 0);
        ::platform::set_vpn_lifecycle(::platform::VpnProtectState {
            lifecycle: ::platform::VpnLifecycle::Running,
            routes_withdrawn: false,
            generation: old_generation,
        });
        // Hold a running operation so stop parks in its drain.
        // Clone the gate Arc first: stop holds the inner
        // lock for its whole run, so polling through it
        // would block until the drain times out.
        // SAFETY: old from create, not yet destroyed.
        let running_ops = unsafe { &*old }.inner.lock().unwrap().running_ops.clone();
        let op_guard = running_ops.try_acquire().expect("running gate open");
        let old_addr = old as usize;
        let stopper = std::thread::spawn(move || {
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: old from create; stop runs once here,
            // destroy stays on the test thread after join.
            unsafe { impl_service_stop(old_addr as *mut SbService, &mut err) }
        });
        // Wait until stop has entered: it closes this
        // service's running-operations gate at entry.
        // (Global lifecycle state is shared with parallel
        // tests; this service's gate is not.)
        for _ in 0..3000 {
            if running_ops.try_acquire().is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(running_ops.try_acquire().is_none(), "stop did not enter");
        // New service start must wait for the stop.
        // SAFETY: config/callbacks/err valid for the call.
        let new = unsafe { impl_service_create(config.as_ptr(), &callbacks, &mut err) };
        assert!(!new.is_null());
        let new_addr = new as usize;
        let (started_tx, started_rx) = std::sync::mpsc::channel::<i32>();
        let starter = std::thread::spawn(move || {
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: new from create; start runs once here.
            let code = unsafe { impl_service_start(new_addr as *mut SbService, &mut err) };
            let _ = started_tx.send(code);
        });
        assert!(
            started_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "start claimed globals while stop was still draining"
        );
        drop(op_guard);
        assert_eq!(stopper.join().unwrap(), SBFFI_OK);
        assert_eq!(
            started_rx
                .recv_timeout(Duration::from_secs(60))
                .expect("start completes after stop"),
            SBFFI_OK
        );
        starter.join().unwrap();
        // SAFETY: new from create, not yet destroyed.
        let new_generation = unsafe { &*new }.inner.lock().unwrap().generation;
        assert!(new_generation > old_generation, "generation must increase");
        // Late old-generation reports are ignored: covered
        // deterministically at the platform gate
        // (host::tests) since global state here is shared
        // with parallel tests.
        let _ = new_generation;
        // SAFETY: both services destroyed once.
        unsafe {
            impl_service_destroy(old);
            impl_service_destroy(new);
        }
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

    #[test]
    fn drain_budget_is_shared_and_saturates() {
        assert_eq!(
            remaining_drain(Duration::from_secs(1), Duration::from_secs(2)),
            Duration::from_secs(2)
        );
        assert_eq!(
            remaining_drain(Duration::from_secs(29), Duration::from_secs(3)),
            Duration::from_secs(1)
        );
        assert_eq!(
            remaining_drain(Duration::from_secs(31), Duration::from_secs(3)),
            Duration::ZERO
        );
    }

    #[test]
    fn reload_timeout_does_not_start_a_new_generation() {
        let service = started_service(SbPlatformCallbacks::default());
        // SAFETY: test owns the live service until the final destroy.
        let (engine, generation, config) = {
            let inner = unsafe { &*service }.inner.lock().unwrap();
            (
                inner.engine.clone().unwrap(),
                inner.generation,
                inner.config.bytes,
            )
        };
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(engine
            .scope()
            .spawn_scoped(async move {
                tx.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(5));
            })
            .is_some());
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let replacement =
            CString::new(r#"{"outbounds":[{"type":"direct","tag":"other"}]}"#).unwrap();
        let mut err = std::ptr::null_mut();
        // SAFETY: inputs and output slot remain live for this call.
        let (code, reported) =
            unsafe { impl_service_reload_with_generation(service, replacement.as_ptr(), &mut err) };
        assert_ne!(code, SBFFI_OK);
        assert_eq!(reported, 0);
        assert!(!err.is_null());
        // SAFETY: failed reload returned an owned C error.
        assert!(unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .contains("incomplete teardown"));
        // SAFETY: reload has not destroyed the service.
        let inner = unsafe { &*service }.inner.lock().unwrap();
        assert_eq!(inner.generation, generation);
        assert_eq!(inner.config.bytes, config);
        assert!(inner.started_at.is_none());
        drop(inner);
        // SAFETY: release both exactly once.
        unsafe {
            impl_free_string(err);
            impl_service_destroy(service);
        }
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
        assert!(
            message.contains("lifecycle.rs:") && message.contains("age="),
            "error names the residual task label: {message}"
        );
        // SAFETY: err from impl, freed once; service once.
        unsafe {
            impl_free_string(err);
            impl_service_destroy(service);
        }
    }

    /// Network-switch entrances share one ResetNetwork
    /// matrix: type (canonicalized) / SSID / expensive
    /// changes reset while running, identical re-pushes
    /// and non-network fields do not; index -1 clears
    /// the identity; explicit resetNetwork always
    /// resets; stop clears network fields + adopted fds.
    #[test]
    fn network_switch_trigger_matrix_and_stop_clearing() {
        let service = started_service(SbPlatformCallbacks::default());
        // SAFETY: service from create, not yet destroyed.
        let engine = unsafe { &*service }
            .inner
            .lock()
            .unwrap()
            .engine
            .clone()
            .expect("engine installed");
        let resets = |engine: &Arc<Engine>| {
            engine
                .logger()
                .entries()
                .iter()
                .filter(|entry| entry.message.contains("reset network"))
                .count()
        };
        let mut err: *mut c_char = std::ptr::null_mut();
        let push_env = |json: &str, err: &mut *mut c_char| {
            let text = CString::new(json).unwrap();
            // SAFETY: service/text/err valid for the call.
            assert_eq!(
                unsafe { impl_update_host_environment(service, text.as_ptr(), err) },
                SBFFI_OK,
                "push {json}"
            );
        };
        let baseline = resets(&engine);

        // Host vocabulary canonicalizes and resets.
        push_env(r#"{"network_type":"Wi-Fi"}"#, &mut err);
        assert_eq!(resets(&engine), baseline + 1, "type change resets");
        // SAFETY: service from create, not yet destroyed.
        let env = unsafe { &*service }
            .inner
            .lock()
            .unwrap()
            .host_environment
            .clone();
        assert_eq!(env.network_type.as_deref(), Some("wifi"));
        // Identical re-push (either spelling) does not.
        push_env(r#"{"network_type":"wifi"}"#, &mut err);
        assert_eq!(resets(&engine), baseline + 1, "same type, no reset");
        // SSID change (same-name network switch) resets.
        push_env(r#"{"wifi_ssid":"home"}"#, &mut err);
        assert_eq!(resets(&engine), baseline + 2, "ssid change resets");
        // Expensive flip resets.
        push_env(r#"{"network_is_expensive":true}"#, &mut err);
        assert_eq!(resets(&engine), baseline + 3, "expensive flip resets");
        // Non-network field does not.
        push_env(r#"{"process_name":"app"}"#, &mut err);
        assert_eq!(resets(&engine), baseline + 3, "process name, no reset");

        // Default-interface push: identical repeat is
        // quiet, expensive flip and index -1 reset.
        let name = CString::new("wlan0").unwrap();
        // SAFETY: service/name/err valid for the call.
        assert_eq!(
            unsafe { impl_update_default_interface(service, name.as_ptr(), 3, 0, 1, 0, &mut err) },
            SBFFI_OK
        );
        let after_interface = resets(&engine);
        // SAFETY: service/name/err valid for the call.
        assert_eq!(
            unsafe { impl_update_default_interface(service, name.as_ptr(), 3, 0, 1, 0, &mut err) },
            SBFFI_OK
        );
        assert_eq!(
            resets(&engine),
            after_interface,
            "identical interface, no reset"
        );
        // SAFETY: service/name/err valid for the call.
        assert_eq!(
            unsafe { impl_update_default_interface(service, name.as_ptr(), 3, 0, 0, 0, &mut err) },
            SBFFI_OK
        );
        assert_eq!(
            resets(&engine),
            after_interface + 1,
            "same interface expensive flip resets"
        );
        // index -1: no default network, identity cleared.
        // SAFETY: service/name/err valid for the call.
        assert_eq!(
            unsafe { impl_update_default_interface(service, name.as_ptr(), -1, 0, 0, 0, &mut err) },
            SBFFI_OK
        );
        assert_eq!(resets(&engine), after_interface + 2, "network loss resets");
        // SAFETY: service from create, not yet destroyed.
        let env = unsafe { &*service }
            .inner
            .lock()
            .unwrap()
            .host_environment
            .clone();
        assert!(env.network_type.is_none(), "index -1 clears network_type");
        assert!(env.network_is_expensive.is_none());

        // Explicit resetNetwork always resets while running.
        // SAFETY: service/err valid for the call.
        assert_eq!(unsafe { impl_reset_network(service, &mut err) }, SBFFI_OK);
        assert_eq!(resets(&engine), after_interface + 3, "explicit reset");

        // Revoked lifecycle: accepted with a null service
        // (no service lock), state recorded. The reset
        // itself rides the active-engine registry.
        register_active_engine(&engine);
        reset_active_engine_network();
        assert_eq!(
            resets(&engine),
            after_interface + 4,
            "active-engine reset reaches the running engine"
        );
        // SAFETY: err valid; service may be null by contract.
        assert_eq!(
            unsafe { impl_set_vpn_lifecycle(std::ptr::null_mut(), 5, 1, &mut err) },
            SBFFI_OK
        );
        assert_eq!(
            ::platform::vpn_lifecycle().lifecycle,
            ::platform::VpnLifecycle::Revoked
        );
        // Restore the process-wide lifecycle for other tests.
        // SAFETY: err valid; service may be null by contract.
        assert_eq!(
            unsafe { impl_set_vpn_lifecycle(std::ptr::null_mut(), 0, 0, &mut err) },
            SBFFI_OK
        );

        // Stop clears network fields + adopted fds, keeps
        // identity fields.
        #[cfg(unix)]
        {
            let file = std::fs::File::open("/dev/null").unwrap();
            // SAFETY: service from create, not yet destroyed.
            unsafe { &*service }
                .inner
                .lock()
                .unwrap()
                .adopted_tun_fds
                .insert("tun-in".into(), Arc::new(std::os::fd::OwnedFd::from(file)));
        }
        // SAFETY: service/err valid for the call.
        assert_eq!(unsafe { impl_service_stop(service, &mut err) }, SBFFI_OK);
        // SAFETY: service from create, not yet destroyed.
        let inner = unsafe { &*service }.inner.lock().unwrap();
        assert!(inner.host_environment.network_type.is_none());
        assert!(inner.host_environment.wifi_ssid.is_none());
        assert!(inner.host_environment.network_is_expensive.is_none());
        assert_eq!(
            inner.host_environment.process_name.as_deref(),
            Some("app"),
            "identity fields survive stop"
        );
        #[cfg(unix)]
        assert!(inner.adopted_tun_fds.is_empty(), "stop clears adopted fds");
        drop(inner);
        // SAFETY: service destroyed once.
        unsafe { impl_service_destroy(service) };
    }
}

#[cfg(test)]
mod batch109 {
    use super::*;

    #[test]
    fn managed_pending_commits_only_on_success() {
        for fail in [false, true] {
            let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let file = std::env::temp_dir().join(format!(
                "batch109-managed-{}-{}.cache",
                std::process::id(),
                busy.local_addr().unwrap().port()
            ));
            let pending = file.with_extension("cache.pending");
            let url = "http://127.0.0.1:1/fixture";
            let body = |name: &str| {
                format!("# sing-box-provider-raw: v1\n{{\"outbounds\":[{{\"type\":\"socks\",\"tag\":\"{name}\",\"server\":\"127.0.0.1\",\"server_port\":1080}}]}}")
            };
            let digest = |s: &str| {
                common::sha256_hash(s.as_bytes())
                    .iter()
                    .map(|v| format!("{v:02x}"))
                    .collect::<String>()
            };
            std::fs::write(&file, body("old")).unwrap();
            std::fs::write(
                &pending,
                format!(
                    "# sing-box-provider-pending: v1 {} {}\n{}",
                    digest("p"),
                    digest(url),
                    body("new")
                ),
            )
            .unwrap();
            let mut config = serde_json::json!({"outbounds":[{"type":"direct","tag":"direct"}],"providers":[{"type":"remote","tag":"p","url":url,"path":file,"update_interval":"-1s","download_detour":"direct","health_check":{"enabled":false}}]});
            if fail {
                config["inbounds"] = serde_json::json!([{"type":"mixed","tag":"fixture","listen":"127.0.0.1","listen_port":busy.local_addr().unwrap().port()}]);
            }
            let config = CString::new(config.to_string()).unwrap();
            let mut err = std::ptr::null_mut();
            let service =
                unsafe { impl_service_create(config.as_ptr(), std::ptr::null(), &mut err) };
            assert!(!service.is_null());
            let code = unsafe { impl_service_start(service, &mut err) };
            if !err.is_null() {
                unsafe { impl_free_string(err) };
            }
            unsafe { impl_service_destroy(service) };
            assert_eq!(code, if fail { SBFFI_ERROR } else { SBFFI_OK });
            assert!(!pending.exists());
            assert_eq!(
                std::fs::read_to_string(&file).unwrap(),
                body(if fail { "old" } else { "new" })
            );
        }
    }

    #[test]
    fn bind_failure_clears_network_and_allows_same_handle_retry() {
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = busy.local_addr().unwrap().port();
        let config = CString::new(format!(
            r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":{port}}}],"outbounds":[{{"type":"direct","tag":"local"}}]}}"#
        )).unwrap();
        let mut err = std::ptr::null_mut();
        let service = unsafe { impl_service_create(config.as_ptr(), std::ptr::null(), &mut err) };
        assert!(!service.is_null());
        let handle = unsafe { &*service };
        handle.inner.lock().unwrap().host_environment.network_type = Some("wifi".into());
        assert_eq!(
            unsafe { impl_service_start(service, &mut err) },
            SBFFI_ERROR
        );
        assert!(!err.is_null());
        unsafe { impl_free_string(err) };
        err = std::ptr::null_mut();
        let (stale, generation) = {
            let inner = handle.inner.lock().unwrap();
            assert!(inner.engine.is_none() && inner.runtime.is_none() && !inner.globals_claimed);
            assert!(inner.listen_addrs.is_empty() && inner.started_at.is_none());
            (
                inner.host_environment.network_type.clone(),
                inner.generation,
            )
        };
        drop(busy);
        let (code, next) = unsafe { impl_service_start_with_generation(service, &mut err) };
        assert_eq!(code, SBFFI_OK);
        assert!(next > generation);
        unsafe { impl_service_destroy(service) };
        let _rebound = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        assert_eq!(stale, None, "failed generation kept host network fields");
    }
}

#[cfg(test)]
mod batch109_interrupt {
    use super::*;

    #[test]
    fn stop_interrupts_blocked_rule_set_start() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let config=CString::new(format!(r#"{{
            "outbounds":[{{"type":"direct","tag":"local"}}],
            "route":{{"rule_set":[{{"type":"remote","tag":"set","format":"source","url":"http://{addr}/set"}}],
            "rules":[{{"rule_set":"set","outbound":"local"}}],"final":"local"}}
        }}"#)).unwrap();
        let mut err = std::ptr::null_mut();
        let service = unsafe { impl_service_create(config.as_ptr(), std::ptr::null(), &mut err) };
        assert!(!service.is_null());
        let handle = service as usize;
        let starting = std::thread::spawn(move || {
            let mut err = std::ptr::null_mut();
            let code = unsafe { impl_service_start(handle as *mut SbService, &mut err) };
            unsafe { impl_free_string(err) };
            code
        });
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < deadline, "no loopback request");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("{e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert!(stream.read(&mut [0u8; 1024]).unwrap() > 0);
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let peer = std::thread::spawn(move || {
            let _ = wait.recv_timeout(Duration::from_secs(4));
            let _ = stream
                .write_all(b"HTTP/1.1 500 Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        let now = std::time::Instant::now();
        let code = unsafe { impl_service_stop(service, &mut err) };
        let elapsed = now.elapsed();
        let _ = release.send(());
        peer.join().unwrap();
        assert_eq!(starting.join().unwrap(), SBFFI_ERROR);
        assert_eq!(code, SBFFI_OK);
        unsafe { impl_service_destroy(service) };
        eprintln!(
            "stop during startup took {:.6} ms",
            elapsed.as_secs_f64() * 1000.0
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "stop waited for peer: {elapsed:?}"
        );
    }
}
