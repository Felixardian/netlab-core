//! Per-engine scope: NTP-corrected clock + certificate root
//! store (official: sing `common/ntp` TimeService and
//! `adapter.CertificateStore`, both registered per box in
//! `box.go` and read by consumers through the box context —
//! `ntp.TimeFuncFromContext`, `adapter.RootPoolFromContext`).
//!
//! The Rust analog of the Go box context is [`EngineScope`]:
//! one instance per engine, carried in a task-local while
//! engine work runs and captured explicitly into long-lived
//! objects that outlive the dial task (TLS verifiers). Tasks
//! spawned from engine work must go through [`spawn_scoped`]
//! so the scope propagates like a Go context; a plain
//! `tokio::spawn` drops it and consumers fall back to the
//! system clock / system roots, which is exactly the
//! official nil-context behavior (no TimeService registered,
//! nil RootCAs = system pool) — never another engine's
//! offset or store. There is no process-global slot: two
//! engines in one process keep separate offsets and stores,
//! and the last engine to start no longer wins.

use common::error::CoreError;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Root-pool provider installed into an [`EngineScope`] by
/// the engine (tls::cert_store::CertificateStore).
/// Defined here so `common` does not depend on `transport`.
pub trait CertRootsProvider: Send + Sync {
    /// Current root DER list (`adapter.CertificateStore.Pool`).
    fn roots(&self) -> Result<Arc<Vec<Vec<u8>>>, CoreError>;
    /// True for a plain system store with no custom roots
    /// (the only store a platform TLS engine that reads the
    /// OS bundle itself may substitute for).
    fn is_plain_system(&self) -> bool;
}

/// One engine's NTP clock offset state (sing `common/ntp`
/// Service offset). Written by that engine's NTP sync only.
#[derive(Debug, Default)]
pub struct TimeOffsetState {
    offset_nanos: AtomicI64,
    has_offset: AtomicBool,
}

impl TimeOffsetState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install (or clear, with `None`) the NTP clock offset.
    pub fn set_offset_nanos(&self, offset: Option<i64>) {
        match offset {
            Some(nanos) => {
                self.offset_nanos.store(nanos, Ordering::SeqCst);
                self.has_offset.store(true, Ordering::SeqCst);
            }
            None => {
                self.offset_nanos.store(0, Ordering::SeqCst);
                self.has_offset.store(false, Ordering::SeqCst);
            }
        }
    }

    /// Last synced offset in nanoseconds, if any sync happened.
    pub fn offset_nanos(&self) -> Option<i64> {
        if self.has_offset.load(Ordering::SeqCst) {
            Some(self.offset_nanos.load(Ordering::SeqCst))
        } else {
            None
        }
    }

    /// Upstream `TimeService.TimeFunc`: system time plus the
    /// NTP offset; plain system time before the first sync.
    pub fn time_now(&self) -> SystemTime {
        apply_offset(SystemTime::now(), self.offset_nanos.load(Ordering::SeqCst))
    }

    /// Corrected Unix seconds (0 before epoch, saturating).
    pub fn unix_now_secs(&self) -> u64 {
        self.time_now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Corrected Unix nanoseconds since epoch (0 before epoch).
    pub fn unix_now_nanos(&self) -> u128 {
        self.time_now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }
}

struct EngineScopeInner {
    id: u64,
    time: TimeOffsetState,
    logger: Option<Arc<common::Logger>>,
    cert_store: RwLock<Option<Arc<dyn CertRootsProvider>>>,
    /// Task registry + cancellation for the current engine
    /// generation; replaced on restart after a close.
    tasks: RwLock<Arc<crate::tasks::TaskTracker>>,
    /// Engine-global UDP dispatch concurrency gate.
    udp_global: Arc<crate::tasks::AdmissionGate>,
    /// Engine-global connection-accept admission gate.
    accept_global: Arc<crate::tasks::AdmissionGate>,
    /// Runtime handle captured from scoped engine work, so
    /// synchronous host callbacks (interface update ->
    /// ResetNetwork) can spawn onto the engine runtime from
    /// threads with no current runtime.
    runtime_handle: RwLock<Option<tokio::runtime::Handle>>,
}

/// Per-engine context scope (see module docs). Cheap to
/// clone; all clones share the same offset/store state, so
/// an NTP sync or store hot-reload is visible to every
/// consumer that captured the scope earlier.
#[derive(Clone)]
pub struct EngineScope {
    inner: Arc<EngineScopeInner>,
}

impl std::fmt::Debug for EngineScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineScope")
            .field("offset_nanos", &self.inner.time.offset_nanos())
            .field(
                "cert_store_installed",
                &self.inner.cert_store.read().unwrap().is_some(),
            )
            .finish()
    }
}

impl Default for EngineScope {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineScope {
    pub fn new() -> Self {
        Self::with_logger(None)
    }

    /// Propagate the engine's own log policy to lower-level dialers.
    pub fn with_logger(logger: Option<Arc<common::Logger>>) -> Self {
        Self {
            inner: Arc::new(EngineScopeInner {
                logger,
                id: {
                    static NEXT: std::sync::atomic::AtomicU64 =
                        std::sync::atomic::AtomicU64::new(1);
                    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                },
                time: TimeOffsetState::new(),
                cert_store: RwLock::new(None),
                tasks: RwLock::new(Arc::new(crate::tasks::TaskTracker::new())),
                udp_global: Arc::new(crate::tasks::AdmissionGate::new(
                    crate::tasks::UDP_GLOBAL_LIMIT,
                )),
                accept_global: Arc::new(crate::tasks::AdmissionGate::new(
                    crate::tasks::ACCEPT_GLOBAL_LIMIT,
                )),
                runtime_handle: RwLock::new(None),
            }),
        }
    }

    pub fn logger(&self) -> Option<&common::Logger> {
        self.inner.logger.as_deref()
    }

    /// Unique per-engine identity (registry isolation).
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Install this engine's certificate store (box.go
    /// `service.MustRegister[adapter.CertificateStore]`).
    /// Replaces only this engine's store.
    pub fn set_cert_store(&self, store: Option<Arc<dyn CertRootsProvider>>) {
        *self.inner.cert_store.write().unwrap() = store;
    }

    pub fn cert_store(&self) -> Option<Arc<dyn CertRootsProvider>> {
        self.inner.cert_store.read().unwrap().clone()
    }

    pub fn set_time_offset_nanos(&self, offset: Option<i64>) {
        self.inner.time.set_offset_nanos(offset);
    }

    pub fn time_offset_nanos(&self) -> Option<i64> {
        self.inner.time.offset_nanos()
    }

    pub fn time_now(&self) -> SystemTime {
        self.inner.time.time_now()
    }

    pub fn unix_now_secs(&self) -> u64 {
        self.inner.time.unix_now_secs()
    }

    pub fn unix_now_nanos(&self) -> u128 {
        self.inner.time.unix_now_nanos()
    }

    /// Current generation's task tracker.
    pub fn task_tracker(&self) -> Arc<crate::tasks::TaskTracker> {
        self.inner.tasks.read().unwrap().clone()
    }

    /// Generation cancellation token (cooperative stop).
    pub fn cancellation_token(&self) -> crate::tasks::CancellationToken {
        self.task_tracker().token()
    }

    pub fn tasks_closed(&self) -> bool {
        self.task_tracker().is_closed()
    }

    /// Remember the runtime scoped work runs on (called by
    /// [`with_engine_scope`]).
    pub fn capture_runtime_handle(&self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            *self.inner.runtime_handle.write().unwrap() = Some(handle);
        }
    }

    /// Residual task labels of the current generation
    /// (spawn site + age), for drain timeout reports.
    pub fn residual_task_labels(&self) -> Vec<String> {
        self.task_tracker().residual_labels()
    }

    /// [`spawn_scoped`] for synchronous callers with no
    /// current runtime (host interface callbacks): spawn on
    /// the captured engine runtime with this scope current
    /// and tracker-registered. None when no scoped work has
    /// run yet (engine not started) or stop has begun.
    #[track_caller]
    pub fn spawn_scoped<F>(&self, future: F) -> Option<tokio::task::JoinHandle<F::Output>>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let handle = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.inner.runtime_handle.read().unwrap().clone())?;
        let tracker = self.task_tracker();
        let guard = tracker.register()?;
        let id = guard.id();
        let scope = self.clone();
        let join = handle.spawn(CURRENT_SCOPE.scope(
            Some(ScopeBinding {
                scope,
                tracker: tracker.clone(),
            }),
            async move {
                let _guard = guard;
                future.await
            },
        ));
        tracker.attach(id, join.abort_handle());
        Some(join)
    }

    pub fn task_count(&self) -> usize {
        self.task_tracker().task_count()
    }

    /// Begin stop for this generation: reject new spawns,
    /// cancel the token, abort registered tasks. Callers
    /// then `wait_tasks` bounded before runtime shutdown.
    pub fn close_tasks(&self) {
        self.task_tracker().close();
    }

    /// Bounded wait for registered tasks to drain; false on
    /// timeout (tasks still registered).
    pub async fn wait_tasks(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.task_tracker().wait())
            .await
            .is_ok()
    }

    /// Restart after a close: install a fresh generation so
    /// new spawns are admitted again. No-op while the current
    /// generation is still open.
    pub fn reset_tasks(&self) {
        let mut tasks = self.inner.tasks.write().unwrap();
        if tasks.is_closed() {
            *tasks = Arc::new(crate::tasks::TaskTracker::new());
        }
    }

    pub(crate) fn udp_global_gate(&self) -> Arc<crate::tasks::AdmissionGate> {
        self.inner.udp_global.clone()
    }

    pub(crate) fn accept_global_gate(&self) -> Arc<crate::tasks::AdmissionGate> {
        self.inner.accept_global.clone()
    }

    /// Run a synchronous closure with this scope installed
    /// (verifier callbacks that run on a foreign task, e.g.
    /// the QUIC driver, where no task-local is present).
    pub fn sync_scope<R>(&self, f: impl FnOnce() -> R) -> R {
        CURRENT_SCOPE.sync_scope(Some(binding_for(self.clone())), f)
    }
}

/// Task-local scope plus the task generation (tracker)
/// the work was born into. The tracker is captured at
/// install/spawn time. Lifecycle transitions are
/// serialized (official daemon `lifecycleAccess`), so
/// after a same-engine restart installs a fresh tracker
/// the new generation owns the process globals; work
/// re-entering through an engine callback adopts that
/// current generation instead of being misjudged as a
/// residual of the closed one (see [`binding_for`]).
#[derive(Clone)]
struct ScopeBinding {
    scope: EngineScope,
    tracker: Arc<crate::tasks::TaskTracker>,
}

tokio::task_local! {
    static CURRENT_SCOPE: Option<ScopeBinding>;
}

fn current_binding() -> Option<ScopeBinding> {
    CURRENT_SCOPE
        .try_with(|binding| binding.clone())
        .ok()
        .flatten()
}

/// The binding work should run under now: if the birth
/// generation closed and the scope has since reset to a
/// fresh open generation (restart), adopt the current
/// generation — serialized lifecycle means it owns the
/// globals, and pooled/singleflight/manager work that
/// outlived the restart must not be misjudged residual.
/// While the current generation is itself closed
/// (stopping, no restart yet) the birth binding stands,
/// so spawn rejection during stop is unchanged.
fn effective_binding(binding: ScopeBinding) -> ScopeBinding {
    if binding.tracker.is_closed() {
        let current = binding.scope.task_tracker();
        if !current.is_closed() && !Arc::ptr_eq(&current, &binding.tracker) {
            return ScopeBinding {
                scope: binding.scope.clone(),
                tracker: current,
            };
        }
    }
    binding
}

/// Binding for installing `scope` here: work already
/// running in this same scope keeps its generation
/// (adopting the restarted one per [`effective_binding`]
/// when its birth generation closed); fresh work
/// captures the scope's current tracker.
fn binding_for(scope: EngineScope) -> ScopeBinding {
    if let Some(current) = current_binding() {
        if current.scope.id() == scope.id() {
            return effective_binding(current);
        }
    }
    let tracker = scope.task_tracker();
    ScopeBinding { scope, tracker }
}

/// The scope of the engine whose work is running on this
/// task, if any. `None` is the official nil-context case:
/// system clock, system roots.
pub fn current_engine_scope() -> Option<EngineScope> {
    current_binding().map(|binding| binding.scope)
}

/// True when the current task's birth generation has been
/// closed by stop and no restarted generation has been
/// adopted. `false` with no scope (nil-context work
/// cannot be attributed to a generation). Diagnostic
/// only: egress is gated by the serialized lifecycle
/// state, not by birth generation.
pub fn current_scope_tasks_closed() -> bool {
    current_binding().is_some_and(|binding| binding.tracker.is_closed())
}

/// Run `future` with `scope` as the current engine scope.
/// The future is type-erased: a generic wrapper here breaks
/// Send inference in the engine's dial graph (same reason
/// as tls::tls::with_ech_config_query).
pub async fn with_engine_scope<'a, T>(
    scope: EngineScope,
    future: Pin<Box<dyn Future<Output = T> + Send + 'a>>,
) -> T {
    scope.capture_runtime_handle();
    CURRENT_SCOPE.scope(Some(binding_for(scope)), future).await
}

/// Like [`with_engine_scope`] for a captured optional scope
/// (dedicated-thread runtimes: endpoint stack, xhttp
/// packet-up, WireGuard transport).
pub async fn with_engine_scope_opt<'a, T>(
    scope: Option<EngineScope>,
    future: Pin<Box<dyn Future<Output = T> + Send + 'a>>,
) -> T {
    CURRENT_SCOPE.scope(scope.map(binding_for), future).await
}

/// Non-`Send` form of [`with_engine_scope_opt`] for
/// LocalSet runtimes (xhttp packet-up dial recursion).
pub async fn with_engine_scope_opt_local<F: Future>(
    scope: Option<EngineScope>,
    future: F,
) -> F::Output {
    CURRENT_SCOPE.scope(scope.map(binding_for), future).await
}

/// `tokio::task::spawn_local` that propagates the current
/// engine scope (LocalSet analog of [`spawn_scoped`]).
#[track_caller]
pub fn spawn_local_scoped<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + 'static,
    F::Output: 'static,
{
    let binding = current_binding().map(effective_binding);
    match binding.as_ref().and_then(|binding| {
        // Register in the effective generation: after a
        // restart that is the new open generation, not
        // the closed birth one.
        binding
            .tracker
            .register()
            .map(|guard| (binding.clone(), guard))
    }) {
        Some((binding, guard)) => {
            let tracker = binding.tracker.clone();
            let id = guard.id();
            let handle = tokio::task::spawn_local(CURRENT_SCOPE.scope(Some(binding), async move {
                let _guard = guard;
                future.await
            }));
            tracker.attach(id, handle.abort_handle());
            handle
        }
        None if binding.is_some() => {
            // Stop begun: reject new work without polling it.
            let handle = tokio::task::spawn_local(std::future::pending());
            handle.abort();
            handle
        }
        None => tokio::task::spawn_local(CURRENT_SCOPE.scope(None, future)),
    }
}

/// `tokio::spawn` that propagates the current engine scope
/// into the spawned task (Go context propagation analog).
/// All engine/proto/endpoint/transport spawns go through
/// here; see module docs.
#[track_caller]
pub fn spawn_scoped<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let binding = current_binding().map(effective_binding);
    match binding.as_ref().and_then(|binding| {
        // Effective-generation registration, as
        // spawn_local_scoped.
        binding
            .tracker
            .register()
            .map(|guard| (binding.clone(), guard))
    }) {
        Some((binding, guard)) => {
            let tracker = binding.tracker.clone();
            let id = guard.id();
            let handle = tokio::spawn(CURRENT_SCOPE.scope(Some(binding), async move {
                let _guard = guard;
                future.await
            }));
            tracker.attach(id, handle.abort_handle());
            handle
        }
        None if binding.is_some() => {
            // Stop begun: reject new work without polling it.
            let handle = tokio::spawn(std::future::pending());
            handle.abort();
            handle
        }
        None => tokio::spawn(CURRENT_SCOPE.scope(None, future)),
    }
}

pub fn apply_offset(now: SystemTime, offset_nanos: i64) -> SystemTime {
    // Checked: a bogus NTP server can report an offset near
    // the i64-nanosecond range; upstream time.Add saturates
    // instead of panicking.
    if offset_nanos >= 0 {
        now.checked_add(Duration::from_nanos(offset_nanos as u64))
            .unwrap_or(now)
    } else {
        let sub = Duration::from_nanos(offset_nanos.unsigned_abs());
        match now.duration_since(UNIX_EPOCH) {
            Ok(since) if since >= sub => now - sub,
            _ => UNIX_EPOCH,
        }
    }
}

/// Corrected time for the current task's engine scope;
/// plain system time with no scope (official: no
/// TimeService in context).
pub fn time_now() -> SystemTime {
    match current_engine_scope() {
        Some(scope) => scope.time_now(),
        None => SystemTime::now(),
    }
}

/// Last synced offset of the current task's engine scope.
pub fn time_offset_nanos() -> Option<i64> {
    current_engine_scope().and_then(|scope| scope.time_offset_nanos())
}

/// Corrected Unix seconds for the current scope.
pub fn unix_now_secs() -> u64 {
    time_now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Corrected Unix nanoseconds for the current scope.
pub fn unix_now_nanos() -> u128 {
    time_now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offset_applies_and_clears_per_scope() {
        let scope = EngineScope::new();
        assert_eq!(scope.time_offset_nanos(), None);
        let plain = scope.unix_now_secs() as i64;
        scope.set_time_offset_nanos(Some(3600 * 1_000_000_000));
        assert_eq!(scope.time_offset_nanos(), Some(3_600_000_000_000));
        let shifted = scope.unix_now_secs() as i64;
        assert!((shifted - plain - 3600).abs() <= 1, "{plain} -> {shifted}");
        scope.set_time_offset_nanos(Some(-3600 * 1_000_000_000));
        let back = scope.unix_now_secs() as i64;
        assert!((plain - back - 3600).abs() <= 1, "{plain} -> {back}");
        scope.set_time_offset_nanos(None);
        assert_eq!(scope.time_offset_nanos(), None);
    }

    #[test]
    fn scopes_are_isolated() {
        // Two engines in one process: neither offset nor
        // store leaks into the other (the old process-global
        // slots made the last engine to start/sync win).
        let a = EngineScope::new();
        let b = EngineScope::new();
        a.set_time_offset_nanos(Some(3600 * 1_000_000_000));
        b.set_time_offset_nanos(Some(-3600 * 1_000_000_000));
        assert_eq!(a.time_offset_nanos(), Some(3_600_000_000_000));
        assert_eq!(b.time_offset_nanos(), Some(-3_600_000_000_000));
        assert!((a.unix_now_secs() as i64 - b.unix_now_secs() as i64 - 7200).abs() <= 1);

        struct Roots(Vec<Vec<u8>>);
        impl CertRootsProvider for Roots {
            fn roots(&self) -> Result<Arc<Vec<Vec<u8>>>, CoreError> {
                Ok(Arc::new(self.0.clone()))
            }
            fn is_plain_system(&self) -> bool {
                false
            }
        }
        a.set_cert_store(Some(Arc::new(Roots(vec![vec![1, 2, 3]]))));
        assert_eq!(
            a.cert_store().unwrap().roots().unwrap().as_slice(),
            &[vec![1, 2, 3]]
        );
        assert!(b.cert_store().is_none());
        // Clearing one engine's store leaves the other's.
        b.set_cert_store(Some(Arc::new(Roots(vec![vec![9]]))));
        a.set_cert_store(None);
        assert!(a.cert_store().is_none());
        assert_eq!(
            b.cert_store().unwrap().roots().unwrap().as_slice(),
            &[vec![9]]
        );
    }

    #[tokio::test]
    async fn scope_propagates_through_spawn_scoped_only() {
        let scope = EngineScope::new();
        scope.set_time_offset_nanos(Some(3600 * 1_000_000_000));
        let plain = unix_now_secs() as i64;
        with_engine_scope(
            scope.clone(),
            Box::pin(async move {
                assert_eq!(time_offset_nanos(), Some(3_600_000_000_000));
                let shifted = unix_now_secs() as i64;
                assert!((shifted - plain - 3600).abs() <= 1);
                // Scoped spawn inherits; plain spawn does not
                // (nil-context fallback, never another engine).
                let inherited = spawn_scoped(async { time_offset_nanos() }).await.unwrap();
                assert_eq!(inherited, Some(3_600_000_000_000));
                let dropped = tokio::spawn(async { time_offset_nanos() }).await.unwrap();
                assert_eq!(dropped, None);
            }),
        )
        .await;
        assert_eq!(time_offset_nanos(), None);
    }

    /// A task wedged in a closed generation still sees
    /// its birth generation closed after the scope resets
    /// (it never re-enters), and its spawn-site label is
    /// recorded for drain timeout reports. Re-entering
    /// work adopts the new generation instead — see
    /// `reentering_work_adopts_restarted_generation`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn residual_task_stays_closed_after_reset_and_is_labelled() {
        let scope = EngineScope::new();
        // Blocking poll: abort cannot interrupt it, like a
        // residual task wedged past the drain bound.
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task_release = release.clone();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<bool>();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        with_engine_scope(
            scope.clone(),
            Box::pin(async move {
                let _task = spawn_scoped(async move {
                    let _ = entered_tx.send(());
                    while !task_release.load(std::sync::atomic::Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    let _ = seen_tx.send(current_scope_tasks_closed());
                });
            }),
        )
        .await;
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("residual task entered");
        let labels = scope.residual_task_labels();
        assert_eq!(labels.len(), 1, "{labels:?}");
        assert!(
            labels[0].contains("scope.rs:") && labels[0].contains("age="),
            "label names spawn site and age: {labels:?}"
        );
        scope.close_tasks();
        scope.reset_tasks();
        assert!(!scope.tasks_closed(), "new generation is open");
        release.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            seen_rx.await.unwrap(),
            "wedged task lost its birth generation"
        );
    }

    /// Work carrying a closed generation's binding that
    /// re-enters through the engine (manager callback,
    /// pooled dial, singleflight follower) after a
    /// restart adopts the new generation: not closed,
    /// and its spawns register and run instead of being
    /// dropped as residual.
    #[tokio::test]
    async fn reentering_work_adopts_restarted_generation() {
        let scope = EngineScope::new();
        with_engine_scope(
            scope.clone(),
            Box::pin(async move {
                assert!(!current_scope_tasks_closed());
                scope.close_tasks();
                assert!(current_scope_tasks_closed());
                // Stopping, no restart yet: spawn rejected.
                let dropped = spawn_scoped(async { 1 }).await;
                assert!(dropped.is_err(), "spawn during stop must not run");
                scope.reset_tasks();
                // Re-entry adopts the restarted generation.
                with_engine_scope(
                    scope.clone(),
                    Box::pin(async {
                        assert!(!current_scope_tasks_closed());
                        let ran = spawn_scoped(async { 2 }).await.unwrap();
                        assert_eq!(ran, 2);
                    }),
                )
                .await;
                // Direct spawn from the old binding also
                // registers in the new generation.
                let ran = spawn_scoped(async { 3 }).await.unwrap();
                assert_eq!(ran, 3);
            }),
        )
        .await;
    }

    #[test]
    fn apply_offset_clamps_before_epoch() {
        let t = apply_offset(UNIX_EPOCH, -5_000_000_000);
        assert_eq!(t, UNIX_EPOCH);
        let t = apply_offset(UNIX_EPOCH, 1_500_000_000);
        assert_eq!(t.duration_since(UNIX_EPOCH).unwrap().as_millis(), 1500);
    }
}
