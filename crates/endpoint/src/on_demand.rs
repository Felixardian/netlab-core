//! On-demand endpoint controller (official SBR:
//! `adapter/endpoint/on_demand.go` OnDemandController).
//!
//! Semantics: keep-idle policy defaults to true (endpoint
//! referenced); when the reference manager sets keep-idle
//! false and no activity lease or raw-packet grace window
//! (30s) remains, the suspend callback runs; acquiring a
//! lease, restoring keep-idle, or a packet wake runs resume.
//! Suspend returning false defers until `notify_suspendable`.
//! Disabled controllers are no-ops. Keep-idle is driven by
//! the engine reference manager (route/reference.go):
//! referenced on-demand endpoints stay up, unreferenced
//! ones suspend once leases drain.

use adapter::PacketConn;
use common::{BoxStream, CoreError, UdpAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const DEFAULT_PACKET_GRACE: Duration = Duration::from_secs(30);

type Callback = Arc<dyn Fn() -> bool + Send + Sync>;

struct State {
    keep_idle: bool,
    active: usize,
    grace_active: bool,
    grace_gen: u64,
    suspended: bool,
    suspend_retry_pending: bool,
    closed: bool,
}

pub struct OnDemandController {
    enabled: bool,
    packet_grace: Duration,
    suspend: Callback,
    resume: Arc<dyn Fn() + Send + Sync>,
    state: Mutex<State>,
    serialize: Option<Mutex<()>>,
}

/// Activity lease; dropping it may trigger suspension.
pub struct OnDemandLease {
    controller: Option<Arc<OnDemandController>>,
}

impl Drop for OnDemandLease {
    fn drop(&mut self) {
        if let Some(controller) = self.controller.take() {
            controller.release();
        }
    }
}

impl OnDemandController {
    pub fn new(
        enabled: bool,
        suspend: impl Fn() -> bool + Send + Sync + 'static,
        resume: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::with_grace(enabled, DEFAULT_PACKET_GRACE, suspend, resume)
    }

    /// For non-reentrant, synchronous network transitions. A racing
    /// acquisition must wait for suspension *and* the subsequent wakeup.
    #[cfg(feature = "with_tailscale")]
    pub(crate) fn serialized(
        enabled: bool,
        suspend: impl Fn() -> bool + Send + Sync + 'static,
        resume: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Self> {
        let mut controller = Self::new(enabled, suspend, resume);
        Arc::get_mut(&mut controller).unwrap().serialize = Some(Mutex::new(()));
        controller
    }

    pub fn with_grace(
        enabled: bool,
        packet_grace: Duration,
        suspend: impl Fn() -> bool + Send + Sync + 'static,
        resume: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            enabled,
            packet_grace,
            suspend: Arc::new(suspend),
            resume: Arc::new(resume),
            serialize: None,
            state: Mutex::new(State {
                keep_idle: true,
                active: 0,
                grace_active: false,
                grace_gen: 0,
                suspended: false,
                suspend_retry_pending: false,
                closed: false,
            }),
        })
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn keep_idle(&self) -> bool {
        if !self.enabled {
            return true;
        }
        self.state.lock().unwrap().keep_idle
    }

    pub fn suspended(&self) -> bool {
        self.state.lock().unwrap().suspended
    }

    /// Run suspend/resume transitions implied by current
    /// state. Callbacks run outside the lock; state is
    /// re-checked afterwards (official drainer loop).
    fn reconcile(self: &Arc<Self>) {
        let _guard = self.serialize.as_ref().map(|lock| lock.lock().unwrap());
        loop {
            enum Action {
                Suspend,
                Resume,
                None,
            }
            let action = {
                let state = self.state.lock().unwrap();
                if state.closed || !self.enabled {
                    Action::None
                } else if state.suspended
                    && (state.keep_idle || state.active > 0 || state.grace_active)
                {
                    Action::Resume
                } else if !state.suspended
                    && !state.keep_idle
                    && state.active == 0
                    && !state.grace_active
                    && !state.suspend_retry_pending
                {
                    Action::Suspend
                } else {
                    Action::None
                }
            };
            match action {
                Action::None => return,
                Action::Resume => {
                    (self.resume)();
                    self.state.lock().unwrap().suspended = false;
                }
                Action::Suspend => {
                    if (self.suspend)() {
                        self.state.lock().unwrap().suspended = true;
                    } else {
                        // Backend not suspendable yet; retry on
                        // notify_suspendable (official).
                        self.state.lock().unwrap().suspend_retry_pending = true;
                        return;
                    }
                }
            }
        }
    }

    pub fn set_keep_idle_connections(self: &Arc<Self>, keep: bool) {
        if !self.enabled {
            return;
        }
        {
            let mut state = self.state.lock().unwrap();
            if state.closed {
                return;
            }
            state.keep_idle = keep;
            if keep {
                state.grace_active = false;
                state.grace_gen += 1;
                state.suspend_retry_pending = false;
            }
        }
        self.reconcile();
    }

    /// Acquire an activity lease, resuming if suspended.
    /// None when closed (disabled returns an inert lease).
    pub fn acquire(self: &Arc<Self>) -> Option<OnDemandLease> {
        if !self.enabled {
            return Some(OnDemandLease { controller: None });
        }
        {
            let mut state = self.state.lock().unwrap();
            if state.closed {
                return None;
            }
            state.active += 1;
            state.suspend_retry_pending = false;
        }
        self.reconcile();
        Some(OnDemandLease {
            controller: Some(self.clone()),
        })
    }

    fn release(self: &Arc<Self>) {
        {
            let mut state = self.state.lock().unwrap();
            state.active = state.active.saturating_sub(1);
        }
        self.reconcile();
    }

    /// Raw packet activity with no lease owner: arms the
    /// grace window when unreferenced and wakes a suspended
    /// endpoint when `request_resume` (official TouchPacket
    /// with ResumeOnPacket for WireGuard).
    pub fn touch_packet(self: &Arc<Self>, request_resume: bool) {
        if !self.enabled {
            return;
        }
        let gen = {
            let mut state = self.state.lock().unwrap();
            if state.closed {
                return;
            }
            state.suspend_retry_pending = false;
            if !state.keep_idle && state.active == 0 {
                state.grace_active = true;
                state.grace_gen += 1;
                Some(state.grace_gen)
            } else {
                None
            }
        };
        if let Some(gen) = gen {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let controller = self.clone();
                let grace = self.packet_grace;
                handle.spawn(async move {
                    tokio::time::sleep(grace).await;
                    {
                        let mut state = controller.state.lock().unwrap();
                        if state.grace_gen != gen {
                            return;
                        }
                        state.grace_active = false;
                    }
                    controller.reconcile();
                });
            }
        }
        if request_resume {
            // Packet wake: resume even while grace runs.
            let was_suspended = self.state.lock().unwrap().suspended;
            if was_suspended {
                (self.resume)();
                self.state.lock().unwrap().suspended = false;
            }
        }
        self.reconcile();
    }

    pub fn notify_suspendable(self: &Arc<Self>) {
        if !self.enabled {
            return;
        }
        self.state.lock().unwrap().suspend_retry_pending = false;
        self.reconcile();
    }

    pub fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        state.grace_active = false;
        state.grace_gen += 1;
    }
}

/// Stream holding an activity lease for its lifetime
/// (official WrapConn).
pub struct LeaseStream<L = OnDemandLease> {
    pub inner: BoxStream,
    pub _lease: L,
}

impl<L: Unpin> tokio::io::AsyncRead for LeaseStream<L> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<L: Unpin> tokio::io::AsyncWrite for LeaseStream<L> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Packet conn holding an activity lease (official
/// WrapPacketConn).
pub struct LeasePacketConn {
    pub inner: PacketConn,
    pub _lease: OnDemandLease,
}

impl adapter::PacketConnection for LeasePacketConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_to(payload, dst)
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.recv_from()
    }
    fn send_batch<'a>(
        &'a self,
        packets: &'a [(UdpAddr, Vec<u8>)],
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_batch(packets)
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> adapter::BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        self.inner.recv_batch(max)
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.try_recv_from()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn controller(
        enabled: bool,
        grace: Duration,
    ) -> (Arc<OnDemandController>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let suspends = Arc::new(AtomicUsize::new(0));
        let resumes = Arc::new(AtomicUsize::new(0));
        let s = suspends.clone();
        let r = resumes.clone();
        let ctrl = OnDemandController::with_grace(
            enabled,
            grace,
            move || {
                s.fetch_add(1, Ordering::SeqCst);
                true
            },
            move || {
                r.fetch_add(1, Ordering::SeqCst);
            },
        );
        (ctrl, suspends, resumes)
    }

    #[test]
    fn disabled_is_noop() {
        let (ctrl, suspends, _) = controller(false, Duration::from_millis(10));
        ctrl.set_keep_idle_connections(false);
        let _lease = ctrl.acquire().unwrap();
        assert_eq!(suspends.load(Ordering::SeqCst), 0);
        assert!(ctrl.keep_idle());
    }

    #[test]
    fn suspend_defers_until_last_lease_and_resumes_on_acquire() {
        let (ctrl, suspends, resumes) = controller(true, Duration::from_millis(10));
        let lease1 = ctrl.acquire().unwrap();
        let lease2 = ctrl.acquire().unwrap();
        ctrl.set_keep_idle_connections(false);
        ctrl.set_keep_idle_connections(false);
        assert_eq!(suspends.load(Ordering::SeqCst), 0);
        drop(lease1);
        assert_eq!(suspends.load(Ordering::SeqCst), 0);
        drop(lease2);
        assert_eq!(suspends.load(Ordering::SeqCst), 1);
        assert!(ctrl.suspended());
        let _lease = ctrl.acquire().unwrap();
        assert_eq!(resumes.load(Ordering::SeqCst), 1);
        assert!(!ctrl.suspended());
    }

    #[test]
    fn deferred_suspend_retries_on_notify() {
        let ready = Arc::new(AtomicBool::new(false));
        let r = ready.clone();
        let ctrl = OnDemandController::with_grace(
            true,
            Duration::from_millis(10),
            move || r.load(Ordering::SeqCst),
            || {},
        );
        ctrl.set_keep_idle_connections(false);
        assert!(!ctrl.suspended());
        ready.store(true, Ordering::SeqCst);
        ctrl.notify_suspendable();
        assert!(ctrl.suspended());
        ctrl.set_keep_idle_connections(true);
        assert!(!ctrl.suspended());
    }

    #[tokio::test]
    async fn packet_grace_defers_suspend() {
        let (ctrl, suspends, _) = controller(true, Duration::from_millis(50));
        ctrl.set_keep_idle_connections(false);
        assert_eq!(suspends.load(Ordering::SeqCst), 1);
        // Packet wake resumes and arms grace.
        ctrl.touch_packet(true);
        assert!(!ctrl.suspended());
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(suspends.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(suspends.load(Ordering::SeqCst), 2);
    }
}
