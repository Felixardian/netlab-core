//! Engine-level task lifecycle: a [`TaskTracker`] +
//! [`CancellationToken`] pair per engine generation (the
//! tokio-util types of the same names, implemented here so
//! `common` gains no dependency). Every task spawned through
//! `spawn_scoped` inside an engine scope registers with that
//! engine's tracker: inbound listeners, accepted connections,
//! UDP workers and background services alike. Stop closes
//! the tracker (new spawns are rejected, the token cancels
//! for cooperative tasks, registered tasks are aborted),
//! waits a bounded time for the count to drain, and only
//! then shuts the runtime down — instead of relying on
//! runtime shutdown to drop tasks asynchronously while
//! their sockets/callbacks are still live.
//!
//! Also the unified UDP dispatch gate: per-inbound and
//! global concurrency caps with a bounded in-flight count
//! (no queue: excess packets drop and count), shared by the
//! TProxy, Direct and dynamic Shadowsocks UDP entrances so
//! one entrance cannot spawn unbounded per-packet tasks
//! while another serializes behind a slow forward.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Cooperative cancellation signal (tokio-util
/// `CancellationToken` analog). Clones share one state.
#[derive(Clone, Default)]
pub struct CancellationToken {
    inner: Arc<TokenInner>,
}

#[derive(Default)]
struct TokenInner {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::SeqCst);
        self.inner.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Resolve once cancelled (immediately if already).
    pub async fn cancelled(&self) {
        loop {
            // Register before checking so a cancel landing
            // between the check and the wait is not lost.
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

struct TrackerState {
    closed: bool,
    next_id: u64,
    /// Registered tasks; `None` between registration and the
    /// spawn returning its abort handle.
    handles: HashMap<u64, Option<tokio::task::AbortHandle>>,
}

/// Registry of one engine generation's spawned tasks.
pub struct TaskTracker {
    state: Mutex<TrackerState>,
    empty: tokio::sync::Notify,
    token: CancellationToken,
}

impl Default for TaskTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskTracker {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(TrackerState {
                closed: false,
                next_id: 0,
                handles: HashMap::new(),
            }),
            empty: tokio::sync::Notify::new(),
            token: CancellationToken::new(),
        }
    }

    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    pub fn is_closed(&self) -> bool {
        self.state.lock().unwrap().closed
    }

    pub fn task_count(&self) -> usize {
        self.state.lock().unwrap().handles.len()
    }

    /// Reserve a slot for a task about to spawn. `None` when
    /// closed: the caller must not run the future (stop has
    /// begun; new work is rejected).
    pub(crate) fn register(self: &Arc<Self>) -> Option<TaskGuard> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return None;
        }
        let id = state.next_id;
        state.next_id += 1;
        state.handles.insert(id, None);
        Some(TaskGuard {
            tracker: self.clone(),
            id,
        })
    }

    /// Attach the spawned task's abort handle. If the task
    /// already finished (guard dropped) this is a no-op; if
    /// the tracker closed meanwhile, abort immediately.
    pub(crate) fn attach(&self, id: u64, handle: tokio::task::AbortHandle) {
        let abort = {
            let mut state = self.state.lock().unwrap();
            let closed = state.closed;
            match state.handles.get_mut(&id) {
                Some(slot) => {
                    if closed {
                        true
                    } else {
                        *slot = Some(handle.clone());
                        false
                    }
                }
                None => false,
            }
        };
        if abort {
            handle.abort();
        }
    }

    fn finish(&self, id: u64) {
        let empty = {
            let mut state = self.state.lock().unwrap();
            state.handles.remove(&id);
            state.handles.is_empty()
        };
        if empty {
            self.empty.notify_waiters();
        }
    }

    /// Close the generation: reject new spawns, cancel the
    /// token for cooperative tasks, abort registered tasks.
    /// Idempotent.
    pub fn close(&self) {
        let handles: Vec<tokio::task::AbortHandle> = {
            let mut state = self.state.lock().unwrap();
            state.closed = true;
            state.handles.values().flatten().cloned().collect()
        };
        self.token.cancel();
        for handle in handles {
            handle.abort();
        }
    }

    /// Wait until every registered task has finished.
    pub async fn wait(&self) {
        loop {
            let notified = self.empty.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.task_count() == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// RAII registration held by the task future; dropping it
/// (completion, abort or panic) deregisters the task.
pub(crate) struct TaskGuard {
    tracker: Arc<TaskTracker>,
    id: u64,
}

impl TaskGuard {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.tracker.finish(self.id);
    }
}

/// Per-inbound UDP dispatch concurrency cap. Excess packets
/// drop (counted) instead of queueing: UDP has no sender
/// backpressure to apply, and an unbounded queue only moves
/// the memory growth.
pub struct UdpGate {
    semaphore: Arc<tokio::sync::Semaphore>,
    dropped: AtomicU64,
}

impl UdpGate {
    pub fn new(limit: usize) -> Self {
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(limit)),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::SeqCst)
    }

    fn try_acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        match self.semaphore.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::SeqCst);
                None
            }
        }
    }
}

/// Held for the duration of one packet's forwarding; dropping
/// releases both the per-inbound and global slots.
pub struct UdpPermit {
    _local: tokio::sync::OwnedSemaphorePermit,
    _global: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// Unified UDP entrance scheduling: one packet may forward
/// only with both a per-inbound slot and a slot from the
/// engine-global gate (in the current engine scope), and
/// never after the engine generation closed (stop rejects
/// new work). `None` = drop the packet; the drop is counted
/// on the gate that refused it.
pub fn udp_dispatch_permit(local: &Arc<UdpGate>) -> Option<UdpPermit> {
    let scope = crate::scope::current_engine_scope();
    if let Some(scope) = &scope {
        if scope.tasks_closed() {
            local.dropped.fetch_add(1, Ordering::SeqCst);
            return None;
        }
    }
    let local_permit = local.try_acquire()?;
    let global_permit = match &scope {
        Some(scope) => Some(scope.udp_global_gate().try_acquire()?),
        None => None,
    };
    Some(UdpPermit {
        _local: local_permit,
        _global: global_permit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tracker_close_aborts_and_rejects() {
        let tracker = Arc::new(TaskTracker::new());
        let guard = tracker.register().unwrap();
        let id = guard.id();
        let handle = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        tracker.attach(id, handle.abort_handle());
        assert_eq!(tracker.task_count(), 1);
        tracker.close();
        assert!(tracker.token().is_cancelled());
        assert!(tracker.register().is_none(), "closed rejects new tasks");
        tokio::time::timeout(std::time::Duration::from_secs(2), tracker.wait())
            .await
            .expect("aborted task deregisters");
        assert_eq!(tracker.task_count(), 0);
    }

    #[tokio::test]
    async fn udp_gate_caps_and_counts_drops() {
        let local = Arc::new(UdpGate::new(1));
        let permit = udp_dispatch_permit(&local).expect("first packet admitted");
        assert!(
            udp_dispatch_permit(&local).is_none(),
            "second over cap drops"
        );
        assert_eq!(local.dropped(), 1);
        drop(permit);
        assert!(udp_dispatch_permit(&local).is_some(), "slot released");
    }
}
