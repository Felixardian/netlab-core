// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub etag: String,
    pub location: Option<String>,
    pub subscription: Option<SubscriptionInfo>,
    pub body: Vec<u8>,
    /// All response headers, names lowercased (ACME
    /// Replay-Nonce/Location/Link, Retry-After).
    pub headers: Vec<(String, String)>,
    /// Raw Content-Encoding, consumed by finish_response.
    pub(crate) content_encoding: String,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) struct PooledH1 {
    pub(crate) stream: BoxStream,
    pub(crate) buf: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct H3Session {
    pub(crate) send: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    pub(crate) _endpoint: Arc<quinn::Endpoint>,
    pub(crate) _conn: quinn::Connection,
    /// In-flight exchanges; a retired (rotated-out) session
    /// is dropped only once this reaches zero, mirroring
    /// managed_transport.go retireEpoch draining.
    pub(crate) active: Arc<std::sync::atomic::AtomicUsize>,
}

pub(crate) struct H2Session {
    pub(crate) send: h2::client::SendRequest<bytes::Bytes>,
    pub(crate) task: tokio::task::AbortHandle,
    pub(crate) active: Arc<std::sync::atomic::AtomicUsize>,
}

/// RAII in-flight marker for a pooled h2/h3 session.
pub(crate) struct ActiveGuard(Arc<std::sync::atomic::AtomicUsize>);

impl ActiveGuard {
    pub(crate) fn new(active: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self(active.clone())
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Drop for H2Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
pub(crate) struct Pool {
    pub(crate) h1: HashMap<String, Vec<PooledH1>>,
    pub(crate) h2: HashMap<String, H2Session>,
    pub(crate) h3: HashMap<String, H3Session>,
}

#[derive(Default)]
pub(crate) struct SharedState {
    /// [ordinary, resource-download] pools
    /// (managed_transport.go epoch/downloadEpoch).
    pub(crate) pools: [Pool; 2],
    pub(crate) h2_fallback: HashSet<String>,
    pub(crate) h3_broken: HashMap<String, (Instant, Duration)>,
    /// connection_rotation_interval epoch deadline
    /// (managed_transport.go transportEpoch): set by the
    /// first rotating request, after which pooled
    /// connections retire and a fresh epoch starts.
    pub(crate) epoch_deadline: Option<Instant>,
    /// Rotated-out sessions kept alive until their
    /// in-flight exchanges drain (retireEpoch).
    pub(crate) retired_h2: Vec<H2Session>,
    pub(crate) retired_h3: Vec<H3Session>,
}

/// One shared transport (manager.go sharedManagedTransport):
/// pooled connections plus version-fallback memory, shared by
/// every resolve of the same tag / the implicit default.
pub struct SharedHttpTransport {
    pub(crate) state: Mutex<SharedState>,
    pub(crate) active_refs: AtomicI32,
}

impl SharedHttpTransport {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(SharedState::default()),
            active_refs: AtomicI32::new(0),
        }
    }

    /// ManagedTransport.CloseIdleConnections / Reset
    /// (B-H4): the epoch is swapped out and only idle
    /// connections close now; sessions with in-flight
    /// exchanges retire and drain instead of being aborted
    /// mid-request (retireEpoch). The next epoch is built
    /// from scratch (rebuild(nil)), so version-fallback and
    /// h3-broken memory do not carry over.
    /// Returns (idle connections dropped now, busy
    /// sessions retired to drain): h1 idle streams plus
    /// h2/h3 sessions with no in-flight exchange.
    pub(crate) fn close_idle(&self) -> (usize, usize) {
        let mut state = self.state.lock().unwrap();
        let retired_before = state.retired_h2.len() + state.retired_h3.len();
        state
            .retired_h2
            .retain(|s| s.active.load(Ordering::SeqCst) > 0);
        state
            .retired_h3
            .retain(|s| s.active.load(Ordering::SeqCst) > 0);
        let mut dropped = retired_before - (state.retired_h2.len() + state.retired_h3.len());
        let mut busy_h2 = Vec::new();
        let mut busy_h3 = Vec::new();
        for pool in &mut state.pools {
            dropped += pool.h1.values().map(Vec::len).sum::<usize>();
            pool.h1.clear();
            for (_, session) in pool.h2.drain() {
                if session.active.load(Ordering::SeqCst) > 0 {
                    busy_h2.push(session);
                } else {
                    dropped += 1;
                }
            }
            for (_, session) in pool.h3.drain() {
                if session.active.load(Ordering::SeqCst) > 0 {
                    busy_h3.push(session);
                } else {
                    dropped += 1;
                }
            }
        }
        let retired = busy_h2.len() + busy_h3.len();
        state.retired_h2.extend(busy_h2);
        state.retired_h3.extend(busy_h3);
        state.h2_fallback.clear();
        state.h3_broken.clear();
        state.epoch_deadline = None;
        (dropped, retired)
    }

    /// managed_transport.go acquireEpoch rotation: the
    /// first rotating request arms the epoch deadline;
    /// once it passes, pooled connections retire (idle
    /// ones drop now, busy ones after their exchanges
    /// drain) and the next epoch starts. Returns whether
    /// a rotation happened. `now` is injected for tests.
    pub(crate) fn rotate_if_due(&self, interval: Duration, now: Instant) -> bool {
        if interval.is_zero() {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        state
            .retired_h2
            .retain(|s| s.active.load(Ordering::SeqCst) > 0);
        state
            .retired_h3
            .retain(|s| s.active.load(Ordering::SeqCst) > 0);
        match state.epoch_deadline {
            None => {
                state.epoch_deadline = Some(now + interval);
                false
            }
            Some(deadline) if now < deadline => false,
            Some(_) => {
                let mut retired_h2 = Vec::new();
                let mut retired_h3 = Vec::new();
                for pool in &mut state.pools {
                    pool.h1.clear();
                    retired_h2.extend(pool.h2.drain().map(|(_, s)| s));
                    retired_h3.extend(pool.h3.drain().map(|(_, s)| s));
                }
                state.retired_h2.extend(retired_h2);
                state.retired_h3.extend(retired_h3);
                state.epoch_deadline = Some(now + interval);
                true
            }
        }
    }
}

/// A resolved transport handle (manager.go sharedRef for tag /
/// default clients, a fresh ManagedTransport for inline and
/// legacy download_detour clients). Dropping the handle (or
/// calling `close_idle`) releases the shared ref; the pool is
/// closed only when the last active ref goes idle, mirroring
/// sharedRef.CloseIdleConnections.
pub struct HttpTransport {
    pub(crate) client: HttpClient,
    pub(crate) shared: Arc<SharedHttpTransport>,
    pub(crate) idle: AtomicBool,
}

impl Clone for HttpTransport {
    fn clone(&self) -> Self {
        self.shared.active_refs.fetch_add(1, Ordering::SeqCst);
        Self {
            client: self.client.clone(),
            shared: self.shared.clone(),
            idle: AtomicBool::new(false),
        }
    }
}

impl HttpTransport {
    pub(crate) fn new(client: HttpClient, shared: Arc<SharedHttpTransport>) -> Self {
        shared.active_refs.fetch_add(1, Ordering::SeqCst);
        Self {
            client,
            shared,
            idle: AtomicBool::new(false),
        }
    }

    pub fn close_idle(&self) {
        if !self.idle.swap(true, Ordering::SeqCst)
            && self.shared.active_refs.fetch_sub(1, Ordering::SeqCst) == 1
        {
            self.shared.close_idle();
        }
    }

    pub(crate) fn reactivate(&self) {
        if self.idle.swap(false, Ordering::SeqCst) {
            self.shared.active_refs.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Drop for HttpTransport {
    fn drop(&mut self) {
        self.close_idle();
    }
}

tokio::task_local! {
    /// Transport tags on the current request stack
    /// (common/httpclient/context.go loopback check).
    pub(crate) static TRANSPORT_TAGS: Vec<String>;
}
