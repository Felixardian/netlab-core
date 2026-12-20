// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) reason: String,
    pub(crate) etag: String,
    pub(crate) location: Option<String>,
    pub(crate) subscription: Option<SubscriptionInfo>,
    pub(crate) body: Vec<u8>,
    /// All response headers, names lowercased (ACME
    /// Replay-Nonce/Location/Link, Retry-After).
    pub(crate) headers: Vec<(String, String)>,
    /// Raw Content-Encoding, consumed by finish_response.
    pub(crate) content_encoding: String,
}

impl HttpResponse {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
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
}

pub(crate) struct H2Session {
    pub(crate) send: h2::client::SendRequest<bytes::Bytes>,
    pub(crate) task: tokio::task::AbortHandle,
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

    pub(crate) fn close_idle(&self) {
        let mut state = self.state.lock().unwrap();
        state.pools = [Pool::default(), Pool::default()];
    }
}

/// A resolved transport handle (manager.go sharedRef for tag /
/// default clients, a fresh ManagedTransport for inline and
/// legacy download_detour clients). Dropping the handle (or
/// calling `close_idle`) releases the shared ref; the pool is
/// closed only when the last active ref goes idle, mirroring
/// sharedRef.CloseIdleConnections.
pub(crate) struct HttpTransport {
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

    pub(crate) fn close_idle(&self) {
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
