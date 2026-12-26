//! Client connection pool (official transport/masque
//! pool.go over the pooled HTTP/2/3 transport): one
//! supervisor owns one pool, so a reconnect whose tunnel
//! stream died but whose HTTP connection is still alive
//! opens a fresh CONNECT stream on the pooled connection
//! instead of redialing TLS/QUIC. A pooled connection
//! older than `connection_rotation_interval` stops taking
//! new tunnels (option/http.go rotateAt/acquire); the live
//! tunnel on it is never rotated mid-session. HTTP/1.1
//! has no multiplexing and is never pooled.
//!
//! Pooling one QUIC connection across tunnel streams
//! requires demultiplexing HTTP datagrams by
//! quarter-stream-id (RFC 9297 §2.1): `DatagramRouter`
//! is the single `read_datagram` consumer per connection
//! and routes each datagram to the session that
//! registered its stream. The server uses the same router
//! so one client connection can carry sequential (or
//! concurrent) CONNECT-IP streams.

#[allow(unused_imports)]
use super::*;
use std::collections::HashMap;

/// Quarter-stream-id -> session datagram sink. The sink
/// receives the datagram payload after the
/// quarter-stream-id varint (context-id handling stays in
/// the session pump, which knows `include_context_id`).
#[derive(Default)]
pub(super) struct DatagramRouter {
    routes: std::sync::Mutex<HashMap<u64, mpsc::Sender<Vec<u8>>>>,
}

impl DatagramRouter {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(super) fn register(&self, quarter_stream_id: u64, sink: mpsc::Sender<Vec<u8>>) {
        self.routes.lock().unwrap().insert(quarter_stream_id, sink);
    }

    pub(super) fn unregister(&self, quarter_stream_id: u64) {
        self.routes.lock().unwrap().remove(&quarter_stream_id);
    }

    /// Route one raw HTTP datagram. Returns false when no
    /// live session owns its quarter-stream-id (stale
    /// datagram for a torn-down tunnel: dropped, RFC 9297
    /// datagrams are unreliable by design).
    pub(super) fn dispatch(&self, datagram: &[u8]) -> bool {
        let Some((quarter_stream_id, used)) = get_varint(datagram) else {
            return false;
        };
        let sink = self.routes.lock().unwrap().get(&quarter_stream_id).cloned();
        match sink {
            Some(sink) => sink.try_send(datagram[used..].to_vec()).is_ok(),
            None => false,
        }
    }

    fn clear(&self) {
        self.routes.lock().unwrap().clear();
    }

    #[cfg(test)]
    pub(super) fn route_count(&self) -> usize {
        self.routes.lock().unwrap().len()
    }
}

/// Single datagram reader for one QUIC connection. When
/// the connection dies every route is dropped, which
/// closes each session's datagram channel and lets its
/// pump report the session closed.
pub(super) fn spawn_datagram_router(
    conn: quinn::Connection,
    router: Arc<DatagramRouter>,
) -> tokio::task::JoinHandle<()> {
    runtime::spawn_scoped(async move {
        while let Ok(datagram) = conn.read_datagram().await {
            router.dispatch(&datagram);
        }
        router.clear();
    })
}

/// Whether a pooled connection may take a new tunnel:
/// alive, and younger than the rotation interval when one
/// is configured (a zero interval means no rotation, as
/// upstream).
pub(super) fn pool_reusable(
    created: Instant,
    now: Instant,
    rotation: Option<Duration>,
    alive: bool,
) -> bool {
    if !alive {
        return false;
    }
    match rotation {
        Some(interval) if !interval.is_zero() => now.duration_since(created) < interval,
        _ => true,
    }
}

/// One pooled HTTP/3 connection: QUIC connection, its
/// per-connection QPACK state and datagram router, and
/// the endpoint that must outlive it. Dropping the entry
/// closes the connection, so eviction and pool teardown
/// need no separate close path.
pub(super) struct PooledH3 {
    pub(super) conn: quinn::Connection,
    pub(super) qpack: QpackPeer,
    pub(super) router: Arc<DatagramRouter>,
    pub(super) created: Instant,
    _endpoint: quinn::Endpoint,
    _router_task: tokio::task::JoinHandle<()>,
}

impl PooledH3 {
    pub(super) fn new(
        conn: quinn::Connection,
        qpack: QpackPeer,
        endpoint: quinn::Endpoint,
    ) -> Self {
        let router = DatagramRouter::new();
        let router_task = spawn_datagram_router(conn.clone(), router.clone());
        Self {
            conn,
            qpack,
            router,
            created: Instant::now(),
            _endpoint: endpoint,
            _router_task: router_task,
        }
    }

    pub(super) fn alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

impl Drop for PooledH3 {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"pool evicted");
        self._router_task.abort();
    }
}

/// One pooled HTTP/2 connection: the request sender is
/// cloned per tunnel stream; the connection driver task
/// is owned here and aborted on eviction/teardown.
pub(super) struct PooledH2 {
    pub(super) send_request: h2::client::SendRequest<bytes::Bytes>,
    pub(super) created: Instant,
    connection_task: tokio::task::JoinHandle<()>,
}

impl PooledH2 {
    pub(super) fn new(
        send_request: h2::client::SendRequest<bytes::Bytes>,
        connection_task: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self {
            send_request,
            created: Instant::now(),
            connection_task,
        }
    }
}

impl Drop for PooledH2 {
    fn drop(&mut self) {
        self.connection_task.abort();
    }
}

/// Per-supervisor pool: at most one pooled connection per
/// HTTP version (the supervisor runs one tunnel at a
/// time; version fallback may leave the other version's
/// entry for the next reconnect round).
pub(super) struct ClientPool {
    rotation: Option<Duration>,
    h3: Option<PooledH3>,
    h2: Option<PooledH2>,
}

pub(super) type SharedPool = Arc<Mutex<ClientPool>>;

impl ClientPool {
    pub(super) fn new(rotation_interval: Option<&str>) -> SharedPool {
        Arc::new(Mutex::new(Self {
            rotation: rotation_interval.and_then(common::parse_duration),
            h3: None,
            h2: None,
        }))
    }

    /// Take the pooled H3 connection if it may take a new
    /// tunnel; a dead or rotated-out entry is evicted
    /// (dropped, closing it) and reported as a miss.
    pub(super) fn take_h3(&mut self) -> Option<PooledH3> {
        let entry = self.h3.take()?;
        if pool_reusable(entry.created, Instant::now(), self.rotation, entry.alive()) {
            Some(entry)
        } else {
            None
        }
    }

    pub(super) fn put_h3(&mut self, entry: PooledH3) {
        self.h3 = Some(entry);
    }

    /// Take the pooled H2 connection. Liveness is only
    /// known once a request is attempted (the h2 crate
    /// surfaces GOAWAY/close on poll_ready/send), so the
    /// caller evicts and redials on a transport failure;
    /// rotation is decided here.
    pub(super) fn take_h2(&mut self) -> Option<PooledH2> {
        let entry = self.h2.take()?;
        if pool_reusable(entry.created, Instant::now(), self.rotation, true) {
            Some(entry)
        } else {
            None
        }
    }

    pub(super) fn put_h2(&mut self, entry: PooledH2) {
        self.h2 = Some(entry);
    }
}
