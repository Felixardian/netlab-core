// Shared-connection multiplexing for the udp/tcp/tls DNS
// transports (official dns/transport/multiplexer.go: one
// connection per transport, queries multiplexed over it with
// rewritten IDs, recvLoop dispatching responses to pending
// queries by ID and dropping unmatched ones).
//
// Before this, every exchange dialed fresh: a new UDP socket,
// or a new TCP (+TLS for DoT) connection per query, often
// through a detour node. Now each pool key holds one shared
// connection with a reader task; concurrent queries register
// a pending entry under a remapped wire ID (unique among
// in-flight queries on that connection, so callers may reuse
// the same original ID concurrently), write, and await their
// response. The original ID is restored on delivery.
//
// Failure model: reader EOF/error or a write/send error marks
// the connection dead and fails every pending query with
// `MuxError::Dead`; the pool entry is evicted and a query that
// rode a reused connection retries once on a fresh dial (an
// idle-closed pooled connection is normally caught earlier:
// the reader sees EOF while idle and the next checkout evicts
// the dead entry without spending a query). A per-query
// timeout removes that pending entry and the caller evicts
// the pool entry: a connection that just blackholed a query
// (e.g. pinned to a network that went away) must not serve
// the next query too. Other pending queries on the evicted
// connection still complete or time out on their own; new
// queries dial fresh. A late response for a recycled ID is
// dropped by question validation in the reader, never
// delivered to the wrong query. `last_used` refreshes only
// when a response is dispatched — registering a query must
// not keep a blackholed connection idle-alive forever.

#[allow(unused_imports)]
use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::oneshot;

static NEXT_MUX_ID: AtomicU64 = AtomicU64::new(1);

/// Idle pooled connections older than this are evicted at
/// checkout (same 60s as the DoH pool).
const MUX_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound on distinct pool keys kept (domain servers resolving
/// to rotating addresses would otherwise accumulate sockets);
/// expired/dead entries are pruned first, then oldest idle.
const MUX_POOL_CAP: usize = 64;

#[derive(Debug)]
pub enum MuxError {
    /// The shared connection died (EOF, reset, send/recv
    /// error). Retryable once on a fresh connection when the
    /// query rode a reused connection.
    Dead(String),
    Timeout,
    Other(CoreError),
}

impl MuxError {
    pub fn into_core(self, timeout_msg: &str) -> CoreError {
        match self {
            MuxError::Dead(message) => msg(message),
            MuxError::Timeout => msg(timeout_msg.to_string()),
            MuxError::Other(error) => error,
        }
    }
}

struct Pending {
    /// Wire query (remapped ID) for response validation.
    query: Message,
    tx: oneshot::Sender<Result<Message, MuxError>>,
}

struct MuxInner {
    pending: Mutex<HashMap<u16, Pending>>,
    dead: AtomicBool,
    next_id: Mutex<u16>,
    last_used: Mutex<Instant>,
}

impl MuxInner {
    fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            dead: AtomicBool::new(false),
            next_id: Mutex::new(rand_id()),
            last_used: Mutex::new(Instant::now()),
        }
    }

    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    fn idle_expired(&self) -> bool {
        self.last_used.lock().unwrap().elapsed() >= MUX_IDLE_TIMEOUT
    }

    fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }

    /// Register a pending query under a fresh wire ID.
    /// Returns the wire query to send and the response
    /// receiver. Fails fast when the connection is dead.
    fn register(
        &self,
        query: &Message,
    ) -> Result<(Message, oneshot::Receiver<Result<Message, MuxError>>), MuxError> {
        // Check after taking the same mutex that fail_all drains. Otherwise
        // a concurrent close can drain first and leave this waiter orphaned.
        let mut pending = self.pending.lock().unwrap();
        if self.is_dead() {
            return Err(MuxError::Dead("dns: pooled connection closed".into()));
        }
        let mut next = self.next_id.lock().unwrap();
        // Scan for an ID not currently in flight (65536
        // concurrent queries on one connection is the hard
        // ceiling of the 16-bit ID space, as upstream).
        let mut wire_id = *next;
        let mut scanned = 0u32;
        while pending.contains_key(&wire_id) {
            wire_id = wire_id.wrapping_add(1);
            scanned += 1;
            if scanned > u16::MAX as u32 {
                return Err(MuxError::Other(msg(
                    "dns: too many pending queries on pooled connection",
                )));
            }
        }
        *next = wire_id.wrapping_add(1);
        let mut wire = query.clone();
        wire.id = wire_id;
        let (tx, rx) = oneshot::channel();
        pending.insert(
            wire_id,
            Pending {
                query: wire.clone(),
                tx,
            },
        );
        // No touch here: last_used means last response
        // (dispatch), so a connection that only ever
        // times out still idle-expires.
        Ok((wire, rx))
    }

    fn remove_pending(&self, wire_id: u16) {
        self.pending.lock().unwrap().remove(&wire_id);
    }

    /// Deliver a decoded response to its pending query.
    /// Unmatched ID or failed identity validation (ID + QR +
    /// exact question, A1) drops the packet and keeps the
    /// pending entry: a late response to a timed-out query
    /// whose ID was recycled must not answer the new query.
    /// `oversize_tc` synthesizes the TC response for UDP
    /// payloads larger than the query's advertised size.
    fn dispatch(&self, mut resp: Message, payload_len: Option<usize>) {
        let mut pending = self.pending.lock().unwrap();
        let Some(entry) = pending.get(&resp.id) else {
            return;
        };
        if let Some(len) = payload_len {
            if len > udp_recv_size(&entry.query) {
                // Truncated-by-advertised-size: synthesize TC
                // for TCP fallback at the caller, carrying no
                // answer data (same as udp_exchange).
                let mut tc = entry.query.response_to(0);
                tc.flags |= 0x0200;
                let entry = pending.remove(&resp.id).unwrap();
                let _ = entry.tx.send(Ok(tc));
                return;
            }
        }
        if validate_remote_response(&entry.query, &resp).is_err() {
            return;
        }
        if let Some(len) = payload_len {
            mark_tc_if_oversize(&entry.query, len, &mut resp);
        }
        let entry = pending.remove(&resp.id).unwrap();
        self.touch();
        let _ = entry.tx.send(Ok(resp));
    }

    /// Mark dead and fail every pending query.
    fn fail_all(&self, message: String) {
        if self.dead.swap(true, Ordering::SeqCst) {
            return;
        }
        let pending: Vec<Pending> = self
            .pending
            .lock()
            .unwrap()
            .drain()
            .map(|(_, entry)| entry)
            .collect();
        for entry in pending {
            let _ = entry.tx.send(Err(MuxError::Dead(message.clone())));
        }
    }
}

/// Await a registered response with the exchange deadline;
/// on timeout/cancel the pending entry is removed so a late
/// response is dropped by the reader.
async fn await_response(
    inner: &MuxInner,
    wire_id: u16,
    original_id: u16,
    rx: oneshot::Receiver<Result<Message, MuxError>>,
    timeout: Duration,
) -> Result<Message, MuxError> {
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(Ok(mut resp))) => {
            resp.id = original_id;
            inner.touch();
            Ok(resp)
        }
        Ok(Ok(Err(error))) => Err(error),
        Ok(Err(_)) => Err(MuxError::Dead("dns: pooled connection closed".into())),
        Err(_) => {
            inner.remove_pending(wire_id);
            Err(MuxError::Timeout)
        }
    }
}

/// Removes a pending entry when the exchange future is
/// dropped (group-race loser cancellation, outer timeout):
/// without it the entry and its wire ID leaked until a late
/// response happened to arrive.
struct PendingGuard {
    inner: Arc<MuxInner>,
    wire_id: u16,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.inner.remove_pending(self.wire_id);
    }
}

/// Shared length-prefixed stream connection (TCP / DoT).
pub struct StreamMux {
    pub id: u64,
    inner: Arc<MuxInner>,
    /// Framed queries go to a dedicated writer task: an
    /// exchange future dropped mid-write (group-race loser)
    /// must not leave a partial frame corrupting the shared
    /// stream for every other query.
    writer_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    reader: tokio::task::AbortHandle,
    writer: tokio::task::AbortHandle,
    answered: AtomicBool,
}

// Readers own socket halves independently of the pool. Abort only when
// the last exchange releases the mux, never on a sibling's timeout.
impl Drop for StreamMux {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

impl StreamMux {
    pub fn new(stream: common::BoxStream) -> Arc<Self> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let inner = Arc::new(MuxInner::new());
        let (writer_tx, mut writer_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
        let writer_inner = inner.clone();
        let writer_task = runtime::spawn_scoped(async move {
            while let Some(framed) = writer_rx.recv().await {
                if let Err(e) = writer.write_all(&framed).await {
                    writer_inner.fail_all(format!("dns: pooled connection write: {e}"));
                    return;
                }
                common::power::DNS_STREAM.inc();
            }
            let _ = writer.shutdown().await;
        });
        let reader_inner = inner.clone();
        let reader_task = runtime::spawn_scoped(async move {
            loop {
                let mut len = [0u8; 2];
                if let Err(e) = reader.read_exact(&mut len).await {
                    reader_inner.fail_all(format!("dns: pooled connection closed: {e}"));
                    return;
                }
                let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                if let Err(e) = reader.read_exact(&mut buf).await {
                    reader_inner.fail_all(format!("dns: pooled connection closed: {e}"));
                    return;
                }
                // Malformed message on an intact frame:
                // drop it (multiplexer recvLoop drops
                // unpack failures); the pending query times
                // out on its own deadline.
                if let Ok(resp) = Message::decode(&buf) {
                    reader_inner.dispatch(resp, None);
                }
            }
        });
        Arc::new(Self {
            id: NEXT_MUX_ID.fetch_add(1, Ordering::Relaxed),
            inner,
            writer_tx,
            reader: reader_task.abort_handle(),
            writer: writer_task.abort_handle(),
            answered: AtomicBool::new(false),
        })
    }

    pub(super) fn awaiting_first_response(&self) -> bool {
        !self.answered.load(Ordering::Acquire) && !self.inner.pending.lock().unwrap().is_empty()
    }

    pub fn usable(&self) -> bool {
        !self.inner.is_dead() && !self.inner.idle_expired()
    }

    pub async fn exchange(&self, query: &Message, timeout: Duration) -> Result<Message, MuxError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let (wire, rx) = self.inner.register(query)?;
        let _pending_guard = PendingGuard {
            inner: self.inner.clone(),
            wire_id: wire.id,
        };
        let framed = match wire
            .try_encode()
            .map_err(MuxError::Other)
            .and_then(|payload| frame_dns_message(&payload).map_err(MuxError::Other))
        {
            Ok(framed) => framed,
            Err(error) => return Err(error),
        };
        // Register-before-write: the response may arrive
        // before the writer task flushes on a fast local
        // server.
        match tokio::time::timeout_at(deadline, self.writer_tx.send(framed)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return Err(MuxError::Dead("dns: pooled connection closed".into()));
            }
            Err(_) => return Err(MuxError::Timeout),
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let result = await_response(&self.inner, wire.id, query.id, rx, remaining).await;
        if result.is_ok() {
            self.answered.store(true, Ordering::Release);
        }
        result
    }
}

/// Shared UDP connection: direct connected socket or a detour
/// packet connection bound to one destination.
pub enum UdpMuxTransport {
    Direct(Arc<tokio::net::UdpSocket>),
    Detour {
        conn: common::PacketConn,
        dst: common::UdpAddr,
    },
}

pub struct UdpMux {
    pub id: u64,
    inner: Arc<MuxInner>,
    transport: UdpMuxTransport,
    reader: tokio::task::AbortHandle,
}

impl Drop for UdpMux {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl UdpMux {
    pub fn new(transport: UdpMuxTransport) -> Arc<Self> {
        let inner = Arc::new(MuxInner::new());
        let reader_inner = inner.clone();
        let reader = match &transport {
            UdpMuxTransport::Direct(socket) => {
                let socket = socket.clone();
                runtime::spawn_scoped(async move {
                    let mut buf = vec![0u8; 65536];
                    loop {
                        match socket.recv(&mut buf).await {
                            Ok(n) => {
                                if let Ok(resp) = Message::decode(&buf[..n]) {
                                    reader_inner.dispatch(resp, Some(n));
                                }
                                // Malformed datagram: discard,
                                // keep waiting (A1).
                            }
                            Err(e) => {
                                reader_inner
                                    .fail_all(format!("dns: pooled udp socket closed: {e}"));
                                return;
                            }
                        }
                    }
                })
            }
            UdpMuxTransport::Detour { conn, .. } => {
                let conn = conn.clone();
                runtime::spawn_scoped(async move {
                    loop {
                        match conn.recv_from().await {
                            Ok((_src, payload)) => {
                                if let Ok(resp) = Message::decode(&payload) {
                                    reader_inner.dispatch(resp, Some(payload.len()));
                                }
                            }
                            Err(e) => {
                                reader_inner
                                    .fail_all(format!("dns: pooled udp detour closed: {e}"));
                                return;
                            }
                        }
                    }
                })
            }
        };
        Arc::new(Self {
            id: NEXT_MUX_ID.fetch_add(1, Ordering::Relaxed),
            inner,
            transport,
            reader: reader.abort_handle(),
        })
    }

    pub fn usable(&self) -> bool {
        !self.inner.is_dead() && !self.inner.idle_expired()
    }

    pub async fn exchange(&self, query: &Message, timeout: Duration) -> Result<Message, MuxError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let (wire, rx) = self.inner.register(query)?;
        let _pending_guard = PendingGuard {
            inner: self.inner.clone(),
            wire_id: wire.id,
        };
        let payload = wire.encode();
        let send = async {
            match &self.transport {
                UdpMuxTransport::Direct(socket) => socket
                    .send(&payload)
                    .await
                    .map(|_| ())
                    .map_err(CoreError::from),
                UdpMuxTransport::Detour { conn, dst } => conn.send_to(&payload, dst).await,
            }
        };
        match tokio::time::timeout_at(deadline, send).await {
            Ok(Ok(())) => common::power::DNS_UDP.inc(),
            Ok(Err(e)) => {
                let message = format!("dns: pooled udp send: {e}");
                self.inner.fail_all(message.clone());
                return Err(MuxError::Dead(message));
            }
            Err(_) => return Err(MuxError::Timeout),
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        await_response(&self.inner, wire.id, query.id, rx, remaining).await
    }
}

/// Pool of shared DNS connections keyed by server identity,
/// with per-key establishment gates (single-flight dial:
/// concurrent cold queries wait for the leader's connection
/// instead of each dialing their own).
#[derive(Default)]
pub struct DnsConnPools {
    udp: Mutex<HashMap<String, Arc<UdpMux>>>,
    stream: Mutex<HashMap<String, Arc<StreamMux>>>,
    probes: Mutex<HashMap<String, ReuseProbe>>,
    gates: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

struct ReuseProbe {
    started: Instant,
    supported: bool,
    failures: u8,
}

pub(super) enum ReuseDecision {
    Pool,
    Single,
    Probe(Instant),
}

impl DnsConnPools {
    // dns/transport/multiplexer.go: a non-reusable peer gets at most one
    // independent probe per minute. The timestamp also fences late results.
    pub(super) fn reuse_decision(&self, key: &str, now: Instant) -> ReuseDecision {
        let mut probes = self.probes.lock().unwrap();
        if let Some(entry) = probes.get(key) {
            if entry.supported {
                return ReuseDecision::Pool;
            }
            if now.saturating_duration_since(entry.started) < Duration::from_secs(60) {
                return ReuseDecision::Single;
            }
        } else if probes.len() >= MUX_POOL_CAP {
            probes
                .retain(|_, v| now.saturating_duration_since(v.started) < Duration::from_secs(60));
            if probes.len() >= MUX_POOL_CAP {
                return ReuseDecision::Single;
            }
        }
        probes.insert(
            key.to_owned(),
            ReuseProbe {
                started: now,
                supported: false,
                failures: 0,
            },
        );
        ReuseDecision::Probe(now)
    }

    pub(super) fn finish_probe(&self, key: &str, started: Instant, ok: bool) {
        if let Some(entry) = self
            .probes
            .lock()
            .unwrap()
            .get_mut(key)
            .filter(|e| e.started == started)
        {
            entry.supported = ok;
        }
    }

    pub(super) fn note_reuse(&self, key: &str, ok: bool) {
        if let Some(e) = self
            .probes
            .lock()
            .unwrap()
            .get_mut(key)
            .filter(|e| e.supported)
        {
            if ok {
                e.failures = 0;
            } else {
                e.failures += 1;
                if e.failures >= 3 {
                    e.supported = false;
                    e.started = Instant::now();
                }
            }
        }
    }

    pub fn clear(&self) {
        self.udp.lock().unwrap().clear();
        self.stream.lock().unwrap().clear();
        self.probes.lock().unwrap().clear();
        self.gates.lock().unwrap().clear();
    }

    /// Drop pooled connections with no pending query
    /// (`service.clearMemoryCaches`); connections serving
    /// in-flight queries stay pooled. Returns how many
    /// were dropped. Idle establishment gates are pruned
    /// too (batch 2); a gate locked mid-dial stays, so
    /// single-flight is not split.
    pub fn clear_idle(&self) -> usize {
        let mut dropped = 0;
        {
            let mut pool = self.udp.lock().unwrap();
            let before = pool.len();
            pool.retain(|_, mux| !mux.inner.pending.lock().unwrap().is_empty());
            dropped += before - pool.len();
            pool.shrink_to_fit();
        }
        {
            let mut pool = self.stream.lock().unwrap();
            let before = pool.len();
            pool.retain(|_, mux| !mux.inner.pending.lock().unwrap().is_empty());
            dropped += before - pool.len();
            pool.shrink_to_fit();
        }
        prune_idle_gates(&mut self.gates.lock().unwrap());
        dropped
    }

    fn gate(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        // Capped + idle-pruned (batch 2): distinct pool
        // keys (rotating resolved addresses / selector
        // leaves) must not grow the gate map forever.
        gate_for(&self.gates, key)
    }

    /// (gate keys, pooled connections, pending queries)
    /// for the boundedness snapshot.
    pub fn stats(&self) -> (usize, usize, usize) {
        let gates = self.gates.lock().unwrap().len();
        let (udp_keys, udp_pending) = {
            let pool = self.udp.lock().unwrap();
            (
                pool.len(),
                pool.values()
                    .map(|mux| mux.inner.pending.lock().unwrap().len())
                    .sum::<usize>(),
            )
        };
        let (stream_keys, stream_pending) = {
            let pool = self.stream.lock().unwrap();
            (
                pool.len(),
                pool.values()
                    .map(|mux| mux.inner.pending.lock().unwrap().len())
                    .sum::<usize>(),
            )
        };
        (gates, udp_keys + stream_keys, udp_pending + stream_pending)
    }

    pub fn get_udp(&self, key: &str) -> Option<Arc<UdpMux>> {
        let mut pool = self.udp.lock().unwrap();
        match pool.get(key) {
            Some(mux) if mux.usable() => Some(mux.clone()),
            Some(_) => {
                pool.remove(key);
                None
            }
            None => None,
        }
    }

    pub fn get_stream(&self, key: &str) -> Option<Arc<StreamMux>> {
        let mut pool = self.stream.lock().unwrap();
        match pool.get(key) {
            Some(mux) if mux.usable() => Some(mux.clone()),
            Some(_) => {
                pool.remove(key);
                None
            }
            None => None,
        }
    }

    fn prune_udp(pool: &mut HashMap<String, Arc<UdpMux>>) {
        pool.retain(|_, mux| mux.usable());
        while pool.len() >= MUX_POOL_CAP {
            let oldest = pool
                .iter()
                .min_by_key(|(_, mux)| *mux.inner.last_used.lock().unwrap())
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    pool.remove(&key);
                }
                None => break,
            }
        }
    }

    fn prune_stream(pool: &mut HashMap<String, Arc<StreamMux>>) {
        pool.retain(|_, mux| mux.usable());
        while pool.len() >= MUX_POOL_CAP {
            let oldest = pool
                .iter()
                .min_by_key(|(_, mux)| *mux.inner.last_used.lock().unwrap())
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    pool.remove(&key);
                }
                None => break,
            }
        }
    }

    /// Single-flight establishment: `dial` runs at most once
    /// per key among concurrent callers; followers reuse the
    /// leader's connection. Returns (mux, reused).
    pub async fn get_or_dial_udp<F, Fut>(
        &self,
        key: &str,
        dial: F,
    ) -> Result<(Arc<UdpMux>, bool), CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Arc<UdpMux>, CoreError>>,
    {
        if let Some(mux) = self.get_udp(key) {
            return Ok((mux, true));
        }
        let gate = self.gate(&format!("udp:{key}"));
        let _guard = gate.lock().await;
        if let Some(mux) = self.get_udp(key) {
            return Ok((mux, true));
        }
        let mux = dial().await?;
        let mut pool = self.udp.lock().unwrap();
        Self::prune_udp(&mut pool);
        pool.insert(key.to_string(), mux.clone());
        Ok((mux, false))
    }

    pub async fn get_or_dial_stream<F, Fut>(
        &self,
        key: &str,
        dial: F,
    ) -> Result<(Arc<StreamMux>, bool), CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Arc<StreamMux>, CoreError>>,
    {
        if let Some(mux) = self.get_stream(key) {
            return Ok((mux, true));
        }
        let gate = self.gate(&format!("stream:{key}"));
        let _guard = gate.lock().await;
        if let Some(mux) = self.get_stream(key) {
            return Ok((mux, true));
        }
        let mux = dial().await?;
        let mut pool = self.stream.lock().unwrap();
        Self::prune_stream(&mut pool);
        pool.insert(key.to_string(), mux.clone());
        Ok((mux, false))
    }

    pub fn evict_udp(&self, key: &str, id: u64) {
        let mut pool = self.udp.lock().unwrap();
        if pool.get(key).is_some_and(|mux| mux.id == id) {
            pool.remove(key);
        }
    }

    pub fn evict_stream(&self, key: &str, id: u64) {
        let mut pool = self.stream.lock().unwrap();
        if pool.get(key).is_some_and(|mux| mux.id == id) {
            pool.remove(key);
        }
    }
}

/// Hash a Debug form for pool keys (full tls/dialer identity
/// without retaining key material verbatim).
pub fn pool_key_hash<T: std::fmt::Debug>(value: &T) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    format!("{value:?}").hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(id: u16, name: &str) -> Message {
        Message::query(id, name, 1)
    }

    #[tokio::test]
    async fn stream_mux_remaps_ids_and_dispatches_out_of_order() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mux = StreamMux::new(Box::pin(client));
        // Server: read two queries, answer in reverse order.
        let server_task = tokio::spawn(async move {
            let mut queries = Vec::new();
            for _ in 0..2 {
                let mut len = [0u8; 2];
                server.read_exact(&mut len).await.unwrap();
                let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                server.read_exact(&mut buf).await.unwrap();
                queries.push(Message::decode(&buf).unwrap());
            }
            // Same original ID on both queries must have been
            // remapped to distinct wire IDs.
            assert_ne!(queries[0].id, queries[1].id);
            for q in queries.iter().rev() {
                let mut resp = q.response_to(0);
                resp.flags |= 0x8000;
                let framed = frame_dns_message(&resp.encode()).unwrap();
                server.write_all(&framed).await.unwrap();
            }
            // Keep the connection open until the test ends.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        // Both callers use original ID 0x1234 concurrently.
        let qa = query(0x1234, "a.example");
        let qb = query(0x1234, "b.example");
        let (a, b) = tokio::join!(
            mux.exchange(&qa, Duration::from_secs(5)),
            mux.exchange(&qb, Duration::from_secs(5)),
        );
        let a = a.unwrap();
        let b = b.unwrap();
        assert_eq!(a.id, 0x1234);
        assert_eq!(b.id, 0x1234);
        assert_eq!(a.questions[0].name, "a.example");
        assert_eq!(b.questions[0].name, "b.example");
        server_task.abort();
    }

    #[tokio::test]
    async fn stream_mux_dead_connection_fails_pending_and_checkout() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mux = StreamMux::new(Box::pin(client));
        drop(server);
        // Reader sees EOF; pending and later queries fail Dead.
        let result = mux
            .exchange(&query(1, "a.example"), Duration::from_secs(5))
            .await;
        assert!(matches!(result, Err(MuxError::Dead(_))), "{result:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!mux.usable());
    }

    #[tokio::test]
    async fn udp_mux_shares_socket_and_remaps_ids() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut peers = Vec::new();
            let mut queries = Vec::new();
            for _ in 0..2 {
                let (n, peer) = server.recv_from(&mut buf).await.unwrap();
                peers.push(peer);
                queries.push(Message::decode(&buf[..n]).unwrap());
            }
            // One shared client socket: same source port.
            assert_eq!(peers[0], peers[1]);
            assert_ne!(queries[0].id, queries[1].id);
            server.connect(peers[0]).await.unwrap();
            for q in queries.iter().rev() {
                let mut resp = q.response_to(0);
                resp.flags |= 0x8000;
                server.send(&resp.encode()).await.unwrap();
            }
        });
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(addr).await.unwrap();
        let mux = UdpMux::new(UdpMuxTransport::Direct(Arc::new(socket)));
        let qa = query(0x4242, "a.example");
        let qb = query(0x4242, "b.example");
        let (a, b) = tokio::join!(
            mux.exchange(&qa, Duration::from_secs(5)),
            mux.exchange(&qb, Duration::from_secs(5)),
        );
        assert_eq!(a.unwrap().questions[0].name, "a.example");
        assert_eq!(b.unwrap().questions[0].name, "b.example");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn last_used_refreshes_only_on_response() {
        // A blackholed connection must idle-expire even
        // while queries keep registering on it: register
        // does not touch, dispatch (a response) does.
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mux = StreamMux::new(Box::pin(client));
        *mux.inner.last_used.lock().unwrap() =
            Instant::now() - MUX_IDLE_TIMEOUT - Duration::from_secs(1);
        assert!(mux.inner.idle_expired());
        let (wire, rx) = mux.inner.register(&query(7, "a.example")).unwrap();
        assert!(
            mux.inner.idle_expired(),
            "registering a query must not refresh last_used"
        );
        // Answer it: dispatch refreshes.
        let mut resp = wire.response_to(0);
        resp.flags |= 0x8000;
        mux.inner.dispatch(resp, None);
        assert!(!mux.inner.idle_expired(), "response refreshes last_used");
        assert!(rx.await.unwrap().is_ok());
        // A query that times out does not refresh either.
        *mux.inner.last_used.lock().unwrap() =
            Instant::now() - MUX_IDLE_TIMEOUT - Duration::from_secs(1);
        let result = mux
            .exchange(&query(8, "b.example"), Duration::from_millis(50))
            .await;
        assert!(matches!(result, Err(MuxError::Timeout)), "{result:?}");
        assert!(mux.inner.idle_expired(), "timeout must not refresh");
        assert!(!mux.usable(), "timed-out idle connection is unusable");
        drop(server);
    }

    #[tokio::test]
    async fn pool_establishment_is_single_flighted() {
        let pools = Arc::new(DnsConnPools::default());
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let pools = pools.clone();
            let dials = dials.clone();
            handles.push(tokio::spawn(async move {
                pools
                    .get_or_dial_stream("k", || async {
                        dials.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        let (client, _server) = tokio::io::duplex(1024);
                        // Leak the server half so the mux stays
                        // usable for the assertion window.
                        std::mem::forget(_server);
                        Ok(StreamMux::new(Box::pin(client)))
                    })
                    .await
                    .unwrap()
            }));
        }
        let mut leaders = 0;
        for handle in handles {
            let (_mux, reused) = handle.await.unwrap();
            if !reused {
                leaders += 1;
            }
        }
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert_eq!(leaders, 1);
    }
}

#[cfg(test)]
#[tokio::test]
async fn batch73_last_udp_owner_releases_the_reader_and_socket() {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let weak = Arc::downgrade(&socket);
    let mux = UdpMux::new(UdpMuxTransport::Direct(socket));
    let other = mux.clone();
    drop(mux);
    tokio::task::yield_now().await;
    assert!(weak.upgrade().is_some());
    drop(other);
    tokio::time::timeout(Duration::from_millis(300), async {
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("orphan UDP reader still owns the socket after eviction");
}

#[cfg(test)]
#[tokio::test]
async fn batch73_last_stream_owner_releases_both_halves() {
    let (stream, mut peer) = tokio::io::duplex(4096);
    let mux = StreamMux::new(Box::pin(stream));
    tokio::task::yield_now().await;
    drop(mux);
    let mut byte = [0u8; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(300), peer.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(
        peer.write_all(&[0]).await.is_err(),
        "orphan stream reader survived eviction"
    );
}

#[test]
fn batch114_probe_reset_cooldown_and_demotion() {
    let pool = DnsConnPools::default();
    let now = Instant::now();
    assert!(matches!(
        pool.reuse_decision("t", now),
        ReuseDecision::Probe(_)
    ));
    assert!(matches!(
        pool.reuse_decision("t", now),
        ReuseDecision::Single
    ));
    pool.clear();
    let next = now + Duration::from_secs(1);
    assert!(matches!(
        pool.reuse_decision("t", next),
        ReuseDecision::Probe(_)
    ));
    pool.finish_probe("t", now, true);
    assert!(matches!(
        pool.reuse_decision("t", next),
        ReuseDecision::Single
    ));
    pool.finish_probe("t", next, true);
    for _ in 0..3 {
        assert!(matches!(
            pool.reuse_decision("t", next),
            ReuseDecision::Pool
        ));
        pool.note_reuse("t", false);
    }
    assert!(matches!(
        pool.reuse_decision("t", next),
        ReuseDecision::Single
    ));
    assert!(matches!(
        pool.reuse_decision("t", next + Duration::from_secs(61)),
        ReuseDecision::Probe(_)
    ));
}
