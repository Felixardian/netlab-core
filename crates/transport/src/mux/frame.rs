//! Split from `mux.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- frame sessions (smux / yamux) ----

/// yamux protocol initial window: both sides assume
/// 256KiB at stream creation; a larger receive window is
/// advertised as the delta beyond it in the SYN/ACK
/// window-update frame (hashicorp/yamux spec: initial
/// window 256KiB, SYN/ACK may negotiate larger;
/// stream.go sendWindowUpdate delta =
/// (MaxStreamWindowSize - bufLen) - recvWindow).
pub(super) const YAMUX_INITIAL_WINDOW: usize = 256 * 1024;

/// Advertised yamux per-stream receive window (perf B1,
/// docs/perf-yamux-window-audit.md). Deviation from
/// official: hashicorp/yamux DefaultConfig
/// MaxStreamWindowSize = initialStreamWindow (256KiB) and
/// sing-mux is believed to keep that default, capping one
/// stream at window/RTT (256KiB/80ms = 26Mbps). We
/// advertise 4MiB, aligned with the h2 stream window
/// (A1), via the SYN/ACK delta below; the send window
/// still starts at the protocol initial 256KiB and only
/// grows by what the peer grants, so a default-config
/// official peer still bounds our sending at 256KiB.
/// Memory is guarded by the queue budgets below, not by
/// the advertised window alone.
pub(super) const YAMUX_STREAM_WINDOW: usize = 4 * 1024 * 1024;

/// SYN/ACK window-update delta advertising
/// YAMUX_STREAM_WINDOW beyond the protocol initial.
pub(super) const YAMUX_WINDOW_DELTA: u32 = (YAMUX_STREAM_WINDOW - YAMUX_INITIAL_WINDOW) as u32;

/// Cap on accumulated send credit. A compliant peer grants
/// only consumed bytes, so credit stays near the stream
/// window; the cap keeps a peer flooding window updates
/// from overflowing the counter (C-TR-8).
pub(super) const YAMUX_MAX_SEND_WINDOW: i64 = 16 * 1024 * 1024;

/// Per-stream receive queue bounds (C-TR-8): at most this
/// many frames and this many queued bytes per stream. The
/// session reader blocks when either bound is hit, which
/// backpressures the underlay instead of growing memory;
/// legitimate data is never dropped to enforce the bound.
/// Yamux bounds equal the advertised window (256 frames
/// cover writer-sized 16KiB frames), so a compliant peer
/// filling its whole window still fits the queue and
/// never stalls the reader on this bound alone. Smux has
/// no window, so its pre-B1 bounds stay (sagernet/smux
/// stream.go pushBytes likewise blocks the session
/// receive loop on a full stream buffer). Per-stream
/// bounds alone would let a peer grow memory with stream
/// count, so queued bytes also draw on the session-wide
/// budget below.
pub(super) const YAMUX_STREAM_QUEUE_FRAMES: usize = 256;
pub(super) const SMUX_STREAM_QUEUE_FRAMES: usize = 64;
pub(super) const SMUX_STREAM_QUEUE_BYTES: usize = 512 * 1024;

pub(super) fn mux_queue_bounds(protocol: u8) -> (usize, usize) {
    if protocol == PROTO_YAMUX {
        (YAMUX_STREAM_QUEUE_FRAMES, YAMUX_STREAM_WINDOW)
    } else {
        (SMUX_STREAM_QUEUE_FRAMES, SMUX_STREAM_QUEUE_BYTES)
    }
}

/// Session-wide queued-bytes budget (C-TR-8 memory
/// guardrail for the 4MiB advertised window, aligned
/// with the A1 h2 connection window): all streams of one
/// session together queue at most this many bytes before
/// the reader backpressures the underlay. A stalled
/// stream can therefore delay the session reader (and
/// other streams behind it) once the budget is spent,
/// but queued memory stays bounded regardless of stream
/// count or peer behaviour.
pub(super) const MUX_SESSION_QUEUE_BYTES: usize = 16 * 1024 * 1024;

/// hashicorp/yamux DefaultConfig: EnableKeepAlive with
/// KeepAliveInterval 30s and ConnectionWriteTimeout 10s.
/// Without them a silently dead pooled yamux session
/// (NAT timeout, server restart without FIN) is reused
/// forever and a stalled underlay blocks the shared
/// writer lock — every stream, window update and FIN
/// behind it — without bound.
pub(super) const YAMUX_KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
pub(super) const FRAME_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Write one frame under the write timeout. The lock wait
/// is bounded too: a writer queued behind a stalled frame
/// must fail instead of piling up tasks. On timeout the
/// underlay is shut down so queued writers fail fast and
/// the reader sees the session end.
pub(super) async fn write_frame_writer(
    writer: &FrameWriter,
    bytes: &[u8],
    timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let mut guard = tokio::time::timeout(timeout, writer.lock())
        .await
        .map_err(|_| msg("mux: frame write timeout (writer lock)"))?;
    match tokio::time::timeout(timeout, guard.write_all(bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.into()),
        Err(_) => {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), guard.shutdown()).await;
            Err(msg("mux: frame write timeout"))
        }
    }
}

/// yamux ping frame (type 2): SYN flag = request, ACK
/// flag = response, length field carries the ping value
/// echoed verbatim (hashicorp/yamux session.go ping).
pub(super) fn yamux_ping_frame(syn: bool, value: u32) -> [u8; 12] {
    let mut header = [0u8; 12];
    header[1] = 2;
    header[2..4].copy_from_slice(&(if syn { 1u16 } else { 2u16 }).to_be_bytes());
    header[8..12].copy_from_slice(&value.to_be_bytes());
    header
}

/// yamux send window: writers block until the peer grants
/// window via type-1 frames. Closing the window (session
/// teardown) wakes a blocked writer with 0 so its bridge
/// task exits instead of leaking (C-TR-8 lifecycle).
#[derive(Clone)]
pub(super) struct SendWindow {
    pub(super) inner: Arc<(Mutex<(i64, bool)>, tokio::sync::Notify)>,
}

impl SendWindow {
    pub(super) fn new() -> Self {
        Self {
            inner: Arc::new((
                Mutex::new((YAMUX_INITIAL_WINDOW as i64, false)),
                tokio::sync::Notify::new(),
            )),
        }
    }
    pub(super) fn grant(&self, n: i64) {
        let mut guard = self.inner.0.lock().unwrap();
        guard.0 = guard.0.saturating_add(n).min(YAMUX_MAX_SEND_WINDOW);
        drop(guard);
        // Single waiter per stream; notify_one also stores a
        // permit when the waiter has not registered yet.
        self.inner.1.notify_one();
    }
    pub(super) fn close(&self) {
        self.inner.0.lock().unwrap().1 = true;
        self.inner.1.notify_one();
    }
    pub(super) async fn take(&self, want: usize) -> usize {
        loop {
            {
                let mut guard = self.inner.0.lock().unwrap();
                if guard.1 {
                    return 0;
                }
                if guard.0 > 0 {
                    let take = want.min(guard.0 as usize);
                    guard.0 -= take as i64;
                    return take;
                }
            }
            self.inner.1.notified().await;
        }
    }
}

/// yamux receive window accounting: data beyond the
/// advertised window is a protocol error terminating the
/// session (hashicorp/yamux stream.go readData,
/// ErrRecvWindowExceeded). Credit is replenished only when
/// the app side has consumed the data, and the counter is
/// raised before the window-update frame is written so
/// data sent against that credit never looks like a
/// violation (C-TR-8: no early window updates).
#[derive(Clone)]
pub(super) struct RecvWindow {
    pub(super) inner: Arc<Mutex<i64>>,
}

impl RecvWindow {
    pub(super) fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(YAMUX_STREAM_WINDOW as i64)),
        }
    }
    pub(super) fn try_consume(&self, n: usize) -> bool {
        let mut guard = self.inner.lock().unwrap();
        if n as i64 > *guard {
            return false;
        }
        *guard -= n as i64;
        true
    }
    pub(super) fn replenish(&self, n: usize) {
        let mut guard = self.inner.lock().unwrap();
        *guard = (*guard + n as i64).min(YAMUX_STREAM_WINDOW as i64);
    }
}

/// One queued receive item: payload plus the per-stream
/// and session queue-budget permits held until the
/// consumer has written it to the app side. `None` is
/// the stream FIN, queued in order.
pub(super) type FrameQueueItem = Option<(
    Vec<u8>,
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
)>;

#[derive(Clone)]
pub(super) struct FrameStreamHandles {
    pub(super) sender: mpsc::Sender<FrameQueueItem>,
    pub(super) send_window: SendWindow,
    pub(super) recv_window: RecvWindow,
    pub(super) queue_budget: Arc<tokio::sync::Semaphore>,
    pub(super) session_budget: Arc<tokio::sync::Semaphore>,
}

pub(super) type FrameStreams = HashMap<u32, FrameStreamHandles>;
pub(super) type FrameWriter = Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>;

/// Enqueue received data under the queue bounds; blocks
/// (backpressure) while the stream queue is full. Errors
/// only when the consumer is gone (app dropped the stream).
pub(super) async fn enqueue_frame_data(
    handles: &FrameStreamHandles,
    payload: Vec<u8>,
) -> Result<(), ()> {
    // Frame caps (yamux window, smux u16 length) keep every
    // payload at or below both byte budgets, so this cannot
    // wait on a size that can never be granted.
    let permit = handles
        .queue_budget
        .clone()
        .acquire_many_owned(payload.len() as u32)
        .await
        .map_err(|_| ())?;
    let session_permit = handles
        .session_budget
        .clone()
        .acquire_many_owned(payload.len() as u32)
        .await
        .map_err(|_| ())?;
    handles
        .sender
        .send(Some((payload, permit, session_permit)))
        .await
        .map_err(|_| ())
}

/// Remove `stream_id` only if it still holds this stream's
/// queue budget, so a late cleanup cannot evict a new
/// stream that reused the id. Identity is the budget Arc:
/// the consumer must not hold a queue sender clone, or the
/// channel would never close and the consumer would leak.
pub(super) fn remove_frame_stream(
    streams: &Mutex<FrameStreams>,
    stream_id: u32,
    queue_budget: &Arc<tokio::sync::Semaphore>,
) {
    let mut guard = streams.lock().unwrap();
    if guard
        .get(&stream_id)
        .is_some_and(|entry| Arc::ptr_eq(&entry.queue_budget, queue_budget))
    {
        guard.remove(&stream_id);
    }
}

/// Drain queued data into the app side. Yamux credit is
/// granted after the write completes (consumption), never
/// on receipt. On exit the stream entry is removed, so a
/// dropped app or a finished stream cannot leak it.
/// Consumer-side stream state. Deliberately holds no queue
/// sender clone (see remove_frame_stream).
pub(super) struct FrameConsumer {
    pub(super) protocol: u8,
    pub(super) stream_id: u32,
    pub(super) recv_window: RecvWindow,
    pub(super) queue_budget: Arc<tokio::sync::Semaphore>,
    pub(super) writer: FrameWriter,
    pub(super) streams: Arc<Mutex<FrameStreams>>,
}

pub(super) fn spawn_frame_consumer(
    mut rx: mpsc::Receiver<FrameQueueItem>,
    mut app_wr: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    consumer: FrameConsumer,
) {
    let FrameConsumer {
        protocol,
        stream_id,
        recv_window,
        queue_budget,
        writer,
        streams,
    } = consumer;
    runtime::spawn_scoped(async move {
        while let Some(item) = rx.recv().await {
            match item {
                Some((data, permit, session_permit)) => {
                    let len = data.len();
                    if app_wr.write_all(&data).await.is_err() {
                        break;
                    }
                    drop(permit);
                    drop(session_permit);
                    if protocol == PROTO_YAMUX && len > 0 {
                        recv_window.replenish(len);
                        let mut header = vec![0u8, 1];
                        header.extend_from_slice(&0u16.to_be_bytes());
                        header.extend_from_slice(&stream_id.to_be_bytes());
                        header.extend_from_slice(&(len as u32).to_be_bytes());
                        if write_frame_writer(&writer, &header, FRAME_WRITE_TIMEOUT)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                None => break,
            }
        }
        let _ = app_wr.shutdown().await;
        remove_frame_stream(&streams, stream_id, &queue_budget);
    });
}

pub(super) struct FrameSession {
    pub(super) protocol: u8,
    pub(super) writer: FrameWriter,
    pub(super) streams: Arc<Mutex<FrameStreams>>,
    pub(super) session_budget: Arc<tokio::sync::Semaphore>,
    pub(super) next_id: AtomicU32,
    pub(super) closed: AtomicBool,
    pub(super) active: AtomicUsize,
    /// Stream opens reserved by pool selection but not yet
    /// opened: waiters count toward session load, so a
    /// concurrent burst cannot all pile onto the session
    /// that looked least loaded before any of them opened.
    pub(super) pending: AtomicUsize,
    /// Last time the session carried (or was reserved for)
    /// a stream; drives pool idle close.
    pub(super) last_active: Mutex<std::time::Instant>,
    pub(super) write_timeout: std::time::Duration,
    /// Pongs received; the keepalive task compares across
    /// one interval to detect a silently dead peer.
    pub(super) pong_seq: std::sync::atomic::AtomicU64,
    pub(super) reader_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl FrameSession {
    pub(super) fn new(stream: BoxStream, protocol: u8) -> Arc<Self> {
        Self::new_with_timers(
            stream,
            protocol,
            YAMUX_KEEPALIVE_INTERVAL,
            FRAME_WRITE_TIMEOUT,
        )
    }

    pub(super) fn new_with_timers(
        stream: BoxStream,
        protocol: u8,
        keepalive_interval: std::time::Duration,
        write_timeout: std::time::Duration,
    ) -> Arc<Self> {
        let (mut rd, wr) = tokio::io::split(stream);
        let session = Arc::new(Self {
            protocol,
            writer: Arc::new(tokio::sync::Mutex::new(wr)),
            streams: Arc::new(Mutex::new(HashMap::new())),
            session_budget: Arc::new(tokio::sync::Semaphore::new(MUX_SESSION_QUEUE_BYTES)),
            next_id: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            pending: AtomicUsize::new(0),
            last_active: Mutex::new(std::time::Instant::now()),
            write_timeout,
            pong_seq: std::sync::atomic::AtomicU64::new(0),
            reader_task: Mutex::new(None),
        });
        let reader_session = session.clone();
        let reader_task = runtime::spawn_scoped(async move {
            'session: loop {
                let frame = if protocol == PROTO_SMUX {
                    read_smux_frame(&mut rd).await
                } else {
                    read_yamux_frame(&mut rd).await
                };
                let Ok((kind, stream_id, payload)) = frame else {
                    break;
                };
                match kind {
                    FrameKind::Data | FrameKind::DataFin => {
                        let is_fin = matches!(kind, FrameKind::DataFin);
                        let handles = reader_session
                            .streams
                            .lock()
                            .unwrap()
                            .get(&stream_id)
                            .cloned();
                        if let Some(handles) = handles {
                            if protocol == PROTO_YAMUX
                                && !handles.recv_window.try_consume(payload.len())
                            {
                                // Beyond the advertised window:
                                // protocol error, session ends
                                // (already-queued data still
                                // drains to the app).
                                break 'session;
                            }
                            // Bounded queue: blocks here under
                            // backpressure, never drops data.
                            let _ = enqueue_frame_data(&handles, payload).await;
                            if is_fin {
                                remove_frame_stream(
                                    &reader_session.streams,
                                    stream_id,
                                    &handles.queue_budget,
                                );
                                let _ = handles.sender.send(None).await;
                            }
                        }
                    }
                    FrameKind::Fin => {
                        let handles = reader_session.streams.lock().unwrap().remove(&stream_id);
                        if let Some(handles) = handles {
                            let _ = handles.sender.send(None).await;
                        }
                    }
                    FrameKind::WindowUpdate(length) => {
                        if let Some(handles) =
                            reader_session.streams.lock().unwrap().get(&stream_id)
                        {
                            handles.send_window.grant(length as i64);
                        }
                    }
                    FrameKind::Ping { syn, value } => {
                        if protocol == PROTO_YAMUX {
                            if syn {
                                let _ = reader_session
                                    .write_raw(&yamux_ping_frame(false, value))
                                    .await;
                            } else {
                                reader_session.pong_seq.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    FrameKind::Other => {}
                }
            }
            reader_session.closed.store(true, Ordering::Relaxed);
            // Wake window-blocked writers and drop the queue
            // senders: consumers drain what is already queued,
            // then see EOF. No FIN enqueue here, so teardown
            // cannot block on a full queue.
            let entries: Vec<_> = reader_session
                .streams
                .lock()
                .unwrap()
                .drain()
                .map(|(_, handles)| handles)
                .collect();
            for handles in entries {
                handles.send_window.close();
            }
        });
        *session.reader_task.lock().unwrap() = Some(reader_task);
        if protocol == PROTO_YAMUX && !keepalive_interval.is_zero() {
            let keepalive_session = session.clone();
            runtime::spawn_scoped(async move {
                let mut value = 0u32;
                let mut awaiting_pong: Option<u64> = None;
                loop {
                    tokio::time::sleep(keepalive_interval).await;
                    if keepalive_session.closed.load(Ordering::Relaxed) {
                        return;
                    }
                    if let Some(pongs_before) = awaiting_pong {
                        if keepalive_session.pong_seq.load(Ordering::Relaxed) == pongs_before {
                            // No pong within one interval:
                            // the peer is silently dead.
                            // Close so the pool redials
                            // instead of reusing a black
                            // hole.
                            keepalive_session.close();
                            return;
                        }
                    }
                    value = value.wrapping_add(1);
                    awaiting_pong = Some(keepalive_session.pong_seq.load(Ordering::Relaxed));
                    if keepalive_session
                        .write_raw(&yamux_ping_frame(true, value))
                        .await
                        .is_err()
                    {
                        keepalive_session.close();
                        return;
                    }
                    common::power::YAMUX_PING.inc();
                }
            });
        }
        session
    }

    /// Load for pool selection: open streams plus reserved
    /// (waiter) opens.
    pub(super) fn load(&self) -> usize {
        self.active.load(Ordering::Relaxed) + self.pending.load(Ordering::Relaxed)
    }

    /// Tear the session down: wake window-blocked writers,
    /// drop queue senders (consumers drain then EOF), abort
    /// the reader and shut the underlay writer down so the
    /// peer sees the connection end. Idempotent.
    pub(super) fn close(&self) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        let entries: Vec<_> = self
            .streams
            .lock()
            .unwrap()
            .drain()
            .map(|(_, handles)| handles)
            .collect();
        for handles in entries {
            handles.send_window.close();
        }
        if let Some(task) = self.reader_task.lock().unwrap().take() {
            task.abort();
        }
        let writer = self.writer.clone();
        if tokio::runtime::Handle::try_current().is_ok() {
            runtime::spawn_scoped(async move {
                if let Ok(mut guard) =
                    tokio::time::timeout(std::time::Duration::from_secs(1), writer.lock()).await
                {
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_secs(1), guard.shutdown())
                            .await;
                }
            });
        }
    }

    pub(super) async fn write_raw(&self, bytes: &[u8]) -> Result<(), CoreError> {
        match write_frame_writer(&self.writer, bytes, self.write_timeout).await {
            Ok(()) => Ok(()),
            Err(error) => {
                // A frame that cannot be written within the
                // timeout means the underlay is stalled or
                // dead; the session is unusable for every
                // stream, so tear it down instead of letting
                // each writer queue behind the same stall.
                self.close();
                Err(error)
            }
        }
    }

    pub(super) async fn write_yamux(
        &self,
        frame_type: u8,
        flags: u16,
        stream_id: u32,
        length: u32,
    ) -> Result<(), CoreError> {
        let mut header = vec![0u8, frame_type];
        header.extend_from_slice(&flags.to_be_bytes());
        header.extend_from_slice(&stream_id.to_be_bytes());
        header.extend_from_slice(&length.to_be_bytes());
        self.write_raw(&header).await
    }

    pub(super) async fn open(self: &Arc<Self>) -> Result<BoxStream, CoreError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(msg("mux session closed"));
        }
        *self.last_active.lock().unwrap() = std::time::Instant::now();
        let stream_id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let (queue_frames, queue_bytes) = mux_queue_bounds(self.protocol);
        let (tx, rx) = mpsc::channel::<FrameQueueItem>(queue_frames);
        let handles = FrameStreamHandles {
            sender: tx,
            send_window: SendWindow::new(),
            recv_window: RecvWindow::new(),
            queue_budget: Arc::new(tokio::sync::Semaphore::new(queue_bytes)),
            session_budget: self.session_budget.clone(),
        };
        let window = handles.send_window.clone();
        self.streams
            .lock()
            .unwrap()
            .insert(stream_id, handles.clone());
        self.active.fetch_add(1, Ordering::Relaxed);
        // SYN, carrying the window delta that advertises
        // our 4MiB receive window (smux has no window). A
        // failed SYN must not leak the entry or the active
        // count.
        let syn = if self.protocol == PROTO_SMUX {
            let mut header = vec![1u8, 0]; // version 1, cmdSYN
            header.extend_from_slice(&0u16.to_le_bytes());
            header.extend_from_slice(&stream_id.to_le_bytes());
            self.write_raw(&header).await
        } else {
            self.write_yamux(1, 1, stream_id, YAMUX_WINDOW_DELTA).await
        };
        if let Err(error) = syn {
            remove_frame_stream(&self.streams, stream_id, &handles.queue_budget);
            self.active.fetch_sub(1, Ordering::Relaxed);
            return Err(error);
        }
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, app_wr) = tokio::io::split(bridge);
        let session = self.clone();
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut offset = 0;
                        let mut failed = false;
                        while offset < n {
                            let mut take = (n - offset).min(16 * 1024);
                            if session.protocol == PROTO_YAMUX {
                                take = window.take(take).await;
                                if take == 0 {
                                    // Session torn down while
                                    // waiting for credit.
                                    failed = true;
                                    break;
                                }
                            }
                            let payload = &buf[offset..offset + take];
                            let result = if session.protocol == PROTO_SMUX {
                                let mut frame = vec![1u8, 2]; // cmdPSH
                                frame.extend_from_slice(&(take as u16).to_le_bytes());
                                frame.extend_from_slice(&stream_id.to_le_bytes());
                                frame.extend_from_slice(payload);
                                session.write_raw(&frame).await
                            } else {
                                let mut frame = vec![0u8, 0];
                                frame.extend_from_slice(&0u16.to_be_bytes());
                                frame.extend_from_slice(&stream_id.to_be_bytes());
                                frame.extend_from_slice(&(take as u32).to_be_bytes());
                                frame.extend_from_slice(payload);
                                session.write_raw(&frame).await
                            };
                            if result.is_err() {
                                failed = true;
                                break;
                            }
                            offset += take;
                        }
                        if failed {
                            break;
                        }
                    }
                }
            }
            // FIN
            if session.protocol == PROTO_SMUX {
                let mut header = vec![1u8, 1]; // cmdFIN
                header.extend_from_slice(&0u16.to_le_bytes());
                header.extend_from_slice(&stream_id.to_le_bytes());
                let _ = session.write_raw(&header).await;
            } else {
                let _ = session.write_yamux(0, 4, stream_id, 0).await;
            }
            session.active.fetch_sub(1, Ordering::Relaxed);
        });
        spawn_frame_consumer(
            rx,
            app_wr,
            FrameConsumer {
                protocol: self.protocol,
                stream_id,
                recv_window: handles.recv_window.clone(),
                queue_budget: handles.queue_budget.clone(),
                writer: self.writer.clone(),
                streams: self.streams.clone(),
            },
        );
        Ok(Box::pin(app))
    }
}

pub(super) enum FrameKind {
    Data,
    DataFin,
    Fin,
    /// yamux ping: `syn` request vs ACK response, `value`
    /// echoed verbatim. Smux cmd 3 surfaces as a non-syn
    /// ping with value 0 and is ignored.
    Ping {
        syn: bool,
        value: u32,
    },
    WindowUpdate(u32),
    Other,
}

pub(super) async fn read_smux_frame(
    rd: &mut tokio::io::ReadHalf<BoxStream>,
) -> Result<(FrameKind, u32, Vec<u8>), CoreError> {
    let mut header = [0u8; 8];
    rd.read_exact(&mut header).await?;
    let cmd = header[1];
    let len = u16::from_le_bytes([header[2], header[3]]) as usize;
    let stream_id = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        rd.read_exact(&mut payload).await?;
    }
    let kind = match cmd {
        2 => FrameKind::Data,
        1 => FrameKind::Fin,
        3 => FrameKind::Ping {
            syn: false,
            value: 0,
        },
        _ => FrameKind::Other,
    };
    Ok((kind, stream_id, payload))
}

/// Largest yamux data frame we accept: the advertised
/// stream window. hashicorp/yamux stream.go write sends
/// up to min(window, len) as one frame with no smaller
/// frame cap, so advertising 4MiB while rejecting frames
/// over 256KiB would kill compliant peers doing large
/// writes; stream.go readData likewise rejects only data
/// beyond the receive window (ErrRecvWindowExceeded).
/// Anything bigger than the window is a protocol error,
/// rejected from the header before allocating the
/// advertised length (C-TR-7: the length field alone
/// must not drive a 4GiB pre-allocation; the bound is
/// now one 4MiB frame, the same order as the WS frame
/// cap, and the payload then draws on the queue budgets).
pub(super) const YAMUX_MAX_FRAME_LENGTH: usize = YAMUX_STREAM_WINDOW;

pub(super) async fn read_yamux_frame(
    rd: &mut tokio::io::ReadHalf<BoxStream>,
) -> Result<(FrameKind, u32, Vec<u8>), CoreError> {
    let mut header = [0u8; 12];
    rd.read_exact(&mut header).await?;
    let frame_type = header[1];
    let flags = u16::from_be_bytes([header[2], header[3]]);
    let stream_id = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let length = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    if frame_type == 0 && length > YAMUX_MAX_FRAME_LENGTH {
        return Err(msg(format!(
            "yamux data frame too large: {length} > {YAMUX_MAX_FRAME_LENGTH}"
        )));
    }
    let mut payload = Vec::new();
    if frame_type == 0 && length > 0 {
        payload = vec![0u8; length];
        rd.read_exact(&mut payload).await?;
    }
    let kind = if frame_type == 1 && flags & 12 != 0 {
        // FIN/RST may ride a window-update frame.
        FrameKind::Fin
    } else if frame_type == 1 {
        FrameKind::WindowUpdate(length as u32)
    } else if frame_type == 2 {
        FrameKind::Ping {
            syn: flags & 1 != 0,
            value: length as u32,
        }
    } else if frame_type == 0 && flags & 12 != 0 && payload.is_empty() {
        FrameKind::Fin
    } else if frame_type == 0 && flags & 12 != 0 {
        FrameKind::DataFin
    } else if frame_type == 0 && !payload.is_empty() {
        FrameKind::Data
    } else {
        FrameKind::Other
    };
    Ok((kind, stream_id, payload))
}
