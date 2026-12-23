//! Multiplex client (official: `common/mux/client.go` over
//! sagernet/sing-mux: protocol.go request/stream-request framing,
//! session.go smux/yamux/h2mux, padding.go, client.go pooling).
//!
//! Wire format: underlying connection dials the mux destination
//! `sp.mux.sing-box.arpa:444` through the outbound protocol, then
//! a 2-byte request [version, protocol] (+ padding flag/length in
//! version 1 when padding enabled). Each stream starts with
//! [flags u16 BE][socksaddr destination]; the server replies
//! [status u8] (+ varbin message on error) before data.
//! Protocols: h2mux (default, HTTP/2 CONNECT streams to
//! https://localhost), smux (sagernet/smux v1 frames), yamux
//! (hashicorp/yamux frames, 256KiB initial window).
//!
//! Pooling: max_connections / min_streams / max_streams follow
//! sing-mux client.go offer() semantics in simplified form
//! (least-loaded session reuse; new session when every session is
//! at max_streams or below min_streams and max_connections allows;
//! default min_streams=8 when both limits are zero).
//! Deviation (explicit): new-session establishment is
//! single-flighted through `common::SessionDialGate` with
//! bounded failure backoff, so a concurrent burst on an empty
//! (or saturated) pool dials one underlying connection instead
//! of stampeding; followers then re-evaluate the pooling rules
//! above, so max_connections/min_streams growth still happens,
//! just serialized. Stream-open failures are not establishment
//! failures and never trip the backoff.
//!
//! UDP-over-mux: stream request flags udp|packet-addr, packets
//! [socksaddr][len u16][payload] both ways after the status byte
//! (sing-mux client.go ListenPacket / server_conn.go).
//! Brutal (sing-mux brutal.go): the speed-exchange stream
//! (_BrutalBwExchange) runs on every new session; the local
//! setsockopt (TCP_CONGESTION "brutal" + TCP_BRUTAL_PARAMS,
//! needs the tcp-brutal kernel module) is attempted when the
//! underlying stream is a bare TCP socket. Client-side
//! setsockopt failure is non-fatal exactly like official
//! (debug log only there); server-side failure is returned
//! in the exchange response like official. The underlay fd
//! is walked through protocol wrapping layers (TLS,
//! transports, protocol bridges — common::preserve_raw_fd,
//! official common.Cast Upstream() walk), so brutal applies
//! over wrapped underlays too; only underlays with no TCP
//! socket (QUIC, nested mux) report no fd.

use common::{msg, BoxStream, CoreError, Target};
use option::MultiplexOptions;
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

pub const MUX_DESTINATION_HOST: &str = "sp.mux.sing-box.arpa";
pub const MUX_DESTINATION_PORT: u16 = 444;

const PROTO_SMUX: u8 = 0;
const PROTO_YAMUX: u8 = 1;
const PROTO_H2MUX: u8 = 2;

fn protocol_id(name: &str) -> u8 {
    match name {
        "smux" => PROTO_SMUX,
        "yamux" => PROTO_YAMUX,
        _ => PROTO_H2MUX, // "" and "h2mux" (sing-mux NewClient)
    }
}

/// sing-mux EncodeRequest.
fn encode_request(protocol: u8, padding: bool) -> Vec<u8> {
    if padding {
        let padding_len = 256 + (tls::tls13::rand_bytes(2)[0] as usize % 512);
        let mut out = vec![1u8, protocol, 1];
        out.extend_from_slice(&(padding_len as u16).to_be_bytes());
        out.resize(out.len() + padding_len, 0);
        out
    } else {
        vec![0u8, protocol]
    }
}

/// sing-mux EncodeStreamRequest (TCP).
fn encode_stream_request(target: &Target) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_be_bytes()); // flags: TCP
    out.extend_from_slice(&common::socksaddr(&target.host, target.port));
    out
}

/// sing-mux brutal.go BrutalExchangeDomain / MbpsToBps.
pub const BRUTAL_EXCHANGE_DOMAIN: &str = "_BrutalBwExchange";
const MBPS_TO_BPS: u64 = 125_000;

/// Inbound multiplex brutal speeds (common/mux/router.go).
#[derive(Debug, Clone, Copy)]
pub struct BrutalOptions {
    pub up_mbps: i64,
    pub down_mbps: i64,
}

fn brutal_bps(mbps: i64) -> u64 {
    (mbps.max(0) as u64).saturating_mul(MBPS_TO_BPS)
}

/// sing-mux client.go brutalExchange: open the exchange
/// stream, send our receive rate, read the server's, then
/// best-effort setsockopt at min(send, server receive).
async fn brutal_exchange(
    session: &Session,
    options: &MultiplexOptions,
    underlying_fd: Option<i32>,
) -> Result<(), CoreError> {
    let mut stream = session.open().await?;
    let mut request = Vec::new();
    request.extend_from_slice(&0u16.to_be_bytes());
    request.extend_from_slice(&common::socksaddr(BRUTAL_EXCHANGE_DOMAIN, 0));
    request.extend_from_slice(&brutal_bps(options.brutal_down_mbps).to_be_bytes());
    stream.write_all(&request).await?;
    // Mux stream status byte precedes the brutal response.
    let mut status = [0u8; 1];
    stream.read_exact(&mut status).await?;
    if status[0] != 0 {
        return Err(msg("stream rejected by server"));
    }
    let mut ok = [0u8; 1];
    stream.read_exact(&mut ok).await?;
    let server_receive_bps = if ok[0] != 0 {
        let mut buf = [0u8; 8];
        stream.read_exact(&mut buf).await?;
        u64::from_be_bytes(buf)
    } else {
        // varbin message (brutal.go ReadBrutalResponse).
        let mut len = 0u64;
        let mut shift = 0;
        loop {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await?;
            len |= u64::from(byte[0] & 0x7f) << shift;
            if byte[0] & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 63 {
                return Err(msg("bad error message length"));
            }
        }
        let mut message = vec![0u8; (len as usize).min(4096)];
        stream.read_exact(&mut message).await?;
        return Err(msg(format!(
            "remote error: {}",
            String::from_utf8_lossy(&message)
        )));
    };
    let _ = stream.shutdown().await;
    let send_bps = brutal_bps(options.brutal_up_mbps).min(server_receive_bps);
    if let Some(fd) = underlying_fd {
        // Official client logs this at debug and continues.
        let _ = common::set_tcp_brutal(fd, send_bps);
    }
    Ok(())
}

/// sing-mux server.go brutal exchange stream handling.
/// Writes the mux status byte, then the brutal response.
async fn serve_brutal_exchange(
    mut stream: BoxStream,
    brutal: Option<BrutalOptions>,
    session_fd: Option<i32>,
) {
    let mut buf = [0u8; 8];
    if stream.read_exact(&mut buf).await.is_err() {
        return;
    }
    let client_receive_bps = u64::from_be_bytes(buf);
    let response: Result<u64, String> = match brutal {
        None => Err("brutal is not enabled by the server".to_string()),
        Some(options) => {
            let send_bps = brutal_bps(options.up_mbps).min(client_receive_bps);
            match session_fd {
                Some(fd) => common::set_tcp_brutal(fd, send_bps)
                    .map(|()| brutal_bps(options.down_mbps))
                    .map_err(|e| format!("enable TCP Brutal: {e}")),
                None => Err(
                    "enable TCP Brutal: brutal: nested multiplexing is not supported:                      cannot convert connection to syscall.Conn"
                        .to_string(),
                ),
            }
        }
    };
    let mut out = vec![0u8]; // mux status success
    match response {
        Ok(receive_bps) => {
            out.push(1);
            out.extend_from_slice(&receive_bps.to_be_bytes());
        }
        Err(message) => {
            out.push(0);
            // varbin uvarint length + message.
            let mut len = message.len() as u64;
            loop {
                let mut byte = (len & 0x7f) as u8;
                len >>= 7;
                if len > 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if len == 0 {
                    break;
                }
            }
            out.extend_from_slice(message.as_bytes());
        }
    }
    let _ = stream.write_all(&out).await;
    let _ = stream.shutdown().await;
}

// ---- padding conn (sing-mux padding.go, first 16 frames) ----

fn padding_wrap(stream: BoxStream) -> BoxStream {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let (mut rd, mut wr) = tokio::io::split(stream);
    runtime::spawn_scoped(async move {
        let mut writes = 0;
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if writes < 16 {
                        writes += 1;
                        let pad_len = (tls::tls13::rand_bytes(1)[0] as usize) % 256;
                        let mut frame = Vec::new();
                        frame.extend_from_slice(&(n as u16).to_be_bytes());
                        frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
                        frame.extend_from_slice(&buf[..n]);
                        frame.resize(frame.len() + pad_len, 0);
                        if wr.write_all(&frame).await.is_err() {
                            break;
                        }
                    } else if wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        let mut reads = 0;
        loop {
            if reads < 16 {
                let mut header = [0u8; 4];
                if rd.read_exact(&mut header).await.is_err() {
                    break;
                }
                reads += 1;
                let data_len = u16::from_be_bytes([header[0], header[1]]) as usize;
                let pad_len = u16::from_be_bytes([header[2], header[3]]) as usize;
                let mut data = vec![0u8; data_len];
                if rd.read_exact(&mut data).await.is_err() {
                    break;
                }
                let mut pad = vec![0u8; pad_len];
                if rd.read_exact(&mut pad).await.is_err() {
                    break;
                }
                if app_wr.write_all(&data).await.is_err() {
                    break;
                }
            } else {
                let mut buf = [0u8; 16 * 1024];
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if app_wr.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    common::tag_stream(app, underlay_fd)
}

// ---- frame sessions (smux / yamux) ----

/// yamux per-stream window: both sides assume an initial
/// 256KiB; SYN/ACK window updates carry only the delta
/// beyond it (hashicorp/yamux mux.go DefaultConfig
/// MaxStreamWindowSize = initialStreamWindow).
const YAMUX_STREAM_WINDOW: usize = YAMUX_MAX_FRAME_LENGTH;

/// Cap on accumulated send credit. A compliant peer grants
/// only consumed bytes, so credit stays near the stream
/// window; the cap keeps a peer flooding window updates
/// from overflowing the counter (C-TR-8).
const YAMUX_MAX_SEND_WINDOW: i64 = 16 * 1024 * 1024;

/// Per-stream receive queue bounds (C-TR-8): at most this
/// many frames and this many queued bytes per stream. The
/// session reader blocks when either bound is hit, which
/// backpressures the underlay instead of growing memory;
/// legitimate data is never dropped to enforce the bound.
/// The byte bound exceeds the yamux window, so a compliant
/// yamux peer never stalls the reader; it binds smux, which
/// has no window (sagernet/smux stream.go pushBytes likewise
/// blocks the session receive loop on a full stream buffer).
const MUX_STREAM_QUEUE_FRAMES: usize = 64;
const MUX_STREAM_QUEUE_BYTES: usize = 512 * 1024;

/// yamux send window: writers block until the peer grants
/// window via type-1 frames. Closing the window (session
/// teardown) wakes a blocked writer with 0 so its bridge
/// task exits instead of leaking (C-TR-8 lifecycle).
#[derive(Clone)]
struct SendWindow {
    inner: Arc<(Mutex<(i64, bool)>, tokio::sync::Notify)>,
}

impl SendWindow {
    fn new() -> Self {
        Self {
            inner: Arc::new((
                Mutex::new((YAMUX_STREAM_WINDOW as i64, false)),
                tokio::sync::Notify::new(),
            )),
        }
    }
    fn grant(&self, n: i64) {
        let mut guard = self.inner.0.lock().unwrap();
        guard.0 = guard.0.saturating_add(n).min(YAMUX_MAX_SEND_WINDOW);
        drop(guard);
        // Single waiter per stream; notify_one also stores a
        // permit when the waiter has not registered yet.
        self.inner.1.notify_one();
    }
    fn close(&self) {
        self.inner.0.lock().unwrap().1 = true;
        self.inner.1.notify_one();
    }
    async fn take(&self, want: usize) -> usize {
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
struct RecvWindow {
    inner: Arc<Mutex<i64>>,
}

impl RecvWindow {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(YAMUX_STREAM_WINDOW as i64)),
        }
    }
    fn try_consume(&self, n: usize) -> bool {
        let mut guard = self.inner.lock().unwrap();
        if n as i64 > *guard {
            return false;
        }
        *guard -= n as i64;
        true
    }
    fn replenish(&self, n: usize) {
        let mut guard = self.inner.lock().unwrap();
        *guard = (*guard + n as i64).min(YAMUX_STREAM_WINDOW as i64);
    }
}

/// One queued receive item: payload plus the queue-budget
/// permit held until the consumer has written it to the app
/// side. `None` is the stream FIN, queued in order.
type FrameQueueItem = Option<(Vec<u8>, tokio::sync::OwnedSemaphorePermit)>;

#[derive(Clone)]
struct FrameStreamHandles {
    sender: mpsc::Sender<FrameQueueItem>,
    send_window: SendWindow,
    recv_window: RecvWindow,
    queue_budget: Arc<tokio::sync::Semaphore>,
}

type FrameStreams = HashMap<u32, FrameStreamHandles>;
type FrameWriter = Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>;

/// Enqueue received data under the queue bounds; blocks
/// (backpressure) while the stream queue is full. Errors
/// only when the consumer is gone (app dropped the stream).
async fn enqueue_frame_data(handles: &FrameStreamHandles, payload: Vec<u8>) -> Result<(), ()> {
    // Frame caps (yamux 256KiB, smux u16 length) keep every
    // payload below the byte budget, so this cannot wait on
    // a size that can never be granted.
    let permit = handles
        .queue_budget
        .clone()
        .acquire_many_owned(payload.len() as u32)
        .await
        .map_err(|_| ())?;
    handles
        .sender
        .send(Some((payload, permit)))
        .await
        .map_err(|_| ())
}

/// Remove `stream_id` only if it still holds this stream's
/// queue budget, so a late cleanup cannot evict a new
/// stream that reused the id. Identity is the budget Arc:
/// the consumer must not hold a queue sender clone, or the
/// channel would never close and the consumer would leak.
fn remove_frame_stream(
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
struct FrameConsumer {
    protocol: u8,
    stream_id: u32,
    recv_window: RecvWindow,
    queue_budget: Arc<tokio::sync::Semaphore>,
    writer: FrameWriter,
    streams: Arc<Mutex<FrameStreams>>,
}

fn spawn_frame_consumer(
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
                Some((data, permit)) => {
                    let len = data.len();
                    if app_wr.write_all(&data).await.is_err() {
                        break;
                    }
                    drop(permit);
                    if protocol == PROTO_YAMUX && len > 0 {
                        recv_window.replenish(len);
                        let mut header = vec![0u8, 1];
                        header.extend_from_slice(&0u16.to_be_bytes());
                        header.extend_from_slice(&stream_id.to_be_bytes());
                        header.extend_from_slice(&(len as u32).to_be_bytes());
                        let mut guard = writer.lock().await;
                        let _ = guard.write_all(&header).await;
                    }
                }
                None => break,
            }
        }
        let _ = app_wr.shutdown().await;
        remove_frame_stream(&streams, stream_id, &queue_budget);
    });
}

struct FrameSession {
    protocol: u8,
    writer: FrameWriter,
    streams: Arc<Mutex<FrameStreams>>,
    next_id: AtomicU32,
    closed: AtomicBool,
    active: AtomicUsize,
}

impl FrameSession {
    fn new(stream: BoxStream, protocol: u8) -> Arc<Self> {
        let (mut rd, wr) = tokio::io::split(stream);
        let session = Arc::new(Self {
            protocol,
            writer: Arc::new(tokio::sync::Mutex::new(wr)),
            streams: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            active: AtomicUsize::new(0),
        });
        let reader_session = session.clone();
        runtime::spawn_scoped(async move {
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
                    FrameKind::Ping => {
                        if protocol == PROTO_YAMUX {
                            let _ = reader_session
                                .write_yamux(2, 2, 0, payload.len() as u32)
                                .await;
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
        session
    }

    async fn write_raw(&self, bytes: &[u8]) -> Result<(), CoreError> {
        let mut guard = self.writer.lock().await;
        guard.write_all(bytes).await?;
        Ok(())
    }

    async fn write_yamux(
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

    async fn open(self: &Arc<Self>) -> Result<BoxStream, CoreError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(msg("mux session closed"));
        }
        let stream_id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<FrameQueueItem>(MUX_STREAM_QUEUE_FRAMES);
        let handles = FrameStreamHandles {
            sender: tx,
            send_window: SendWindow::new(),
            recv_window: RecvWindow::new(),
            queue_budget: Arc::new(tokio::sync::Semaphore::new(MUX_STREAM_QUEUE_BYTES)),
        };
        let window = handles.send_window.clone();
        self.streams
            .lock()
            .unwrap()
            .insert(stream_id, handles.clone());
        self.active.fetch_add(1, Ordering::Relaxed);
        // SYN; a failed SYN must not leak the entry or the
        // active count.
        let syn = if self.protocol == PROTO_SMUX {
            let mut header = vec![1u8, 0]; // version 1, cmdSYN
            header.extend_from_slice(&0u16.to_le_bytes());
            header.extend_from_slice(&stream_id.to_le_bytes());
            self.write_raw(&header).await
        } else {
            self.write_yamux(1, 1, stream_id, 0).await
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

enum FrameKind {
    Data,
    DataFin,
    Fin,
    Ping,
    WindowUpdate(u32),
    Other,
}

async fn read_smux_frame(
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
        3 => FrameKind::Ping,
        _ => FrameKind::Other,
    };
    Ok((kind, stream_id, payload))
}

/// Largest yamux data frame we accept: the 256KiB stream
/// window (hashicorp/yamux mux.go DefaultConfig
/// MaxStreamWindowSize = initialStreamWindow; stream.go
/// readData rejects data beyond the receive window with
/// ErrRecvWindowExceeded). A compliant peer never sends a
/// frame larger than the window we advertise, so anything
/// bigger is a protocol error, rejected from the header
/// before allocating the advertised length (C-TR-7: the
/// length field alone must not drive a 4GiB pre-allocation).
const YAMUX_MAX_FRAME_LENGTH: usize = 256 * 1024;

async fn read_yamux_frame(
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
        FrameKind::Ping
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

// ---- h2mux session ----

struct H2Session {
    send_request: tokio::sync::Mutex<h2::client::SendRequest<bytes::Bytes>>,
    active: AtomicUsize,
    closed: AtomicBool,
}

impl H2Session {
    async fn new(stream: BoxStream) -> Result<Arc<Self>, CoreError> {
        let (send_request, connection) = h2::client::handshake(stream)
            .await
            .map_err(|e| msg(format!("h2mux handshake: {e}")))?;
        let session = Arc::new(Self {
            send_request: tokio::sync::Mutex::new(send_request),
            active: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        });
        let closed_flag = session.clone();
        runtime::spawn_scoped(async move {
            let _ = connection.await;
            closed_flag.closed.store(true, Ordering::Relaxed);
        });
        Ok(session)
    }

    async fn open(self: &Arc<Self>) -> Result<BoxStream, CoreError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(msg("mux session closed"));
        }
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://localhost")
            .body(())
            .map_err(|e| msg(format!("h2mux: {e}")))?;
        let (response, send_stream) = {
            let mut guard = self.send_request.lock().await;
            guard
                .send_request(request, false)
                .map_err(|e| msg(format!("h2mux: {e}")))?
        };
        self.active.fetch_add(1, Ordering::Relaxed);
        let session = self.clone();
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
        let mut send_stream = send_stream;
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if send_stream
                            .send_data(bytes::Bytes::copy_from_slice(&buf[..n]), false)
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = send_stream.send_data(bytes::Bytes::new(), true);
            session.active.fetch_sub(1, Ordering::Relaxed);
        });
        runtime::spawn_scoped(async move {
            match response.await {
                Ok(response) if response.status() == http::StatusCode::OK => {
                    let mut recv = response.into_body();
                    while let Some(Ok(data)) = recv.data().await {
                        // Release flow-control capacity only
                        // after consumption, not on receipt
                        // (C-TR-8 early window update).
                        if app_wr.write_all(&data).await.is_err() {
                            break;
                        }
                        let _ = recv.flow_control().release_capacity(data.len());
                    }
                }
                _ => {}
            }
            let _ = app_wr.shutdown().await;
        });
        Ok(Box::pin(app))
    }
}

enum Session {
    Frame(Arc<FrameSession>),
    H2(Arc<H2Session>),
}

impl Session {
    fn active(&self) -> usize {
        match self {
            Session::Frame(s) => s.active.load(Ordering::Relaxed),
            Session::H2(s) => s.active.load(Ordering::Relaxed),
        }
    }
    fn closed(&self) -> bool {
        match self {
            Session::Frame(s) => s.closed.load(Ordering::Relaxed),
            Session::H2(s) => s.closed.load(Ordering::Relaxed),
        }
    }
    async fn open(&self) -> Result<BoxStream, CoreError> {
        match self {
            Session::Frame(s) => s.open().await,
            Session::H2(s) => s.open().await,
        }
    }
}

pub struct MuxClient {
    options: MultiplexOptions,
    sessions: tokio::sync::Mutex<Vec<Arc<Session>>>,
    /// Single-flight + failure backoff for new-session
    /// establishment (see module docs).
    dial_gate: common::SessionDialGate<Arc<Session>>,
}

impl MuxClient {
    pub fn new(options: MultiplexOptions) -> Self {
        Self {
            options,
            sessions: tokio::sync::Mutex::new(Vec::new()),
            dial_gate: common::SessionDialGate::new(),
        }
    }

    /// Dial `target` through a mux stream. `dial_underlying`
    /// produces a stream to the mux destination through the
    /// outbound protocol (engine dials sp.mux.sing-box.arpa:444).
    pub async fn dial<F, Fut>(
        &self,
        target: &Target,
        dial_underlying: F,
    ) -> Result<BoxStream, CoreError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<BoxStream, CoreError>>,
    {
        let mut stream = self.open_stream(dial_underlying).await?;
        stream.write_all(&encode_stream_request(target)).await?;
        // Read stream response lazily in bridge: first byte
        // status, error message varbin on failure.
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
        let (mut rd, mut wr) = tokio::io::split(stream);
        runtime::spawn_scoped(async move {
            let _ = tokio::io::copy(&mut app_rd, &mut wr).await;
            let _ = wr.shutdown().await;
        });
        runtime::spawn_scoped(async move {
            let mut status = [0u8; 1];
            if rd.read_exact(&mut status).await.is_err() {
                let _ = app_wr.shutdown().await;
                return;
            }
            if status[0] != 0 {
                let mut len_buf = [0u8; 2];
                if rd.read_exact(&mut len_buf).await.is_ok() {
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut message = vec![0u8; len];
                    let _ = rd.read_exact(&mut message).await;
                }
                let _ = app_wr.shutdown().await;
                return;
            }
            let _ = tokio::io::copy(&mut rd, &mut app_wr).await;
            let _ = app_wr.shutdown().await;
        });
        Ok(Box::pin(app))
    }

    /// UDP-over-mux packet connection to `dst` (packet-addr
    /// framing, so send_to destinations may vary).
    pub async fn listen_packet<F, Fut>(
        &self,
        dst: &common::UdpAddr,
        dial_underlying: F,
    ) -> Result<adapter::PacketConn, CoreError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<BoxStream, CoreError>>,
    {
        let mut stream = self.open_stream(dial_underlying).await?;
        // StreamRequest flags: udp (1) | packet-addr (2).
        let mut request = Vec::new();
        request.extend_from_slice(&3u16.to_be_bytes());
        request.extend_from_slice(&common::socksaddr(&dst.host, dst.port));
        stream.write_all(&request).await?;
        let (conn, inject_tx, mut out_rx) = adapter::channel_pair();
        let (mut rd, mut wr) = tokio::io::split(stream);
        runtime::spawn_scoped(async move {
            while let Some((dst, payload)) = out_rx.recv().await {
                let mut frame = common::socksaddr(&dst.host, dst.port);
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(&payload);
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });
        runtime::spawn_scoped(async move {
            // Status byte precedes the first reply packet.
            let mut status = [0u8; 1];
            if rd.read_exact(&mut status).await.is_err() || status[0] != 0 {
                return;
            }
            loop {
                let Ok((host, port)) = read_socksaddr_stream(&mut rd).await else {
                    return;
                };
                let mut len_buf = [0u8; 2];
                if rd.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut payload = vec![0u8; len];
                if rd.read_exact(&mut payload).await.is_err() {
                    return;
                }
                if inject_tx
                    .send((common::UdpAddr::new(host, port), payload))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(conn)
    }

    async fn open_stream<F, Fut>(&self, mut dial_underlying: F) -> Result<BoxStream, CoreError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<BoxStream, CoreError>>,
    {
        let protocol = protocol_id(&self.options.protocol);
        let max_connections = self.options.max_connections;
        let max_streams = self.options.max_streams;
        let mut min_streams = self.options.min_streams;
        if max_streams == 0 && max_connections == 0 && min_streams == 0 {
            min_streams = 8;
        }
        // Stream-open failures get one retry (a session may
        // have died between selection and open); follower
        // re-evaluations below do not consume that retry.
        let mut open_failures = 0;
        loop {
            let (reusable, need_new) = {
                let mut sessions = self.sessions.lock().await;
                sessions.retain(|s| !s.closed());
                let reusable = sessions
                    .iter()
                    .filter(|s| max_streams == 0 || (s.active() as i64) < max_streams)
                    .min_by_key(|s| s.active())
                    .cloned();
                // sing-mux selectSession: brutal always reuses
                // the single existing session.
                let need_new = match &reusable {
                    None => true,
                    Some(_) if self.options.brutal_enabled => false,
                    Some(s) => {
                        (min_streams > 0 && (s.active() as i64) >= min_streams)
                            && (max_connections == 0 || (sessions.len() as i64) < max_connections)
                    }
                };
                (reusable, need_new)
            };
            let session = if need_new {
                // Single-flight establishment: concurrent
                // callers that all decided need_new share one
                // underlying dial. The leader pools its session
                // before publishing, so followers re-evaluate
                // the pooling rules against the updated pool
                // (reuse it, or grow another session when
                // min_streams/max_connections still demand one)
                // instead of blindly sharing past max_streams.
                let options = self.options.clone();
                let sessions = &self.sessions;
                let dial_ref = &mut dial_underlying;
                let (session, leader) = self
                    .dial_gate
                    .run(move || async move {
                        let mut underlying = dial_ref().await?;
                        let underlying_fd = common::box_stream_raw_fd(&underlying);
                        underlying
                            .write_all(&encode_request(protocol, options.padding))
                            .await?;
                        let underlying = if options.padding {
                            padding_wrap(underlying)
                        } else {
                            underlying
                        };
                        let session = if protocol == PROTO_H2MUX {
                            Session::H2(H2Session::new(underlying).await?)
                        } else {
                            Session::Frame(FrameSession::new(underlying, protocol))
                        };
                        let session = Arc::new(session);
                        if options.brutal_enabled {
                            brutal_exchange(&session, &options, underlying_fd)
                                .await
                                .map_err(|e| msg(format!("brutal exchange: {e}")))?;
                        }
                        sessions.lock().await.push(session.clone());
                        Ok(session)
                    })
                    .await?;
                if !leader {
                    continue;
                }
                session
            } else {
                reusable.unwrap()
            };
            match session.open().await {
                Ok(stream) => {
                    // Session proved live: clear any
                    // establishment backoff.
                    self.dial_gate.record_success();
                    return Ok(stream);
                }
                Err(_) => {
                    open_failures += 1;
                    if open_failures >= 2 {
                        return Err(msg("multiplex: failed to open stream"));
                    }
                }
            }
        }
    }
}

async fn read_socksaddr_stream(
    rd: &mut tokio::io::ReadHalf<BoxStream>,
) -> Result<(String, u16), CoreError> {
    let mut head = [0u8; 1];
    rd.read_exact(&mut head).await?;
    let host = match head[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            rd.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            rd.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            rd.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            rd.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        other => return Err(msg(format!("mux: unknown address type {other}"))),
    };
    let mut port = [0u8; 2];
    rd.read_exact(&mut port).await?;
    Ok((host, u16::from_be_bytes(port)))
}

// ---- mux server (sing-mux server.go / session.go) ----

/// One accepted mux stream request (sing-mux protocol.go
/// StreamRequest): flags bit0 = UDP, bit1 = packet-addr.
pub struct MuxStreamRequest {
    pub udp: bool,
    pub packet_addr: bool,
    pub host: String,
    pub port: u16,
}

async fn read_socksaddr(rd: &mut BoxStream) -> Result<(String, u16), CoreError> {
    let mut head = [0u8; 1];
    rd.read_exact(&mut head).await?;
    let host = match head[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            rd.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            rd.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            rd.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            rd.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        other => return Err(msg(format!("mux: unknown address type {other}"))),
    };
    let mut port = [0u8; 2];
    rd.read_exact(&mut port).await?;
    Ok((host, u16::from_be_bytes(port)))
}

/// Serve one mux session over `stream` (already at the mux
/// destination). `padding_required` is the inbound multiplex
/// padding option: non-padded connections are rejected when set
/// (sing-mux server.go). Each accepted stream is handed to
/// `handler` with its stream request; the handler owns writing
/// the status byte (server_conn.go: first write prepends
/// statusSuccess, HandshakeFailure writes statusError+varbin).
pub type MuxHandler = std::sync::Arc<
    dyn Fn(MuxStreamRequest, BoxStream) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

pub async fn serve_mux_session(
    mut stream: BoxStream,
    padding_required: bool,
    brutal: Option<BrutalOptions>,
    handler: MuxHandler,
) -> Result<(), CoreError> {
    let session_fd = common::box_stream_raw_fd(&stream);
    // Intercept the brutal exchange stream (sing-mux
    // server.go): it never reaches the route handler.
    let handler: MuxHandler = std::sync::Arc::new(move |request, stream| {
        if !request.udp && request.host == BRUTAL_EXCHANGE_DOMAIN {
            Box::pin(serve_brutal_exchange(stream, brutal, session_fd))
        } else {
            handler(request, stream)
        }
    });
    // ReadRequest (protocol.go).
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    let (version, protocol) = (head[0], head[1]);
    if version > 1 {
        return Err(msg(format!("unsupported version: {version}")));
    }
    let mut padding = false;
    if version == 1 {
        let mut flag = [0u8; 1];
        stream.read_exact(&mut flag).await?;
        padding = flag[0] != 0;
        if padding {
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; u16::from_be_bytes(len) as usize];
            stream.read_exact(&mut skip).await?;
        }
    }
    if padding {
        stream = padding_wrap(stream);
    } else if padding_required {
        return Err(msg("non-padded connection rejected"));
    }
    match protocol {
        PROTO_SMUX | PROTO_YAMUX => serve_frame_session(stream, protocol, handler).await,
        PROTO_H2MUX => serve_h2_session(stream, handler).await,
        other => Err(msg(format!("unexpected protocol {other}"))),
    }
}

async fn dispatch_mux_stream(mut stream: BoxStream, handler: MuxHandler) {
    let mut flags = [0u8; 2];
    if stream.read_exact(&mut flags).await.is_err() {
        return;
    }
    let flags = u16::from_be_bytes(flags);
    let Ok((host, port)) = read_socksaddr(&mut stream).await else {
        return;
    };
    let request = MuxStreamRequest {
        udp: flags & 1 != 0,
        packet_addr: flags & 2 != 0,
        host,
        port,
    };
    handler(request, stream).await;
}

async fn serve_frame_session(
    stream: BoxStream,
    protocol: u8,
    handler: MuxHandler,
) -> Result<(), CoreError> {
    let (mut rd, wr) = tokio::io::split(stream);
    let writer: FrameWriter = Arc::new(tokio::sync::Mutex::new(wr));
    let streams: Arc<Mutex<FrameStreams>> = Arc::new(Mutex::new(HashMap::new()));
    'session: loop {
        let frame = if protocol == PROTO_SMUX {
            read_smux_frame(&mut rd).await
        } else {
            read_yamux_frame(&mut rd).await
        };
        let Ok((kind, stream_id, payload)) = frame else {
            break;
        };
        // smux cmdSYN / yamux SYN flag surface as Other or
        // WindowUpdate with the stream id; yamux clients may
        // also piggyback data on the SYN frame, so data for
        // an unknown id creates the stream. Stream 0 is the
        // session itself and never carries stream data.
        match kind {
            FrameKind::Data | FrameKind::DataFin => {
                if stream_id == 0 {
                    continue;
                }
                let is_fin = matches!(kind, FrameKind::DataFin);
                let existing = streams.lock().unwrap().get(&stream_id).cloned();
                let handles = match existing {
                    Some(handles) => handles,
                    None => {
                        spawn_mux_server_stream(protocol, stream_id, &writer, &handler, &streams)
                            .await
                    }
                };
                if protocol == PROTO_YAMUX && !handles.recv_window.try_consume(payload.len()) {
                    // Beyond the advertised window: protocol
                    // error, session ends (queued data still
                    // drains to the handler).
                    break 'session;
                }
                // Bounded queue with backpressure; window
                // credit follows consumption in the consumer,
                // not receipt here (C-TR-8).
                let _ = enqueue_frame_data(&handles, payload).await;
                if is_fin {
                    remove_frame_stream(&streams, stream_id, &handles.queue_budget);
                    let _ = handles.sender.send(None).await;
                }
            }
            FrameKind::Fin => {
                let handles = streams.lock().unwrap().remove(&stream_id);
                if let Some(handles) = handles {
                    let _ = handles.sender.send(None).await;
                }
            }
            FrameKind::WindowUpdate(length) => {
                if stream_id == 0 {
                    continue;
                }
                // yamux SYN is a window-update frame: unknown
                // id creates the stream (ACK sent at creation).
                let existing = streams.lock().unwrap().get(&stream_id).cloned();
                let handles = match existing {
                    Some(handles) => handles,
                    None => {
                        spawn_mux_server_stream(protocol, stream_id, &writer, &handler, &streams)
                            .await
                    }
                };
                handles.send_window.grant(length as i64);
            }
            FrameKind::Ping => {
                if protocol == PROTO_YAMUX {
                    let mut header = vec![0u8, 2];
                    header.extend_from_slice(&2u16.to_be_bytes());
                    header.extend_from_slice(&0u32.to_be_bytes());
                    header.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    let mut guard = writer.lock().await;
                    let _ = guard.write_all(&header).await;
                }
            }
            FrameKind::Other => {
                if stream_id == 0 || streams.lock().unwrap().contains_key(&stream_id) {
                    continue;
                }
                spawn_mux_server_stream(protocol, stream_id, &writer, &handler, &streams).await;
            }
        }
    }
    // Wake window-blocked writers and drop the queue
    // senders: consumers drain queued data, then see EOF.
    let entries: Vec<_> = streams
        .lock()
        .unwrap()
        .drain()
        .map(|(_, handles)| handles)
        .collect();
    for handles in entries {
        handles.send_window.close();
    }
    Ok(())
}

/// Create a server stream: bounded receive queue, consumer
/// granting yamux credit after consumption, writer bridge
/// honoring the peer window, handler dispatch. For yamux
/// the ACK (flag 2, zero delta beyond the assumed initial
/// window, like hashicorp/yamux stream establishment) is
/// sent once at creation; no per-stream ACK bookkeeping is
/// retained afterwards (C-TR-8 lifecycle).
async fn spawn_mux_server_stream(
    protocol: u8,
    stream_id: u32,
    writer: &FrameWriter,
    handler: &MuxHandler,
    streams: &Arc<Mutex<FrameStreams>>,
) -> FrameStreamHandles {
    let (tx, rx) = mpsc::channel::<FrameQueueItem>(MUX_STREAM_QUEUE_FRAMES);
    let handles = FrameStreamHandles {
        sender: tx,
        send_window: SendWindow::new(),
        recv_window: RecvWindow::new(),
        queue_budget: Arc::new(tokio::sync::Semaphore::new(MUX_STREAM_QUEUE_BYTES)),
    };
    let window = handles.send_window.clone();
    streams.lock().unwrap().insert(stream_id, handles.clone());
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, app_wr) = tokio::io::split(bridge);
    let write_writer = writer.clone();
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
                        if protocol == PROTO_YAMUX {
                            take = window.take(take).await;
                            if take == 0 {
                                // Session torn down while
                                // waiting for credit.
                                failed = true;
                                break;
                            }
                        }
                        let payload = &buf[offset..offset + take];
                        let frame = if protocol == PROTO_SMUX {
                            let mut frame = vec![1u8, 2];
                            frame.extend_from_slice(&(take as u16).to_le_bytes());
                            frame.extend_from_slice(&stream_id.to_le_bytes());
                            frame.extend_from_slice(payload);
                            frame
                        } else {
                            let mut frame = vec![0u8, 0];
                            frame.extend_from_slice(&0u16.to_be_bytes());
                            frame.extend_from_slice(&stream_id.to_be_bytes());
                            frame.extend_from_slice(&(take as u32).to_be_bytes());
                            frame.extend_from_slice(payload);
                            frame
                        };
                        let mut guard = write_writer.lock().await;
                        if guard.write_all(&frame).await.is_err() {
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
        let fin = if protocol == PROTO_SMUX {
            let mut frame = vec![1u8, 1];
            frame.extend_from_slice(&0u16.to_le_bytes());
            frame.extend_from_slice(&stream_id.to_le_bytes());
            frame
        } else {
            let mut frame = vec![0u8, 0];
            frame.extend_from_slice(&4u16.to_be_bytes());
            frame.extend_from_slice(&stream_id.to_le_bytes());
            frame.extend_from_slice(&0u32.to_be_bytes());
            frame
        };
        let mut guard = write_writer.lock().await;
        let _ = guard.write_all(&fin).await;
    });
    spawn_frame_consumer(
        rx,
        app_wr,
        FrameConsumer {
            protocol,
            stream_id,
            recv_window: handles.recv_window.clone(),
            queue_budget: handles.queue_budget.clone(),
            writer: writer.clone(),
            streams: streams.clone(),
        },
    );
    let handler = handler.clone();
    runtime::spawn_scoped(dispatch_mux_stream(Box::pin(app), handler));
    if protocol == PROTO_YAMUX {
        let mut header = vec![0u8, 1];
        header.extend_from_slice(&2u16.to_be_bytes());
        header.extend_from_slice(&stream_id.to_be_bytes());
        header.extend_from_slice(&0u32.to_be_bytes());
        let mut guard = writer.lock().await;
        let _ = guard.write_all(&header).await;
    }
    handles
}

async fn serve_h2_session(stream: BoxStream, handler: MuxHandler) -> Result<(), CoreError> {
    let mut connection = h2::server::handshake(stream)
        .await
        .map_err(|e| msg(format!("h2mux server handshake: {e}")))?;
    while let Some(request) = connection.accept().await {
        let Ok((_request, mut respond)) = request else {
            break;
        };
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .body(())
            .map_err(|e| msg(format!("h2mux: {e}")))?;
        let Ok(send_stream) = respond.send_response(response, false) else {
            continue;
        };
        let mut recv = _request.into_body();
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
        let mut send_stream = send_stream;
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if send_stream
                            .send_data(bytes::Bytes::copy_from_slice(&buf[..n]), false)
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = send_stream.send_data(bytes::Bytes::new(), true);
        });
        runtime::spawn_scoped(async move {
            while let Some(Ok(data)) = recv.data().await {
                // Release flow-control capacity only after
                // consumption, not on receipt (C-TR-8).
                if app_wr.write_all(&data).await.is_err() {
                    break;
                }
                let _ = recv.flow_control().release_capacity(data.len());
            }
            let _ = app_wr.shutdown().await;
        });
        let handler = handler.clone();
        runtime::spawn_scoped(dispatch_mux_stream(Box::pin(app), handler));
    }
    Ok(())
}

#[cfg(test)]
mod brutal_tests {
    use super::*;

    /// Brutal exchange wire format against our own mux
    /// server: with brutal disabled server-side the client
    /// surfaces the official remote error; with it enabled
    /// but no bare fd (duplex underlay) the server returns
    /// the nested-multiplexing error like sing-mux. The
    /// setsockopt success path needs the tcp-brutal kernel
    /// module and is not exercised here.
    #[tokio::test]
    async fn brutal_exchange_error_responses() {
        for (server_brutal, want) in [
            (None, "brutal is not enabled by the server"),
            (
                Some(BrutalOptions {
                    up_mbps: 10,
                    down_mbps: 10,
                }),
                "nested multiplexing is not supported",
            ),
        ] {
            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
            let handler: MuxHandler = std::sync::Arc::new(|_request, _stream| {
                Box::pin(async {}) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
            });
            runtime::spawn_scoped(serve_mux_session(
                Box::pin(server_side),
                false,
                server_brutal,
                handler,
            ));
            let mut options = MultiplexOptions {
                enabled: true,
                protocol: "smux".into(),
                brutal_enabled: true,
                brutal_up_mbps: 10,
                brutal_down_mbps: 10,
                ..Default::default()
            };
            options.padding = false;
            let client = MuxClient::new(options);
            let target = Target {
                host: "127.0.0.1".into(),
                port: 443,
                network: "tcp".into(),
                inbound: String::new(),
                meta: Default::default(),
            };
            let mut client_side = Some(Box::pin(client_side) as BoxStream);
            let result = client
                .dial(&target, || {
                    let stream = client_side.take().unwrap();
                    async move { Ok(stream) }
                })
                .await;
            let error = result.err().expect("brutal exchange must fail").to_string();
            assert!(error.contains(want), "{error} missing {want}");
            assert!(error.contains("brutal exchange"), "{error}");
        }
    }

    /// Protocol-wrapped underlay (duplex bridge over a real
    /// TCP socket, fd re-attached with preserve_raw_fd as
    /// the TLS/transport/protocol layers do): brutal must
    /// reach setsockopt on the socket instead of failing
    /// the nested-multiplexing cast. Without the tcp-brutal
    /// kernel module that surfaces as a setsockopt error;
    /// with it, the exchange succeeds.
    #[tokio::test]
    async fn brutal_exchange_through_wrapped_underlay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_tcp, _) = listener.accept().await.unwrap();
        // Wrap each socket in a duplex bridge (the shape of
        // every protocol layer) and re-attach the fd.
        let wrap = |tcp: tokio::net::TcpStream| -> BoxStream {
            let bare: BoxStream = Box::pin(tcp);
            let fd = common::box_stream_raw_fd(&bare);
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            runtime::spawn_scoped(async move {
                let mut bridge = bridge;
                let mut bare = bare;
                let _ = tokio::io::copy_bidirectional(&mut bridge, &mut bare).await;
            });
            common::tag_stream(app, fd)
        };
        let handler: MuxHandler = std::sync::Arc::new(|_request, _stream| {
            Box::pin(async {}) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        });
        runtime::spawn_scoped(serve_mux_session(
            wrap(server_tcp),
            true,
            Some(BrutalOptions {
                up_mbps: 10,
                down_mbps: 10,
            }),
            handler,
        ));
        let options = MultiplexOptions {
            enabled: true,
            protocol: "smux".into(),
            padding: true,
            brutal_enabled: true,
            brutal_up_mbps: 10,
            brutal_down_mbps: 10,
            ..Default::default()
        };
        let client = MuxClient::new(options);
        let target = Target {
            host: "127.0.0.1".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        let mut client_side = Some(wrap(client_tcp));
        let result = client
            .dial(&target, || {
                let stream = client_side.take().unwrap();
                async move { Ok(stream) }
            })
            .await;
        match result {
            Ok(_stream) => {} // tcp-brutal module present
            Err(error) => {
                let error = error.to_string();
                assert!(
                    !error.contains("nested multiplexing"),
                    "fd must walk the wrapping layers: {error}"
                );
                assert!(
                    error.contains("setsockopt") || error.contains("TCP Brutal"),
                    "{error}"
                );
            }
        }
    }
}

#[cfg(test)]
mod mux_hardening_tests {
    use super::*;

    fn yamux_header(frame_type: u8, flags: u16, stream_id: u32, length: u32) -> [u8; 12] {
        let mut header = [0u8; 12];
        header[1] = frame_type;
        header[2..4].copy_from_slice(&flags.to_be_bytes());
        header[4..8].copy_from_slice(&stream_id.to_be_bytes());
        header[8..12].copy_from_slice(&length.to_be_bytes());
        header
    }

    /// C-TR-7: a data frame header advertising more than the
    /// 256KiB stream window must be rejected from the header
    /// alone, before any payload allocation or read. The peer
    /// sends no payload at all: the old code pre-allocated the
    /// advertised length (up to 4GiB) and blocked in read_exact.
    #[tokio::test]
    async fn yamux_oversized_frame_rejected_before_allocation() {
        for length in [256 * 1024 + 1, u32::MAX] {
            let (mut peer, local) = tokio::io::duplex(1024);
            let local: BoxStream = Box::pin(local);
            let (mut rd, _wr) = tokio::io::split(local);
            peer.write_all(&yamux_header(0, 0, 1, length))
                .await
                .unwrap();
            let result =
                tokio::time::timeout(std::time::Duration::from_secs(2), read_yamux_frame(&mut rd))
                    .await
                    .expect("oversized frame must error from the header, not block on payload");
            let error = result.err().expect("oversized frame must error");
            assert!(error.to_string().contains("frame too large"), "{error}");
            drop(peer);
        }
    }

    /// C-TR-7 boundary: a frame exactly at the 256KiB window
    /// is legitimate and still delivered intact.
    #[tokio::test]
    async fn yamux_max_window_frame_accepted() {
        let (mut peer, local) = tokio::io::duplex(64 * 1024);
        let local: BoxStream = Box::pin(local);
        let (mut rd, _wr) = tokio::io::split(local);
        let payload = vec![0x5au8; 256 * 1024];
        let writer = tokio::spawn(async move {
            peer.write_all(&yamux_header(0, 0, 1, payload.len() as u32))
                .await
                .unwrap();
            peer.write_all(&payload).await.unwrap();
            peer
        });
        let (kind, stream_id, data) = read_yamux_frame(&mut rd).await.unwrap();
        assert!(matches!(kind, FrameKind::Data));
        assert_eq!(stream_id, 1);
        assert_eq!(data.len(), 256 * 1024);
        assert!(data.iter().all(|b| *b == 0x5a));
        let _peer = writer.await.unwrap();
    }

    async fn wait_until(mut check: impl FnMut() -> bool) -> bool {
        for _ in 0..200 {
            if check() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        check()
    }

    /// C-TR-8: the per-stream receive queue is bounded, so a
    /// fast peer and a stalled app produce backpressure on
    /// the underlay instead of unbounded queue growth, and
    /// no legitimate data is lost once the app drains.
    /// Old code queued into an unbounded channel: the peer
    /// write of 2MiB completed while the app never read.
    #[tokio::test]
    async fn smux_bounded_queue_backpressure_no_loss() {
        let (mut peer, local) = tokio::io::duplex(64 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_SMUX);
        let mut app = session.open().await.unwrap();
        let mut syn = [0u8; 8];
        peer.read_exact(&mut syn).await.unwrap();
        const FRAMES: usize = 128;
        const FRAME_LEN: usize = 16 * 1024;
        let writer = tokio::spawn(async move {
            for i in 0..FRAMES {
                let mut frame = vec![1u8, 2];
                frame.extend_from_slice(&(FRAME_LEN as u16).to_le_bytes());
                frame.extend_from_slice(&1u32.to_le_bytes());
                frame.extend_from_slice(&vec![i as u8; FRAME_LEN]);
                peer.write_all(&frame).await.unwrap();
            }
            peer
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !writer.is_finished(),
            "peer must be backpressured while the app is not reading"
        );
        let mut received = vec![0u8; FRAMES * FRAME_LEN];
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            app.read_exact(&mut received),
        )
        .await
        .expect("drain must not hang")
        .unwrap();
        for i in 0..FRAMES {
            assert!(
                received[i * FRAME_LEN..(i + 1) * FRAME_LEN]
                    .iter()
                    .all(|b| *b == i as u8),
                "frame {i} corrupted or lost"
            );
        }
        let _peer = writer.await.unwrap();
    }

    /// C-TR-8: yamux window credit is granted only after the
    /// app side consumed the data, not on receipt. Old code
    /// sent the window update as soon as the frame arrived,
    /// defeating flow control entirely.
    #[tokio::test]
    async fn yamux_window_update_only_after_consumption() {
        let (mut peer, local) = tokio::io::duplex(512 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_YAMUX);
        let mut app = session.open().await.unwrap();
        let mut syn = [0u8; 12];
        peer.read_exact(&mut syn).await.unwrap();
        let payload = vec![0xabu8; 128 * 1024];
        peer.write_all(&yamux_header(0, 0, 1, payload.len() as u32))
            .await
            .unwrap();
        peer.write_all(&payload).await.unwrap();
        // App has not read anything: no window update may
        // arrive yet (the 64KiB app duplex cannot absorb the
        // whole 128KiB frame either).
        let mut header = [0u8; 12];
        let early = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            peer.read_exact(&mut header),
        )
        .await;
        assert!(early.is_err(), "window update sent before consumption");
        let mut received = vec![0u8; 128 * 1024];
        app.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.read_exact(&mut header),
        )
        .await
        .expect("window update must follow consumption")
        .unwrap();
        assert_eq!(header[1], 1, "window update frame type");
        assert_eq!(
            u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
            1
        );
        assert_eq!(
            u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
            128 * 1024
        );
    }

    /// C-TR-8: data beyond the advertised receive window is
    /// a protocol error terminating the session (hashicorp/
    /// yamux stream.go readData ErrRecvWindowExceeded), while
    /// the legitimately received prefix is still delivered.
    /// Old code queued it all and granted more window.
    #[tokio::test]
    async fn yamux_recv_window_violation_terminates_session() {
        let (mut peer, local) = tokio::io::duplex(512 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_YAMUX);
        let mut app = session.open().await.unwrap();
        let mut syn = [0u8; 12];
        peer.read_exact(&mut syn).await.unwrap();
        // Fill the whole 256KiB window, then send 1 byte more
        // without waiting for credit (app never reads, so no
        // credit is granted).
        peer.write_all(&yamux_header(0, 0, 1, 256 * 1024))
            .await
            .unwrap();
        peer.write_all(&vec![0x11u8; 256 * 1024]).await.unwrap();
        peer.write_all(&yamux_header(0, 0, 1, 1)).await.unwrap();
        peer.write_all(&[0x22]).await.unwrap();
        let closed = wait_until(|| session.closed.load(Ordering::Relaxed)).await;
        assert!(closed, "session must terminate on window violation");
        let mut received = vec![0u8; 256 * 1024];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            app.read_exact(&mut received),
        )
        .await
        .expect("legitimate prefix must be delivered")
        .unwrap();
        assert!(received.iter().all(|b| *b == 0x11));
        let mut extra = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), app.read(&mut extra))
            .await
            .expect("stream must reach EOF after session termination")
            .unwrap();
        assert_eq!(n, 0);
    }

    /// C-TR-8 lifecycle: when the app drops the stream, the
    /// stream entry is removed once the receive side fails,
    /// instead of leaking in the session map forever.
    #[tokio::test]
    async fn client_stream_entry_removed_after_app_drop() {
        let (mut peer, local) = tokio::io::duplex(64 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_YAMUX);
        let app = session.open().await.unwrap();
        let mut syn = [0u8; 12];
        peer.read_exact(&mut syn).await.unwrap();
        drop(app);
        peer.write_all(&yamux_header(0, 0, 1, 1024)).await.unwrap();
        peer.write_all(&vec![0x33u8; 1024]).await.unwrap();
        let cleaned = wait_until(|| {
            session.streams.lock().unwrap().is_empty()
                && session.active.load(Ordering::Relaxed) == 0
        })
        .await;
        assert!(cleaned, "stream entry/active count leaked after app drop");
    }

    /// C-TR-8 lifecycle: a writer blocked on send window is
    /// woken when the session dies, instead of leaking the
    /// bridge task and the active-stream count forever.
    #[tokio::test]
    async fn session_close_wakes_window_waiter() {
        let (mut peer, local) = tokio::io::duplex(4 * 1024 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_YAMUX);
        let mut app = session.open().await.unwrap();
        let mut syn = [0u8; 12];
        peer.read_exact(&mut syn).await.unwrap();
        // Write past the 256KiB window; the peer never grants
        // credit, so the bridge blocks in window.take.
        let writer = tokio::spawn(async move {
            let _ = app.write_all(&vec![0x44u8; 512 * 1024]).await;
            app
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(session.active.load(Ordering::Relaxed), 1);
        drop(peer);
        let cleaned = wait_until(|| session.active.load(Ordering::Relaxed) == 0).await;
        assert!(cleaned, "window waiter leaked after session close");
        let _app = writer.await.unwrap();
    }
}

#[cfg(test)]
mod session_gate_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::{Duration, Instant};

    fn target() -> Target {
        Target {
            host: "127.0.0.1".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        }
    }

    fn echo_handler() -> MuxHandler {
        Arc::new(|_request, stream| {
            Box::pin(async move {
                let (mut rd, mut wr) = tokio::io::split(stream);
                // Stream response status byte (0 = ok), as the
                // engine handler writes before relaying.
                if wr.write_all(&[0]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            }) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        })
    }

    fn smux_client() -> Arc<MuxClient> {
        Arc::new(MuxClient::new(MultiplexOptions {
            enabled: true,
            protocol: "smux".into(),
            ..Default::default()
        }))
    }

    #[tokio::test]
    async fn concurrent_dials_coalesce_into_one_session() {
        let client = smux_client();
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for i in 0..6u8 {
            let client = client.clone();
            let attempts = attempts.clone();
            tasks.push(tokio::spawn(async move {
                let handler = echo_handler();
                let mut stream = client
                    .dial(&target(), move || {
                        let attempts = attempts.clone();
                        let handler = handler.clone();
                        async move {
                            attempts.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                            runtime::spawn_scoped(serve_mux_session(
                                Box::pin(server_side),
                                false,
                                None,
                                handler,
                            ));
                            Ok(Box::pin(client_side) as BoxStream)
                        }
                    })
                    .await
                    .unwrap();
                // Independent stream per caller on the shared
                // session: echo must return our own byte.
                stream.write_all(&[i]).await.unwrap();
                let mut buf = [0u8; 1];
                tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(buf[0], i);
                stream
            }));
        }
        let mut streams = Vec::new();
        for task in tasks {
            streams.push(task.await.unwrap());
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "concurrent dials must share one underlying establishment"
        );
        assert_eq!(client.sessions.lock().await.len(), 1);
        drop(streams);
    }

    #[tokio::test]
    async fn establishment_failures_back_off_then_success_resets() {
        let client = smux_client();
        let attempts = Arc::new(AtomicUsize::new(0));
        // First three establishments fail immediately with the
        // real underlying error.
        for _ in 0..3 {
            let attempts = attempts.clone();
            let handler = echo_handler();
            let result = client
                .dial(&target(), move || {
                    let attempts = attempts.clone();
                    let _handler = handler.clone();
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        Err::<BoxStream, _>(msg("underlying refused"))
                    }
                })
                .await;
            let error = result.err().expect("dial must fail").to_string();
            assert!(error.contains("underlying refused"), "{error}");
        }
        // Fourth dial waits out the bounded cooldown, then
        // really dials and succeeds.
        let start = Instant::now();
        let attempts2 = attempts.clone();
        let handler = echo_handler();
        let mut stream = client
            .dial(&target(), move || {
                let attempts = attempts2.clone();
                let handler = handler.clone();
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                    runtime::spawn_scoped(serve_mux_session(
                        Box::pin(server_side),
                        false,
                        None,
                        handler,
                    ));
                    Ok(Box::pin(client_side) as BoxStream)
                }
            })
            .await
            .unwrap();
        assert!(
            start.elapsed() >= Duration::from_millis(200),
            "cooldown wait missing: {:?}",
            start.elapsed()
        );
        stream.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"x");
        // Success reset + pooled session: next dial is
        // immediate and does not re-dial the underlying.
        let start = Instant::now();
        let attempts3 = attempts.clone();
        let _stream2 = client
            .dial(&target(), move || {
                let attempts = attempts3.clone();
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err::<BoxStream, _>(msg("must not dial"))
                }
            })
            .await
            .unwrap();
        assert!(start.elapsed() < Duration::from_millis(200));
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
    }
}
