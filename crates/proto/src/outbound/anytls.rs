//! AnyTLS outbound client.
//!
//! Reference (official): sing-box `protocol/anytls/outbound.go`
//! (TLS required, tcp_fast_open rejected, dialer -> TLS -> anytls
//! client) and sagernet/sing-anytls `client.go` (sha256(password)
//! auth header + handshake padding, idle session pool with
//! check-interval/timeout defaults 30s when <= 5s, min idle),
//! `session.go` (frame header cmd+streamID+len, settings frame
//! pending-prepended to first write, padding record shaping with
//! waste frames, SYN/PSH/FIN/Alert/Heart/ServerSettings/
//! UpdatePaddingScheme handling), `stream.go` (SYN + PSH socksaddr
//! request), `padding.go` (DefaultPaddingScheme, md5), `anytls.go`
//! (commands, protocol version 2).
//!
//! Deviations (explicit): idle cleanup is lazy (on dial/release)
//! instead of a background timer; a pooled v>=2 session idle
//! over 2s is heartbeat-probed before reuse and redialed fresh
//! when silent (pool-liveness principle as in Concord's anytls
//! client, own implementation; waiting for SYNACK is unusable
//! because real v2 servers never send a success SYNACK); every
//! framed write is flushed. UDP/UoT not implemented (no UDP
//! data plane in this core yet).
//!
//! Session liveness: close() tears down the underlying
//! connection (reader task aborted, writer shut down). The
//! stream-open watchdog follows sing-anytls session.go
//! OpenStream/recvLoop: one session timer (synDone), armed
//! before the SYN write from the second stream on a v>=2
//! session, reset by a newer stream open. Deviation
//! (explicit): official recvLoop cancels the timer only on
//! cmdSYNACK; here ANY inbound frame header disarms it. A
//! server that announces v=2 in ServerSettings but never
//! sends a success SYNACK (only error SYNACKs with a payload,
//! answering success with PSH data instead) otherwise gets
//! every healthy reused session killed 3s after its second
//! stream opens — the rusttest.7 anytls "no network"
//! regression, first build carrying the watchdog. Any frame
//! proves the session is alive, which is all the watchdog
//! exists to check. An idle session is additionally
//! heartbeat-probed (CMD_HEART_REQ, principle as in meow-rs /
//! clash-rs anytls clients; official client does not probe)
//! so a silently dead session is closed instead of being
//! reused from the idle pool.

use common::socksaddr;
use common::{msg, BoxStream, CoreError, Target};
use sha2::Digest;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQ: u8 = 8;
const CMD_HEART_RESP: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;
const FRAME_OVERHEAD: usize = 7;
const MAX_FRAME: usize = 0xFFFF;
/// Per-stream receive queue bound (frames). Together with the
/// session byte budget below this caps how much a peer can make
/// us buffer for a consumer that stopped reading: read_loop
/// blocks on send/acquire, which backpressures the underlying
/// connection instead of growing memory without bound.
const STREAM_QUEUE_FRAMES: usize = 16;
/// Session-wide queued receive budget in KiB (4 MiB), shared
/// across streams so many slow streams cannot each fill their
/// own queue to the frame bound.
const SESSION_RECV_BUDGET_KIB: usize = 4096;
/// How long dial waits for a stream-open ack (SYNACK empty /
/// first PSH = accepted, SYNACK payload / FIN / close =
/// refused) before returning the stream optimistically.
/// Real v2 servers never send a success SYNACK and PSH only
/// follows app data, so waiting indefinitely would deadlock
/// every dial; a refusal frame, when the peer sends one,
/// arrives promptly. Timeout therefore means "no refusal
/// seen", not failure (explicit deviation from a strict
/// ack-wait; official sing-anytls returns the stream without
/// waiting at all and surfaces refusal as stream EOF).
const ACK_WAIT_MS: u64 = 300;

const DEFAULT_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

#[derive(Clone)]
struct PaddingFactory {
    #[allow(dead_code)]
    raw: Vec<u8>,
    md5_hex: String,
    stop: u32,
    records: HashMap<u32, Vec<(i64, i64)>>, // (min,max); min=-1 check mark
}

impl PaddingFactory {
    fn new(raw: &[u8]) -> Result<Self, CoreError> {
        let text = String::from_utf8_lossy(raw);
        let mut stop: Option<i64> = None;
        let mut records = HashMap::new();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if key == "stop" {
                stop = value.parse().ok();
                continue;
            }
            let Ok(packet) = key.parse::<u32>() else {
                continue;
            };
            if packet.to_string() != key {
                continue;
            }
            let mut ranges = Vec::new();
            for item in value.split(',') {
                if item == "c" {
                    ranges.push((-1, -1));
                    continue;
                }
                let Some((min, max)) = item.split_once('-') else {
                    continue;
                };
                let (Ok(mut min), Ok(mut max)) = (min.parse::<i64>(), max.parse::<i64>()) else {
                    continue;
                };
                if min > max {
                    std::mem::swap(&mut min, &mut max);
                }
                if min <= 0 || max > (1 << 20) {
                    continue;
                }
                ranges.push((min, max));
            }
            if !ranges.is_empty() {
                records.insert(packet, ranges);
            }
        }
        let stop = stop.ok_or_else(|| msg("anytls: invalid padding scheme"))?;
        let digest = md5::Md5::digest(raw);
        Ok(Self {
            raw: raw.to_vec(),
            md5_hex: digest.iter().map(|b| format!("{b:02x}")).collect(),
            stop: stop as u32, // official unchecked uint32 cast
            records,
        })
    }

    fn record_sizes(&self, packet: u32) -> Vec<i64> {
        let Some(ranges) = self.records.get(&packet) else {
            return Vec::new();
        };
        ranges
            .iter()
            .map(|(min, max)| {
                if *min < 0 || max <= min {
                    *min
                } else {
                    let mut buf = [0u8; 8];
                    getrandom::fill(&mut buf).expect("getrandom");
                    min + (u64::from_be_bytes(buf) % ((max - min) as u64)) as i64
                }
            })
            .collect()
    }

    fn handshake_padding(&self) -> usize {
        match self.record_sizes(0).first() {
            Some(size) if *size > 0 => *size as usize,
            _ => 0,
        }
    }
}

pub struct AnyTlsParams {
    pub password: String,
    pub client_metadata: String,
    pub idle_check_interval: Duration,
    pub idle_timeout: Duration,
    pub min_idle_session: i64,
    /// option/anytls.go disable_reuse: never pool sessions.
    pub disable_reuse: bool,
}

impl AnyTlsParams {
    /// sing-anytls client.go NewClient defaults: <=5s becomes 30s.
    pub fn normalized(mut self) -> Self {
        if self.idle_check_interval <= Duration::from_secs(5) {
            self.idle_check_interval = Duration::from_secs(30);
        }
        if self.idle_timeout <= Duration::from_secs(5) {
            self.idle_timeout = Duration::from_secs(30);
        }
        self
    }
}

pub struct AnyTlsClient {
    pub params: AnyTlsParams,
    padding: Arc<Mutex<PaddingFactory>>,
    idle: Mutex<Vec<(Instant, Arc<Session>)>>,
    ack_wait_ms: AtomicU64,
}

impl AnyTlsClient {
    pub fn new(params: AnyTlsParams) -> Self {
        Self {
            params: params.normalized(),
            padding: Arc::new(Mutex::new(
                PaddingFactory::new(DEFAULT_SCHEME.as_bytes()).unwrap(),
            )),
            idle: Mutex::new(Vec::new()),
            ack_wait_ms: AtomicU64::new(ACK_WAIT_MS),
        }
    }

    pub fn handshake_padding(&self) -> usize {
        self.padding.lock().unwrap().handshake_padding()
    }

    /// client.go createSession auth header: sha256(password) +
    /// uint16 padding length + zero padding.
    pub fn auth_header(&self) -> Vec<u8> {
        let padding_len = self.handshake_padding();
        let mut out = sha2::Sha256::digest(self.params.password.as_bytes()).to_vec();
        out.extend_from_slice(&(padding_len as u16).to_be_bytes());
        out.resize(out.len() + padding_len, 0);
        out
    }

    fn take_idle(&self) -> Option<(Arc<Session>, Duration)> {
        if self.params.disable_reuse {
            return None;
        }
        let mut idle = self.idle.lock().unwrap();
        // Lazy cleanupIdleSessions: expire beyond min_idle_session.
        // Expire oldest-first across the whole pool, keeping
        // min_idle_session most recent (official
        // cleanupIdleSessions); checking only the tail let
        // expired sessions sit under a fresh one forever.
        let deadline = Instant::now() - self.params.idle_timeout;
        let mut excess = (idle.len() as i64 - self.params.min_idle_session).max(0) as usize;
        let mut kept = Vec::with_capacity(idle.len());
        for (since, session) in idle.drain(..) {
            if excess > 0 && since < deadline && !session.has_streams() {
                excess -= 1;
                session.close();
            } else {
                kept.push((since, session));
            }
        }
        *idle = kept;
        while let Some((since, session)) = idle.pop() {
            if session.is_dead() || !session.ever_received.load(Ordering::SeqCst) {
                // Closed, or heartbeat overdue: tear the
                // underlying connection down and never reuse.
                session.close();
                continue;
            }
            return Some((session, since.elapsed()));
        }
        None
    }

    fn release(&self, session: Arc<Session>) {
        if self.params.disable_reuse {
            session.close();
            return;
        }
        // Never pool a session that has not received a single
        // frame: open_stream returns without waiting for SYNACK,
        // so a blackholed/auth-rejected first connection looks
        // like a successful dial until the caller times out and
        // closes the stream. Pooling it poisoned every later
        // dial (each reused the same dead session and hung),
        // while fresh-dial protocols kept working. A healthy
        // peer always sends something (SERVER_SETTINGS, SYNACK,
        // PSH, HEART_RESP) before a stream completes.
        if session.is_dead() || !session.ever_received.load(Ordering::SeqCst) {
            session.close();
            return;
        }
        let mut idle = self.idle.lock().unwrap();
        if !idle.iter().any(|(_, s)| Arc::ptr_eq(s, &session)) {
            idle.push((Instant::now(), session));
        }
    }

    pub fn new_session(self: &Arc<Self>, stream: BoxStream) -> Arc<Session> {
        let factory = self.padding.lock().unwrap().clone();
        let settings = format!(
            "client={}\npadding-md5={}\nv=2",
            self.params.client_metadata, factory.md5_hex
        );
        let mut pending = frame_header(CMD_SETTINGS, 0, settings.len());
        pending.extend_from_slice(settings.as_bytes());
        let (rd, wr) = tokio::io::split(stream);
        let session = Arc::new(Session {
            writer: Arc::new(AsyncMutex::new(Some(wr))),
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            pending: Mutex::new(Some(pending)),
            packet_count: Mutex::new(0),
            send_padding: AtomicBool::new(true),
            padding: self.padding.clone(),
            client: self.clone(),
            reader_task: Mutex::new(None),
            last_recv: Mutex::new(Instant::now()),
            heart_pending_since: Mutex::new(None),
            peer_version: AtomicU32::new(0),
            ever_received: AtomicBool::new(false),
            syn_watchdog_ms: AtomicU64::new(3_000),
            open_watchdog_gen: AtomicU64::new(0),
            open_watchdog_armed: AtomicBool::new(false),
            heart_interval_ms: AtomicU64::new(self.params.idle_check_interval.as_millis() as u64),
            heart_deadline_ms: AtomicU64::new(5_000),
            recv_budget: Arc::new(Semaphore::new(SESSION_RECV_BUDGET_KIB)),
        });
        let reader_session = session.clone();
        let reader_task = runtime::spawn_scoped(async move {
            let _ = reader_session.read_loop(rd).await;
            reader_session.close();
        });
        *session.reader_task.lock().unwrap() = Some(reader_task);
        let heart_session = session.clone();
        runtime::spawn_scoped(async move {
            heart_session.heartbeat_loop().await;
        });
        session
    }

    /// DialContext: reuse idle session, else create via `connect`.
    pub async fn dial<F, Fut>(
        self: &Arc<Self>,
        target: &Target,
        connect: F,
    ) -> Result<BoxStream, CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        if target.host.len() > 255 {
            return Err(msg(format!("anytls: domain too long: {}", target.host)));
        }
        if let Some((session, idle_for)) = self.take_idle() {
            // A pooled session can be silently dead or poisoned
            // (auth-rejected/fallback peer, NAT timeout): the
            // SYN write succeeds locally and the stream then
            // blackholes or delivers fallback plaintext into a
            // TLS-expecting app ("wrong version number").
            // Waiting for SYNACK is not an option: real v2
            // servers announce v=2 but never send a success
            // SYNACK (verified against a live node), and PSH
            // only follows app data. Instead, a session idle
            // long enough to plausibly have died is probed
            // with CMD_HEART_REQ before reuse; no frame back
            // within the deadline closes it and falls through
            // to a fresh dial (pool-liveness principle as in
            // Concord's anytls pool, own implementation).
            // Recently-active sessions skip the probe latency.
            let probe_needed = idle_for > Duration::from_secs(2)
                && session.peer_version.load(Ordering::SeqCst) >= 2;
            if probe_needed && !session.probe(Duration::from_millis(1_500)).await {
                session.close();
            } else {
                match session.open_stream(target).await {
                    Ok((stream, ack)) if !session.is_closed() => {
                        match self.wait_open_ack(&session, stream, ack).await {
                            Ok(stream) => return Ok(stream),
                            // Refused on a pooled session: isolate
                            // it and fall through to a fresh dial
                            // instead of handing the caller a
                            // stream that only EOFs.
                            Err(_) => session.close(),
                        }
                    }
                    _ => session.close(),
                }
            }
        }
        let mut stream = connect().await?;
        stream.write_all(&self.auth_header()).await?;
        stream.flush().await?;
        let session = self.new_session(stream);
        let (stream, ack) = session.open_stream(target).await?;
        self.wait_open_ack(&session, stream, ack).await
    }

    /// Wait briefly for the stream-open ack so a peer refusal
    /// (SYNACK with payload, FIN, session close) fails the dial
    /// instead of surfacing as a later EOF on an apparently
    /// established stream. Success is an empty SYNACK or the
    /// first PSH. Timeout returns the stream optimistically:
    /// real v2 servers never send a success SYNACK and PSH
    /// only follows app data the caller has not sent yet, so
    /// silence cannot mean failure. A known v1 peer never
    /// SYNACKs at all, so it skips the wait entirely.
    async fn wait_open_ack(
        &self,
        session: &Arc<Session>,
        stream: BoxStream,
        ack: oneshot::Receiver<Result<(), CoreError>>,
    ) -> Result<BoxStream, CoreError> {
        if session.peer_version.load(Ordering::SeqCst) == 1 {
            return Ok(stream);
        }
        let wait = Duration::from_millis(self.ack_wait_ms.load(Ordering::SeqCst));
        match tokio::time::timeout(wait, ack).await {
            Ok(Ok(Ok(()))) => Ok(stream),
            Ok(Ok(Err(e))) => {
                session.close();
                drop(stream);
                Err(e)
            }
            // Sender dropped without resolving (entry removed):
            // treat as refusal, not success.
            Ok(Err(_)) => {
                session.close();
                drop(stream);
                Err(msg("anytls: stream open aborted"))
            }
            Err(_) => Ok(stream),
        }
    }
}

fn frame_header(cmd: u8, stream_id: u32, len: usize) -> Vec<u8> {
    let mut out = vec![cmd];
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out
}

/// One queued receive item. The semaphore permit travels with
/// the payload and is released when the bridge task consumes
/// (or drops) it, charging queued bytes against the session
/// budget for exactly as long as they sit in memory.
struct StreamMsg {
    data: Option<Vec<u8>>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl StreamMsg {
    fn eof() -> Self {
        Self {
            data: None,
            _permit: None,
        }
    }
}

struct StreamEntry {
    tx: mpsc::Sender<StreamMsg>,
    /// Stream-open proof: resolved Ok on SYNACK (empty) or
    /// first PSH, Err on SYNACK refusal / FIN / session close.
    /// Taken on first resolution; dial waits on it briefly
    /// (see `wait_open_ack`).
    ack: Option<oneshot::Sender<Result<(), CoreError>>>,
}

impl StreamEntry {
    fn resolve_ack(&mut self, result: Result<(), CoreError>) {
        if let Some(ack) = self.ack.take() {
            let _ = ack.send(result);
        }
    }
}

pub struct Session {
    /// Arc+Option so close() can take and shut down the write
    /// half from a spawned task even while a write holds the lock.
    writer: Arc<AsyncMutex<Option<tokio::io::WriteHalf<BoxStream>>>>,
    streams: Mutex<HashMap<u32, StreamEntry>>,
    next_id: AtomicU32,
    closed: AtomicBool,
    pending: Mutex<Option<Vec<u8>>>,
    packet_count: Mutex<u32>,
    send_padding: AtomicBool,
    padding: Arc<Mutex<PaddingFactory>>,
    client: Arc<AnyTlsClient>,
    reader_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    last_recv: Mutex<Instant>,
    /// When an unanswered heartbeat request was sent (idle only).
    heart_pending_since: Mutex<Option<Instant>>,
    /// Protocol version from CMD_SERVER_SETTINGS (0 = not yet
    /// received; v1 servers never send it and never SYNACK).
    peer_version: AtomicU32,
    /// Any frame ever received from the peer; gates idle-pool
    /// reuse in `AnyTlsClient::release`.
    ever_received: AtomicBool,
    syn_watchdog_ms: AtomicU64,
    /// sing-anytls session.go openTimeout: single timer per
    /// session. Generation invalidates a pending timer when it
    /// is reset by a newer stream or disarmed by any inbound
    /// frame.
    open_watchdog_gen: AtomicU64,
    open_watchdog_armed: AtomicBool,
    heart_interval_ms: AtomicU64,
    heart_deadline_ms: AtomicU64,
    /// Session-wide queued-receive byte budget (KiB permits).
    recv_budget: Arc<Semaphore>,
}

impl Session {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    fn arm_open_watchdog(self: &Arc<Self>, stream_id: u32) {
        if stream_id < 2 || self.peer_version.load(Ordering::SeqCst) < 2 {
            return;
        }
        let generation = self.open_watchdog_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.open_watchdog_armed.store(true, Ordering::SeqCst);
        let session = self.clone();
        let watchdog = Duration::from_millis(self.syn_watchdog_ms.load(Ordering::SeqCst));
        runtime::spawn_scoped(async move {
            tokio::time::sleep(watchdog).await;
            if session.open_watchdog_armed.load(Ordering::SeqCst)
                && session.open_watchdog_gen.load(Ordering::SeqCst) == generation
            {
                session.close();
            }
        });
    }
    fn disarm_open_watchdog(&self) {
        if self.open_watchdog_armed.swap(false, Ordering::SeqCst) {
            self.open_watchdog_gen.fetch_add(1, Ordering::SeqCst);
        }
    }
    /// Closed, or an idle heartbeat went unanswered past its
    /// deadline (silently dead peer: NAT timeout, server restart
    /// without FIN). Such a session must not be reused.
    fn is_dead(&self) -> bool {
        if self.is_closed() {
            return true;
        }
        match *self.heart_pending_since.lock().unwrap() {
            Some(since) => {
                since.elapsed()
                    > Duration::from_millis(self.heart_deadline_ms.load(Ordering::SeqCst))
                    && *self.last_recv.lock().unwrap() <= since
            }
            None => false,
        }
    }
    fn has_streams(&self) -> bool {
        !self.streams.lock().unwrap().is_empty()
    }
    /// Close the session AND the underlying connection: end all
    /// streams, abort the reader task (dropping the read half)
    /// and shut down the write half. Previously close() only set
    /// a flag, leaking the socket and leaving the reader blocked
    /// on a silent peer forever.
    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let streams: Vec<_> = self.streams.lock().unwrap().drain().collect();
        for (_, mut entry) in streams {
            entry.resolve_ack(Err(msg("anytls: session closed")));
            // try_send: a full queue already holds the data the
            // consumer must drain first; dropping the sender
            // right after closes the channel, so EOF still
            // follows the queued payload.
            let _ = entry.tx.try_send(StreamMsg::eof());
        }
        if let Some(task) = self.reader_task.lock().unwrap().take() {
            task.abort();
        }
        // Shutdown needs &mut + await, and the writer lock may
        // be held by the caller (write error path), so hand it
        // to a task; it proceeds once the lock is released.
        let writer = self.writer.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(_) => {
                runtime::spawn_scoped(async move {
                    if let Some(mut wr) = writer.lock().await.take() {
                        let _ = wr.shutdown().await;
                    }
                });
            }
            Err(_) => {
                if let Ok(mut writer) = writer.try_lock() {
                    drop(writer.take());
                }
            }
        }
    }

    async fn write_packet_locked(
        &self,
        writer: &mut tokio::io::WriteHalf<BoxStream>,
        data: &[u8],
    ) -> Result<(), CoreError> {
        // Flush every packet: TLS writers may buffer a record
        // until flush, and a held SYN/PSH looks like a dead
        // session to the peer (Concord's anytls writer flushes
        // after each framed write).
        self.write_packet_inner(writer, data).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn write_packet_inner(
        &self,
        writer: &mut tokio::io::WriteHalf<BoxStream>,
        mut data: &[u8],
    ) -> Result<(), CoreError> {
        if !self.send_padding.load(Ordering::SeqCst) {
            writer.write_all(data).await?;
            return Ok(());
        }
        let packet = {
            let mut count = self.packet_count.lock().unwrap();
            *count += 1;
            *count
        };
        let factory = self.padding.lock().unwrap().clone();
        if packet >= factory.stop {
            self.send_padding.store(false, Ordering::SeqCst);
            writer.write_all(data).await?;
            return Ok(());
        }
        for size in factory.record_sizes(packet) {
            if size < 0 {
                if data.is_empty() {
                    return Ok(());
                }
                continue;
            }
            let size = size as usize;
            if data.len() > size {
                writer.write_all(&data[..size]).await?;
                data = &data[size..];
                continue;
            }
            let mut record = data.to_vec();
            data = &[];
            if !record.is_empty() {
                let mut remaining = size - record.len();
                while remaining > FRAME_OVERHEAD {
                    let waste = (remaining - FRAME_OVERHEAD).min(MAX_FRAME);
                    record.extend_from_slice(&frame_header(CMD_WASTE, 0, waste));
                    record.resize(record.len() + waste, 0);
                    remaining -= FRAME_OVERHEAD + waste;
                }
            } else {
                let mut remaining = size;
                while remaining > 0 {
                    let waste = remaining.min(MAX_FRAME);
                    // Official empty-record waste omits the frame
                    // header accounting (session.go writePacketLocked).
                    record.extend_from_slice(&frame_header(CMD_WASTE, 0, waste));
                    record.resize(record.len() + waste, 0);
                    remaining -= waste;
                }
            }
            writer.write_all(&record).await?;
        }
        if !data.is_empty() {
            writer.write_all(data).await?;
        }
        Ok(())
    }

    async fn write_locked_data(&self, data: Vec<u8>) -> Result<(), CoreError> {
        let mut writer = self.writer.lock().await;
        let Some(writer) = writer.as_mut() else {
            return Err(msg("anytls: session closed"));
        };
        let pending = self.pending.lock().unwrap().take();
        let combined = match pending {
            Some(mut p) => {
                p.extend_from_slice(&data);
                p
            }
            None => data,
        };
        let result = self.write_packet_locked(writer, &combined).await;
        if result.is_err() {
            self.close();
        }
        result
    }

    async fn write_frame(&self, cmd: u8, stream_id: u32, data: &[u8]) -> Result<(), CoreError> {
        if data.len() > MAX_FRAME {
            return Err(msg(format!(
                "anytls: control frame too large: {}",
                data.len()
            )));
        }
        let mut frame = frame_header(cmd, stream_id, data.len());
        frame.extend_from_slice(data);
        self.write_locked_data(frame).await
    }

    async fn open_stream(
        self: &Arc<Self>,
        target: &Target,
    ) -> Result<(BoxStream, oneshot::Receiver<Result<(), CoreError>>), CoreError> {
        if self.is_closed() {
            return Err(msg("anytls: session closed"));
        }
        let stream_id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, mut rx) = mpsc::channel::<StreamMsg>(STREAM_QUEUE_FRAMES);
        let (ack_tx, ack_rx) = oneshot::channel();
        {
            // Recheck closed under the streams lock: close()
            // swaps closed then drains, so an insert racing the
            // drain would otherwise leave an entry that never
            // gets its EOF (official OpenStream checks die
            // under streamLock the same way).
            let mut streams = self.streams.lock().unwrap();
            if self.is_closed() {
                return Err(msg("anytls: session closed"));
            }
            streams.insert(
                stream_id,
                StreamEntry {
                    tx,
                    ack: Some(ack_tx),
                },
            );
        }
        // Stream-open watchdog (sing-anytls session.go
        // OpenStream): sid >= 2 && peerVersion >= 2, armed
        // BEFORE the SYN write so a fast SYNACK/PSH cannot be
        // disarmed-then-rearmed into a 3s-later kill of a
        // healthy session. One timer per session, reset by
        // each newer stream open, disarmed by any inbound
        // frame header in read_loop (deviation, see module
        // docs). v1 servers never SYNACK, so arming there
        // would kill every reused session.
        self.arm_open_watchdog(stream_id);
        // stream.go writeRequestLocked: SYN + PSH(socksaddr).
        let addr = socksaddr(&target.host, target.port);
        let mut request = frame_header(CMD_SYN, stream_id, 0);
        request.extend_from_slice(&frame_header(CMD_PSH, stream_id, addr.len()));
        request.extend_from_slice(&addr);
        if let Err(e) = self.write_locked_data(request).await {
            self.disarm_open_watchdog();
            self.streams.lock().unwrap().remove(&stream_id);
            return Err(e);
        }
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
        let session = self.clone();
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut ok = true;
                        for chunk in buf[..n].chunks(MAX_FRAME) {
                            if session
                                .write_frame(CMD_PSH, stream_id, chunk)
                                .await
                                .is_err()
                            {
                                ok = false;
                                break;
                            }
                        }
                        if !ok {
                            break;
                        }
                    }
                }
            }
            session.streams.lock().unwrap().remove(&stream_id);
            if !session.is_closed() {
                let _ = session.write_frame(CMD_FIN, stream_id, &[]).await;
                session.client.release(session.clone());
            }
        });
        runtime::spawn_scoped(async move {
            while let Some(msg) = rx.recv().await {
                let Some(data) = msg.data else { break };
                if app_wr.write_all(&data).await.is_err() {
                    break;
                }
                // msg (and its budget permit) drops here, after
                // the payload reached the app duplex.
            }
            let _ = app_wr.shutdown().await;
        });
        Ok((Box::pin(app), ack_rx))
    }

    async fn read_loop(
        self: &Arc<Self>,
        mut rd: tokio::io::ReadHalf<BoxStream>,
    ) -> Result<(), CoreError> {
        loop {
            let mut header = [0u8; FRAME_OVERHEAD];
            rd.read_exact(&mut header).await?;
            // Any frame from the peer proves the session is
            // alive and disarms the stream-open watchdog
            // (deviation from official recvLoop, which cancels
            // only on cmdSYNACK; servers that never send a
            // success SYNACK answer with PSH instead).
            self.disarm_open_watchdog();
            let cmd = header[0];
            let stream_id = u32::from_be_bytes(header[1..5].try_into().unwrap());
            let length = u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; length];
            if length > 0 {
                rd.read_exact(&mut payload).await?;
            }
            // Any inbound frame proves the peer is alive and
            // answers an outstanding heartbeat probe (a lost
            // HEART_RESP must not disable probing forever).
            *self.last_recv.lock().unwrap() = Instant::now();
            *self.heart_pending_since.lock().unwrap() = None;
            self.ever_received.store(true, Ordering::SeqCst);
            match cmd {
                CMD_PSH => {
                    if length == 0 {
                        continue;
                    }
                    let tx = {
                        let mut streams = self.streams.lock().unwrap();
                        streams.get_mut(&stream_id).map(|entry| {
                            // First data also proves the stream
                            // opened (v2 peers that answer with
                            // PSH instead of a success SYNACK).
                            entry.resolve_ack(Ok(()));
                            entry.tx.clone()
                        })
                    };
                    if let Some(tx) = tx {
                        // Charge the payload against the session
                        // budget before queueing; acquiring (and
                        // the bounded send) blocks read_loop when
                        // consumers stall, backpressuring the
                        // connection instead of buffering without
                        // bound. A dead consumer drops rx, queued
                        // permits release, and the send then
                        // fails and is discarded.
                        let kib = payload.len().div_ceil(1024).max(1) as u32;
                        match self.recv_budget.clone().acquire_many_owned(kib).await {
                            Ok(permit) => {
                                let _ = tx
                                    .send(StreamMsg {
                                        data: Some(payload),
                                        _permit: Some(permit),
                                    })
                                    .await;
                            }
                            Err(_) => return Err(msg("anytls: recv budget closed")),
                        }
                    }
                }
                CMD_FIN => {
                    if let Some(mut entry) = self.streams.lock().unwrap().remove(&stream_id) {
                        entry.resolve_ack(Err(msg("anytls: stream finished by peer")));
                        let _ = entry.tx.try_send(StreamMsg::eof());
                    }
                    self.client.release(self.clone());
                }
                CMD_SYNACK => {
                    if length > 0 {
                        // SYNACK with payload = dial refusal
                        // (sing-anytls session.go): fail the
                        // stream open so a pooled session falls
                        // back to a fresh dial.
                        if let Some(mut entry) = self.streams.lock().unwrap().remove(&stream_id) {
                            entry.resolve_ack(Err(msg(format!(
                                "anytls: dial refused by peer: {}",
                                String::from_utf8_lossy(&payload)
                            ))));
                            let _ = entry.tx.try_send(StreamMsg::eof());
                        }
                    } else if let Some(entry) = self.streams.lock().unwrap().get_mut(&stream_id) {
                        entry.resolve_ack(Ok(()));
                    }
                }
                CMD_HEART_RESP => {
                    *self.heart_pending_since.lock().unwrap() = None;
                }
                CMD_ALERT => {
                    return Err(msg(format!(
                        "anytls: alert from peer: {}",
                        String::from_utf8_lossy(&payload)
                    )));
                }
                CMD_UPDATE_PADDING => {
                    if let Ok(factory) = PaddingFactory::new(&payload) {
                        *self.padding.lock().unwrap() = factory;
                    }
                }
                CMD_HEART_REQ => {
                    let _ = self.write_frame(CMD_HEART_RESP, stream_id, &[]).await;
                }
                CMD_SERVER_SETTINGS => {
                    // "v=2" line (session.go handleServerSettings).
                    for line in String::from_utf8_lossy(&payload).lines() {
                        if let Some(v) = line.strip_prefix("v=") {
                            if let Ok(version) = v.trim().parse::<u32>() {
                                self.peer_version.store(version, Ordering::SeqCst);
                            }
                        }
                    }
                }
                _ => {} // waste/settings/unknown: discard
            }
        }
    }

    /// Liveness probe before pooled reuse: send CMD_HEART_REQ
    /// and wait for any inbound frame. A peer that does not
    /// answer heartbeats fails the probe and the caller redials
    /// fresh, so the cost is one redial, never a broken stream.
    async fn probe(&self, timeout: Duration) -> bool {
        if self.is_closed() {
            return false;
        }
        let before = *self.last_recv.lock().unwrap();
        if self.write_frame(CMD_HEART_REQ, 0, &[]).await.is_err() {
            return false;
        }
        let deadline = Instant::now() + timeout;
        loop {
            if self.is_closed() {
                return false;
            }
            if *self.last_recv.lock().unwrap() > before {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Idle-session heartbeat: while the session has no streams,
    /// probe with CMD_HEART_REQ every heart_interval; if nothing
    /// at all arrives within heart_deadline the peer is silently
    /// dead and the session is closed so it is never reused.
    /// Sessions with active streams are left alone (their traffic
    /// proves liveness, and a server that does not answer client
    /// heartbeats must not get a healthy busy session killed; an
    /// idle one is simply redialed next time).
    async fn heartbeat_loop(self: Arc<Self>) {
        let mut last_probe = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if self.is_closed() {
                return;
            }
            if self.has_streams() {
                *self.heart_pending_since.lock().unwrap() = None;
                last_probe = Instant::now();
                continue;
            }
            if self.is_dead() {
                self.close();
                return;
            }
            let interval =
                Duration::from_millis(self.heart_interval_ms.load(Ordering::SeqCst).max(1));
            if last_probe.elapsed() >= interval
                && self.heart_pending_since.lock().unwrap().is_none()
            {
                last_probe = Instant::now();
                *self.heart_pending_since.lock().unwrap() = Some(Instant::now());
                if self.write_frame(CMD_HEART_REQ, 0, &[]).await.is_err() {
                    self.close();
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Arc<AnyTlsClient> {
        Arc::new(AnyTlsClient::new(AnyTlsParams {
            password: "pw".into(),
            client_metadata: "test".into(),
            idle_check_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(30),
            min_idle_session: 0,
            disable_reuse: false,
        }))
    }

    fn target() -> Target {
        Target {
            host: "example.com".into(),
            port: 443,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        }
    }

    async fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..100 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("condition not met within 5s");
    }

    #[tokio::test]
    async fn settings_frame_empty_client_metadata() {
        // OUT-09: default (empty) client_metadata must reach the
        // wire as `client=` with nothing after it, not a default
        // fingerprint. First write prepends the Settings frame.
        let client = Arc::new(AnyTlsClient::new(AnyTlsParams {
            password: "pw".into(),
            client_metadata: String::new(),
            idle_check_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(30),
            min_idle_session: 0,
            disable_reuse: false,
        }));
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        let _stream = session.open_stream(&target()).await.unwrap();
        let mut header = [0u8; FRAME_OVERHEAD];
        tokio::time::timeout(Duration::from_secs(5), server_side.read_exact(&mut header))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(header[0], CMD_SETTINGS);
        assert_eq!(u32::from_be_bytes(header[1..5].try_into().unwrap()), 0);
        let len = u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; len];
        server_side.read_exact(&mut payload).await.unwrap();
        let payload = String::from_utf8(payload).unwrap();
        assert!(
            payload.starts_with("client=\npadding-md5="),
            "settings payload: {payload:?}"
        );
        assert!(payload.ends_with("\nv=2"), "settings payload: {payload:?}");
        session.close();
    }

    #[tokio::test]
    async fn close_closes_underlying_connection() {
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        let _stream = session.open_stream(&target()).await.unwrap();
        session.close();
        // Peer must observe EOF once buffered bytes drain: the
        // write half is shut down, not merely flagged closed.
        let mut buf = [0u8; 4096];
        let eof = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match server_side.read(&mut buf).await {
                    Ok(0) | Err(_) => return true,
                    Ok(_) => continue,
                }
            }
        })
        .await
        .unwrap();
        assert!(eof);
        assert!(session.is_closed());
    }

    #[tokio::test]
    async fn syn_watchdog_kills_unacked_session() {
        let client = client();
        let (client_side, _server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        session.syn_watchdog_ms.store(100, Ordering::SeqCst);
        session.peer_version.store(2, Ordering::SeqCst);
        let _first = session.open_stream(&target()).await.unwrap();
        let (mut second, _ack) = session.open_stream(&target()).await.unwrap();
        // Server never SYNACKs: watchdog tears the session down
        // and the stream ends instead of blackholing.
        wait_until(|| session.is_closed()).await;
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), second.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn synack_satisfies_watchdog() {
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        session.syn_watchdog_ms.store(100, Ordering::SeqCst);
        session.peer_version.store(2, Ordering::SeqCst);
        let _first = session.open_stream(&target()).await.unwrap();
        let _second = session.open_stream(&target()).await.unwrap();
        server_side
            .write_all(&frame_header(CMD_SYNACK, 2, 0))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!session.is_closed());
        session.close();
    }

    #[tokio::test]
    async fn psh_without_synack_disarms_watchdog() {
        // Regression: a v2 server that never sends a success
        // SYNACK answers the second stream with PSH data. The
        // old per-stream SYNACK-only watchdog killed the
        // healthy reused session 3s later (anytls "no network"
        // on rusttest.7). Any inbound frame now disarms it
        // (explicit deviation from official SYNACK-only).
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        session.syn_watchdog_ms.store(100, Ordering::SeqCst);
        session.peer_version.store(2, Ordering::SeqCst);
        let _first = session.open_stream(&target()).await.unwrap();
        let (mut second, _ack) = session.open_stream(&target()).await.unwrap();
        let mut frame = frame_header(CMD_PSH, 2, 2);
        frame.extend_from_slice(b"hi");
        server_side.write_all(&frame).await.unwrap();
        let mut buf = [0u8; 2];
        second.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!session.is_closed());
        session.close();
    }

    #[tokio::test]
    async fn watchdog_rearms_for_next_stream_after_disarm() {
        // Disarming must not disable the watchdog for good: a
        // later stream on a session that then goes silent is
        // still torn down (official synDone is re-created per
        // OpenStream).
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        session.syn_watchdog_ms.store(100, Ordering::SeqCst);
        session.peer_version.store(2, Ordering::SeqCst);
        let _first = session.open_stream(&target()).await.unwrap();
        let _second = session.open_stream(&target()).await.unwrap();
        server_side
            .write_all(&frame_header(CMD_SYNACK, 2, 0))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!session.is_closed());
        let _third = session.open_stream(&target()).await.unwrap();
        wait_until(|| session.is_closed()).await;
    }

    #[tokio::test]
    async fn v1_peer_without_synack_not_watchdog_killed() {
        // v1 servers send no ServerSettings and never SYNACK:
        // the second stream must not arm the watchdog.
        let client = client();
        let (client_side, _server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        session.syn_watchdog_ms.store(100, Ordering::SeqCst);
        let _first = session.open_stream(&target()).await.unwrap();
        let _second = session.open_stream(&target()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!session.is_closed());
        session.close();
    }

    #[tokio::test]
    async fn server_settings_records_peer_version() {
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        let payload = b"v=2";
        let mut frame = frame_header(CMD_SERVER_SETTINGS, 0, payload.len());
        frame.extend_from_slice(payload);
        server_side.write_all(&frame).await.unwrap();
        wait_until(|| session.peer_version.load(Ordering::SeqCst) == 2).await;
        session.close();
    }

    #[tokio::test]
    async fn heartbeat_dead_idle_session_not_reused() {
        let client = client();
        let (client_side, _server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        session.heart_interval_ms.store(100, Ordering::SeqCst);
        session.heart_deadline_ms.store(200, Ordering::SeqCst);
        // Session proved liveness earlier, then went silent.
        session.ever_received.store(true, Ordering::SeqCst);
        client.release(session.clone());
        // Silent peer: probe goes unanswered, session is closed
        // and take_idle never hands it out again.
        wait_until(|| session.is_closed()).await;
        assert!(client.take_idle().is_none());
    }

    #[tokio::test]
    async fn heartbeat_answered_idle_session_reused() {
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        session.heart_interval_ms.store(100, Ordering::SeqCst);
        session.heart_deadline_ms.store(500, Ordering::SeqCst);
        session.ever_received.store(true, Ordering::SeqCst);
        // Peer answers heartbeats (and drains probe bytes).
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 4096];
            loop {
                tokio::select! {
                    read = server_side.read(&mut buf) => {
                        if !matches!(read, Ok(n) if n > 0) { return; }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {
                        if server_side
                            .write_all(&frame_header(CMD_HEART_RESP, 0, 0))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        });
        client.release(session.clone());
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert!(!session.is_dead());
        let (reused, _idle_for) = client.take_idle().expect("live idle session reused");
        assert!(Arc::ptr_eq(&reused, &session));
        session.close();
    }

    #[tokio::test]
    async fn session_without_any_received_frame_not_pooled() {
        // Blackholed first connection (e.g. dialed while the VPN
        // was still establishing): stream opens locally, peer
        // never sends a frame, caller times out and closes.
        // Releasing must close the session instead of pooling
        // it, or every later dial reuses the dead session.
        let client = client();
        let (client_side, _server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        let _stream = session.open_stream(&target()).await.unwrap();
        client.release(session.clone());
        assert!(session.is_closed());
        assert!(client.take_idle().is_none());
    }

    #[tokio::test]
    async fn pooled_silent_session_probe_fails_redials_fresh() {
        // Poisoned pooled session (peer went silent / fallback
        // plaintext): dial must not hand out a stream on it.
        // The pre-reuse heartbeat probe gets no frame back, so
        // the session is closed and dial redials fresh instead
        // of blackholing the app.
        let client = client();
        let (client_side, _silent_peer) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        session.syn_watchdog_ms.store(150, Ordering::SeqCst);
        session.peer_version.store(2, Ordering::SeqCst);
        session.ever_received.store(true, Ordering::SeqCst);
        client.release(session.clone());
        client.idle.lock().unwrap()[0].0 = Instant::now() - Duration::from_secs(10);
        let (fresh_client, _fresh_peer) = tokio::io::duplex(64 * 1024);
        let fresh = std::sync::Mutex::new(Some(fresh_client));
        let stream = client
            .dial(&target(), move || {
                let fresh = fresh.lock().unwrap().take().unwrap();
                async move { Ok(Box::pin(fresh) as BoxStream) }
            })
            .await
            .unwrap();
        drop(stream);
        assert!(session.is_closed());
    }

    #[tokio::test]
    async fn pooled_session_answering_probe_reused() {
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        session.syn_watchdog_ms.store(2_000, Ordering::SeqCst);
        session.peer_version.store(2, Ordering::SeqCst);
        session.ever_received.store(true, Ordering::SeqCst);
        client.release(session.clone());
        client.idle.lock().unwrap()[0].0 = Instant::now() - Duration::from_secs(10);
        runtime::spawn_scoped(async move {
            // Drain SYN/PSH, then SYNACK stream 1.
            let mut buf = [0u8; 4096];
            let _ = server_side.read(&mut buf).await;
            let _ = server_side.write_all(&frame_header(CMD_SYNACK, 1, 0)).await;
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
        let stream = client
            .dial(&target(), || async {
                panic!("fresh dial must not happen when probe answers")
            })
            .await
            .unwrap();
        drop(stream);
        assert!(!session.is_closed());
        session.close();
    }
    #[tokio::test]
    async fn dial_fresh_refusal_fails_dial() {
        // SYNACK with payload = refusal: dial must surface it,
        // not return a stream that only EOFs later.
        let client = client();
        client.ack_wait_ms.store(2_000, Ordering::SeqCst);
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 4096];
            let _ = server_side.read(&mut buf).await;
            let payload = b"refused";
            let mut frame = frame_header(CMD_SYNACK, 1, payload.len());
            frame.extend_from_slice(payload);
            let _ = server_side.write_all(&frame).await;
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
        let fresh = std::sync::Mutex::new(Some(client_side));
        let err = match client
            .dial(&target(), move || {
                let fresh = fresh.lock().unwrap().take().unwrap();
                async move { Ok(Box::pin(fresh) as BoxStream) }
            })
            .await
        {
            Ok(_) => panic!("refused dial must fail"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("refused"), "err: {err}");
    }

    #[tokio::test]
    async fn dial_pooled_refusal_redials_fresh() {
        let client = client();
        client.ack_wait_ms.store(100, Ordering::SeqCst);
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        session.peer_version.store(2, Ordering::SeqCst);
        session.ever_received.store(true, Ordering::SeqCst);
        client.release(session.clone());
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 4096];
            let _ = server_side.read(&mut buf).await;
            let payload = b"no";
            let mut frame = frame_header(CMD_SYNACK, 1, payload.len());
            frame.extend_from_slice(payload);
            let _ = server_side.write_all(&frame).await;
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
        let (fresh_client, _fresh_peer) = tokio::io::duplex(64 * 1024);
        let fresh = std::sync::Mutex::new(Some(fresh_client));
        // Fresh peer stays silent: ack wait times out and the
        // stream is returned optimistically (no success SYNACK
        // is normal for real v2 servers).
        let stream = client
            .dial(&target(), move || {
                let fresh = fresh.lock().unwrap().take().unwrap();
                async move { Ok(Box::pin(fresh) as BoxStream) }
            })
            .await
            .unwrap();
        drop(stream);
        assert!(session.is_closed(), "refusing pooled session isolated");
    }

    #[tokio::test]
    async fn dial_psh_without_synack_accepted() {
        let client = client();
        client.ack_wait_ms.store(2_000, Ordering::SeqCst);
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 4096];
            let _ = server_side.read(&mut buf).await;
            let mut frame = frame_header(CMD_PSH, 1, 2);
            frame.extend_from_slice(b"hi");
            let _ = server_side.write_all(&frame).await;
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
        let fresh = std::sync::Mutex::new(Some(client_side));
        let mut stream = client
            .dial(&target(), move || {
                let fresh = fresh.lock().unwrap().take().unwrap();
                async move { Ok(Box::pin(fresh) as BoxStream) }
            })
            .await
            .unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
    }

    #[tokio::test]
    async fn recv_queue_backpressures_slow_consumer() {
        // Peer floods PSH while the app never reads: bounded
        // queue + session budget must stop read_loop consuming
        // (server write blocks) instead of buffering unbounded.
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let session = client.new_session(Box::pin(client_side));
        let (mut app, _ack) = session.open_stream(&target()).await.unwrap();
        let flood = runtime::spawn_scoped(async move {
            let payload = vec![7u8; 60 * 1024];
            for _ in 0..200 {
                let mut frame = frame_header(CMD_PSH, 1, payload.len());
                frame.extend_from_slice(&payload);
                if server_side.write_all(&frame).await.is_err() {
                    return;
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!flood.is_finished(), "flood must backpressure, not buffer");
        assert!(!session.is_closed());
        // Draining the app side releases budget and data flows.
        let mut buf = [0u8; 1024];
        app.read_exact(&mut buf).await.unwrap();
        assert!(buf.iter().all(|b| *b == 7));
        session.close();
        flood.abort();
    }
}
