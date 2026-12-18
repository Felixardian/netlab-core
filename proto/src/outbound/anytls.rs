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
//! instead of a background timer; UDP/UoT not implemented (no UDP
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
use tokio::sync::{mpsc, Mutex as AsyncMutex};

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
}

impl AnyTlsClient {
    pub fn new(params: AnyTlsParams) -> Self {
        Self {
            params: params.normalized(),
            padding: Arc::new(Mutex::new(
                PaddingFactory::new(DEFAULT_SCHEME.as_bytes()).unwrap(),
            )),
            idle: Mutex::new(Vec::new()),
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

    fn take_idle(&self) -> Option<Arc<Session>> {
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
        while let Some((_, session)) = idle.pop() {
            if session.is_dead() || !session.ever_received.load(Ordering::SeqCst) {
                // Closed, or heartbeat overdue: tear the
                // underlying connection down and never reuse.
                session.close();
                continue;
            }
            return Some(session);
        }
        None
    }

    fn release(&self, session: Arc<Session>) {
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
        });
        let reader_session = session.clone();
        let reader_task = tokio::spawn(async move {
            let _ = reader_session.read_loop(rd).await;
            reader_session.close();
        });
        *session.reader_task.lock().unwrap() = Some(reader_task);
        let heart_session = session.clone();
        tokio::spawn(async move {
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
        if let Some(session) = self.take_idle() {
            match session.open_stream(target).await {
                Ok(stream) if !session.is_closed() => return Ok(stream),
                _ => session.close(),
            }
        }
        let mut stream = connect().await?;
        stream.write_all(&self.auth_header()).await?;
        let session = self.new_session(stream);
        session.open_stream(target).await
    }
}

fn frame_header(cmd: u8, stream_id: u32, len: usize) -> Vec<u8> {
    let mut out = vec![cmd];
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out
}

struct StreamEntry {
    tx: mpsc::UnboundedSender<Option<Vec<u8>>>,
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
        tokio::spawn(async move {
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
        for (_, entry) in streams {
            let _ = entry.tx.send(None);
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
                tokio::spawn(async move {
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

    async fn open_stream(self: &Arc<Self>, target: &Target) -> Result<BoxStream, CoreError> {
        if self.is_closed() {
            return Err(msg("anytls: session closed"));
        }
        let stream_id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, mut rx) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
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
            streams.insert(stream_id, StreamEntry { tx });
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
        tokio::spawn(async move {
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
        tokio::spawn(async move {
            while let Some(Some(data)) = rx.recv().await {
                if app_wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = app_wr.shutdown().await;
        });
        Ok(Box::pin(app))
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
                    let tx = self
                        .streams
                        .lock()
                        .unwrap()
                        .get(&stream_id)
                        .map(|entry| entry.tx.clone());
                    if let Some(tx) = tx {
                        let _ = tx.send(Some(payload));
                    }
                }
                CMD_FIN => {
                    if let Some(entry) = self.streams.lock().unwrap().remove(&stream_id) {
                        let _ = entry.tx.send(None);
                    }
                    self.client.release(self.clone());
                }
                CMD_SYNACK => {
                    if length > 0 {
                        if let Some(entry) = self.streams.lock().unwrap().remove(&stream_id) {
                            let _ = entry.tx.send(None);
                        }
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
        let mut second = session.open_stream(&target()).await.unwrap();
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
        let mut second = session.open_stream(&target()).await.unwrap();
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
        tokio::spawn(async move {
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
        let reused = client.take_idle().expect("live idle session reused");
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
}
