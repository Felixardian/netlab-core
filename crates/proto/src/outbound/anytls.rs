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
//! Receive overflow (explicit resource-policy deviation, no
//! wire change): inbound PSH payloads are parked in a bounded
//! per-stream queue instead of blocking the session demux
//! loop on a slow consumer (one stalled stream previously
//! head-of-line blocked every other stream, FIN/SYNACK and
//! heartbeats included). A stream whose parked bytes reach
//! the soft quota gets a stall grace period to make read
//! progress; exceeding the per-stream hard quota, stalling
//! past the grace with zero progress, or being the largest
//! parked hog when the session hard cap binds closes ONLY
//! that stream: its parked bytes are discarded, the
//! application read fails with an explicit overflow error
//! (never a silent EOF/truncation), and a FIN is sent to the
//! peer. Data parked under the quotas is delivered in order,
//! and FIN/session-close EOF follows the parked prefix.
//!
//! Idle expiry shares the heartbeat timer. A pooled v>=2 session idle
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
//! session, reset by a newer stream open. The beta.6 read loop
//! disarms the timer on receipt of any complete frame header.
//!
//! Pooled sessions are heartbeat-probed (CMD_HEART_REQ)
//! so a silently dead session is closed instead of being
//! reused from the idle pool.
//!
//! Deviation (explicit): the idle pool is capped
//! (`MAX_IDLE_SESSIONS`, or `min_idle_session` when larger).
//! Official sing-anytls pools without a cap and only expires
//! sessions past the idle timeout, so repeated concurrency
//! waves inside one timeout window accumulate idle TLS
//! sessions (each heartbeat-kept) without bound. Excess
//! idle sessions are closed oldest-first on release; a
//! session still carrying streams is never closed by the
//! cap, it is simply not pooled until a later release.
//!
//! Deviation (explicit): fresh-session establishment is
//! single-flighted through `common::SessionDialGate` with
//! bounded failure backoff — concurrent dials on an empty
//! pool share one connect+auth instead of stampeding the
//! node, each still opening its own stream. `disable_reuse`
//! bypasses the gate entirely (every dial its own session,
//! as configured). Per-target stream refusals are not
//! establishment failures and never trip the backoff.

use common::socksaddr;
use common::{msg, BoxStream, CoreError, Target};
use sha2::Digest;
use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{oneshot, Mutex as AsyncMutex};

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
/// Per-stream parked receive soft quota. Reaching it arms
/// the stall grace timer: the consumer must make read
/// progress within the grace or the stream is closed with
/// an explicit overflow error. Demux never blocks either
/// way, so a slow stream cannot stall the session.
const STREAM_PARKED_SOFT_QUOTA_BYTES: usize = 256 * 1024;
/// Per-stream parked receive hard quota: a frame that would
/// push parked bytes past it closes that stream immediately
/// (explicit error + FIN), however much grace remains. This
/// bounds what one stream can park while its grace runs.
const STREAM_PARKED_HARD_QUOTA_BYTES: usize = 1024 * 1024;
/// Session-wide parked receive hard cap, shared across
/// streams so many slow streams cannot each fill their own
/// hard quota. When it binds, the stream parking the most
/// bytes is closed (the hog), not an innocent fast stream
/// whose frame happened to arrive at a full session.
const SESSION_PARKED_HARD_CAP_BYTES: usize = 4 * 1024 * 1024;
/// Stall grace after a stream reaches the soft quota with
/// zero read progress. Long by default because parked bytes
/// are already bounded by the hard quotas and other streams
/// are unaffected; the grace only reclaims a stream whose
/// consumer has truly stopped.
const STREAM_STALL_GRACE_MS: u64 = 30_000;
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
/// Idle-pool cap (see module docs). One session multiplexes
/// every stream, so a handful of spares covers concurrency
/// waves; more only pin sockets and heartbeat traffic.
const MAX_IDLE_SESSIONS: usize = 8;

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
    /// Single-flight + failure backoff for fresh-session
    /// establishment (see module docs).
    dial_gate: common::SessionDialGate<Arc<Session>>,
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
            dial_gate: common::SessionDialGate::new(),
        }
    }

    /// InterfaceUpdated (network switch): close every
    /// pooled idle session — each rides a connection
    /// pinned to the old network and would blackhole the
    /// next dial that reuses it. Busy sessions are not
    /// pooled here; the engine orphans this client on
    /// reset (map drain) and close-all kills their
    /// streams, so a late release pools into a client no
    /// dial can reach again.
    pub fn reset_network(&self) {
        let idle: Vec<_> = self.idle.lock().unwrap().drain(..).collect();
        for (_, session) in idle {
            session.close();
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

    // Both expiry and checkout claim entries under the pool lock. Only
    // genuinely idle sessions count towards the minimum, newest first.
    fn reap_idle(&self, idle: &mut Vec<(Instant, Arc<Session>)>) {
        idle.retain(|(_, session)| !session.is_closed());
        let minimum = self.params.min_idle_session.max(0) as usize;
        let mut excess = idle
            .iter()
            .filter(|(_, s)| !s.has_streams())
            .count()
            .saturating_sub(minimum);
        idle.retain(|(since, session)| {
            if excess == 0 || since.elapsed() < self.params.idle_timeout || session.has_streams() {
                return true;
            }
            excess -= 1;
            session.close();
            false
        });
    }

    fn heartbeat_allowed(&self, session: &Arc<Session>) -> bool {
        let mut idle = self.idle.lock().unwrap();
        let Some((since, _)) = idle.iter().find(|(_, s)| Arc::ptr_eq(s, session)) else {
            return false;
        };
        if since.elapsed() >= self.params.idle_timeout {
            if idle.len() > self.params.min_idle_session.max(0) as usize {
                self.reap_idle(&mut idle);
            }
            // An expired session kept for min_idle_session stays available
            // for an on-demand liveness check, without periodic traffic.
            return false;
        }
        true
    }

    fn take_idle(&self) -> Option<(Arc<Session>, Duration)> {
        if self.params.disable_reuse {
            return None;
        }
        let mut idle = self.idle.lock().unwrap();
        self.reap_idle(&mut idle);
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
        let cap = MAX_IDLE_SESSIONS.max(self.params.min_idle_session.max(0) as usize);
        let mut idle = self.idle.lock().unwrap();
        if let Some(index) = idle.iter().position(|(_, s)| Arc::ptr_eq(s, &session)) {
            // A later stream end refreshes both age and eviction order.
            idle.remove(index);
        }
        if idle.len() >= cap {
            // Evict the oldest session that carries no
            // streams; never close a busy session for the
            // cap. If every pooled session is busy, this
            // session is not pooled (a later stream-end
            // release retries) unless it is itself idle, in
            // which case it is closed rather than growing
            // the pool past the cap.
            match idle.iter().position(|(_, s)| !s.has_streams()) {
                Some(index) => {
                    let (_, evicted) = idle.remove(index);
                    evicted.close();
                }
                None => {
                    drop(idle);
                    if !session.has_streams() {
                        session.close();
                    }
                    return;
                }
            }
        }
        idle.push((Instant::now(), session));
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
            recv_queued_bytes: Arc::new(AtomicUsize::new(0)),
            stream_soft_quota_bytes: AtomicUsize::new(STREAM_PARKED_SOFT_QUOTA_BYTES),
            stream_hard_quota_bytes: AtomicUsize::new(STREAM_PARKED_HARD_QUOTA_BYTES),
            session_hard_cap_bytes: AtomicUsize::new(SESSION_PARKED_HARD_CAP_BYTES),
            stall_grace_ms: AtomicU64::new(STREAM_STALL_GRACE_MS),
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
        if target.host.len() > u8::MAX as usize {
            return Err(msg("anytls: domain too long"));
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
                            Ok(stream) => {
                                // Pooled session proved live:
                                // clear any establishment backoff.
                                self.dial_gate.record_success();
                                return Ok(stream);
                            }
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
        // Fresh session. Unless reuse is disabled, concurrent
        // dials coalesce into one connect+auth through the
        // gate and share the session; each caller still opens
        // its own stream below. Establishment failure is
        // shared verbatim and feeds the bounded backoff.
        let session = if self.params.disable_reuse {
            let mut stream = connect().await?;
            stream.write_all(&self.auth_header()).await?;
            stream.flush().await?;
            self.new_session(stream)
        } else {
            let client = self.clone();
            let (session, _leader) = self
                .dial_gate
                .run(move || async move {
                    let mut stream = connect().await?;
                    stream.write_all(&client.auth_header()).await?;
                    stream.flush().await?;
                    Ok(client.new_session(stream))
                })
                .await?;
            session
        };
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

/// Terminal state of a stream's receive queue, observed by
/// the application only after parked bytes drain (Eof) or
/// immediately with the parked bytes discarded (Error: an
/// overflow close must free the session cap it was hogging,
/// and the error makes the truncation explicit).
enum RecvTerminal {
    Eof,
    Error(String),
}

struct RecvState {
    chunks: VecDeque<Vec<u8>>,
    front_offset: usize,
    queued_bytes: usize,
    /// Cumulative bytes the application has read; the stall
    /// grace compares snapshots to tell a stopped consumer
    /// from a slow-but-progressing one.
    consumed_bytes: u64,
    terminal: Option<RecvTerminal>,
    waker: Option<Waker>,
    stall_timer_armed: bool,
}

/// Bounded parked receive queue for one stream. The demux
/// loop only ever locks, pushes and wakes: it never awaits
/// the consumer, so a slow stream cannot block the session.
/// `session_queued` charges parked bytes against the
/// session hard cap for exactly as long as they sit here.
struct RecvQueue {
    state: Mutex<RecvState>,
    session_queued: Arc<AtomicUsize>,
}

impl RecvQueue {
    fn new(session_queued: Arc<AtomicUsize>) -> Self {
        Self {
            state: Mutex::new(RecvState {
                chunks: VecDeque::new(),
                front_offset: 0,
                queued_bytes: 0,
                consumed_bytes: 0,
                terminal: None,
                waker: None,
                stall_timer_armed: false,
            }),
            session_queued,
        }
    }

    fn queued_bytes(&self) -> usize {
        self.state.lock().unwrap().queued_bytes
    }

    fn is_terminal(&self) -> bool {
        self.state.lock().unwrap().terminal.is_some()
    }

    /// Park one payload (admission already checked against
    /// the quotas) and wake the reader. Returns true when
    /// this push crossed the soft quota and the caller must
    /// arm the stall grace timer.
    fn park(&self, payload: Vec<u8>, soft_quota: usize) -> bool {
        let (arm_stall, waker) = {
            let mut state = self.state.lock().unwrap();
            let before = state.queued_bytes;
            state.queued_bytes += payload.len();
            self.session_queued
                .fetch_add(payload.len(), Ordering::SeqCst);
            state.chunks.push_back(payload);
            let arm_stall =
                before < soft_quota && state.queued_bytes >= soft_quota && !state.stall_timer_armed;
            if arm_stall {
                state.stall_timer_armed = true;
            }
            (arm_stall, state.waker.take())
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        arm_stall
    }

    /// Mark EOF after the parked prefix. No-op once a
    /// terminal state is set (first terminal wins).
    fn finish_eof(&self) {
        let waker = {
            let mut state = self.state.lock().unwrap();
            if state.terminal.is_none() {
                state.terminal = Some(RecvTerminal::Eof);
            }
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Discard parked bytes and fail reads explicitly,
    /// uncharging the session cap under the state lock so
    /// admission never sees a stale overcount.
    fn fail(&self, message: String) {
        let waker = {
            let mut state = self.state.lock().unwrap();
            if state.terminal.is_some() {
                return;
            }
            let discarded = state.queued_bytes;
            state.chunks.clear();
            state.chunks.shrink_to_fit();
            state.front_offset = 0;
            state.queued_bytes = 0;
            state.terminal = Some(RecvTerminal::Error(message));
            self.session_queued.fetch_sub(discarded, Ordering::SeqCst);
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Drop for RecvQueue {
    fn drop(&mut self) {
        // Last owner gone (application dropped the stream and
        // the session entry was removed): uncharge whatever
        // was still parked so the session cap cannot leak.
        let queued = self.state.lock().unwrap().queued_bytes;
        if queued > 0 {
            self.session_queued.fetch_sub(queued, Ordering::SeqCst);
        }
    }
}

/// Application side of one AnyTLS stream: reads drain the
/// parked queue directly (so an overflow close surfaces as
/// a read error, which a duplex bridge could only render
/// as EOF), writes go through the existing uplink bridge.
struct AppStream {
    queue: Arc<RecvQueue>,
    wr: tokio::io::DuplexStream,
}

impl AsyncRead for AppStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut state = self.queue.state.lock().unwrap();
        if !state.chunks.is_empty() {
            let front_len = state.chunks.front().unwrap().len();
            let n = (front_len - state.front_offset).min(buf.remaining());
            buf.put_slice(
                &state.chunks.front().unwrap()[state.front_offset..state.front_offset + n],
            );
            state.front_offset += n;
            state.queued_bytes -= n;
            state.consumed_bytes += n as u64;
            if state.front_offset == front_len {
                state.chunks.pop_front();
                state.front_offset = 0;
                // Memory governance: a burst-grown queue
                // must not pin its peak capacity.
                if state.chunks.is_empty() && state.chunks.capacity() > 64 {
                    state.chunks.shrink_to_fit();
                }
            }
            // Uncharge under the state lock: admission reads
            // the session counter while holding the streams
            // lock, and a lagging subtraction could close a
            // stream on a stale overcount.
            self.queue.session_queued.fetch_sub(n, Ordering::SeqCst);
            return Poll::Ready(Ok(()));
        }
        match &state.terminal {
            Some(RecvTerminal::Eof) => Poll::Ready(Ok(())),
            Some(RecvTerminal::Error(message)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                message.clone(),
            ))),
            None => {
                state.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for AppStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().wr).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().wr).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().wr).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().wr).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.wr.is_write_vectored()
    }
}

struct StreamEntry {
    queue: Arc<RecvQueue>,
    /// Set when a FIN for this stream has been sent (uplink
    /// end or overflow close), so the two paths cannot FIN
    /// the same stream twice.
    fin_sent: Arc<AtomicBool>,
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
    /// Session-wide parked receive bytes, charged per queue.
    recv_queued_bytes: Arc<AtomicUsize>,
    stream_soft_quota_bytes: AtomicUsize,
    stream_hard_quota_bytes: AtomicUsize,
    session_hard_cap_bytes: AtomicUsize,
    stall_grace_ms: AtomicU64,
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
            // EOF follows the parked prefix: data already
            // received is never dropped by a session close.
            entry.queue.finish_eof();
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

    /// Park one inbound PSH payload without ever awaiting the
    /// consumer: the demux loop must keep serving other
    /// streams, FIN/SYNACK and heartbeats while one stream's
    /// consumer is slow. Admission is bounded by the
    /// per-stream hard quota and the session hard cap;
    /// exceeding either closes a stream explicitly (parked
    /// bytes discarded, application read error, FIN to the
    /// peer) instead of blocking the session or silently
    /// dropping the frame. When the session cap binds, the
    /// stream parking the most bytes is closed first, so a
    /// fast stream is not punished for a hog's backlog.
    fn enqueue_psh(self: &Arc<Self>, stream_id: u32, payload: Vec<u8>) {
        let soft_quota = self.stream_soft_quota_bytes.load(Ordering::SeqCst);
        let hard_quota = self.stream_hard_quota_bytes.load(Ordering::SeqCst);
        let session_cap = self.session_hard_cap_bytes.load(Ordering::SeqCst);
        let mut fin_sids: Vec<(u32, Arc<AtomicBool>)> = Vec::new();
        let mut arm_stall: Option<Arc<RecvQueue>> = None;
        {
            let mut streams = self.streams.lock().unwrap();
            let Some(entry) = streams.get_mut(&stream_id) else {
                // Unknown/closed stream: the peer was already
                // FINed when we closed it, or never opened it.
                return;
            };
            // First data also proves the stream opened (v2
            // peers that answer with PSH instead of a success
            // SYNACK), even if this frame then overflows.
            entry.resolve_ack(Ok(()));
            if entry.queue.is_terminal() {
                return;
            }
            loop {
                let entry_queued = streams[&stream_id].queue.queued_bytes();
                let session_queued = self.recv_queued_bytes.load(Ordering::SeqCst);
                let over_stream = entry_queued + payload.len() > hard_quota;
                let over_session = session_queued + payload.len() > session_cap;
                if !over_stream && !over_session {
                    let queue = streams[&stream_id].queue.clone();
                    if queue.park(payload, soft_quota) {
                        arm_stall = Some(queue);
                    }
                    break;
                }
                if over_session && !over_stream {
                    // Close the largest hog (strictly more
                    // parked than the arriving stream), then
                    // re-check admission; repeat while hogs
                    // remain. The arriving stream is closed
                    // only when it is itself the hog.
                    let victim = streams
                        .iter()
                        .filter(|(id, _)| **id != stream_id)
                        .map(|(id, entry)| (*id, entry.queue.queued_bytes()))
                        .filter(|(_, queued)| *queued > entry_queued)
                        .max_by_key(|(_, queued)| *queued)
                        .map(|(id, _)| id);
                    if let Some(victim_id) = victim {
                        let mut victim = streams.remove(&victim_id).unwrap();
                        victim.resolve_ack(Err(msg(
                            "anytls: stream closed: receive overflow (session cap)",
                        )));
                        victim.queue.fail(
                            "anytls: stream receive overflow: session parked cap exceeded"
                                .to_string(),
                        );
                        fin_sids.push((victim_id, victim.fin_sent.clone()));
                        continue;
                    }
                }
                let mut entry = streams.remove(&stream_id).unwrap();
                entry.resolve_ack(Err(msg(
                    "anytls: stream closed: receive overflow (stream quota)",
                )));
                entry.queue.fail(format!(
                    "anytls: stream receive overflow: parked quota exceeded \
                     (stream {entry_queued}+{} > {hard_quota} or session \
                     {session_queued}+{} > {session_cap})",
                    payload.len(),
                    payload.len()
                ));
                fin_sids.push((stream_id, entry.fin_sent.clone()));
                break;
            }
        }
        for (sid, fin_sent) in fin_sids {
            self.send_fin(sid, &fin_sent);
        }
        if let Some(queue) = arm_stall {
            self.arm_stall_timer(stream_id, queue);
        }
    }

    /// Tell the peer a stream we closed for overflow is gone
    /// so it stops sending PSH for it. Fire-and-forget: the
    /// local close (read error) does not wait on the writer.
    fn send_fin(self: &Arc<Self>, stream_id: u32, fin_sent: &Arc<AtomicBool>) {
        if self.is_closed() || fin_sent.swap(true, Ordering::SeqCst) {
            return;
        }
        let session = self.clone();
        runtime::spawn_scoped(async move {
            let _ = session.write_frame(CMD_FIN, stream_id, &[]).await;
        });
    }

    /// Stall grace: a stream parked at/over the soft quota
    /// whose consumer makes zero read progress for a whole
    /// grace period is closed explicitly. Any progress, or
    /// draining below the soft quota, keeps it alive (the
    /// timer re-arms while it stays over quota), so a
    /// slow-but-progressing consumer is never killed; its
    /// parked bytes stay bounded by the hard quotas and
    /// other streams are unaffected throughout.
    fn arm_stall_timer(self: &Arc<Self>, stream_id: u32, queue: Arc<RecvQueue>) {
        let session = self.clone();
        let grace = Duration::from_millis(self.stall_grace_ms.load(Ordering::SeqCst));
        runtime::spawn_scoped(async move {
            let mut consumed_snapshot = queue.state.lock().unwrap().consumed_bytes;
            loop {
                tokio::time::sleep(grace).await;
                enum Decision {
                    Done,
                    Rearm(u64),
                    Close(Arc<AtomicBool>),
                }
                let decision = {
                    let mut streams = session.streams.lock().unwrap();
                    let Some(entry) = streams.get(&stream_id) else {
                        queue.state.lock().unwrap().stall_timer_armed = false;
                        return;
                    };
                    if !Arc::ptr_eq(&entry.queue, &queue) {
                        return;
                    }
                    let soft_quota = session.stream_soft_quota_bytes.load(Ordering::SeqCst);
                    let mut state = queue.state.lock().unwrap();
                    if state.terminal.is_some() || state.queued_bytes < soft_quota {
                        state.stall_timer_armed = false;
                        Decision::Done
                    } else if state.consumed_bytes != consumed_snapshot {
                        Decision::Rearm(state.consumed_bytes)
                    } else {
                        state.stall_timer_armed = false;
                        drop(state);
                        // Fail while still holding the streams
                        // lock so a concurrent admission cannot
                        // act on this queue's stale parked
                        // bytes in the session counter.
                        let mut entry = streams.remove(&stream_id).unwrap();
                        entry.resolve_ack(Err(msg(
                            "anytls: stream closed: receive overflow (consumer stalled)",
                        )));
                        entry.queue.fail(
                            "anytls: stream receive overflow: consumer stalled past grace"
                                .to_string(),
                        );
                        Decision::Close(entry.fin_sent.clone())
                    }
                };
                match decision {
                    Decision::Done => return,
                    Decision::Rearm(consumed) => consumed_snapshot = consumed,
                    Decision::Close(fin_sent) => {
                        session.send_fin(stream_id, &fin_sent);
                        return;
                    }
                }
            }
        });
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

    async fn write_locked_data(&self, data: Vec<u8>, control: bool) -> Result<(), CoreError> {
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
        // sing-anytls/session.go writeFrame sets the control deadline
        // after taking the writer. A data PSH has its own flow control.
        let write = self.write_packet_locked(writer, &combined);
        let result = if control {
            tokio::time::timeout(Duration::from_secs(5), write)
                .await
                .unwrap_or_else(|_| Err(msg("anytls: control frame write timeout")))
        } else {
            write.await
        };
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
        self.write_locked_data(frame, cmd != CMD_PSH).await
    }

    async fn open_stream(
        self: &Arc<Self>,
        target: &Target,
    ) -> Result<(BoxStream, oneshot::Receiver<Result<(), CoreError>>), CoreError> {
        if self.is_closed() {
            return Err(msg("anytls: session closed"));
        }
        // Start the open timer only once this request owns the writer.
        let mut guard = self.writer.lock().await;
        let writer = guard
            .as_mut()
            .ok_or_else(|| msg("anytls: session closed"))?;
        let stream_id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let queue = Arc::new(RecvQueue::new(self.recv_queued_bytes.clone()));
        let fin_sent = Arc::new(AtomicBool::new(false));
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
                    queue: queue.clone(),
                    fin_sent: fin_sent.clone(),
                    ack: Some(ack_tx),
                },
            );
        }
        self.arm_open_watchdog(stream_id);
        // stream.go writeRequestLocked: SYN + PSH(socksaddr).
        let addr = socksaddr(&target.host, target.port);
        let mut request = frame_header(CMD_SYN, stream_id, 0);
        request.extend_from_slice(&frame_header(CMD_PSH, stream_id, addr.len()));
        request.extend_from_slice(&addr);
        // sing-anytls/session.go writeRequest: the first request travels
        // with SETTINGS. Reuse consumes separate padding slots for SYN
        // and PSH, under one lock so other streams cannot interleave.
        let pending = self.pending.lock().unwrap().take();
        let result = if let Some(mut settings) = pending {
            settings.extend_from_slice(&request);
            self.write_packet_locked(writer, &settings).await
        } else {
            let (syn, psh) = request.split_at(FRAME_OVERHEAD);
            match self.write_packet_locked(writer, syn).await {
                Ok(()) => self.write_packet_locked(writer, psh).await,
                Err(e) => Err(e),
            }
        };
        drop(guard);
        if let Err(e) = result {
            self.disarm_open_watchdog();
            self.close();
            return Err(e);
        }
        // Uplink bridge only: application writes cross a
        // duplex to the framing task; application reads drain
        // the parked queue directly (see AppStream).
        let (app_wr, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, bridge_wr) = tokio::io::split(bridge);
        drop(bridge_wr);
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
            if let Some(entry) = session.streams.lock().unwrap().remove(&stream_id) {
                // Application write side ended: EOF after the
                // parked prefix (the old channel-drop
                // semantics), unless an overflow error or a
                // peer FIN already terminated the queue.
                entry.queue.finish_eof();
            }
            if !session.is_closed() {
                if !fin_sent.swap(true, Ordering::SeqCst) {
                    let _ = session.write_frame(CMD_FIN, stream_id, &[]).await;
                }
                session.client.release(session.clone());
            }
        });
        Ok((Box::pin(AppStream { queue, wr: app_wr }), ack_rx))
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
                    // Park synchronously under the quotas:
                    // never await this stream's consumer, or
                    // one slow stream head-of-line blocks the
                    // whole session demux (see enqueue_psh).
                    self.enqueue_psh(stream_id, payload);
                }
                CMD_FIN => {
                    if let Some(mut entry) = self.streams.lock().unwrap().remove(&stream_id) {
                        entry.resolve_ack(Err(msg("anytls: stream finished by peer")));
                        // EOF after the parked prefix, however
                        // much is still queued for a slow
                        // consumer (the old try_send EOF was
                        // lost when the frame queue was full).
                        entry.queue.finish_eof();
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
                            let refusal = format!(
                                "anytls: dial refused by peer: {}",
                                String::from_utf8_lossy(&payload)
                            );
                            entry.resolve_ack(Err(msg(refusal.clone())));
                            entry.queue.fail(refusal);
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
            if !self.client.heartbeat_allowed(&self) {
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
    async fn batch101_reused_stream_padding_slots() {
        let (a, _b) = tokio::io::duplex(64 * 1024);
        let session = client().new_session(Box::pin(a));
        let _first = session.open_stream(&target()).await.unwrap();
        assert_eq!(*session.packet_count.lock().unwrap(), 1);
        let _second = session.open_stream(&target()).await.unwrap();
        assert_eq!(*session.packet_count.lock().unwrap(), 3);
        session.close();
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
    async fn expired_idle_closes_without_checkout_or_heartbeat() {
        let client = client();
        let (wire, mut peer) = tokio::io::duplex(4096);
        let s = client.new_session(Box::pin(wire));
        s.ever_received.store(true, Ordering::SeqCst);
        s.heart_interval_ms.store(1, Ordering::SeqCst);
        client.release(s.clone());
        client.idle.lock().unwrap()[0].0 = Instant::now() - client.params.idle_timeout;
        let mut data = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert!(data.is_empty());
        assert!(s.is_closed());
        assert!(client.idle.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn expiry_preserves_newest_minimum_and_busy_stream() {
        let mut client = client();
        Arc::get_mut(&mut client).unwrap().params.min_idle_session = 1;
        let mut sessions = Vec::new();
        let mut peers = Vec::new();
        for _ in 0..3 {
            let (wire, peer) = tokio::io::duplex(65536);
            let session = client.new_session(Box::pin(wire));
            session.ever_received.store(true, Ordering::SeqCst);
            session.heart_interval_ms.store(1, Ordering::SeqCst);
            client.release(session.clone());
            sessions.push(session);
            peers.push(peer);
        }
        let mut dst = target();
        dst.host = "127.0.0.1".into();
        let (mut active, _) = sessions[1].open_stream(&dst).await.unwrap();
        for (since, _) in client.idle.lock().unwrap().iter_mut() {
            *since = Instant::now() - client.params.idle_timeout;
        }
        wait_until(|| sessions[0].is_closed()).await;
        assert!(!sessions[1].is_closed());
        active.write_all(b"live").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(220), peers[2].read_u8())
                .await
                .is_err()
        );
        assert!(Arc::ptr_eq(&client.take_idle().unwrap().0, &sessions[2]));
        for s in sessions {
            s.close();
        }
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
    async fn idle_pool_is_capped_oldest_evicted() {
        let client = client();
        let mut peers = Vec::new();
        let mut sessions = Vec::new();
        for _ in 0..(MAX_IDLE_SESSIONS + 4) {
            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
            peers.push(server_side);
            let session = client.new_session(Box::pin(client_side));
            session.ever_received.store(true, Ordering::SeqCst);
            client.release(session.clone());
            sessions.push(session);
        }
        assert_eq!(client.idle.lock().unwrap().len(), MAX_IDLE_SESSIONS);
        for evicted in &sessions[..4] {
            assert!(evicted.is_closed(), "oldest idle sessions evicted+closed");
        }
        for kept in &sessions[4..] {
            assert!(!kept.is_closed());
            kept.close();
        }
        drop(peers);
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

    fn set_quotas(session: &Session, soft: usize, hard: usize, cap: usize, grace_ms: u64) {
        session
            .stream_soft_quota_bytes
            .store(soft, Ordering::SeqCst);
        session
            .stream_hard_quota_bytes
            .store(hard, Ordering::SeqCst);
        session.session_hard_cap_bytes.store(cap, Ordering::SeqCst);
        session.stall_grace_ms.store(grace_ms, Ordering::SeqCst);
    }

    async fn send_psh(server_side: &mut tokio::io::DuplexStream, sid: u32, byte: u8, len: usize) {
        let mut frame = frame_header(CMD_PSH, sid, len);
        frame.resize(frame.len() + len, byte);
        server_side.write_all(&frame).await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_fresh_dials_coalesce_into_one_session() {
        // Empty pool + concurrent burst: one connect+auth,
        // every caller still gets its own stream.
        let client = client();
        client.ack_wait_ms.store(50, Ordering::SeqCst);
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peers = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let client = client.clone();
            let attempts = attempts.clone();
            let peers = peers.clone();
            tasks.push(tokio::spawn(async move {
                client
                    .dial(&target(), move || async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                        peers.lock().unwrap().push(server_side);
                        Ok(Box::pin(client_side) as BoxStream)
                    })
                    .await
            }));
        }
        let mut streams = Vec::new();
        for task in tasks {
            streams.push(task.await.unwrap().unwrap());
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "concurrent fresh dials must share one establishment"
        );
        drop(streams);
    }

    #[tokio::test]
    async fn disable_reuse_dials_are_not_coalesced() {
        let client = Arc::new(AnyTlsClient::new(AnyTlsParams {
            password: "pw".into(),
            client_metadata: "test".into(),
            idle_check_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(30),
            min_idle_session: 0,
            disable_reuse: true,
        }));
        client.ack_wait_ms.store(10, Ordering::SeqCst);
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peers = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let client = client.clone();
            let attempts = attempts.clone();
            let peers = peers.clone();
            tasks.push(tokio::spawn(async move {
                client
                    .dial(&target(), move || async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                        peers.lock().unwrap().push(server_side);
                        Ok(Box::pin(client_side) as BoxStream)
                    })
                    .await
            }));
        }
        for task in tasks {
            drop(task.await.unwrap().unwrap());
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            4,
            "disable_reuse means every dial its own session"
        );
    }

    #[tokio::test]
    async fn establishment_failures_back_off_then_success_resets() {
        let client = client();
        client.ack_wait_ms.store(10, Ordering::SeqCst);
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peers = Arc::new(Mutex::new(Vec::new()));
        // Three consecutive establishment failures: immediate,
        // real error each time.
        for _ in 0..3 {
            let attempts = attempts.clone();
            let err = match client
                .dial(&target(), move || async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err::<BoxStream, _>(msg("connect refused x"))
                })
                .await
            {
                Ok(_) => panic!("failing connect must fail dial"),
                Err(e) => e,
            };
            assert!(err.to_string().contains("connect refused x"), "{err}");
        }
        // Fourth dial waits out the bounded cooldown, then
        // really dials and succeeds.
        let start = Instant::now();
        let attempts2 = attempts.clone();
        let peers2 = peers.clone();
        let stream = client
            .dial(&target(), move || async move {
                attempts2.fetch_add(1, Ordering::SeqCst);
                let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                peers2.lock().unwrap().push(server_side);
                Ok(Box::pin(client_side) as BoxStream)
            })
            .await
            .unwrap();
        assert!(
            start.elapsed() >= Duration::from_millis(200),
            "cooldown wait missing: {:?}",
            start.elapsed()
        );
        drop(stream);
        // Success reset the breaker: next dial is immediate.
        // (Clone peers into the closure: moving the last Arc
        // in would drop the peer side when the closure
        // returns, breaking the fresh session's writes.)
        let start = Instant::now();
        let peers3 = peers.clone();
        let stream = client
            .dial(&target(), move || async move {
                let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                peers3.lock().unwrap().push(server_side);
                Ok(Box::pin(client_side) as BoxStream)
            })
            .await
            .unwrap();
        assert!(start.elapsed() < Duration::from_millis(200));
        drop(stream);
    }

    #[tokio::test]
    async fn slow_stream_parked_does_not_block_session_and_overflow_closes_only_it() {
        // Old behavior: a 16-frame queue + blocking send in
        // read_loop meant stream 1 filling its queue stalled
        // demux for every other stream. Now stream 1 parks
        // under its quota while stream 2 flows, and pushing
        // stream 1 past its hard quota closes only stream 1
        // with an explicit read error (not silent EOF) plus
        // a FIN to the peer.
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(256 * 1024);
        let session = client.new_session(Box::pin(client_side));
        set_quotas(&session, 100_000, 180_000, 4 * 1024 * 1024, 60_000);
        let (mut slow, _ack) = session.open_stream(&target()).await.unwrap();
        let (mut fast, _ack) = session.open_stream(&target()).await.unwrap();
        // 20 frames: past the old 16-frame queue, parked
        // 163840 bytes for the unread slow stream.
        for _ in 0..20 {
            send_psh(&mut server_side, 1, 7, 8192).await;
        }
        send_psh(&mut server_side, 2, b'h', 5).await;
        let mut buf = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(2), fast.read_exact(&mut buf))
            .await
            .expect("fast stream must not wait behind slow stream")
            .unwrap();
        assert_eq!(&buf, b"hhhhh");
        assert!(!session.is_closed());
        // Push the slow stream past its hard quota.
        send_psh(&mut server_side, 1, 7, 8192).await;
        send_psh(&mut server_side, 1, 7, 8192).await;
        // Wait for demux to process the overflow before
        // reading: a read racing it would legitimately
        // return parked bytes first.
        wait_until(|| !session.streams.lock().unwrap().contains_key(&1)).await;
        let mut one = [0u8; 1];
        let err = tokio::time::timeout(Duration::from_secs(2), slow.read_exact(&mut one))
            .await
            .expect("overflow close must wake the reader")
            .expect_err("overflow must be an explicit error, not EOF");
        assert!(err.to_string().contains("overflow"), "err: {err}");
        // Peer is FINed for the closed stream (skipping the
        // settings/SYN/PSH/waste frames already buffered).
        let fin_seen = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let mut header = [0u8; FRAME_OVERHEAD];
                server_side.read_exact(&mut header).await.unwrap();
                let len = u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize;
                let mut payload = vec![0u8; len];
                server_side.read_exact(&mut payload).await.unwrap();
                if header[0] == CMD_FIN && u32::from_be_bytes(header[1..5].try_into().unwrap()) == 1
                {
                    return true;
                }
            }
        })
        .await
        .unwrap();
        assert!(fin_seen);
        // Session and fast stream survive; parked accounting
        // returns to zero (slow discarded, fast consumed).
        send_psh(&mut server_side, 2, b'w', 5).await;
        fast.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"wwwww");
        assert!(!session.is_closed());
        wait_until(|| session.recv_queued_bytes.load(Ordering::SeqCst) == 0).await;
        session.close();
    }

    #[tokio::test]
    async fn stall_grace_closes_stalled_stream_only() {
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(256 * 1024);
        let session = client.new_session(Box::pin(client_side));
        set_quotas(&session, 50_000, 1024 * 1024, 4 * 1024 * 1024, 200);
        let (mut slow, _ack) = session.open_stream(&target()).await.unwrap();
        let (mut fast, _ack) = session.open_stream(&target()).await.unwrap();
        // Parked over the soft quota, consumer never reads:
        // after the grace the stream is closed explicitly.
        send_psh(&mut server_side, 1, 7, 60_000).await;
        send_psh(&mut server_side, 2, b'h', 2).await;
        let mut buf = [0u8; 2];
        fast.read_exact(&mut buf).await.unwrap();
        wait_until(|| !session.streams.lock().unwrap().contains_key(&1)).await;
        let mut one = [0u8; 1];
        let err = slow
            .read_exact(&mut one)
            .await
            .expect_err("stalled stream must error, not EOF");
        assert!(err.to_string().contains("stalled"), "err: {err}");
        send_psh(&mut server_side, 2, b'w', 2).await;
        fast.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ww");
        assert!(!session.is_closed());
        session.close();
    }

    #[tokio::test]
    async fn progressing_consumer_survives_grace_and_data_intact() {
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(256 * 1024);
        let session = client.new_session(Box::pin(client_side));
        set_quotas(&session, 50_000, 1024 * 1024, 4 * 1024 * 1024, 300);
        let (mut app, _ack) = session.open_stream(&target()).await.unwrap();
        send_psh(&mut server_side, 1, 1, 60_000).await;
        send_psh(&mut server_side, 1, 2, 60_000).await;
        // Read steadily but slowly, staying over the soft
        // quota across several grace periods: progress must
        // keep the stream alive and bytes must stay intact.
        let mut received = Vec::new();
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let mut chunk = vec![0u8; 10_000];
            app.read_exact(&mut chunk).await.unwrap();
            received.extend_from_slice(&chunk);
        }
        assert!(session.streams.lock().unwrap().contains_key(&1));
        let mut rest = vec![0u8; 70_000];
        tokio::time::timeout(Duration::from_secs(2), app.read_exact(&mut rest))
            .await
            .unwrap()
            .unwrap();
        received.extend_from_slice(&rest);
        assert_eq!(received.len(), 120_000);
        assert!(received[..60_000].iter().all(|b| *b == 1));
        assert!(received[60_000..].iter().all(|b| *b == 2));
        wait_until(|| session.recv_queued_bytes.load(Ordering::SeqCst) == 0).await;
        session.close();
    }

    #[tokio::test]
    async fn session_cap_closes_largest_hog_not_fast_stream() {
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(256 * 1024);
        let session = client.new_session(Box::pin(client_side));
        set_quotas(&session, 50_000, 1024 * 1024, 200_000, 60_000);
        let (mut hog, _ack) = session.open_stream(&target()).await.unwrap();
        let (mut fast, _ack) = session.open_stream(&target()).await.unwrap();
        for _ in 0..3 {
            send_psh(&mut server_side, 1, 7, 60_000).await;
        }
        // This frame would take the session to 240k > 200k
        // cap: the hog (180k parked) is closed, the fast
        // stream's frame is admitted intact.
        send_psh(&mut server_side, 2, 9, 60_000).await;
        let mut buf = vec![0u8; 60_000];
        tokio::time::timeout(Duration::from_secs(2), fast.read_exact(&mut buf))
            .await
            .expect("fast stream frame must be admitted")
            .unwrap();
        assert!(buf.iter().all(|b| *b == 9));
        let mut one = [0u8; 1];
        let err = hog
            .read_exact(&mut one)
            .await
            .expect_err("hog must error explicitly");
        assert!(err.to_string().contains("overflow"), "err: {err}");
        assert!(!session.is_closed());
        wait_until(|| session.recv_queued_bytes.load(Ordering::SeqCst) == 0).await;
        session.close();
    }

    #[tokio::test]
    async fn parked_data_and_fin_delivered_in_order_to_slow_consumer() {
        // 20 parked frames + FIN while the consumer has not
        // read anything: every byte arrives in order, then
        // EOF. (Old queue held 16 frames and the FIN EOF
        // try_send was lost on a full queue.)
        let client = client();
        let (client_side, mut server_side) = tokio::io::duplex(256 * 1024);
        let session = client.new_session(Box::pin(client_side));
        let (mut app, _ack) = session.open_stream(&target()).await.unwrap();
        for i in 0..20u8 {
            send_psh(&mut server_side, 1, i, 4096).await;
        }
        server_side
            .write_all(&frame_header(CMD_FIN, 1, 0))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut received = vec![0u8; 20 * 4096];
        tokio::time::timeout(Duration::from_secs(2), app.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        for i in 0..20usize {
            assert!(
                received[i * 4096..(i + 1) * 4096]
                    .iter()
                    .all(|b| *b == i as u8),
                "segment {i} out of order"
            );
        }
        let mut one = [0u8; 1];
        let n = app.read(&mut one).await.unwrap();
        assert_eq!(n, 0, "EOF after parked prefix");
        session.close();
    }
}
