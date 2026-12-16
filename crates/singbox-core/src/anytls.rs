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
//! instead of a background timer; stream-open watchdog (3s, from
//! second stream) not implemented; UDP/UoT not implemented (no UDP
//! data plane in this core yet).

use crate::protocol::socksaddr;
use crate::{msg, BoxStream, CoreError, Target};
use sha2::Digest;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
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
#[allow(dead_code)]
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
        let deadline = Instant::now() - self.params.idle_timeout;
        while idle.len() as i64 > self.params.min_idle_session {
            match idle.last() {
                Some((since, session)) if *since < deadline && !session.has_streams() => {
                    let (_, expired) = idle.pop().unwrap();
                    expired.close();
                }
                _ => break,
            }
        }
        while let Some((_, session)) = idle.pop() {
            if !session.is_closed() {
                return Some(session);
            }
        }
        None
    }

    fn release(&self, session: Arc<Session>) {
        if session.is_closed() {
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
            writer: AsyncMutex::new(wr),
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            pending: Mutex::new(Some(pending)),
            packet_count: Mutex::new(0),
            send_padding: AtomicBool::new(true),
            padding: self.padding.clone(),
            client: self.clone(),
        });
        let reader_session = session.clone();
        tokio::spawn(async move {
            let _ = reader_session.read_loop(rd).await;
            reader_session.close();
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

pub struct Session {
    writer: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
    streams: Mutex<HashMap<u32, mpsc::UnboundedSender<Option<Vec<u8>>>>>,
    next_id: AtomicU32,
    closed: AtomicBool,
    pending: Mutex<Option<Vec<u8>>>,
    packet_count: Mutex<u32>,
    send_padding: AtomicBool,
    padding: Arc<Mutex<PaddingFactory>>,
    client: Arc<AnyTlsClient>,
}

impl Session {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    fn has_streams(&self) -> bool {
        !self.streams.lock().unwrap().is_empty()
    }
    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let streams: Vec<_> = self.streams.lock().unwrap().drain().collect();
        for (_, tx) in streams {
            let _ = tx.send(None);
        }
        // Writer shutdown wakes the reader via peer close in practice;
        // dropping is handled when tasks end.
        // Best-effort: writer task ends when the peer closes; the
        // reader loop error path also lands here.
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
        let pending = self.pending.lock().unwrap().take();
        let combined = match pending {
            Some(mut p) => {
                p.extend_from_slice(&data);
                p
            }
            None => data,
        };
        let result = self.write_packet_locked(&mut writer, &combined).await;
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
        self.streams.lock().unwrap().insert(stream_id, tx);
        // stream.go writeRequestLocked: SYN + PSH(socksaddr).
        let addr = socksaddr(&target.host, target.port);
        let mut request = frame_header(CMD_SYN, stream_id, 0);
        request.extend_from_slice(&frame_header(CMD_PSH, stream_id, addr.len()));
        request.extend_from_slice(&addr);
        if let Err(e) = self.write_locked_data(request).await {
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
            let cmd = header[0];
            let stream_id = u32::from_be_bytes(header[1..5].try_into().unwrap());
            let length = u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; length];
            if length > 0 {
                rd.read_exact(&mut payload).await?;
            }
            match cmd {
                CMD_PSH => {
                    if length == 0 {
                        continue;
                    }
                    let tx = self.streams.lock().unwrap().get(&stream_id).cloned();
                    if let Some(tx) = tx {
                        let _ = tx.send(Some(payload));
                    }
                }
                CMD_FIN => {
                    if let Some(tx) = self.streams.lock().unwrap().remove(&stream_id) {
                        let _ = tx.send(None);
                    }
                    self.client.release(self.clone());
                }
                CMD_SYNACK => {
                    if length > 0 {
                        if let Some(tx) = self.streams.lock().unwrap().remove(&stream_id) {
                            let _ = tx.send(None);
                        }
                    }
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
                _ => {} // waste/settings/server-settings/unknown: discard
            }
        }
    }
}
