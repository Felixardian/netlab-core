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

/// yamux send window (hashicorp/yamux DefaultConfig
/// MaxStreamWindowSize 256KiB): writers block until the peer
/// grants window via type-1 frames.
#[derive(Clone)]
struct SendWindow {
    inner: Arc<(Mutex<i64>, tokio::sync::Notify)>,
}

impl SendWindow {
    fn new() -> Self {
        // yamux: both sides assume initial 256KiB; SYN/ACK
        // window updates carry only delta beyond it.
        Self {
            inner: Arc::new((Mutex::new(256 * 1024), tokio::sync::Notify::new())),
        }
    }
    fn grant(&self, n: i64) {
        *self.inner.0.lock().unwrap() += n;
        self.inner.1.notify_waiters();
    }
    async fn take(&self, want: usize) -> usize {
        loop {
            {
                let mut guard = self.inner.0.lock().unwrap();
                if *guard > 0 {
                    let take = want.min(*guard as usize);
                    *guard -= take as i64;
                    return take;
                }
            }
            self.inner.1.notified().await;
        }
    }
}

type FrameStreams = HashMap<u32, (mpsc::UnboundedSender<Option<Vec<u8>>>, SendWindow)>;

struct FrameSession {
    protocol: u8,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    streams: Mutex<FrameStreams>,
    next_id: AtomicU32,
    closed: AtomicBool,
    active: AtomicUsize,
}

impl FrameSession {
    fn new(stream: BoxStream, protocol: u8) -> Arc<Self> {
        let (mut rd, wr) = tokio::io::split(stream);
        let session = Arc::new(Self {
            protocol,
            writer: tokio::sync::Mutex::new(wr),
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            active: AtomicUsize::new(0),
        });
        let reader_session = session.clone();
        runtime::spawn_scoped(async move {
            loop {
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
                        let sender = reader_session
                            .streams
                            .lock()
                            .unwrap()
                            .get(&stream_id)
                            .map(|(tx, _)| tx.clone());
                        if let Some(sender) = sender {
                            let payload_len = payload.len();
                            let _ = sender.send(Some(payload));
                            if protocol == PROTO_YAMUX {
                                // Window update for consumed bytes.
                                let _ = reader_session
                                    .write_yamux(1, 0, stream_id, payload_len as u32)
                                    .await;
                            }
                            if is_fin {
                                let _ = sender.send(None);
                                reader_session.streams.lock().unwrap().remove(&stream_id);
                            }
                        }
                    }
                    FrameKind::Fin => {
                        let sender = reader_session
                            .streams
                            .lock()
                            .unwrap()
                            .remove(&stream_id)
                            .map(|(tx, _)| tx);
                        if let Some(sender) = sender {
                            let _ = sender.send(None);
                        }
                    }
                    FrameKind::WindowUpdate(length) => {
                        if let Some((_, window)) =
                            reader_session.streams.lock().unwrap().get(&stream_id)
                        {
                            window.grant(length as i64);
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
            let senders: Vec<_> = reader_session
                .streams
                .lock()
                .unwrap()
                .drain()
                .map(|(_, s)| s)
                .collect();
            for (sender, _) in senders {
                let _ = sender.send(None);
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
        let (tx, mut rx) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
        let window = SendWindow::new();
        self.streams
            .lock()
            .unwrap()
            .insert(stream_id, (tx, window.clone()));
        self.active.fetch_add(1, Ordering::Relaxed);
        // SYN
        if self.protocol == PROTO_SMUX {
            let mut header = vec![1u8, 0]; // version 1, cmdSYN
            header.extend_from_slice(&0u16.to_le_bytes());
            header.extend_from_slice(&stream_id.to_le_bytes());
            self.write_raw(&header).await?;
        } else {
            self.write_yamux(1, 1, stream_id, 0).await?;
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
                        let mut offset = 0;
                        let mut failed = false;
                        while offset < n {
                            let mut take = (n - offset).min(16 * 1024);
                            if session.protocol == PROTO_YAMUX {
                                take = window.take(take).await;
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
        runtime::spawn_scoped(async move {
            while let Some(item) = rx.recv().await {
                match item {
                    Some(data) => {
                        if app_wr.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            let _ = app_wr.shutdown().await;
        });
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
                        let _ = recv.flow_control().release_capacity(data.len());
                        if app_wr.write_all(&data).await.is_err() {
                            break;
                        }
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
}

impl MuxClient {
    pub fn new(options: MultiplexOptions) -> Self {
        Self {
            options,
            sessions: tokio::sync::Mutex::new(Vec::new()),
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
        for _attempt in 0..2 {
            let session = {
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
                if need_new {
                    drop(sessions);
                    let mut underlying = dial_underlying().await?;
                    let underlying_fd = common::box_stream_raw_fd(&underlying);
                    underlying
                        .write_all(&encode_request(protocol, self.options.padding))
                        .await?;
                    let underlying = if self.options.padding {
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
                    if self.options.brutal_enabled {
                        brutal_exchange(&session, &self.options, underlying_fd)
                            .await
                            .map_err(|e| msg(format!("brutal exchange: {e}")))?;
                    }
                    self.sessions.lock().await.push(session.clone());
                    session
                } else {
                    reusable.unwrap()
                }
            };
            match session.open().await {
                Ok(stream) => return Ok(stream),
                Err(_) => continue,
            }
        }
        Err(msg("multiplex: failed to open stream"))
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
    let writer = Arc::new(tokio::sync::Mutex::new(wr));
    let mut streams: FrameStreams = HashMap::new();
    let mut acked: std::collections::HashSet<u32> = std::collections::HashSet::new();
    loop {
        let frame = if protocol == PROTO_SMUX {
            read_smux_frame(&mut rd).await
        } else {
            read_yamux_frame(&mut rd).await
        };
        let Ok((kind, stream_id, payload)) = frame else {
            break;
        };
        // smux cmdSYN / yamux SYN flag surface as Other with the
        // stream id; data/fin for unknown ids are dropped.
        match kind {
            FrameKind::Data | FrameKind::DataFin => {
                let is_fin = matches!(kind, FrameKind::DataFin);
                // yamux clients may piggyback data on the SYN
                // frame: unknown id here is a new stream.
                if !streams.contains_key(&stream_id) && stream_id != 0 {
                    let sender = spawn_mux_server_stream(
                        protocol,
                        stream_id,
                        &writer,
                        &handler,
                        &mut streams,
                    );
                    let _ = sender.send(Some(payload.clone()));
                } else if let Some((sender, _)) = streams.get(&stream_id) {
                    let _ = sender.send(Some(payload.clone()));
                }
                if protocol == PROTO_YAMUX && stream_id != 0 {
                    // Window update; first one carries ACK (flag 2)
                    // like hashicorp/yamux stream establishment.
                    let (ack, grant) = if acked.insert(stream_id) {
                        (2u16, payload.len() as u32)
                    } else {
                        (0, payload.len() as u32)
                    };
                    let mut header = vec![0u8, 1];
                    header.extend_from_slice(&ack.to_be_bytes());
                    header.extend_from_slice(&stream_id.to_be_bytes());
                    header.extend_from_slice(&grant.to_be_bytes());
                    let mut guard = writer.lock().await;
                    let _ = guard.write_all(&header).await;
                }
                if is_fin {
                    if let Some((sender, _)) = streams.remove(&stream_id) {
                        let _ = sender.send(None);
                    }
                }
            }
            FrameKind::Fin => {
                if let Some((sender, _)) = streams.remove(&stream_id) {
                    let _ = sender.send(None);
                }
            }
            FrameKind::WindowUpdate(length) => {
                // yamux SYN is a window-update frame: unknown id
                // creates the stream and ACKs with initial window.
                if !streams.contains_key(&stream_id) && stream_id != 0 {
                    spawn_mux_server_stream(protocol, stream_id, &writer, &handler, &mut streams);
                    if let Some((_, window)) = streams.get(&stream_id) {
                        window.grant(length as i64);
                    }
                    if acked.insert(stream_id) {
                        let mut header = vec![0u8, 1];
                        header.extend_from_slice(&2u16.to_be_bytes());
                        header.extend_from_slice(&stream_id.to_be_bytes());
                        header.extend_from_slice(&0u32.to_be_bytes());
                        let mut guard = writer.lock().await;
                        let _ = guard.write_all(&header).await;
                    }
                } else if let Some((_, window)) = streams.get(&stream_id) {
                    window.grant(length as i64);
                }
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
                if streams.contains_key(&stream_id) || stream_id == 0 {
                    continue;
                }
                spawn_mux_server_stream(protocol, stream_id, &writer, &handler, &mut streams);
                if protocol == PROTO_YAMUX && acked.insert(stream_id) {
                    let mut header = vec![0u8, 1];
                    header.extend_from_slice(&2u16.to_be_bytes());
                    header.extend_from_slice(&stream_id.to_be_bytes());
                    header.extend_from_slice(&0u32.to_be_bytes());
                    let mut guard = writer.lock().await;
                    let _ = guard.write_all(&header).await;
                }
            }
        }
    }
    Ok(())
}

fn spawn_mux_server_stream(
    protocol: u8,
    stream_id: u32,
    writer: &Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
    handler: &MuxHandler,
    streams: &mut FrameStreams,
) -> mpsc::UnboundedSender<Option<Vec<u8>>> {
    let writer = writer.clone();
    let handler = handler.clone();
    let (tx, mut rx) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
    let window = SendWindow::new();
    streams.insert(stream_id, (tx, window.clone()));
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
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
            frame.extend_from_slice(&stream_id.to_be_bytes());
            frame.extend_from_slice(&0u32.to_be_bytes());
            frame
        };
        let mut guard = write_writer.lock().await;
        let _ = guard.write_all(&fin).await;
    });
    runtime::spawn_scoped(async move {
        while let Some(item) = rx.recv().await {
            match item {
                Some(data) => {
                    if app_wr.write_all(&data).await.is_err() {
                        break;
                    }
                }
                None => break,
            }
        }
        let _ = app_wr.shutdown().await;
    });
    let handler = handler.clone();
    runtime::spawn_scoped(dispatch_mux_stream(Box::pin(app), handler));
    streams.get(&stream_id).unwrap().0.clone()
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
                let _ = recv.flow_control().release_capacity(data.len());
                if app_wr.write_all(&data).await.is_err() {
                    break;
                }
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
}
