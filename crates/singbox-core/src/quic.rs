//! QUIC client foundation + Hysteria2 / TUIC outbounds (TCP streams).
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `option/hysteria2.go` Hysteria2OutboundOptions, `option/tuic.go`
//!   TUICOutboundOptions, `option/http.go` QUICOptions (flattened).
//! - `protocol/hysteria2/outbound.go`, `protocol/tuic/outbound.go`:
//!   TLS required, obfs password required, uuid validation,
//!   udp_over_stream/udp_relay_mode conflict, MbpsToBps conversion.
//! - sagernet/sing-quic `hysteria2/client.go` (HTTP/3 auth POST
//!   https://hysteria/auth, Hysteria-Auth/CC-RX/Padding headers,
//!   status 233, ALPN h3 default, 8MB/20MB windows, 30s idle, 10s
//!   keep-alive, DialEarly), `hysteria2/internal/protocol/http.go`,
//!   `proxy.go` (0x401 TCP request frame, TCP response),
//!   `padding.go`, `hysteria2/salamander.go` (8-byte salt,
//!   blake2b-256(password||salt) XOR keystream).
//! - sagernet/sing-quic `tuic/client.go` (auth uni stream
//!   [5,0,uuid,exporter(uuid,password)], heartbeat datagram [5,4]
//!   every 10s default, congestion cubic default), `tuic/protocol.go`,
//!   `tuic/address.go` (family 0=fqdn,1=ipv4,2=ipv6 + port BE).
//! - sagernet/sing-quic `quic.go` ApplyQUICOptions.
//!
//! Crate choices (generic ecosystem, no Concord/mihomo code): quinn
//! (QUIC + rustls), h3/h3-quinn (HTTP/3 auth only), blake2
//! (salamander). Brutal/BBR-profile congestion from sing-quic is not
//! ported: up/down Mbps are sent in auth but not enforced as a
//! fixed-rate sender (cubic, or quinn BBR when official would fall
//! back to BBR / tuic congestion_control=bbr). Chrome parrot TLS
//! fingerprinting is not ported. Detour (QUIC through another
//! outbound) errors at config time. Request headers are written
//! eagerly at dial time (official writes lazily on first Write).
//!
//! UDP relay (sing-quic `hysteria2/packet.go` +
//! `hysteria2/client_packet.go`, `tuic/packet.go` +
//! `tuic/client_packet.go`, `tuic/address.go`): hy2 datagram =
//! sessionID u32 + packetID u16 + fragmentID/total u8 +
//! varint-length destination string + data, max UDP size 4096,
//! initial MTU 1197 with fragmentation/defragmentation; server
//! must report Hysteria-UDP: true in the auth response
//! (`hysteria2/internal/protocol/http.go`) or ListenPacket errors
//! "UDP disabled by server". TUIC packet = [5, CommandPacket=2] +
//! sessionID/packetID u16 + fragmentTotal/ID u8 + data length u16
//! + address (family 0=fqdn,1=ipv4,2=ipv6,0xff=empty for
//!   fragments > 0) + data; native mode uses QUIC datagrams,
//!   udp_relay_mode=quic uses one uni stream per packet, close
//!   sends CommandDissociate; heartbeat datagrams [5,4] are
//!   ignored on receipt. TUIC udp_over_stream (UoT over a TCP
//!   stream, protocol/tuic/outbound.go) is not ported and errors
//!   explicitly at UDP listen time.

use crate::udp::UdpAddr;
use crate::{msg, BoxStream, CoreError, Engine, Target};
use blake2::{Blake2b, Digest};
use singbox_config::{DomainResolver, QuicOptions, TlsOptions};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

const MBPS_TO_BPS: u64 = 125_000; // sing-quic hysteria/protocol.go

/// Per-outbound cached QUIC connection (official clients keep one
/// connection and multiplex streams over it).
pub struct QuicCache {
    established: tokio::sync::Mutex<Option<Established>>,
    tls_config: std::sync::Mutex<Option<Arc<rustls::ClientConfig>>>,
    /// UDP sessions by session id (hy2 u32 / tuic u16 widened).
    udp_sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<QuicUdpMessage>>>>,
    next_udp_session: AtomicU32,
    /// Hysteria-UDP auth response header (hy2 only).
    hy2_udp_enabled: Mutex<bool>,
}

struct Established {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    // Dropping the last h3 SendRequest closes the connection.
    _h3_send: Option<h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>>,
}

impl QuicCache {
    pub fn new() -> Self {
        Self {
            established: tokio::sync::Mutex::new(None),
            tls_config: std::sync::Mutex::new(None),
            udp_sessions: Arc::new(Mutex::new(HashMap::new())),
            next_udp_session: AtomicU32::new(0),
            hy2_udp_enabled: Mutex::new(false),
        }
    }
}

impl Default for QuicCache {
    fn default() -> Self {
        Self::new()
    }
}

struct DialParams<'a> {
    server: &'a str,
    server_port: u16,
    domain_resolver: Option<&'a DomainResolver>,
    tls: &'a TlsOptions,
    quic: &'a QuicOptions,
    salamander_password: Option<&'a str>,
    bbr: bool,
    hy2_defaults: bool,
    early_data: bool,
}

fn transport_config(p: &DialParams) -> Result<quinn::TransportConfig, CoreError> {
    let mut t = quinn::TransportConfig::default();
    // sing-quic hysteria2/client.go NewClient defaults.
    if p.hy2_defaults {
        t.stream_receive_window(quinn::VarInt::from_u64(8_388_608).unwrap());
        t.receive_window(quinn::VarInt::from_u64(20_971_520).unwrap());
        t.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(30)).unwrap(),
        ));
        t.keep_alive_interval(Some(Duration::from_secs(10)));
    }
    // sing-quic quic.go ApplyQUICOptions.
    if let Some(w) = p.quic.stream_receive_window.filter(|w| *w > 0) {
        t.stream_receive_window(
            quinn::VarInt::from_u64(w).map_err(|_| msg("stream_receive_window too large"))?,
        );
    }
    if let Some(w) = p.quic.connection_receive_window.filter(|w| *w > 0) {
        t.receive_window(
            quinn::VarInt::from_u64(w).map_err(|_| msg("connection_receive_window too large"))?,
        );
    }
    if p.quic.max_concurrent_streams > 0 {
        t.max_concurrent_bidi_streams(
            quinn::VarInt::from_u64(p.quic.max_concurrent_streams as u64)
                .map_err(|_| msg("max_concurrent_streams too large"))?,
        );
    }
    if let Some(d) = p
        .quic
        .keep_alive_period
        .as_deref()
        .and_then(singbox_config::parse_duration)
        .filter(|d| !d.is_zero())
    {
        t.keep_alive_interval(Some(d));
    }
    if let Some(d) = p
        .quic
        .idle_timeout
        .as_deref()
        .and_then(singbox_config::parse_duration)
        .filter(|d| !d.is_zero())
    {
        t.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(d).map_err(|_| msg("idle_timeout too large"))?,
        ));
    }
    if p.quic.initial_packet_size > 0 {
        let mtu = u16::try_from(p.quic.initial_packet_size)
            .ok()
            .filter(|m| *m >= 1200)
            .ok_or_else(|| msg("initial_packet_size must be at least 1200"))?;
        t.initial_mtu(mtu);
    }
    if p.quic.disable_path_mtu_discovery {
        t.mtu_discovery_config(None);
    }
    // Datagrams: tuic heartbeat / future UDP relay (official
    // EnableDatagrams).
    t.datagram_receive_buffer_size(Some(65_536));
    t.datagram_send_buffer_size(65_536);
    t.max_concurrent_uni_streams(quinn::VarInt::from_u64(100).unwrap());
    if p.bbr {
        t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    }
    Ok(t)
}

fn tls_config(cache: &QuicCache, p: &DialParams) -> Result<Arc<rustls::ClientConfig>, CoreError> {
    if let Some(config) = cache.tls_config.lock().unwrap().clone() {
        return Ok(config);
    }
    // QUIC requires TLS 1.3.
    let mut config = crate::protocol::tls_client_config(p.tls, &[&rustls::version::TLS13])?;
    if config.alpn_protocols.is_empty() && p.hy2_defaults {
        // sing-quic hysteria2/client.go: default ALPN h3.
        config.alpn_protocols = vec![b"h3".to_vec()];
    }
    config.enable_early_data = p.early_data;
    let config = Arc::new(config);
    *cache.tls_config.lock().unwrap() = Some(config.clone());
    Ok(config)
}

async fn connect(
    engine: &Arc<Engine>,
    cache: &Arc<QuicCache>,
    p: &DialParams<'_>,
    inbound: &str,
) -> Result<(quinn::Endpoint, quinn::Connection), CoreError> {
    let resolver = p
        .domain_resolver
        .or(engine.options.route.default_domain_resolver.as_ref());
    let ips = engine
        .resolve_domain(
            p.server,
            resolver.map(|r| r.server.as_str()),
            resolver.and_then(|r| r.strategy.as_deref()),
            inbound,
            true,
        )
        .await?;
    let server_name = if p.tls.disable_sni {
        if !p.tls.insecure {
            return Err(msg("tls disable_sni without insecure is unimplemented"));
        }
        "127.0.0.1".to_string()
    } else {
        p.tls
            .server_name
            .clone()
            .unwrap_or_else(|| p.server.to_string())
    };
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config(cache, p)?)
        .map_err(|e| msg(format!("quic tls config: {e}")))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    client_config.transport_config(Arc::new(transport_config(p)?));
    let mut last_err = msg("quic: server did not resolve");
    for ip in ips {
        let remote = SocketAddr::new(ip, p.server_port);
        let local: SocketAddr = if ip.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let endpoint = match make_endpoint(local, p.salamander_password).await {
            Ok(e) => e,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let connecting = match endpoint.connect_with(client_config.clone(), remote, &server_name) {
            Ok(c) => c,
            Err(e) => {
                last_err = msg(format!("quic connect: {e}"));
                continue;
            }
        };
        // Official hy2 uses DialEarly; tuic only with
        // zero_rtt_handshake. into_0rtt falls back when no session
        // ticket is available yet.
        let conn = if p.early_data {
            match connecting.into_0rtt() {
                Ok((conn, _accepted)) => Ok(conn),
                Err(connecting) => connecting.await.map_err(|e| msg(format!("quic: {e}"))),
            }
        } else {
            connecting.await.map_err(|e| msg(format!("quic: {e}")))
        };
        match conn {
            Ok(conn) => return Ok((endpoint, conn)),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn make_endpoint(
    local: SocketAddr,
    salamander_password: Option<&str>,
) -> Result<quinn::Endpoint, CoreError> {
    let runtime = quinn::default_runtime().ok_or_else(|| msg("quic: no async runtime"))?;
    match salamander_password {
        None => {
            let socket = std::net::UdpSocket::bind(local)?;
            Ok(quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                socket,
                runtime,
            )?)
        }
        Some(password) => {
            let socket = tokio::net::UdpSocket::bind(local).await?;
            let socket: Arc<dyn quinn::AsyncUdpSocket> = Arc::new(SalamanderSocket {
                socket: Arc::new(socket),
                password: password.as_bytes().to_vec(),
            });
            Ok(quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                socket,
                runtime,
            )?)
        }
    }
}

// Salamander obfs (sing-quic hysteria2/salamander.go): each datagram
// is salt(8) || (payload XOR blake2b-256(password||salt) keystream).
#[derive(Debug)]
struct SalamanderSocket {
    socket: Arc<tokio::net::UdpSocket>,
    password: Vec<u8>,
}

fn salamander_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2b::<blake2::digest::consts::U32>::new();
    hasher.update(password);
    hasher.update(salt);
    hasher.finalize().into()
}

fn salamander_xor(data: &mut [u8], key: &[u8; 32]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % 32];
    }
}

pub fn salamander_encode(password: &[u8], salt: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    let key = salamander_key(password, salt);
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(payload);
    salamander_xor(&mut out[8..], &key);
    out
}

pub fn salamander_decode(password: &[u8], datagram: &mut [u8]) -> Option<usize> {
    if datagram.len() <= 8 {
        return None;
    }
    let key = salamander_key(password, &datagram[..8]);
    datagram.copy_within(8.., 0);
    let len = datagram.len() - 8;
    salamander_xor(&mut datagram[..len], &key);
    Some(len)
}

#[derive(Debug)]
struct SalamanderPoller {
    socket: Arc<tokio::net::UdpSocket>,
}

impl quinn::UdpPoller for SalamanderPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }
}

impl quinn::AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(SalamanderPoller {
            socket: self.socket.clone(),
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let mut salt = [0u8; 8];
        getrandom::fill(&mut salt).map_err(|e| std::io::Error::other(e.to_string()))?;
        let datagram = salamander_encode(&self.password, &salt, transmit.contents);
        match self.socket.try_send_to(&datagram, transmit.destination) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            let mut read_buf = ReadBuf::new(&mut bufs[0]);
            match self.socket.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(addr)) => {
                    let n = read_buf.filled().len();
                    match salamander_decode(&self.password, &mut bufs[0][..n]) {
                        Some(len) => {
                            meta[0] = quinn::udp::RecvMeta {
                                addr,
                                len,
                                stride: len,
                                ecn: None,
                                dst_ip: None,
                            };
                            return Poll::Ready(Ok(1));
                        }
                        // Official returns a 0-length packet; quinn
                        // would drop it, so just receive again.
                        None => continue,
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

// QUIC varint (RFC 9000 §16), as quicvarint in sing-quic protocol.
pub fn varint_encode(value: u64, out: &mut Vec<u8>) {
    if value <= 63 {
        out.push(value as u8);
    } else if value <= 16383 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value <= 1_073_741_823 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// Returns (value, bytes consumed) or None if incomplete.
pub fn varint_decode(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = (first & 0x3f) as u64;
    for &byte in &buf[1..len] {
        value = (value << 8) | byte as u64;
    }
    Some((value, len))
}

fn padding_string(min: usize, max: usize) -> String {
    // sing-quic hysteria2/internal/protocol/padding.go.
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rand = vec![0u8; max];
    let _ = getrandom::fill(&mut rand);
    let n = min + (rand[0] as usize % (max - min));
    rand[..n]
        .iter()
        .map(|b| CHARS[*b as usize % CHARS.len()] as char)
        .collect()
}

/// QUIC bidi stream as AsyncRead+AsyncWrite. For hy2, the TCP
/// response header is consumed lazily on first read (official
/// clientConn.Read), buffering until it is complete.
pub struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    hy2_response: Option<Vec<u8>>,
}

impl QuicStream {
    fn new(send: quinn::SendStream, recv: quinn::RecvStream, hy2_response: bool) -> Self {
        Self {
            send,
            recv,
            hy2_response: hy2_response.then(Vec::new),
        }
    }
}

/// Parse hy2 TCP response from `buf`: Ok(Some(consumed)) when
/// complete, Ok(None) when more bytes are needed.
fn parse_hy2_response(buf: &[u8]) -> Result<Option<usize>, String> {
    if buf.is_empty() {
        return Ok(None);
    }
    let ok = buf[0] == 0;
    let Some((msg_len, n)) = varint_decode(&buf[1..]) else {
        return Ok(None);
    };
    if msg_len > 2048 {
        return Err("invalid message length".into());
    }
    let msg_start = 1 + n;
    let msg_end = msg_start + msg_len as usize;
    if buf.len() < msg_end {
        return Ok(None);
    }
    let message = String::from_utf8_lossy(&buf[msg_start..msg_end]).into_owned();
    let Some((pad_len, n)) = varint_decode(&buf[msg_end..]) else {
        return Ok(None);
    };
    if pad_len > 4096 {
        return Err("invalid padding length".into());
    }
    let total = msg_end + n + pad_len as usize;
    if buf.len() < total {
        return Ok(None);
    }
    if !ok {
        return Err(format!("remote error: {message}"));
    }
    Ok(Some(total))
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(mut pending) = self.hy2_response.take() {
            // Drain buffered post-header bytes first.
            match parse_hy2_response(&pending) {
                Ok(Some(consumed)) => {
                    let rest: Vec<u8> = pending.drain(consumed..).collect();
                    if !rest.is_empty() {
                        let n = rest.len().min(buf.remaining());
                        buf.put_slice(&rest[..n]);
                        if n < rest.len() {
                            // Keep the remainder behind a valid empty
                            // response prefix so it drains next read.
                            let mut again = vec![0u8, 0, 0];
                            again.extend_from_slice(&rest[n..]);
                            self.hy2_response = Some(again);
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
                Ok(None) => {
                    let mut chunk = [0u8; 4096];
                    let mut read_buf = ReadBuf::new(&mut chunk);
                    match self.recv.poll_read_buf(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let filled = read_buf.filled();
                            if filled.is_empty() {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "hysteria2: stream closed before TCP response",
                                )));
                            }
                            pending.extend_from_slice(filled);
                            self.hy2_response = Some(pending);
                            return self.poll_read(cx, buf);
                        }
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                        }
                        Poll::Pending => {
                            self.hy2_response = Some(pending);
                            return Poll::Pending;
                        }
                    }
                }
                Err(message) => {
                    return Poll::Ready(Err(std::io::Error::other(message)));
                }
            }
        }
        match self.recv.poll_read_buf(cx, buf) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let _ = self.send.finish();
        Poll::Ready(Ok(()))
    }
}

pub struct Hysteria2Params<'a> {
    pub server: &'a str,
    pub server_port: u16,
    pub up_mbps: i64,
    pub down_mbps: i64,
    pub obfs_password: Option<&'a str>,
    pub password: &'a str,
    pub tls: &'a TlsOptions,
    pub quic: &'a QuicOptions,
    pub domain_resolver: Option<&'a DomainResolver>,
}

async fn hysteria2_conn(
    engine: &Arc<Engine>,
    cache: &Arc<QuicCache>,
    params: &Hysteria2Params<'_>,
    inbound: &str,
) -> Result<quinn::Connection, CoreError> {
    let mut guard = cache.established.lock().await;
    if let Some(conn) = guard
        .as_ref()
        .filter(|e| e.conn.close_reason().is_none())
        .map(|e| e.conn.clone())
    {
        return Ok(conn);
    }
    let dial = DialParams {
        server: params.server,
        server_port: params.server_port,
        domain_resolver: params.domain_resolver,
        tls: params.tls,
        quic: params.quic,
        salamander_password: params.obfs_password,
        // Official: BBR fallback when no brutal rate.
        bbr: params.up_mbps == 0,
        hy2_defaults: true,
        early_data: true,
    };
    let (endpoint, conn) = connect(engine, cache, &dial, inbound).await?;
    let (send, udp_enabled) = hysteria2_auth(&conn, params).await?;
    *cache.hy2_udp_enabled.lock().unwrap() = udp_enabled;
    if udp_enabled {
        spawn_datagram_loop(cache, conn.clone(), QuicUdpKind::Hysteria2);
    }
    *guard = Some(Established {
        _endpoint: endpoint,
        conn: conn.clone(),
        _h3_send: Some(send),
    });
    Ok(conn)
}

pub async fn hysteria2_dial(
    engine: &Arc<Engine>,
    cache: &Arc<QuicCache>,
    params: &Hysteria2Params<'_>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let conn = hysteria2_conn(engine, cache, params, &target.inbound).await?;
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| msg(format!("hysteria2 open stream: {e}")))?;
    // sing-quic hysteria2/internal/protocol/proxy.go WriteTCPRequest.
    let address = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let padding = padding_string(64, 512);
    let mut request = Vec::new();
    varint_encode(0x401, &mut request);
    varint_encode(address.len() as u64, &mut request);
    request.extend_from_slice(address.as_bytes());
    varint_encode(padding.len() as u64, &mut request);
    request.extend_from_slice(padding.as_bytes());
    send.write_all(&request)
        .await
        .map_err(|e| msg(format!("hysteria2 write TCP request: {e}")))?;
    Ok(Box::pin(QuicStream::new(send, recv, true)))
}

async fn hysteria2_auth(
    conn: &quinn::Connection,
    params: &Hysteria2Params<'_>,
) -> Result<
    (
        h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
        bool,
    ),
    CoreError,
> {
    // sing-quic hysteria2/client.go authenticateAndWrap: 15s timeout.
    let auth = async {
        let (mut driver, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(|e| msg(format!("hysteria2 http3: {e}")))?;
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let request = http::Request::post("https://hysteria/auth")
            .header("hysteria-auth", params.password)
            .header(
                "hysteria-cc-rx",
                (params.down_mbps.max(0) as u64 * MBPS_TO_BPS).to_string(),
            )
            .header("hysteria-padding", padding_string(256, 2048))
            .body(())
            .map_err(|e| msg(format!("hysteria2 auth request: {e}")))?;
        let mut stream = send_request
            .send_request(request)
            .await
            .map_err(|e| msg(format!("hysteria2 auth: {e}")))?;
        stream
            .finish()
            .await
            .map_err(|e| msg(format!("hysteria2 auth: {e}")))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|e| msg(format!("hysteria2 auth: {e}")))?;
        if response.status().as_u16() != 233 {
            return Err(msg(format!(
                "authentication failed, status code: {}",
                response.status().as_u16()
            )));
        }
        // AuthResponseFromHeader: Hysteria-UDP bool.
        let udp_enabled = response
            .headers()
            .get("hysteria-udp")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<bool>().ok())
            .unwrap_or(false);
        Ok((send_request, udp_enabled))
    };
    tokio::time::timeout(Duration::from_secs(15), auth)
        .await
        .map_err(|_| msg("hysteria2 authentication timeout"))?
}

pub struct TuicParams<'a> {
    pub server: &'a str,
    pub server_port: u16,
    pub uuid: &'a str,
    pub password: &'a str,
    pub congestion_control: &'a str,
    pub udp_relay_mode: &'a str,
    pub udp_over_stream: bool,
    pub zero_rtt_handshake: bool,
    pub heartbeat: Option<&'a str>,
    pub tls: &'a TlsOptions,
    pub quic: &'a QuicOptions,
    pub domain_resolver: Option<&'a DomainResolver>,
}

async fn tuic_conn(
    engine: &Arc<Engine>,
    cache: &Arc<QuicCache>,
    params: &TuicParams<'_>,
    inbound: &str,
) -> Result<quinn::Connection, CoreError> {
    let mut guard = cache.established.lock().await;
    if let Some(conn) = guard
        .as_ref()
        .filter(|e| e.conn.close_reason().is_none())
        .map(|e| e.conn.clone())
    {
        return Ok(conn);
    }
    let dial = DialParams {
        server: params.server,
        server_port: params.server_port,
        domain_resolver: params.domain_resolver,
        tls: params.tls,
        quic: params.quic,
        salamander_password: None,
        bbr: params.congestion_control == "bbr",
        hy2_defaults: false,
        early_data: params.zero_rtt_handshake,
    };
    let (endpoint, conn) = connect(engine, cache, &dial, inbound).await?;
    tuic_handshake(&conn, params);
    spawn_datagram_loop(cache, conn.clone(), QuicUdpKind::Tuic);
    spawn_tuic_uni_loop(cache, conn.clone());
    *guard = Some(Established {
        _endpoint: endpoint,
        conn: conn.clone(),
        _h3_send: None,
    });
    Ok(conn)
}

pub async fn tuic_dial(
    engine: &Arc<Engine>,
    cache: &Arc<QuicCache>,
    params: &TuicParams<'_>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let conn = tuic_conn(engine, cache, params, &target.inbound).await?;
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| msg(format!("tuic open stream: {e}")))?;
    // sing-quic tuic/client.go clientConn.Write header +
    // tuic/address.go serializer.
    let mut request = vec![5u8, 1u8];
    if let Ok(ip) = target.host.parse::<std::net::Ipv4Addr>() {
        request.push(1);
        request.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = target.host.parse::<std::net::Ipv6Addr>() {
        request.push(2);
        request.extend_from_slice(&ip.octets());
    } else {
        request.push(0);
        request.push(target.host.len() as u8);
        request.extend_from_slice(target.host.as_bytes());
    }
    request.extend_from_slice(&target.port.to_be_bytes());
    send.write_all(&request)
        .await
        .map_err(|e| msg(format!("tuic write connect request: {e}")))?;
    Ok(Box::pin(QuicStream::new(send, recv, false)))
}

/// sing-quic tuic/client.go clientHandshake + loopHeartbeats, run in
/// background as official does; failures close the connection.
fn tuic_handshake(conn: &quinn::Connection, params: &TuicParams<'_>) {
    let uuid = singbox_config::parse_uuid(params.uuid).unwrap_or([0u8; 16]);
    let password = params.password.to_string();
    let heartbeat = params
        .heartbeat
        .and_then(singbox_config::parse_duration)
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_secs(10));
    let conn = conn.clone();
    tokio::spawn(async move {
        let auth = async {
            let mut stream = conn
                .open_uni()
                .await
                .map_err(|e| format!("open handshake stream: {e}"))?;
            // Exporter needs the completed handshake (0-RTT case).
            let mut token = [0u8; 32];
            let mut last_err = String::new();
            for _ in 0..100 {
                match conn.export_keying_material(&mut token, &uuid, password.as_bytes()) {
                    Ok(()) => {
                        last_err.clear();
                        break;
                    }
                    Err(e) => {
                        last_err = format!("{e:?}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            if !last_err.is_empty() {
                return Err(format!("export keying material: {last_err}"));
            }
            let mut request = Vec::with_capacity(50);
            request.push(5u8); // Version
            request.push(0u8); // CommandAuthenticate
            request.extend_from_slice(&uuid);
            request.extend_from_slice(&token);
            stream
                .write_all(&request)
                .await
                .map_err(|e| e.to_string())?;
            stream.finish().map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        };
        if let Err(e) = auth.await {
            conn.close(quinn::VarInt::from_u64(0).unwrap(), e.as_bytes());
            return;
        }
        let mut ticker = tokio::time::interval(heartbeat);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if conn.close_reason().is_some() {
                return;
            }
            if let Err(e) = conn.send_datagram(bytes::Bytes::from_static(&[5u8, 4u8])) {
                conn.close(
                    quinn::VarInt::from_u64(0).unwrap(),
                    format!("send heartbeat: {e}").as_bytes(),
                );
                return;
            }
        }
    });
}

// ---- UDP relay sessions (hy2/tuic) ----

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuicUdpKind {
    Hysteria2,
    Tuic,
}

pub struct QuicUdpMessage {
    pub packet_id: u16,
    pub fragment_id: u8,
    pub fragment_total: u8,
    pub destination: UdpAddr,
    pub data: Vec<u8>,
}

/// hy2 udpMessage.pack (sing-quic hysteria2/packet.go).
pub fn hy2_udp_pack(
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_total: u8,
    dst: &UdpAddr,
    data: &[u8],
) -> Vec<u8> {
    let destination = dst.to_string();
    let mut out = Vec::new();
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(fragment_id);
    out.push(fragment_total);
    varint_encode(destination.len() as u64, &mut out);
    out.extend_from_slice(destination.as_bytes());
    out.extend_from_slice(data);
    out
}

pub fn hy2_udp_unpack(data: &[u8]) -> Result<(u32, QuicUdpMessage), CoreError> {
    if data.len() < 8 {
        return Err(msg("hysteria2 udp: packet too short"));
    }
    let session_id = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let packet_id = u16::from_be_bytes([data[4], data[5]]);
    let fragment_id = data[6];
    let fragment_total = data[7];
    let (addr_len, n) =
        varint_decode(&data[8..]).ok_or_else(|| msg("hysteria2 udp: bad destination length"))?;
    if addr_len > 2048 {
        return Err(msg("hysteria2 udp: invalid address length"));
    }
    let start = 8 + n;
    let end = start + addr_len as usize;
    if data.len() < end {
        return Err(msg("hysteria2 udp: packet too short"));
    }
    let destination_str = String::from_utf8_lossy(&data[start..end]).into_owned();
    let (host, port) = crate::split_host_port(&destination_str, 0);
    if !host.parse::<std::net::IpAddr>().is_ok() && host.len() > 255 {
        return Err(msg("hysteria2 udp: fqdn too long"));
    }
    Ok((
        session_id,
        QuicUdpMessage {
            packet_id,
            fragment_id,
            fragment_total,
            destination: UdpAddr { host, port },
            data: data[end..].to_vec(),
        },
    ))
}

fn tuic_addr_encode(dst: Option<&UdpAddr>) -> Vec<u8> {
    // tuic/address.go serializer; empty = 0xff, no port.
    let Some(dst) = dst else {
        return vec![0xff];
    };
    let mut out = Vec::new();
    if let Ok(ip) = dst.host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = dst.host.parse::<std::net::Ipv6Addr>() {
        out.push(2);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(0);
        out.push(dst.host.len() as u8);
        out.extend_from_slice(dst.host.as_bytes());
    }
    out.extend_from_slice(&dst.port.to_be_bytes());
    out
}

fn tuic_addr_decode(buf: &[u8]) -> Result<(Option<UdpAddr>, usize), CoreError> {
    let Some(&family) = buf.first() else {
        return Err(msg("tuic udp: empty address"));
    };
    let (host, used) = match family {
        0xff => return Ok((None, 1)),
        1 => {
            if buf.len() < 5 {
                return Err(msg("tuic udp: short ipv4"));
            }
            (
                std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]).to_string(),
                5,
            )
        }
        2 => {
            if buf.len() < 17 {
                return Err(msg("tuic udp: short ipv6"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            (std::net::Ipv6Addr::from(octets).to_string(), 17)
        }
        0 => {
            if buf.len() < 2 {
                return Err(msg("tuic udp: short fqdn"));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len {
                return Err(msg("tuic udp: short fqdn"));
            }
            (
                String::from_utf8_lossy(&buf[2..2 + len]).into_owned(),
                2 + len,
            )
        }
        other => return Err(msg(format!("tuic udp: unknown address family: {other}"))),
    };
    if buf.len() < used + 2 {
        return Err(msg("tuic udp: short port"));
    }
    let port = u16::from_be_bytes([buf[used], buf[used + 1]]);
    Ok((Some(UdpAddr { host, port }), used + 2))
}

/// TUIC udpMessage.pack (sing-quic tuic/packet.go), including the
/// [Version, CommandPacket] prefix. `dst` is None for fragments
/// after the first (empty address).
pub fn tuic_udp_pack(
    session_id: u16,
    packet_id: u16,
    fragment_total: u8,
    fragment_id: u8,
    dst: Option<&UdpAddr>,
    data: &[u8],
) -> Vec<u8> {
    let mut out = vec![5u8, 2];
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(fragment_total);
    out.push(fragment_id);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(&tuic_addr_encode(dst));
    out.extend_from_slice(data);
    out
}

pub fn tuic_udp_unpack(data: &[u8]) -> Result<(u16, QuicUdpMessage), CoreError> {
    if data.len() < 10 {
        return Err(msg("tuic udp: packet too short"));
    }
    if data[0] != 5 {
        return Err(msg(format!("tuic udp: unknown version {}", data[0])));
    }
    if data[1] != 2 {
        return Err(msg(format!("tuic udp: unknown command {}", data[1])));
    }
    let session_id = u16::from_be_bytes([data[2], data[3]]);
    let packet_id = u16::from_be_bytes([data[4], data[5]]);
    let fragment_total = data[6];
    let fragment_id = data[7];
    let data_len = u16::from_be_bytes([data[8], data[9]]) as usize;
    let (destination, used) = tuic_addr_decode(&data[10..])?;
    let start = 10 + used;
    if data.len() - start != data_len {
        return Err(msg("tuic udp: unexpected EOF"));
    }
    Ok((
        session_id,
        QuicUdpMessage {
            packet_id,
            fragment_id,
            fragment_total,
            destination: destination.unwrap_or_else(|| UdpAddr::new("", 0)),
            data: data[start..].to_vec(),
        },
    ))
}

fn dispatch_udp(
    cache_sessions: &Arc<Mutex<HashMap<u32, mpsc::Sender<QuicUdpMessage>>>>,
    session_id: u32,
    message: QuicUdpMessage,
) {
    let sender = cache_sessions.lock().unwrap().get(&session_id).cloned();
    if let Some(sender) = sender {
        let _ = sender.try_send(message);
    }
}

fn spawn_datagram_loop(cache: &Arc<QuicCache>, conn: quinn::Connection, kind: QuicUdpKind) {
    let sessions = cache.udp_sessions.clone();
    tokio::spawn(async move {
        while let Ok(data) = conn.read_datagram().await {
            match kind {
                QuicUdpKind::Hysteria2 => {
                    if let Ok((session_id, message)) = hy2_udp_unpack(&data) {
                        dispatch_udp(&sessions, session_id, message);
                    }
                }
                QuicUdpKind::Tuic => {
                    if data.len() >= 2 && data[0] == 5 && data[1] == 4 {
                        continue; // heartbeat
                    }
                    if let Ok((session_id, message)) = tuic_udp_unpack(&data) {
                        dispatch_udp(&sessions, session_id as u32, message);
                    }
                }
            }
        }
        sessions.lock().unwrap().clear();
    });
}

fn spawn_tuic_uni_loop(cache: &Arc<QuicCache>, conn: quinn::Connection) {
    let sessions = cache.udp_sessions.clone();
    tokio::spawn(async move {
        while let Ok(mut stream) = conn.accept_uni().await {
            let sessions = sessions.clone();
            tokio::spawn(async move {
                if let Ok(data) = stream.read_to_end(128 * 1024).await {
                    if let Ok((session_id, message)) = tuic_udp_unpack(&data) {
                        dispatch_udp(&sessions, session_id as u32, message);
                    }
                }
            });
        }
    });
}

struct FragItem {
    fragments: Vec<Option<Vec<u8>>>,
    destination: UdpAddr,
    count: usize,
}

/// One hy2/tuic UDP session (sing-quic udpPacketConn).
pub struct QuicUdpSession {
    conn: quinn::Connection,
    kind: QuicUdpKind,
    session_id: u32,
    packet_id: AtomicU32,
    udp_stream: bool,
    rx: tokio::sync::Mutex<mpsc::Receiver<QuicUdpMessage>>,
    defrag: Mutex<HashMap<u16, FragItem>>,
    sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<QuicUdpMessage>>>>,
}

impl Drop for QuicUdpSession {
    fn drop(&mut self) {
        self.sessions.lock().unwrap().remove(&self.session_id);
        if self.kind == QuicUdpKind::Tuic && self.conn.close_reason().is_none() {
            // CommandDissociate on a uni stream (tuic/packet.go Close).
            let conn = self.conn.clone();
            let session_id = self.session_id as u16;
            tokio::spawn(async move {
                if let Ok(mut stream) = conn.open_uni().await {
                    let mut buf = vec![5u8, 3];
                    buf.extend_from_slice(&session_id.to_be_bytes());
                    let _ = stream.write_all(&buf).await;
                    let _ = stream.finish();
                }
            });
        }
    }
}

impl QuicUdpSession {
    fn register(
        cache: &Arc<QuicCache>,
        conn: quinn::Connection,
        kind: QuicUdpKind,
        udp_stream: bool,
    ) -> Arc<Self> {
        let session_id = cache.next_udp_session.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(64);
        cache.udp_sessions.lock().unwrap().insert(session_id, tx);
        Arc::new(Self {
            conn,
            kind,
            session_id,
            packet_id: AtomicU32::new(0),
            udp_stream,
            rx: tokio::sync::Mutex::new(rx),
            defrag: Mutex::new(HashMap::new()),
            sessions: cache.udp_sessions.clone(),
        })
    }

    fn header_size(&self, dst: &UdpAddr) -> usize {
        match self.kind {
            QuicUdpKind::Hysteria2 => {
                let destination = dst.to_string();
                let mut varint = Vec::new();
                varint_encode(destination.len() as u64, &mut varint);
                8 + varint.len() + destination.len()
            }
            QuicUdpKind::Tuic => 10 + tuic_addr_encode(Some(dst)).len(),
        }
    }

    fn pack_fragment(
        &self,
        packet_id: u16,
        fragment_id: u8,
        fragment_total: u8,
        dst: &UdpAddr,
        data: &[u8],
    ) -> Vec<u8> {
        match self.kind {
            QuicUdpKind::Hysteria2 => hy2_udp_pack(
                self.session_id,
                packet_id,
                fragment_id,
                fragment_total,
                dst,
                data,
            ),
            QuicUdpKind::Tuic => tuic_udp_pack(
                self.session_id as u16,
                packet_id,
                fragment_total,
                fragment_id,
                if fragment_id == 0 { Some(dst) } else { None },
                data,
            ),
        }
    }

    async fn send_fragments(
        &self,
        packet_id: u16,
        dst: &UdpAddr,
        payload: &[u8],
        max_packet_size: usize,
    ) -> Result<(), CoreError> {
        let header = self.header_size(dst);
        let mtu = max_packet_size.saturating_sub(header).max(1);
        let chunks: Vec<&[u8]> = if payload.len() <= mtu {
            vec![payload]
        } else {
            payload.chunks(mtu).collect()
        };
        let total = chunks.len() as u8;
        for (i, chunk) in chunks.iter().enumerate() {
            let packet = self.pack_fragment(packet_id, i as u8, total, dst, chunk);
            if self.udp_stream {
                let mut stream = self
                    .conn
                    .open_uni()
                    .await
                    .map_err(|e| msg(format!("tuic udp open stream: {e}")))?;
                stream
                    .write_all(&packet)
                    .await
                    .map_err(|e| msg(format!("tuic udp write stream: {e}")))?;
                stream
                    .finish()
                    .map_err(|e| msg(format!("tuic udp finish stream: {e}")))?;
            } else {
                self.conn
                    .send_datagram(bytes::Bytes::from(packet))
                    .map_err(|e| msg(format!("quic udp send datagram: {e}")))?;
            }
        }
        Ok(())
    }

    pub async fn send_to(&self, payload: &[u8], dst: &UdpAddr) -> Result<(), CoreError> {
        match self.kind {
            QuicUdpKind::Hysteria2 if payload.len() > 4096 => {
                return Err(msg("hysteria2 udp: packet too large (max 4096)"));
            }
            QuicUdpKind::Tuic if payload.len() > 0xffff => {
                return Err(msg("tuic udp: packet too large"));
            }
            _ => {}
        }
        if !dst.is_ip() && dst.host.len() > 255 {
            return Err(msg("fqdn too long"));
        }
        let packet_id = ((self.packet_id.fetch_add(1, Ordering::SeqCst) + 1) % 65535) as u16;
        // Initial MTU 1200-3 (sing-quic udpPacketConn.udpMTU).
        match self.send_fragments(packet_id, dst, payload, 1197).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // Refragment at the connection's datagram limit.
                if !self.udp_stream {
                    if let Some(max) = self.conn.max_datagram_size() {
                        if max > self.header_size(dst) + 3 && max - 3 < 1197 {
                            return self.send_fragments(packet_id, dst, payload, max - 3).await;
                        }
                    }
                }
                Err(e)
            }
        }
    }

    pub async fn recv_from(&self) -> Result<(UdpAddr, Vec<u8>), CoreError> {
        let mut rx = self.rx.lock().await;
        loop {
            let message = rx
                .recv()
                .await
                .ok_or_else(|| msg("quic udp session closed"))?;
            if message.fragment_total <= 1 {
                return Ok((message.destination, message.data));
            }
            if message.fragment_id >= message.fragment_total {
                continue;
            }
            let mut defrag = self.defrag.lock().unwrap();
            let item = defrag.entry(message.packet_id).or_insert_with(|| FragItem {
                fragments: vec![None; message.fragment_total as usize],
                destination: message.destination.clone(),
                count: 0,
            });
            if item.fragments.len() != message.fragment_total as usize {
                item.fragments = vec![None; message.fragment_total as usize];
                item.destination = message.destination.clone();
                item.count = 0;
            }
            if message.fragment_id == 0 {
                item.destination = message.destination.clone();
            }
            if item.fragments[message.fragment_id as usize].is_none() {
                item.fragments[message.fragment_id as usize] = Some(message.data);
                item.count += 1;
            }
            if item.count == item.fragments.len() {
                let item = defrag.remove(&message.packet_id).unwrap();
                let mut data = Vec::new();
                for fragment in item.fragments {
                    data.extend_from_slice(&fragment.unwrap_or_default());
                }
                return Ok((item.destination, data));
            }
        }
    }
}

pub async fn hysteria2_listen_packet(
    engine: &Arc<Engine>,
    cache: &Arc<QuicCache>,
    params: &Hysteria2Params<'_>,
    inbound: &str,
) -> Result<Arc<QuicUdpSession>, CoreError> {
    let conn = hysteria2_conn(engine, cache, params, inbound).await?;
    if !*cache.hy2_udp_enabled.lock().unwrap() {
        return Err(msg("UDP disabled by server"));
    }
    Ok(QuicUdpSession::register(
        cache,
        conn,
        QuicUdpKind::Hysteria2,
        false,
    ))
}

pub async fn tuic_listen_packet(
    engine: &Arc<Engine>,
    cache: &Arc<QuicCache>,
    params: &TuicParams<'_>,
    inbound: &str,
) -> Result<Arc<QuicUdpSession>, CoreError> {
    if params.udp_over_stream {
        return Err(msg("tuic outbound: udp_over_stream (UoT) unimplemented"));
    }
    let conn = tuic_conn(engine, cache, params, inbound).await?;
    Ok(QuicUdpSession::register(
        cache,
        conn,
        QuicUdpKind::Tuic,
        params.udp_relay_mode == "quic",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip() {
        for value in [0, 63, 64, 0x401, 16383, 16384, 1_073_741_823, u64::MAX >> 2] {
            let mut buf = Vec::new();
            varint_encode(value, &mut buf);
            assert_eq!(varint_decode(&buf), Some((value, buf.len())));
        }
        assert_eq!(varint_decode(&[0x40]), None);
    }

    #[test]
    fn salamander_round_trip() {
        let payload = b"quic packet payload for salamander obfs test!!";
        let mut datagram = salamander_encode(b"secret", &[1u8; 8], payload);
        assert_ne!(&datagram[8..], payload);
        let len = salamander_decode(b"secret", &mut datagram).unwrap();
        assert_eq!(&datagram[..len], payload);
        assert_eq!(salamander_decode(b"secret", &mut [0u8; 8]), None);
    }

    #[test]
    fn hy2_response_parse() {
        // status ok, empty message, 3 bytes padding, then payload.
        let buf = [0u8, 0, 3, b'a', b'b', b'c', b'X'];
        assert_eq!(parse_hy2_response(&buf), Ok(Some(6)));
        assert_eq!(parse_hy2_response(&buf[..4]), Ok(None));
        let err = [1u8, 3, b'b', b'a', b'd', 0];
        assert_eq!(
            parse_hy2_response(&err),
            Err("remote error: bad".to_string())
        );
    }
}
