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
//!   ignored on receipt. TUIC udp_over_stream
//!   (protocol/tuic/outbound.go ListenPacket): UoT v2 over a
//!   TUIC TCP stream dialed to the magic destination
//!   sp.v2.udp-over-tcp.arpa:0 (sing common/uot lazy conn,
//!   IsConnect=false).

use adapter::DialContext;
use common::{msg, BoxStream, CoreError, Target, UdpAddr};
use option::{DomainResolver, QuicOptions, TlsOptions};
use quic::quic::{varint_decode, varint_encode, SalamanderSocket};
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

/// UDP session senders by session id, tagged with the owning
/// connection's stable id.
type UdpSessionMap = Arc<Mutex<HashMap<u32, (usize, mpsc::Sender<QuicUdpMessage>)>>>;

/// Per-outbound cached QUIC connection (official clients keep one
/// connection and multiplex streams over it).
pub use quic::quic::{salamander_decode as _sd, salamander_encode as _se};
pub struct QuicCache {
    established: tokio::sync::Mutex<Option<Established>>,
    /// Cached TLS config with the parameter fingerprint it
    /// was built from (C-QUIC-5: a provider node whose
    /// server/TLS changed under the same tag must not keep
    /// dialing with the stale config/session cache).
    tls_config: std::sync::Mutex<Option<(String, Arc<rustls::ClientConfig>)>>,
    /// UDP sessions by session id (hy2 u32 / tuic u16 widened),
    /// tagged with the owning connection's stable id so a dead
    /// connection's datagram loop cannot clear sessions that a
    /// newer connection registered.
    udp_sessions: UdpSessionMap,
    next_udp_session: AtomicU32,
    /// Hysteria-UDP auth response header (hy2 only).
    hy2_udp_enabled: Mutex<bool>,
}

struct Established {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    /// Dial completion time; naive connection rotation
    /// retires the cached connection once it is this old.
    created_at: std::time::Instant,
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

impl QuicCache {
    fn evict(&self, conn: &quinn::Connection) {
        if let Ok(mut guard) = self.established.try_lock() {
            if guard
                .as_ref()
                .is_some_and(|e| e.conn.stable_id() == conn.stable_id())
            {
                *guard = None;
            }
        }
        conn.close(0u32.into(), b"evicted");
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
    /// Hysteria v1 XPlus obfs password (sing-quic hysteria/xplus.go).
    xplus_password: Option<&'a str>,
    /// Port hopping (sing-quic hysteria/hop.go).
    server_ports: &'a [u16],
    hop_interval: Option<Duration>,
    hop_interval_max: Option<Duration>,
    gecko: Option<(usize, usize)>,
    /// Default ALPN when tls.alpn is empty (h3 / hysteria).
    default_alpn: Option<&'a str>,
    congestion: &'a str,
    /// Brutal fixed rate in bits/sec; 0 = not brutal.
    brutal_bps: u64,
    brutal_debug: bool,
    logger: Option<Arc<common::Logger>>,
    log_tag: String,
    /// Dialer detour tag: QUIC datagrams ride its UDP relay.
    detour: Option<&'a str>,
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
        .and_then(option::parse_duration)
        .filter(|d| !d.is_zero())
    {
        t.keep_alive_interval(Some(d));
    }
    if let Some(d) = p
        .quic
        .idle_timeout
        .as_deref()
        .and_then(option::parse_duration)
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
    if p.brutal_bps > 0 {
        // sing-quic hysteria/congestion Brutal (quic::brutal).
        t.congestion_controller_factory(Arc::new(quic::brutal::BrutalConfig {
            bps: p.brutal_bps,
            debug: p.brutal_debug,
            logger: p.logger.clone(),
            log_tag: p.log_tag.clone(),
        }));
    } else {
        match p.congestion {
            "bbr" => {
                t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
            }
            "new_reno" => {
                t.congestion_controller_factory(Arc::new(
                    quinn::congestion::NewRenoConfig::default(),
                ));
            }
            other if other.starts_with("bbr-profile:") => {
                if let Some(profile) =
                    quic::bbr_profile::parse_profile(&other["bbr-profile:".len()..])
                {
                    t.congestion_controller_factory(Arc::new(
                        quic::bbr_profile::BbrProfileConfig { profile },
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(t)
}

/// Query-only ECH (common/tls/ech.go) is fetched through the
/// DNS HTTPS query before dialing; the resolved config list
/// rotates, so it bypasses the cached TLS config.
fn tls_config_resolved(
    cache: &QuicCache,
    p: &DialParams,
    resolved_ech: Option<&TlsOptions>,
) -> Result<Arc<rustls::ClientConfig>, CoreError> {
    let fingerprint = format!(
        "{}|{:?}|{}|{:?}",
        p.server, p.tls, p.early_data, p.default_alpn
    );
    if resolved_ech.is_none() {
        if let Some((cached_fingerprint, config)) = cache.tls_config.lock().unwrap().clone() {
            if cached_fingerprint == fingerprint {
                return Ok(config);
            }
        }
    }
    // QUIC requires TLS 1.3.
    let mut config = tls::tls::tls_client_config(
        resolved_ech.unwrap_or(p.tls),
        p.server,
        Some(&[&rustls::version::TLS13]),
    )?;
    if config.alpn_protocols.is_empty() {
        if let Some(alpn) = p.default_alpn {
            config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        }
    }
    config.enable_early_data = p.early_data;
    let config = Arc::new(config);
    if resolved_ech.is_none() {
        *cache.tls_config.lock().unwrap() = Some((fingerprint, config.clone()));
    }
    Ok(config)
}

/// X6: QUIC server_name for disable_sni. SNI omission happens in
/// the rustls config (`enable_sni=false`, transport tls.rs);
/// verification still uses server_name, so the real name is
/// passed through (also keeps 0-RTT/session cache keys correct).
/// Limit: ECH+disable_sni over QUIC stays explicit-error (inner
/// hello SNI semantics vs official unverified).
fn quic_server_name(tls: &TlsOptions, server: &str) -> Result<String, CoreError> {
    if tls.disable_sni && tls.ech.as_ref().is_some_and(|e| e.enabled) {
        return Err(msg("tls disable_sni with ech over QUIC is unimplemented"));
    }
    Ok(tls
        .server_name
        .clone()
        .unwrap_or_else(|| server.to_string()))
}

async fn connect(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    p: &DialParams<'_>,
    inbound: &str,
) -> Result<
    (
        quinn::Endpoint,
        quinn::Connection,
        Option<quinn::ZeroRttAccepted>,
    ),
    CoreError,
> {
    let default_resolver = engine.default_domain_resolver();
    let resolver = p.domain_resolver.or(default_resolver.as_ref());
    let ips = engine
        .resolve_domain(
            p.server,
            resolver.and_then(|r| r.server_tag()),
            resolver.and_then(|r| r.strategy.as_deref()),
            inbound,
            true,
        )
        .await?;
    let server_name = quic_server_name(p.tls, p.server)?;
    let resolved_ech = tls::tls::resolve_ech_query(p.tls, p.server).await?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config_resolved(
        cache,
        p,
        resolved_ech.as_ref(),
    )?)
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
        let packet = match p.detour {
            Some(detour) => {
                let dst = common::UdpAddr::new(ip.to_string(), p.server_port);
                match engine.listen_packet_leaf(detour, &dst, inbound, 0).await {
                    Ok(packet) => Some(packet),
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                }
            }
            None => None,
        };
        let endpoint = match make_endpoint(local, p, packet).await {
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
        // ticket is available yet. The ZeroRttAccepted future is
        // returned: quinn does not resend rejected 0-RTT stream
        // data (quic-go does), so callers that authenticate on
        // the early connection must retry once on rejection.
        // A blackholed handshake (wrong obfs password, dead
        // hop port, dropped UDP) fails in 10s per address
        // instead of waiting out the 30s idle timeout.
        let handshake = async {
            if p.early_data {
                match connecting.into_0rtt() {
                    Ok((conn, accepted)) => Ok((conn, Some(accepted))),
                    Err(connecting) => connecting
                        .await
                        .map(|conn| (conn, None))
                        .map_err(|e| msg(format!("quic: {e}"))),
                }
            } else {
                connecting
                    .await
                    .map(|conn| (conn, None))
                    .map_err(|e| msg(format!("quic: {e}")))
            }
        };
        match tokio::time::timeout(Duration::from_secs(10), handshake).await {
            Ok(Ok((conn, accepted))) => return Ok((endpoint, conn, accepted)),
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = msg(format!("quic: handshake timeout to {remote}")),
        }
    }
    Err(last_err)
}

async fn make_endpoint(
    local: SocketAddr,
    p: &DialParams<'_>,
    packet: Option<adapter::PacketConn>,
) -> Result<quinn::Endpoint, CoreError> {
    let runtime = quinn::default_runtime().ok_or_else(|| msg("quic: no async runtime"))?;
    let base: Arc<dyn quinn::AsyncUdpSocket> = match packet {
        Some(packet) => {
            // Quinn needs a concrete local address for path
            // validation; the relay hides the real one.
            let local: SocketAddr = if local.is_ipv6() {
                "[::1]:0".parse().unwrap()
            } else {
                "127.0.0.1:0".parse().unwrap()
            };
            Arc::new(quic::quic::PacketConnSocket::new(packet, local))
        }
        None => {
            // Dialer options (bind_interface / network_type /
            // routing_mark) + protect: a bare bind+protect left
            // hy2/tuic egress on the wrong interface whenever the
            // node or route pinned one.
            let socket = net::bind_udp_std(local)?;
            Arc::new(StdUdpSocket(tokio::net::UdpSocket::from_std(socket)?))
        }
    };
    let socket: Arc<dyn quinn::AsyncUdpSocket> = if let Some(password) = p.salamander_password {
        Arc::new(SalamanderSocket::new(
            base,
            password.as_bytes().to_vec(),
            p.gecko,
        ))
    } else if let Some(password) = p.xplus_password {
        Arc::new(quic::quic::XPlusSocket {
            socket: base,
            key: password.as_bytes().to_vec(),
        })
    } else {
        base
    };
    let socket: Arc<dyn quinn::AsyncUdpSocket> = if p.server_ports.is_empty() {
        socket
    } else {
        Arc::new(quic::quic::HopSocket::new(
            socket,
            p.server_ports.to_vec(),
            p.server_port,
            // sing-quic hysteria/hop.go defaultHopInterval 30s.
            p.hop_interval.unwrap_or(Duration::from_secs(30)),
            p.hop_interval_max,
            (random_port_offset()) % p.server_ports.len(),
        ))
    };
    Ok(quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )?)
}

fn random_port_offset() -> usize {
    let mut byte = [0u8; 2];
    let _ = getrandom::fill(&mut byte);
    u16::from_le_bytes(byte) as usize
}

/// tokio UdpSocket as quinn AsyncUdpSocket (no obfs).
#[derive(Debug)]
pub struct StdUdpSocket(pub tokio::net::UdpSocket);

impl quinn::AsyncUdpSocket for StdUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        #[derive(Debug)]
        struct Poller(Arc<StdUdpSocket>);
        impl quinn::UdpPoller for Poller {
            fn poll_writable(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context,
            ) -> std::task::Poll<std::io::Result<()>> {
                self.0 .0.poll_send_ready(cx)
            }
        }
        Box::pin(Poller(self))
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.0
            .try_send_to(transmit.contents, transmit.destination)?;
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut read_buf = tokio::io::ReadBuf::new(&mut bufs[0]);
        match self.0.poll_recv_from(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(addr)) => {
                let len = read_buf.filled().len();
                meta[0] = quinn::udp::RecvMeta {
                    addr,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                std::task::Poll::Ready(Ok(1))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

// Salamander obfs (sing-quic hysteria2/salamander.go): each datagram
// is salt(8) || (payload XOR blake2b-256(password||salt) keystream).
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
    /// Pending protocol response header: (is_hysteria1, buf).
    /// hy2 TCP response / hy1 ServerResponse are stripped on
    /// first read (sing-quic clientConn.Read).
    response: Option<(bool, Vec<u8>)>,
}

impl QuicStream {
    pub fn new_server(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self::new(send, recv, false)
    }

    pub fn new_hy1(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            response: Some((true, Vec::new())),
        }
    }

    fn new(send: quinn::SendStream, recv: quinn::RecvStream, hy2_response: bool) -> Self {
        Self {
            send,
            recv,
            response: hy2_response.then(|| (false, Vec::new())),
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

/// Parse hy1 ServerResponse (sing-quic hysteria/protocol.go):
/// [ok u8][sessionID u32][msgLen u16][msg].
fn parse_hy1_response(buf: &[u8]) -> Result<Option<usize>, String> {
    if buf.len() < 7 {
        return Ok(None);
    }
    let ok = buf[0] == 1;
    let msg_len = u16::from_be_bytes([buf[5], buf[6]]) as usize;
    if buf.len() < 7 + msg_len {
        return Ok(None);
    }
    if !ok {
        return Err(format!(
            "remote error: {}",
            String::from_utf8_lossy(&buf[7..7 + msg_len])
        ));
    }
    Ok(Some(7 + msg_len))
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some((is_hy1, mut pending)) = self.response.take() {
            let parsed = if is_hy1 {
                parse_hy1_response(&pending)
            } else {
                parse_hy2_response(&pending)
            };
            match parsed {
                Ok(Some(consumed)) => {
                    let rest: Vec<u8> = pending.drain(consumed..).collect();
                    if !rest.is_empty() {
                        let n = rest.len().min(buf.remaining());
                        buf.put_slice(&rest[..n]);
                        if n < rest.len() {
                            // Keep the remainder behind a valid empty
                            // response prefix so it drains next read.
                            let mut again = if is_hy1 {
                                vec![1u8, 0, 0, 0, 0, 0, 0]
                            } else {
                                vec![0u8, 0, 0]
                            };
                            again.extend_from_slice(&rest[n..]);
                            self.response = Some((is_hy1, again));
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
                                    "quic stream closed before TCP response",
                                )));
                            }
                            pending.extend_from_slice(filled);
                            self.response = Some((is_hy1, pending));
                            return self.poll_read(cx, buf);
                        }
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                        }
                        Poll::Pending => {
                            self.response = Some((is_hy1, pending));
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
    pub detour: Option<&'a str>,
    /// Port hopping (sing-quic hysteria/hop.go).
    pub server_ports: &'a [u16],
    pub hop_interval: Option<Duration>,
    pub hop_interval_max: Option<Duration>,
    pub gecko: Option<(usize, usize)>,
    /// Realm rendezvous (sing-quic hysteria2/realm): when set,
    /// server/server_port are unused (server carries the realm
    /// server_url hostname for TLS server_name default).
    pub realm: Option<&'a option::Hy2Realm>,
    pub bbr_profile: &'a str,
    pub brutal_debug: bool,
    /// outbound/hysteria2[<tag>] logger tag.
    pub log_tag: String,
}

async fn hysteria2_conn(
    engine: &Arc<dyn DialContext>,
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
        xplus_password: None,
        server_ports: params.server_ports,
        hop_interval: params.hop_interval,
        hop_interval_max: params.hop_interval_max,
        gecko: params.gecko,
        default_alpn: Some("h3"),
        // Official: brutal when a rate is set, else BBR
        // (profile sender when bbr_profile is explicit,
        // quinn BBR for the unset standard default).
        congestion: if params.up_mbps > 0 {
            ""
        } else if params.bbr_profile.is_empty() {
            "bbr"
        } else {
            match params.bbr_profile {
                "conservative" => "bbr-profile:conservative",
                "aggressive" => "bbr-profile:aggressive",
                _ => "bbr-profile:standard",
            }
        },
        brutal_debug: params.brutal_debug,
        logger: engine.logger(),
        log_tag: params.log_tag.clone(),
        brutal_bps: if params.up_mbps > 0 {
            params.up_mbps as u64 * 1_000_000
        } else {
            0
        },
        detour: params.detour,
        hy2_defaults: true,
        early_data: true,
    };
    let (endpoint, conn, zero_rtt_accepted) = if let Some(realm) = params.realm {
        if params.detour.is_some() {
            return Err(msg(
                "hysteria2 realm with dialer detour is unimplemented (official ListenPacket rides the detour; no stable local address for STUN/punch here)",
            ));
        }
        // offerNewRealm: STUN + control connect + punch, then
        // QUIC over the winning socket (obfs outside).
        let realm_dial = crate::realm::realm_dial(engine, realm, &params.log_tag).await?;
        let server_name = quic_server_name(params.tls, params.server)?;
        let resolved_ech = tls::tls::resolve_ech_query(dial.tls, dial.server).await?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config_resolved(
            cache,
            &dial,
            resolved_ech.as_ref(),
        )?)
        .map_err(|e| msg(format!("quic tls config: {e}")))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        client_config.transport_config(Arc::new(transport_config(&dial)?));
        let base: Arc<dyn quinn::AsyncUdpSocket> =
            Arc::new(quic::quic::UdpSocketWrapper(realm_dial.socket));
        let socket: Arc<dyn quinn::AsyncUdpSocket> =
            if let Some(password) = dial.salamander_password {
                Arc::new(SalamanderSocket::new(
                    base,
                    password.as_bytes().to_vec(),
                    dial.gecko,
                ))
            } else {
                base
            };
        let runtime = quinn::default_runtime().ok_or_else(|| msg("quic: no async runtime"))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime,
        )?;
        let connecting = endpoint
            .connect_with(client_config, realm_dial.peer, &server_name)
            .map_err(|e| msg(format!("quic connect: {e}")))?;
        let (conn, accepted) = match connecting.into_0rtt() {
            Ok((conn, accepted)) => (conn, Some(accepted)),
            Err(connecting) => (
                connecting.await.map_err(|e| msg(format!("quic: {e}")))?,
                None,
            ),
        };
        // Keep the port mapping alive for the connection.
        if let Some(mapper) = realm_dial.port_mapper {
            let conn = conn.clone();
            runtime::spawn_scoped(async move {
                let _ = conn.closed().await;
                let _ = mapper.close().await;
            });
        }
        (endpoint, conn, accepted)
    } else {
        connect(engine, cache, &dial, inbound).await?
    };
    let (send, udp_enabled) = match hysteria2_auth(&conn, params).await {
        Ok(pair) => pair,
        Err(e) => {
            // Auth sent as 0-RTT early data is discarded when
            // the server rejects 0-RTT (restart, expired ticket,
            // hop landing elsewhere); the connection itself is
            // now 1-RTT, so authenticate once more on it. The
            // server never saw the first attempt.
            let rejected = match zero_rtt_accepted {
                Some(accepted) => !accepted.await,
                None => false,
            };
            if rejected {
                hysteria2_auth(&conn, params).await?
            } else {
                return Err(e);
            }
        }
    };
    *cache.hy2_udp_enabled.lock().unwrap() = udp_enabled;
    if udp_enabled {
        spawn_datagram_loop(cache, conn.clone(), QuicUdpKind::Hysteria2);
    }
    *guard = Some(Established {
        _endpoint: endpoint,
        conn: conn.clone(),
        _h3_send: Some(send),
        created_at: std::time::Instant::now(),
    });
    Ok(conn)
}

pub async fn hysteria2_dial(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Hysteria2Params<'_>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let conn = hysteria2_conn(engine, cache, params, &target.inbound).await?;
    // A silently dead cached connection (network switch, NAT
    // expiry) must fail the dial in bounded time, not at the
    // 30s idle timeout, and must be evicted so the next dial
    // reconnects instead of reusing the corpse.
    let (mut send, recv) = match tokio::time::timeout(Duration::from_secs(10), conn.open_bi()).await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            cache.evict(&conn);
            return Err(msg(format!("hysteria2 open stream: {e}")));
        }
        Err(_) => {
            cache.evict(&conn);
            return Err(msg("hysteria2 open stream: timeout"));
        }
    };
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
    tokio::time::timeout(Duration::from_secs(10), send.write_all(&request))
        .await
        .map_err(|_| msg("hysteria2 write TCP request: timeout"))?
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
        runtime::spawn_scoped(async move {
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
    pub detour: Option<&'a str>,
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
    engine: &Arc<dyn DialContext>,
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
        xplus_password: None,
        server_ports: &[],
        hop_interval: None,
        hop_interval_max: None,
        gecko: None,
        default_alpn: None,
        congestion: params.congestion_control,
        brutal_bps: 0,
        detour: params.detour,
        hy2_defaults: false,
        early_data: params.zero_rtt_handshake,
        brutal_debug: false,
        logger: None,
        log_tag: String::new(),
    };
    let (endpoint, conn, accepted) = connect(engine, cache, &dial, inbound).await?;
    tuic_handshake(&conn, params, accepted);
    spawn_datagram_loop(cache, conn.clone(), QuicUdpKind::Tuic);
    spawn_tuic_uni_loop(cache, conn.clone());
    *guard = Some(Established {
        _endpoint: endpoint,
        conn: conn.clone(),
        _h3_send: None,
        created_at: std::time::Instant::now(),
    });
    Ok(conn)
}

pub async fn tuic_dial(
    engine: &Arc<dyn DialContext>,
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
fn tuic_handshake(
    conn: &quinn::Connection,
    params: &TuicParams<'_>,
    zero_rtt_accepted: Option<quinn::ZeroRttAccepted>,
) {
    let uuid = option::parse_uuid(params.uuid).unwrap_or([0u8; 16]);
    let password = params.password.to_string();
    let heartbeat = params
        .heartbeat
        .and_then(option::parse_duration)
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_secs(10));
    let conn = conn.clone();
    runtime::spawn_scoped(async move {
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
            // C-QUIC-1: the auth uni stream opened in 0-RTT
            // is discarded when the server rejects 0-RTT
            // (quinn does not resend it, quic-go does); the
            // connection is 1-RTT by then, so authenticate
            // once more on a fresh stream instead of
            // closing the connection (hy2 auth does the
            // same).
            let rejected = match zero_rtt_accepted {
                Some(accepted) => !accepted.await,
                None => false,
            };
            if !rejected {
                conn.close(quinn::VarInt::from_u64(0).unwrap(), e.as_bytes());
                return;
            }
            let retry = async {
                let mut stream = conn
                    .open_uni()
                    .await
                    .map_err(|e| format!("open handshake stream: {e}"))?;
                let mut token = [0u8; 32];
                conn.export_keying_material(&mut token, &uuid, password.as_bytes())
                    .map_err(|e| format!("export keying material: {e:?}"))?;
                let mut request = Vec::with_capacity(50);
                request.push(5u8);
                request.push(0u8);
                request.extend_from_slice(&uuid);
                request.extend_from_slice(&token);
                stream
                    .write_all(&request)
                    .await
                    .map_err(|e| e.to_string())?;
                stream.finish().map_err(|e| e.to_string())?;
                Ok::<(), String>(())
            };
            if let Err(e) = retry.await {
                conn.close(quinn::VarInt::from_u64(0).unwrap(), e.as_bytes());
                return;
            }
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
    Hysteria1,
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
    let (host, port) = common::split_host_port(&destination_str, 0);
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

fn dispatch_udp(cache_sessions: &UdpSessionMap, session_id: u32, message: QuicUdpMessage) {
    let sender = cache_sessions
        .lock()
        .unwrap()
        .get(&session_id)
        .map(|(_, tx)| tx.clone());
    if let Some(sender) = sender {
        let _ = sender.try_send(message);
    }
}

fn spawn_datagram_loop(cache: &Arc<QuicCache>, conn: quinn::Connection, kind: QuicUdpKind) {
    let sessions = cache.udp_sessions.clone();
    runtime::spawn_scoped(async move {
        while let Ok(data) = conn.read_datagram().await {
            match kind {
                QuicUdpKind::Hysteria2 => {
                    if let Ok((session_id, message)) = hy2_udp_unpack(&data) {
                        dispatch_udp(&sessions, session_id, message);
                    }
                }
                QuicUdpKind::Hysteria1 => {
                    if let Ok((session_id, message)) = hy1_udp_unpack(&data) {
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
        // Only this connection's sessions end with it; a newer
        // connection may already have registered its own.
        let stable_id = conn.stable_id();
        sessions
            .lock()
            .unwrap()
            .retain(|_, (owner, _)| *owner != stable_id);
    });
}

fn spawn_tuic_uni_loop(cache: &Arc<QuicCache>, conn: quinn::Connection) {
    let sessions = cache.udp_sessions.clone();
    runtime::spawn_scoped(async move {
        while let Ok(mut stream) = conn.accept_uni().await {
            let sessions = sessions.clone();
            runtime::spawn_scoped(async move {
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
    bytes: usize,
    created: std::time::Instant,
}

/// Reassembly bounds: packet_id is u16 and wraps, so stale
/// fragments must expire instead of splicing into a later
/// packet with the same id; entry count and total size are
/// capped (official receivers bound reassembly state too).
const DEFRAG_TTL: Duration = Duration::from_secs(5);
const DEFRAG_MAX_ENTRIES: usize = 128;
const DEFRAG_MAX_BYTES: usize = 65535;

/// One hy2/tuic UDP session (sing-quic udpPacketConn).
pub struct QuicUdpSession {
    conn: quinn::Connection,
    kind: QuicUdpKind,
    session_id: u32,
    packet_id: AtomicU32,
    udp_stream: bool,
    rx: tokio::sync::Mutex<mpsc::Receiver<QuicUdpMessage>>,
    defrag: Mutex<HashMap<u16, FragItem>>,
    sessions: UdpSessionMap,
}

impl Drop for QuicUdpSession {
    fn drop(&mut self) {
        self.sessions.lock().unwrap().remove(&self.session_id);
        if self.kind == QuicUdpKind::Tuic && self.conn.close_reason().is_none() {
            // CommandDissociate on a uni stream (tuic/packet.go Close).
            let conn = self.conn.clone();
            let session_id = self.session_id as u16;
            runtime::spawn_scoped(async move {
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
        cache
            .udp_sessions
            .lock()
            .unwrap()
            .insert(session_id, (conn.stable_id(), tx));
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
            // sing-quic hysteria/packet.go headerSize: 14 + host.
            QuicUdpKind::Hysteria1 => 14 + dst.host.len(),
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
            QuicUdpKind::Hysteria1 => hy1_udp_pack(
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
            QuicUdpKind::Hysteria1 if payload.len() > 0xffff => {
                return Err(msg("hysteria udp: packet too large"));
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
            defrag.retain(|_, item| item.created.elapsed() < DEFRAG_TTL);
            if !defrag.contains_key(&message.packet_id) && defrag.len() >= DEFRAG_MAX_ENTRIES {
                continue;
            }
            let item = defrag.entry(message.packet_id).or_insert_with(|| FragItem {
                fragments: vec![None; message.fragment_total as usize],
                destination: message.destination.clone(),
                count: 0,
                bytes: 0,
                created: std::time::Instant::now(),
            });
            if item.fragments.len() != message.fragment_total as usize {
                item.fragments = vec![None; message.fragment_total as usize];
                item.destination = message.destination.clone();
                item.count = 0;
                item.bytes = 0;
                item.created = std::time::Instant::now();
            }
            if message.fragment_id == 0 {
                item.destination = message.destination.clone();
            }
            if item.fragments[message.fragment_id as usize].is_none() {
                item.bytes += message.data.len();
                if item.bytes > DEFRAG_MAX_BYTES {
                    defrag.remove(&message.packet_id);
                    continue;
                }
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
    engine: &Arc<dyn DialContext>,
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
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &TuicParams<'_>,
    inbound: &str,
) -> Result<Arc<QuicUdpSession>, CoreError> {
    if params.udp_over_stream {
        return Err(msg(
            "tuic outbound: udp_over_stream uses tuic_udp_over_stream",
        ));
    }
    let conn = tuic_conn(engine, cache, params, inbound).await?;
    Ok(QuicUdpSession::register(
        cache,
        conn,
        QuicUdpKind::Tuic,
        params.udp_relay_mode == "quic",
    ))
}

/// TUIC udp_over_stream (protocol/tuic/outbound.go
/// ListenPacket): dial the UoT v2 magic destination over a
/// TUIC stream and wrap it as a UoT packet conn.
pub async fn tuic_udp_over_stream(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &TuicParams<'_>,
    dst: &UdpAddr,
    inbound: &str,
) -> Result<Arc<dyn adapter::PacketConnection>, CoreError> {
    let magic = crate::outbound::udp::uot_magic_target(2, inbound);
    let stream = tuic_dial(engine, cache, params, &magic).await?;
    Ok(crate::outbound::udp::uot_packet_conn(stream, dst))
}

// ---- Hysteria v1 + Naive QUIC ----
//
// Reference (official sing-box): `option/hysteria.go`,
// `protocol/hysteria/outbound.go` + `quic.go`; sagernet/sing-quic
// `hysteria/protocol.go` (ClientHello version 3 + send/recv BPS
// + auth, ServerHello, ClientRequest udp/host/port,
// ServerResponse ok/session/message, ALPN "hysteria", 8MB/20MB
// windows, 30s idle, 10s keep-alive), `hysteria/client.go`
// (control stream handshake, per-stream TCP request, UDP
// session stream + datagrams, speed validation, ParsePorts),
// `hysteria/packet.go` (UDP message pack/fragment),
// `hysteria/xplus.go` (obfs), `hysteria/hop.go` (port hopping,
// 30s default interval).
// Deviations: Brutal fixed-rate congestion (sing-quic
// hysteria/congestion) is not ported, as with hysteria2;
// send/recv BPS are exchanged in the hello only. Port hopping
// rewrites the destination port on a timer instead of swapping
// sockets (hop.go), replies are presented from the current
// port. TCP request header is written eagerly at dial.

pub struct Hysteria1Params<'a> {
    pub detour: Option<&'a str>,
    pub server: &'a str,
    pub server_port: u16,
    pub server_ports: &'a [u16],
    pub hop_interval: Option<Duration>,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub obfs: &'a str,
    pub auth: &'a str,
    pub tls: &'a TlsOptions,
    pub quic: &'a QuicOptions,
    pub domain_resolver: Option<&'a DomainResolver>,
}

/// sing-quic hysteria/packet.go udpMessage.pack.
pub fn hy1_udp_pack(
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_total: u8,
    dst: &UdpAddr,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + dst.host.len() + data.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&(dst.host.len() as u16).to_be_bytes());
    out.extend_from_slice(dst.host.as_bytes());
    out.extend_from_slice(&dst.port.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(fragment_id);
    out.push(fragment_total);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub fn hy1_udp_unpack(data: &[u8]) -> Result<(u32, QuicUdpMessage), CoreError> {
    if data.len() < 14 {
        return Err(msg("hysteria udp: packet too short"));
    }
    let session_id = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let host_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    if data.len() < 14 + host_len {
        return Err(msg("hysteria udp: packet too short"));
    }
    let host = String::from_utf8_lossy(&data[6..6 + host_len]).into_owned();
    let mut pos = 6 + host_len;
    let port = u16::from_be_bytes([data[pos], data[pos + 1]]);
    pos += 2;
    let packet_id = u16::from_be_bytes([data[pos], data[pos + 1]]);
    pos += 2;
    let fragment_id = data[pos];
    let fragment_total = data[pos + 1];
    pos += 2;
    let data_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    if data.len() < pos + data_len {
        return Err(msg("hysteria udp: packet too short"));
    }
    Ok((
        session_id,
        QuicUdpMessage {
            packet_id,
            fragment_id,
            fragment_total,
            destination: UdpAddr::new(host, port),
            data: data[pos..pos + data_len].to_vec(),
        },
    ))
}

async fn hysteria1_conn(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Hysteria1Params<'_>,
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
        xplus_password: (!params.obfs.is_empty()).then_some(params.obfs),
        server_ports: params.server_ports,
        hop_interval: params.hop_interval,
        hop_interval_max: None,
        gecko: None,
        // sing-quic hysteria/protocol.go DefaultALPN.
        default_alpn: Some("hysteria"),
        congestion: "",
        // Hysteria v1 always runs Brutal at the send rate
        // (send_bps is bytes/sec in the v1 protocol).
        brutal_bps: params.send_bps.saturating_mul(8),
        detour: params.detour,
        // Same window/idle/keep-alive defaults as hy2
        // (hysteria/protocol.go constants).
        hy2_defaults: true,
        early_data: false,
        brutal_debug: false,
        logger: None,
        log_tag: String::new(),
    };
    let (endpoint, conn, _accepted) = connect(engine, cache, &dial, inbound).await?;
    // Control stream: ClientHello -> ServerHello (10s timeout,
    // protocol.go ProtocolTimeout).
    let handshake = async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| msg(format!("hysteria open control stream: {e}")))?;
        let mut hello = vec![3u8]; // ProtocolVersion
        hello.extend_from_slice(&params.send_bps.to_be_bytes());
        hello.extend_from_slice(&params.receive_bps.to_be_bytes());
        hello.extend_from_slice(&(params.auth.len() as u16).to_be_bytes());
        hello.extend_from_slice(params.auth.as_bytes());
        send.write_all(&hello)
            .await
            .map_err(|e| msg(format!("hysteria write client hello: {e}")))?;
        let mut head = [0u8; 19];
        recv.read_exact(&mut head)
            .await
            .map_err(|e| msg(format!("hysteria read server hello: {e}")))?;
        let ok = head[0] == 1;
        let recv_bps = u64::from_be_bytes(head[9..17].try_into().unwrap());
        let message_len = u16::from_be_bytes([head[17], head[18]]) as usize;
        let mut message = vec![0u8; message_len];
        if message_len > 0 {
            recv.read_exact(&mut message)
                .await
                .map_err(|e| msg(format!("hysteria read server hello: {e}")))?;
        }
        if !ok {
            return Err(msg(format!(
                "remote error: {}",
                String::from_utf8_lossy(&message)
            )));
        }
        if recv_bps == 0 {
            return Err(msg("invalid receive bandwidth from server"));
        }
        Ok::<(), CoreError>(())
    };
    tokio::time::timeout(Duration::from_secs(10), handshake)
        .await
        .map_err(|_| msg("hysteria handshake timeout"))??;
    spawn_datagram_loop(cache, conn.clone(), QuicUdpKind::Hysteria1);
    *guard = Some(Established {
        _endpoint: endpoint,
        conn: conn.clone(),
        _h3_send: None,
        created_at: std::time::Instant::now(),
    });
    Ok(conn)
}

fn hy1_client_request(udp: bool, host: &str, port: u16) -> Vec<u8> {
    // sing-quic hysteria/protocol.go WriteClientRequest.
    let mut out = vec![u8::from(udp)];
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

pub async fn hysteria1_dial(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Hysteria1Params<'_>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let conn = hysteria1_conn(engine, cache, params, &target.inbound).await?;
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| msg(format!("hysteria open stream: {e}")))?;
    send.write_all(&hy1_client_request(false, &target.host, target.port))
        .await
        .map_err(|e| msg(format!("hysteria write request: {e}")))?;
    Ok(Box::pin(QuicStream::new_hy1(send, recv)))
}

pub async fn hysteria1_listen_packet(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Hysteria1Params<'_>,
    dst: &UdpAddr,
    inbound: &str,
) -> Result<Arc<QuicUdpSession>, CoreError> {
    let conn = hysteria1_conn(engine, cache, params, inbound).await?;
    if conn.max_datagram_size().is_none() {
        return Err(msg("UDP disabled by server"));
    }
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| msg(format!("hysteria open udp stream: {e}")))?;
    send.write_all(&hy1_client_request(true, &dst.host, dst.port))
        .await
        .map_err(|e| msg(format!("hysteria write udp request: {e}")))?;
    // ServerResponse: ok, session id, message.
    let mut head = [0u8; 7];
    recv.read_exact(&mut head)
        .await
        .map_err(|e| msg(format!("hysteria read udp response: {e}")))?;
    let ok = head[0] == 1;
    let session_id = u32::from_be_bytes(head[1..5].try_into().unwrap());
    let message_len = u16::from_be_bytes([head[5], head[6]]) as usize;
    let mut message = vec![0u8; message_len];
    if message_len > 0 {
        recv.read_exact(&mut message)
            .await
            .map_err(|e| msg(format!("hysteria read udp response: {e}")))?;
    }
    if !ok {
        return Err(msg(format!(
            "remote error: {}",
            String::from_utf8_lossy(&message)
        )));
    }
    // Hold stream: server closing it ends the session
    // (client.go ListenPacket hold goroutine).
    let (tx, rx) = mpsc::channel(64);
    cache
        .udp_sessions
        .lock()
        .unwrap()
        .insert(session_id, (conn.stable_id(), tx));
    let sessions = cache.udp_sessions.clone();
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 1024];
        loop {
            match recv.read(&mut buf).await {
                Ok(None) | Err(_) => break,
                Ok(_) => continue,
            }
        }
        sessions.lock().unwrap().remove(&session_id);
        drop(send);
    });
    Ok(Arc::new(QuicUdpSession {
        conn,
        kind: QuicUdpKind::Hysteria1,
        session_id,
        packet_id: AtomicU32::new(0),
        udp_stream: false,
        rx: tokio::sync::Mutex::new(rx),
        defrag: Mutex::new(HashMap::new()),
        sessions: cache.udp_sessions.clone(),
    }))
}

/// Naive QUIC mode connection (h3 CONNECT streams on one QUIC
/// connection, cached per outbound).
pub struct NaiveQuicParams<'a> {
    pub detour: Option<&'a str>,
    pub server: &'a str,
    pub server_port: u16,
    pub congestion_control: &'a str,
    pub stream_receive_window: Option<u64>,
    /// Effective connection window: connection_receive_window,
    /// or the deprecated quic_session_receive_window when the
    /// former is unset (protocol/naive/outbound.go).
    pub connection_receive_window: Option<u64>,
    pub connection_rotation_interval: Option<std::time::Duration>,
    pub tls: &'a TlsOptions,
    pub domain_resolver: Option<&'a DomainResolver>,
}

pub async fn naive_quic_dial(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &NaiveQuicParams<'_>,
    naive: &crate::outbound::naive::NaiveParams,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let mut guard = cache.established.lock().await;
    if guard.as_ref().is_none_or(|e| {
        e.conn.close_reason().is_some()
            || crate::outbound::naive::connection_expired(
                e.created_at,
                std::time::Instant::now(),
                params.connection_rotation_interval,
            )
    }) {
        // Rotated-out connection: dropping the cache entry
        // stops new streams; in-flight streams hold their
        // own h3 halves and drain on the old connection.
        *guard = None;
        let quic_options = QuicOptions {
            stream_receive_window: params.stream_receive_window,
            connection_receive_window: params.connection_receive_window,
            ..Default::default()
        };
        let dial = DialParams {
            server: params.server,
            server_port: params.server_port,
            domain_resolver: params.domain_resolver,
            tls: params.tls,
            quic: &quic_options,
            salamander_password: None,
            xplus_password: None,
            server_ports: &[],
            hop_interval: None,
            hop_interval_max: None,
            gecko: None,
            default_alpn: Some("h3"),
            congestion: params.congestion_control,
            brutal_bps: 0,
            detour: params.detour,
            hy2_defaults: false,
            early_data: false,
            brutal_debug: false,
            logger: None,
            log_tag: String::new(),
        };
        let (endpoint, conn, _accepted) = connect(engine, cache, &dial, &target.inbound).await?;
        let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(|e| msg(format!("naive http3: {e}")))?;
        runtime::spawn_scoped(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        *guard = Some(Established {
            _endpoint: endpoint,
            conn,
            _h3_send: Some(send_request),
            created_at: std::time::Instant::now(),
        });
    }
    let established = guard.as_mut().unwrap();
    let conn = established.conn.clone();
    let send_request = established._h3_send.as_mut().unwrap();
    crate::outbound::naive::naive_h3_dial(conn, naive, target, send_request).await
}

// ---- HTTP/3 opener for the HTTP outbound (transport/http/client_h3.go) ----

pub struct Http3Params<'a> {
    pub detour: Option<&'a str>,
    pub server: &'a str,
    pub server_port: u16,
    pub tls: &'a TlsOptions,
    pub quic: &'a QuicOptions,
    pub domain_resolver: Option<&'a DomainResolver>,
    pub congestion: &'a str,
    /// option/http.go ConnectionRotationInterval
    /// (transport/http client_h3.go rotateAt): the cached
    /// HTTP/3 connection stops taking new streams once
    /// this old.
    pub connection_rotation_interval: Option<std::time::Duration>,
}

pub enum Http3OpenError {
    /// QUIC/HTTP3 unavailable: caller marks broken + backoff,
    /// then version fallback (client_h3.go).
    Unavailable(CoreError),
    ExtendedConnectUnsupported,
    Other(CoreError),
}

/// Open one HTTP/3 CONNECT (plain, or extended connect-udp
/// when `extended_connect`) on the per-outbound cached QUIC
/// connection. ALPN defaults to h3, early data on (official
/// DialEarly). CONNECT-UDP rides capsules on the request
/// stream; the h3 crate has no datagram API (deviation, see
/// protocol.rs HttpClient).
pub async fn http3_open(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Http3Params<'_>,
    inbound: &str,
    mut request: http::Request<()>,
    extended_connect: bool,
    fast_open: bool,
) -> Result<BoxStream, Http3OpenError> {
    let mut guard = cache.established.lock().await;
    if guard.as_ref().is_none_or(|e| {
        e.conn.close_reason().is_some()
            || crate::outbound::naive::connection_expired(
                e.created_at,
                std::time::Instant::now(),
                params.connection_rotation_interval,
            )
    }) {
        // Rotated-out connection: dropping the cache entry
        // stops new streams; in-flight streams drain.
        *guard = None;
        let dial = DialParams {
            server: params.server,
            server_port: params.server_port,
            domain_resolver: params.domain_resolver,
            tls: params.tls,
            quic: params.quic,
            salamander_password: None,
            xplus_password: None,
            server_ports: &[],
            hop_interval: None,
            hop_interval_max: None,
            gecko: None,
            default_alpn: Some("h3"),
            congestion: params.congestion,
            brutal_bps: 0,
            detour: params.detour,
            hy2_defaults: false,
            early_data: true,
            brutal_debug: false,
            logger: None,
            log_tag: String::new(),
        };
        let (endpoint, conn, _accepted) = connect(engine, cache, &dial, inbound)
            .await
            .map_err(Http3OpenError::Unavailable)?;
        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true);
        builder.enable_datagram(true);
        let (mut driver, send_request) = builder
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(|e| Http3OpenError::Unavailable(msg(format!("http3: {e}"))))?;
        runtime::spawn_scoped(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        *guard = Some(Established {
            _endpoint: endpoint,
            conn,
            _h3_send: Some(send_request),
            created_at: std::time::Instant::now(),
        });
    }
    let established = guard.as_mut().unwrap();
    let send_request = established._h3_send.as_mut().unwrap();
    if extended_connect {
        // Wait for peer SETTINGS: Cow::Borrowed means they
        // arrived, Cow::Owned is the pre-SETTINGS default.
        use h3::ConnectionState as _;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let settings = send_request.settings();
            if matches!(settings, std::borrow::Cow::Borrowed(_)) {
                if !settings.enable_extended_connect() {
                    return Err(Http3OpenError::ExtendedConnectUnsupported);
                }
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(Http3OpenError::Unavailable(msg(
                    "http3: peer SETTINGS timeout",
                )));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        request
            .extensions_mut()
            .insert(h3::ext::Protocol::CONNECT_UDP);
    }
    let mut stream = send_request
        .send_request(request)
        .await
        .map_err(|e| Http3OpenError::Unavailable(msg(format!("http3 send request: {e}"))))?;
    if fast_open {
        // client_h3.go fast open: HEADERS sent, return now;
        // capsule writes flow immediately, response status is
        // verified in the background (handshake timeout) and a
        // rejection surfaces on the first read.
        let (mut send_half, mut recv_half) = stream.split();
        let (app, peer) = tokio::io::duplex(64 * 1024);
        let (app_read, app_write) = tokio::io::split(Box::pin(app) as BoxStream);
        let (mut peer_read, mut peer_write) = tokio::io::split(peer);
        runtime::spawn_scoped(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                use tokio::io::AsyncReadExt as _;
                match peer_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if send_half
                            .send_data(bytes::Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
            let _ = send_half.finish().await;
        });
        let handshake = async move {
            let response = tokio::time::timeout(Duration::from_secs(15), recv_half.recv_response())
                .await
                .map_err(|_| msg("http3 response: timeout"))?
                .map_err(|e| msg(format!("http3 response: {e}")))?;
            if response.status() != http::StatusCode::OK {
                return Err(crate::outbound::protocol::http_status_error(
                    response.status(),
                ));
            }
            runtime::spawn_scoped(async move {
                use tokio::io::AsyncWriteExt as _;
                while let Ok(Some(mut data)) = recv_half.recv_data().await {
                    use bytes::Buf as _;
                    let chunk = data.copy_to_bytes(data.remaining());
                    if peer_write.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                let _ = peer_write.shutdown().await;
            });
            Ok((app_read, Vec::new()))
        };
        return Ok(crate::outbound::protocol::fast_open_stream(
            app_write, handshake,
        ));
    }
    let response = stream
        .recv_response()
        .await
        .map_err(|e| Http3OpenError::Unavailable(msg(format!("http3 response: {e}"))))?;
    if response.status() != http::StatusCode::OK {
        return Err(Http3OpenError::Other(
            crate::outbound::protocol::http_status_error(response.status()),
        ));
    }
    let (mut send_half, mut recv_half) = stream.split();
    let (app, peer) = tokio::io::duplex(64 * 1024);
    let (mut peer_read, mut peer_write) = tokio::io::split(peer);
    runtime::spawn_scoped(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            use tokio::io::AsyncReadExt as _;
            match peer_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send_half
                        .send_data(bytes::Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
        let _ = send_half.finish().await;
    });
    runtime::spawn_scoped(async move {
        use tokio::io::AsyncWriteExt as _;
        while let Ok(Some(mut data)) = recv_half.recv_data().await {
            use bytes::Buf as _;
            let chunk = data.copy_to_bytes(data.remaining());
            if peer_write.write_all(&chunk).await.is_err() {
                return;
            }
        }
        let _ = peer_write.shutdown().await;
    });
    Ok(Box::pin(app))
}

#[cfg(test)]
mod tests {
    use super::*;
    use quic::quic::{salamander_decode, salamander_encode};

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
    fn quic_disable_sni_keeps_verify_name() {
        // X6 normal: disable_sni without insecure no longer errors;
        // real server_name passes through for verification/cache.
        let mut tls = TlsOptions {
            disable_sni: true,
            server_name: Some("example.com".into()),
            ..Default::default()
        };
        assert_eq!(quic_server_name(&tls, "1.2.3.4").unwrap(), "example.com");
        // Boundary: no server_name falls back to dial server.
        tls.server_name = None;
        assert_eq!(
            quic_server_name(&tls, "example.org").unwrap(),
            "example.org"
        );
        // Error: ECH+disable_sni over QUIC stays explicit.
        tls.ech = Some(option::EchOptions {
            enabled: true,
            ..Default::default()
        });
        assert!(quic_server_name(&tls, "example.org").is_err());
        // Config side: rustls SNI actually disabled, and only then.
        let mut plain = TlsOptions {
            disable_sni: true,
            ..Default::default()
        };
        let cfg = tls::tls::tls_client_config(&plain, "example.com", None).unwrap();
        assert!(!cfg.enable_sni);
        plain.disable_sni = false;
        let cfg = tls::tls::tls_client_config(&plain, "example.com", None).unwrap();
        assert!(cfg.enable_sni);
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
    fn hy1_response_parse() {
        // [ok=1][sessionID u32][msgLen u16][msg], then payload.
        let buf = [1u8, 0, 0, 0, 7, 0, 0, b'X'];
        assert_eq!(parse_hy1_response(&buf), Ok(Some(7)));
        assert_eq!(parse_hy1_response(&buf[..6]), Ok(None));
        let err = [0u8, 0, 0, 0, 0, 0, 3, b'b', b'a', b'd'];
        assert_eq!(
            parse_hy1_response(&err),
            Err("remote error: bad".to_string())
        );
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
    #[test]
    fn tls_config_cache_rotates_on_parameter_change() {
        // C-QUIC-5: same cache, changed server/TLS params
        // must rebuild instead of reusing the stale config.
        let cache = QuicCache::new();
        let tls = TlsOptions {
            enabled: true,
            insecure: true,
            ..Default::default()
        };
        let quic = QuicOptions::default();
        let params = |server: &'static str, tls: &'static TlsOptions| DialParams {
            server,
            server_port: 443,
            domain_resolver: None,
            tls,
            quic: Box::leak(Box::new(QuicOptions::default())),
            salamander_password: None,
            xplus_password: None,
            server_ports: &[],
            hop_interval: None,
            hop_interval_max: None,
            gecko: None,
            default_alpn: Some("h3"),
            congestion: "",
            brutal_bps: 0,
            brutal_debug: false,
            logger: None,
            log_tag: String::new(),
            detour: None,
            hy2_defaults: false,
            early_data: false,
        };
        let _ = quic;
        let tls: &'static TlsOptions = Box::leak(Box::new(tls));
        let first = tls_config_resolved(&cache, &params("a.example.com", tls), None).unwrap();
        let again = tls_config_resolved(&cache, &params("a.example.com", tls), None).unwrap();
        assert!(Arc::ptr_eq(&first, &again), "unchanged params hit cache");
        let changed = tls_config_resolved(&cache, &params("b.example.com", tls), None).unwrap();
        assert!(
            !Arc::ptr_eq(&first, &changed),
            "changed server must rebuild the TLS config"
        );
    }
}
