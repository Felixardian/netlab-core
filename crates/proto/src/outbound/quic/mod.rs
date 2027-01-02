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
//! (salamander). Hysteria2 selects the standard BBR profile when
//! unspecified, or Brutal at the negotiated upload rate. TUIC keeps
//! Quinn BBR for congestion_control=bbr. Chrome parrot TLS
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
use common::{DomainResolver, QuicOptions, TlsOptions};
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

mod hysteria;
#[allow(unused_imports)]
pub use hysteria::*;
mod tuic;
#[allow(unused_imports)]
pub use tuic::*;
mod udp_relay;
#[allow(unused_imports)]
pub use udp_relay::*;
mod naive;
#[allow(unused_imports)]
pub use naive::*;
mod h3_opener;
#[allow(unused_imports)]
pub use h3_opener::*;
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
    /// InterfaceUpdated (network switch): evict and
    /// close the cached connection — its UDP socket is
    /// pinned to the old network (no migration), so new
    /// streams/datagrams on it blackhole. UDP session
    /// registrations belong to that connection and go
    /// with it. Sync and best-effort on the established
    /// lock (held across an in-flight dial); the engine
    /// also orphans this cache on reset (map drain), so
    /// a contended lock cannot make a later dial reuse
    /// the connection. The cached TLS config is not
    /// network-pinned and stays.
    pub fn reset_network(&self) {
        if let Ok(mut guard) = self.established.try_lock() {
            if let Some(established) = guard.take() {
                established.conn.close(0u32.into(), b"network switch");
            }
        }
        self.udp_sessions.lock().unwrap().clear();
        *self.hy2_udp_enabled.lock().unwrap() = false;
    }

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
    /// Per-dial switch for Hysteria2 clients with an upload hint.
    hy2_upload: Option<Arc<quic::brutal::DynamicBrutalConfig>>,
    /// Hysteria v1 fixed rate in bits/sec; 0 = not brutal.
    brutal_bps: u64,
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
    if !p.hy2_defaults {
        // quic::DEFAULT_*_RECEIVE_WINDOW: static equivalent
        // of official quic-go flow-control auto-tuning
        // ceilings (perf B3); user values below override.
        t.stream_receive_window(
            quinn::VarInt::from_u64(quic::DEFAULT_STREAM_RECEIVE_WINDOW).unwrap(),
        );
        t.receive_window(quinn::VarInt::from_u64(quic::DEFAULT_CONNECTION_RECEIVE_WINDOW).unwrap());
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
        .and_then(common::parse_duration)
        .filter(|d| !d.is_zero())
    {
        t.keep_alive_interval(Some(d));
    }
    if let Some(d) = p
        .quic
        .idle_timeout
        .as_deref()
        .and_then(common::parse_duration)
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
    t.send_window(quic::DEFAULT_STREAM_RECEIVE_WINDOW);
    t.datagram_receive_buffer_size(Some(65_536));
    t.datagram_send_buffer_size(65_536);
    t.max_concurrent_uni_streams(quinn::VarInt::from_u64(100).unwrap());
    if let Some(upload) = &p.hy2_upload {
        t.congestion_controller_factory(upload.clone());
    } else if p.brutal_bps > 0 {
        // sing-quic hysteria/congestion Brutal (quic::brutal).
        t.congestion_controller_factory(Arc::new(quic::brutal::BrutalConfig {
            bps: p.brutal_bps,
            debug: false,
            logger: None,
            log_tag: String::new(),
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

/// A QUIC path always needs an IP in Quinn. With remote resolution
/// the packet relay owns the actual domain. The bookkeeping address
/// must never reach a socket. Preserve the port on each packet (hopping).
struct DomainRelay {
    inner: common::PacketConn,
    host: String,
}

impl common::PacketConnection for DomainRelay {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> common::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            self.inner
                .send_to(payload, &UdpAddr::new(self.host.clone(), dst.port))
                .await
        })
    }
    fn recv_from<'a>(&'a self) -> common::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let (src, data) = self.inner.recv_from().await?;
            Ok((UdpAddr::new(RELAY_IP.to_string(), src.port), data))
        })
    }
}

// Same non-routed bookkeeping address as http-client/src/http3.rs.
pub const RELAY_IP: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

pub fn remote_domain<'a>(
    server: &'a str,
    detour: Option<&str>,
    resolver: Option<&DomainResolver>,
) -> Option<&'a str> {
    (detour.is_some()
        && !common::is_ip(server)
        && !resolver.is_some_and(DomainResolver::explicit_for_detour))
    .then_some(server)
}

pub fn relay_packet(packet: common::PacketConn, host: Option<&str>) -> common::PacketConn {
    match host {
        Some(host) => Arc::new(DomainRelay {
            inner: packet,
            host: host.into(),
        }),
        None => packet,
    }
}

async fn connect(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    p: &DialParams<'_>,
    inbound: &str,
    resolve_on_detour: bool,
) -> Result<
    (
        quinn::Endpoint,
        quinn::Connection,
        Option<quinn::ZeroRttAccepted>,
    ),
    CoreError,
> {
    let domain = if resolve_on_detour {
        None
    } else {
        remote_domain(p.server, p.detour, p.domain_resolver)
    };
    let ips = if domain.is_some() {
        vec![RELAY_IP]
    } else {
        engine
            .resolve_server(p.server, p.domain_resolver, inbound)
            .await?
    };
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
        let packet = match p.detour {
            Some(detour) => {
                let dst = common::UdpAddr::new(
                    domain.map_or_else(|| ip.to_string(), str::to_owned),
                    p.server_port,
                );
                match engine.listen_packet_leaf(detour, &dst, inbound, 0).await {
                    Ok(packet) => Some(relay_packet(packet, domain)),
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                }
            }
            None => None,
        };
        let endpoint = match make_endpoint(remote, p, packet).await {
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

fn fixed_hy2_peer(p: &DialParams<'_>) -> bool {
    // Hysteria v1 shares the window defaults, but its protocol ALPN is
    // "hysteria". default_alpn is the protocol's constant, not the TLS override.
    cfg!(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "android"
    )) && p.hy2_defaults
        && p.default_alpn == Some("h3")
        && p.detour.is_none()
        && p.server_ports.is_empty()
        && p.salamander_password.is_none()
        && p.xplus_password.is_none()
        && p.gecko.is_none()
}

async fn make_endpoint(
    remote: SocketAddr,
    p: &DialParams<'_>,
    packet: Option<adapter::PacketConn>,
) -> Result<quinn::Endpoint, CoreError> {
    let runtime = quinn::default_runtime().ok_or_else(|| msg("quic: no async runtime"))?;
    let local = if remote.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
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
            // sing-quic hysteria2/client.go offerNew dials UDP for a fixed
            // peer. Connect only after bind/protect. A failure advances to
            // the next IP, just like any other endpoint creation error.
            if fixed_hy2_peer(p) {
                let mut udp = quic::quic::UdpSocketWrapper::connect(socket, remote)?;
                if !p.quic.disable_path_mtu_discovery {
                    udp.enable_mtu_discovery();
                }
                Arc::new(StdUdpSocket(Arc::new(udp)))
            } else {
                Arc::new(StdUdpSocket::new(tokio::net::UdpSocket::from_std(socket)?))
            }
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
    let socket = match &p.hy2_upload {
        Some(upload) => upload.handle.pace_socket(socket),
        None => socket,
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

/// tokio UdpSocket as quinn AsyncUdpSocket (no obfs):
/// delegates to the quic crate's batch socket
/// (recvmmsg receive, UDP_SEGMENT transmit).
#[derive(Debug)]
pub struct StdUdpSocket(pub Arc<quic::quic::UdpSocketWrapper>);

impl StdUdpSocket {
    pub fn new(socket: tokio::net::UdpSocket) -> Self {
        Self(Arc::new(quic::quic::UdpSocketWrapper::new(Arc::new(
            socket,
        ))))
    }
}

// As in quinn-udp's send(), a DF probe above the path MTU can fail
// locally. Let Quinn detect the loss. Never mask WouldBlock, a failure
// at the minimum QUIC size or a send error on a non-probing socket.
#[cfg(unix)]
fn mtu_loss(error: &std::io::Error, may_fragment: bool, datagram_size: usize) -> bool {
    !may_fragment && datagram_size > 1200 && error.raw_os_error() == Some(libc::EMSGSIZE)
}

impl quinn::AsyncUdpSocket for StdUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.0.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let result = self.0.try_send(transmit);
        #[cfg(unix)]
        if let Err(error) = &result {
            if mtu_loss(
                error,
                self.may_fragment(),
                transmit.segment_size.unwrap_or(transmit.contents.len()),
            ) {
                return Ok(());
            }
        }
        result
    }
    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.0.poll_recv(cx, bufs, meta)
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }
}

fn padding_string(min: usize, max: usize) -> Result<String, CoreError> {
    // sing-quic hysteria2/internal/protocol/padding.go.
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rand = vec![0u8; max];
    // Two bytes are needed even for the smaller 64..512 range.
    // Reject incomplete buckets to keep lengths and characters uniform.
    let random = |buf: &mut [u8]| {
        getrandom::fill(buf).map_err(|_| msg("hysteria2: padding randomness unavailable"))
    };
    let width = max - min;
    let limit = (1usize << 16) / width * width;
    let len = loop {
        let mut bytes = [0; 2];
        random(&mut bytes)?;
        let value = u16::from_be_bytes(bytes) as usize;
        if value < limit {
            break min + value % width;
        }
    };
    rand.truncate(len);
    let mut ready = 0;
    while ready < len {
        let start = ready;
        random(&mut rand[start..])?;
        for i in start..len {
            let value = rand[i] as usize;
            if value < 256 / CHARS.len() * CHARS.len() {
                rand[ready] = CHARS[value % CHARS.len()];
                ready += 1;
            }
        }
    }
    String::from_utf8(rand).map_err(|_| msg("hysteria2: invalid padding character"))
}

enum StreamResponse {
    Header { hy1: bool, pending: Vec<u8> },
    Payload(bytes::Bytes),
    Ready,
    Failed(std::io::ErrorKind),
}

/// QUIC bidi stream as AsyncRead+AsyncWrite. For hy2, the TCP
/// response header is consumed lazily on first read (official
/// clientConn.Read), buffering until it is complete.
pub struct QuicStream {
    // Retry with borrowed slices while Quinn has little or no write credit.
    vectored_backpressure: bool,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    response: StreamResponse,
}

impl QuicStream {
    pub fn new_server(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self::new(send, recv, false)
    }

    pub fn new_hy1(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            vectored_backpressure: false,
            send,
            recv,
            response: StreamResponse::Header {
                hy1: true,
                pending: Vec::new(),
            },
        }
    }

    fn new(send: quinn::SendStream, recv: quinn::RecvStream, hy2_response: bool) -> Self {
        Self {
            vectored_backpressure: false,
            send,
            recv,
            response: if hy2_response {
                StreamResponse::Header {
                    hy1: false,
                    pending: Vec::new(),
                }
            } else {
                StreamResponse::Ready
            },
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
        let message = String::from_utf8_lossy(&buf[msg_start..msg_end]);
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
        use std::io::{Error, ErrorKind};
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        // Do not re-interpret a rejected stream as raw data on the next
        // poll, or fabricate a second response to retain coalesced data.
        loop {
            match &mut this.response {
                StreamResponse::Ready => break,
                StreamResponse::Failed(kind) => {
                    return Poll::Ready(Err(Error::new(*kind, "quic: TCP response failed")));
                }
                StreamResponse::Payload(rest) => {
                    let n = rest.len().min(buf.remaining());
                    buf.put_slice(&rest.split_to(n));
                    if rest.is_empty() {
                        this.response = StreamResponse::Ready;
                    }
                    return Poll::Ready(Ok(()));
                }
                StreamResponse::Header { hy1, pending } => {
                    let parsed = if *hy1 {
                        parse_hy1_response(pending)
                    } else {
                        parse_hy2_response(pending)
                    };
                    match parsed {
                        Ok(Some(consumed)) => {
                            this.response = if pending.len() == consumed {
                                StreamResponse::Ready
                            } else {
                                let all = bytes::Bytes::from(std::mem::take(pending));
                                StreamResponse::Payload(all.slice(consumed..))
                            };
                        }
                        Ok(None) => {
                            let mut chunk = [0u8; 4096];
                            let mut read_buf = ReadBuf::new(&mut chunk);
                            if let Err(e) =
                                std::task::ready!(this.recv.poll_read_buf(cx, &mut read_buf))
                            {
                                this.response = StreamResponse::Failed(ErrorKind::Other);
                                return Poll::Ready(Err(Error::other(e.to_string())));
                            }
                            if read_buf.filled().is_empty() {
                                this.response = StreamResponse::Failed(ErrorKind::UnexpectedEof);
                                return Poll::Ready(Err(Error::new(
                                    ErrorKind::UnexpectedEof,
                                    "quic stream closed before TCP response",
                                )));
                            }
                            pending.extend_from_slice(read_buf.filled());
                        }
                        Err(message) => {
                            this.response = StreamResponse::Failed(ErrorKind::Other);
                            return Poll::Ready(Err(Error::other(message)));
                        }
                    }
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

// Match the TUN bridge's batch budget. No waiting for more slices, and no
// per-stream staging allocation. Quinn takes ownership of the gathered bytes.
const QUIC_WRITE_LIMIT: usize = 64 * 1024;

fn gather_write(slices: &[std::io::IoSlice<'_>]) -> Option<bytes::Bytes> {
    let first = slices.first()?;
    if first.len() >= QUIC_WRITE_LIMIT {
        return None;
    }
    let mut len = first.len();
    for part in &slices[1..] {
        len += part.len().min(QUIC_WRITE_LIMIT - len);
        if len == QUIC_WRITE_LIMIT {
            break;
        }
    }
    if len == first.len() {
        return None;
    }
    let mut buf = Vec::with_capacity(len);
    for part in slices {
        buf.extend_from_slice(&part[..part.len().min(len - buf.len())]);
        if buf.len() == len {
            break;
        }
    }
    Some(buf.into())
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

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        use std::future::Future;

        let Some(start) = bufs.iter().position(|b| !b.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        let bufs = &bufs[start..];
        if !self.vectored_backpressure {
            if let Some(data) = gather_write(bufs) {
                let len = data.len();
                let mut chunks = [data];
                // write_chunks is cancel-safe. Poll once: Pending consumed
                // nothing, and a partial write commits only the returned prefix.
                let result = {
                    let write = std::pin::pin!(self.send.write_chunks(&mut chunks));
                    write.poll(cx)
                };
                self.vectored_backpressure =
                    !matches!(&result, Poll::Ready(Ok(w)) if w.bytes == len);
                return result.map(|r| {
                    r.map(|w| w.bytes)
                        .map_err(|e| std::io::Error::other(e.to_string()))
                });
            }
        }
        let result = self.as_mut().poll_write(cx, &bufs[0]);
        self.vectored_backpressure = !matches!(result, Poll::Ready(Ok(n)) if n == bufs[0].len());
        result
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let _ = self.send.finish();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quic::quic::{salamander_decode, salamander_encode};

    #[test]
    fn quic_gather_preserves_order_and_caps_a_partial_last_slice() {
        use std::io::IoSlice;
        let empty = IoSlice::new(&[]);
        let small = IoSlice::new(b"ab");
        assert!(gather_write(&[]).is_none());
        assert!(gather_write(&[small, empty]).is_none());
        let full = vec![0x7b; QUIC_WRITE_LIMIT];
        let large = IoSlice::new(&full);
        assert!(gather_write(&[large, small]).is_none());
        let parts = [small, empty, IoSlice::new(b"cd"), large, small];
        let buf = gather_write(&parts).unwrap();
        assert_eq!(buf.len(), QUIC_WRITE_LIMIT);
        assert_eq!(&buf[..4], b"abcd");
        assert_eq!(&buf[4..], &full[4..]);
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn only_plain_fixed_hy2_connects_udp() {
        let tls = TlsOptions::default();
        let quic = QuicOptions::default();
        let mut p = DialParams {
            server: "localhost",
            server_port: 443,
            domain_resolver: None,
            tls: &tls,
            quic: &quic,
            salamander_password: None,
            xplus_password: None,
            server_ports: &[],
            hop_interval: None,
            hop_interval_max: None,
            gecko: None,
            default_alpn: Some("h3"),
            congestion: "bbr",
            hy2_upload: None,
            brutal_bps: 0,
            detour: None,
            hy2_defaults: true,
            early_data: true,
        };
        assert!(fixed_hy2_peer(&p));
        let remote = SocketAddr::from(([127, 0, 0, 1], 443));
        let endpoint = make_endpoint(remote, &p, None).await.unwrap();
        assert_eq!(endpoint.local_addr().unwrap().ip(), remote.ip());
        p.server_ports = &[443, 8443];
        assert!(!fixed_hy2_peer(&p));
        let hopping = make_endpoint(remote, &p, None).await.unwrap();
        assert!(hopping.local_addr().unwrap().ip().is_unspecified());
        p.server_ports = &[];
        p.detour = Some("relay");
        assert!(!fixed_hy2_peer(&p));
        p.detour = None;
        p.default_alpn = Some("hysteria");
        assert!(!fixed_hy2_peer(&p));
        p.default_alpn = Some("h3");
        p.hy2_defaults = false;
        assert!(!fixed_hy2_peer(&p));
        p.hy2_defaults = true;
        p.gecko = Some((100, 200));
        assert!(!fixed_hy2_peer(&p));
        p.gecko = None;
        let obfs = String::new();
        p.salamander_password = Some(&obfs);
        assert!(!fixed_hy2_peer(&p));
        p.salamander_password = None;
        p.xplus_password = Some(&obfs);
        assert!(!fixed_hy2_peer(&p));
    }

    #[cfg(unix)]
    #[test]
    fn mtu_loss_excludes_other_sockets_and_retryable_errors() {
        use std::io::Error;
        let large = Error::from_raw_os_error(libc::EMSGSIZE);
        assert!(mtu_loss(&large, false, 1452));
        assert!(!mtu_loss(&large, false, 1200));
        assert!(!mtu_loss(&large, true, 1452));
        for code in [libc::EAGAIN, libc::EINVAL, libc::ENETUNREACH] {
            assert!(!mtu_loss(&Error::from_raw_os_error(code), false, 1452));
        }
    }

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
        tls.ech = Some(common::EchOptions {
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
    fn batch101_hy2_response_bounds() {
        let mut msg = vec![0];
        varint_encode(2049, &mut msg);
        assert!(parse_hy2_response(&msg).is_err());
        let mut pad = vec![0, 0];
        varint_encode(4097, &mut pad);
        assert!(parse_hy2_response(&pad).is_err());
        let mut full = vec![0];
        varint_encode(2048, &mut full);
        full.resize(full.len() + 2048, 0);
        varint_encode(4096, &mut full);
        full.resize(full.len() + 4096, 0);
        let end = full.len();
        assert_eq!(parse_hy2_response(&full[..end - 1]), Ok(None));
        full.extend_from_slice(b"data");
        assert_eq!(parse_hy2_response(&full), Ok(Some(end)));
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
            hy2_upload: None,
            brutal_bps: 0,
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

    #[test]
    fn default_receive_windows_match_official_autotune_ceilings() {
        // Perf B3: non-hy2 defaults are the official quic-go
        // auto-tuning ceilings (6 MiB stream / 15 MiB
        // connection), not quinn's 1,250,000-byte stream
        // default with an unbounded connection window.
        // quinn TransportConfig has setters only; Debug
        // rendering carries the applied values.
        let tls: &'static TlsOptions = Box::leak(Box::new(TlsOptions::default()));
        let params = |quic: QuicOptions, hy2_defaults: bool| DialParams {
            server: "example.com",
            server_port: 443,
            domain_resolver: None,
            tls,
            quic: Box::leak(Box::new(quic)),
            salamander_password: None,
            xplus_password: None,
            server_ports: &[],
            hop_interval: None,
            hop_interval_max: None,
            gecko: None,
            default_alpn: Some("h3"),
            congestion: "",
            hy2_upload: None,
            brutal_bps: 0,
            detour: None,
            hy2_defaults,
            early_data: false,
        };
        let debug = format!(
            "{:?}",
            transport_config(&params(QuicOptions::default(), false)).unwrap()
        );
        assert!(debug.contains("stream_receive_window: 6291456"), "{debug}");
        assert!(debug.contains("receive_window: 15728640"), "{debug}");
        // User-configured windows still override the defaults.
        let user = QuicOptions {
            stream_receive_window: Some(1_048_576),
            connection_receive_window: Some(2_097_152),
            ..Default::default()
        };
        let debug = format!("{:?}", transport_config(&params(user, false)).unwrap());
        assert!(debug.contains("stream_receive_window: 1048576"), "{debug}");
        assert!(debug.contains("receive_window: 2097152"), "{debug}");
        // Hysteria2 keeps its official 8 MiB / 20 MiB defaults.
        let debug = format!(
            "{:?}",
            transport_config(&params(QuicOptions::default(), true)).unwrap()
        );
        assert!(debug.contains("stream_receive_window: 8388608"), "{debug}");
        assert!(debug.contains("receive_window: 20971520"), "{debug}");
    }
}

#[cfg(test)]
mod detour_regressions {
    use super::*;

    #[tokio::test]
    async fn batch98_remote_domain_hopping_keeps_the_wire_destination() {
        let (packet, inject, mut sent) = common::channel_pair();
        let relay = relay_packet(packet, Some("relay.invalid"));
        for port in [9000, 9001] {
            relay
                .send_to(b"probe", &UdpAddr::new(RELAY_IP.to_string(), port))
                .await
                .unwrap();
            let (dst, data) = sent.recv().await.unwrap();
            assert_eq!(dst.host, "relay.invalid");
            assert_eq!(dst.port, port);
            inject.send((dst, data)).await.unwrap();
            let (src, response) = relay.recv_from().await.unwrap();
            assert_eq!(src.ip(), Some(RELAY_IP));
            assert_eq!(src.port, port);
            assert_eq!(response, b"probe");
        }
    }

    #[test]
    fn batch98_inherited_server_is_not_an_explicit_detour_resolver() {
        let mut r = DomainResolver {
            explicit_server: false,
            server: Some("default".into()),
            strategy: Some("ipv4_only".into()),
            timeout: None,
            disable_cache: false,
            disable_optimistic_cache: false,
            rewrite_ttl: None,
            client_subnet: None,
        };
        assert_eq!(
            remote_domain("relay.invalid", Some("via"), Some(&r)),
            Some("relay.invalid")
        );
        assert_eq!(remote_domain("::1", Some("via"), Some(&r)), None);
        assert_eq!(remote_domain("relay.invalid", None, None), None);
        r.explicit_server = true;
        assert_eq!(remote_domain("relay.invalid", Some("via"), Some(&r)), None);
    }
}
