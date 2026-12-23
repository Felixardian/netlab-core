//! QUIC inbound servers: hysteria2, tuic, naive (h3).
//!
//! Reference (official): sing-quic `hysteria2/server.go`
//! (HTTP/3 auth POST /auth, status 233 + Hysteria-UDP header,
//! masquerade for other requests, TCP stream type 0x401,
//! UDP datagram sessions), `tuic/server.go` (uni-stream
//! authenticate with TLS exporter token, bi-stream connect,
//! packet datagrams / uni streams, heartbeat), protocol/naive
//! inbound (h2/h3 CONNECT).
//!
//! Hy2 server-side brutal is applied per-connection after
//! auth: each accepted connection gets its own
//! `quic::brutal::DynamicBrutalHandle` (BBR-profile
//! fallback) and the auth handler switches it to Brutal at
//! the negotiated rate with the inbound `brutal_debug` flag
//! (sing-quic `hysteria2/server.go`). Deviations (explicit):
//! hy2
//! masquerade string/file/proxy forms are served (proxy:
//! `masquerade_proxy`, HTTP/1.1 upstream, buffered bodies).

use super::server::{forward_udp, relay_routed, relay_routed_full, target_of};
use adapter::DialContext;
use adapter::ReplySink;
use common::{msg, BoxStream, CoreError, UdpAddr};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// sing-quic qtls.ApplyQUICOptions (quic.go): every QUICOptions
/// field lands on the server config; unset fields keep the
/// protocol defaults already present.
fn server_transport_base(quic: &common::QuicOptions) -> Result<quinn::TransportConfig, CoreError> {
    let mut t = quinn::TransportConfig::default();
    t.datagram_receive_buffer_size(Some(65_536));
    t.datagram_send_buffer_size(65_536);
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u64(1024).unwrap());
    t.max_concurrent_uni_streams(quinn::VarInt::from_u64(1024).unwrap());
    // hysteria DefaultKeepAlivePeriod; keep_alive_period
    // overrides it (ApplyQUICOptions KeepAlivePeriod > 0).
    let keep_alive = quic
        .keep_alive_period
        .as_deref()
        .and_then(common::parse_duration)
        .filter(|d| !d.is_zero())
        .unwrap_or(std::time::Duration::from_secs(10));
    t.keep_alive_interval(Some(keep_alive));
    if let Some(w) = quic.stream_receive_window.filter(|w| *w > 0) {
        if let Ok(v) = quinn::VarInt::from_u64(w) {
            t.stream_receive_window(v);
        }
    }
    if let Some(w) = quic.connection_receive_window.filter(|w| *w > 0) {
        if let Ok(v) = quinn::VarInt::from_u64(w) {
            t.receive_window(v);
        }
    }
    if quic.max_concurrent_streams > 0 {
        if let Ok(v) = quinn::VarInt::from_u64(quic.max_concurrent_streams as u64) {
            t.max_concurrent_bidi_streams(v);
        }
    }
    if let Some(d) = quic
        .idle_timeout
        .as_deref()
        .and_then(common::parse_duration)
        .filter(|d| !d.is_zero())
    {
        if let Ok(timeout) = quinn::IdleTimeout::try_from(d) {
            t.max_idle_timeout(Some(timeout));
        }
    }
    if quic.initial_packet_size > 0 {
        let mtu = u16::try_from(quic.initial_packet_size)
            .ok()
            .filter(|m| *m >= 1200)
            .ok_or_else(|| msg("initial_packet_size must be at least 1200"))?;
        t.initial_mtu(mtu);
    }
    if quic.disable_path_mtu_discovery {
        t.mtu_discovery_config(None);
    }
    Ok(t)
}

fn server_transport(
    quic: &common::QuicOptions,
    congestion: &str,
) -> Result<quinn::TransportConfig, CoreError> {
    let mut t = server_transport_base(quic)?;
    match congestion {
        "bbr" => {
            t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        "new_reno" => {
            t.congestion_controller_factory(Arc::new(quinn::congestion::NewRenoConfig::default()));
        }
        // xhttp h3 force-brutal (h3.go applyH3CongestionControl
        // on the server connection too): "brutal:<bytes/s>".
        _ if congestion.starts_with("bbr-profile:") => {
            if let Some(profile) =
                quic::bbr_profile::parse_profile(&congestion["bbr-profile:".len()..])
            {
                t.congestion_controller_factory(Arc::new(quic::bbr_profile::BbrProfileConfig {
                    profile,
                }));
            }
        }
        _ if congestion.starts_with("brutal:") => {
            if let Ok(bytes_per_sec) = congestion["brutal:".len()..].parse::<u64>() {
                t.congestion_controller_factory(Arc::new(quic::brutal::BrutalConfig {
                    bps: bytes_per_sec.saturating_mul(8),
                    debug: false,
                    logger: None,
                    log_tag: String::new(),
                }));
            }
        }
        _ => {}
    }
    Ok(t)
}

/// Build a QUIC server endpoint on `bind` (salamander obfs when
/// `obfs_password` is set).
#[allow(clippy::too_many_arguments)]
pub async fn quic_endpoint(
    bind: SocketAddr,
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    quic: &common::QuicOptions,
    allow_early_data: bool,
    obfs_password: Option<&str>,
    xplus_password: Option<&str>,
    congestion: &str,
    gecko: Option<(usize, usize)>,
) -> Result<quinn::Endpoint, CoreError> {
    Ok(quic_endpoint_and_config(
        bind,
        tls,
        default_alpn,
        quic,
        allow_early_data,
        obfs_password,
        xplus_password,
        congestion,
        gecko,
    )
    .await?
    .0)
}

/// `quic_endpoint` plus the server-config template, for
/// callers that accept per-connection configs (hy2 brutal).
#[allow(clippy::too_many_arguments)]
pub async fn quic_endpoint_and_config(
    bind: SocketAddr,
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    quic: &common::QuicOptions,
    allow_early_data: bool,
    obfs_password: Option<&str>,
    xplus_password: Option<&str>,
    congestion: &str,
    gecko: Option<(usize, usize)>,
) -> Result<(quinn::Endpoint, quinn::ServerConfig), CoreError> {
    let server_config = quic_server_config(tls, default_alpn, quic, congestion, allow_early_data)?;
    let socket: Arc<dyn quinn::AsyncUdpSocket> = match (obfs_password, xplus_password) {
        (Some(password), _) => Arc::new(quic::quic::SalamanderSocket::new(
            Arc::new(quic::quic::UdpSocketWrapper::new(Arc::new(
                net::bind_udp(bind).await?,
            ))),
            password.as_bytes().to_vec(),
            gecko,
        )),
        (None, Some(password)) => Arc::new(quic::quic::XPlusSocket {
            socket: Arc::new(quic::quic::UdpSocketWrapper::new(Arc::new(
                net::bind_udp(bind).await?,
            ))),
            key: password.as_bytes().to_vec(),
        }),
        (None, None) => {
            // Listener socket: honor the listen options the
            // caller scoped (netns/bind_interface/mark), like
            // common/listener ListenPacket; no egress protect.
            let socket = net::bind_udp_listener(bind, &net::current_dialer_options()).await?;
            Arc::new(crate::outbound::quic::StdUdpSocket::new(socket))
        }
    };
    let endpoint = quic_endpoint_with_socket(socket, server_config.clone())?;
    Ok((endpoint, server_config))
}

/// QUIC server endpoint on a caller-built socket stack (hy2
/// realm: raw -> RealmSocket demux -> obfs -> QUIC).
pub fn quic_endpoint_with_socket(
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    server_config: quinn::ServerConfig,
) -> Result<quinn::Endpoint, CoreError> {
    let runtime = quinn::default_runtime().ok_or_else(|| msg("quic: no async runtime"))?;
    Ok(quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        runtime,
    )?)
}

/// Server config half of `quic_endpoint`, for callers building
/// their own socket stack (realm).
pub fn quic_server_config(
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    quic: &common::QuicOptions,
    congestion: &str,
    allow_early_data: bool,
) -> Result<quinn::ServerConfig, CoreError> {
    if tls.kernel_tx || tls.kernel_rx {
        return Err(msg(
            "tls kernel_tx/kernel_rx (kTLS) is not supported on QUIC inbounds (TCP only)",
        ));
    }
    if tls.ech_enabled {
        // Official serves ECH over QUIC via Go crypto/tls
        // (common/tls/ech_quic.go); quinn/rustls has no server
        // ECH, so the hand-written flight runs as a custom
        // quinn crypto session (quic::ech_quic): ECH
        // accepted/rejected with retry_configs, client
        // authentication and certificate providers included.
        // No 0-RTT acceptance (no session tickets issued).
        let crypto = quic::ech_quic::EchQuicServerConfig::new(tls, default_alpn)?;
        let mut server_config = quinn::ServerConfig::with_crypto(crypto);
        server_config.transport_config(Arc::new(server_transport(quic, congestion)?));
        return Ok(server_config);
    }
    let mut config = (*tls::tls::tls_server_config(tls, default_alpn)?).clone();
    // 0-RTT acceptance is per-protocol (quic-go Allow0RTT):
    // tuic zero_rtt_handshake, naive/http h3 always; hy2/hy1/
    // v2rayquic/xhttp never. rustls max_early_data_size=0
    // rejects early data and issues no 0-RTT-capable ticket.
    config.max_early_data_size = if allow_early_data { u32::MAX } else { 0 };
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(config))
        .map_err(|e| msg(format!("quic server tls: {e}")))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(Arc::new(server_transport(quic, congestion)?));
    Ok(server_config)
}

fn quic_stream(send: quinn::SendStream, recv: quinn::RecvStream) -> BoxStream {
    Box::pin(crate::outbound::quic::QuicStream::new_server(send, recv))
}

// ---- hysteria2 server ----

pub struct Hy2ServerParams {
    pub users: Vec<common::NamedUser>,
    pub masquerade: Option<common::Masquerade>,
    pub udp_timeout: std::time::Duration,
    /// option/hysteria2.go Hysteria2InboundOptions bandwidth:
    /// up_mbps = server send cap, down_mbps = server receive
    /// rate advertised as auth-response `Hysteria-CC-RX`
    /// (protocol/hysteria2/inbound.go SendBPS/ReceiveBPS).
    pub up_mbps: i64,
    pub down_mbps: i64,
    pub ignore_client_bandwidth: bool,
    pub brutal_debug: bool,
    pub bbr_profile: String,
    pub quic: common::QuicOptions,
    /// Template cloned per accepted connection so each gets
    /// its own dynamic-brutal transport config.
    pub server_config: quinn::ServerConfig,
}

/// sing-quic hysteria/protocol.go MbpsToBps (bytes/s).
const HY2_MBPS_TO_BPS: u64 = 125_000;

/// Server sender rate after auth (sing-quic
/// `hysteria2/server.go` bandwidth negotiation): Brutal at
/// min(client `Hysteria-CC-RX`, server up cap), BBR-profile
/// fallback when the client declares no rate.
/// `ignore_client_bandwidth` disregards the client's hint:
/// Brutal at the server up rate when set, BBR otherwise
/// (option/hysteria2.go ignore_client_bandwidth). Returns
/// bits/s for the Brutal sender.
pub fn hy2_server_brutal_bps(
    up_mbps: i64,
    client_cc_rx_bytes: u64,
    ignore_client_bandwidth: bool,
) -> Option<u64> {
    let up_bytes = (up_mbps.max(0) as u64).saturating_mul(HY2_MBPS_TO_BPS);
    let rate_bytes = if ignore_client_bandwidth {
        up_bytes
    } else if client_cc_rx_bytes == 0 {
        0
    } else if up_bytes > 0 {
        client_cc_rx_bytes.min(up_bytes)
    } else {
        client_cc_rx_bytes
    };
    (rate_bytes > 0).then(|| rate_bytes.saturating_mul(8))
}

/// Auth-response `Hysteria-CC-RX`: server receive rate in
/// bytes/s, 0 = unlimited / use BBR (ignore_client_bandwidth
/// with no server bandwidth commands BBR).
pub fn hy2_server_cc_rx(down_mbps: i64) -> u64 {
    (down_mbps.max(0) as u64).saturating_mul(HY2_MBPS_TO_BPS)
}

fn hy2_fallback_factory(
    bbr_profile: &str,
) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
    // Official default congestion is BBR (standard profile);
    // an explicit bbr_profile uses the profile sender.
    match quic::bbr_profile::parse_profile(bbr_profile) {
        Some(profile) if !bbr_profile.is_empty() => {
            Arc::new(quic::bbr_profile::BbrProfileConfig { profile })
        }
        _ => Arc::new(quinn::congestion::BbrConfig::default()),
    }
}

pub async fn serve_hysteria2(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    params: Hy2ServerParams,
) {
    let params = Arc::new(params);
    while let Some(incoming) = endpoint.accept().await {
        let engine = engine.clone();
        let tag = tag.clone();
        let params = params.clone();
        // Per-connection congestion: fresh dynamic-brutal
        // handle + cloned server config, switched by the auth
        // handler once Hysteria-CC-RX is known (逐连接).
        let handle = quic::brutal::DynamicBrutalHandle::new();
        let mut transport = match server_transport_base(&params.quic) {
            Ok(transport) => transport,
            Err(e) => {
                engine.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("inbound", "hysteria2", &tag),
                    format!("hysteria2 inbound[{tag}] transport config error: {e}"),
                );
                continue;
            }
        };
        transport.congestion_controller_factory(Arc::new(quic::brutal::DynamicBrutalConfig {
            fallback: hy2_fallback_factory(&params.bbr_profile),
            handle: handle.clone(),
            logger: engine.logger(),
            log_tag: common::instance_log_tag("inbound", "hysteria2", &tag),
        }));
        let mut server_config = params.server_config.clone();
        server_config.transport_config(Arc::new(transport));
        let source = incoming.remote_address();
        let connecting = match incoming.accept_with(Arc::new(server_config)) {
            Ok(connecting) => connecting,
            Err(e) => {
                engine.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("inbound", "hysteria2", &tag),
                    format!("hysteria2 inbound[{tag}] accept error: {e}"),
                );
                continue;
            }
        };
        runtime::spawn_scoped(async move {
            if let Err(e) =
                hy2_connection(engine.clone(), connecting, source, &tag, &params, handle).await
            {
                engine.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("inbound", "hysteria2", &tag),
                    format!("hysteria2 inbound[{tag}] connection error: {e}"),
                );
            }
        });
    }
}

async fn hy2_connection(
    engine: Arc<dyn DialContext>,
    connecting: quinn::Connecting,
    source: SocketAddr,
    tag: &str,
    params: &Hy2ServerParams,
    brutal: quic::brutal::DynamicBrutalHandle,
) -> Result<(), CoreError> {
    let conn = connecting
        .await
        .map_err(|e| msg(format!("hysteria2 accept: {e}")))?;
    // HTTP/3 auth + masquerade on the same connection; TCP
    // streams (0x401) and UDP datagrams run beside it. h3 owns
    // stream acceptance, so raw bi streams must be claimed
    // before h3 sees them: official sing-quic demuxes by stream
    // type varint. h3-quinn accepts all bi streams; a 0x401
    // stream would surface as an h3 request error. To avoid
    // that, we accept bi streams ourselves and only hand the
    // auth request stream handling to a minimal h3 frame parser
    // is too much; instead run h3 server and accept that raw
    // TCP streams arrive through `conn.accept_bi` racing h3.
    // In practice h3's connection driver accepts streams as
    // they arrive, so we must NOT use h3 here.
    hy2_connection_raw(engine, conn, tag, source, params, brutal).await
}

async fn hy2_connection_raw(
    engine: Arc<dyn DialContext>,
    conn: quinn::Connection,
    tag: &str,
    source: SocketAddr,
    params: &Hy2ServerParams,
    brutal: quic::brutal::DynamicBrutalHandle,
) -> Result<(), CoreError> {
    // Auth state shared with stream handlers.
    let auth = Arc::new(tokio::sync::Mutex::new(None::<Option<String>>));
    // UDP datagram loop (only forwards after auth).
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let udp_timeout = params.udp_timeout;
        runtime::spawn_scoped(async move {
            while let Ok(datagram) = conn.read_datagram().await {
                let Some(auth_user) = auth.lock().await.clone() else {
                    continue;
                };
                let Ok((session_id, message)) = crate::outbound::quic::hy2_udp_unpack(&datagram)
                else {
                    continue;
                };
                if message.fragment_total > 1 {
                    // Fragment reassembly is a client-side
                    // concern for large packets; server forwards
                    // single-fragment packets only (deviation:
                    // fragmented client UDP is dropped).
                    continue;
                }
                let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                {
                    let conn = conn.clone();
                    runtime::spawn_scoped(async move {
                        while let Some((src, data)) = reply_rx.recv().await {
                            let packet = crate::outbound::quic::hy2_udp_pack(
                                session_id,
                                message.packet_id,
                                0,
                                1,
                                &src,
                                &data,
                            );
                            let _ = conn.send_datagram(bytes::Bytes::from(packet));
                        }
                    });
                }
                let _ = forward_udp(
                    &engine,
                    &tag,
                    source,
                    &message.destination,
                    &message.data,
                    udp_timeout,
                    ReplySink::Channel(reply_tx),
                    auth_user.as_deref(),
                )
                .await;
            }
        });
    }
    // HTTP/3 control stream SETTINGS advertising QPACK
    // dynamic-table capacity/blocked streams (RFC 9114
    // §6.2.1, RFC 9204 §5), plus our QPACK decoder stream
    // for acknowledgment instructions.
    let qpack = QpackPeer::new();
    {
        let control_conn = conn.clone();
        let qpack = qpack.clone();
        runtime::spawn_scoped(async move {
            if let Ok(mut send) = control_conn.open_uni().await {
                let mut settings = Vec::new();
                quic::quic::varint_encode(0x01, &mut settings);
                quic::quic::varint_encode(quic::qpack::QPACK_MAX_TABLE_CAPACITY, &mut settings);
                quic::quic::varint_encode(0x07, &mut settings);
                quic::quic::varint_encode(quic::qpack::QPACK_BLOCKED_STREAMS, &mut settings);
                let mut frame = vec![0x00];
                quic::quic::varint_encode(0x04, &mut frame);
                quic::quic::varint_encode(settings.len() as u64, &mut frame);
                frame.extend_from_slice(&settings);
                let _ = send.write_all(&frame).await;
                // Hold the control stream open for the connection.
                std::future::pending::<()>().await;
            }
        });
        let conn = conn.clone();
        runtime::spawn_scoped(async move {
            if let Ok(mut send) = conn.open_uni().await {
                // QPACK decoder stream type 0x03.
                if send.write_all(&[0x03]).await.is_ok() {
                    *qpack.decoder_send.lock().await = Some(send);
                    qpack.flush().await;
                }
            }
        });
    }
    // Uni streams: feed the QPACK encoder stream (type 0x02)
    // into the decoder, drain control/decoder streams.
    {
        let conn = conn.clone();
        let qpack = qpack.clone();
        runtime::spawn_scoped(async move {
            while let Ok(mut recv) = conn.accept_uni().await {
                let qpack = qpack.clone();
                runtime::spawn_scoped(async move {
                    let mut buf = [0u8; 4096];
                    let mut stream_type: Option<u64> = None;
                    let mut pending: Vec<u8> = Vec::new();
                    while let Ok(Some(n)) = recv.read(&mut buf).await {
                        if stream_type.is_none() {
                            pending.extend_from_slice(&buf[..n]);
                            // Stream type is a QUIC varint; the
                            // h3 types we care about are < 64.
                            if pending[0] >= 0x40 {
                                stream_type = Some(u64::MAX);
                                pending.clear();
                                continue;
                            }
                            stream_type = Some(pending[0] as u64);
                            pending.drain(..1);
                            if stream_type == Some(0x02) && !pending.is_empty() {
                                let data = std::mem::take(&mut pending);
                                let _ = qpack.decoder.lock().await.feed_encoder(&data);
                                qpack.flush().await;
                            }
                            continue;
                        }
                        if stream_type == Some(0x02) {
                            let _ = qpack.decoder.lock().await.feed_encoder(&buf[..n]);
                            qpack.flush().await;
                        }
                    }
                });
            }
        });
    }
    loop {
        let (send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| msg(format!("hysteria2 accept stream: {e}")))?;
        // Peek the first varint: 0x401 = TCP request, otherwise
        // an h3 request stream (HEADERS frame type 0x01).
        let mut first = [0u8; 1];
        if recv.read_exact(&mut first).await.is_err() {
            continue;
        }
        let engine = engine.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let users = params.users.clone();
        let masquerade = params.masquerade.clone();
        let brutal = brutal.clone();
        let (up_mbps, down_mbps, ignore_client_bandwidth, brutal_debug) = (
            params.up_mbps,
            params.down_mbps,
            params.ignore_client_bandwidth,
            params.brutal_debug,
        );
        let qpack = qpack.clone();
        let stream_id = send.id().index() * 4;
        runtime::spawn_scoped(async move {
            if first[0] == 0x44 {
                // 0x401 varint starts 0x44 0x01.
                let mut second = [0u8; 1];
                if recv.read_exact(&mut second).await.is_err() || second[0] != 0x01 {
                    return;
                }
                if let Err(e) =
                    hy2_tcp_stream(engine.clone(), send, recv, &tag, source, &auth).await
                {
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("inbound", "hysteria2", &tag),
                        format!("hysteria2 inbound[{tag}] tcp stream error: {e}"),
                    );
                }
            } else {
                if let Err(e) = hy2_h3_request(
                    send,
                    recv,
                    first[0],
                    &users,
                    &masquerade,
                    &auth,
                    &qpack,
                    stream_id,
                    &brutal,
                    (up_mbps, down_mbps, ignore_client_bandwidth, brutal_debug),
                )
                .await
                {
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("inbound", "hysteria2", &tag),
                        format!("hysteria2 inbound[{tag}] h3 request error: {e}"),
                    );
                }
            }
        });
    }
}

async fn read_varint(recv: &mut quinn::RecvStream) -> Result<u64, CoreError> {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let len = 1usize << (first[0] >> 6);
    let mut buf = vec![first[0] & 0x3f];
    if len > 1 {
        let mut rest = vec![0u8; len - 1];
        recv.read_exact(&mut rest)
            .await
            .map_err(|e| msg(format!("quic stream read: {e}")))?;
        buf.extend_from_slice(&rest);
    }
    let mut value = 0u64;
    for byte in buf {
        value = (value << 8) | byte as u64;
    }
    Ok(value)
}

/// Read an h3 request body: DATA frames until stream FIN (or
/// until the declared content-length is satisfied, for clients
/// that keep the stream open). Trailers/unknown frames are
/// skipped. Bodies over the masquerade proxy cap error out.
async fn read_h3_body(
    recv: &mut quinn::RecvStream,
    expected: Option<usize>,
) -> Result<Vec<u8>, CoreError> {
    if expected == Some(0) {
        return Ok(Vec::new());
    }
    let cap = super::masquerade_proxy::MAX_BODY;
    if expected.is_some_and(|length| length > cap) {
        return Err(msg("hysteria2 h3: request body too large"));
    }
    let mut body = Vec::new();
    loop {
        // Frame type varint; clean FIN at a frame boundary
        // ends the body.
        let mut first = [0u8; 1];
        match recv.read(&mut first).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => return Err(msg(format!("quic stream read: {e}"))),
        }
        let frame_type = read_varint_rest(recv, first[0]).await?;
        let frame_len = read_varint(recv).await? as usize;
        if frame_type == 0x00 {
            if body.len() + frame_len > cap {
                return Err(msg("hysteria2 h3: request body too large"));
            }
            let start = body.len();
            body.resize(start + frame_len, 0);
            recv.read_exact(&mut body[start..])
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            if expected.is_some_and(|length| body.len() >= length) {
                body.truncate(expected.unwrap());
                break;
            }
        } else {
            // Trailers (HEADERS 0x01) / unknown frames: discard.
            if frame_len > 16 * 1024 * 1024 {
                return Err(msg("hysteria2 h3: frame too large"));
            }
            let mut remaining = frame_len;
            let mut scratch = [0u8; 8192];
            while remaining > 0 {
                let take = remaining.min(scratch.len());
                recv.read_exact(&mut scratch[..take])
                    .await
                    .map_err(|e| msg(format!("quic stream read: {e}")))?;
                remaining -= take;
            }
        }
    }
    if expected.is_some_and(|length| body.len() < length) {
        return Err(msg("hysteria2 h3: truncated request body"));
    }
    Ok(body)
}

async fn read_varint_rest(recv: &mut quinn::RecvStream, first: u8) -> Result<u64, CoreError> {
    let len = 1usize << (first >> 6);
    let mut value = (first & 0x3f) as u64;
    for _ in 1..len {
        let mut byte = [0u8; 1];
        recv.read_exact(&mut byte)
            .await
            .map_err(|e| msg(format!("quic stream read: {e}")))?;
        value = (value << 8) | byte[0] as u64;
    }
    Ok(value)
}

async fn hy2_tcp_stream(
    engine: Arc<dyn DialContext>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    tag: &str,
    source: SocketAddr,
    auth: &Arc<tokio::sync::Mutex<Option<Option<String>>>>,
) -> Result<(), CoreError> {
    let auth_user = {
        let guard = auth.lock().await;
        match &*guard {
            Some(user) => user.clone(),
            None => {
                // Not authenticated: official closes the stream.
                let _ = send.finish();
                return Err(msg("hysteria2: tcp stream before auth"));
            }
        }
    };
    let address_len = read_varint(&mut recv).await? as usize;
    if address_len > 2048 {
        return Err(msg("hysteria2: invalid address length"));
    }
    let mut address = vec![0u8; address_len];
    recv.read_exact(&mut address)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let padding_len = read_varint(&mut recv).await? as usize;
    if padding_len > 4096 {
        return Err(msg("hysteria2: invalid padding length"));
    }
    let mut padding = vec![0u8; padding_len];
    recv.read_exact(&mut padding)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let address = String::from_utf8_lossy(&address).into_owned();
    let (host, port) = common::split_host_port(&address, 0);
    let target = target_of(tag, host, port, "tcp", Some(source), auth_user);
    // Response is written by relay reply callback after route
    // decision; dial failure writes status 1 + message.
    let stream = quic_stream(send, recv);
    relay_routed_full(
        engine,
        stream,
        target,
        Vec::new(),
        |mut s| async move {
            let mut response = vec![0u8];
            quic::quic::varint_encode(0, &mut response);
            quic::quic::varint_encode(0, &mut response);
            s.write_all(&response).await?;
            Ok(s)
        },
        |mut s| async move {
            let mut response = vec![1u8];
            let message = b"dial failed";
            quic::quic::varint_encode(message.len() as u64, &mut response);
            response.extend_from_slice(message);
            quic::quic::varint_encode(0, &mut response);
            let _ = s.write_all(&response).await;
            Ok(s)
        },
    )
    .await
}

/// Per-connection QPACK decoder + decoder-stream sender
/// (quic::qpack dynamic table).
#[derive(Clone)]
struct QpackPeer {
    decoder: Arc<tokio::sync::Mutex<quic::qpack::QpackDecoder>>,
    decoder_send: Arc<tokio::sync::Mutex<Option<quinn::SendStream>>>,
}

impl QpackPeer {
    fn new() -> Self {
        Self {
            decoder: Arc::new(tokio::sync::Mutex::new(quic::qpack::QpackDecoder::new())),
            decoder_send: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    async fn flush(&self) {
        let instructions = self.decoder.lock().await.take_decoder_instructions();
        if instructions.is_empty() {
            return;
        }
        if let Some(send) = self.decoder_send.lock().await.as_mut() {
            let _ = send.write_all(&instructions).await;
        }
    }

    async fn decode(
        &self,
        block: &[u8],
        stream_id: u64,
    ) -> Result<Vec<(String, String)>, CoreError> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            {
                let mut decoder = self.decoder.lock().await;
                if decoder.required_insert_count(block)? <= decoder.insert_count() {
                    let headers = decoder.decode(block, Some(stream_id))?;
                    drop(decoder);
                    self.flush().await;
                    return Ok(headers);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(msg("qpack: header block blocked on encoder stream"));
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

/// Masquerade file mode (official http.FileServer):
/// percent-decoded path, directory serves index.html or a
/// listing, symlink escape outside the root is refused.
/// Returns (status, content-type, body).
fn masquerade_file(directory: &str, path: &str) -> (u16, &'static str, Vec<u8>) {
    fn percent_decode(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let hex = if bytes[i] == b'%' && i + 2 < bytes.len() {
                u8::from_str_radix(&value[i + 1..i + 3], 16).ok()
            } else {
                None
            };
            if let Some(hex) = hex {
                out.push(hex);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    let decoded = percent_decode(path.split('?').next().unwrap_or(path));
    let rel = decoded.trim_start_matches('/');
    if rel.split('/').any(|part| part == "..") {
        return (404, "text/plain; charset=utf-8", Vec::new());
    }
    let root = std::path::Path::new(directory);
    let Ok(root_canonical) = root.canonicalize() else {
        return (404, "text/plain; charset=utf-8", Vec::new());
    };
    let target = root.join(rel);
    let Ok(canonical) = target.canonicalize() else {
        return (404, "text/plain; charset=utf-8", Vec::new());
    };
    if !canonical.starts_with(&root_canonical) {
        return (404, "text/plain; charset=utf-8", Vec::new());
    }
    if canonical.is_dir() {
        let index = canonical.join("index.html");
        if let Ok(content) = std::fs::read(&index) {
            return (200, "text/html; charset=utf-8", content);
        }
        // Go FileServer directory listing.
        let mut entries: Vec<String> = Vec::new();
        if let Ok(read_dir) = std::fs::read_dir(&canonical) {
            for entry in read_dir.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let suffix = if entry.path().is_dir() { "/" } else { "" };
                entries.push(format!(
                    "<li><a href=\"{name}{suffix}\">{name}{suffix}</a></li>"
                ));
            }
        }
        entries.sort();
        let body = format!(
            "<!doctype html><meta name=\"viewport\" content=\"width=device-width\"><pre>{}</pre>",
            entries.join("\n")
        );
        return (200, "text/html; charset=utf-8", body.into_bytes());
    }
    match std::fs::read(&canonical) {
        Ok(content) => {
            let content_type = match canonical
                .extension()
                .and_then(|ext| ext.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "html" | "htm" => "text/html; charset=utf-8",
                "css" => "text/css; charset=utf-8",
                "js" => "text/javascript; charset=utf-8",
                "json" => "application/json",
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "gif" => "image/gif",
                "svg" => "image/svg+xml",
                "txt" => "text/plain; charset=utf-8",
                _ => "application/octet-stream",
            };
            (200, content_type, content)
        }
        Err(_) => (404, "text/plain; charset=utf-8", Vec::new()),
    }
}

/// Minimal HTTP/3 request handling for hy2 auth/masquerade:
/// HEADERS frame decoded by quic::qpack (full dynamic
/// table; encoder stream fed from the connection's uni
/// streams, acknowledgments returned on our decoder stream).
#[allow(clippy::too_many_arguments)]
async fn hy2_h3_request(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    first_byte: u8,
    users: &[common::NamedUser],
    masquerade: &Option<common::Masquerade>,
    auth: &Arc<tokio::sync::Mutex<Option<Option<String>>>>,
    qpack: &QpackPeer,
    stream_id: u64,
    brutal: &quic::brutal::DynamicBrutalHandle,
    // (up_mbps, down_mbps, ignore_client_bandwidth, brutal_debug)
    bandwidth: (i64, i64, bool, bool),
) -> Result<(), CoreError> {
    // Read the HEADERS frame: first_byte is frame type varint
    // start; h3 HEADERS = 0x01 single byte.
    if first_byte != 0x01 {
        return Err(msg(format!(
            "hysteria2 h3: unexpected frame type {first_byte}"
        )));
    }
    let frame_len = read_varint(&mut recv).await? as usize;
    if frame_len > 65536 {
        return Err(msg("hysteria2 h3: headers too large"));
    }
    let mut block = vec![0u8; frame_len];
    recv.read_exact(&mut block)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let headers = qpack.decode(&block, stream_id).await?;
    let path = headers
        .iter()
        .find(|(n, _)| n == ":path")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let method = headers
        .iter()
        .find(|(n, _)| n == ":method")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    if method == "POST" && path == "/auth" {
        let presented = headers
            .iter()
            .find(|(n, _)| n == "hysteria-auth")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let matched = users.iter().find(|u| u.password == presented);
        match matched {
            Some(user) => {
                *auth.lock().await = Some((!user.name.is_empty()).then(|| user.name.clone()));
                // Bandwidth negotiation (sing-quic
                // hysteria2/server.go): switch this
                // connection's sender to Brutal at the
                // negotiated rate (brutal_debug logs through
                // the inbound logger), advertise our receive
                // rate back. Set before the 233 response so
                // proxied traffic already rides Brutal.
                let (up_mbps, down_mbps, ignore_client_bandwidth, brutal_debug) = bandwidth;
                let client_cc_rx = headers
                    .iter()
                    .find(|(n, _)| n == "hysteria-cc-rx")
                    .and_then(|(_, v)| v.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                if let Some(bps) =
                    hy2_server_brutal_bps(up_mbps, client_cc_rx, ignore_client_bandwidth)
                {
                    brutal.set_brutal(bps, brutal_debug);
                }
                let cc_rx = hy2_server_cc_rx(down_mbps).to_string();
                let response = h3_response(
                    233,
                    &[
                        ("hysteria-udp", "true"),
                        ("hysteria-cc-rx", &cc_rx),
                        ("hysteria-padding", "padding"),
                    ],
                    b"",
                );
                send.write_all(&response)
                    .await
                    .map_err(|e| msg(format!("quic stream write: {e}")))?;
            }
            None => {
                let response = h3_response(404, &[("content-length", "0")], b"");
                send.write_all(&response)
                    .await
                    .map_err(|e| msg(format!("quic stream write: {e}")))?;
            }
        }
    } else if let Some(masquerade) = masquerade {
        // option/hysteria2.go masquerade: string serves
        // status_code/headers/content, file serves directory,
        // proxy reverse-proxies to masquerade.url
        // (masquerade_proxy; upstream failure is a bare 502).
        let (status, headers, body, declared_length) = match masquerade.kind.as_str() {
            "proxy" => {
                let authority = headers
                    .iter()
                    .find(|(n, _)| n == ":authority" || n == "host")
                    .map(|(_, v)| v.clone());
                let expected = headers
                    .iter()
                    .find(|(n, _)| n == "content-length")
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok());
                match read_h3_body(&mut recv, expected).await {
                    Ok(request_body) => {
                        let response = super::masquerade_proxy::proxy(
                            masquerade,
                            super::masquerade_proxy::ProxyRequest {
                                method: method.clone(),
                                path: path.clone(),
                                authority,
                                headers: headers
                                    .iter()
                                    .filter(|(n, _)| !n.starts_with(':'))
                                    .cloned()
                                    .collect(),
                                body: request_body,
                            },
                        )
                        .await;
                        (
                            response.status,
                            response.headers,
                            response.body,
                            response.declared_content_length,
                        )
                    }
                    // Unreadable/oversized request body: same
                    // bare 502 as an upstream failure.
                    Err(_) => (502, Vec::new(), Vec::new(), None),
                }
            }
            "file" => {
                let (status, content_type, content) = masquerade_file(&masquerade.directory, &path);
                (
                    status,
                    vec![("content-type".into(), content_type.into())],
                    content,
                    None,
                )
            }
            _ => {
                let status = if masquerade.status_code > 0 {
                    masquerade.status_code as u16
                } else {
                    200
                };
                let mut headers = masquerade.headers.clone();
                if !headers
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
                {
                    headers.push(("content-type".into(), "text/html; charset=utf-8".into()));
                }
                (
                    status,
                    headers,
                    masquerade.content.clone().into_bytes(),
                    None,
                )
            }
        };
        let mut header_refs: Vec<(&str, &str)> = headers
            .iter()
            .filter(|(n, _)| !n.eq_ignore_ascii_case("content-length"))
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        // HEAD/304 carry the would-be length with no body
        // (proxy: the upstream declared length); 204 is 0.
        let (length, send_body): (u64, &[u8]) =
            if method.eq_ignore_ascii_case("HEAD") || status == 304 {
                (declared_length.unwrap_or(body.len() as u64), &[])
            } else if status == 204 {
                (0, &[])
            } else {
                (body.len() as u64, &body)
            };
        let length = length.to_string();
        header_refs.push(("content-length", &length));
        let response = h3_response(status, &header_refs, send_body);
        send.write_all(&response)
            .await
            .map_err(|e| msg(format!("quic stream write: {e}")))?;
    } else {
        let response = h3_response(404, &[("content-length", "0")], b"");
        send.write_all(&response)
            .await
            .map_err(|e| msg(format!("quic stream write: {e}")))?;
    }
    let _ = send.finish();
    Ok(())
}

fn h3_response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut block = Vec::new();
    // QPACK prefix: required insert count 0, sign 0, delta base 0.
    block.push(0x00);
    block.push(0x00);
    let status = status.to_string();
    qpack_literal(&mut block, ":status", &status);
    for (name, value) in headers {
        qpack_literal(&mut block, name, value);
    }
    let mut out = Vec::new();
    quic::quic::varint_encode(0x01, &mut out); // HEADERS
    quic::quic::varint_encode(block.len() as u64, &mut out);
    out.extend_from_slice(&block);
    if !body.is_empty() {
        quic::quic::varint_encode(0x00, &mut out); // DATA
        quic::quic::varint_encode(body.len() as u64, &mut out);
        out.extend_from_slice(body);
    }
    out
}

fn qpack_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    // Literal field line with literal name, never indexed:
    // 001 N=0 H=0, name length 3-bit prefix.
    qpack_string(out, 0x20, 3, name);
    qpack_string(out, 0x00, 7, value);
}

fn qpack_string(out: &mut Vec<u8>, pattern: u8, prefix_bits: u8, value: &str) {
    let max_prefix = (1u16 << prefix_bits) - 1;
    let len = value.len();
    if (len as u16) < max_prefix {
        out.push(pattern | len as u8);
    } else {
        out.push(pattern | max_prefix as u8);
        let mut rest = len - max_prefix as usize;
        while rest >= 128 {
            out.push((rest % 128) as u8 | 0x80);
            rest /= 128;
        }
        out.push(rest as u8);
    }
    out.extend_from_slice(value.as_bytes());
}

// ---- hysteria (v1) server ----
//
// Reference: sing-quic hysteria/service.go (control stream
// ClientHello auth, ServerHello rates, per-stream ClientRequest,
// ServerResponse written lazily on first TCP write / eagerly for
// UDP sessions, datagram UDP sessions with hold stream),
// hysteria/protocol.go, hysteria/packet.go. Deviations: Brutal
// congestion not ported (rates exchanged only, as client);
// fragmented client UDP datagrams dropped (as hy2 server).

pub struct Hy1ServerParams {
    pub users: Vec<common::NamedUser>,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub udp_timeout: std::time::Duration,
}

pub async fn serve_hysteria1(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    params: Hy1ServerParams,
) {
    let params = Arc::new(params);
    while let Some(incoming) = endpoint.accept().await {
        let engine = engine.clone();
        let tag = tag.clone();
        let params = params.clone();
        runtime::spawn_scoped(async move {
            if let Err(e) = hy1_connection(engine.clone(), incoming, &tag, &params).await {
                engine.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("inbound", "hysteria", &tag),
                    format!("hysteria inbound[{tag}] connection error: {e}"),
                );
            }
        });
    }
}

async fn hy1_connection(
    engine: Arc<dyn DialContext>,
    incoming: quinn::Incoming,
    tag: &str,
    params: &Hy1ServerParams,
) -> Result<(), CoreError> {
    let source = incoming.remote_address();
    let conn = incoming
        .await
        .map_err(|e| msg(format!("hysteria accept: {e}")))?;
    // Control stream (ProtocolTimeout 10s): ClientHello
    // [version u8][sendBPS u64][recvBPS u64][authLen u16][auth].
    let (mut ctl_send, mut ctl_recv) =
        tokio::time::timeout(std::time::Duration::from_secs(10), conn.accept_bi())
            .await
            .map_err(|_| msg("hysteria: control stream timeout"))?
            .map_err(|e| msg(format!("hysteria accept control stream: {e}")))?;
    let mut head = [0u8; 19];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        ctl_recv.read_exact(&mut head),
    )
    .await
    .map_err(|_| msg("hysteria: client hello timeout"))?
    .map_err(|e| msg(format!("hysteria read client hello: {e}")))?;
    if head[0] != 3 {
        conn.close(quinn::VarInt::from_u64(1).unwrap(), b"protocol error");
        return Err(msg(format!("unsupported client version: {}", head[0])));
    }
    let client_send = u64::from_be_bytes(head[1..9].try_into().unwrap());
    let client_recv = u64::from_be_bytes(head[9..17].try_into().unwrap());
    if client_send == 0 || client_recv == 0 {
        conn.close(quinn::VarInt::from_u64(1).unwrap(), b"protocol error");
        return Err(msg("invalid rate from client"));
    }
    let auth_len = u16::from_be_bytes([head[17], head[18]]) as usize;
    let mut auth = vec![0u8; auth_len];
    if auth_len > 0 {
        ctl_recv
            .read_exact(&mut auth)
            .await
            .map_err(|e| msg(format!("hysteria read client hello: {e}")))?;
    }
    let auth = String::from_utf8_lossy(&auth).into_owned();
    let matched = params.users.iter().find(|u| u.password == auth);
    // ServerHello [ok u8][sendBPS u64][recvBPS u64][msgLen u16][msg].
    let mut hello = Vec::with_capacity(19);
    match matched {
        Some(_) => {
            hello.push(1u8);
            hello.extend_from_slice(&params.send_bps.to_be_bytes());
            hello.extend_from_slice(&params.receive_bps.to_be_bytes());
            hello.extend_from_slice(&0u16.to_be_bytes());
        }
        None => {
            let message = b"Wrong password";
            hello.push(0u8);
            hello.extend_from_slice(&0u64.to_be_bytes());
            hello.extend_from_slice(&0u64.to_be_bytes());
            hello.extend_from_slice(&(message.len() as u16).to_be_bytes());
            hello.extend_from_slice(message);
        }
    }
    ctl_send
        .write_all(&hello)
        .await
        .map_err(|e| msg(format!("hysteria write server hello: {e}")))?;
    let Some(user) = matched else {
        conn.close(quinn::VarInt::from_u64(2).unwrap(), b"auth error");
        return Err(msg(format!("authentication failed, auth_str={auth}")));
    };
    let auth_user = (!user.name.is_empty()).then(|| user.name.clone());
    // Hold control stream open for the connection.
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 1024];
        while let Ok(Some(_)) = ctl_recv.read(&mut buf).await {}
        drop(ctl_send);
    });
    // UDP sessions allocated by hold streams.
    let sessions = Arc::new(std::sync::Mutex::new(
        std::collections::HashSet::<u32>::new(),
    ));
    let next_session = Arc::new(std::sync::atomic::AtomicU32::new(0));
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let sessions = sessions.clone();
        let auth_user = auth_user.clone();
        let udp_timeout = params.udp_timeout;
        runtime::spawn_scoped(async move {
            while let Ok(datagram) = conn.read_datagram().await {
                let Ok((session_id, message)) = crate::outbound::quic::hy1_udp_unpack(&datagram)
                else {
                    continue;
                };
                if !sessions.lock().unwrap().contains(&session_id) {
                    continue;
                }
                if message.fragment_total > 1 {
                    continue; // fragmented client UDP dropped (deviation)
                }
                let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                {
                    let conn = conn.clone();
                    runtime::spawn_scoped(async move {
                        while let Some((src, data)) = reply_rx.recv().await {
                            let packet = crate::outbound::quic::hy1_udp_pack(
                                session_id,
                                message.packet_id,
                                0,
                                1,
                                &src,
                                &data,
                            );
                            let _ = conn.send_datagram(bytes::Bytes::from(packet));
                        }
                    });
                }
                let _ = forward_udp(
                    &engine,
                    &tag,
                    source,
                    &message.destination,
                    &message.data,
                    udp_timeout,
                    ReplySink::Channel(reply_tx),
                    auth_user.as_deref(),
                )
                .await;
            }
        });
    }
    loop {
        let (send, recv) = conn
            .accept_bi()
            .await
            .map_err(|e| msg(format!("hysteria accept stream: {e}")))?;
        let engine = engine.clone();
        let tag = tag.to_string();
        let auth_user = auth_user.clone();
        let sessions = sessions.clone();
        let next_session = next_session.clone();
        runtime::spawn_scoped(async move {
            if let Err(e) = hy1_stream(
                engine.clone(),
                send,
                recv,
                &tag,
                source,
                auth_user,
                sessions,
                next_session,
            )
            .await
            {
                engine.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("inbound", "hysteria", &tag),
                    format!("hysteria inbound[{tag}] stream error: {e}"),
                );
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn hy1_stream(
    engine: Arc<dyn DialContext>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    tag: &str,
    source: SocketAddr,
    auth_user: Option<String>,
    sessions: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>,
    next_session: Arc<std::sync::atomic::AtomicU32>,
) -> Result<(), CoreError> {
    // ClientRequest [udp u8][hostLen u16][host][port u16].
    let mut head = [0u8; 3];
    recv.read_exact(&mut head)
        .await
        .map_err(|e| msg(format!("hysteria read request: {e}")))?;
    let udp = head[0] == 1;
    let host_len = u16::from_be_bytes([head[1], head[2]]) as usize;
    if host_len > 255 {
        return Err(msg("fqdn too long"));
    }
    let mut host = vec![0u8; host_len];
    recv.read_exact(&mut host)
        .await
        .map_err(|e| msg(format!("hysteria read request: {e}")))?;
    let mut port = [0u8; 2];
    recv.read_exact(&mut port)
        .await
        .map_err(|e| msg(format!("hysteria read request: {e}")))?;
    let host = String::from_utf8_lossy(&host).into_owned();
    let port = u16::from_be_bytes(port);
    if udp {
        let session_id = next_session.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        sessions.lock().unwrap().insert(session_id);
        // ServerResponse [ok u8][sessionID u32][msgLen u16].
        let mut response = vec![1u8];
        response.extend_from_slice(&session_id.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        if let Err(e) = send.write_all(&response).await {
            sessions.lock().unwrap().remove(&session_id);
            return Err(msg(format!("hysteria write server response: {e}")));
        }
        // Hold stream: client closing it ends the session.
        let mut buf = [0u8; 1024];
        while let Ok(Some(_)) = recv.read(&mut buf).await {}
        sessions.lock().unwrap().remove(&session_id);
        return Ok(());
    }
    let target = target_of(tag, host, port, "tcp", Some(source), auth_user);
    let stream = quic_stream(send, recv);
    relay_routed_full(
        engine,
        stream,
        target,
        Vec::new(),
        |mut s| async move {
            // ServerResponse ok, session 0, empty message.
            s.write_all(&[1u8, 0, 0, 0, 0, 0, 0]).await?;
            Ok(s)
        },
        |mut s| async move {
            let message = b"dial failed";
            let mut response = vec![0u8, 0, 0, 0, 0];
            response.extend_from_slice(&(message.len() as u16).to_be_bytes());
            response.extend_from_slice(message);
            let _ = s.write_all(&response).await;
            Ok(s)
        },
    )
    .await
}

// ---- tuic server ----

pub struct TuicServerParams {
    pub users: Vec<common::NamedUser>,
    pub udp_timeout: std::time::Duration,
    /// sing-quic tuic/service.go AuthTimeout (default 3s).
    pub auth_timeout: std::time::Duration,
    /// sing-quic tuic/service.go Heartbeat (default 10s):
    /// server sends heartbeat datagrams at this interval.
    pub heartbeat: std::time::Duration,
}

pub async fn serve_tuic(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    params: TuicServerParams,
) {
    let params = Arc::new(params);
    while let Some(incoming) = endpoint.accept().await {
        let engine = engine.clone();
        let tag = tag.clone();
        let params = params.clone();
        runtime::spawn_scoped(async move {
            let _ = tuic_connection(engine, incoming, &tag, &params).await;
        });
    }
}

async fn tuic_connection(
    engine: Arc<dyn DialContext>,
    incoming: quinn::Incoming,
    tag: &str,
    params: &TuicServerParams,
) -> Result<(), CoreError> {
    let source = incoming.remote_address();
    let conn = incoming
        .await
        .map_err(|e| msg(format!("tuic accept: {e}")))?;
    let auth = Arc::new(tokio::sync::Mutex::new(None::<Option<String>>));
    // handleAuthTimeout: close when authenticate never arrives.
    {
        let conn = conn.clone();
        let auth = auth.clone();
        let auth_timeout = params.auth_timeout;
        runtime::spawn_scoped(async move {
            tokio::time::sleep(auth_timeout).await;
            if auth.lock().await.is_none() {
                conn.close(
                    quinn::VarInt::from_u64(0).unwrap(),
                    b"authentication timeout",
                );
            }
        });
    }
    // loopHeartbeats: server heartbeat datagrams.
    {
        let conn = conn.clone();
        let heartbeat = params.heartbeat;
        runtime::spawn_scoped(async move {
            let mut ticker = tokio::time::interval(heartbeat);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if conn
                            .send_datagram(bytes::Bytes::from_static(&[5, 4]))
                            .is_err()
                        {
                            break;
                        }
                    }
                    _ = conn.closed() => break,
                }
            }
        });
    }
    // Datagrams: heartbeat [5,4] and packet UDP [5,2,...].
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let udp_timeout = params.udp_timeout;
        runtime::spawn_scoped(async move {
            while let Ok(datagram) = conn.read_datagram().await {
                if datagram.len() >= 2 && datagram[0] == 5 && datagram[1] == 4 {
                    continue; // heartbeat
                }
                let Some(auth_user) = auth.lock().await.clone() else {
                    continue;
                };
                let Ok((session_id, message)) = crate::outbound::quic::tuic_udp_unpack(&datagram)
                else {
                    continue;
                };
                if message.fragment_total > 1 {
                    continue; // fragmented client UDP dropped (deviation)
                }
                let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                {
                    let conn = conn.clone();
                    runtime::spawn_scoped(async move {
                        while let Some((src, data)) = reply_rx.recv().await {
                            let packet = crate::outbound::quic::tuic_udp_pack(
                                session_id,
                                message.packet_id,
                                1,
                                0,
                                Some(&src),
                                &data,
                            );
                            let _ = conn.send_datagram(bytes::Bytes::from(packet));
                        }
                    });
                }
                let _ = forward_udp(
                    &engine,
                    &tag,
                    source,
                    &message.destination,
                    &message.data,
                    udp_timeout,
                    ReplySink::Channel(reply_tx),
                    auth_user.as_deref(),
                )
                .await;
            }
        });
    }
    // Uni streams: authenticate [5,0,uuid,token] and packet
    // relay [5,2,...] (udp_relay_mode quic / udp_over_stream).
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let users = params.users.clone();
        let udp_timeout = params.udp_timeout;
        runtime::spawn_scoped(async move {
            while let Ok(mut recv) = conn.accept_uni().await {
                let engine = engine.clone();
                let conn = conn.clone();
                let tag = tag.clone();
                let auth = auth.clone();
                let users = users.clone();
                runtime::spawn_scoped(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while let Ok(Some(n)) = recv.read(&mut chunk).await {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > 65536 {
                            break;
                        }
                    }
                    if buf.len() < 2 || buf[0] != 5 {
                        return;
                    }
                    match buf[1] {
                        0 => {
                            // Authenticate.
                            if buf.len() < 50 {
                                return;
                            }
                            let uuid: [u8; 16] = buf[2..18].try_into().unwrap();
                            let token = &buf[18..50];
                            let matched = users
                                .iter()
                                .find(|u| common::parse_uuid(&u.uuid) == Some(uuid));
                            let Some(user) = matched else {
                                conn.close(quinn::VarInt::from_u64(0).unwrap(), b"unknown user");
                                return;
                            };
                            let mut expected = [0u8; 32];
                            if conn
                                .export_keying_material(
                                    &mut expected,
                                    &uuid,
                                    user.password.as_bytes(),
                                )
                                .is_err()
                                || expected != token
                            {
                                conn.close(
                                    quinn::VarInt::from_u64(0).unwrap(),
                                    b"authentication failed",
                                );
                                return;
                            }
                            *auth.lock().await =
                                Some((!user.name.is_empty()).then(|| user.name.clone()));
                        }
                        2 => {
                            let Some(auth_user) = auth.lock().await.clone() else {
                                return;
                            };
                            if let Ok((session_id, message)) =
                                crate::outbound::quic::tuic_udp_unpack(&buf)
                            {
                                if message.fragment_total > 1 {
                                    return;
                                }
                                let (reply_tx, mut reply_rx) =
                                    tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                                {
                                    let conn = conn.clone();
                                    runtime::spawn_scoped(async move {
                                        while let Some((src, data)) = reply_rx.recv().await {
                                            if let Ok(mut send) = conn.open_uni().await {
                                                let packet = crate::outbound::quic::tuic_udp_pack(
                                                    session_id,
                                                    message.packet_id,
                                                    1,
                                                    0,
                                                    Some(&src),
                                                    &data,
                                                );
                                                let _ = send.write_all(&packet).await;
                                                let _ = send.finish();
                                            }
                                        }
                                    });
                                }
                                let _ = forward_udp(
                                    &engine,
                                    &tag,
                                    source,
                                    &message.destination,
                                    &message.data,
                                    udp_timeout,
                                    ReplySink::Channel(reply_tx),
                                    auth_user.as_deref(),
                                )
                                .await;
                            }
                        }
                        _ => {}
                    }
                });
            }
        });
    }
    // Bi streams: connect [5,1,addr].
    loop {
        let (send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| msg(format!("tuic accept stream: {e}")))?;
        let engine = engine.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let auth_timeout = params.auth_timeout;
        runtime::spawn_scoped(async move {
            let mut header = [0u8; 2];
            if recv.read_exact(&mut header).await.is_err() {
                return;
            }
            if header != [5, 1] {
                return;
            }
            // Wait for auth (client sends it first, but stream
            // order is not guaranteed). sing-quic tuic
            // service.go handleStream blocks on authDone and
            // handleAuthTimeout closes the connection when it
            // never arrives: an unauthenticated connect stream
            // must never relay (F-Q1).
            let mut auth_user = None;
            let mut authenticated = false;
            let deadline = tokio::time::Instant::now() + auth_timeout;
            while tokio::time::Instant::now() < deadline {
                {
                    let guard = auth.lock().await;
                    if let Some(user) = &*guard {
                        auth_user = user.clone();
                        authenticated = true;
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            if !authenticated {
                return;
            }
            let Ok(dst) = read_tuic_addr(&mut recv).await else {
                return;
            };
            let target = target_of(&tag, dst.host, dst.port, "tcp", Some(source), auth_user);
            let stream = quic_stream(send, recv);
            let _ =
                relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await;
        });
    }
}

async fn read_tuic_addr(recv: &mut quinn::RecvStream) -> Result<UdpAddr, CoreError> {
    let mut family = [0u8; 1];
    recv.read_exact(&mut family)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let host = match family[0] {
        1 => {
            let mut octets = [0u8; 4];
            recv.read_exact(&mut octets)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        2 => {
            let mut octets = [0u8; 16];
            recv.read_exact(&mut octets)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        0 => {
            let mut len = [0u8; 1];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            let mut name = vec![0u8; len[0] as usize];
            recv.read_exact(&mut name)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            String::from_utf8_lossy(&name).into_owned()
        }
        other => return Err(msg(format!("tuic: unknown address family {other}"))),
    };
    let mut port = [0u8; 2];
    recv.read_exact(&mut port)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    Ok(UdpAddr {
        host,
        port: u16::from_be_bytes(port),
    })
}

// ---- naive h3 server ----

pub async fn serve_naive_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<common::User>,
) {
    serve_connect_h3(engine, endpoint, tag, users, true).await
}

/// HTTP inbound over h3 (CONNECT, no naive padding).
pub async fn serve_http_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<common::User>,
) {
    serve_connect_h3(engine, endpoint, tag, users, false).await
}

async fn serve_connect_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<common::User>,
    padding: bool,
) {
    let users = Arc::new(users);
    while let Some(incoming) = endpoint.accept().await {
        let engine = engine.clone();
        let tag = tag.clone();
        let users = users.clone();
        runtime::spawn_scoped(async move {
            let source = incoming.remote_address();
            let Ok(conn) = incoming.await else { return };
            let Ok(mut h3_conn) =
                h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
                    .await
            else {
                return;
            };
            while let Ok(Some(resolver)) = h3_conn.accept().await {
                let engine = engine.clone();
                let tag = tag.clone();
                let users = users.clone();
                runtime::spawn_scoped(async move {
                    let _ = naive_h3_request(engine, resolver, &tag, source, &users, padding).await;
                });
            }
        });
    }
}

async fn naive_h3_request(
    engine: Arc<dyn DialContext>,
    resolver: h3::server::RequestResolver<h3_quinn::Connection, bytes::Bytes>,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
    padding: bool,
) -> Result<(), CoreError> {
    let (request, mut stream) = resolver
        .resolve_request()
        .await
        .map_err(|e| msg(format!("naive h3 resolve: {e}")))?;
    if request.method() != http::Method::CONNECT {
        let response = http::Response::builder().status(405).body(()).unwrap();
        let _ = stream.send_response(response).await;
        let _ = stream.finish().await;
        return Err(msg("naive h3: only CONNECT"));
    }
    let mut auth_user: Option<String> = None;
    if !users.is_empty() {
        // metadata.User feeds auth_user routing (official
        // naive/http inbound); scheme case-insensitive.
        let ok = match request
            .headers()
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| super::server::basic_auth_user(v, users))
        {
            Some(matched) => {
                auth_user = matched;
                true
            }
            None => false,
        };
        if !ok {
            let response = http::Response::builder()
                .status(407)
                .header(http::header::PROXY_AUTHENTICATE, "Basic")
                .body(())
                .unwrap();
            let _ = stream.send_response(response).await;
            let _ = stream.finish().await;
            return Err(msg("naive h3: auth required"));
        }
    }
    let authority = request
        .uri()
        .authority()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let (host, port) = common::split_host_port(&authority, 443);
    let target = target_of(tag, host, port, "tcp", Some(source), auth_user);
    let plan = engine.route_plan(&target, 0, false)?;
    if plan.decision.as_ref().is_some_and(|d| d.is_reject()) {
        let response = http::Response::builder().status(403).body(()).unwrap();
        let _ = stream.send_response(response).await;
        let _ = stream.finish().await;
        return Err(msg("naive h3: rejected by route rule"));
    }
    let mut target = target;
    plan.apply_override(&mut target);
    let upstream = match engine.dial(&target).await {
        Ok(upstream) => upstream,
        Err(e) => {
            let response = http::Response::builder().status(502).body(()).unwrap();
            let _ = stream.send_response(response).await;
            let _ = stream.finish().await;
            return Err(e);
        }
    };
    let mut builder = http::Response::builder().status(200);
    if padding {
        builder = builder.header("padding", crate::outbound::naive::generate_padding_header());
    }
    let response = builder.body(()).unwrap();
    stream
        .send_response(response)
        .await
        .map_err(|e| msg(format!("naive h3 response: {e}")))?;
    let (mut up_rd, mut up_wr) = tokio::io::split(upstream);
    let (data_tx, mut data_rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(64);
    runtime::spawn_scoped(async move {
        let mut writer = crate::outbound::naive::PaddingWriter::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match up_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let framed = if padding {
                        writer.encode(&buf[..n])
                    } else {
                        buf[..n].to_vec()
                    };
                    if data_tx.send(bytes::Bytes::from(framed)).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut reader = crate::outbound::naive::PaddingReader::default();
    loop {
        tokio::select! {
            data = stream.recv_data() => {
                match data {
                    Ok(Some(chunk)) => {
                        use bytes::Buf;
                        let decoded = if padding {
                            reader.decode(chunk.chunk())
                        } else {
                            chunk.chunk().to_vec()
                        };
                        if !decoded.is_empty() {
                            up_wr.write_all(&decoded).await?;
                        }
                    }
                    _ => break,
                }
            }
            data = data_rx.recv() => {
                match data {
                    Some(data) => {
                        if stream.send_data(data).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    let _ = stream.finish().await;
    let _ = up_wr.shutdown().await;
    Ok(())
}

/// transport/v2rayquic server: QUIC connection (ALPN h3),
/// each bidirectional stream is one proxy connection handed
/// to `handler` with the peer address (official
/// transport/v2rayquic server.go: AcceptStream loop).
pub type QuicStreamHandler = Arc<
    dyn Fn(BoxStream, SocketAddr) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

pub async fn serve_v2ray_quic(endpoint: quinn::Endpoint, handler: QuicStreamHandler) {
    while let Some(incoming) = endpoint.accept().await {
        let handler = handler.clone();
        runtime::spawn_scoped(async move {
            let Ok(connection) = incoming.await else {
                return;
            };
            let source = connection.remote_address();
            while let Ok((send, recv)) = connection.accept_bi().await {
                let handler = handler.clone();
                runtime::spawn_scoped(async move {
                    handler(quic_stream(send, recv), source).await;
                });
            }
        });
    }
}

/// XHTTP over HTTP/3 inbound (transport/v2rayxhttp h3.go
/// serveH3): accept QUIC connections, each request stream is
/// one xhttp request handed to `handler` as a proxy stream.
pub async fn serve_xhttp_h3(
    endpoint: quinn::Endpoint,
    options: common::XHttpOptions,
    handler: QuicStreamHandler,
    scope: String,
) {
    let options = Arc::new(options);
    while let Some(incoming) = endpoint.accept().await {
        let options = options.clone();
        let handler = handler.clone();
        let scope = scope.clone();
        runtime::spawn_scoped(async move {
            let source = incoming.remote_address();
            let Ok(conn) = incoming.await else { return };
            let handler: transport::stream::H2StreamHandler = Arc::new(move |stream, _source| {
                let handler = handler.clone();
                Box::pin(async move { handler(stream, source).await })
            });
            let _ = transport::xhttp::xhttp_serve_h3(conn, &options, handler, &scope).await;
        });
    }
}

#[cfg(test)]
mod qpack_tests {
    use super::{
        hy2_server_brutal_bps, hy2_server_cc_rx, masquerade_file, server_transport_base,
        HY2_MBPS_TO_BPS,
    };

    fn qpack_decode(block: &[u8]) -> Result<Vec<(String, String)>, common::CoreError> {
        quic::qpack::QpackDecoder::new().decode(block, None)
    }

    #[test]
    fn masquerade_file_decode_index_and_symlink_escape() {
        // Pending-verification item, confirmed against Go
        // http.FileServer semantics.
        let root = std::env::temp_dir().join(format!("masquerade-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub dir")).unwrap();
        std::fs::write(root.join("index.html"), b"root index").unwrap();
        std::fs::write(root.join("sub dir/page.html"), b"page").unwrap();
        let dir = root.to_str().unwrap();
        assert_eq!(masquerade_file(dir, "/").2, b"root index".to_vec());
        assert_eq!(
            masquerade_file(dir, "/sub%20dir/page.html").2,
            b"page".to_vec()
        );
        assert_eq!(masquerade_file(dir, "/../etc/passwd").0, 404);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc", root.join("escape")).unwrap();
            assert_eq!(masquerade_file(dir, "/escape/passwd").0, 404);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn server_transport_applies_quic_options() {
        // F-Q4: keep_alive_period / initial_packet_size /
        // disable_path_mtu_discovery were silently ignored
        // server-side (qtls.ApplyQUICOptions).
        let quic = common::QuicOptions {
            keep_alive_period: Some("3s".into()),
            initial_packet_size: 1400,
            disable_path_mtu_discovery: true,
            ..Default::default()
        };
        let t = server_transport_base(&quic).unwrap();
        // quinn TransportConfig has setters only; Debug
        // rendering carries the applied values.
        let debug = format!("{t:?}");
        assert!(debug.contains("keep_alive_interval: Some(3s)"), "{debug}");
        assert!(debug.contains("initial_mtu: 1400"), "{debug}");
        assert!(debug.contains("mtu_discovery_config: None"), "{debug}");
        let bad = common::QuicOptions {
            initial_packet_size: 1000,
            ..Default::default()
        };
        assert!(server_transport_base(&bad).is_err());
    }

    #[test]
    fn decodes_huffman_auth_headers() {
        // Prefix 0,0; literal name "hysteria-auth" (raw),
        // value Huffman("www.example.com") per RFC 7541 C.4.1.
        let mut block = vec![0x00, 0x00, 0x27, 0x06];
        block.extend_from_slice(b"hysteria-auth");
        block.push(0x8c);
        block.extend_from_slice(&[
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ]);
        // Indexed :method POST (static 20) = 0xd4.
        block.push(0xd4);
        let headers = qpack_decode(&block).unwrap();
        assert_eq!(
            headers,
            vec![
                ("hysteria-auth".to_string(), "www.example.com".to_string()),
                (":method".to_string(), "POST".to_string()),
            ]
        );
    }

    #[test]
    fn decodes_static_name_reference_content_length() {
        // Go h3 (official client) auth request references
        // content-length by static name index 4: literal with
        // name reference 0x54, value "0". Regression: the old
        // subset table had no index 4 and rejected the request,
        // breaking hysteria2 go_to_rust interop.
        let block = [0x00, 0x00, 0xd4, 0x54, 0x01, b'0'];
        let headers = qpack_decode(&block).unwrap();
        assert_eq!(
            headers,
            vec![
                (":method".to_string(), "POST".to_string()),
                ("content-length".to_string(), "0".to_string()),
            ]
        );
    }

    #[test]
    fn hy2_bandwidth_negotiation_per_connection() {
        // Client declares 100 Mbps receive (bytes/s), server
        // uncapped: Brutal at the client's rate.
        assert_eq!(
            hy2_server_brutal_bps(0, 100 * HY2_MBPS_TO_BPS, false),
            Some(100_000_000)
        );
        // Server up cap 50 Mbps wins over a faster client.
        assert_eq!(
            hy2_server_brutal_bps(50, 100 * HY2_MBPS_TO_BPS, false),
            Some(50_000_000)
        );
        // Slower client wins over the cap.
        assert_eq!(
            hy2_server_brutal_bps(50, 10 * HY2_MBPS_TO_BPS, false),
            Some(10_000_000)
        );
        // Client declares nothing: BBR fallback, no Brutal.
        assert_eq!(hy2_server_brutal_bps(50, 0, false), None);
        // ignore_client_bandwidth: server rate regardless of
        // the client hint; unset server rate means BBR.
        assert_eq!(
            hy2_server_brutal_bps(50, 100 * HY2_MBPS_TO_BPS, true),
            Some(50_000_000)
        );
        assert_eq!(hy2_server_brutal_bps(0, 100 * HY2_MBPS_TO_BPS, true), None);
        // Response CC-RX advertises the server receive rate.
        assert_eq!(hy2_server_cc_rx(200), 200 * HY2_MBPS_TO_BPS);
        assert_eq!(hy2_server_cc_rx(0), 0);
    }
}
