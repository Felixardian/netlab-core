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

mod hysteria2;
#[allow(unused_imports)]
pub use hysteria2::*;
mod hysteria;
#[allow(unused_imports)]
pub use hysteria::*;
mod tuic;
#[allow(unused_imports)]
pub use tuic::*;
mod naive;
#[allow(unused_imports)]
pub use naive::*;

/// Per-server QUIC connection admission (4096 per inbound +
/// engine-global 16384, runtime::accept_permit): excess
/// incomings are refused (CONNECTION_REFUSED) and counted
/// on the gate instead of spawning unbounded connection
/// tasks. Caps are far above legitimate load; official
/// sing-box has no accept cap.
pub(super) fn quic_accept_gate() -> Arc<runtime::AdmissionGate> {
    Arc::new(runtime::AdmissionGate::new(
        runtime::ACCEPT_PER_INBOUND_LIMIT,
    ))
}

pub(super) fn admit_incoming(
    gate: &Arc<runtime::AdmissionGate>,
    incoming: quinn::Incoming,
) -> Option<(quinn::Incoming, runtime::AdmissionPermit)> {
    match runtime::accept_permit(gate) {
        Some(permit) => Some((incoming, permit)),
        None => {
            incoming.refuse();
            None
        }
    }
}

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
    // quic::DEFAULT_*_RECEIVE_WINDOW: static equivalent of
    // official quic-go flow-control auto-tuning ceilings
    // (perf B3); user values below override. Bounds total
    // receive buffering across the 1024-stream limit,
    // where quinn's connection window is unbounded.
    ::quic::apply_bounded_windows(&mut t);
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
    let gate = quic_accept_gate();
    while let Some(incoming) = endpoint.accept().await {
        let Some((incoming, permit)) = admit_incoming(&gate, incoming) else {
            continue;
        };
        let handler = handler.clone();
        runtime::spawn_scoped(async move {
            let _permit = permit;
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
    let gate = quic_accept_gate();
    while let Some(incoming) = endpoint.accept().await {
        let Some((incoming, permit)) = admit_incoming(&gate, incoming) else {
            continue;
        };
        let options = options.clone();
        let handler = handler.clone();
        let scope = scope.clone();
        runtime::spawn_scoped(async move {
            let _permit = permit;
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

/// sing-quic packet.go: segment replies using the current QUIC
/// datagram limit. TUIC only includes the address on fragment zero.
fn send_udp_reply(
    conn: &quinn::Connection,
    data: &[u8],
    pack: impl Fn(u8, u8, &[u8]) -> Vec<u8>,
) -> Result<(), CoreError> {
    let max = conn
        .max_datagram_size()
        .ok_or_else(|| msg("QUIC datagrams unavailable"))?;
    let size = max
        .checked_sub(pack(0, 1, &[]).len())
        .filter(|n| *n > 0)
        .ok_or_else(|| msg("QUIC datagram header too large"))?;
    let total = u8::try_from(data.len().div_ceil(size).max(1))
        .map_err(|_| msg("too many QUIC datagram fragments"))?;
    for id in 0..total {
        let start = usize::from(id) * size;
        let end = (start + size).min(data.len());
        let payload = pack(id, total, &data[start..end]);
        conn.send_datagram(bytes::Bytes::from(payload))
            .map_err(|err| msg(format!("QUIC datagram reply: {err}")))?;
    }
    Ok(())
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
        // Perf B3: unset windows default to the official
        // quic-go auto-tuning ceilings, bounding receive
        // buffering where quinn's connection window is
        // unbounded.
        assert!(debug.contains("stream_receive_window: 6291456"), "{debug}");
        assert!(debug.contains("receive_window: 15728640"), "{debug}");
        // User-configured windows still override.
        let user = common::QuicOptions {
            stream_receive_window: Some(1_048_576),
            connection_receive_window: Some(2_097_152),
            ..Default::default()
        };
        let debug = format!("{:?}", server_transport_base(&user).unwrap());
        assert!(debug.contains("stream_receive_window: 1048576"), "{debug}");
        assert!(debug.contains("receive_window: 2097152"), "{debug}");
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
