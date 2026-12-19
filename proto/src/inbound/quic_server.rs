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
//! Deviations (explicit): hy2 server-side brutal is not
//! applied per-connection after auth (quinn fixes the
//! congestion controller at endpoint config time; BBR
//! profile / quinn BBR applies instead); hy2
//! masquerade string/file forms are served (proxy form errors
//! explicitly at inbound start); tuic 0-RTT accepted by quinn when
//! the client offers it.

use super::server::{forward_udp, relay_routed, relay_routed_full, target_of};
use adapter::DialContext;
use adapter::ReplySink;
use common::{msg, BoxStream, CoreError, UdpAddr};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn server_transport(quic: &option::QuicOptions, congestion: &str) -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.datagram_receive_buffer_size(Some(65_536));
    t.datagram_send_buffer_size(65_536);
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u64(1024).unwrap());
    t.max_concurrent_uni_streams(quinn::VarInt::from_u64(1024).unwrap());
    t.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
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
        .and_then(option::parse_duration)
        .filter(|d| !d.is_zero())
    {
        if let Ok(timeout) = quinn::IdleTimeout::try_from(d) {
            t.max_idle_timeout(Some(timeout));
        }
    }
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
                transport::bbr_profile::parse_profile(&congestion["bbr-profile:".len()..])
            {
                t.congestion_controller_factory(Arc::new(
                    transport::bbr_profile::BbrProfileConfig { profile },
                ));
            }
        }
        _ if congestion.starts_with("brutal:") => {
            if let Ok(bytes_per_sec) = congestion["brutal:".len()..].parse::<u64>() {
                t.congestion_controller_factory(Arc::new(transport::brutal::BrutalConfig {
                    bps: bytes_per_sec.saturating_mul(8),
                    debug: false,
                    logger: None,
                }));
            }
        }
        _ => {}
    }
    t
}

/// Build a QUIC server endpoint on `bind` (salamander obfs when
/// `obfs_password` is set).
#[allow(clippy::too_many_arguments)]
pub async fn quic_endpoint(
    bind: SocketAddr,
    tls: &option::InboundTlsOptions,
    default_alpn: &[&str],
    quic: &option::QuicOptions,
    obfs_password: Option<&str>,
    xplus_password: Option<&str>,
    congestion: &str,
    gecko: Option<(usize, usize)>,
) -> Result<quinn::Endpoint, CoreError> {
    let server_config = quic_server_config(tls, default_alpn, quic, congestion)?;
    let socket: Arc<dyn quinn::AsyncUdpSocket> = match (obfs_password, xplus_password) {
        (Some(password), _) => Arc::new(transport::quic::SalamanderSocket::new(
            Arc::new(transport::quic::UdpSocketWrapper(Arc::new(
                common::bind_udp(bind).await?,
            ))),
            password.as_bytes().to_vec(),
            gecko,
        )),
        (None, Some(password)) => Arc::new(transport::quic::XPlusSocket {
            socket: Arc::new(transport::quic::UdpSocketWrapper(Arc::new(
                common::bind_udp(bind).await?,
            ))),
            key: password.as_bytes().to_vec(),
        }),
        (None, None) => {
            // Listener socket: honor the listen options the
            // caller scoped (netns/bind_interface/mark), like
            // common/listener ListenPacket; no egress protect.
            let socket = common::bind_udp_listener(bind, &common::current_dialer_options()).await?;
            Arc::new(crate::outbound::quic::StdUdpSocket(socket))
        }
    };
    quic_endpoint_with_socket(socket, server_config)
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
    tls: &option::InboundTlsOptions,
    default_alpn: &[&str],
    quic: &option::QuicOptions,
    congestion: &str,
) -> Result<quinn::ServerConfig, CoreError> {
    if tls.ech_enabled {
        // Official serves ECH over QUIC via Go crypto/tls
        // (common/tls/ech_quic.go); quinn/rustls has no server
        // ECH, so error instead of silently ignoring it. TCP
        // inbounds support server ECH (transport::ech_server).
        return Err(msg(
            "tls ech: server ECH over QUIC unimplemented (TCP inbounds supported)",
        ));
    }
    let mut config = (*transport::tls::tls_server_config(tls, default_alpn)?).clone();
    config.max_early_data_size = u32::MAX;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(config))
        .map_err(|e| msg(format!("quic server tls: {e}")))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(Arc::new(server_transport(quic, congestion)));
    Ok(server_config)
}

fn quic_stream(send: quinn::SendStream, recv: quinn::RecvStream) -> BoxStream {
    Box::pin(crate::outbound::quic::QuicStream::new_server(send, recv))
}

// ---- hysteria2 server ----

pub struct Hy2ServerParams {
    pub users: Vec<option::NamedUser>,
    pub masquerade: Option<option::Masquerade>,
    pub udp_timeout: std::time::Duration,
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
        tokio::spawn(async move {
            if let Err(e) = hy2_connection(engine.clone(), incoming, &tag, &params).await {
                engine.log(
                    common::LogLevel::Warn,
                    format!("hysteria2 inbound[{tag}] connection error: {e}"),
                );
            }
        });
    }
}

async fn hy2_connection(
    engine: Arc<dyn DialContext>,
    incoming: quinn::Incoming,
    tag: &str,
    params: &Hy2ServerParams,
) -> Result<(), CoreError> {
    let source = incoming.remote_address();
    let conn = incoming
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
    hy2_connection_raw(engine, conn, tag, source, params).await
}

async fn hy2_connection_raw(
    engine: Arc<dyn DialContext>,
    conn: quinn::Connection,
    tag: &str,
    source: SocketAddr,
    params: &Hy2ServerParams,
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
        tokio::spawn(async move {
            while let Ok(datagram) = conn.read_datagram().await {
                if auth.lock().await.is_none() {
                    continue;
                }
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
                    tokio::spawn(async move {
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
                )
                .await;
            }
        });
    }
    // HTTP/3 control stream with empty SETTINGS (RFC 9114
    // §6.2.1): clients may wait for it before auth completes.
    {
        let conn = conn.clone();
        tokio::spawn(async move {
            if let Ok(mut send) = conn.open_uni().await {
                // stream type 0x00, SETTINGS frame 0x04 len 0.
                let _ = send.write_all(&[0x00, 0x04, 0x00]).await;
                // Hold the control stream open for the connection.
                std::future::pending::<()>().await;
            }
        });
    }
    // Uni streams: h3 control/QPACK streams; drain them.
    {
        let conn = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = conn.accept_uni().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(Some(_)) = recv.read(&mut buf).await {}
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
        tokio::spawn(async move {
            if first[0] == 0x44 {
                // 0x401 varint starts 0x44 0x01.
                let mut second = [0u8; 1];
                if recv.read_exact(&mut second).await.is_err() || second[0] != 0x01 {
                    return;
                }
                if let Err(e) =
                    hy2_tcp_stream(engine.clone(), send, recv, &tag, source, &auth).await
                {
                    engine.log(
                        common::LogLevel::Warn,
                        format!("hysteria2 inbound[{tag}] tcp stream error: {e}"),
                    );
                }
            } else {
                if let Err(e) =
                    hy2_h3_request(send, recv, first[0], &users, &masquerade, &auth).await
                {
                    engine.log(
                        common::LogLevel::Warn,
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
            transport::quic::varint_encode(0, &mut response);
            transport::quic::varint_encode(0, &mut response);
            s.write_all(&response).await?;
            Ok(s)
        },
        |mut s| async move {
            let mut response = vec![1u8];
            let message = b"dial failed";
            transport::quic::varint_encode(message.len() as u64, &mut response);
            response.extend_from_slice(message);
            transport::quic::varint_encode(0, &mut response);
            let _ = s.write_all(&response).await;
            Ok(s)
        },
    )
    .await
}

/// Minimal HTTP/3 request handling for hy2 auth/masquerade:
/// HEADERS frame with QPACK literal fields (the h3 client in
/// our outbound and official clients send literal/dynamic
/// references; we decode the subset QPACK produces for these
/// headers via the `h3` crate's qpack decoder is not public,
/// so this parses literal-with-name-reference and literal
/// forms, which is what encoders emit for unknown headers).
async fn hy2_h3_request(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    first_byte: u8,
    users: &[option::NamedUser],
    masquerade: &Option<option::Masquerade>,
    auth: &Arc<tokio::sync::Mutex<Option<Option<String>>>>,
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
    let headers = qpack_decode(&block)?;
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
                let response = h3_response(
                    233,
                    &[
                        ("hysteria-udp", "true"),
                        ("hysteria-cc-rx", "0"),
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
        // status_code/headers/content, file serves directory.
        let (status, headers, body): (u16, Vec<(String, String)>, Vec<u8>) =
            match masquerade.kind.as_str() {
                "file" => {
                    let rel = path.trim_start_matches('/');
                    let safe = !rel.split('/').any(|part| part == "..");
                    let file = std::path::Path::new(&masquerade.directory).join(rel);
                    match if safe {
                        std::fs::read(&file).ok()
                    } else {
                        None
                    } {
                        Some(content) => (
                            200,
                            vec![("content-type".into(), "application/octet-stream".into())],
                            content,
                        ),
                        None => (404, Vec::new(), Vec::new()),
                    }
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
                    (status, headers, masquerade.content.clone().into_bytes())
                }
            };
        let mut header_refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let length = body.len().to_string();
        header_refs.push(("content-length", &length));
        let response = h3_response(status, &header_refs, &body);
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
    transport::quic::varint_encode(0x01, &mut out); // HEADERS
    transport::quic::varint_encode(block.len() as u64, &mut out);
    out.extend_from_slice(&block);
    if !body.is_empty() {
        transport::quic::varint_encode(0x00, &mut out); // DATA
        transport::quic::varint_encode(body.len() as u64, &mut out);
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

/// QPACK field section decoder subset: indexed static table
/// (common entries), literal with name reference (static),
/// literal with literal name. Dynamic table references error.
fn qpack_decode(block: &[u8]) -> Result<Vec<(String, String)>, CoreError> {
    let mut pos = 0usize;
    let read_int = |block: &[u8], pos: &mut usize, prefix_bits: u8| -> Result<u64, CoreError> {
        if *pos >= block.len() {
            return Err(msg("qpack: truncated"));
        }
        let mask = (1u16 << prefix_bits) - 1;
        let mut value = (block[*pos] as u16 & mask) as u64;
        *pos += 1;
        if value == mask as u64 {
            let mut shift = 0;
            loop {
                if *pos >= block.len() {
                    return Err(msg("qpack: truncated int"));
                }
                let byte = block[*pos];
                *pos += 1;
                value += ((byte & 0x7f) as u64) << shift;
                shift += 7;
                if byte & 0x80 == 0 {
                    break;
                }
            }
        }
        Ok(value)
    };
    let read_string =
        |block: &[u8], pos: &mut usize, prefix_bits: u8| -> Result<String, CoreError> {
            if *pos >= block.len() {
                return Err(msg("qpack: truncated string"));
            }
            // H flag sits just above the length prefix: name
            // (3-bit prefix) -> bit 3, value (7-bit) -> bit 7.
            let huffman = block[*pos] & (1u8 << prefix_bits) != 0;
            let len = read_int(block, pos, prefix_bits)? as usize;
            if *pos + len > block.len() {
                return Err(msg("qpack: string overrun"));
            }
            let bytes = &block[*pos..*pos + len];
            *pos += len;
            if huffman {
                huffman_decode(bytes)
            } else {
                Ok(String::from_utf8_lossy(bytes).into_owned())
            }
        };
    // Prefix: required insert count + sign/delta base.
    let _ric = read_int(block, &mut pos, 8)?;
    if pos >= block.len() {
        return Err(msg("qpack: truncated prefix"));
    }
    pos += 1; // sign + delta base (assumed small; dynamic table unused by our clients)
    let mut headers = Vec::new();
    while pos < block.len() {
        let byte = block[pos];
        if byte & 0x80 != 0 {
            // Indexed: T bit 0x40 static.
            let is_static = byte & 0x40 != 0;
            let index = read_int(block, &mut pos, 6)? as usize;
            if !is_static {
                return Err(msg("qpack: dynamic table reference unsupported"));
            }
            let (name, value) = qpack_static(index)
                .ok_or_else(|| msg(format!("qpack: static index {index} unknown")))?;
            headers.push((name.to_string(), value.to_string()));
        } else if byte & 0x40 != 0 {
            // Literal with name reference: 01 N T, 4-bit index.
            let is_static = byte & 0x10 != 0;
            let index = read_int(block, &mut pos, 4)? as usize;
            if !is_static {
                return Err(msg("qpack: dynamic name reference unsupported"));
            }
            let (name, _) = qpack_static(index)
                .ok_or_else(|| msg(format!("qpack: static index {index} unknown")))?;
            let value = read_string(block, &mut pos, 7)?;
            headers.push((name.to_string(), value));
        } else if byte & 0x20 != 0 {
            // Literal with literal name: 001 N H, 3-bit name len.
            let name = read_string(block, &mut pos, 3)?;
            let value = read_string(block, &mut pos, 7)?;
            headers.push((name, value));
        } else {
            return Err(msg(format!("qpack: unsupported field line {byte:#x}")));
        }
    }
    Ok(headers)
}

// RFC 9204 Appendix A static table (full; index 4 is
// content-length, which Go h3 clients reference by name
// in the hysteria2 auth request).
const QPACK_STATIC: &[(&str, &str)] = &[
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none';",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

fn qpack_static(index: usize) -> Option<(&'static str, &'static str)> {
    QPACK_STATIC.get(index).copied()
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
    pub users: Vec<option::NamedUser>,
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
        tokio::spawn(async move {
            if let Err(e) = hy1_connection(engine.clone(), incoming, &tag, &params).await {
                engine.log(
                    common::LogLevel::Warn,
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
    tokio::spawn(async move {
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
        let udp_timeout = params.udp_timeout;
        tokio::spawn(async move {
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
                    tokio::spawn(async move {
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
        tokio::spawn(async move {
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
                engine.log(
                    common::LogLevel::Warn,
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
    pub users: Vec<option::NamedUser>,
    pub udp_timeout: std::time::Duration,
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
        tokio::spawn(async move {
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
    // Datagrams: heartbeat [5,4] and packet UDP [5,2,...].
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let udp_timeout = params.udp_timeout;
        tokio::spawn(async move {
            while let Ok(datagram) = conn.read_datagram().await {
                if datagram.len() >= 2 && datagram[0] == 5 && datagram[1] == 4 {
                    continue; // heartbeat
                }
                if auth.lock().await.is_none() {
                    continue;
                }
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
                    tokio::spawn(async move {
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
        tokio::spawn(async move {
            while let Ok(mut recv) = conn.accept_uni().await {
                let engine = engine.clone();
                let conn = conn.clone();
                let tag = tag.clone();
                let auth = auth.clone();
                let users = users.clone();
                tokio::spawn(async move {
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
                                .find(|u| option::parse_uuid(&u.uuid) == Some(uuid));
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
                            if auth.lock().await.is_none() {
                                return;
                            }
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
                                    tokio::spawn(async move {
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
        tokio::spawn(async move {
            let mut header = [0u8; 2];
            if recv.read_exact(&mut header).await.is_err() {
                return;
            }
            if header != [5, 1] {
                return;
            }
            // Wait briefly for auth (client sends it first, but
            // stream order is not guaranteed).
            let mut auth_user = None;
            for _ in 0..50 {
                {
                    let guard = auth.lock().await;
                    if let Some(user) = &*guard {
                        auth_user = user.clone();
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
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
    users: Vec<option::User>,
) {
    serve_connect_h3(engine, endpoint, tag, users, true).await
}

/// HTTP inbound over h3 (CONNECT, no naive padding).
pub async fn serve_http_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<option::User>,
) {
    serve_connect_h3(engine, endpoint, tag, users, false).await
}

async fn serve_connect_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<option::User>,
    padding: bool,
) {
    let users = Arc::new(users);
    while let Some(incoming) = endpoint.accept().await {
        let engine = engine.clone();
        let tag = tag.clone();
        let users = users.clone();
        tokio::spawn(async move {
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
                tokio::spawn(async move {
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
    users: &[option::User],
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
    if !users.is_empty() {
        let ok = request
            .headers()
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Basic "))
            .is_some_and(|b64| {
                let decoded = super::server::base64_decode_loose(b64.trim());
                users
                    .iter()
                    .any(|u| decoded == format!("{}:{}", u.username, u.password).as_bytes())
            });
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
    let target = target_of(tag, host, port, "tcp", Some(source), None);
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
    tokio::spawn(async move {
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

/// HPACK Huffman code table (RFC 7541 Appendix B): (code, bits)
/// per symbol 0..=255. QPACK strings from h3 clients are
/// Huffman-coded; decoding is required for hy2 auth headers.
const HPACK_HUFFMAN: [(u32, u8); 256] = [
    (0xff18, 13),
    (0xffff58, 23),
    (0xfffffe02, 28),
    (0xfffffe03, 28),
    (0xfffffe04, 28),
    (0xfffffe05, 28),
    (0xfffffe06, 28),
    (0xfffffe07, 28),
    (0xfffffe08, 28),
    (0xffffea, 24),
    (0xffffff3c, 30),
    (0xfffffe09, 28),
    (0xfffffe0a, 28),
    (0xffffff3d, 30),
    (0xfffffe0b, 28),
    (0xfffffe0c, 28),
    (0xfffffe0d, 28),
    (0xfffffe0e, 28),
    (0xfffffe0f, 28),
    (0xffffff00, 28),
    (0xffffff01, 28),
    (0xffffff02, 28),
    (0xffffff3e, 30),
    (0xffffff03, 28),
    (0xffffff04, 28),
    (0xffffff05, 28),
    (0xffffff06, 28),
    (0xffffff07, 28),
    (0xffffff08, 28),
    (0xffffff09, 28),
    (0xffffff0a, 28),
    (0xffffff0b, 28),
    (0x14, 6),
    (0xfe00, 10),
    (0xfe01, 10),
    (0xff0a, 12),
    (0xff19, 13),
    (0x15, 6),
    (0xf8, 8),
    (0xff02, 11),
    (0xfe02, 10),
    (0xfe03, 10),
    (0xf9, 8),
    (0xff03, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0xff7c, 15),
    (0x20, 6),
    (0xff0b, 12),
    (0xff00, 10),
    (0xff1a, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0xff1b, 13),
    (0xfffe00, 19),
    (0xff1c, 13),
    (0xff3c, 14),
    (0x22, 6),
    (0xff7d, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0xff7e, 15),
    (0xff04, 11),
    (0xff3d, 14),
    (0xff1d, 13),
    (0xffffff0c, 28),
    (0xfffe06, 20),
    (0xffff12, 22),
    (0xfffe07, 20),
    (0xfffe08, 20),
    (0xffff13, 22),
    (0xffff14, 22),
    (0xffff15, 22),
    (0xffff59, 23),
    (0xffff16, 22),
    (0xffff5a, 23),
    (0xffff5b, 23),
    (0xffff5c, 23),
    (0xffff5d, 23),
    (0xffff5e, 23),
    (0xffffeb, 24),
    (0xffff5f, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0xffff17, 22),
    (0xffff60, 23),
    (0xffffee, 24),
    (0xffff61, 23),
    (0xffff62, 23),
    (0xffff63, 23),
    (0xffff64, 23),
    (0xfffe1c, 21),
    (0xffff18, 22),
    (0xffff65, 23),
    (0xffff19, 22),
    (0xffff66, 23),
    (0xffff67, 23),
    (0xffffef, 24),
    (0xffff1a, 22),
    (0xfffe1d, 21),
    (0xfffe09, 20),
    (0xffff1b, 22),
    (0xffff1c, 22),
    (0xffff68, 23),
    (0xffff69, 23),
    (0xfffe1e, 21),
    (0xffff6a, 23),
    (0xffff1d, 22),
    (0xffff1e, 22),
    (0xfffff0, 24),
    (0xfffe1f, 21),
    (0xffff1f, 22),
    (0xffff6b, 23),
    (0xffff6c, 23),
    (0xffff00, 21),
    (0xffff01, 21),
    (0xffff20, 22),
    (0xffff02, 21),
    (0xffff6d, 23),
    (0xffff21, 22),
    (0xffff6e, 23),
    (0xffff6f, 23),
    (0xfffe0a, 20),
    (0xffff22, 22),
    (0xffff23, 22),
    (0xffff24, 22),
    (0xffff70, 23),
    (0xffff25, 22),
    (0xffff26, 22),
    (0xffff71, 23),
    (0xfffff800, 26),
    (0xfffff801, 26),
    (0xfffe0b, 20),
    (0xfffe01, 19),
    (0xffff27, 22),
    (0xffff72, 23),
    (0xffff28, 22),
    (0xfffff600, 25),
    (0xfffff802, 26),
    (0xfffff803, 26),
    (0xfffff900, 26),
    (0xfffffb06, 27),
    (0xfffffb07, 27),
    (0xfffff901, 26),
    (0xfffff1, 24),
    (0xfffff601, 25),
    (0xfffe02, 19),
    (0xffff03, 21),
    (0xfffff902, 26),
    (0xfffffc00, 27),
    (0xfffffc01, 27),
    (0xfffff903, 26),
    (0xfffffc02, 27),
    (0xfffff2, 24),
    (0xffff04, 21),
    (0xffff05, 21),
    (0xfffffa00, 26),
    (0xfffffa01, 26),
    (0xffffff0d, 28),
    (0xfffffc03, 27),
    (0xfffffc04, 27),
    (0xfffffc05, 27),
    (0xfffe0c, 20),
    (0xfffff3, 24),
    (0xfffe0d, 20),
    (0xffff06, 21),
    (0xffff29, 22),
    (0xffff07, 21),
    (0xffff08, 21),
    (0xffff73, 23),
    (0xffff2a, 22),
    (0xffff2b, 22),
    (0xfffff700, 25),
    (0xfffff701, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0xfffffa02, 26),
    (0xffff74, 23),
    (0xfffffa03, 26),
    (0xfffffc06, 27),
    (0xfffffb00, 26),
    (0xfffffb01, 26),
    (0xfffffc07, 27),
    (0xfffffd00, 27),
    (0xfffffd01, 27),
    (0xfffffd02, 27),
    (0xfffffd03, 27),
    (0xffffff0e, 28),
    (0xfffffd04, 27),
    (0xfffffd05, 27),
    (0xfffffd06, 27),
    (0xfffffd07, 27),
    (0xfffffe00, 27),
    (0xfffffb02, 26),
];

fn huffman_decode(data: &[u8]) -> Result<String, CoreError> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut acc_bits: u8 = 0;
    for &byte in data {
        for shift in (0..8).rev() {
            acc = (acc << 1) | ((byte >> shift) & 1) as u32;
            acc_bits += 1;
            if acc_bits >= 5 {
                if let Some(symbol) = HPACK_HUFFMAN
                    .iter()
                    .position(|&(code, bits)| bits == acc_bits && code == acc)
                {
                    out.push(symbol as u8);
                    acc = 0;
                    acc_bits = 0;
                    continue;
                }
            }
            if acc_bits > 30 {
                return Err(msg("qpack: invalid huffman code"));
            }
        }
    }
    // Remaining bits must be EOS-prefix padding (all ones).
    if acc_bits > 0 && acc != (1u32 << acc_bits) - 1 {
        return Err(msg("qpack: invalid huffman padding"));
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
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
        tokio::spawn(async move {
            let Ok(connection) = incoming.await else {
                return;
            };
            let source = connection.remote_address();
            while let Ok((send, recv)) = connection.accept_bi().await {
                let handler = handler.clone();
                tokio::spawn(async move {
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
    options: option::XHttpOptions,
    handler: QuicStreamHandler,
) {
    let options = Arc::new(options);
    while let Some(incoming) = endpoint.accept().await {
        let options = options.clone();
        let handler = handler.clone();
        tokio::spawn(async move {
            let source = incoming.remote_address();
            let Ok(conn) = incoming.await else { return };
            let handler: transport::stream::H2StreamHandler = Arc::new(move |stream| {
                let handler = handler.clone();
                Box::pin(async move { handler(stream, source).await })
            });
            let _ = transport::xhttp::xhttp_serve_h3(conn, &options, handler).await;
        });
    }
}

#[cfg(test)]
mod qpack_tests {
    use super::qpack_decode;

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
}
