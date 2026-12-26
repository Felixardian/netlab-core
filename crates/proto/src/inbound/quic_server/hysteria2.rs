//! Split from `quic_server.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- hysteria2 server ----

pub struct Hy2ServerParams {
    pub users: Vec<common::NamedUser>,
    pub masquerade: Option<common::Masquerade>,
    /// F-TR1 XFF policy for masquerade proxy forwarding.
    pub x_forwarded_for: common::XForwardedForOptions,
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
pub(super) const HY2_MBPS_TO_BPS: u64 = 125_000;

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

pub(super) fn hy2_fallback_factory(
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
    let gate = quic_accept_gate();
    while let Some(incoming) = endpoint.accept().await {
        let Some((incoming, permit)) = admit_incoming(&gate, incoming) else {
            continue;
        };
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
            let _permit = permit;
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

pub(super) async fn hy2_connection(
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

pub(super) async fn hy2_connection_raw(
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
            let mut fragments = crate::outbound::quic::UdpReassembly::default();
            let reply_id = Arc::new(std::sync::atomic::AtomicU16::new(1));
            while let Ok(datagram) = conn.read_datagram().await {
                let Some(auth_user) = auth.lock().await.clone() else {
                    continue;
                };
                let Ok((session_id, message)) = crate::outbound::quic::hy2_udp_unpack(&datagram)
                else {
                    continue;
                };
                let Some(message) = fragments.feed(session_id, message) else {
                    continue;
                };
                let reply_id = reply_id.clone();
                let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                {
                    let conn = conn.clone();
                    runtime::spawn_scoped(async move {
                        while let Some((src, data)) = reply_rx.recv().await {
                            let packet_id =
                                reply_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if send_udp_reply(&conn, &data, |id, total, part| {
                                crate::outbound::quic::hy2_udp_pack(
                                    session_id, packet_id, id, total, &src, part,
                                )
                            })
                            .is_err()
                            {
                                break;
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
                let conn = conn.clone();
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
                                if qpack.decoder.lock().await.feed_encoder(&data).is_err() {
                                    // QPACK encoder-stream error
                                    // is a connection error
                                    // (RFC 9204 §4.2).
                                    conn.close(
                                        quinn::VarInt::from_u64(0x0201).unwrap(),
                                        b"qpack encoder stream error",
                                    );
                                    return;
                                }
                                qpack.flush().await;
                            }
                            continue;
                        }
                        if stream_type == Some(0x02) {
                            if qpack.decoder.lock().await.feed_encoder(&buf[..n]).is_err() {
                                conn.close(
                                    quinn::VarInt::from_u64(0x0201).unwrap(),
                                    b"qpack encoder stream error",
                                );
                                return;
                            }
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
        let x_forwarded_for = params.x_forwarded_for.clone();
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
                    source,
                    &x_forwarded_for,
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

pub(super) async fn read_varint(recv: &mut quinn::RecvStream) -> Result<u64, CoreError> {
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
pub(super) async fn read_h3_body(
    recv: &mut quinn::RecvStream,
    expected: Option<usize>,
) -> Result<Vec<u8>, CoreError> {
    if expected == Some(0) {
        return Ok(Vec::new());
    }
    let cap = super::super::masquerade_proxy::MAX_BODY;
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

pub(super) async fn read_varint_rest(
    recv: &mut quinn::RecvStream,
    first: u8,
) -> Result<u64, CoreError> {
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

pub(super) async fn hy2_tcp_stream(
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
pub(super) struct QpackPeer {
    pub(super) decoder: Arc<tokio::sync::Mutex<quic::qpack::QpackDecoder>>,
    pub(super) decoder_send: Arc<tokio::sync::Mutex<Option<quinn::SendStream>>>,
}

impl QpackPeer {
    pub(super) fn new() -> Self {
        Self {
            decoder: Arc::new(tokio::sync::Mutex::new(quic::qpack::QpackDecoder::new())),
            decoder_send: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    pub(super) async fn flush(&self) {
        let instructions = self.decoder.lock().await.take_decoder_instructions();
        if instructions.is_empty() {
            return;
        }
        if let Some(send) = self.decoder_send.lock().await.as_mut() {
            let _ = send.write_all(&instructions).await;
        }
    }

    pub(super) async fn decode(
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
pub(super) fn masquerade_file(directory: &str, path: &str) -> (u16, &'static str, Vec<u8>) {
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
pub(super) async fn hy2_h3_request(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    first_byte: u8,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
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
                        let response = super::super::masquerade_proxy::proxy(
                            masquerade,
                            super::super::masquerade_proxy::ProxyRequest {
                                method: method.clone(),
                                path: path.clone(),
                                authority,
                                headers: headers
                                    .iter()
                                    .filter(|(n, _)| !n.starts_with(':'))
                                    .cloned()
                                    .collect(),
                                forwarded_for: xff.rebuilt(
                                    peer,
                                    &headers
                                        .iter()
                                        .filter(|(n, _)| n.eq_ignore_ascii_case("x-forwarded-for"))
                                        .map(|(_, v)| v.as_str())
                                        .collect::<Vec<_>>(),
                                ),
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

pub(super) fn h3_response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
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

pub(super) fn qpack_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    // Literal field line with literal name, never indexed:
    // 001 N=0 H=0, name length 3-bit prefix.
    qpack_string(out, 0x20, 3, name);
    qpack_string(out, 0x00, 7, value);
}

pub(super) fn qpack_string(out: &mut Vec<u8>, pattern: u8, prefix_bits: u8, value: &str) {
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
