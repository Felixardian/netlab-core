//! Split from `xhttp.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

/// HTTP version one xhttp connection speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XHttpVersion {
    H1,
    H2,
    H3,
}

/// transport/v2rayxhttp/client.go decideHTTPVersion, from the
/// configured TLS (not the negotiated result): no TLS ->
/// HTTP/1.1; REALITY -> h2; ALPN exactly ["http/1.1"] ->
/// HTTP/1.1; ALPN exactly ["h3"] -> h3 (QUIC dial, engine
/// path); anything else -> h2.
pub fn decide_http_version(tls: Option<&TlsOptions>) -> Result<XHttpVersion, CoreError> {
    let Some(tls) = tls.filter(|t| t.enabled) else {
        return Ok(XHttpVersion::H1);
    };
    if tls.reality.as_ref().is_some_and(|r| r.enabled) {
        return Ok(XHttpVersion::H2);
    }
    match tls.alpn.as_slice() {
        [only] if only == "http/1.1" => Ok(XHttpVersion::H1),
        [only] if only == "h3" => Ok(XHttpVersion::H3),
        _ => Ok(XHttpVersion::H2),
    }
}

/// ALPN to offer for a decided version when tls.alpn is empty
/// (client.go: h2 with no configured ALPN sets
/// ["h2", "http/1.1"]). Returns None when the configured ALPN
/// stands as-is.
pub fn default_alpn(tls: &TlsOptions, decided: XHttpVersion) -> Option<Vec<String>> {
    if tls.enabled && tls.alpn.is_empty() && decided == XHttpVersion::H2 {
        Some(vec!["h2".to_string(), "http/1.1".to_string()])
    } else {
        None
    }
}

/// The version to actually speak on one connection: the
/// negotiated ALPN when the peer selected h2 or http/1.1,
/// else the decided version (no selection = prior knowledge).
/// A negotiated protocol that is neither is an explicit error
/// instead of framing HTTP into it.
pub fn effective_version(
    decided: XHttpVersion,
    negotiated_alpn: Option<&str>,
) -> Result<XHttpVersion, CoreError> {
    match negotiated_alpn {
        None => Ok(decided),
        Some("h2") => Ok(XHttpVersion::H2),
        Some("http/1.1") => Ok(XHttpVersion::H1),
        Some("h3") => Ok(XHttpVersion::H3),
        Some(other) => Err(msg(format!(
            "xhttp: unexpected negotiated ALPN {other:?}; expected h2, http/1.1 or h3"
        ))),
    }
}

/// One established HTTP/3 client connection (h3.go
/// buildH3Transport): the h3 SendRequest handle plus the QUIC
/// endpoint/connection kept alive for its lifetime. Cloning
/// shares the connection (xmux pool entries).
#[derive(Clone)]
pub struct H3Client {
    pub(crate) send_request: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    pub(crate) _endpoint: std::sync::Arc<quinn::Endpoint>,
    pub(crate) _conn: quinn::Connection,
}

/// What one xhttp redial produced: a TCP stream with its
/// effective HTTP version (h1/h2), or an HTTP/3 connection.
pub enum XHttpDialed {
    Tcp(BoxStream, XHttpVersion),
    H3(H3Client),
}

/// QUIC transport config for the xhttp h3 client: flow-control
/// windows pinned to the shared quic defaults (stream 6 MiB /
/// connection 15 MiB, the static equivalent of quic-go's
/// auto-tuning ceilings used by the other QUIC paths) instead
/// of quinn's defaults (stream 1.25 MiB, connection window
/// unbounded, send buffer 10 MiB). The connection cap is what
/// bounds total receive buffering when the app consumer is
/// slow; `send_window` bounds locally buffered unacked upload
/// bytes per stream, so `send_data().await` backpressures the
/// duplex bridge instead of queueing. Concurrent-stream caps
/// stay at quinn's 100/100, now explicit.
pub(crate) fn xhttp_h3_transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(
        quinn::VarInt::from_u64(quic::DEFAULT_STREAM_RECEIVE_WINDOW).unwrap(),
    );
    transport
        .receive_window(quinn::VarInt::from_u64(quic::DEFAULT_CONNECTION_RECEIVE_WINDOW).unwrap());
    transport.send_window(quic::DEFAULT_STREAM_RECEIVE_WINDOW);
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u64(100).unwrap());
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u64(100).unwrap());
    transport
}

/// Dial one HTTP/3 connection (h3.go buildH3Transport): QUIC
/// over a protected UDP socket, or over the detour packet
/// connection when given. `options` supplies
/// quic_congestion/quic_up and xmux keep-alive.
pub async fn xhttp_h3_dial(
    addr: std::net::SocketAddr,
    tls: &TlsOptions,
    server: &str,
    packet: Option<adapter::PacketConn>,
    options: &XHttpOptions,
) -> Result<H3Client, CoreError> {
    if !tls.enabled {
        return Err(msg("xhttp h3: TLS required"));
    }
    // Query-only ECH fetched before config construction
    // (common/tls/ech.go), same as the QUIC dial path.
    let resolved_ech = tls::tls::resolve_ech_query(tls, server).await?;
    let config = tls::tls::tls_client_config(
        resolved_ech.as_ref().unwrap_or(tls),
        server,
        Some(&[&rustls::version::TLS13]),
    )?;
    let mut client_config = quinn::ClientConfig::new(std::sync::Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(config)
            .map_err(|e| msg(format!("xhttp h3 tls: {e}")))?,
    ));
    let mut transport = xhttp_h3_transport_config();
    // const.go ConnIdleTimeout. quic-go MaxIncomingStreams -1
    // (no peer stream limit); the explicit concurrent-stream
    // caps in xhttp_h3_transport_config are the bounded
    // equivalent (h3 needs only the server's uni control /
    // QPACK streams inbound).
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(std::time::Duration::from_secs(300))
            .map_err(|_| msg("xhttp h3 idle timeout"))?,
    ));
    let keep_alive = options
        .xmux
        .as_ref()
        .map(|x| x.h_keep_alive_period)
        .unwrap_or(0);
    match keep_alive {
        0 => {
            transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
        }
        secs if secs > 0 => {
            transport.keep_alive_interval(Some(std::time::Duration::from_secs(secs as u64)));
        }
        _ => {}
    }
    // h3.go disablePathMTUDiscovery: off outside
    // Linux/Windows/macOS (Android included).
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    transport.mtu_discovery_config(None);
    // h3.go applyH3CongestionControl.
    match options.quic_congestion.as_str() {
        "" | "bbr" => {
            transport.congestion_controller_factory(std::sync::Arc::new(
                quinn::congestion::BbrConfig::default(),
            ));
        }
        "force-brutal" => {
            transport.congestion_controller_factory(std::sync::Arc::new(
                quic::brutal::BrutalConfig {
                    bps: options.quic_up.saturating_mul(8),
                    debug: false,
                    logger: None,
                    log_tag: String::new(),
                },
            ));
        }
        // SBR leaves quic-go's default sender; NewReno is the
        // closest named equivalent (deviation stated above).
        "reno" => {
            transport.congestion_controller_factory(std::sync::Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
        }
        other => return Err(msg(format!("xhttp: unknown quic_congestion: {other}"))),
    }
    client_config.transport_config(std::sync::Arc::new(transport));
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let runtime = quinn::default_runtime().ok_or_else(|| msg("xhttp h3: no runtime"))?;
    let socket: std::sync::Arc<dyn quinn::AsyncUdpSocket> = match packet {
        Some(packet) => std::sync::Arc::new(quic::quic::PacketConnSocket::new(packet, bind)),
        None => std::sync::Arc::new(quic::quic::UdpSocketWrapper::new(std::sync::Arc::new(
            net::bind_udp(bind).await?,
        ))),
    };
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .map_err(|e| msg(format!("xhttp h3 endpoint: {e}")))?;
    endpoint.set_default_client_config(client_config);
    let server_name = tls
        .server_name
        .clone()
        .unwrap_or_else(|| server.to_string());
    let connecting = endpoint
        .connect(addr, &server_name)
        .map_err(|e| msg(format!("xhttp h3 connect: {e}")))?;
    let conn = tokio::time::timeout(std::time::Duration::from_secs(10), connecting)
        .await
        .map_err(|_| msg(format!("xhttp h3 handshake timeout to {addr}")))?
        .map_err(|e| msg(format!("xhttp h3 connect: {e}")))?;
    let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| msg(format!("xhttp h3 handshake: {e}")))?;
    runtime::spawn_scoped(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    Ok(H3Client {
        send_request,
        _endpoint: std::sync::Arc::new(endpoint),
        _conn: conn,
    })
}

pub(crate) type H3SendHalf =
    h3::client::RequestStream<h3_quinn::SendStream<bytes::Bytes>, bytes::Bytes>;
pub(crate) type H3RecvHalf = h3::client::RequestStream<h3_quinn::RecvStream, bytes::Bytes>;

/// Send one h3 request; returns the split halves so upload
/// and download pump concurrently (stream-one / stream-up).
pub(crate) async fn h3_send_request(
    client: &mut H3Client,
    req: &XHttpRequest,
    content_length: Option<usize>,
) -> Result<(H3SendHalf, H3RecvHalf), CoreError> {
    let request = req.to_h2(content_length)?;
    let stream = client
        .send_request
        .send_request(request)
        .await
        .map_err(|e| msg(format!("xhttp transport: h3 send request: {e}")))?;
    Ok(stream.split())
}

/// Pump an h3 response body into app writes (response head
/// already read by the caller).
pub(crate) async fn pump_download_h3(
    mut recv: H3RecvHalf,
    mut app_wr: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    use bytes::Buf;
    while let Ok(Some(mut data)) = recv.recv_data().await {
        let chunk = data.copy_to_bytes(data.remaining());
        if app_wr.write_all(&chunk).await.is_err() {
            return;
        }
    }
    let _ = app_wr.shutdown().await;
}

pub(crate) fn spawn_upload_h3(
    mut app_rd: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    mut send: H3SendHalf,
    // Keeps the QUIC endpoint/connection alive for the
    // upload's lifetime; dropping H3Client closes it.
    guard: Option<H3Client>,
) {
    runtime::spawn_scoped(async move {
        let _guard = guard;
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send
                        .send_data(bytes::Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
        let _ = send.finish().await;
    });
}

/// Drain an h3 response we do not read (stream-up upload leg).
pub(crate) fn spawn_drain_h3(mut recv: H3RecvHalf, guard: Option<H3Client>) {
    runtime::spawn_scoped(async move {
        let _guard = guard;
        if recv.recv_response().await.is_ok() {
            while let Ok(Some(_)) = recv.recv_data().await {}
        }
    });
}

pub(crate) async fn read_response_head<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), CoreError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("xhttp transport: empty response"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            let mut lines = head.lines();
            let status_line = lines.next().unwrap_or_default();
            let status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let headers = lines
                .filter_map(|line| {
                    line.split_once(':')
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                })
                .collect();
            return Ok((status, headers, buf[pos + 4..].to_vec()));
        }
        if buf.len() > 64 * 1024 {
            return Err(msg("xhttp transport: response head too large"));
        }
    }
}

/// Decode a chunked (or raw) response body into app writes.
pub(crate) async fn pump_download<S: tokio::io::AsyncRead + Unpin>(
    mut stream: S,
    headers: &[(String, String)],
    leftover: Vec<u8>,
    mut app_wr: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    if !chunked {
        if !leftover.is_empty() && app_wr.write_all(&leftover).await.is_err() {
            return;
        }
        let _ = tokio::io::copy(&mut stream, &mut app_wr).await;
        let _ = app_wr.shutdown().await;
        return;
    }
    let mut pending = leftover;
    let mut chunk = [0u8; 16 * 1024];
    'outer: loop {
        // Parse chunk size line.
        let size = loop {
            if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&pending[..pos]).into_owned();
                pending.drain(..pos + 2);
                let size_str = line.split(';').next().unwrap_or_default().trim();
                match usize::from_str_radix(size_str, 16) {
                    Ok(size) => break size,
                    Err(_) => break 'outer,
                }
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break 'outer,
                Ok(n) => pending.extend_from_slice(&chunk[..n]),
            }
        };
        if size == 0 {
            break;
        }
        let mut remaining = size;
        while remaining > 0 {
            if pending.is_empty() {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            }
            let take = remaining.min(pending.len());
            let data: Vec<u8> = pending.drain(..take).collect();
            if app_wr.write_all(&data).await.is_err() {
                return;
            }
            remaining -= take;
        }
        // Trailing CRLF after chunk data.
        let mut crlf = 0;
        while crlf < 2 {
            if pending.is_empty() {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            }
            pending.drain(..1);
            crlf += 1;
        }
    }
    let _ = app_wr.shutdown().await;
}

pub(crate) async fn write_chunk<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    data: &[u8],
) -> std::io::Result<()> {
    stream
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    stream.write_all(data).await?;
    stream.write_all(b"\r\n").await
}

pub(crate) fn upload_content_type(options: &XHttpOptions) -> Option<&'static str> {
    if options.no_grpc_header {
        None
    } else {
        Some("application/grpc")
    }
}

pub(crate) fn download_accept(options: &XHttpOptions) -> Vec<(String, String)> {
    if options.no_sse_header {
        Vec::new()
    } else {
        vec![("Accept".to_string(), "text/event-stream".to_string())]
    }
}

/// Send one h2 request on a ready SendRequest handle.
/// `end_stream` for bodyless requests (GET download, packet-up
/// with header/cookie placement); long uploads and packet-up
/// bodies follow as DATA frames on the returned SendStream.
pub(crate) async fn h2_send_request(
    send_request: &mut h2::client::SendRequest<bytes::Bytes>,
    req: &XHttpRequest,
    content_length: Option<usize>,
    end_stream: bool,
) -> Result<(h2::client::ResponseFuture, h2::SendStream<bytes::Bytes>), CoreError> {
    let request = req.to_h2(content_length)?;
    // ready() consumes and returns the handle; swap in a clone
    // so the caller's handle stays usable for the next request
    // on the same connection (xmux pool reuse).
    let ready = std::mem::replace(send_request, send_request.clone())
        .ready()
        .await
        .map_err(|e| msg(format!("xhttp transport: h2 connection not ready: {e}")))?;
    let mut ready = ready;
    let (response, send_stream) = ready
        .send_request(request, end_stream)
        .map_err(|e| msg(format!("xhttp transport: h2 send request: {e}")))?;
    *send_request = ready;
    Ok((response, send_stream))
}

/// Pump an h2 response body into app writes. Flow-control
/// capacity is released only after the chunk is written into
/// the bounded duplex bridge: releasing on receipt (the old
/// behavior) replenished the peer's window before the app
/// consumed anything, so a slow consumer let the h2 crate
/// buffer DATA without bound. Now in-flight buffering is
/// capped by the receive window (stream 4 MiB / connection
/// 16 MiB) plus one chunk plus the 64 KiB duplex, and a slow
/// app throttles the peer through the window.
pub(crate) async fn pump_download_h2(
    mut recv_stream: h2::RecvStream,
    mut app_wr: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    while let Some(Ok(data)) = recv_stream.data().await {
        let len = data.len();
        if app_wr.write_all(&data).await.is_err() {
            return;
        }
        let _ = recv_stream.flow_control().release_capacity(len);
    }
    let _ = app_wr.shutdown().await;
}

/// Pump app writes into an h2 request body (stream-one /
/// stream-up upload leg), ending the stream at app EOF.
/// Sends wait for flow-control capacity (`crate::h2_send_data`):
/// bare `send_data` queues beyond the peer window inside the
/// h2 crate without bound, so a fast local writer against a
/// slow / window-closed peer grew memory instead of
/// backpressuring the duplex bridge (Go's http2 transport
/// blocks the body reader the same way).
pub(crate) fn spawn_upload_h2(
    mut app_rd: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    mut send_stream: h2::SendStream<bytes::Bytes>,
) {
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !crate::h2_send_data(
                        &mut send_stream,
                        bytes::Bytes::copy_from_slice(&buf[..n]),
                    )
                    .await
                    {
                        return;
                    }
                }
            }
        }
        let _ = send_stream.send_data(bytes::Bytes::new(), true);
    });
}

/// Drain an h2 response we do not read (stream-up upload leg:
/// the 200 head, then padding/empty body until upload ends).
pub(crate) fn spawn_drain_h2(response: h2::client::ResponseFuture) {
    runtime::spawn_scoped(async move {
        if let Ok(response) = response.await {
            let mut body = response.into_body();
            while let Some(Ok(data)) = body.data().await {
                let _ = body.flow_control().release_capacity(data.len());
            }
        }
    });
}

/// stream-one over an existing stream (also auto fallback).
/// `version` is the effective version for this connection
/// (decide_http_version + negotiated ALPN, resolved by the
/// caller that dialed TLS).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn xhttp_wrap(
    stream: BoxStream,
    options: &XHttpOptions,
    fallback_host: &str,
    version: XHttpVersion,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        xhttp_wrap_inner(stream, options, fallback_host, version).await?,
        underlay_fd,
    ))
}

pub(crate) async fn xhttp_wrap_inner(
    mut stream: BoxStream,
    options: &XHttpOptions,
    fallback_host: &str,
    version: XHttpVersion,
) -> Result<BoxStream, CoreError> {
    let mode = if options.mode.is_empty() {
        "auto"
    } else {
        options.mode.as_str()
    };
    if mode != "stream-one" && mode != "auto" {
        return Err(msg(format!(
            "xhttp transport: mode {mode} needs multiple connections (engine redial path)"
        )));
    }
    let host = pick_host(options, fallback_host);
    let method = if options.uplink_http_method.is_empty() {
        "POST"
    } else {
        options.uplink_http_method.as_str()
    };
    let req = build_request(
        options,
        method,
        &host,
        None,
        None,
        upload_content_type(options),
        &download_accept(options),
    )?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (app_rd, app_wr) = tokio::io::split(bridge);
    if version == XHttpVersion::H2 {
        let mut send_request = crate::stream::h2_client(stream, "", "").await?;
        let (response, send_stream) = h2_send_request(&mut send_request, &req, None, false).await?;
        spawn_upload_h2(app_rd, send_stream);
        // Response head read in the download pump so upload can
        // proceed concurrently (client.go openStream returns at
        // GotConn, before the response).
        runtime::spawn_scoped(async move {
            match response.await {
                Ok(response) if response.status().is_success() => {
                    pump_download_h2(response.into_body(), app_wr).await;
                }
                _ => {
                    let mut app_wr = app_wr;
                    let _ = app_wr.shutdown().await;
                }
            }
        });
        return Ok(Box::pin(app));
    }
    stream.write_all(req.to_h1(true, None).as_bytes()).await?;
    // Response head arrives after server accepts; read it in the
    // download pump so upload can proceed concurrently. But the
    // caller expects dial completion; Xray stream-one also returns
    // before response. We still surface immediate rejection by
    // peeking with a short timeout is racy, so just bridge.
    let mut app_rd = app_rd;
    let (mut rd, mut wr) = tokio::io::split(stream);
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if write_chunk(&mut wr, &buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.write_all(b"0\r\n\r\n").await;
        let _ = wr.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        match read_response_head(&mut rd).await {
            Ok((status, headers, leftover)) if (200..300).contains(&status) => {
                pump_download(rd, &headers, leftover, app_wr).await;
            }
            _ => {
                let mut app_wr = app_wr;
                let _ = app_wr.shutdown().await;
            }
        }
    });
    Ok(Box::pin(app))
}

/// stream-one over an HTTP/3 connection: one request stream,
/// DATA frames up + down.
pub async fn xhttp_wrap_h3(
    mut client: H3Client,
    options: &XHttpOptions,
    fallback_host: &str,
) -> Result<BoxStream, CoreError> {
    let host = pick_host(options, fallback_host);
    let method = if options.uplink_http_method.is_empty() {
        "POST"
    } else {
        options.uplink_http_method.as_str()
    };
    let req = build_request(
        options,
        method,
        &host,
        None,
        None,
        upload_content_type(options),
        &download_accept(options),
    )?;
    let (send, mut recv) = h3_send_request(&mut client, &req, None).await?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (app_rd, app_wr) = tokio::io::split(bridge);
    spawn_upload_h3(app_rd, send, Some(client));
    runtime::spawn_scoped(async move {
        match recv.recv_response().await {
            Ok(response) if response.status().is_success() => {
                pump_download_h3(recv, app_wr).await;
            }
            _ => {
                let mut app_wr = app_wr;
                let _ = app_wr.shutdown().await;
            }
        }
    });
    Ok(Box::pin(app))
}

/// Resolved xmux limits (transport/v2rayxhttp/config.go +
/// mux.go): an absent or all-zero xmux gets the Xray defaults
/// max_connections=3, h_max_request_times=600-900,
/// h_max_reusable_secs=1800-3000.
pub(crate) struct XmuxLimits {
    /// Parallel packet-up POSTs / pooled connections.
    pub(crate) parallel: usize,
    pub(crate) h_max_request_times: (i64, i64),
    pub(crate) h_max_reusable_secs: (i64, i64),
    /// Idle pooled-connection lifetime; None = keep-alive off.
    pub(crate) idle_timeout: Option<std::time::Duration>,
}

pub(crate) fn xmux_limits(options: &XHttpOptions) -> XmuxLimits {
    let xmux = options.xmux.clone().unwrap_or_default();
    let all_zero = xmux.max_concurrency == (0, 0)
        && xmux.max_connections == (0, 0)
        && xmux.c_max_reuse_times == (0, 0)
        && xmux.h_max_request_times == (0, 0)
        && xmux.h_max_reusable_secs == (0, 0)
        && xmux.h_keep_alive_period == 0;
    let (max_connections, h_max_request_times, h_max_reusable_secs) = if all_zero {
        ((3, 3), (600, 900), (1800, 3000))
    } else {
        (
            xmux.max_connections,
            xmux.h_max_request_times,
            xmux.h_max_reusable_secs,
        )
    };
    // mux.go getXmuxClient: max_connections caps the pool;
    // max_concurrency caps streams per connection (HTTP/1.1
    // here: parallel POSTs, pool grows to match). Unbounded
    // (both zero in a partial xmux) falls back to the default
    // pool size so POSTs stay bounded.
    let parallel = if max_connections.1 > 0 {
        rand_range(max_connections, (0, 0))
    } else if xmux.max_concurrency.1 > 0 {
        rand_range(xmux.max_concurrency, (0, 0))
    } else {
        3
    }
    .clamp(1, 64) as usize;
    let idle_timeout = match xmux.h_keep_alive_period {
        // 0 = default (H2 45s in mux.go terms; applied here as
        // the HTTP/1.1 idle timeout), negative = off.
        0 => Some(std::time::Duration::from_secs(45)),
        secs if secs > 0 => Some(std::time::Duration::from_secs(secs as u64)),
        _ => None,
    };
    XmuxLimits {
        parallel,
        h_max_request_times,
        h_max_reusable_secs,
        idle_timeout,
    }
}

/// One pooled connection for packet-up POSTs (mux.go
/// xmuxClient: leftRequests + unreusableAt): an HTTP/1.1
/// keep-alive stream or an h2 SendRequest handle (packet-up
/// POST = one h2 stream on it).
pub(crate) enum PooledTransport {
    H1(BoxStream),
    H2(h2::client::SendRequest<bytes::Bytes>),
    H3(H3Client),
}

pub(crate) struct PooledConn {
    pub(crate) transport: PooledTransport,
    pub(crate) left_requests: i64,
    pub(crate) unreusable_at: Option<std::time::Instant>,
    pub(crate) last_used: std::time::Instant,
}

impl PooledConn {
    pub(crate) fn reusable(&self, idle_timeout: Option<std::time::Duration>) -> bool {
        if self.left_requests <= 0 {
            return false;
        }
        if self
            .unreusable_at
            .is_some_and(|at| std::time::Instant::now() > at)
        {
            return false;
        }
        if let Some(timeout) = idle_timeout {
            if self.last_used.elapsed() > timeout {
                return false;
            }
        }
        true
    }
}

/// stream-up / packet-up / auto (and stream-one) with redial
/// closures producing a fresh connection per HTTP request: a
/// tls-wrapped TCP stream plus its effective HTTP version, or
/// an HTTP/3 connection when the leg decided h3. `download_dial`
/// is the download_settings endpoint (its own server/tls/
/// dialer, built by the engine); when present the GET
/// stream-down leg uses it with the nested download XHTTP
/// parameters, exactly like xhttp.go DialContext.
#[allow(clippy::too_many_arguments)]
pub async fn xhttp_dial<F, Fut, G, Gut>(
    options: &XHttpOptions,
    fallback_host: &str,
    reality: bool,
    mut dial: F,
    download_dial: Option<G>,
) -> Result<BoxStream, CoreError>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<XHttpDialed, CoreError>>,
    G: FnMut() -> Gut + Send + 'static,
    Gut: Future<Output = Result<XHttpDialed, CoreError>>,
{
    let download = options
        .download_settings
        .as_ref()
        .filter(|d| d.enabled != Some(false));
    if download.is_some() && download_dial.is_none() {
        return Err(msg(
            "xhttp: download_settings requires the engine download dial path",
        ));
    }
    let mode = if options.mode.is_empty() {
        "auto"
    } else {
        options.mode.as_str()
    };
    // xhttp.go DialContext mode resolution.
    let mode = if mode == "auto" {
        if reality {
            if download.is_some() {
                "stream-up"
            } else {
                "stream-one"
            }
        } else {
            "packet-up"
        }
    } else {
        mode
    };
    if mode == "stream-one" {
        if download.is_some() {
            return Err(msg(
                "xhttp: can not use download_settings in stream-one mode",
            ));
        }
        return match dial().await? {
            XHttpDialed::Tcp(stream, version) => {
                xhttp_wrap(stream, options, fallback_host, version).await
            }
            XHttpDialed::H3(client) => xhttp_wrap_h3(client, options, fallback_host).await,
        };
    }
    let host = pick_host(options, fallback_host);
    let session = session_id(options);
    let options = options.clone();

    // Download: GET <path>/<session>, on the download endpoint
    // with its nested parameters when download_settings is set
    // (session id still comes from the upload config).
    let (download_options, download_host) = match &download {
        Some(download) => {
            let fallback = if download.server.is_empty() {
                fallback_host
            } else {
                download.server.as_str()
            };
            (
                download.options.clone(),
                pick_host(&download.options, fallback),
            )
        }
        None => (options.clone(), host.clone()),
    };
    let download_dialed = match download_dial {
        Some(mut download_dial) => download_dial().await?,
        None => dial().await?,
    };
    let req = build_request(
        &download_options,
        "GET",
        &download_host,
        Some(&session),
        None,
        None,
        &download_accept(&download_options),
    )?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, app_wr) = tokio::io::split(bridge);
    if let XHttpDialed::H3(mut client) = download_dialed {
        let (mut send, mut recv) = h3_send_request(&mut client, &req, None).await?;
        send.finish()
            .await
            .map_err(|e| msg(format!("xhttp transport: download h3 finish: {e}")))?;
        let response = recv
            .recv_response()
            .await
            .map_err(|e| msg(format!("xhttp transport: download h3 response: {e}")))?;
        if !response.status().is_success() {
            return Err(msg(format!(
                "xhttp transport: download unexpected status {}",
                response.status()
            )));
        }
        runtime::spawn_scoped(async move {
            let _client = client;
            pump_download_h3(recv, app_wr).await;
        });
    } else if let XHttpDialed::Tcp(download_stream, XHttpVersion::H2) = download_dialed {
        let mut send_request = crate::stream::h2_client(download_stream, "", "").await?;
        let (response, _send_stream) = h2_send_request(&mut send_request, &req, None, true).await?;
        let response = response
            .await
            .map_err(|e| msg(format!("xhttp transport: download h2 response: {e}")))?;
        if !response.status().is_success() {
            return Err(msg(format!(
                "xhttp transport: download unexpected status {}",
                response.status()
            )));
        }
        runtime::spawn_scoped(async move {
            pump_download_h2(response.into_body(), app_wr).await;
        });
    } else if let XHttpDialed::Tcp(mut download_stream, _) = download_dialed {
        download_stream
            .write_all(req.to_h1(false, None).as_bytes())
            .await?;
        let (status, headers, leftover) = read_response_head(&mut download_stream).await?;
        if !(200..300).contains(&status) {
            return Err(msg(format!(
                "xhttp transport: download unexpected status {status}"
            )));
        }
        runtime::spawn_scoped(async move {
            pump_download(download_stream, &headers, leftover, app_wr).await;
        });
    }

    let method = if options.uplink_http_method.is_empty() {
        "POST".to_string()
    } else {
        options.uplink_http_method.clone()
    };
    if mode == "stream-up" {
        let upload_dialed = dial().await?;
        let req = build_request(
            &options,
            &method,
            &host,
            Some(&session),
            None,
            upload_content_type(&options),
            &[],
        )?;
        if let XHttpDialed::H3(mut client) = upload_dialed {
            let (send, recv) = h3_send_request(&mut client, &req, None).await?;
            spawn_drain_h3(recv, None);
            spawn_upload_h3(app_rd, send, Some(client));
            return Ok(Box::pin(app));
        }
        let (mut upload, upload_version) = match upload_dialed {
            XHttpDialed::Tcp(stream, version) => (stream, version),
            XHttpDialed::H3(_) => unreachable!(),
        };
        if upload_version == XHttpVersion::H2 {
            let mut send_request = crate::stream::h2_client(upload, "", "").await?;
            let (response, send_stream) =
                h2_send_request(&mut send_request, &req, None, false).await?;
            spawn_drain_h2(response);
            spawn_upload_h2(app_rd, send_stream);
            return Ok(Box::pin(app));
        }
        upload.write_all(req.to_h1(true, None).as_bytes()).await?;
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if write_chunk(&mut upload, &buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = upload.write_all(b"0\r\n\r\n").await;
            let _ = upload.shutdown().await;
        });
    } else {
        // packet-up: sequenced POSTs over the xmux pool
        // (mux.go): up to `parallel` POSTs in flight on
        // reusable connections, rotating by request count and
        // age. The dial future is not necessarily Send (engine
        // dial recursion), so run the upload loop on its own
        // current-thread runtime with a LocalSet.
        let max_post =
            rand_range(options.sc_max_each_post_bytes, (1_000_000, 1_000_000)).max(1024) as usize;
        let min_interval_ms = rand_range(options.sc_min_posts_interval_ms, (30, 30)).max(0) as u64;
        let data_placement = options.uplink_data_placement.clone();
        let limits = xmux_limits(&options);
        // The packet-up dials run on a dedicated thread;
        // carry this engine's scope across (cert store /
        // NTP clock for the TLS legs it dials).
        let scope = runtime::current_engine_scope();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("xhttp packet-up runtime");
            let local = tokio::task::LocalSet::new();
            local.block_on(
                &runtime,
                runtime::with_engine_scope_opt_local(scope, async move {
                    let dial = std::rc::Rc::new(std::cell::RefCell::new(dial));
                    let pool: std::rc::Rc<std::cell::RefCell<Vec<PooledConn>>> =
                        std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
                    let semaphore =
                        std::sync::Arc::new(tokio::sync::Semaphore::new(limits.parallel));
                    let failed = std::rc::Rc::new(std::cell::Cell::new(false));
                    let mut seq: u64 = 0;
                    let mut buf = vec![0u8; max_post.min(64 * 1024)];
                    let mut last_post: Option<std::time::Instant> = None;
                    'read: loop {
                        let n = match app_rd.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        let mut offset = 0;
                        while offset < n {
                            if failed.get() {
                                break 'read;
                            }
                            let take = n - offset;
                            let payload = buf[offset..offset + take].to_vec();
                            offset += take;
                            // sc_min_posts_interval_ms pacing between
                            // POST starts (xhttp.go runPacketUp).
                            if min_interval_ms > 0 {
                                if let Some(last) = last_post {
                                    let wait = std::time::Duration::from_millis(min_interval_ms)
                                        .saturating_sub(last.elapsed());
                                    if !wait.is_zero() {
                                        tokio::time::sleep(wait).await;
                                    }
                                }
                            }
                            last_post = Some(std::time::Instant::now());
                            let Ok(permit) = semaphore.clone().acquire_owned().await else {
                                break 'read;
                            };
                            let this_seq = seq;
                            seq += 1;
                            let dial = dial.clone();
                            let pool = pool.clone();
                            let failed = failed.clone();
                            let options = options.clone();
                            let host = host.clone();
                            let session = session.clone();
                            let method = method.clone();
                            let data_placement = data_placement.clone();
                            let h_max_request_times = limits.h_max_request_times;
                            let h_max_reusable_secs = limits.h_max_reusable_secs;
                            let idle_timeout = limits.idle_timeout;
                            runtime::spawn_local_scoped(async move {
                                let _permit = permit;
                                // Checkout a reusable pooled
                                // connection (mux.go getXmuxClient
                                // pruning), else dial fresh.
                                let pooled = {
                                    let mut pool = pool.borrow_mut();
                                    pool.retain(|conn| conn.reusable(idle_timeout));
                                    pool.pop()
                                };
                                let mut conn = match pooled {
                                    Some(conn) => conn,
                                    None => {
                                        let dial_future = {
                                            let mut dial = dial.borrow_mut();
                                            dial()
                                        };
                                        let Ok(dialed) = dial_future.await else {
                                            failed.set(true);
                                            return;
                                        };
                                        let transport = match dialed {
                                            XHttpDialed::H3(client) => PooledTransport::H3(client),
                                            XHttpDialed::Tcp(stream, XHttpVersion::H2) => {
                                                match crate::stream::h2_client(stream, "", "").await
                                                {
                                                    Ok(send_request) => {
                                                        PooledTransport::H2(send_request)
                                                    }
                                                    Err(_) => {
                                                        failed.set(true);
                                                        return;
                                                    }
                                                }
                                            }
                                            XHttpDialed::Tcp(stream, _) => {
                                                PooledTransport::H1(stream)
                                            }
                                        };
                                        let left_requests = rand_range(h_max_request_times, (0, 0));
                                        let reusable_secs = rand_range(h_max_reusable_secs, (0, 0));
                                        PooledConn {
                                            transport,
                                            left_requests: if left_requests > 0 {
                                                left_requests
                                            } else {
                                                i64::MAX
                                            },
                                            unreusable_at: (reusable_secs > 0).then(|| {
                                                std::time::Instant::now()
                                                    + std::time::Duration::from_secs(
                                                        reusable_secs as u64,
                                                    )
                                            }),
                                            last_used: std::time::Instant::now(),
                                        }
                                    }
                                };
                                let (extra, body): (Vec<(String, String)>, Vec<u8>) =
                                    match data_placement.as_str() {
                                        "" | "body" | "auto" => (Vec::new(), payload),
                                        "header" | "cookie" => {
                                            (uplink_data_headers(&options, &payload), Vec::new())
                                        }
                                        _ => {
                                            failed.set(true);
                                            return;
                                        }
                                    };
                                let Ok(req) = build_request(
                                    &options,
                                    &method,
                                    &host,
                                    Some(&session),
                                    Some(this_seq),
                                    upload_content_type(&options),
                                    &extra,
                                ) else {
                                    failed.set(true);
                                    return;
                                };
                                conn.left_requests -= 1;
                                // One packet-up POST: an h2 stream
                                // on the pooled connection, or an
                                // HTTP/1.1 request on the keep-alive
                                // stream. Keep the connection for
                                // reuse after a drained 200 unless
                                // the server asked to close it.
                                let reusable = match &mut conn.transport {
                                    PooledTransport::H2(send_request) => {
                                        let sent = h2_send_request(
                                            send_request,
                                            &req,
                                            Some(body.len()),
                                            body.is_empty(),
                                        )
                                        .await;
                                        let Ok((response, mut send_stream)) = sent else {
                                            failed.set(true);
                                            return;
                                        };
                                        // Capacity-waiting send: the
                                        // POST body (up to
                                        // sc_max_each_post_bytes)
                                        // must not queue beyond the
                                        // peer window; the parallel
                                        // semaphore slot is held
                                        // while waiting, which is
                                        // what backpressures the
                                        // upload read loop.
                                        if !body.is_empty()
                                            && (!crate::h2_send_data(
                                                &mut send_stream,
                                                bytes::Bytes::from(body),
                                            )
                                            .await
                                                || send_stream
                                                    .send_data(bytes::Bytes::new(), true)
                                                    .is_err())
                                        {
                                            failed.set(true);
                                            return;
                                        }
                                        match response.await {
                                            Ok(response) if response.status().is_success() => {
                                                let mut resp_body = response.into_body();
                                                let mut drained = true;
                                                while let Some(data) = resp_body.data().await {
                                                    match data {
                                                        Ok(data) => {
                                                            let _ = resp_body
                                                                .flow_control()
                                                                .release_capacity(data.len());
                                                        }
                                                        Err(_) => {
                                                            drained = false;
                                                            break;
                                                        }
                                                    }
                                                }
                                                drained
                                            }
                                            _ => {
                                                failed.set(true);
                                                return;
                                            }
                                        }
                                    }
                                    PooledTransport::H3(client) => {
                                        let sent =
                                            h3_send_request(client, &req, Some(body.len())).await;
                                        let Ok((mut send, mut recv)) = sent else {
                                            failed.set(true);
                                            return;
                                        };
                                        if !body.is_empty()
                                            && send
                                                .send_data(bytes::Bytes::from(body))
                                                .await
                                                .is_err()
                                        {
                                            failed.set(true);
                                            return;
                                        }
                                        if send.finish().await.is_err() {
                                            failed.set(true);
                                            return;
                                        }
                                        match recv.recv_response().await {
                                            Ok(response) if response.status().is_success() => {
                                                let mut drained = true;
                                                loop {
                                                    match recv.recv_data().await {
                                                        Ok(Some(_)) => {}
                                                        Ok(None) => break,
                                                        Err(_) => {
                                                            drained = false;
                                                            break;
                                                        }
                                                    }
                                                }
                                                drained
                                            }
                                            _ => {
                                                failed.set(true);
                                                return;
                                            }
                                        }
                                    }
                                    PooledTransport::H1(stream) => {
                                        if stream
                                            .write_all(
                                                req.to_h1(false, Some(body.len())).as_bytes(),
                                            )
                                            .await
                                            .is_err()
                                            || stream.write_all(&body).await.is_err()
                                        {
                                            failed.set(true);
                                            return;
                                        }
                                        match read_response_head(stream).await {
                                            Ok((status, headers, leftover)) => {
                                                if !(200..300).contains(&status) {
                                                    failed.set(true);
                                                    return;
                                                }
                                                let close = headers.iter().any(|(k, v)| {
                                                    k == "connection"
                                                        && v.to_ascii_lowercase().contains("close")
                                                });
                                                // Drain a content-length
                                                // body before reuse.
                                                let mut remaining = headers
                                                    .iter()
                                                    .find(|(k, _)| k == "content-length")
                                                    .and_then(|(_, v)| v.parse::<usize>().ok())
                                                    .unwrap_or(0)
                                                    .saturating_sub(leftover.len());
                                                let mut drain = [0u8; 4096];
                                                while remaining > 0 {
                                                    match stream.read(&mut drain).await {
                                                        Ok(0) | Err(_) => {
                                                            remaining = usize::MAX;
                                                            break;
                                                        }
                                                        Ok(n) => {
                                                            remaining = remaining.saturating_sub(n);
                                                        }
                                                    }
                                                }
                                                !close && remaining == 0
                                            }
                                            Err(_) => {
                                                failed.set(true);
                                                return;
                                            }
                                        }
                                    }
                                };
                                if reusable && conn.reusable(idle_timeout) {
                                    conn.last_used = std::time::Instant::now();
                                    pool.borrow_mut().push(conn);
                                }
                            });
                        }
                    }
                    // Let in-flight POSTs finish before dropping the
                    // pool (their data is already sequenced).
                    let _ = semaphore.acquire_many(limits.parallel as u32).await;
                }),
            );
        });
    }
    Ok(Box::pin(app))
}

#[cfg(test)]
mod backpressure_tests {
    use super::*;

    /// h2 pair over an in-memory duplex with a tiny server
    /// receive window, so flow-control exhaustion is reached
    /// with a modest payload.
    async fn h2_pair_tiny_window(
        window: u32,
    ) -> (
        h2::client::SendRequest<bytes::Bytes>,
        tokio::sync::mpsc::Receiver<(
            http::Request<h2::RecvStream>,
            h2::server::SendResponse<bytes::Bytes>,
        )>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut server_builder = h2::server::Builder::new();
        server_builder.initial_window_size(window);
        server_builder.initial_connection_window_size(window);
        let server = tokio::spawn(async move { server_builder.handshake(server_io).await });
        let (send_request, connection) = crate::h2_client_builder()
            .handshake(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut connection = server
            .await
            .expect("server task")
            .expect("server handshake");
        // The accept loop drives the h2 connection (flushes
        // frames, processes WINDOW_UPDATE); without it a
        // capacity-waiting sender stalls forever.
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            while let Some(Ok(stream)) = connection.accept().await {
                if tx.send(stream).await.is_err() {
                    break;
                }
            }
        });
        (send_request, rx)
    }

    fn request() -> http::Request<()> {
        http::Request::builder()
            .method(http::Method::POST)
            .uri("https://example.com/xh")
            .body(())
            .unwrap()
    }

    /// Slow consumer / window exhaustion: the server accepts
    /// the stream but does not read the body, so its 16 KiB
    /// window closes. The upload pump must stop pulling from
    /// the app duplex (writer stays blocked) instead of
    /// queueing the whole payload inside the h2 crate; once
    /// the server drains and releases capacity, the upload
    /// completes byte-exact.
    #[tokio::test]
    async fn upload_waits_for_capacity_and_recovers() {
        let (send_request, mut server_streams) = h2_pair_tiny_window(16 * 1024).await;
        let server = tokio::spawn(async move {
            let (req, mut respond) = server_streams.recv().await.expect("stream");
            let mut body = req.into_body();
            let response = http::Response::builder().status(200).body(()).unwrap();
            let _send = respond.send_response(response, false).unwrap();
            // Hold the window closed: do not poll the body
            // until the test signals via the oneshot in the
            // body-drain phase below (sleep stands in for a
            // slow consumer).
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            let mut received = Vec::new();
            while let Some(Ok(data)) = body.data().await {
                let len = data.len();
                received.extend_from_slice(&data);
                let _ = body.flow_control().release_capacity(len);
            }
            received
        });
        let ready = send_request.ready().await.expect("ready");
        let mut ready = ready;
        let (_response, send_stream) = ready.send_request(request(), false).expect("send");
        let (mut app, bridge) = tokio::io::duplex(64 * 1024);
        let (app_rd, _app_wr) = tokio::io::split(bridge);
        spawn_upload_h2(app_rd, send_stream);
        let payload: Vec<u8> = (0..512 * 1024u32).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            app.write_all(&payload).await.expect("write");
            app.shutdown().await.expect("shutdown");
        });
        // Window (16 KiB) + duplex (64 KiB) + one pump chunk
        // cannot absorb 512 KiB: the writer must still be
        // blocked while the server is not reading. With bare
        // send_data queueing it finished immediately.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!writer.is_finished(), "writer must backpressure");
        tokio::time::timeout(std::time::Duration::from_secs(10), writer)
            .await
            .expect("writer recovers after drain")
            .expect("writer task");
        let received = tokio::time::timeout(std::time::Duration::from_secs(10), server)
            .await
            .expect("server drains")
            .expect("server task");
        assert_eq!(received, expected);
    }

    /// Download side: capacity is released only after the
    /// chunk lands in the app duplex, so a consumer that does
    /// not read closes the window and the server's
    /// capacity-waiting send stalls instead of buffering the
    /// whole body client-side; reading resumes it byte-exact.
    #[tokio::test]
    async fn download_releases_capacity_after_consume() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut client_builder = h2::client::Builder::new();
        client_builder.initial_window_size(16 * 1024);
        client_builder.initial_connection_window_size(16 * 1024);
        let server_builder = h2::server::Builder::new();
        let server = tokio::spawn(async move {
            let mut conn = server_builder.handshake(server_io).await.expect("hs");
            let (tx, mut rx) = tokio::sync::mpsc::channel::<(
                http::Request<h2::RecvStream>,
                h2::server::SendResponse<bytes::Bytes>,
            )>(4);
            // Accept loop drives the connection while the
            // sender below waits for capacity.
            tokio::spawn(async move {
                while let Some(Ok(stream)) = conn.accept().await {
                    if tx.send(stream).await.is_err() {
                        break;
                    }
                }
            });
            let (req, mut respond) = rx.recv().await.expect("stream");
            let _body = req.into_body();
            let response = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            let payload: Vec<u8> = (0..512 * 1024u32).map(|i| (i % 251) as u8).collect();
            let sent = crate::h2_send_data(&mut send, bytes::Bytes::from(payload)).await;
            let _ = send.send_data(bytes::Bytes::new(), true);
            sent
        });
        let (send_request, connection) = client_builder
            .handshake::<_, bytes::Bytes>(client_io)
            .await
            .expect("hs");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut ready = send_request.ready().await.expect("ready");
        let (response, _send_stream) = ready.send_request(request(), true).expect("send");
        let response = response.await.expect("response");
        let (mut app, bridge) = tokio::io::duplex(64 * 1024);
        let (_app_rd, app_wr) = tokio::io::split(bridge);
        let pump = tokio::spawn(pump_download_h2(response.into_body(), app_wr));
        // Do not read the app side: window + duplex absorb far
        // less than 512 KiB, so the server send must stall.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!server.is_finished(), "server send must backpressure");
        let mut received = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            app.read_to_end(&mut received),
        )
        .await
        .expect("download recovers")
        .expect("read");
        let expected: Vec<u8> = (0..512 * 1024u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(received, expected);
        pump.await.expect("pump task");
        drop(ready);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server).await;
    }

    /// h3 QUIC windows are pinned to the shared bounded
    /// defaults, not quinn's unbounded connection window.
    #[test]
    fn h3_transport_windows_are_bounded() {
        let config = xhttp_h3_transport_config();
        let debug = format!("{config:?}");
        assert!(
            debug.contains(&format!(
                "stream_receive_window: {}",
                quic::DEFAULT_STREAM_RECEIVE_WINDOW
            )),
            "{debug}"
        );
        assert!(
            debug.contains(&format!(
                "receive_window: {}",
                quic::DEFAULT_CONNECTION_RECEIVE_WINDOW
            )),
            "{debug}"
        );
        assert!(
            debug.contains(&format!(
                "send_window: {}",
                quic::DEFAULT_STREAM_RECEIVE_WINDOW
            )),
            "{debug}"
        );
        assert!(
            debug.contains("max_concurrent_bidi_streams: 100"),
            "{debug}"
        );
        assert!(debug.contains("max_concurrent_uni_streams: 100"), "{debug}");
    }
}
