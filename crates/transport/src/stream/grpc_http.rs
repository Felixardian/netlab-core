//! Split from `stream.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

// ---- HTTP/2 based transports (grpc / http) ----

/// Bridge an h2 request/response body pair to a duplex stream.
/// `frame` transforms app writes (grpc Hunk framing) and
/// `unframe` statefully transforms response chunks.
pub(crate) fn h2_bridge(
    send_stream: h2::SendStream<bytes::Bytes>,
    recv_stream: h2::RecvStream,
    grpc: bool,
) -> BoxStream {
    h2_bridge_trailers(send_stream, recv_stream, grpc, false)
}

pub(crate) fn h2_bridge_trailers(
    send_stream: h2::SendStream<bytes::Bytes>,
    mut recv_stream: h2::RecvStream,
    grpc: bool,
    grpc_trailers: bool,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let mut send_stream = send_stream;
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let data = if grpc {
                        grpc_frame(&buf[..n])
                    } else {
                        bytes::Bytes::copy_from_slice(&buf[..n])
                    };
                    // Wait for flow-control capacity:
                    // send_data alone queues unbounded
                    // inside the h2 crate.
                    if !crate::h2_send_data(&mut send_stream, data).await {
                        break;
                    }
                }
            }
        }
        if grpc_trailers {
            let _ = send_stream.send_data(bytes::Bytes::new(), false);
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            let _ = send_stream.send_trailers(trailers);
        } else {
            let _ = send_stream.send_data(bytes::Bytes::new(), true);
        }
    });
    runtime::spawn_scoped(async move {
        let mut pending: Vec<u8> = Vec::new();
        while let Some(Ok(data)) = recv_stream.data().await {
            {
                let _ = recv_stream.flow_control().release_capacity(data.len());
                if grpc {
                    pending.extend_from_slice(&data);
                    loop {
                        match grpc_unframe(&mut pending) {
                            Ok(Some(payload)) => {
                                if app_wr.write_all(&payload).await.is_err() {
                                    return;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => return,
                        }
                    }
                } else if app_wr.write_all(&data).await.is_err() {
                    return;
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

pub(crate) fn h2_bridge_grpc(
    send_stream: h2::SendStream<bytes::Bytes>,
    response: h2::client::ResponseFuture,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let mut send_stream = send_stream;
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    // Wait for flow-control capacity:
                    // send_data alone queues unbounded
                    // inside the h2 crate.
                    if !crate::h2_send_data(&mut send_stream, grpc_frame(&buf[..n])).await {
                        break;
                    }
                }
            }
        }
        let _ = send_stream.send_data(bytes::Bytes::new(), true);
    });
    runtime::spawn_scoped(async move {
        let mut recv_stream = match response.await {
            Ok(response) if response.status() == http::StatusCode::OK => response.into_body(),
            _ => {
                let _ = app_wr.shutdown().await;
                return;
            }
        };
        let mut pending: Vec<u8> = Vec::new();
        while let Some(Ok(data)) = recv_stream.data().await {
            let _ = recv_stream.flow_control().release_capacity(data.len());
            pending.extend_from_slice(&data);
            loop {
                match grpc_unframe(&mut pending) {
                    Ok(Some(payload)) => {
                        if app_wr.write_all(&payload).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

/// gRPC message: [0][u32 len][protobuf Hunk{bytes data = 1}]
/// (transport/v2raygrpc/stream.proto).
pub fn grpc_frame(payload: &[u8]) -> bytes::Bytes {
    let mut hunk = vec![0x0au8];
    let mut len = payload.len();
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len > 0 {
            byte |= 0x80;
        }
        hunk.push(byte);
        if len == 0 {
            break;
        }
    }
    hunk.extend_from_slice(payload);
    let mut out = vec![0u8];
    out.extend_from_slice(&(hunk.len() as u32).to_be_bytes());
    out.extend_from_slice(&hunk);
    bytes::Bytes::from(out)
}

/// gRPC message cap: grpc-go's default max receive message
/// size is 4 MiB; without a cap a peer declaring a huge
/// message grows `pending` without bound.
pub(crate) const MAX_GRPC_MESSAGE: usize = 4 * 1024 * 1024;

pub fn grpc_unframe(pending: &mut Vec<u8>) -> Result<Option<Vec<u8>>, CoreError> {
    if pending.len() < 5 {
        return Ok(None);
    }
    if pending[0] != 0 {
        // Compressed-flag set: no compressor is negotiated on
        // the Tun method (grpc-go rejects it likewise).
        return Err(msg("grpc transport: compressed message not supported"));
    }
    let len = u32::from_be_bytes([pending[1], pending[2], pending[3], pending[4]]) as usize;
    if len > MAX_GRPC_MESSAGE {
        return Err(msg("grpc transport: message too large"));
    }
    if pending.len() < 5 + len {
        return Ok(None);
    }
    // Borrow the body until parsing finishes. Dropping the drain consumes
    // exactly this frame even on a parse error, leaving the next one queued.
    let frame = pending.drain(..5 + len);
    let message = &frame.as_slice()[5..];
    // Parse protobuf Hunk: field 1, wire type 2. Unknown
    // fields are skipped (protobuf semantics), malformed
    // varints/lengths are errors, never panics.
    let mut pos = 0;
    let mut payload = Vec::new();
    let read_varint = |message: &[u8], pos: &mut usize| -> Result<u64, CoreError> {
        let mut value: u64 = 0;
        for i in 0..10 {
            let byte = *message
                .get(*pos)
                .ok_or_else(|| msg("grpc transport: truncated hunk"))?;
            *pos += 1;
            if i == 9 && byte > 1 {
                return Err(msg("grpc transport: hunk varint overflow"));
            }
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(msg("grpc transport: hunk varint overflow"))
    };
    while pos < message.len() {
        let tag = read_varint(message, &mut pos)?;
        let (field, wire) = (tag >> 3, tag & 7);
        if field == 0 {
            return Err(msg("grpc transport: invalid hunk field"));
        }
        match wire {
            0 => {
                read_varint(message, &mut pos)?;
            }
            1 => {
                pos = pos
                    .checked_add(8)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| msg("grpc transport: truncated hunk"))?;
            }
            2 => {
                let field_len = usize::try_from(read_varint(message, &mut pos)?)
                    .map_err(|_| msg("grpc transport: hunk field too large"))?;
                let end = pos
                    .checked_add(field_len)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| msg("grpc transport: truncated hunk"))?;
                if field == 1 {
                    payload.extend_from_slice(&message[pos..end]);
                }
                pos = end;
            }
            5 => {
                pos = pos
                    .checked_add(4)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| msg("grpc transport: truncated hunk"))?;
            }
            _ => return Err(msg("grpc transport: invalid hunk wire type")),
        }
    }
    Ok(Some(payload))
}

pub(crate) async fn h2_client(
    stream: BoxStream,
    idle_timeout: &str,
    ping_timeout: &str,
) -> Result<h2::client::SendRequest<bytes::Bytes>, CoreError> {
    h2_client_with_timeout(
        stream,
        idle_timeout,
        ping_timeout,
        std::time::Duration::from_secs(15),
    )
    .await
}

pub(crate) async fn h2_client_with_timeout(
    stream: BoxStream,
    idle_timeout: &str,
    ping_timeout: &str,
    handshake_timeout: std::time::Duration,
) -> Result<h2::client::SendRequest<bytes::Bytes>, CoreError> {
    // C-TR-2: bound the h2 handshake (server SETTINGS) by
    // the official TCPTimeout; a peer that stalls after
    // TLS otherwise hangs the dial forever (grpc-go
    // MinConnectTimeout bounds the same phase upstream).
    let (send_request, connection) = tokio::time::timeout(
        handshake_timeout,
        crate::h2_client_builder().handshake(stream),
    )
    .await
    .map_err(|_| msg("http2 handshake timeout"))?
    .map_err(|e| msg(format!("http2 handshake: {e}")))?;
    let mut connection = connection;
    let mut ping_pong = connection.ping_pong();
    if idle_timeout.is_empty() {
        // The h2 handshake only sends the client preface;
        // neither it nor ready() waits for the server
        // SETTINGS. A PING ack proves the peer is actually
        // speaking h2 (grpc-go MinConnectTimeout bounds
        // the same establishment phase); without it a
        // stalled peer hangs the first stream forever.
        // With idle_timeout set, the keepalive loop below
        // owns ping_pong and bounds stalls instead.
        if let Some(mut probe) = ping_pong.take() {
            let driver = runtime::spawn_scoped(async move {
                let _ = connection.await;
            });
            let result =
                tokio::time::timeout(handshake_timeout, probe.ping(h2::Ping::opaque())).await;
            match result {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(msg(format!("http2 handshake: {e}"))),
                Err(_) => {
                    driver.abort();
                    return Err(msg("http2 handshake timeout"));
                }
            }
            return Ok(send_request);
        }
    }
    if !idle_timeout.is_empty() {
        // keepalive.ClientParameters approximation: PING every
        // idle_timeout, close if no ack within ping_timeout.
        let idle = common::parse_duration(idle_timeout)
            .ok_or_else(|| msg("transport: invalid idle_timeout"))?;
        let ping_timeout = if ping_timeout.is_empty() {
            std::time::Duration::from_secs(20)
        } else {
            common::parse_duration(ping_timeout)
                .ok_or_else(|| msg("transport: invalid ping_timeout"))?
        };
        runtime::spawn_scoped(async move {
            let mut ping_pong = match ping_pong {
                Some(pp) => pp,
                None => {
                    let _ = connection.await;
                    return;
                }
            };
            loop {
                tokio::select! {
                                    result = &mut connection => {
                                        let _ = result;
                                        break;
                                    }
                                    _ = tokio::time::sleep(idle) => {
                                        let ping = h2::Ping::opaque();
                common::power::GRPC_PING.inc();
                                        match tokio::time::timeout(ping_timeout, ping_pong.ping(ping)).await {
                                            Ok(Ok(_)) => continue,
                                            _ => break,
                                        }
                                    }
                                }
            }
        });
    } else {
        runtime::spawn_scoped(async move {
            let _ = connection.await;
        });
    }
    Ok(send_request)
}

/// transport/v2raygrpc client: POST /<service_name>/Tun.
/// C-TR-3: official has no GunService default — an empty
/// service_name stays empty (custom_name.go TunCustomName
/// builds "/" + name + "/Tun", i.e. "//Tun"), and the
/// server registers the empty name the same way.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
/// custom_name.go: "/" + name + "/Tun", empty name included.
pub(crate) fn grpc_path(service_name: &str) -> String {
    format!("/{service_name}/Tun")
}

pub async fn grpc_wrap(
    stream: BoxStream,
    service_name: &str,
    idle_timeout: &str,
    ping_timeout: &str,
    permit_without_stream: bool,
    authority: &str,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        grpc_wrap_inner(
            stream,
            service_name,
            idle_timeout,
            ping_timeout,
            permit_without_stream,
            authority,
        )
        .await?,
        underlay_fd,
    ))
}

pub(crate) async fn grpc_wrap_inner(
    stream: BoxStream,
    service_name: &str,
    idle_timeout: &str,
    ping_timeout: &str,
    permit_without_stream: bool,
    authority: &str,
) -> Result<BoxStream, CoreError> {
    let _ = permit_without_stream; // keepalive without stream: ping loop runs regardless
    let send_request = h2_client(stream, idle_timeout, ping_timeout).await?;
    open_grpc_stream(send_request, service_name, authority)
        .await
        .map_err(|e| e.error)
}

/// Open one Tun stream on a (possibly pooled) h2 session.
/// `ready()` first: on a shared session it applies the
/// server's max-concurrent-streams backpressure and surfaces
/// a dead pooled connection before any request bytes, so the
/// caller can invalidate + redial (grpc-go does the same when
/// a pooled ClientConn is in TRANSIENT_FAILURE).
pub async fn open_grpc_stream(
    send_request: h2::client::SendRequest<bytes::Bytes>,
    service_name: &str,
    authority: &str,
) -> Result<BoxStream, super::pool::OpenError> {
    let uri = format!("https://{authority}{}", grpc_path(service_name));
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|e| super::pool::OpenError::alive(msg(format!("grpc transport: {e}"))))?;
    let mut ready = send_request
        .ready()
        .await
        .map_err(|e| super::pool::OpenError::dead(msg(format!("grpc transport: {e}"))))?;
    let (response, send_stream) = ready
        .send_request(request, false)
        .map_err(|e| super::pool::OpenError::dead(msg(format!("grpc transport: {e}"))))?;
    // Do not await response headers before uploading: the
    // official grpc server sends headers only after the first
    // request message (verified vs 1.15.0-beta.1), so awaiting
    // here deadlocks. Bridge upload immediately and resolve
    // the response in the download pump.
    Ok(h2_bridge_grpc(send_stream, response))
}

/// Headers legal on an HTTP/2 request. Subscription http
/// transports routinely carry HTTP/1.1 connection-specific
/// headers (classic Clash http-opts: `Connection: keep-alive`);
/// Go's http2 transport strips them silently, while the h2
/// crate rejects the whole request as "malformed headers".
/// Drop connection-specific fields (RFC 9113 §8.2.2), `Host`
/// (carried by :authority) and `TE` values other than
/// `trailers`, matching Go. Invalid names/values are dropped
/// for the same reason: one junk header must not kill the node.
pub use common::sanitize_h2_headers;

/// transport/v2rayhttp client: HTTP/2 request, method default PUT.
#[allow(clippy::too_many_arguments)]
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn http_wrap(
    stream: BoxStream,
    hosts: &[String],
    path: &str,
    method: &str,
    headers: &[(String, String)],
    idle_timeout: &str,
    ping_timeout: &str,
    authority: &str,
    tls_enabled: bool,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        http_wrap_inner(
            stream,
            hosts,
            path,
            method,
            headers,
            idle_timeout,
            ping_timeout,
            authority,
            tls_enabled,
        )
        .await?,
        underlay_fd,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn http_wrap_inner(
    stream: BoxStream,
    hosts: &[String],
    path: &str,
    method: &str,
    headers: &[(String, String)],
    idle_timeout: &str,
    ping_timeout: &str,
    authority: &str,
    tls_enabled: bool,
) -> Result<BoxStream, CoreError> {
    // Official v2rayhttp NewClient: no TLS = HTTP/1.1 conn
    // (request head + raw body, 200 response head stripped);
    // TLS = HTTP/2. Default host with TLS is www.example.com,
    // without TLS the server address (authority here).
    let (host, path, method) = http_target(hosts, path, method, authority, tls_enabled);
    let method = method.as_str();
    if !tls_enabled {
        // HTTP1Conn: request head is written with the first
        // payload write and the 200 response head is stripped
        // on first read (lazy both ways, official conn.go);
        // eagerly waiting for the response would deadlock
        // against servers that answer after the first bytes.
        let mut req = format!("{method} {path} HTTP/1.1\r\n");
        let mut has_host = false;
        for (key, value) in headers {
            if key.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            req.push_str(&format!("{key}: {value}\r\n"));
        }
        if !has_host {
            req.push_str(&format!("Host: {host}\r\n"));
        }
        req.push_str("\r\n");
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
        let (mut rd, mut wr) = tokio::io::split(stream);
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 16 * 1024];
            let mut head_pending = Some(req.into_bytes());
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Some(head) = head_pending.take() {
                            if wr.write_all(&head).await.is_err() {
                                break;
                            }
                        }
                        if wr.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            // Even with no payload, a half-close must surface
            // the request so the server can answer/close.
            if let Some(head) = head_pending.take() {
                let _ = wr.write_all(&head).await;
            }
            let _ = wr.shutdown().await;
        });
        runtime::spawn_scoped(async move {
            // Strip the response head (must be 200).
            let mut pending: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 16 * 1024];
            let leftover = loop {
                if let Some(pos) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&pending[..pos + 4]).into_owned();
                    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
                        let _ = app_wr.shutdown().await;
                        return;
                    }
                    break pending.split_off(pos + 4);
                }
                if pending.len() > 64 * 1024 {
                    let _ = app_wr.shutdown().await;
                    return;
                }
                match rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => {
                        let _ = app_wr.shutdown().await;
                        return;
                    }
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            };
            if !leftover.is_empty() && app_wr.write_all(&leftover).await.is_err() {
                return;
            }
            let _ = tokio::io::copy(&mut rd, &mut app_wr).await;
            let _ = app_wr.shutdown().await;
        });
        return Ok(Box::pin(app));
    }
    let send_request = h2_client(stream, idle_timeout, ping_timeout).await?;
    open_http_h2_stream(send_request, &host, &path, method, headers)
        .await
        .map_err(|e| e.error)
}

/// v2rayhttp request target normalization (host pick, path
/// slash, method default), shared by the pooled-session open
/// path in the engine and `http_wrap_inner`.
pub fn http_target(
    hosts: &[String],
    path: &str,
    method: &str,
    authority: &str,
    tls_enabled: bool,
) -> (String, String, String) {
    let host = if hosts.is_empty() {
        if tls_enabled {
            "www.example.com".to_string()
        } else {
            authority.to_string()
        }
    } else {
        hosts[(random_bytes(1)[0] as usize) % hosts.len()].clone()
    };
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let method = if method.is_empty() { "PUT" } else { method };
    (host, path, method.to_string())
}

/// Open one request stream on a (possibly pooled) h2 session
/// (v2rayhttp with TLS). Transport errors before a response
/// mark the session dead for invalidate + redial; an HTTP
/// status rejection does not (the session is healthy).
pub async fn open_http_h2_stream(
    send_request: h2::client::SendRequest<bytes::Bytes>,
    host: &str,
    path: &str,
    method: &str,
    headers: &[(String, String)],
) -> Result<BoxStream, super::pool::OpenError> {
    let mut builder = http::Request::builder()
        .method(method)
        .uri(format!("https://{host}{path}"));
    for (k, v) in sanitize_h2_headers(headers) {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let request = builder
        .body(())
        .map_err(|e| super::pool::OpenError::alive(msg(format!("http transport: {e}"))))?;
    let mut ready = send_request
        .ready()
        .await
        .map_err(|e| super::pool::OpenError::dead(msg(format!("http transport: {e}"))))?;
    let (response, send_stream) = ready
        .send_request(request, false)
        .map_err(|e| super::pool::OpenError::dead(msg(format!("http transport: {e}"))))?;
    let response = response
        .await
        .map_err(|e| super::pool::OpenError::dead(msg(format!("http transport: {e}"))))?;
    if !response.status().is_success() {
        return Err(super::pool::OpenError::alive(msg(format!(
            "http transport: unexpected status {}",
            response.status()
        ))));
    }
    Ok(h2_bridge(send_stream, response.into_body(), false))
}

/// Handler for one accepted h2 transport stream (grpc Tun /
/// http request body) as a duplex proxy stream. Second
/// argument is the forwarded source (grpc-lite and HTTP). None retains
/// the TCP peer. A zero port inherits the peer port.
pub type H2StreamHandler = std::sync::Arc<
    dyn Fn(
            BoxStream,
            Option<std::net::SocketAddr>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// transport/v2raygrpc server: h2 POST /<service_name>/Tun,
/// Hunk framing both ways, grpc-status trailer at end. Every
/// Tun stream on the pooled h2 connection is handed to
/// `handler` as its own proxy connection (official
/// transport/v2raygrpc server.go).
/// Server keepalive (F-TR2): grpc KeepaliveParams{Time:
/// idle, Timeout: ping} / http IdleTimeout. PING every
/// idle_timeout; no ack within ping_timeout (default 20s,
/// grpc-go) signals the accept loop to close. Without
/// permit_without_stream, idle periods with no active
/// stream do not ping (grpc-go ServerParameters).
pub(crate) fn spawn_h2_server_keepalive(
    ping_pong: Option<h2::PingPong>,
    idle_timeout: &str,
    ping_timeout: &str,
    permit_without_stream: bool,
    active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> Result<Option<tokio::sync::oneshot::Receiver<()>>, CoreError> {
    if idle_timeout.is_empty() {
        return Ok(None);
    }
    let idle = common::parse_duration(idle_timeout)
        .ok_or_else(|| msg("transport: invalid idle_timeout"))?;
    if idle.is_zero() {
        return Ok(None);
    }
    let ping_timeout = if ping_timeout.is_empty() {
        std::time::Duration::from_secs(20)
    } else {
        common::parse_duration(ping_timeout)
            .ok_or_else(|| msg("transport: invalid ping_timeout"))?
    };
    let Some(mut ping_pong) = ping_pong else {
        return Ok(None);
    };
    let (dead_tx, dead_rx) = tokio::sync::oneshot::channel();
    runtime::spawn_scoped(async move {
        loop {
            tokio::time::sleep(idle).await;
            if !permit_without_stream && active.load(std::sync::atomic::Ordering::Relaxed) == 0 {
                continue;
            }
            common::power::GRPC_PING.inc();
            match tokio::time::timeout(ping_timeout, ping_pong.ping(h2::Ping::opaque())).await {
                Ok(Ok(_)) => continue,
                _ => {
                    let _ = dead_tx.send(());
                    return;
                }
            }
        }
    });
    Ok(Some(dead_rx))
}

#[allow(clippy::too_many_arguments)]
pub async fn grpc_serve(
    stream: BoxStream,
    peer: std::net::SocketAddr,
    xff: &common::XForwardedForOptions,
    service_name: &str,
    idle_timeout: &str,
    ping_timeout: &str,
    permit_without_stream: bool,
    handler: H2StreamHandler,
) -> Result<(), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let expected = grpc_path(service_name);
    let mut connection = crate::h2_server_builder()
        .handshake(stream)
        .await
        .map_err(|e| msg(format!("grpc transport server handshake: {e}")))?;
    let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut dead = spawn_h2_server_keepalive(
        connection.ping_pong(),
        idle_timeout,
        ping_timeout,
        permit_without_stream,
        active.clone(),
    )?;
    // Idle close (common::H2_SERVER_IDLE_TIMEOUT), unless
    // keepalive was configured to ping without streams,
    // which is an explicit keep-idle-alive request.
    let hard_idle = if permit_without_stream && !idle_timeout.is_empty() {
        None
    } else {
        Some(common::H2_SERVER_IDLE_TIMEOUT)
    };
    let mut idle_since = std::time::Instant::now();
    loop {
        let accepted = match &mut dead {
            Some(dead) => {
                tokio::select! {
                    accepted = connection.accept() => accepted,
                    _ = dead => return Ok(()),
                    _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {
                        if active.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                            idle_since = std::time::Instant::now();
                        } else if hard_idle.is_some_and(|idle| idle_since.elapsed() >= idle) {
                            return Ok(());
                        }
                        continue;
                    }
                }
            }
            None => {
                match tokio::time::timeout(std::time::Duration::from_secs(30), connection.accept())
                    .await
                {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        if active.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                            idle_since = std::time::Instant::now();
                        } else if hard_idle.is_some_and(|idle| idle_since.elapsed() >= idle) {
                            return Ok(());
                        }
                        continue;
                    }
                }
            }
        };
        idle_since = std::time::Instant::now();
        let Some(accepted) = accepted else { break };
        let (request, mut respond) =
            accepted.map_err(|e| msg(format!("grpc transport server accept: {e}")))?;
        if request.method() != http::Method::POST || request.uri().path() != expected {
            let response = http::Response::builder()
                .status(http::StatusCode::NOT_FOUND)
                .body(())
                .unwrap();
            let _ = respond.send_response(response, true);
            continue;
        }
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .body(())
            .unwrap();
        let send_stream = respond
            .send_response(response, false)
            .map_err(|e| msg(format!("grpc transport server response: {e}")))?;
        let xff_values = common::XForwardedForOptions::http_values(request.headers());
        let source = xff.client_source(peer, &xff_values);
        let bridged = h2_bridge_trailers(send_stream, request.into_body(), true, true);
        let handler = handler.clone();
        let bridged = common::preserve_raw_fd(bridged, underlay_fd);
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let active = active.clone();
        runtime::spawn_scoped(async move {
            handler(bridged, source).await;
            active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
    }
    Ok(())
}

/// transport/v2rayhttp server: h2 request (method default PUT,
/// path default /), raw body both ways; every request stream
/// on the pooled connection goes to `handler`.
#[allow(clippy::too_many_arguments)]
pub async fn http_serve(
    stream: BoxStream,
    peer: std::net::SocketAddr,
    xff: &common::XForwardedForOptions,
    hosts: &[String],
    path: &str,
    method: &str,
    headers: &[(String, String)],
    idle_timeout: &str,
    ping_timeout: &str,
    handler: H2StreamHandler,
) -> Result<(), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let expected_path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    // Official ServeHTTP: empty method accepts any method,
    // path is a prefix match, host compares the full Host
    // header (including port).
    let expected_method = method;
    let mut connection = crate::h2_server_builder()
        .handshake(stream)
        .await
        .map_err(|e| msg(format!("http transport server handshake: {e}")))?;
    let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // http IdleTimeout pings regardless of streams.
    let mut dead = spawn_h2_server_keepalive(
        connection.ping_pong(),
        idle_timeout,
        ping_timeout,
        true,
        active.clone(),
    )?;
    // Idle close (common::H2_SERVER_IDLE_TIMEOUT), unless
    // an idle_timeout keepalive was configured, which
    // pings without streams to keep the connection alive.
    let hard_idle = if idle_timeout.is_empty() {
        Some(common::H2_SERVER_IDLE_TIMEOUT)
    } else {
        None
    };
    let mut idle_since = std::time::Instant::now();
    loop {
        let accepted = match &mut dead {
            Some(dead) => {
                tokio::select! {
                    accepted = connection.accept() => accepted,
                    _ = dead => return Ok(()),
                    _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {
                        if active.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                            idle_since = std::time::Instant::now();
                        } else if hard_idle.is_some_and(|idle| idle_since.elapsed() >= idle) {
                            return Ok(());
                        }
                        continue;
                    }
                }
            }
            None => {
                match tokio::time::timeout(std::time::Duration::from_secs(30), connection.accept())
                    .await
                {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        if active.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                            idle_since = std::time::Instant::now();
                        } else if hard_idle.is_some_and(|idle| idle_since.elapsed() >= idle) {
                            return Ok(());
                        }
                        continue;
                    }
                }
            }
        };
        idle_since = std::time::Instant::now();
        let Some(accepted) = accepted else { break };
        let (request, mut respond) =
            accepted.map_err(|e| msg(format!("http transport server accept: {e}")))?;
        let host_ok = hosts.is_empty()
            || request
                .uri()
                .authority()
                .is_some_and(|a| hosts.iter().any(|h| h == a.as_str()));
        if (!expected_method.is_empty() && request.method().as_str() != expected_method)
            || !request.uri().path().starts_with(&expected_path)
            || !host_ok
        {
            let response = http::Response::builder()
                .status(http::StatusCode::NOT_FOUND)
                .body(())
                .unwrap();
            let _ = respond.send_response(response, true);
            continue;
        }
        let mut builder = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("cache-control", "no-store");
        for (key, value) in sanitize_h2_headers(headers) {
            builder = builder.header(key.as_str(), value.as_str());
        }
        let response = builder.body(()).unwrap();
        let send_stream = respond
            .send_response(response, false)
            .map_err(|e| msg(format!("http transport server response: {e}")))?;
        let xff_values = common::XForwardedForOptions::http_values(request.headers());
        let source = xff.client_source(peer, &xff_values);
        let bridged = h2_bridge(send_stream, request.into_body(), false);
        let handler = handler.clone();
        let bridged = common::preserve_raw_fd(bridged, underlay_fd);
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let active = active.clone();
        runtime::spawn_scoped(async move {
            handler(bridged, source).await;
            active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
    }
    Ok(())
}
