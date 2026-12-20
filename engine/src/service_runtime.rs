//! Service runtimes (official: `service/` + `include/registry.go`).
//!
//! Implemented subsets, each against the official source:
//! - api (`service/api`, `daemon/started_service.proto`):
//!   gRPC-Web (HTTP/1.1) + native gRPC over h2 (h2c preface
//!   mux) + dashboard static files + CORS + Bearer secret;
//!   unary and server-streaming Subscribe* methods plus the
//!   grpc-websockets bridge (`service/api/web_bridge*.go`),
//!   endpoint-status subscribes (openconnect/openvpn/ikev2,
//!   from engine-recorded transitions), STUN and
//!   network-quality tests, ProvideUSBDevices bidi (h2 and
//!   websocket; gRPC-Web carries a single message).
//!   Tailscale/taildrop methods resolve the endpoint with the
//!   official errors, then return Unimplemented (tsnet not
//!   ported). Deviations: Status.goroutines is 0,
//!   GroupItem.urlTestTime omitted, Group.isExpand is
//!   process-local, SubscribeServiceStatus only reports
//!   STARTED, tunnelInfo.dns empty (negotiated DNS not
//!   retained), network-quality is a simplified single-flow
//!   measurement reporting Low accuracy.
//! - resolved (`service/resolved`): DNS listener (UDP+TCP)
//!   forwarding into the DNS router, plus the D-Bus
//!   `org.freedesktop.resolve1` Manager registration on the
//!   Linux system bus (minimal wire implementation; Android
//!   has no system bus and runs DNS-only, logged).
//! - ssm-api (`service/ssmapi`): user CRUD + traffic stats over
//!   HTTP, wired to managed shadowsocks inbounds, cache file
//!   in the official format. HTTP services (ssm/realm/derp/
//!   ccm/ocm) answer both HTTP/1.1 and h2 (h2c preface / TLS
//!   ALPN) through a bridge to the HTTP/1.1 handlers.
//! - derp (`service/derp`, tailscale `derp`/`derpserver`):
//!   frame relay (ServerKey/ClientInfo/ServerInfo/SendPacket/
//!   RecvPacket/PeerGone/PeerPresent/Ping/Pong/KeepAlive/
//!   NotePreferred/WatchConns/ClosePeer/ForwardPacket with
//!   mesh key), probe/bootstrap-dns/home/robots/generate_204,
//!   STUN binding responder, mesh dial-out (`mesh_with`:
//!   WatchConns + packet forwarders, reconnect loop).
//!   verify_client_endpoint/inbound validate with the
//!   official errors; a real tailscale/tailcat peer fails
//!   startup explicitly (runtime not ported).
//!   verify_client_key and verify_client_url (admission
//!   POST) are enforced.
//! - hysteria-realm (`protocol/hysteria2/realm_server.go`):
//!   full HTTP API incl. SSE events and punch connect flow,
//!   over HTTP/1.1 and h2.
//! - oom-killer (`service/oomkiller`): adaptive timer with
//!   official thresholds/growth-rate trigger/reset
//!   suppression, memory_limit / available / iOS
//!   network-extension (host flag) policies, host-driven
//!   Recorder (oom_draft timeline/events, promote/report).
//! - usbip-server/client (`service/usbip`, sing-usbip
//!   `protocol.go`): OP_REQ_DEVLIST/OP_REQ_IMPORT wire
//!   protocol; default provider enumerates
//!   /sys/bus/usb/devices on Linux (real-device URB
//!   forwarding not ported, import returns DeviceError);
//!   dynamic provider devices arrive via ProvideUSBDevices
//!   and import forwards URBs to the provider; the client
//!   VHCI-attaches matched devices on Linux direct
//!   connections.
//! - ccm/ocm (SBR `service/ccm`, `service/ocm`): credential
//!   loading at Start (incl. OAuth refresh with persistence),
//!   user Bearer auth, reverse proxy with Authorization
//!   injection, usage accounting (`usages_path`,
//!   `service/ccm/service_usage.go` +
//!   `service/ocm/service_usage.go` pricing/combination/cost
//!   file format) and the ocm websocket relay
//!   (`service/ocm/service_websocket.go`).
//!
//! Service listen detour is accepted and ignored, matching
//! upstream (services serve their listener directly).
//! No build-tag gating: every service type registers on
//! every platform (superset of upstream `with_*` tags);
//! platform-restricted services fail at start where upstream
//! would not compile them in.

use crate::Engine;
use common::{msg, BoxStream, CoreError, LogLevel};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Minimal RFC3339 <-> unix conversion for ocm
/// last_refresh (Go time.Time JSON).
pub(crate) fn rfc3339_to_unix(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> { text.get(range)?.parse().ok() };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    // Days since epoch (Howard Hinnant civil algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let mut unix = days * 86400 + hour * 3600 + minute * 60 + second;
    let rest = &text[19..];
    if let Some(offset) = rest.strip_prefix(|c| c == '+' || c == '-') {
        let sign = if rest.starts_with('+') { 1 } else { -1 };
        let parts: Vec<&str> = offset.split(':').collect();
        if parts.len() == 2 {
            let oh: i64 = parts[0].parse().ok()?;
            let om: i64 = parts[1].get(..2)?.parse().ok()?;
            unix -= sign * (oh * 3600 + om * 60);
        }
    }
    Some(unix)
}

pub(crate) fn unix_to_rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

// ---- minimal HTTP/1.1 server helper ----

pub(crate) struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    /// Lower-cased header names, last value wins.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Read one HTTP/1.1 request (Content-Length bodies only; the
/// service APIs do not use chunked requests). Returns the
/// request and any bytes already read past it (upgrade payload).
pub(crate) async fn read_http_request(
    stream: &mut BoxStream,
    max_body: usize,
) -> Option<(HttpRequest, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_length > max_body {
        return None;
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    let rest = if body.len() > content_length {
        body.split_off(content_length)
    } else {
        Vec::new()
    };
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (
            url_decode(path),
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .map(|(k, v)| (url_decode(k), url_decode(v)))
                .collect(),
        ),
        None => (url_decode(&target), HashMap::new()),
    };
    Some((
        HttpRequest {
            method,
            path,
            query,
            headers,
            body,
        },
        rest,
    ))
}

pub(crate) fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

pub(crate) async fn write_http_response(
    stream: &mut BoxStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(String, String)],
) {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status_text(status),
        body.len()
    );
    for (name, value) in extra_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

pub(crate) async fn write_json(
    stream: &mut BoxStream,
    status: u16,
    value: &serde_json::Value,
    extra_headers: &[(String, String)],
) {
    let body = serde_json::to_vec(value).unwrap_or_default();
    write_http_response(stream, status, "application/json", &body, extra_headers).await;
}

/// Bind a service TCP listener and spawn the accept loop.
/// `handler` receives the (possibly TLS-wrapped) stream.
pub(crate) async fn serve_tcp<F, Fut>(
    engine: &Arc<Engine>,
    service: &option::Service,
    default_alpn: &[&str],
    handler: F,
) -> Result<SocketAddr, CoreError>
where
    F: Fn(Arc<Engine>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    serve_tcp_inner(engine, service, default_alpn, false, handler).await
}

/// Like `serve_tcp`, but HTTP/2 connections (TLS ALPN h2 or
/// h2c prior knowledge) are bridged to the HTTP/1.1 handler.
/// Upstream these services run on Go's http.Server, which
/// serves h2 automatically when TLS negotiates it
/// (service/ssmapi, service/derp, service/ccm, service/ocm,
/// protocol/hysteria2 realm); advertising h2 in ALPN without
/// speaking it broke h2 clients.
pub(crate) async fn serve_tcp_http<F, Fut>(
    engine: &Arc<Engine>,
    service: &option::Service,
    default_alpn: &[&str],
    handler: F,
) -> Result<SocketAddr, CoreError>
where
    F: Fn(Arc<Engine>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    serve_tcp_inner(engine, service, default_alpn, true, handler).await
}

async fn serve_tcp_inner<F, Fut>(
    engine: &Arc<Engine>,
    service: &option::Service,
    default_alpn: &[&str],
    http_h2: bool,
    handler: F,
) -> Result<SocketAddr, CoreError>
where
    F: Fn(Arc<Engine>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listen = service.listen.clone().unwrap_or_default();
    let (host, port) = listen.tcp_bind();
    let listener = common::bind_tcp_listener_str(&format!("{host}:{port}"))
        .await
        .map_err(|e| {
            msg(format!(
                "service {}[{}] listen error: {e}",
                service.service_type, service.tag
            ))
        })?;
    let addr = listener.local_addr()?;
    engine
        .service_addrs
        .lock()
        .unwrap()
        .insert(service.tag.clone(), addr);
    let tls = service.tls.clone();
    let alpn: Vec<String> = default_alpn.iter().map(|s| s.to_string()).collect();
    let handler = Arc::new(handler);
    let engine = engine.clone();
    tokio::spawn(async move {
        while let Ok((stream, source)) = listener.accept().await {
            let engine = engine.clone();
            let handler = handler.clone();
            let tls = tls.clone();
            let alpn = alpn.clone();
            tokio::spawn(async move {
                let alpn_refs: Vec<&str> = alpn.iter().map(String::as_str).collect();
                let stream: BoxStream = Box::pin(stream);
                match proto::inbound::server::accept_tls_optional(stream, &tls, &alpn_refs).await {
                    Ok(stream) => {
                        if http_h2 {
                            handle_http_mux(engine, stream, handler, source).await;
                        } else {
                            handler(engine, stream, source).await;
                        }
                    }
                    Err(e) => eprintln!("service tls accept error: {e}"),
                }
            });
        }
    });
    Ok(addr)
}

/// Peek the h2 client preface; HTTP/2 goes to the bridge,
/// HTTP/1.1 to the handler directly.
async fn handle_http_mux<F, Fut>(
    engine: Arc<Engine>,
    mut stream: BoxStream,
    handler: Arc<F>,
    source: SocketAddr,
) where
    F: Fn(Arc<Engine>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut prefix = Vec::new();
    let mut chunk = [0u8; 24];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => prefix.extend_from_slice(&chunk[..n]),
        }
        if prefix.len() >= PREFACE.len() || !PREFACE.starts_with(&prefix) {
            break;
        }
    }
    if prefix.starts_with(PREFACE) {
        handle_http_h2_bridge(
            engine,
            PrefixStream {
                prefix: std::io::Cursor::new(prefix),
                inner: stream,
            },
            handler,
            source,
        )
        .await;
    } else {
        let stream: BoxStream = Box::pin(PrefixStream {
            prefix: std::io::Cursor::new(prefix),
            inner: stream,
        });
        handler(engine, stream, source).await;
    }
}

/// HTTP/2 server bridging each request to the HTTP/1.1
/// handler over an in-memory duplex: the request is replayed
/// as HTTP/1.1, the handler's response (content-length,
/// chunked, or close-delimited streaming such as SSE) is
/// forwarded as h2 DATA. Connection upgrades (DERP,
/// websocket) run as RFC 8441 extended CONNECT tunnels: the
/// handler sees a synthesized HTTP/1.1 upgrade request, its
/// 101 becomes the h2 200, and DATA frames pipe both ways.
/// (Upstream Go cannot hijack an h2 stream, so this is a
/// superset; plain h1 upgrade semantics are unchanged.)
async fn handle_http_h2_bridge<F, Fut>(
    engine: Arc<Engine>,
    stream: PrefixStream,
    handler: Arc<F>,
    source: SocketAddr,
) where
    F: Fn(Arc<Engine>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder.enable_connect_protocol();
    let Ok(mut connection) = builder.handshake(stream).await else {
        return;
    };
    while let Some(request) = connection.accept().await {
        let Ok((request, respond)) = request else {
            break;
        };
        let engine = engine.clone();
        let handler = handler.clone();
        tokio::spawn(async move {
            handle_http_h2_request(engine, request, respond, handler, source).await;
        });
    }
}

async fn h2_send_data(send: &mut h2::SendStream<bytes::Bytes>, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let capacity = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
        let capacity = match capacity {
            Some(Ok(capacity)) if capacity > 0 => capacity.min(data.len()),
            _ => return false,
        };
        if send
            .send_data(bytes::Bytes::copy_from_slice(&data[..capacity]), false)
            .is_err()
        {
            return false;
        }
        data = &data[capacity..];
    }
    true
}

/// Extended CONNECT tunnel: replay as an HTTP/1.1 upgrade
/// request to the handler; on its 101 answer the h2 stream
/// with 200 and pipe DATA frames <-> handler bytes.
#[allow(clippy::too_many_arguments)]
async fn handle_http_h2_tunnel<F, Fut>(
    engine: Arc<Engine>,
    method: String,
    path: String,
    authority: Option<String>,
    headers: Vec<(String, String)>,
    upgrade: String,
    mut body_stream: h2::RecvStream,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    handler: Arc<F>,
    source: SocketAddr,
) where
    F: Fn(Arc<Engine>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let handler_task = tokio::spawn(handler(engine, Box::pin(server_side), source));
    let (mut read_half, mut write_half) = tokio::io::split(client_side);
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    if let Some(authority) = &authority {
        head.push_str(&format!("Host: {authority}\r\n"));
    }
    for (name, value) in &headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
        ) {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Connection: Upgrade\r\nUpgrade: {upgrade}\r\n\r\n"
    ));
    if write_half.write_all(head.as_bytes()).await.is_err() || write_half.flush().await.is_err() {
        handler_task.abort();
        return;
    }
    // Read the handler response head.
    let mut buffered: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buffered.len() > 64 * 1024 {
            handler_task.abort();
            return;
        }
        match read_half.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                handler_task.abort();
                return;
            }
            Ok(n) => buffered.extend_from_slice(&chunk[..n]),
        }
    };
    let head_text = String::from_utf8_lossy(&buffered[..head_end]).into_owned();
    let mut lines = head_text.lines();
    let status: u16 = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(502);
    let mut builder = http::Response::builder().status(if status == 101 { 200 } else { status });
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "connection" | "keep-alive" | "upgrade" | "content-length" | "transfer-encoding"
        ) {
            continue;
        }
        builder = builder.header(name.as_str(), value.trim());
    }
    let Ok(mut send) = respond.send_response(builder.body(()).unwrap(), false) else {
        handler_task.abort();
        return;
    };
    let rest = buffered.split_off(head_end);
    if !rest.is_empty() && !h2_send_data(&mut send, &rest).await {
        handler_task.abort();
        return;
    }
    if status != 101 {
        // Non-upgrade answer: forward the rest close-delimited.
        loop {
            match read_half.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !h2_send_data(&mut send, &chunk[..n]).await {
                        break;
                    }
                }
            }
        }
        let _ = send.send_data(bytes::Bytes::new(), true);
        handler_task.abort();
        return;
    }
    // Bidirectional pipe until either side closes.
    loop {
        tokio::select! {
            data = body_stream.data() => {
                match data {
                    Some(Ok(chunk)) => {
                        let _ = body_stream.flow_control().release_capacity(chunk.len());
                        if write_half.write_all(&chunk).await.is_err()
                            || write_half.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            read = read_half.read(&mut chunk) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if !h2_send_data(&mut send, &chunk[..n]).await {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = send.send_data(bytes::Bytes::new(), true);
    handler_task.abort();
}

async fn handle_http_h2_request<F, Fut>(
    engine: Arc<Engine>,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    handler: Arc<F>,
    source: SocketAddr,
) where
    F: Fn(Arc<Engine>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let method = request.method().to_string();
    let uri = request.uri().clone();
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    let authority = uri.authority().map(|a| a.to_string());
    let headers: Vec<(String, String)> = request
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect();
    // RFC 8441 extended CONNECT (CONNECT + :protocol) or a
    // stray Upgrade header: tunnel instead of buffering.
    let protocol = request
        .extensions()
        .get::<h2::ext::Protocol>()
        .map(|p| p.as_str().to_string());
    let upgrade = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
        .map(|(_, value)| value.clone());
    if protocol.is_some() || upgrade.is_some() {
        let tunnel_method = if protocol.is_some() {
            "GET".to_string()
        } else {
            method.clone()
        };
        let tunnel_upgrade = protocol.or(upgrade).unwrap_or_default();
        handle_http_h2_tunnel(
            engine,
            tunnel_method,
            path,
            authority,
            headers,
            tunnel_upgrade,
            request.into_body(),
            respond,
            handler,
            source,
        )
        .await;
        return;
    }
    let mut body_stream = request.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = body_stream.data().await {
        let Ok(chunk) = chunk else { return };
        let _ = body_stream.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(&chunk);
        if body.len() > 64 * 1024 * 1024 {
            let response = http::Response::builder().status(413).body(()).unwrap();
            if let Ok(mut send) = respond.send_response(response, false) {
                let _ = send.send_data(bytes::Bytes::from_static(b"request too large\n"), true);
            }
            return;
        }
    }
    let (mut client_side, server_side) = tokio::io::duplex(64 * 1024);
    let handler_task = tokio::spawn(handler(engine, Box::pin(server_side), source));
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    if let Some(authority) = &authority {
        head.push_str(&format!("Host: {authority}\r\n"));
    }
    for (name, value) in &headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "connection" | "transfer-encoding" | "te" | "trailer"
        ) {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    if client_side.write_all(head.as_bytes()).await.is_err()
        || client_side.write_all(&body).await.is_err()
        || client_side.flush().await.is_err()
    {
        handler_task.abort();
        return;
    }
    // Read the handler response head.
    let mut buffered: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buffered.len() > 64 * 1024 {
            handler_task.abort();
            return;
        }
        match client_side.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                handler_task.abort();
                return;
            }
            Ok(n) => buffered.extend_from_slice(&chunk[..n]),
        }
    };
    let head_text = String::from_utf8_lossy(&buffered[..head_end]).into_owned();
    let mut lines = head_text.lines();
    let status: u16 = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(502);
    if status == 101 {
        // Upgrade protocols need HTTP/1.1 (see bridge docs).
        let response = http::Response::builder()
            .status(426)
            .header("content-type", "text/plain")
            .body(())
            .unwrap();
        if let Ok(mut send) = respond.send_response(response, false) {
            let _ = send.send_data(
                bytes::Bytes::from_static(b"connection upgrade requires HTTP/1.1\n"),
                true,
            );
        }
        handler_task.abort();
        return;
    }
    let mut builder = http::Response::builder().status(status);
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => content_length = value.parse().ok(),
            "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
            "connection"
            | "keep-alive"
            | "upgrade"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer" => {}
            _ => {
                builder = builder.header(name.as_str(), value);
            }
        }
    }
    let Ok(mut send) = respond.send_response(builder.body(()).unwrap(), false) else {
        handler_task.abort();
        return;
    };
    let mut rest = buffered.split_off(head_end);
    // Forward the body per its framing.
    if chunked {
        // Incremental dechunking.
        let mut pending = rest;
        'outer: loop {
            // Read one chunk-size line.
            let line_end = loop {
                if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                    break pos;
                }
                match client_side.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            };
            let size_text = String::from_utf8_lossy(&pending[..line_end]).into_owned();
            let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
                .unwrap_or(0);
            pending.drain(..line_end + 2);
            if size == 0 {
                break;
            }
            let mut remaining = size;
            while remaining > 0 {
                if pending.is_empty() {
                    match client_side.read(&mut chunk).await {
                        Ok(0) | Err(_) => break 'outer,
                        Ok(n) => pending.extend_from_slice(&chunk[..n]),
                    }
                    continue;
                }
                let take = remaining.min(pending.len());
                if !h2_send_data(&mut send, &pending[..take]).await {
                    handler_task.abort();
                    return;
                }
                pending.drain(..take);
                remaining -= take;
            }
            // Consume the trailing CRLF.
            while pending.len() < 2 {
                match client_side.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            }
            pending.drain(..2);
        }
    } else if let Some(length) = content_length {
        let mut remaining = length;
        while remaining > 0 {
            if rest.is_empty() {
                match client_side.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rest.extend_from_slice(&chunk[..n]),
                }
                continue;
            }
            let take = remaining.min(rest.len());
            if !h2_send_data(&mut send, &rest[..take]).await {
                handler_task.abort();
                return;
            }
            rest.drain(..take);
            remaining -= take;
        }
    } else {
        // Close-delimited (SSE): stream until the handler ends.
        if !rest.is_empty() && !h2_send_data(&mut send, &rest).await {
            handler_task.abort();
            return;
        }
        loop {
            match client_side.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !h2_send_data(&mut send, &chunk[..n]).await {
                        handler_task.abort();
                        return;
                    }
                }
            }
        }
    }
    let _ = send.send_data(bytes::Bytes::new(), true);
    handler_task.abort();
}

// ---- ssm-api (`service/ssmapi`) ----

#[derive(Default)]
pub(crate) struct SsmCounters {
    pub uplink_bytes: AtomicU64,
    pub downlink_bytes: AtomicU64,
    pub uplink_packets: AtomicU64,
    pub downlink_packets: AtomicU64,
    pub tcp_sessions: AtomicU64,
    pub udp_sessions: AtomicU64,
}

impl SsmCounters {
    fn add_up(&self, bytes: u64, packets: u64) {
        self.uplink_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.uplink_packets.fetch_add(packets, Ordering::Relaxed);
    }
    fn add_down(&self, bytes: u64, packets: u64) {
        self.downlink_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.downlink_packets.fetch_add(packets, Ordering::Relaxed);
    }
    fn snapshot(&self) -> [u64; 6] {
        [
            self.uplink_bytes.load(Ordering::Relaxed),
            self.downlink_bytes.load(Ordering::Relaxed),
            self.uplink_packets.load(Ordering::Relaxed),
            self.downlink_packets.load(Ordering::Relaxed),
            self.tcp_sessions.load(Ordering::Relaxed),
            self.udp_sessions.load(Ordering::Relaxed),
        ]
    }
    fn clear(&self) {
        for counter in [
            &self.uplink_bytes,
            &self.downlink_bytes,
            &self.uplink_packets,
            &self.downlink_packets,
            &self.tcp_sessions,
            &self.udp_sessions,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }
    fn restore(&self, values: [u64; 6]) {
        self.uplink_bytes.store(values[0], Ordering::Relaxed);
        self.downlink_bytes.store(values[1], Ordering::Relaxed);
        self.uplink_packets.store(values[2], Ordering::Relaxed);
        self.downlink_packets.store(values[3], Ordering::Relaxed);
        self.tcp_sessions.store(values[4], Ordering::Relaxed);
        self.udp_sessions.store(values[5], Ordering::Relaxed);
    }
}

/// State of one managed shadowsocks inbound
/// (`service/ssmapi` UserManager + TrafficManager).
pub struct SsmState {
    pub(crate) users: Mutex<Vec<option::NamedUser>>,
    pub(crate) global: SsmCounters,
    pub(crate) per_user: Mutex<HashMap<String, Arc<SsmCounters>>>,
}

impl SsmState {
    pub fn new(initial: Vec<option::NamedUser>) -> Self {
        let per_user = initial
            .iter()
            .map(|u| (u.name.clone(), Arc::new(SsmCounters::default())))
            .collect();
        Self {
            users: Mutex::new(initial),
            global: SsmCounters::default(),
            per_user: Mutex::new(per_user),
        }
    }

    pub fn current_users(&self) -> Vec<option::NamedUser> {
        self.users.lock().unwrap().clone()
    }

    fn counters_for(&self, user: &str) -> Arc<SsmCounters> {
        self.per_user
            .lock()
            .unwrap()
            .entry(user.to_string())
            .or_default()
            .clone()
    }

    /// UserManager.UpdateUsers: swap the user set, keep counters
    /// of surviving users, drop removed ones.
    fn set_users(&self, users: Vec<option::NamedUser>) {
        {
            let mut per_user = self.per_user.lock().unwrap();
            per_user.retain(|name, _| users.iter().any(|u| &u.name == name));
            for user in &users {
                per_user.entry(user.name.clone()).or_default();
            }
        }
        *self.users.lock().unwrap() = users;
    }
}

struct SsmTracker {
    state: Arc<SsmState>,
}

struct SsmStream {
    inner: BoxStream,
    user: Arc<SsmCounters>,
    state: Arc<SsmState>,
}

impl tokio::io::AsyncRead for SsmStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            let n = (buf.filled().len() - before) as u64;
            if n > 0 {
                self.user.add_up(n, 1);
                self.state.global.add_up(n, 1);
            }
        }
        result
    }
}

impl tokio::io::AsyncWrite for SsmStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &result {
            if *n > 0 {
                self.user.add_down(*n as u64, 1);
                self.state.global.add_down(*n as u64, 1);
            }
        }
        result
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl adapter::TrafficTracker for SsmTracker {
    fn wrap_tcp(&self, user: &str, stream: BoxStream) -> BoxStream {
        let counters = self.state.counters_for(user);
        counters.tcp_sessions.fetch_add(1, Ordering::Relaxed);
        self.state
            .global
            .tcp_sessions
            .fetch_add(1, Ordering::Relaxed);
        Box::pin(SsmStream {
            inner: stream,
            user: counters,
            state: self.state.clone(),
        })
    }
    fn count_udp(&self, user: &str, up: bool, bytes: usize) {
        let counters = self.state.counters_for(user);
        if up {
            counters.add_up(bytes as u64, 1);
            self.state.global.add_up(bytes as u64, 1);
        } else {
            counters.add_down(bytes as u64, 1);
            self.state.global.add_down(bytes as u64, 1);
        }
    }
    fn udp_session(&self, user: &str) {
        self.state
            .counters_for(user)
            .udp_sessions
            .fetch_add(1, Ordering::Relaxed);
        self.state
            .global
            .udp_sessions
            .fetch_add(1, Ordering::Relaxed);
    }
}

impl Engine {
    /// Managed shadowsocks state for an inbound tag, when an
    /// ssm-api service owns it.
    pub(crate) fn ssm_state(&self, inbound_tag: &str) -> Option<Arc<SsmState>> {
        self.ssm_states.lock().unwrap().get(inbound_tag).cloned()
    }

    pub(crate) fn ssm_tracker(
        &self,
        inbound_tag: &str,
    ) -> Option<Arc<dyn adapter::TrafficTracker>> {
        self.ssm_state(inbound_tag)
            .map(|state| Arc::new(SsmTracker { state }) as Arc<dyn adapter::TrafficTracker>)
    }

    /// Bound address of a started service (tests/host).
    pub fn service_addr(&self, tag: &str) -> Option<SocketAddr> {
        self.service_addrs.lock().unwrap().get(tag).copied()
    }
}

fn ssm_user_object(
    state: &SsmState,
    user: &option::NamedUser,
    with_psk: bool,
) -> serde_json::Value {
    let counters = state.counters_for(&user.name).snapshot();
    // service/ssmapi/api.go UserObject JSON fields
    // (uPSK is omitempty).
    let mut object = serde_json::json!({
        "username": user.name,
        "downlinkBytes": counters[1],
        "uplinkBytes": counters[0],
        "downlinkPackets": counters[3],
        "uplinkPackets": counters[2],
        "tcpSessions": counters[4],
        "udpSessions": counters[5],
    });
    if with_psk && !user.password.is_empty() {
        object["uPSK"] = serde_json::json!(user.password);
    }
    object
}

async fn handle_ssm_api(
    _engine: Arc<Engine>,
    mut stream: BoxStream,
    routes: Arc<Vec<(String, Arc<SsmState>)>>,
    cache_path: Option<String>,
) {
    let Some((request, _)) = read_http_request(&mut stream, 1024 * 1024).await else {
        return;
    };
    // service/ssmapi/server.go: routes mount under each servers
    // key, then /server/v1/...
    let mut matched: Option<(&str, &Arc<SsmState>, &str)> = None;
    for (prefix, state) in routes.iter() {
        if let Some(rest) = request.path.strip_prefix(prefix.trim_end_matches('/')) {
            if rest.starts_with("/server/v1") {
                matched = Some((prefix, state, rest));
                break;
            }
        }
    }
    let Some((_, state, rest)) = matched else {
        write_http_response(&mut stream, 404, "text/plain", b"404 page not found\n", &[]).await;
        return;
    };
    let rest = rest.strip_prefix("/server/v1").unwrap_or(rest);
    let mut save = false;
    match (request.method.as_str(), rest) {
        ("GET", "/" | "") => {
            write_json(
                &mut stream,
                200,
                &serde_json::json!({
                    "server": format!("sing-box {}", env!("CARGO_PKG_VERSION")),
                    "apiVersion": "v1",
                }),
                &[],
            )
            .await;
        }
        ("GET", "/users") => {
            let users: Vec<_> = state
                .current_users()
                .iter()
                .map(|u| ssm_user_object(state, u, true))
                .collect();
            write_json(
                &mut stream,
                200,
                &serde_json::json!({ "users": users }),
                &[],
            )
            .await;
        }
        ("POST", "/users") => {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let username = body["username"].as_str().unwrap_or_default().to_string();
            let upsk = body["uPSK"].as_str().unwrap_or_default().to_string();
            let mut users = state.current_users();
            if users.iter().any(|u| u.name == username) {
                // service/ssmapi/api.go error text.
                write_http_response(
                    &mut stream,
                    400,
                    "text/plain",
                    format!("user {username} already exists\n").as_bytes(),
                    &[],
                )
                .await;
                return;
            }
            users.push(option::NamedUser {
                name: username,
                password: upsk,
                ..Default::default()
            });
            state.set_users(users);
            save = true;
            write_http_response(&mut stream, 201, "text/plain", b"", &[]).await;
        }
        ("GET", "/stats") => {
            let clear = request.query.get("clear").is_some_and(|v| v == "true");
            let global = state.global.snapshot();
            let users: Vec<_> = state
                .current_users()
                .iter()
                .map(|u| ssm_user_object(state, u, false))
                .collect();
            if clear {
                state.global.clear();
                for counters in state.per_user.lock().unwrap().values() {
                    counters.clear();
                }
            }
            write_json(
                &mut stream,
                200,
                &serde_json::json!({
                    "downlinkBytes": global[1],
                    "uplinkBytes": global[0],
                    "downlinkPackets": global[3],
                    "uplinkPackets": global[2],
                    "tcpSessions": global[4],
                    "udpSessions": global[5],
                    "users": users,
                }),
                &[],
            )
            .await;
        }
        _ => {
            if let Some(username) = rest.strip_prefix("/users/") {
                let username = url_decode(username);
                let mut users = state.current_users();
                let index = users.iter().position(|u| u.name == username);
                match (request.method.as_str(), index) {
                    ("GET", Some(i)) => {
                        let object = ssm_user_object(state, &users[i], true);
                        write_json(&mut stream, 200, &object, &[]).await;
                    }
                    ("PUT", Some(i)) => {
                        let body: serde_json::Value =
                            serde_json::from_slice(&request.body).unwrap_or_default();
                        users[i].password = body["uPSK"].as_str().unwrap_or_default().to_string();
                        state.set_users(users);
                        save = true;
                        write_http_response(&mut stream, 204, "text/plain", b"", &[]).await;
                    }
                    ("DELETE", Some(i)) => {
                        users.remove(i);
                        state.set_users(users);
                        save = true;
                        write_http_response(&mut stream, 204, "text/plain", b"", &[]).await;
                    }
                    _ => {
                        // chi router: known path pattern, wrong
                        // method is 405; unknown user is 404.
                        if matches!(request.method.as_str(), "GET" | "PUT" | "DELETE") {
                            write_http_response(
                                &mut stream,
                                404,
                                "text/plain",
                                b"404 page not found\n",
                                &[],
                            )
                            .await;
                        } else {
                            write_http_response(
                                &mut stream,
                                405,
                                "text/plain",
                                b"Method Not Allowed\n",
                                &[],
                            )
                            .await;
                        }
                    }
                }
            } else if matches!(rest, "/" | "" | "/users" | "/stats") {
                // chi router: known path, wrong method.
                write_http_response(&mut stream, 405, "text/plain", b"Method Not Allowed\n", &[])
                    .await;
            } else {
                write_http_response(&mut stream, 404, "text/plain", b"404 page not found\n", &[])
                    .await;
            }
        }
    }
    if save {
        if let Some(path) = &cache_path {
            ssm_save_cache(&routes, path);
        }
    }
}

/// service/ssmapi/cache.go Cache JSON: endpoints keyed by the
/// servers map key (route prefix), 2-space indent, sorted
/// maps, zero per-user counters and empty user entries
/// omitted (encodeCache).
fn ssm_save_cache(routes: &[(String, Arc<SsmState>)], path: &str) {
    let mut endpoints = serde_json::Map::new();
    let mut sorted_routes: Vec<&(String, Arc<SsmState>)> = routes.iter().collect();
    sorted_routes.sort_by(|a, b| a.0.cmp(&b.0));
    for (prefix, state) in sorted_routes {
        let global = state.global.snapshot();
        let mut users = serde_json::Map::new();
        for user in state.current_users() {
            if !user.name.is_empty() && !user.password.is_empty() {
                users.insert(user.name.clone(), serde_json::json!(user.password));
            }
        }
        let per_user = state.per_user.lock().unwrap();
        let field = |index: usize| {
            let mut entries: Vec<(&String, u64)> = per_user
                .iter()
                .map(|(name, counters)| (name, counters.snapshot()[index]))
                .filter(|(_, value)| *value > 0)
                .collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut map = serde_json::Map::new();
            for (name, value) in entries {
                map.insert(name.clone(), serde_json::json!(value));
            }
            serde_json::Value::Object(map)
        };
        endpoints.insert(
            prefix.clone(),
            serde_json::json!({
                "global_uplink": global[0],
                "global_downlink": global[1],
                "global_uplink_packets": global[2],
                "global_downlink_packets": global[3],
                "global_tcp_sessions": global[4],
                "global_udp_sessions": global[5],
                "user_uplink": field(0),
                "user_downlink": field(1),
                "user_uplink_packets": field(2),
                "user_downlink_packets": field(3),
                "user_tcp_sessions": field(4),
                "user_udp_sessions": field(5),
                "users": users,
            }),
        );
    }
    let cache = serde_json::json!({ "endpoints": endpoints });
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    // saveCache skips the write when unchanged; the periodic
    // saver relies on that to avoid churn.
    let encoded = serde_json::to_vec_pretty(&cache).unwrap_or_default();
    if std::fs::read(path).is_ok_and(|existing| existing == encoded) {
        return;
    }
    let _ = std::fs::write(path, encoded);
}

fn ssm_load_cache(engine: &Engine, routes: &[(String, Arc<SsmState>)], path: &str) {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            engine.log(LogLevel::Error, format!("load cache: {e}, saving disabled"));
            return;
        }
    };
    if raw.is_empty() {
        return;
    }
    let cache = match serde_json::from_slice::<serde_json::Value>(&raw) {
        Ok(cache) => cache,
        Err(e) => {
            // loadCache removes a corrupt cache file.
            let _ = std::fs::remove_file(path);
            engine.log(LogLevel::Error, format!("load cache: {e}, saving disabled"));
            return;
        }
    };
    for (prefix, state) in routes {
        let Some(endpoint) = cache["endpoints"].get(prefix) else {
            continue;
        };
        let get = |key: &str| endpoint[key].as_u64().unwrap_or(0);
        state.global.restore([
            get("global_uplink"),
            get("global_downlink"),
            get("global_uplink_packets"),
            get("global_downlink_packets"),
            get("global_tcp_sessions"),
            get("global_udp_sessions"),
        ]);
        if let Some(users) = endpoint["users"].as_object() {
            let restored: Vec<option::NamedUser> = users
                .iter()
                .map(|(name, psk)| option::NamedUser {
                    name: name.clone(),
                    password: psk.as_str().unwrap_or_default().to_string(),
                    ..Default::default()
                })
                .collect();
            state.set_users(restored);
        }
        // Per-user counters restore for every cached user, not
        // only currently listed ones (typedAtomicInt64Map).
        let mut names: Vec<String> = state
            .current_users()
            .iter()
            .map(|u| u.name.clone())
            .collect();
        for key in [
            "user_uplink",
            "user_downlink",
            "user_uplink_packets",
            "user_downlink_packets",
            "user_tcp_sessions",
            "user_udp_sessions",
        ] {
            if let Some(map) = endpoint[key].as_object() {
                for name in map.keys() {
                    if !names.contains(name) {
                        names.push(name.clone());
                    }
                }
            }
        }
        for name in names {
            let counters = state.counters_for(&name);
            let get_user = |key: &str| {
                endpoint[key]
                    .get(&name)
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
            };
            counters.restore([
                get_user("user_uplink"),
                get_user("user_downlink"),
                get_user("user_uplink_packets"),
                get_user("user_downlink_packets"),
                get_user("user_tcp_sessions"),
                get_user("user_udp_sessions"),
            ]);
        }
    }
}

async fn start_ssm_api(engine: &Arc<Engine>, service: &option::Service) -> Result<(), CoreError> {
    // service/ssmapi/server.go NewService validation.
    let mut routes: Vec<(String, Arc<SsmState>)> = Vec::new();
    for (index, (prefix, inbound_tag)) in service.ssm_servers.iter().enumerate() {
        let inbound = engine
            .options
            .inbounds
            .iter()
            .find(|i| &i.tag == inbound_tag)
            .ok_or_else(|| {
                msg(format!(
                    "parse SSM server[{index}]: inbound {inbound_tag} not found"
                ))
            })?;
        match &inbound.kind {
            option::InboundKind::Shadowsocks { managed, users, .. } if *managed => {
                let state = engine
                    .ssm_states
                    .lock()
                    .unwrap()
                    .entry(inbound_tag.clone())
                    .or_insert_with(|| Arc::new(SsmState::new(users.clone())))
                    .clone();
                routes.push((prefix.clone(), state));
            }
            other => {
                return Err(msg(format!(
                    "parse SSM server[{index}]: inbound/{}[{inbound_tag}] is not a SSM server",
                    other.type_name()
                )));
            }
        }
    }
    let routes = Arc::new(routes);
    if let Some(path) = &service.cache_path {
        ssm_load_cache(engine, &routes, path);
        // service/ssmapi/server.go saves every minute.
        let routes = routes.clone();
        let path = path.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                ssm_save_cache(&routes, &path);
            }
        });
    }
    let cache_path = service.cache_path.clone();
    serve_tcp_http(
        engine,
        service,
        &["h2", "http/1.1"],
        move |engine, stream, _| {
            let routes = routes.clone();
            let cache_path = cache_path.clone();
            async move {
                handle_ssm_api(engine, stream, routes, cache_path).await;
            }
        },
    )
    .await?;
    Ok(())
}

// ---- resolved (`service/resolved`) ----

async fn start_resolved(engine: &Arc<Engine>, service: &option::Service) -> Result<(), CoreError> {
    // service/resolved/stub.go: non-Linux builds reject the
    // service at construction. Go's linux build tag includes
    // Android, so Android keeps the DNS listener (without the
    // D-Bus registration, which has no system bus there).
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (engine, service);
        return Err(msg("resolved service is only supported on Linux"));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        start_resolved_inner(engine, service).await
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn start_resolved_inner(
    engine: &Arc<Engine>,
    service: &option::Service,
) -> Result<(), CoreError> {
    // service.go Start: register org.freedesktop.resolve1 on
    // the system bus (failure is a startup error). Android
    // has no system bus; the DNS listener still runs there
    // (deviation, logged).
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    start_resolved_dbus(engine, service.tag.clone()).await?;
    #[cfg(target_os = "android")]
    engine.log(
        LogLevel::Warn,
        "resolved service: no system D-Bus on Android, DNS listener only",
    );
    let listen = service.listen.clone().unwrap_or_default();
    let (host, port) = listen.udp_bind();
    let socket = Arc::new(
        common::bind_udp_listener_host(&host, port)
            .await
            .map_err(|e| msg(format!("resolved listen error: {e}")))?,
    );
    if let Ok(addr) = socket.local_addr() {
        engine
            .service_addrs
            .lock()
            .unwrap()
            .insert(service.tag.clone(), addr);
    }
    {
        let engine = engine.clone();
        let socket = socket.clone();
        let tag = service.tag.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                let Ok((n, source)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let packet = buf[..n].to_vec();
                let engine = engine.clone();
                let socket = socket.clone();
                let tag = tag.clone();
                tokio::spawn(async move {
                    let Ok(query) = crate::dns::Message::decode(&packet) else {
                        return;
                    };
                    if let Ok(response) = engine.dns_exchange(&query, &tag).await {
                        let _ = socket.send_to(&response.encode(), source).await;
                    }
                });
            }
        });
    }
    // TCP listener with length-framed DNS (transport.go).
    let tcp_service = service.clone();
    let tag = tcp_service.tag.clone();
    serve_tcp(engine, &tcp_service, &[], move |engine, mut stream, _| {
        let tag = tag.clone();
        async move {
            loop {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut packet = vec![0u8; len];
                if stream.read_exact(&mut packet).await.is_err() {
                    return;
                }
                let Ok(query) = crate::dns::Message::decode(&packet) else {
                    return;
                };
                match engine.dns_exchange(&query, &tag).await {
                    Ok(response) => {
                        let encoded = response.encode();
                        let _ = stream
                            .write_all(&(encoded.len() as u16).to_be_bytes())
                            .await;
                        let _ = stream.write_all(&encoded).await;
                        let _ = stream.flush().await;
                    }
                    Err(_) => return,
                }
            }
        }
    })
    .await?;
    Ok(())
}

// ---- D-Bus wire protocol (minimal, for resolved) ----
//
// Just enough of the D-Bus message bus protocol to register
// org.freedesktop.resolve1 on the system bus and serve the
// Manager interface: AUTH EXTERNAL, Hello, RequestName,
// method calls/replies/errors, introspection. Little-endian
// sending; both endians accepted on receive.

#[derive(Debug, Clone, PartialEq)]
enum DbusValue {
    Byte(u8),
    Bool(bool),
    Int16(i16),
    Uint16(u16),
    Int32(i32),
    Uint32(u32),
    Int64(i64),
    Uint64(u64),
    Double(f64),
    Str(String),
    ObjectPath(String),
    Signature(String),
    Array(Vec<DbusValue>),
    Struct(Vec<DbusValue>),
    DictEntry(Box<DbusValue>, Box<DbusValue>),
    Variant(String, Box<DbusValue>),
}

#[derive(Debug, Clone, PartialEq)]
enum DbusType {
    Byte,
    Bool,
    Int16,
    Uint16,
    Int32,
    Uint32,
    Int64,
    Uint64,
    Double,
    Str,
    ObjectPath,
    Signature,
    Array(Box<DbusType>),
    Struct(Vec<DbusType>),
    DictEntry(Box<DbusType>, Box<DbusType>),
    Variant,
}

impl DbusType {
    fn alignment(&self) -> usize {
        match self {
            DbusType::Byte | DbusType::Signature | DbusType::Variant => 1,
            DbusType::Int16 | DbusType::Uint16 => 2,
            DbusType::Bool
            | DbusType::Int32
            | DbusType::Uint32
            | DbusType::Str
            | DbusType::ObjectPath
            | DbusType::Array(_) => 4,
            DbusType::Int64
            | DbusType::Uint64
            | DbusType::Double
            | DbusType::Struct(_)
            | DbusType::DictEntry(_, _) => 8,
        }
    }
}

fn dbus_parse_signature(signature: &str) -> Option<Vec<DbusType>> {
    let bytes = signature.as_bytes();
    let mut pos = 0;
    let mut types = Vec::new();
    while pos < bytes.len() {
        types.push(dbus_parse_type(bytes, &mut pos)?);
    }
    Some(types)
}

fn dbus_parse_type(bytes: &[u8], pos: &mut usize) -> Option<DbusType> {
    let code = *bytes.get(*pos)?;
    *pos += 1;
    Some(match code {
        b'y' => DbusType::Byte,
        b'b' => DbusType::Bool,
        b'n' => DbusType::Int16,
        b'q' => DbusType::Uint16,
        b'i' => DbusType::Int32,
        b'u' => DbusType::Uint32,
        b'x' => DbusType::Int64,
        b't' => DbusType::Uint64,
        b'd' => DbusType::Double,
        b's' => DbusType::Str,
        b'o' => DbusType::ObjectPath,
        b'g' => DbusType::Signature,
        b'v' => DbusType::Variant,
        b'a' => DbusType::Array(Box::new(dbus_parse_type(bytes, pos)?)),
        b'(' => {
            let mut fields = Vec::new();
            while *bytes.get(*pos)? != b')' {
                fields.push(dbus_parse_type(bytes, pos)?);
            }
            *pos += 1;
            DbusType::Struct(fields)
        }
        b'{' => {
            let key = dbus_parse_type(bytes, pos)?;
            let value = dbus_parse_type(bytes, pos)?;
            if *bytes.get(*pos)? != b'}' {
                return None;
            }
            *pos += 1;
            DbusType::DictEntry(Box::new(key), Box::new(value))
        }
        _ => return None,
    })
}

struct DbusWriter {
    buf: Vec<u8>,
}

impl DbusWriter {
    fn align(&mut self, alignment: usize) {
        while !self.buf.len().is_multiple_of(alignment) {
            self.buf.push(0);
        }
    }

    fn write_value(&mut self, value: &DbusValue, ty: &DbusType) {
        self.align(ty.alignment());
        match (value, ty) {
            (DbusValue::Byte(v), _) => self.buf.push(*v),
            (DbusValue::Bool(v), _) => self.buf.extend_from_slice(&u32::from(*v).to_le_bytes()),
            (DbusValue::Int16(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Uint16(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Int32(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Uint32(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Int64(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Uint64(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Double(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Str(v), _) | (DbusValue::ObjectPath(v), _) => {
                self.buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
                self.buf.extend_from_slice(v.as_bytes());
                self.buf.push(0);
            }
            (DbusValue::Signature(v), _) => {
                self.buf.push(v.len() as u8);
                self.buf.extend_from_slice(v.as_bytes());
                self.buf.push(0);
            }
            (DbusValue::Array(items), DbusType::Array(elem)) => {
                // Length excludes alignment padding before the
                // first element.
                let length_pos = self.buf.len();
                self.buf.extend_from_slice(&[0u8; 4]);
                self.align(elem.alignment());
                let start = self.buf.len();
                for item in items {
                    self.write_value(item, elem);
                }
                let length = (self.buf.len() - start) as u32;
                self.buf[length_pos..length_pos + 4].copy_from_slice(&length.to_le_bytes());
            }
            (DbusValue::Struct(fields), DbusType::Struct(types)) => {
                for (field, field_ty) in fields.iter().zip(types.iter()) {
                    self.write_value(field, field_ty);
                }
            }
            (DbusValue::DictEntry(key, value), DbusType::DictEntry(key_ty, value_ty)) => {
                self.write_value(key, key_ty);
                self.write_value(value, value_ty);
            }
            (DbusValue::Variant(signature, inner), DbusType::Variant) => {
                self.write_value(
                    &DbusValue::Signature(signature.clone()),
                    &DbusType::Signature,
                );
                if let Some(types) = dbus_parse_signature(signature) {
                    if let Some(inner_ty) = types.first() {
                        self.write_value(inner, inner_ty);
                    }
                }
            }
            _ => {}
        }
    }
}

struct DbusReader<'a> {
    buf: &'a [u8],
    pos: usize,
    big_endian: bool,
}

impl<'a> DbusReader<'a> {
    fn align(&mut self, alignment: usize) {
        let rem = self.pos % alignment;
        if rem != 0 {
            self.pos += alignment - rem;
        }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let slice = self.buf.get(self.pos..self.pos + count)?;
        self.pos += count;
        Some(slice)
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes: [u8; 2] = self.take(2)?.try_into().ok()?;
        Some(if self.big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    fn u64(&mut self) -> Option<u64> {
        let bytes: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(if self.big_endian {
            u64::from_be_bytes(bytes)
        } else {
            u64::from_le_bytes(bytes)
        })
    }

    fn read_value(&mut self, ty: &DbusType) -> Option<DbusValue> {
        self.align(ty.alignment());
        Some(match ty {
            DbusType::Byte => DbusValue::Byte(*self.take(1)?.first()?),
            DbusType::Bool => DbusValue::Bool(self.u32()? != 0),
            DbusType::Int16 => DbusValue::Int16(self.u16()? as i16),
            DbusType::Uint16 => DbusValue::Uint16(self.u16()?),
            DbusType::Int32 => DbusValue::Int32(self.u32()? as i32),
            DbusType::Uint32 => DbusValue::Uint32(self.u32()?),
            DbusType::Int64 => DbusValue::Int64(self.u64()? as i64),
            DbusType::Uint64 => DbusValue::Uint64(self.u64()?),
            DbusType::Double => DbusValue::Double(f64::from_bits(self.u64()?)),
            DbusType::Str | DbusType::ObjectPath => {
                let len = self.u32()? as usize;
                let bytes = self.take(len)?.to_vec();
                self.take(1)?; // NUL
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if matches!(ty, DbusType::Str) {
                    DbusValue::Str(text)
                } else {
                    DbusValue::ObjectPath(text)
                }
            }
            DbusType::Signature => {
                let len = *self.take(1)?.first()? as usize;
                let bytes = self.take(len)?.to_vec();
                self.take(1)?;
                DbusValue::Signature(String::from_utf8_lossy(&bytes).into_owned())
            }
            DbusType::Array(elem) => {
                let len = self.u32()? as usize;
                self.align(elem.alignment());
                let end = self.pos + len;
                let mut items = Vec::new();
                while self.pos < end {
                    items.push(self.read_value(elem)?);
                }
                self.pos = end;
                DbusValue::Array(items)
            }
            DbusType::Struct(types) => {
                let mut fields = Vec::new();
                for field_ty in types {
                    fields.push(self.read_value(field_ty)?);
                }
                DbusValue::Struct(fields)
            }
            DbusType::DictEntry(key_ty, value_ty) => {
                let key = self.read_value(key_ty)?;
                let value = self.read_value(value_ty)?;
                DbusValue::DictEntry(Box::new(key), Box::new(value))
            }
            DbusType::Variant => {
                let signature = match self.read_value(&DbusType::Signature)? {
                    DbusValue::Signature(s) => s,
                    _ => return None,
                };
                let types = dbus_parse_signature(&signature)?;
                let inner = self.read_value(types.first()?)?;
                DbusValue::Variant(signature, Box::new(inner))
            }
        })
    }
}

struct DbusMessage {
    message_type: u8,
    serial: u32,
    path: String,
    interface: String,
    member: String,
    error_name: String,
    reply_serial: u32,
    destination: String,
    sender: String,
    signature: String,
    body: Vec<DbusValue>,
}

fn dbus_encode_message(
    message_type: u8,
    serial: u32,
    fields: &[(u8, &str, DbusValue)],
    signature: &str,
    body: &[DbusValue],
) -> Vec<u8> {
    let mut header_fields = Vec::new();
    for (code, field_signature, value) in fields {
        header_fields.push(DbusValue::Struct(vec![
            DbusValue::Byte(*code),
            DbusValue::Variant(field_signature.to_string(), Box::new(value.clone())),
        ]));
    }
    if !signature.is_empty() {
        header_fields.push(DbusValue::Struct(vec![
            DbusValue::Byte(8),
            DbusValue::Variant(
                "g".into(),
                Box::new(DbusValue::Signature(signature.to_string())),
            ),
        ]));
    }
    let mut writer = DbusWriter { buf: Vec::new() };
    writer.buf.push(b'l');
    writer.buf.push(message_type);
    writer.buf.push(0); // flags
    writer.buf.push(1); // protocol version
    writer.buf.extend_from_slice(&[0u8; 4]); // body length
    writer.buf.extend_from_slice(&serial.to_le_bytes());
    let header_array_ty = DbusType::Array(Box::new(DbusType::Struct(vec![
        DbusType::Byte,
        DbusType::Variant,
    ])));
    writer.write_value(&DbusValue::Array(header_fields), &header_array_ty);
    writer.align(8);
    let body_start = writer.buf.len();
    if let Some(types) = dbus_parse_signature(signature) {
        for (value, ty) in body.iter().zip(types.iter()) {
            writer.write_value(value, ty);
        }
    }
    let body_length = (writer.buf.len() - body_start) as u32;
    writer.buf[4..8].copy_from_slice(&body_length.to_le_bytes());
    writer.buf
}

/// Decode one message from the front of `buf`; returns
/// (message, consumed) or None when more data is needed.
fn dbus_decode_message(buf: &[u8]) -> Option<Result<(DbusMessage, usize), String>> {
    if buf.len() < 16 {
        return None;
    }
    let big_endian = match buf[0] {
        b'l' => false,
        b'B' => true,
        _ => return Some(Err("invalid endian flag".into())),
    };
    let read_u32 = |offset: usize| -> u32 {
        let bytes: [u8; 4] = buf[offset..offset + 4].try_into().unwrap();
        if big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    };
    let body_length = read_u32(4) as usize;
    let serial = read_u32(8);
    let header_length = read_u32(12) as usize;
    let header_end = 16 + header_length;
    let body_start = header_end.div_ceil(8) * 8;
    let total = body_start + body_length;
    if buf.len() < total {
        return None;
    }
    let mut reader = DbusReader {
        buf,
        pos: 12,
        big_endian,
    };
    let header_array_ty = DbusType::Array(Box::new(DbusType::Struct(vec![
        DbusType::Byte,
        DbusType::Variant,
    ])));
    let fields = match reader.read_value(&header_array_ty) {
        Some(DbusValue::Array(fields)) => fields,
        _ => return Some(Err("invalid header fields".into())),
    };
    let mut message = DbusMessage {
        message_type: buf[1],
        serial,
        path: String::new(),
        interface: String::new(),
        member: String::new(),
        error_name: String::new(),
        reply_serial: 0,
        destination: String::new(),
        sender: String::new(),
        signature: String::new(),
        body: Vec::new(),
    };
    for field in fields {
        let DbusValue::Struct(parts) = field else {
            continue;
        };
        let (Some(DbusValue::Byte(code)), Some(DbusValue::Variant(_, value))) =
            (parts.first(), parts.get(1))
        else {
            continue;
        };
        let text = match &**value {
            DbusValue::Str(s) | DbusValue::ObjectPath(s) | DbusValue::Signature(s) => s.clone(),
            _ => String::new(),
        };
        match code {
            1 => message.path = text,
            2 => message.interface = text,
            3 => message.member = text,
            4 => message.error_name = text,
            5 => {
                if let DbusValue::Uint32(v) = **value {
                    message.reply_serial = v;
                }
            }
            6 => message.destination = text,
            7 => message.sender = text,
            8 => message.signature = text,
            _ => {}
        }
    }
    if !message.signature.is_empty() && body_length > 0 {
        let types = match dbus_parse_signature(&message.signature) {
            Some(types) => types,
            None => return Some(Err("invalid signature".into())),
        };
        // Body offsets are relative to the message start for
        // alignment; the reader position must start at
        // body_start in the full buffer.
        let mut body_reader = DbusReader {
            buf,
            pos: body_start,
            big_endian,
        };
        for ty in &types {
            match body_reader.read_value(ty) {
                Some(value) => message.body.push(value),
                None => return Some(Err("invalid body".into())),
            }
        }
    }
    Some(Ok((message, total)))
}

// resolve1 Manager over the system bus
// (`service/resolved/service.go` Start +
// `service/resolved/resolve1.go`).

// SetLink* state lives on the Engine so the resolved DNS
// transport reads what the D-Bus manager writes
// (service/resolved updateCallback/deleteCallback).
type ResolvedLinks = crate::dns::ResolvedLinksState;

const RESOLVE1_INTROSPECTION: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.resolve1.Manager">
    <method name="ResolveHostname">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="family" type="i" direction="in"/>
      <arg name="flags" type="t" direction="in"/>
      <arg name="addresses" type="a(iiay)" direction="out"/>
      <arg name="canonical" type="s" direction="out"/>
      <arg name="flags" type="t" direction="out"/>
    </method>
    <method name="ResolveAddress">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="family" type="i" direction="in"/>
      <arg name="address" type="ay" direction="in"/>
      <arg name="flags" type="t" direction="in"/>
      <arg name="names" type="a(is)" direction="out"/>
      <arg name="flags" type="t" direction="out"/>
    </method>
    <method name="ResolveRecord">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="class" type="q" direction="in"/>
      <arg name="type" type="q" direction="in"/>
      <arg name="flags" type="t" direction="in"/>
      <arg name="records" type="a(iqqay)" direction="out"/>
      <arg name="flags" type="t" direction="out"/>
    </method>
    <method name="ResolveService">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="type" type="s" direction="in"/>
      <arg name="domain" type="s" direction="in"/>
      <arg name="family" type="i" direction="in"/>
      <arg name="flags" type="t" direction="in"/>
      <arg name="srv" type="a(qqqsa(iiay)s)" direction="out"/>
      <arg name="txt" type="aay" direction="out"/>
      <arg name="canonical_name" type="s" direction="out"/>
      <arg name="canonical_type" type="s" direction="out"/>
      <arg name="canonical_domain" type="s" direction="out"/>
      <arg name="flags" type="t" direction="out"/>
    </method>
    <method name="SetLinkDNS">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="addresses" type="a(iay)" direction="in"/>
    </method>
    <method name="SetLinkDNSEx">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="addresses" type="a(iayqs)" direction="in"/>
    </method>
    <method name="SetLinkDomains">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="domains" type="a(sb)" direction="in"/>
    </method>
    <method name="SetLinkDefaultRoute">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="enable" type="b" direction="in"/>
    </method>
    <method name="SetLinkLLMNR">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="mode" type="s" direction="in"/>
    </method>
    <method name="SetLinkMulticastDNS">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="mode" type="s" direction="in"/>
    </method>
    <method name="SetLinkDNSOverTLS">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="mode" type="s" direction="in"/>
    </method>
    <method name="SetLinkDNSSEC">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="mode" type="s" direction="in"/>
    </method>
    <method name="SetLinkDNSSECNegativeTrustAnchors">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="names" type="as" direction="in"/>
    </method>
    <method name="RevertLink">
      <arg name="ifindex" type="i" direction="in"/>
    </method>
    <method name="RegisterService">
      <arg name="identifier" type="s" direction="in"/>
      <arg name="name_template" type="s" direction="in"/>
      <arg name="type" type="s" direction="in"/>
      <arg name="port" type="q" direction="in"/>
      <arg name="priority" type="q" direction="in"/>
      <arg name="weight" type="q" direction="in"/>
      <arg name="txt" type="aay" direction="in"/>
      <arg name="object_path" type="o" direction="out"/>
    </method>
    <method name="UnregisterService">
      <arg name="object_path" type="o" direction="in"/>
    </method>
    <method name="ResetStatistics"/>
    <method name="FlushCaches"/>
    <method name="ResetServerFeatures"/>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="xml" type="s" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId">
      <arg name="machine_uuid" type="s" direction="out"/>
    </method>
  </interface>
</node>
"#;

fn dbus_arg_i32(body: &[DbusValue], index: usize) -> i32 {
    match body.get(index) {
        Some(DbusValue::Int32(v)) => *v,
        _ => 0,
    }
}

fn dbus_arg_string(body: &[DbusValue], index: usize) -> String {
    match body.get(index) {
        Some(DbusValue::Str(s)) | Some(DbusValue::ObjectPath(s)) => s.clone(),
        _ => String::new(),
    }
}

fn dbus_arg_bytes(body: &[DbusValue], index: usize) -> Vec<u8> {
    match body.get(index) {
        Some(DbusValue::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                DbusValue::Byte(b) => Some(*b),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn dbus_bytes_value(bytes: &[u8]) -> DbusValue {
    DbusValue::Array(bytes.iter().map(|b| DbusValue::Byte(*b)).collect())
}

fn dns_rcode_name(rcode: u16) -> &'static str {
    match rcode {
        0 => "Success",
        1 => "FormatError",
        2 => "ServerFailure",
        3 => "NameError",
        4 => "NotImplemented",
        5 => "Refused",
        6 => "YXDomain",
        7 => "YXRRSet",
        8 => "NXRRSet",
        9 => "NotAuth",
        10 => "NotZone",
        _ => "ServerFailure",
    }
}

fn dns_pack_record(record: &crate::dns::Record) -> Vec<u8> {
    let mut out = Vec::new();
    for label in record.name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&record.rtype.to_be_bytes());
    out.extend_from_slice(&record.class.to_be_bytes());
    out.extend_from_slice(&record.ttl.to_be_bytes());
    out.extend_from_slice(&(record.rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&record.rdata);
    out
}

fn dns_decode_name_rdata(rdata: &[u8], offset: usize) -> String {
    let mut labels = Vec::new();
    let mut pos = offset;
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || pos + 1 + len > rdata.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&rdata[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
    if labels.is_empty() {
        String::new()
    } else {
        format!("{}.", labels.join("."))
    }
}

type DbusReply = Result<(String, Vec<DbusValue>), (String, String)>;

fn dbus_failed(message: impl Into<String>) -> (String, String) {
    ("org.freedesktop.DBus.Error.Failed".into(), message.into())
}

async fn resolve1_dispatch(
    engine: &Arc<Engine>,
    tag: &str,
    links: &ResolvedLinks,
    message: &DbusMessage,
) -> DbusReply {
    if message.interface == "org.freedesktop.DBus.Introspectable" && message.member == "Introspect"
    {
        return Ok((
            "s".into(),
            vec![DbusValue::Str(RESOLVE1_INTROSPECTION.into())],
        ));
    }
    if message.interface == "org.freedesktop.DBus.Peer" {
        return match message.member.as_str() {
            "Ping" => Ok((String::new(), Vec::new())),
            "GetMachineId" => Ok((
                "s".into(),
                vec![DbusValue::Str(
                    std::fs::read_to_string("/etc/machine-id")
                        .unwrap_or_default()
                        .trim()
                        .to_string(),
                )],
            )),
            _ => Err((
                "org.freedesktop.DBus.Error.UnknownMethod".into(),
                format!("unknown method {}", message.member),
            )),
        };
    }
    if message.interface != "org.freedesktop.resolve1.Manager" {
        return Err((
            "org.freedesktop.DBus.Error.UnknownInterface".into(),
            format!("unknown interface {}", message.interface),
        ));
    }
    let body = &message.body;
    match message.member.as_str() {
        "ResolveHostname" => {
            let if_index = dbus_arg_i32(body, 0);
            let hostname = dbus_arg_string(body, 1);
            let family = dbus_arg_i32(body, 2);
            let strategy = match family {
                2 => Some("ipv4_only"),
                10 => Some("ipv6_only"),
                _ => None,
            };
            let addresses = engine
                .resolve_domain(&hostname, None, strategy, tag, true)
                .await
                .map_err(|e| dbus_failed(e.to_string()))?;
            let items = addresses
                .iter()
                .map(|ip| {
                    let (family, bytes) = match ip {
                        std::net::IpAddr::V4(v4) => (2, v4.octets().to_vec()),
                        std::net::IpAddr::V6(v6) => (10, v6.octets().to_vec()),
                    };
                    DbusValue::Struct(vec![
                        DbusValue::Int32(if_index),
                        DbusValue::Int32(family),
                        dbus_bytes_value(&bytes),
                    ])
                })
                .collect();
            let canonical = format!("{}.", hostname.trim_end_matches('.'));
            Ok((
                "a(iiay)st".into(),
                vec![
                    DbusValue::Array(items),
                    DbusValue::Str(canonical),
                    DbusValue::Uint64(0),
                ],
            ))
        }
        "ResolveAddress" => {
            let if_index = dbus_arg_i32(body, 0);
            let address = dbus_arg_bytes(body, 2);
            let ip = match address.len() {
                4 => std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    address[0], address[1], address[2], address[3],
                )),
                16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&address);
                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
                }
                _ => return Err(dbus_failed("invalid address")),
            };
            let reverse = match ip {
                std::net::IpAddr::V4(v4) => {
                    let o = v4.octets();
                    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
                }
                std::net::IpAddr::V6(v6) => {
                    let mut name = String::new();
                    for byte in v6.octets().iter().rev() {
                        name.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
                    }
                    format!("{name}ip6.arpa")
                }
            };
            let query = crate::dns::Message::query(0, &reverse, 12);
            let response = engine
                .dns_exchange(&query, tag)
                .await
                .map_err(|e| dbus_failed(e.to_string()))?;
            let rcode = response.flags & 0x000f;
            if rcode != 0 {
                return Err((
                    format!(
                        "org.freedesktop.resolve1.DnsError.{}",
                        dns_rcode_name(rcode)
                    ),
                    dns_rcode_name(rcode).into(),
                ));
            }
            let names = response
                .answers
                .iter()
                .filter(|record| record.rtype == 12)
                .map(|record| {
                    DbusValue::Struct(vec![
                        DbusValue::Int32(if_index),
                        DbusValue::Str(dns_decode_name_rdata(&record.rdata, 0)),
                    ])
                })
                .collect();
            Ok((
                "a(is)t".into(),
                vec![DbusValue::Array(names), DbusValue::Uint64(0)],
            ))
        }
        "ResolveRecord" => {
            let if_index = dbus_arg_i32(body, 0);
            let hostname = dbus_arg_string(body, 1);
            let q_class = match body.get(2) {
                Some(DbusValue::Uint16(v)) => *v,
                _ => 1,
            };
            let q_type = match body.get(3) {
                Some(DbusValue::Uint16(v)) => *v,
                _ => 0,
            };
            let mut query = crate::dns::Message::query(0, &hostname, q_type);
            if let Some(question) = query.questions.first_mut() {
                question.qclass = q_class;
            }
            let response = engine
                .dns_exchange(&query, tag)
                .await
                .map_err(|e| dbus_failed(e.to_string()))?;
            let rcode = response.flags & 0x000f;
            if rcode != 0 {
                return Err((
                    format!(
                        "org.freedesktop.resolve1.DnsError.{}",
                        dns_rcode_name(rcode)
                    ),
                    dns_rcode_name(rcode).into(),
                ));
            }
            let records = response
                .answers
                .iter()
                .map(|record| {
                    DbusValue::Struct(vec![
                        DbusValue::Int32(if_index),
                        DbusValue::Uint16(record.rtype),
                        DbusValue::Uint16(record.class),
                        dbus_bytes_value(&dns_pack_record(record)),
                    ])
                })
                .collect();
            Ok((
                "a(iqqay)t".into(),
                vec![DbusValue::Array(records), DbusValue::Uint64(0)],
            ))
        }
        "ResolveService" => {
            let if_index = dbus_arg_i32(body, 0);
            let hostname = dbus_arg_string(body, 1);
            let service_type = dbus_arg_string(body, 2);
            let domain = dbus_arg_string(body, 3);
            let family = dbus_arg_i32(body, 4);
            let mut service_name = hostname.clone();
            if !hostname.is_empty() && !service_name.ends_with('.') {
                service_name.push('.');
            }
            service_name.push_str(&service_type);
            if !service_name.ends_with('.') {
                service_name.push('.');
            }
            service_name.push_str(&domain);
            if !service_name.ends_with('.') {
                service_name.push('.');
            }
            let srv_query = crate::dns::Message::query(0, &service_name, 33);
            let srv_response = engine
                .dns_exchange(&srv_query, tag)
                .await
                .map_err(|e| dbus_failed(e.to_string()))?;
            let rcode = srv_response.flags & 0x000f;
            if rcode != 0 {
                return Err((
                    format!(
                        "org.freedesktop.resolve1.DnsError.{}",
                        dns_rcode_name(rcode)
                    ),
                    dns_rcode_name(rcode).into(),
                ));
            }
            let txt_query = crate::dns::Message::query(0, &service_name, 16);
            let txt_response = engine
                .dns_exchange(&txt_query, tag)
                .await
                .map_err(|e| dbus_failed(e.to_string()))?;
            let strategy = match family {
                2 => Some("ipv4_only"),
                10 => Some("ipv6_only"),
                _ => None,
            };
            let mut srv_data = Vec::new();
            for record in srv_response.answers.iter().filter(|r| r.rtype == 33) {
                if record.rdata.len() < 7 {
                    continue;
                }
                let priority = u16::from_be_bytes([record.rdata[0], record.rdata[1]]);
                let weight = u16::from_be_bytes([record.rdata[2], record.rdata[3]]);
                let port = u16::from_be_bytes([record.rdata[4], record.rdata[5]]);
                let target = dns_decode_name_rdata(&record.rdata, 6);
                let addresses = engine
                    .resolve_domain(target.trim_end_matches('.'), None, strategy, tag, true)
                    .await
                    .unwrap_or_default();
                let address_items = addresses
                    .iter()
                    .map(|ip| {
                        let (family, bytes) = match ip {
                            std::net::IpAddr::V4(v4) => (2, v4.octets().to_vec()),
                            std::net::IpAddr::V6(v6) => (10, v6.octets().to_vec()),
                        };
                        DbusValue::Struct(vec![
                            DbusValue::Int32(if_index),
                            DbusValue::Int32(family),
                            dbus_bytes_value(&bytes),
                        ])
                    })
                    .collect();
                let cname = srv_response
                    .answers
                    .iter()
                    .find(|r| {
                        r.rtype == 5 && r.name.trim_end_matches('.') == target.trim_end_matches('.')
                    })
                    .map(|r| dns_decode_name_rdata(&r.rdata, 0))
                    .unwrap_or_default();
                srv_data.push(DbusValue::Struct(vec![
                    DbusValue::Uint16(priority),
                    DbusValue::Uint16(weight),
                    DbusValue::Uint16(port),
                    DbusValue::Str(target),
                    DbusValue::Array(address_items),
                    DbusValue::Str(cname),
                ]));
            }
            let txt_data = txt_response
                .answers
                .iter()
                .filter(|r| r.rtype == 16)
                .map(|record| dbus_bytes_value(&dns_pack_record(record)))
                .collect();
            Ok((
                "a(qqqsa(iiay)s)aayssst".into(),
                vec![
                    DbusValue::Array(srv_data),
                    DbusValue::Array(txt_data),
                    DbusValue::Str(format!("{}.", hostname.trim_end_matches('.'))),
                    DbusValue::Str(format!("{}.", service_type.trim_end_matches('.'))),
                    DbusValue::Str(format!("{}.", domain.trim_end_matches('.'))),
                    DbusValue::Uint64(0),
                ],
            ))
        }
        "SetLinkDNS" => {
            let if_index = dbus_arg_i32(body, 0);
            let mut addresses = Vec::new();
            if let Some(DbusValue::Array(items)) = body.get(1) {
                for item in items {
                    if let DbusValue::Struct(parts) = item {
                        addresses.push((dbus_arg_i32(parts, 0), dbus_arg_bytes(parts, 1)));
                    }
                }
            }
            links.links.lock().unwrap().entry(if_index).or_default().dns = addresses;
            Ok((String::new(), Vec::new()))
        }
        "SetLinkDNSEx" => {
            let if_index = dbus_arg_i32(body, 0);
            let mut addresses = Vec::new();
            if let Some(DbusValue::Array(items)) = body.get(1) {
                for item in items {
                    if let DbusValue::Struct(parts) = item {
                        addresses.push((
                            dbus_arg_i32(parts, 0),
                            dbus_arg_bytes(parts, 1),
                            match parts.get(2) {
                                Some(DbusValue::Uint16(v)) => *v,
                                _ => 0,
                            },
                            dbus_arg_string(parts, 3),
                        ));
                    }
                }
            }
            links
                .links
                .lock()
                .unwrap()
                .entry(if_index)
                .or_default()
                .dns_ex = addresses;
            Ok((String::new(), Vec::new()))
        }
        "SetLinkDomains" => {
            let if_index = dbus_arg_i32(body, 0);
            let mut domains = Vec::new();
            if let Some(DbusValue::Array(items)) = body.get(1) {
                for item in items {
                    if let DbusValue::Struct(parts) = item {
                        domains.push((
                            dbus_arg_string(parts, 0),
                            matches!(parts.get(1), Some(DbusValue::Bool(true))),
                        ));
                    }
                }
            }
            links
                .links
                .lock()
                .unwrap()
                .entry(if_index)
                .or_default()
                .domains = domains;
            Ok((String::new(), Vec::new()))
        }
        "SetLinkDefaultRoute" => {
            let if_index = dbus_arg_i32(body, 0);
            let enabled = matches!(body.get(1), Some(DbusValue::Bool(true)));
            links
                .links
                .lock()
                .unwrap()
                .entry(if_index)
                .or_default()
                .default_route = enabled;
            let mut sequence = links.default_route_sequence.lock().unwrap();
            sequence.retain(|it| *it != if_index);
            if enabled {
                sequence.push(if_index);
            }
            Ok((String::new(), Vec::new()))
        }
        "SetLinkLLMNR"
        | "SetLinkMulticastDNS"
        | "SetLinkDNSSEC"
        | "SetLinkDNSSECNegativeTrustAnchors"
        | "ResetStatistics"
        | "ResetServerFeatures" => Ok((String::new(), Vec::new())),
        "SetLinkDNSOverTLS" => {
            let if_index = dbus_arg_i32(body, 0);
            let mode = dbus_arg_string(body, 1);
            links
                .links
                .lock()
                .unwrap()
                .entry(if_index)
                .or_default()
                .dns_over_tls = mode == "yes";
            Ok((String::new(), Vec::new()))
        }
        "RevertLink" => {
            let if_index = dbus_arg_i32(body, 0);
            links.links.lock().unwrap().remove(&if_index);
            links
                .default_route_sequence
                .lock()
                .unwrap()
                .retain(|it| *it != if_index);
            Ok((String::new(), Vec::new()))
        }
        "RegisterService" | "UnregisterService" => {
            // Official: not implemented.
            Err(dbus_failed("not implemented"))
        }
        "FlushCaches" => {
            engine.clear_dns_cache();
            Ok((String::new(), Vec::new()))
        }
        _ => Err((
            "org.freedesktop.DBus.Error.UnknownMethod".into(),
            format!("unknown method {}", message.member),
        )),
    }
}

/// Connect to the system bus, Hello + RequestName
/// org.freedesktop.resolve1 (service.go Start initialize
/// stage). Failure is a startup error, like upstream.
#[cfg(all(target_os = "linux", not(target_os = "android")))]
async fn start_resolved_dbus(engine: &Arc<Engine>, tag: String) -> Result<(), CoreError> {
    let address = std::env::var("DBUS_SYSTEM_BUS_ADDRESS")
        .unwrap_or_else(|_| "unix:path=/var/run/dbus/system_bus_socket".into());
    let path = address
        .split(';')
        .find_map(|part| part.strip_prefix("unix:path="))
        .ok_or_else(|| msg(format!("unsupported system bus address: {address}")))?
        .to_string();
    let mut stream = tokio::net::UnixStream::connect(&path)
        .await
        .map_err(|e| msg(format!("connect system bus: {e}")))?;
    // AUTH EXTERNAL with the effective uid, hex-encoded.
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let uid_hex: String = uid
        .to_string()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    stream
        .write_all(format!("\0AUTH EXTERNAL {uid_hex}\r\n").as_bytes())
        .await
        .map_err(|e| msg(format!("dbus auth: {e}")))?;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut byte))
            .await
            .map_err(|_| msg("dbus auth: timeout"))?
            .map_err(|e| msg(format!("dbus auth: {e}")))?;
        if n == 0 {
            return Err(msg("dbus auth: connection closed"));
        }
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            break;
        }
        if line.len() > 4096 {
            return Err(msg("dbus auth: response too long"));
        }
    }
    let line_text = String::from_utf8_lossy(&line).into_owned();
    if !line_text.starts_with("OK ") {
        return Err(msg(format!("dbus auth rejected: {}", line_text.trim())));
    }
    stream
        .write_all(b"BEGIN\r\n")
        .await
        .map_err(|e| msg(format!("dbus begin: {e}")))?;
    let (mut read_half, mut write_half) = stream.into_split();
    let serial = Arc::new(AtomicU64::new(1));
    let next_serial = {
        let serial = serial.clone();
        move || serial.fetch_add(1, Ordering::Relaxed) as u32
    };
    // Hello.
    let hello_serial = next_serial();
    let hello = dbus_encode_message(
        1,
        hello_serial,
        &[
            (
                1,
                "o",
                DbusValue::ObjectPath("/org/freedesktop/DBus".into()),
            ),
            (2, "s", DbusValue::Str("org.freedesktop.DBus".into())),
            (3, "s", DbusValue::Str("Hello".into())),
            (6, "s", DbusValue::Str("org.freedesktop.DBus".into())),
        ],
        "",
        &[],
    );
    write_half
        .write_all(&hello)
        .await
        .map_err(|e| msg(format!("dbus hello: {e}")))?;
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let hello_reply = loop {
        if let Some(result) = dbus_decode_message(&buffer) {
            let (message, consumed) = result.map_err(msg)?;
            buffer.drain(..consumed);
            if message.reply_serial == hello_serial {
                break message;
            }
            continue;
        }
        let n = tokio::time::timeout(Duration::from_secs(10), read_half.read(&mut chunk))
            .await
            .map_err(|_| msg("dbus hello: timeout"))?
            .map_err(|e| msg(format!("dbus hello: {e}")))?;
        if n == 0 {
            return Err(msg("dbus hello: connection closed"));
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    if hello_reply.message_type == 3 {
        return Err(msg(format!(
            "dbus hello failed: {}",
            hello_reply.error_name
        )));
    }
    // RequestName with DO_NOT_QUEUE (4).
    let request_serial = next_serial();
    let request = dbus_encode_message(
        1,
        request_serial,
        &[
            (
                1,
                "o",
                DbusValue::ObjectPath("/org/freedesktop/DBus".into()),
            ),
            (2, "s", DbusValue::Str("org.freedesktop.DBus".into())),
            (3, "s", DbusValue::Str("RequestName".into())),
            (6, "s", DbusValue::Str("org.freedesktop.DBus".into())),
        ],
        "su",
        &[
            DbusValue::Str("org.freedesktop.resolve1".into()),
            DbusValue::Uint32(4),
        ],
    );
    write_half
        .write_all(&request)
        .await
        .map_err(|e| msg(format!("dbus request name: {e}")))?;
    let reply = loop {
        if let Some(result) = dbus_decode_message(&buffer) {
            let (message, consumed) = result.map_err(msg)?;
            buffer.drain(..consumed);
            if message.reply_serial == request_serial {
                break message;
            }
            continue;
        }
        let n = tokio::time::timeout(Duration::from_secs(10), read_half.read(&mut chunk))
            .await
            .map_err(|_| msg("dbus request name: timeout"))?
            .map_err(|e| msg(format!("dbus request name: {e}")))?;
        if n == 0 {
            return Err(msg("dbus request name: connection closed"));
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    if reply.message_type == 3 {
        return Err(msg(format!(
            "dbus request name failed: {}",
            reply.error_name
        )));
    }
    let reply_code = match reply.body.first() {
        Some(DbusValue::Uint32(v)) => *v,
        _ => 0,
    };
    match reply_code {
        1 => {}
        3 => {
            return Err(msg(
                "D-Bus object already exists, maybe real resolved is running",
            ))
        }
        other => return Err(msg(format!("unknown request name reply: {other}"))),
    }
    // Serve method calls.
    let engine = engine.clone();
    tokio::spawn(async move {
        let links = engine.resolved_links.clone();
        let (send_tx, mut send_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let writer = tokio::spawn(async move {
            while let Some(frame) = send_rx.recv().await {
                if write_half.write_all(&frame).await.is_err() {
                    break;
                }
                let _ = write_half.flush().await;
            }
        });
        let mut buffer = buffer;
        let mut chunk = [0u8; 16384];
        loop {
            match dbus_decode_message(&buffer) {
                Some(Ok((message, consumed))) => {
                    buffer.drain(..consumed);
                    if message.message_type != 1 {
                        continue;
                    }
                    let engine = engine.clone();
                    let tag = tag.clone();
                    let send_tx = send_tx.clone();
                    let serial = serial.clone();
                    let links = links.clone();
                    tokio::spawn(async move {
                        let reply = resolve1_dispatch(&engine, &tag, &links, &message).await;
                        let frame = match reply {
                            Ok((signature, values)) => dbus_encode_message(
                                2,
                                serial.fetch_add(1, Ordering::Relaxed) as u32,
                                &[
                                    (5, "u", DbusValue::Uint32(message.serial)),
                                    (6, "s", DbusValue::Str(message.sender.clone())),
                                ],
                                &signature,
                                &values,
                            ),
                            Err((error_name, error_message)) => dbus_encode_message(
                                3,
                                serial.fetch_add(1, Ordering::Relaxed) as u32,
                                &[
                                    (4, "s", DbusValue::Str(error_name)),
                                    (5, "u", DbusValue::Uint32(message.serial)),
                                    (6, "s", DbusValue::Str(message.sender.clone())),
                                ],
                                "s",
                                &[DbusValue::Str(error_message)],
                            ),
                        };
                        let _ = send_tx.send(frame).await;
                    });
                }
                Some(Err(error)) => {
                    engine.log(LogLevel::Warn, format!("resolved dbus: {error}"));
                    break;
                }
                None => match read_half.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                },
            }
        }
        drop(send_tx);
        writer.abort();
    });
    Ok(())
}

// ---- hysteria-realm (`protocol/hysteria2/realm_server.go`) ----

struct RealmSession {
    id: String,
    realm_id: String,
    username: String,
    addresses: Mutex<Vec<String>>,
    expires: Mutex<Instant>,
    events: tokio::sync::mpsc::Sender<(String, serde_json::Value)>,
    closed: AtomicBool,
}

struct RealmState {
    // token -> (name, max_realms)
    token_map: HashMap<String, (String, i64)>,
    sessions: Mutex<HashMap<String, Arc<RealmSession>>>,
    realms: Mutex<HashMap<String, Arc<RealmSession>>>,
    user_counts: Mutex<HashMap<String, i64>>,
    pending: Mutex<HashMap<String, tokio::sync::oneshot::Sender<Vec<String>>>>,
}

const REALM_SESSION_TTL: Duration = Duration::from_secs(60);
const REALM_MAX_ADDRESSES: usize = 8;
const REALM_MAX_PENDING: usize = 16;

fn realm_error(status: u16, error: &str, message: &str) -> (u16, serde_json::Value) {
    (
        status,
        serde_json::json!({ "error": error, "message": message }),
    )
}

fn realm_name_valid(id: &str) -> bool {
    // realmPattern ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    id.len() <= 64 && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn validate_addresses(value: &serde_json::Value) -> Result<Vec<String>, (u16, serde_json::Value)> {
    let addresses: Vec<String> = value
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if addresses.is_empty() {
        return Err(realm_error(
            400,
            "bad_request",
            "at least one address required",
        ));
    }
    if addresses.len() > REALM_MAX_ADDRESSES {
        return Err(realm_error(
            400,
            "bad_request",
            "too many addresses (max 8)",
        ));
    }
    for address in &addresses {
        if address.parse::<SocketAddr>().is_err() {
            return Err(realm_error(
                400,
                "bad_request",
                &format!("invalid address: {address}"),
            ));
        }
    }
    Ok(addresses)
}

fn validate_hex_field(
    body: &serde_json::Value,
    name: &str,
    len: usize,
) -> Result<String, (u16, serde_json::Value)> {
    let value = body[name].as_str().unwrap_or_default();
    if value.len() != len {
        return Err(realm_error(
            400,
            "bad_request",
            &format!("{name} must be {len} hex characters"),
        ));
    }
    if hex_decode(value).is_none() {
        return Err(realm_error(
            400,
            "bad_request",
            &format!("{name} must be valid hex"),
        ));
    }
    Ok(value.to_string())
}

impl RealmState {
    fn remove_session(&self, session: &Arc<RealmSession>) {
        if session.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        let mut realms = self.realms.lock().unwrap();
        if realms
            .get(&session.realm_id)
            .is_some_and(|s| Arc::ptr_eq(s, session))
        {
            realms.remove(&session.realm_id);
        }
        drop(realms);
        if self.sessions.lock().unwrap().remove(&session.id).is_some() {
            let mut counts = self.user_counts.lock().unwrap();
            if let Some(count) = counts.get_mut(&session.username) {
                *count -= 1;
                if *count <= 0 {
                    counts.remove(&session.username);
                }
            }
        }
    }

    fn session_by_token(&self, token: &str, realm_id: &str) -> Option<Arc<RealmSession>> {
        let session = self.sessions.lock().unwrap().get(token).cloned()?;
        if session.realm_id != realm_id
            || session.closed.load(Ordering::Relaxed)
            || Instant::now() > *session.expires.lock().unwrap()
        {
            return None;
        }
        Some(session)
    }
}

async fn handle_realm(_engine: Arc<Engine>, mut stream: BoxStream, state: Arc<RealmState>) {
    // realm_server.go middleware.RequestSize(4096).
    let Some((request, _)) = read_http_request(&mut stream, 4096).await else {
        return;
    };
    let segments: Vec<&str> = request.path.trim_matches('/').split('/').collect();
    let route = if segments.len() >= 2 && segments[0] == "v1" {
        Some((segments[1].to_string(), segments[2..].join("/")))
    } else {
        None
    };
    let Some((realm_id, action)) = route else {
        let (status, body) = realm_error(404, "not_found", "unknown path");
        write_json(&mut stream, status, &body, &[]).await;
        return;
    };
    if !realm_name_valid(&realm_id) {
        let (status, body) = realm_error(400, "bad_request", "invalid realm name");
        write_json(&mut stream, status, &body, &[]).await;
        return;
    }
    let bearer = request
        .header("authorization")
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::to_string);
    let method = request.method.as_str();
    let body_json: serde_json::Value =
        serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
    let json_invalid = !request.body.is_empty() && body_json.is_null();

    let auth_user = |state: &RealmState| -> Option<(String, i64)> {
        bearer
            .as_ref()
            .and_then(|token| state.token_map.get(token).cloned())
    };
    let auth_session = |state: &RealmState| -> Option<Arc<RealmSession>> {
        bearer
            .as_ref()
            .and_then(|token| state.session_by_token(token, &realm_id))
    };

    match (method, action.as_str()) {
        // POST /v1/{id}/ register (authUser)
        ("POST", "") => {
            let Some((username, max_realms)) = auth_user(&state) else {
                let (status, body) = realm_error(401, "invalid_token", "invalid realm token");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            if json_invalid {
                let (status, body) = realm_error(400, "bad_request", "invalid json");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            let addresses = match validate_addresses(&body_json["addresses"]) {
                Ok(a) => a,
                Err((status, body)) => {
                    write_json(&mut stream, status, &body, &[]).await;
                    return;
                }
            };
            let taken = {
                let realms = state.realms.lock().unwrap();
                realms.get(&realm_id).is_some_and(|existing| {
                    !existing.closed.load(Ordering::Relaxed)
                        && Instant::now() <= *existing.expires.lock().unwrap()
                })
            };
            if taken {
                let (status, body) = realm_error(409, "realm_taken", "realm already registered");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            if max_realms > 0
                && state
                    .user_counts
                    .lock()
                    .unwrap()
                    .get(&username)
                    .copied()
                    .unwrap_or(0)
                    >= max_realms
            {
                let (status, body) =
                    realm_error(429, "realm_limit_reached", "per-user realm limit reached");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            let session_id = hex_encode(&random_bytes::<16>());
            let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
            let session = Arc::new(RealmSession {
                id: session_id.clone(),
                realm_id: realm_id.clone(),
                username: username.clone(),
                addresses: Mutex::new(addresses),
                expires: Mutex::new(Instant::now() + REALM_SESSION_TTL),
                events: event_tx,
                closed: AtomicBool::new(false),
            });
            // The events receiver lives with the session until an
            // SSE subscriber takes it; store it in a side map.
            realm_store_event_rx(&session_id, _event_rx);
            state
                .sessions
                .lock()
                .unwrap()
                .insert(session_id.clone(), session.clone());
            state
                .realms
                .lock()
                .unwrap()
                .insert(realm_id.clone(), session.clone());
            *state
                .user_counts
                .lock()
                .unwrap()
                .entry(username)
                .or_insert(0) += 1;
            // Session expiry timer (realm_server.go sessionTTL).
            {
                let state = state.clone();
                let session = session.clone();
                tokio::spawn(async move {
                    loop {
                        let expires = *session.expires.lock().unwrap();
                        let wait = expires.saturating_duration_since(Instant::now());
                        if wait.is_zero() {
                            state.remove_session(&session);
                            return;
                        }
                        tokio::time::sleep(wait).await;
                        if session.closed.load(Ordering::Relaxed) {
                            return;
                        }
                    }
                });
            }
            write_json(
                &mut stream,
                200,
                &serde_json::json!({ "session_id": session_id, "ttl": 60 }),
                &[],
            )
            .await;
        }
        // DELETE /v1/{id}/ deregister (authSession)
        ("DELETE", "") => {
            let Some(session) = auth_session(&state) else {
                let (status, body) = realm_error(401, "invalid_token", "invalid session token");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            state.remove_session(&session);
            write_http_response(&mut stream, 204, "text/plain", b"", &[]).await;
        }
        // GET /v1/{id}/events SSE (authSession)
        ("GET", "events") => {
            let Some(session) = auth_session(&state) else {
                let (status, body) = realm_error(401, "invalid_token", "invalid session token");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            let Some(mut rx) = realm_take_event_rx(&session.id) else {
                let (status, body) = realm_error(503, "rate_limited", "events already subscribed");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            while let Some((kind, data)) = rx.recv().await {
                let frame = format!("event: {kind}\ndata: {data}\n\n");
                if stream.write_all(frame.as_bytes()).await.is_err() {
                    break;
                }
                if stream.flush().await.is_err() {
                    break;
                }
                if session.closed.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
        // POST /v1/{id}/heartbeat (authSession)
        ("POST", "heartbeat") => {
            let Some(session) = auth_session(&state) else {
                let (status, body) = realm_error(401, "invalid_token", "invalid session token");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            if !body_json["addresses"].is_null() {
                match validate_addresses(&body_json["addresses"]) {
                    Ok(addresses) => *session.addresses.lock().unwrap() = addresses,
                    Err((status, body)) => {
                        write_json(&mut stream, status, &body, &[]).await;
                        return;
                    }
                }
            }
            *session.expires.lock().unwrap() = Instant::now() + REALM_SESSION_TTL;
            let _ = session
                .events
                .try_send(("heartbeat_ack".into(), serde_json::json!({ "ttl": 60 })));
            write_json(&mut stream, 200, &serde_json::json!({ "ttl": 60 }), &[]).await;
        }
        // POST /v1/{id}/connect (authUser)
        ("POST", "connect") => {
            if auth_user(&state).is_none() {
                let (status, body) = realm_error(401, "invalid_token", "invalid realm token");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            if json_invalid {
                let (status, body) = realm_error(400, "bad_request", "invalid json");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            let addresses = match validate_addresses(&body_json["addresses"]) {
                Ok(a) => a,
                Err((status, body)) => {
                    write_json(&mut stream, status, &body, &[]).await;
                    return;
                }
            };
            let nonce = match validate_hex_field(&body_json, "nonce", 32) {
                Ok(v) => v,
                Err((status, body)) => {
                    write_json(&mut stream, status, &body, &[]).await;
                    return;
                }
            };
            let obfs = match validate_hex_field(&body_json, "obfs", 64) {
                Ok(v) => v,
                Err((status, body)) => {
                    write_json(&mut stream, status, &body, &[]).await;
                    return;
                }
            };
            let session = state.realms.lock().unwrap().get(&realm_id).cloned();
            let Some(session) = session.filter(|s| {
                !s.closed.load(Ordering::Relaxed) && Instant::now() <= *s.expires.lock().unwrap()
            }) else {
                let (status, body) = realm_error(404, "realm_not_found", "realm not registered");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            let (tx, rx) = tokio::sync::oneshot::channel::<Vec<String>>();
            let pending_full = {
                let mut pending = state.pending.lock().unwrap();
                if pending.len() >= REALM_MAX_PENDING {
                    true
                } else {
                    pending.insert(nonce.clone(), tx);
                    false
                }
            };
            if pending_full {
                let (status, body) =
                    realm_error(503, "rate_limited", "too many in-flight connect attempts");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            let event = serde_json::json!({
                "addresses": addresses,
                "nonce": nonce,
                "obfs": obfs,
            });
            if session.events.try_send(("punch".into(), event)).is_err() {
                state.pending.lock().unwrap().remove(&nonce);
                let (status, body) = realm_error(503, "rate_limited", "server event buffer full");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            // connectResponseTimeout 10s; on timeout the
            // registered addresses are returned.
            let response_addresses = match tokio::time::timeout(Duration::from_secs(10), rx).await {
                Ok(Ok(addresses)) => addresses,
                _ => session.addresses.lock().unwrap().clone(),
            };
            state.pending.lock().unwrap().remove(&nonce);
            write_json(
                &mut stream,
                200,
                &serde_json::json!({
                    "addresses": response_addresses,
                    "nonce": nonce,
                    "obfs": obfs,
                }),
                &[],
            )
            .await;
        }
        _ => {
            if method == "POST" {
                if let Some(nonce) = action.strip_prefix("connects/") {
                    // POST /v1/{id}/connects/{nonce} (authSession)
                    if auth_session(&state).is_none() {
                        let (status, body) =
                            realm_error(401, "invalid_token", "invalid session token");
                        write_json(&mut stream, status, &body, &[]).await;
                        return;
                    }
                    if nonce.len() != 32 || hex_decode(nonce).is_none() {
                        let (status, body) =
                            realm_error(400, "bad_request", "nonce must be 32 hex characters");
                        write_json(&mut stream, status, &body, &[]).await;
                        return;
                    }
                    let addresses = match validate_addresses(&body_json["addresses"]) {
                        Ok(a) => a,
                        Err((status, body)) => {
                            write_json(&mut stream, status, &body, &[]).await;
                            return;
                        }
                    };
                    let sender = state.pending.lock().unwrap().remove(nonce);
                    match sender {
                        Some(sender) => {
                            let _ = sender.send(addresses);
                            write_http_response(&mut stream, 204, "text/plain", b"", &[]).await;
                        }
                        None => {
                            let (status, body) = realm_error(
                                404,
                                "attempt_not_found",
                                "no pending attempt for nonce",
                            );
                            write_json(&mut stream, status, &body, &[]).await;
                        }
                    }
                    return;
                }
            }
            if ["", "events", "heartbeat", "connect"].contains(&action.as_str())
                || action.starts_with("connects/")
            {
                let (status, body) = realm_error(405, "bad_request", "method not allowed");
                write_json(&mut stream, status, &body, &[]).await;
            } else {
                let (status, body) = realm_error(404, "not_found", "unknown path");
                write_json(&mut stream, status, &body, &[]).await;
            }
        }
    }
}

// SSE receivers are single-subscriber; parked here between
// register and the events subscription.
type RealmEventRx = tokio::sync::mpsc::Receiver<(String, serde_json::Value)>;
static REALM_EVENT_RX: std::sync::OnceLock<Mutex<HashMap<String, RealmEventRx>>> =
    std::sync::OnceLock::new();

fn realm_event_rx_map() -> &'static Mutex<HashMap<String, RealmEventRx>> {
    REALM_EVENT_RX.get_or_init(|| Mutex::new(HashMap::new()))
}

fn realm_store_event_rx(session_id: &str, rx: RealmEventRx) {
    realm_event_rx_map()
        .lock()
        .unwrap()
        .insert(session_id.to_string(), rx);
}

fn realm_take_event_rx(session_id: &str) -> Option<RealmEventRx> {
    realm_event_rx_map().lock().unwrap().remove(session_id)
}

async fn start_hysteria_realm(
    engine: &Arc<Engine>,
    service: &option::Service,
) -> Result<(), CoreError> {
    let state = Arc::new(RealmState {
        token_map: service
            .realm_users
            .iter()
            .map(|(name, token, max)| (token.clone(), (name.clone(), *max)))
            .collect(),
        sessions: Mutex::new(HashMap::new()),
        realms: Mutex::new(HashMap::new()),
        user_counts: Mutex::new(HashMap::new()),
        pending: Mutex::new(HashMap::new()),
    });
    serve_tcp_http(
        engine,
        service,
        &["h2", "http/1.1"],
        move |engine, stream, _| {
            let state = state.clone();
            async move {
                handle_realm(engine, stream, state).await;
            }
        },
    )
    .await?;
    Ok(())
}

// ---- derp (`service/derp`, tailscale `derp`/`derpserver`) ----

/// derp.Magic "DERP🔑".
pub(crate) const DERP_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
pub(crate) const DERP_PROTOCOL_VERSION: u64 = 2;

#[allow(dead_code)]
pub(crate) mod derp_frame {
    pub const SERVER_KEY: u8 = 0x01;
    pub const CLIENT_INFO: u8 = 0x02;
    pub const SERVER_INFO: u8 = 0x03;
    pub const SEND_PACKET: u8 = 0x04;
    pub const RECV_PACKET: u8 = 0x05;
    pub const KEEP_ALIVE: u8 = 0x06;
    pub const NOTE_PREFERRED: u8 = 0x07;
    pub const PEER_GONE: u8 = 0x08;
    pub const PEER_PRESENT: u8 = 0x09;
    pub const FORWARD_PACKET: u8 = 0x0a;
    pub const WATCH_CONNS: u8 = 0x10;
    pub const CLOSE_PEER: u8 = 0x11;
    pub const PING: u8 = 0x12;
    pub const PONG: u8 = 0x13;
    pub const HEALTH: u8 = 0x14;
    pub const RESTARTING: u8 = 0x15;
}

/// derp frame: 1-byte type + 4-byte BE length (header excluded).
pub(crate) fn derp_encode_frame(frame_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(frame_type);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

struct DerpClient {
    public_key: [u8; 32],
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    preferred: AtomicBool,
}

struct DerpState {
    private_key: [u8; 32],
    public_key: [u8; 32],
    clients: Mutex<HashMap<[u8; 32], Arc<DerpClient>>>,
    watchers: Mutex<Vec<tokio::sync::mpsc::Sender<Vec<u8>>>>,
    verify_keys: Vec<[u8; 32]>,
    verify_urls: Vec<(String, crate::http_client::HttpTransport)>,
    /// Remote peer key -> (mesh connection id, frame sender)
    /// (derpserver AddPacketForwarder).
    #[allow(clippy::type_complexity)]
    forwarders: Mutex<HashMap<[u8; 32], (u64, tokio::sync::mpsc::Sender<Vec<u8>>)>>,
    mesh_key: Option<String>,
    home: Option<String>,
}

impl DerpState {
    fn broadcast_peer_present(&self, client: &DerpClient) {
        let mut payload = client.public_key.to_vec();
        // flags byte after optional IP/port: derpserver sends
        // key only for regular peers in this subset.
        let frame = derp_encode_frame(derp_frame::PEER_PRESENT, &payload);
        payload.clear();
        self.watchers
            .lock()
            .unwrap()
            .retain(|tx| tx.try_send(frame.clone()).is_ok());
    }
    fn broadcast_peer_gone(&self, public_key: &[u8; 32], reason: u8) {
        let mut payload = public_key.to_vec();
        payload.push(reason);
        let frame = derp_encode_frame(derp_frame::PEER_GONE, &payload);
        self.watchers
            .lock()
            .unwrap()
            .retain(|tx| tx.try_send(frame.clone()).is_ok());
    }
}

/// naclbox seal/open (XSalsa20-Poly1305 over Curve25519),
/// matching Go `golang.org/x/crypto/nacl/box`.
pub(crate) fn nacl_box_seal(
    peer_public: &[u8; 32],
    private: &[u8; 32],
    nonce: &[u8; 24],
    message: &[u8],
) -> Option<Vec<u8>> {
    use crypto_box::aead::{Aead, Payload};
    let salsa = crypto_box::SalsaBox::new(
        &crypto_box::PublicKey::from(*peer_public),
        &crypto_box::SecretKey::from(*private),
    );
    salsa
        .encrypt(
            crypto_box::Nonce::from_slice(nonce),
            Payload {
                msg: message,
                aad: &[],
            },
        )
        .ok()
}

pub(crate) fn nacl_box_open(
    peer_public: &[u8; 32],
    private: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    use crypto_box::aead::{Aead, Payload};
    let salsa = crypto_box::SalsaBox::new(
        &crypto_box::PublicKey::from(*peer_public),
        &crypto_box::SecretKey::from(*private),
    );
    salsa
        .decrypt(
            crypto_box::Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &[],
            },
        )
        .ok()
}

fn derp_public_from_private(private: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*private);
    x25519_dalek::PublicKey::from(&secret).to_bytes()
}

/// service/derp/service.go config_path key file:
/// JSON {"PrivateKey":"privkey:<hex>"}.
fn derp_load_or_generate_key(path: &str) -> Result<[u8; 32], CoreError> {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let value: serde_json::Value = serde_json::from_str(&content)
                .map_err(|e| msg(format!("derp config_path: {e}")))?;
            let text = value["PrivateKey"]
                .as_str()
                .ok_or_else(|| msg("derp config_path: missing PrivateKey"))?;
            let hex = text
                .strip_prefix("privkey:")
                .ok_or_else(|| msg("derp config_path: invalid PrivateKey"))?;
            let bytes = hex_decode(hex)
                .filter(|b| b.len() == 32)
                .ok_or_else(|| msg("derp config_path: invalid PrivateKey"))?;
            Ok(bytes.try_into().unwrap())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let private = random_bytes::<32>();
            if let Some(parent) = std::path::Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| msg(format!("derp config_path: {e}")))?;
                }
            }
            let content = serde_json::json!({
                "PrivateKey": format!("privkey:{}", hex_encode(&private)),
            });
            std::fs::write(path, serde_json::to_string(&content).unwrap())
                .map_err(|e| msg(format!("derp config_path: {e}")))?;
            Ok(private)
        }
        Err(e) => Err(msg(format!("derp config_path: {e}"))),
    }
}

async fn derp_read_frame(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    buffered: &mut Vec<u8>,
) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    let mut filled = 0;
    if !buffered.is_empty() {
        let take = buffered.len().min(5);
        header[..take].copy_from_slice(&buffered[..take]);
        buffered.drain(..take);
        filled = take;
    }
    if filled < 5 {
        stream.read_exact(&mut header[filled..]).await.ok()?;
    }
    let len = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
    if len > 1024 * 1024 {
        return None;
    }
    let mut payload = vec![0u8; len];
    let mut done = 0;
    if !buffered.is_empty() {
        let take = buffered.len().min(len);
        payload[..take].copy_from_slice(&buffered[..take]);
        buffered.drain(..take);
        done = take;
    }
    if done < len {
        stream.read_exact(&mut payload[done..]).await.ok()?;
    }
    Some((header[0], payload))
}

async fn derp_serve_client(
    engine: Arc<Engine>,
    mut stream: BoxStream,
    state: Arc<DerpState>,
    mut buffered: Vec<u8>,
    source: SocketAddr,
) {
    // FrameServerKey: magic + server public key.
    let mut payload = DERP_MAGIC.to_vec();
    payload.extend_from_slice(&state.public_key);
    if stream
        .write_all(&derp_encode_frame(derp_frame::SERVER_KEY, &payload))
        .await
        .is_err()
    {
        return;
    }
    let _ = stream.flush().await;
    // FrameClientInfo: client public key + nonce + naclbox(JSON).
    let Some((frame_type, payload)) = derp_read_frame(&mut stream, &mut buffered).await else {
        return;
    };
    if frame_type != derp_frame::CLIENT_INFO || payload.len() < 32 + 24 + 16 {
        return;
    }
    let client_public: [u8; 32] = payload[..32].try_into().unwrap();
    let nonce: [u8; 24] = payload[32..56].try_into().unwrap();
    let Some(info_raw) = nacl_box_open(&client_public, &state.private_key, &nonce, &payload[56..])
    else {
        return;
    };
    let info: serde_json::Value = serde_json::from_slice(&info_raw).unwrap_or_default();
    let mesh = match (&state.mesh_key, info["meshKey"].as_str()) {
        (Some(expected), Some(given)) => given == expected,
        _ => false,
    };
    if !mesh && !state.verify_keys.is_empty() && !state.verify_keys.contains(&client_public) {
        engine.log(LogLevel::Warn, "derp: client key not in verify_client_key");
        return;
    }
    // Admission controller (derpserver verifyClient): POST
    // {NodePublic, Source} to each verify_client_url, 5s
    // timeout, expect 200 {Allow:true}. Mesh peers skip.
    if !mesh {
        for (url, client) in &state.verify_urls {
            let body = serde_json::json!({
                "NodePublic": format!("nodekey:{}", hex_encode(&client_public)),
                "Source": source.ip().to_string(),
            });
            let response = tokio::time::timeout(
                Duration::from_secs(5),
                engine.http_post_json(url, client, body.to_string().as_bytes()),
            )
            .await;
            let allowed = match response {
                Ok(Ok(response)) if response.status == 200 => {
                    serde_json::from_slice::<serde_json::Value>(
                        &response.body[..response.body.len().min(4096)],
                    )
                    .map(|v| v["Allow"].as_bool().unwrap_or(false))
                    .unwrap_or(false)
                }
                Ok(Ok(response)) => {
                    engine.log(
                        LogLevel::Warn,
                        format!("derp: admission controller: {}", response.status),
                    );
                    false
                }
                Ok(Err(e)) => {
                    engine.log(
                        LogLevel::Warn,
                        format!("derp: admission controller unreachable: {e}"),
                    );
                    false
                }
                Err(_) => {
                    engine.log(
                        LogLevel::Warn,
                        "derp: admission controller timeout".to_string(),
                    );
                    false
                }
            };
            if !allowed {
                return;
            }
        }
    }
    // FrameServerInfo: nonce + naclbox(JSON ServerInfo).
    let server_info = serde_json::json!({ "version": DERP_PROTOCOL_VERSION });
    let nonce = random_bytes::<24>();
    let Some(sealed) = nacl_box_seal(
        &client_public,
        &state.private_key,
        &nonce,
        server_info.to_string().as_bytes(),
    ) else {
        return;
    };
    let mut payload = nonce.to_vec();
    payload.extend_from_slice(&sealed);
    if stream
        .write_all(&derp_encode_frame(derp_frame::SERVER_INFO, &payload))
        .await
        .is_err()
    {
        return;
    }
    let _ = stream.flush().await;

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let client = Arc::new(DerpClient {
        public_key: client_public,
        tx: tx.clone(),
        preferred: AtomicBool::new(false),
    });
    state
        .clients
        .lock()
        .unwrap()
        .insert(client_public, client.clone());
    state.broadcast_peer_present(&client);

    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if write_half.write_all(&frame).await.is_err() {
                break;
            }
            let _ = write_half.flush().await;
        }
    });
    // KeepAlive every 60s (derp.KeepAlive).
    let keepalive = {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.tick().await;
            loop {
                tick.tick().await;
                if tx
                    .send(derp_encode_frame(derp_frame::KEEP_ALIVE, &[]))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        })
    };

    loop {
        let Some((frame_type, payload)) = derp_read_frame(&mut read_half, &mut buffered).await
        else {
            break;
        };
        match frame_type {
            derp_frame::SEND_PACKET => {
                if payload.len() < 32 {
                    continue;
                }
                let dest: [u8; 32] = payload[..32].try_into().unwrap();
                let peer = state.clients.lock().unwrap().get(&dest).cloned();
                match peer {
                    Some(peer) => {
                        // FrameRecvPacket v2: src key + packet.
                        let mut out = client_public.to_vec();
                        out.extend_from_slice(&payload[32..]);
                        let _ = peer
                            .tx
                            .try_send(derp_encode_frame(derp_frame::RECV_PACKET, &out));
                    }
                    None => {
                        // Mesh forwarder (derpserver
                        // AddPacketForwarder): ForwardPacket
                        // src+dst+packet to the mesh peer.
                        let forwarder = state
                            .forwarders
                            .lock()
                            .unwrap()
                            .get(&dest)
                            .map(|(_, tx)| tx.clone());
                        match forwarder {
                            Some(forwarder) => {
                                let mut out = client_public.to_vec();
                                out.extend_from_slice(&dest);
                                out.extend_from_slice(&payload[32..]);
                                let _ = forwarder
                                    .try_send(derp_encode_frame(derp_frame::FORWARD_PACKET, &out));
                            }
                            None => {
                                let mut out = dest.to_vec();
                                out.push(0x01); // peerGoneReasonNotHere
                                let _ = tx.try_send(derp_encode_frame(derp_frame::PEER_GONE, &out));
                            }
                        }
                    }
                }
            }
            derp_frame::FORWARD_PACKET => {
                // Mesh only: src + dst + packet -> RecvPacket.
                if !mesh || payload.len() < 64 {
                    continue;
                }
                let dest: [u8; 32] = payload[32..64].try_into().unwrap();
                if let Some(peer) = state.clients.lock().unwrap().get(&dest).cloned() {
                    let mut out = payload[..32].to_vec();
                    out.extend_from_slice(&payload[64..]);
                    let _ = peer
                        .tx
                        .try_send(derp_encode_frame(derp_frame::RECV_PACKET, &out));
                }
            }
            derp_frame::PING => {
                let _ = tx.try_send(derp_encode_frame(derp_frame::PONG, &payload));
            }
            derp_frame::NOTE_PREFERRED => {
                if let Some(flag) = payload.first() {
                    client.preferred.store(*flag != 0, Ordering::Relaxed);
                }
            }
            derp_frame::WATCH_CONNS => {
                if mesh {
                    state.watchers.lock().unwrap().push(tx.clone());
                    for peer in state.clients.lock().unwrap().values() {
                        let frame = derp_encode_frame(derp_frame::PEER_PRESENT, &peer.public_key);
                        let _ = tx.try_send(frame);
                    }
                }
            }
            derp_frame::CLOSE_PEER if mesh && payload.len() >= 32 => {
                let dest: [u8; 32] = payload[..32].try_into().unwrap();
                if let Some(peer) = state.clients.lock().unwrap().remove(&dest) {
                    drop(peer);
                    state.broadcast_peer_gone(&dest, 0x00);
                }
            }
            _ => {}
        }
    }
    keepalive.abort();
    writer.abort();
    let removed = state.clients.lock().unwrap().remove(&client_public);
    if removed.is_some() {
        state.broadcast_peer_gone(&client_public, 0x00);
    }
}

async fn handle_derp_http(
    engine: Arc<Engine>,
    mut stream: BoxStream,
    state: Arc<DerpState>,
    source: SocketAddr,
) {
    let Some((request, rest)) = read_http_request(&mut stream, 64 * 1024).await else {
        return;
    };
    match request.path.as_str() {
        "/derp/probe" | "/derp/latency-check" => {
            write_http_response(&mut stream, 200, "text/plain", b"", &[]).await;
        }
        "/robots.txt" => {
            write_http_response(
                &mut stream,
                200,
                "text/plain",
                b"User-agent: *\nDisallow: /\n",
                &[],
            )
            .await;
        }
        "/generate_204" => {
            write_http_response(&mut stream, 204, "text/plain", b"", &[]).await;
        }
        "/bootstrap-dns" => {
            // service/derp/service.go bootstrapDNSHandler.
            let Some(domain) = request.query.get("q") else {
                write_json(&mut stream, 200, &serde_json::json!({}), &[]).await;
                return;
            };
            let domain = domain.clone();
            let mut addrs: Vec<String> = Vec::new();
            for qtype in [1u16, 28] {
                let query = crate::dns::Message::query(0, &domain, qtype);
                if let Ok(response) = engine.dns_exchange(&query, "derp").await {
                    for record in &response.answers {
                        if let Some(ip) = record.ip() {
                            addrs.push(ip.to_string());
                        }
                    }
                }
            }
            write_json(&mut stream, 200, &serde_json::json!({ domain: addrs }), &[]).await;
        }
        "/" => match state.home.as_deref() {
            None | Some("") => {
                write_http_response(
                    &mut stream,
                    200,
                    "text/html",
                    b"<html><body><h1>DERP</h1><p>This is a DERP relay server.</p></body></html>",
                    &[],
                )
                .await;
            }
            Some("blank") => {
                write_http_response(&mut stream, 200, "text/html", b"", &[]).await;
            }
            Some(url) if url.starts_with("http://") || url.starts_with("https://") => {
                write_http_response(
                    &mut stream,
                    302,
                    "text/plain",
                    b"",
                    &[("Location".into(), url.to_string())],
                )
                .await;
            }
            Some(other) => {
                write_http_response(
                    &mut stream,
                    500,
                    "text/plain",
                    format!("invalid home value: {other}\n").as_bytes(),
                    &[],
                )
                .await;
            }
        },
        "/derp" => {
            let upgrade = request
                .header("upgrade")
                .unwrap_or_default()
                .to_ascii_lowercase();
            if upgrade == "websocket" {
                // Deviation: websocket DERP framing is not
                // ported; plain DERP upgrade is.
                write_http_response(
                    &mut stream,
                    426,
                    "text/plain",
                    b"DERP requires connection upgrade\n",
                    &[],
                )
                .await;
                return;
            }
            if upgrade != "derp" {
                write_http_response(
                    &mut stream,
                    426,
                    "text/plain",
                    b"DERP requires connection upgrade\n",
                    &[],
                )
                .await;
                return;
            }
            let fast_start = request.header("derp-fast-start") == Some("1");
            if !fast_start {
                // derpserver/handler.go 101 response.
                let head = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nDerp-Version: {DERP_PROTOCOL_VERSION}\r\nDerp-Public-Key: {}\r\n\r\n",
                    hex_encode(&state.public_key)
                );
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            derp_serve_client(engine, stream, state, rest, source).await;
        }
        _ => {
            write_http_response(&mut stream, 404, "text/plain", b"404 page not found\n", &[]).await;
        }
    }
}

/// STUN binding responder (tailscale `net/stun`): request
/// 0x0001, response 0x0101 with XOR-MAPPED-ADDRESS.
pub(crate) fn stun_binding_response(packet: &[u8], source: SocketAddr) -> Option<Vec<u8>> {
    if packet.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes(packet[0..2].try_into().unwrap());
    if msg_type != 0x0001 {
        return None;
    }
    // Magic cookie 0x2112A442 (RFC 5389).
    if packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let transaction = &packet[8..20];
    let mut attr = Vec::new();
    match source {
        SocketAddr::V4(addr) => {
            attr.extend_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0);
            attr.push(0x01);
            let port = addr.port() ^ 0x2112;
            attr.extend_from_slice(&port.to_be_bytes());
            let ip = u32::from(*addr.ip()) ^ 0x2112_a442;
            attr.extend_from_slice(&ip.to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            attr.extend_from_slice(&0x0020u16.to_be_bytes());
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0);
            attr.push(0x02);
            let port = addr.port() ^ 0x2112;
            attr.extend_from_slice(&port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
            mask[4..].copy_from_slice(&transaction[..12]);
            for (i, byte) in addr.ip().octets().iter().enumerate() {
                attr.push(byte ^ mask[i]);
            }
        }
    }
    let mut out = Vec::with_capacity(20 + attr.len());
    out.extend_from_slice(&0x0101u16.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    out.extend_from_slice(transaction);
    out.extend_from_slice(&attr);
    Some(out)
}

/// Mesh dial-out client (derphttp.Client with MeshKey +
/// WatchConnectionChanges): connect, WatchConns, register a
/// packet forwarder per remote peer, reconnect with backoff
/// (RunWatchConnectionLoop).
async fn derp_mesh_loop(engine: Arc<Engine>, state: Arc<DerpState>, mesh: option::DerpMeshWith) {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let mut backoff = Duration::from_secs(1);
    loop {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        match derp_mesh_session(&engine, &state, &mesh, id).await {
            Ok(()) => backoff = Duration::from_secs(1),
            Err(e) => {
                engine.log(LogLevel::Warn, format!("derp mesh({}): {e}", mesh.server));
            }
        }
        state
            .forwarders
            .lock()
            .unwrap()
            .retain(|_, (owner, _)| *owner != id);
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn derp_mesh_session(
    engine: &Arc<Engine>,
    state: &Arc<DerpState>,
    mesh: &option::DerpMeshWith,
    id: u64,
) -> Result<(), CoreError> {
    use adapter::DialContext;
    let hostname = if mesh.host.is_empty() {
        mesh.server.clone()
    } else {
        mesh.host.clone()
    };
    let tls_enabled = mesh.tls.as_ref().is_some_and(|t| t.enabled);
    let port = if mesh.server_port != 0 {
        mesh.server_port
    } else if tls_enabled {
        443
    } else {
        80
    };
    let ctx: Arc<dyn DialContext> = engine.clone();
    let target = common::Target {
        host: mesh.server.clone(),
        port,
        network: "tcp".into(),
        inbound: String::new(),
        meta: Default::default(),
    };
    let mut stream: BoxStream = if let Some(detour) = &mesh.detour {
        ctx.dial_detour(Some(detour), &target).await?
    } else {
        let resolver = mesh.domain_resolver.as_ref();
        let ips = ctx
            .resolve_domain(
                &mesh.server,
                resolver.and_then(|r| r.server_tag()),
                resolver.and_then(|r| r.strategy.as_deref()),
                "",
                true,
            )
            .await?;
        let mut last_err = msg("derp mesh host did not resolve");
        let mut connected = None;
        for ip in ips {
            match common::with_dialer_options(
                mesh.dialer.clone(),
                common::connect_tcp(SocketAddr::new(ip, port)),
            )
            .await
            {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = e.into(),
            }
        }
        Box::pin(connected.ok_or(last_err)?)
    };
    if tls_enabled {
        let tls = mesh.tls.clone().unwrap_or_default();
        stream = transport::tls::tls_wrap(stream, &tls, &hostname).await?;
    }
    let host_header = if (tls_enabled && port == 443) || (!tls_enabled && port == 80) {
        hostname.clone()
    } else if hostname.contains(':') && !hostname.starts_with('[') {
        format!("[{hostname}]:{port}")
    } else {
        format!("{hostname}:{port}")
    };
    stream
        .write_all(
            format!(
                "GET /derp HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    // Read 101 head; leftover bytes feed the frame reader.
    let mut head = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("derp mesh: unexpected EOF in upgrade"));
        }
        head.extend_from_slice(&chunk[..n]);
        if head.len() > 64 * 1024 {
            return Err(msg("derp mesh: upgrade head too large"));
        }
    };
    if !head.starts_with(b"HTTP/1.1 101") && !head.starts_with(b"HTTP/1.0 101") {
        return Err(msg(format!(
            "derp mesh: upgrade rejected: {}",
            String::from_utf8_lossy(&head[..head.len().min(120)])
        )));
    }
    let mut buffered = head[head_end..].to_vec();
    // FrameServerKey.
    let (frame_type, payload) = derp_read_frame(&mut stream, &mut buffered)
        .await
        .ok_or_else(|| msg("derp mesh: no server key"))?;
    if frame_type != derp_frame::SERVER_KEY || payload.len() < 40 {
        return Err(msg("derp mesh: bad server key frame"));
    }
    let server_public: [u8; 32] = payload[8..40].try_into().unwrap();
    // FrameClientInfo with meshKey (derp.ClientInfo).
    let info = serde_json::json!({
        "version": DERP_PROTOCOL_VERSION,
        "meshKey": state.mesh_key.clone().unwrap_or_default(),
    });
    let nonce = random_bytes::<24>();
    let sealed = nacl_box_seal(
        &server_public,
        &state.private_key,
        &nonce,
        info.to_string().as_bytes(),
    )
    .ok_or_else(|| msg("derp mesh: seal client info"))?;
    let mut payload = state.public_key.to_vec();
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&sealed);
    stream
        .write_all(&derp_encode_frame(derp_frame::CLIENT_INFO, &payload))
        .await?;
    // FrameServerInfo.
    let (frame_type, _) = derp_read_frame(&mut stream, &mut buffered)
        .await
        .ok_or_else(|| msg("derp mesh: no server info"))?;
    if frame_type != derp_frame::SERVER_INFO {
        return Err(msg("derp mesh: bad server info frame"));
    }
    stream
        .write_all(&derp_encode_frame(derp_frame::WATCH_CONNS, &[]))
        .await?;
    stream.flush().await?;
    engine.log(
        LogLevel::Info,
        format!("derp mesh({}) connected", mesh.server),
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if write_half.write_all(&frame).await.is_err() {
                break;
            }
            let _ = write_half.flush().await;
        }
    });
    let result = async {
        loop {
            let Some((frame_type, payload)) = derp_read_frame(&mut read_half, &mut buffered).await
            else {
                return Err(msg("derp mesh: connection closed"));
            };
            match frame_type {
                derp_frame::PEER_PRESENT if payload.len() >= 32 => {
                    let key: [u8; 32] = payload[..32].try_into().unwrap();
                    if key != state.public_key {
                        state
                            .forwarders
                            .lock()
                            .unwrap()
                            .insert(key, (id, tx.clone()));
                    }
                }
                derp_frame::PEER_GONE if payload.len() >= 32 => {
                    let key: [u8; 32] = payload[..32].try_into().unwrap();
                    let mut forwarders = state.forwarders.lock().unwrap();
                    if forwarders.get(&key).is_some_and(|(owner, _)| *owner == id) {
                        forwarders.remove(&key);
                    }
                }
                derp_frame::PING => {
                    let _ = tx.try_send(derp_encode_frame(derp_frame::PONG, &payload));
                }
                _ => {}
            }
        }
    }
    .await;
    writer.abort();
    result
}

async fn start_derp(engine: &Arc<Engine>, service: &option::Service) -> Result<(), CoreError> {
    // service/derp/service.go NewService validation.
    if !service.tls.as_ref().is_some_and(|tls| tls.enabled) {
        return Err(msg("TLS is required for DERP server"));
    }
    let Some(config_path) = &service.config_path else {
        return Err(msg("missing config_path"));
    };
    let private_key = derp_load_or_generate_key(config_path)?;
    let public_key = derp_public_from_private(&private_key);
    let mut mesh_key = service.mesh_psk.clone();
    if let Some(path) = &service.mesh_psk_file {
        let content =
            std::fs::read_to_string(path).map_err(|_| msg("invalid mesh_psk_path file"))?;
        mesh_key = Some(content.trim().to_string());
    }
    if let Some(key) = &mesh_key {
        // checkMeshKey ^[0-9a-f]{64}$
        if key.len() != 64
            || !key
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(msg("key must contain exactly 64 hex digits"));
        }
    }
    if !service.mesh_with.is_empty() && mesh_key.is_none() {
        return Err(msg("missing mesh psk"));
    }
    let mut verify_keys = Vec::new();
    for key in &service.verify_client_key {
        let hex = key.strip_prefix("nodekey:").unwrap_or(key);
        let bytes = hex_decode(hex)
            .filter(|b| b.len() == 32)
            .ok_or_else(|| msg(format!("invalid verify_client_key: {key}")))?;
        verify_keys.push(bytes.try_into().unwrap());
    }
    let mut verify_urls = Vec::new();
    for (index, verify) in service.verify_client_url.iter().enumerate() {
        let client = engine
            .resolve_http_client_direct(&verify.http_client)
            .map_err(|e| msg(format!("verify_client_url[{index}]: {e}")))?;
        verify_urls.push((verify.url.clone(), client));
    }
    let state = Arc::new(DerpState {
        private_key,
        public_key,
        clients: Mutex::new(HashMap::new()),
        watchers: Mutex::new(Vec::new()),
        verify_keys,
        verify_urls,
        forwarders: Mutex::new(HashMap::new()),
        mesh_key,
        home: service.home.clone(),
    });
    if service.stun_enabled {
        let listen = service.stun_listen.clone().unwrap_or_default();
        let (host, port) = listen.udp_bind();
        let socket = common::bind_udp_listener_host(&host, port)
            .await
            .map_err(|e| msg(format!("derp stun listen error: {e}")))?;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, source)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                if let Some(response) = stun_binding_response(&buf[..n], source) {
                    let _ = socket.send_to(&response, source).await;
                }
            }
        });
    }
    let mesh_state = state.clone();
    serve_tcp_http(
        engine,
        service,
        &["h2", "http/1.1"],
        move |engine, stream, source| {
            let state = state.clone();
            async move {
                handle_derp_http(engine, stream, state, source).await;
            }
        },
    )
    .await?;
    // Mesh dial-out (service/derp/service.go startMeshWithHost,
    // PostStart): one reconnecting mesh client per mesh_with.
    for mesh in &service.mesh_with {
        tokio::spawn(derp_mesh_loop(
            engine.clone(),
            mesh_state.clone(),
            mesh.clone(),
        ));
    }
    Ok(())
}

// ---- api (`service/api`, `daemon/started_service.proto`) ----

/// Minimal protobuf wire helpers (hand-rolled; the daemon
/// StartedService message shapes are small and stable).
pub(crate) mod proto_wire {
    pub fn varint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }
    pub fn tag(out: &mut Vec<u8>, field: u32, wire: u32) {
        varint(out, ((field as u64) << 3) | wire as u64);
    }
    pub fn bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
        message(out, field, value);
    }

    pub fn string(out: &mut Vec<u8>, field: u32, value: &str) {
        if value.is_empty() {
            return;
        }
        tag(out, field, 2);
        varint(out, value.len() as u64);
        out.extend_from_slice(value.as_bytes());
    }

    pub fn uint32(out: &mut Vec<u8>, field: u32, value: u32) {
        uint64(out, field, u64::from(value));
    }

    pub fn uint64(out: &mut Vec<u8>, field: u32, value: u64) {
        if value == 0 {
            return;
        }
        tag(out, field, 0);
        varint(out, value);
    }
    pub fn int32(out: &mut Vec<u8>, field: u32, value: i32) {
        if value == 0 {
            return;
        }
        tag(out, field, 0);
        varint(out, value as i64 as u64);
    }
    pub fn int64(out: &mut Vec<u8>, field: u32, value: i64) {
        if value == 0 {
            return;
        }
        tag(out, field, 0);
        varint(out, value as u64);
    }
    pub fn boolean(out: &mut Vec<u8>, field: u32, value: bool) {
        if !value {
            return;
        }
        tag(out, field, 0);
        varint(out, 1);
    }
    /// Embedded message / bytes field; empty payloads are still
    /// emitted (proto3 message presence), unlike scalar zero.
    pub fn message(out: &mut Vec<u8>, field: u32, payload: &[u8]) {
        tag(out, field, 2);
        varint(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    pub struct Reader<'a> {
        buf: &'a [u8],
        pos: usize,
    }
    impl<'a> Reader<'a> {
        pub fn new(buf: &'a [u8]) -> Self {
            Self { buf, pos: 0 }
        }
        pub fn varint(&mut self) -> Option<u64> {
            let mut value: u64 = 0;
            let mut shift = 0;
            loop {
                let byte = *self.buf.get(self.pos)?;
                self.pos += 1;
                value |= ((byte & 0x7f) as u64) << shift;
                if byte & 0x80 == 0 {
                    return Some(value);
                }
                shift += 7;
                if shift > 63 {
                    return None;
                }
            }
        }
        /// Next (field, wire, raw value bytes or varint).
        pub fn next_field(&mut self) -> Option<(u32, u32, FieldValue<'a>)> {
            if self.pos >= self.buf.len() {
                return None;
            }
            let key = self.varint()?;
            let field = (key >> 3) as u32;
            let wire = (key & 7) as u32;
            let value = match wire {
                0 => FieldValue::Varint(self.varint()?),
                2 => {
                    let len = self.varint()? as usize;
                    let slice = self.buf.get(self.pos..self.pos + len)?;
                    self.pos += len;
                    FieldValue::Bytes(slice)
                }
                5 => {
                    let slice = self.buf.get(self.pos..self.pos + 4)?;
                    self.pos += 4;
                    FieldValue::Bytes(slice)
                }
                1 => {
                    let slice = self.buf.get(self.pos..self.pos + 8)?;
                    self.pos += 8;
                    FieldValue::Bytes(slice)
                }
                _ => return None,
            };
            Some((field, wire, value))
        }
        pub fn string_field(&mut self, wanted: u32) -> Option<String> {
            while let Some((field, _, value)) = self.next_field() {
                if field == wanted {
                    if let FieldValue::Bytes(bytes) = value {
                        return Some(String::from_utf8_lossy(bytes).into_owned());
                    }
                }
            }
            None
        }
        pub fn varint_field(&mut self, wanted: u32) -> Option<u64> {
            while let Some((field, _, value)) = self.next_field() {
                if field == wanted {
                    if let FieldValue::Varint(v) = value {
                        return Some(v);
                    }
                }
            }
            None
        }
    }
    #[allow(dead_code)]
    pub enum FieldValue<'a> {
        Varint(u64),
        Bytes(&'a [u8]),
    }
}

fn grpc_web_frame(payload: &[u8], trailer: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(if trailer { 0x80 } else { 0x00 });
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn grpc_web_unframe(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 5 {
        return None;
    }
    let len = u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
    body.get(5..5 + len).map(<[u8]>::to_vec)
}

const GRPC_OK: i32 = 0;
const GRPC_UNIMPLEMENTED: i32 = 12;
const GRPC_UNAUTHENTICATED: i32 = 16;
const GRPC_INVALID_ARGUMENT: i32 = 3;

/// Endpoint runtime status for the api Subscribe*Status
/// streams (adapter/openconnect.go, openvpn.go, ikev2.go
/// status shapes). The engine records connecting/connected/
/// error transitions in endpoint_node; auth-pending never
/// occurs because auth is config-credential driven here (no
/// interactive challenge), and negotiated DNS is not retained
/// by the endpoint stack, so tunnelInfo.dns is empty.
#[derive(Debug, Clone, Default)]
pub struct EndpointStatusRecord {
    pub state: String,
    pub error: String,
    pub last_error: String,
    pub connected_since: u64,
    /// Address prefixes in netip.Prefix.String form.
    pub addresses: Vec<String>,
    pub mtu: u32,
}

const GRPC_FAILED_PRECONDITION: i32 = 9;

/// daemon resolveEndpoint: NotFound / InvalidArgument with
/// the official messages.
fn api_resolve_endpoint(
    engine: &Engine,
    tag: &str,
    endpoint_type: &str,
    endpoint_name: &str,
) -> Result<(), (i32, String)> {
    match engine.options.endpoints.iter().find(|e| e.tag == tag) {
        None => Err((GRPC_NOT_FOUND_EARLY, format!("endpoint not found: {tag}"))),
        Some(endpoint) if endpoint.type_name() != endpoint_type => Err((
            GRPC_INVALID_ARGUMENT,
            format!("endpoint is not {endpoint_name}: {tag}"),
        )),
        Some(_) => Ok(()),
    }
}

/// daemon resolveTailscaleProvider (empty tag = first
/// tailscale endpoint, else "no Tailscale endpoint found").
fn api_resolve_tailscale_provider(engine: &Engine, tag: &str) -> Result<(), (i32, String)> {
    if !tag.is_empty() {
        return api_resolve_endpoint(engine, tag, "tailscale", "Tailscale");
    }
    if engine
        .options
        .endpoints
        .iter()
        .any(|e| e.type_name() == "tailscale")
    {
        Ok(())
    } else {
        Err((GRPC_NOT_FOUND_EARLY, "no Tailscale endpoint found".into()))
    }
}

const GRPC_NOT_FOUND_EARLY: i32 = 5;

fn api_request_endpoint_tag(request: &[u8]) -> String {
    proto_wire::Reader::new(request)
        .string_field(1)
        .unwrap_or_default()
}

async fn api_dispatch(
    engine: &Arc<Engine>,
    method: &str,
    request: &[u8],
) -> (i32, String, Vec<u8>) {
    use proto_wire as pw;
    match method {
        // daemon.StartedService/GetVersion -> Version{version=1, apiVersion=2}
        "GetVersion" => {
            let mut out = Vec::new();
            pw::string(&mut out, 1, env!("CARGO_PKG_VERSION"));
            pw::int32(&mut out, 2, 2);
            (GRPC_OK, String::new(), out)
        }
        "GetDefaultLogLevel" => {
            // LogLevel enum: PANIC0 FATAL1 ERROR2 WARN3 INFO4 DEBUG5 TRACE6
            let level = match engine.logger().level() {
                LogLevel::Panic => 0,
                LogLevel::Fatal => 1,
                LogLevel::Error => 2,
                LogLevel::Warn => 3,
                LogLevel::Info => 4,
                LogLevel::Debug => 5,
                LogLevel::Trace => 6,
            };
            let mut out = Vec::new();
            pw::int32(&mut out, 1, level);
            (GRPC_OK, String::new(), out)
        }
        "ClearLogs" => {
            engine.logger().clear();
            (GRPC_OK, String::new(), Vec::new())
        }
        "GetClashModeStatus" => {
            let mut out = Vec::new();
            for mode in engine.clash_mode_list() {
                pw::string(&mut out, 1, &mode);
            }
            pw::string(&mut out, 2, &engine.clash_mode());
            (GRPC_OK, String::new(), out)
        }
        "SetClashMode" => {
            // ClashMode{mode=3}
            let mut reader = pw::Reader::new(request);
            if let Some(mode) = reader.string_field(3) {
                engine.set_clash_mode(&mode);
            }
            (GRPC_OK, String::new(), Vec::new())
        }
        "SelectOutbound" => {
            // SelectOutboundRequest{groupTag=1, outboundTag=2}
            let mut group = String::new();
            let mut member = String::new();
            let mut reader = pw::Reader::new(request);
            while let Some((field, _, value)) = reader.next_field() {
                if let pw::FieldValue::Bytes(bytes) = value {
                    match field {
                        1 => group = String::from_utf8_lossy(bytes).into_owned(),
                        2 => member = String::from_utf8_lossy(bytes).into_owned(),
                        _ => {}
                    }
                }
            }
            match engine.select(&group, &member) {
                Ok(()) => (GRPC_OK, String::new(), Vec::new()),
                Err(e) => (GRPC_INVALID_ARGUMENT, e.to_string(), Vec::new()),
            }
        }
        "URLTest" => {
            let mut reader = pw::Reader::new(request);
            let tag = reader.string_field(1).unwrap_or_default();
            match engine.urltest_check(&tag).await {
                Ok(_) => (GRPC_OK, String::new(), Vec::new()),
                Err(e) => (GRPC_INVALID_ARGUMENT, e.to_string(), Vec::new()),
            }
        }
        "SetGroupExpand" => {
            // SetGroupExpandRequest{groupTag=1, isExpand=2};
            // persisted to cache_file group_expand bucket.
            let mut group = String::new();
            let mut expand = false;
            let mut reader = pw::Reader::new(request);
            while let Some((field, _, value)) = reader.next_field() {
                match (field, value) {
                    (1, pw::FieldValue::Bytes(bytes)) => {
                        group = String::from_utf8_lossy(bytes).into_owned()
                    }
                    (2, pw::FieldValue::Varint(v)) => expand = v != 0,
                    _ => {}
                }
            }
            engine.store_group_expand(&group, expand);
            api_group_expand_map()
                .lock()
                .unwrap()
                .insert((engine.as_ref() as *const Engine as usize, group), expand);
            (GRPC_OK, String::new(), Vec::new())
        }
        "CloseConnection" => {
            let mut reader = pw::Reader::new(request);
            let id = reader.string_field(1).unwrap_or_default();
            engine.close_connection(&id);
            (GRPC_OK, String::new(), Vec::new())
        }
        "CloseAllConnections" => {
            engine.close_all_connections();
            (GRPC_OK, String::new(), Vec::new())
        }
        "GetDeprecatedWarnings" => (GRPC_OK, String::new(), Vec::new()),
        "GetStartedAt" => {
            let mut out = Vec::new();
            pw::uint64(&mut out, 1, engine.started_at_unix());
            (GRPC_OK, String::new(), out)
        }
        "SubmitOpenConnectAuthResponse"
        | "CancelOpenConnectAuthChallenge"
        | "SubmitOpenVPNChallengeResponse"
        | "CancelOpenVPNChallenge" => {
            let (endpoint_type, endpoint_name) = if method.contains("OpenConnect") {
                ("openconnect", "OpenConnect client")
            } else {
                ("openvpn-client", "OpenVPN client")
            };
            let tag = api_request_endpoint_tag(request);
            match api_resolve_endpoint(engine, &tag, endpoint_type, endpoint_name) {
                Err((code, message)) => (code, message, Vec::new()),
                // Auth is config-credential driven here; there is
                // never a pending interactive challenge.
                Ok(()) => (
                    GRPC_FAILED_PRECONDITION,
                    "no pending challenge".into(),
                    Vec::new(),
                ),
            }
        }
        "SetTailscaleExitNode"
        | "TailscaleLogout"
        | "TailscaleReauthenticate"
        | "GetTailscaleCertificate"
        | "MarkTaildropInboxRead"
        | "DeleteTaildropFile"
        | "CancelTaildropReceiving" => {
            let tag = api_request_endpoint_tag(request);
            let resolved = if matches!(
                method,
                "MarkTaildropInboxRead" | "DeleteTaildropFile" | "CancelTaildropReceiving"
            ) {
                api_resolve_tailscale_provider(engine, &tag)
            } else {
                api_resolve_endpoint(engine, &tag, "tailscale", "Tailscale")
            };
            match resolved {
                Err((code, message)) => (code, message, Vec::new()),
                Ok(()) => (
                    GRPC_UNIMPLEMENTED,
                    format!(
                        "method {method} unimplemented in sing-box-rust api service: \
                         tailscale endpoint runtime is not ported (tsnet)"
                    ),
                    Vec::new(),
                ),
            }
        }
        _ => (
            GRPC_UNIMPLEMENTED,
            format!("method {method} unimplemented in sing-box-rust api service"),
            Vec::new(),
        ),
    }
}

// ---- api server streaming (`daemon/started_service.go`
// Subscribe* + `service/api/web_bridge_websocket.go`) ----
//
// The Go daemon pushes from observers (log/groups/clash-mode/
// connection event channels). This runtime has no observer
// plumbing in the engine, so producers poll the same state
// the observers would report (250ms, the official
// groupsPushMinInterval) and send only on change; the wire
// messages and their ordering follow the official code.
// Deviations: Status.goroutines is 0 (no Go runtime),
// GroupItem.urlTestTime is omitted (only delays are kept),
// Group.isExpand is process-local instead of cache_file
// persisted, and SubscribeServiceStatus only ever reports
// STARTED (the api service only serves once started).

const GRPC_NOT_FOUND: i32 = 5;

/// Methods whose response is a server stream (started_service.proto).
fn api_is_streaming_method(method: &str) -> bool {
    method.starts_with("Subscribe")
        || matches!(
            method,
            "StartNetworkQualityTest"
                | "StartSTUNTest"
                | "StartTailscalePing"
                | "StartTailscaleSSHSession"
                | "SendTaildropFiles"
                | "DownloadTaildropFile"
                | "ProvideUSBDevices"
                | "Watch"
        )
}

fn log_level_proto(level: LogLevel) -> i32 {
    // daemon LogLevel enum: PANIC0 FATAL1 ERROR2 WARN3 INFO4
    // DEBUG5 TRACE6.
    match level {
        LogLevel::Panic => 0,
        LogLevel::Fatal => 1,
        LogLevel::Error => 2,
        LogLevel::Warn => 3,
        LogLevel::Info => 4,
        LogLevel::Debug => 5,
        LogLevel::Trace => 6,
    }
}

/// constant/proxy.go type names for Group/GroupItem.type.
fn api_outbound_type(engine: &Engine, tag: &str) -> Option<&'static str> {
    if let Some(endpoint) = engine.options.endpoints.iter().find(|e| e.tag == tag) {
        return Some(endpoint.type_name());
    }
    Some(match engine.kind_clone(tag)? {
        option::OutboundKind::Direct { .. } => "direct",
        option::OutboundKind::Block => "block",
        option::OutboundKind::Pass => "pass",
        option::OutboundKind::Socks { .. } => "socks",
        option::OutboundKind::Selector { .. } => "selector",
        option::OutboundKind::UrlTest { .. } => "urltest",
        option::OutboundKind::LoadBalance { .. } => "loadbalance",
        option::OutboundKind::Shadowsocks { .. } => "shadowsocks",
        option::OutboundKind::Vless { .. } => "vless",
        option::OutboundKind::Vmess { .. } => "vmess",
        option::OutboundKind::Trojan { .. } => "trojan",
        option::OutboundKind::AnyTls { .. } => "anytls",
        option::OutboundKind::ShadowTls { .. } => "shadowtls",
        option::OutboundKind::Hysteria2 { .. } => "hysteria2",
        option::OutboundKind::Tuic { .. } => "tuic",
        option::OutboundKind::Ssh { .. } => "ssh",
        option::OutboundKind::Http { .. } => "http",
        option::OutboundKind::Naive { .. } => "naive",
        option::OutboundKind::Snell { .. } => "snell",
        option::OutboundKind::Hysteria { .. } => "hysteria",
        option::OutboundKind::Cns { .. } => "cns",
        option::OutboundKind::Tor { .. } => "tor",
        option::OutboundKind::Bridge { .. } => "bridge",
    })
}

fn api_all_outbound_tags(engine: &Engine) -> Vec<String> {
    let mut tags: Vec<String> = engine
        .options
        .outbounds
        .iter()
        .map(|o| o.tag.clone())
        .collect();
    let mut dynamic: Vec<String> = engine.dynamic.lock().unwrap().keys().cloned().collect();
    dynamic.sort();
    tags.extend(dynamic);
    tags
}

fn api_member_delay(engine: &Engine, group: &str, tag: &str) -> Option<u16> {
    engine
        .manual_delays(group)
        .get(tag)
        .copied()
        .or_else(|| engine.urltest_latencies(group).get(tag).copied())
        .or_else(|| engine.loadbalance_latencies(group).get(tag).copied())
}

fn api_group_item(engine: &Engine, delay: Option<u16>, tag: &str) -> Option<Vec<u8>> {
    use proto_wire as pw;
    let type_name = api_outbound_type(engine, tag)?;
    let mut item = Vec::new();
    pw::string(&mut item, 1, tag);
    pw::string(&mut item, 2, type_name);
    // urlTestTime (3) omitted: history timestamps are not kept.
    if let Some(delay) = delay {
        pw::int32(&mut item, 4, delay as i32);
    }
    Some(item)
}

/// Delay per member tag across all groups (first group wins).
fn api_all_delays(engine: &Engine) -> HashMap<String, u16> {
    let mut delays = HashMap::new();
    for group in api_all_outbound_tags(engine) {
        for (tag, delay) in engine
            .manual_delays(&group)
            .into_iter()
            .chain(engine.urltest_latencies(&group))
            .chain(engine.loadbalance_latencies(&group))
        {
            delays.entry(tag).or_insert(delay);
        }
    }
    delays
}

fn api_group_expand_map() -> &'static Mutex<HashMap<(usize, String), bool>> {
    static MAP: std::sync::OnceLock<Mutex<HashMap<(usize, String), bool>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn api_groups_message(engine: &Engine) -> Vec<u8> {
    use proto_wire as pw;
    // daemon readGroups: groups with no resolvable items are
    // skipped; selectable only for selector.
    let mut out = Vec::new();
    for tag in api_all_outbound_tags(engine) {
        let kind = engine.kind_clone(&tag);
        let (selectable, selected) = match &kind {
            Some(option::OutboundKind::Selector { default, .. }) => {
                let members = engine.group_members(&tag);
                let selected = engine
                    .selections
                    .lock()
                    .unwrap()
                    .get(&tag)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.clone().filter(|d| members.contains(d)))
                    .or_else(|| members.first().cloned())
                    .unwrap_or_default();
                (true, selected)
            }
            Some(option::OutboundKind::UrlTest { .. }) => (
                false,
                engine
                    .urltest_selected(&tag)
                    .or_else(|| engine.group_members(&tag).first().cloned())
                    .unwrap_or_default(),
            ),
            Some(option::OutboundKind::LoadBalance { .. }) => (
                false,
                engine
                    .group_members(&tag)
                    .first()
                    .cloned()
                    .unwrap_or_default(),
            ),
            _ => continue,
        };
        let items: Vec<Vec<u8>> = engine
            .group_members(&tag)
            .iter()
            .filter_map(|member| {
                api_group_item(engine, api_member_delay(engine, &tag, member), member)
            })
            .collect();
        if items.is_empty() {
            continue;
        }
        let mut group = Vec::new();
        pw::string(&mut group, 1, &tag);
        pw::string(
            &mut group,
            2,
            api_outbound_type(engine, &tag).unwrap_or_default(),
        );
        pw::boolean(&mut group, 3, selectable);
        pw::string(&mut group, 4, &selected);
        let expand = api_group_expand_map()
            .lock()
            .unwrap()
            .get(&(engine as *const Engine as usize, tag.clone()))
            .copied()
            .or_else(|| engine.load_group_expand(&tag))
            .unwrap_or(false);
        pw::boolean(&mut group, 5, expand);
        for item in items {
            pw::message(&mut group, 6, &item);
        }
        pw::message(&mut out, 1, &group);
    }
    out
}

fn api_outbounds_message(engine: &Engine) -> Vec<u8> {
    use proto_wire as pw;
    // daemon SubscribeOutbounds: outbounds then endpoints.
    let delays = api_all_delays(engine);
    let mut out = Vec::new();
    for tag in api_all_outbound_tags(engine) {
        if let Some(item) = api_group_item(engine, delays.get(&tag).copied(), &tag) {
            pw::message(&mut out, 1, &item);
        }
    }
    for endpoint in &engine.options.endpoints {
        if let Some(item) =
            api_group_item(engine, delays.get(&endpoint.tag).copied(), &endpoint.tag)
        {
            pw::message(&mut out, 1, &item);
        }
    }
    out
}

fn api_status_message(engine: &Engine, uplink: i64, downlink: i64) -> Vec<u8> {
    use proto_wire as pw;
    // daemon readStatus + SubscribeStatus delta accounting.
    let (up_total, down_total) = engine.traffic_totals();
    let connections = engine.connections.lock().unwrap().len() as i32;
    let mut out = Vec::new();
    pw::uint64(&mut out, 1, process_rss_bytes().unwrap_or(0));
    // goroutines (2): no Go runtime equivalent, left 0.
    pw::int32(&mut out, 3, connections);
    pw::int32(&mut out, 4, connections);
    pw::boolean(&mut out, 5, true);
    pw::int64(&mut out, 6, uplink);
    pw::int64(&mut out, 7, downlink);
    pw::int64(&mut out, 8, up_total as i64);
    pw::int64(&mut out, 9, down_total as i64);
    out
}

fn api_connection_proto(engine: &Engine, info: &crate::services::ConnectionInfo) -> Vec<u8> {
    use proto_wire as pw;
    // daemon buildConnectionProto; fields this runtime does
    // not track (protocol/user/rule/processInfo) stay empty.
    let mut out = Vec::new();
    pw::string(&mut out, 1, &info.id);
    pw::string(&mut out, 2, &info.inbound);
    if let Some(inbound) = engine
        .options
        .inbounds
        .iter()
        .find(|i| i.tag == info.inbound)
    {
        pw::string(&mut out, 3, inbound.type_name());
    }
    let ip_version = if info.host.parse::<std::net::Ipv6Addr>().is_ok() {
        6
    } else if info.host.parse::<std::net::Ipv4Addr>().is_ok() {
        4
    } else {
        0
    };
    pw::int32(&mut out, 4, ip_version);
    pw::string(&mut out, 5, &info.network);
    pw::string(&mut out, 6, info.source.as_deref().unwrap_or_default());
    let destination = if info.host.contains(':') && !info.host.starts_with('[') {
        format!("[{}]:{}", info.host, info.destination_port)
    } else {
        format!("{}:{}", info.host, info.destination_port)
    };
    pw::string(&mut out, 7, &destination);
    if ip_version == 0 {
        pw::string(&mut out, 8, &info.host);
    }
    pw::int64(&mut out, 12, info.start_unix as i64 * 1000);
    pw::int64(&mut out, 16, info.upload.load(Ordering::Relaxed) as i64);
    pw::int64(&mut out, 17, info.download.load(Ordering::Relaxed) as i64);
    pw::string(&mut out, 19, &info.outbound);
    if let Some(type_name) = api_outbound_type(engine, &info.outbound) {
        pw::string(&mut out, 20, type_name);
    }
    pw::string(&mut out, 21, &info.outbound);
    out
}

struct ApiConnSnapshot {
    uplink: i64,
    downlink: i64,
    had_traffic: bool,
    info: Arc<crate::services::ConnectionInfo>,
}

fn api_connection_event(
    event_type: i32,
    id: &str,
    connection: Option<&[u8]>,
    uplink_delta: i64,
    downlink_delta: i64,
    closed_at_ms: i64,
) -> Vec<u8> {
    use proto_wire as pw;
    let mut event = Vec::new();
    pw::int32(&mut event, 1, event_type);
    pw::string(&mut event, 2, id);
    if let Some(connection) = connection {
        pw::message(&mut event, 3, connection);
    }
    pw::int64(&mut event, 4, uplink_delta);
    pw::int64(&mut event, 5, downlink_delta);
    pw::int64(&mut event, 6, closed_at_ms);
    event
}

fn api_usbip_status_message(engine: &Engine) -> Vec<u8> {
    use proto_wire as pw;
    // daemon SubscribeUSBIPServerStatus: dynamic usbip-server
    // services only, with their provided devices.
    let mut out = Vec::new();
    for service in &engine.options.services {
        if service.service_type != "usbip-server" || service.usbip_provider != "dynamic" {
            continue;
        }
        let mut server = Vec::new();
        pw::string(&mut server, 1, &service.tag);
        for provided in usbip_dynamic_host(engine, &service.tag).list() {
            let device = &provided.info;
            let mut descriptor = Vec::new();
            pw::string(&mut descriptor, 1, &device.bus_id);
            pw::uint64(&mut descriptor, 2, device.bus_num as u64);
            pw::uint64(&mut descriptor, 3, device.dev_num as u64);
            pw::uint64(&mut descriptor, 4, device.speed as u64);
            pw::uint64(&mut descriptor, 5, device.vendor_id as u64);
            pw::uint64(&mut descriptor, 6, device.product_id as u64);
            pw::uint64(&mut descriptor, 7, device.bcd_device as u64);
            pw::uint64(&mut descriptor, 8, device.device_class as u64);
            pw::uint64(&mut descriptor, 9, device.device_sub_class as u64);
            pw::uint64(&mut descriptor, 10, device.device_protocol as u64);
            pw::uint64(&mut descriptor, 11, device.configuration_value as u64);
            pw::uint64(&mut descriptor, 12, device.num_configurations as u64);
            for (class, sub_class, protocol) in &device.interfaces {
                let mut interface = Vec::new();
                pw::uint64(&mut interface, 1, *class as u64);
                pw::uint64(&mut interface, 2, *sub_class as u64);
                pw::uint64(&mut interface, 3, *protocol as u64);
                pw::message(&mut descriptor, 13, &interface);
            }
            if !provided.serial.is_empty() {
                pw::string(&mut descriptor, 14, &provided.serial);
            }
            if !provided.product.is_empty() {
                pw::string(&mut descriptor, 15, &provided.product);
            }
            let mut shared = Vec::new();
            pw::message(&mut shared, 1, &descriptor);
            pw::string(&mut shared, 2, &device.bus_id);
            pw::string(&mut shared, 3, &device.bus_id);
            // backend USB_BACKEND_DYNAMIC=2; state ATTACHED=1
            // while an import session is forwarding, else IDLE.
            pw::int32(&mut shared, 4, 2);
            if provided.attached.load(Ordering::Relaxed) {
                pw::int32(&mut shared, 5, 1);
            }
            pw::message(&mut server, 2, &shared);
        }
        pw::message(&mut out, 1, &server);
    }
    out
}

async fn api_sleep_or_closed(tx: &tokio::sync::mpsc::Sender<Vec<u8>>, duration: Duration) -> bool {
    // Returns false when the client went away.
    let deadline = Instant::now() + duration;
    loop {
        if tx.is_closed() {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return true;
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(250))).await;
    }
}

fn api_interval(request: &[u8]) -> Duration {
    // SubscribeStatus/SubscribeConnections interval is
    // nanoseconds; <= 0 defaults to 1s (started_service.go).
    // Clamped to >= 10ms so a tiny interval cannot busy-loop.
    let mut reader = proto_wire::Reader::new(request);
    let nanos = reader.varint_field(1).unwrap_or(0) as i64;
    if nanos <= 0 {
        Duration::from_secs(1)
    } else {
        Duration::from_nanos(nanos as u64).max(Duration::from_millis(10))
    }
}

fn vpn_state_text(state: &str) -> &'static str {
    // experimental/locale/locale.go VPNStateText (en default;
    // accept-language locale selection is not ported).
    match state {
        "connecting" => "Connecting",
        "auth-pending" => "Authentication required",
        "connected" => "Connected",
        "error" => "Error",
        _ => "Unknown",
    }
}

/// One Subscribe{OpenConnect,OpenVPN,IKEv2}Status update
/// (daemon/started_service.go subscribeEndpointStatus +
/// *EndpointStatusToProto). Endpoints that have not started
/// yet report connecting, like the official client state.
fn api_endpoint_status_message(engine: &Engine, endpoint_type: &str) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    for endpoint in engine
        .options
        .endpoints
        .iter()
        .filter(|e| e.type_name() == endpoint_type)
    {
        let record = engine
            .endpoint_status
            .lock()
            .unwrap()
            .get(&endpoint.tag)
            .cloned()
            .unwrap_or_else(|| EndpointStatusRecord {
                state: "connecting".into(),
                ..Default::default()
            });
        let mut status = Vec::new();
        pw::string(&mut status, 1, &endpoint.tag);
        pw::string(&mut status, 2, &record.state);
        pw::string(&mut status, 3, vpn_state_text(&record.state));
        // Field 4 is authChallenge/challenge (openconnect/
        // openvpn) and error (ikev2); 5 is error (openconnect/
        // openvpn) and lastError (ikev2); 6 is tunnelInfo.
        if endpoint_type == "ikev2-client" {
            if !record.error.is_empty() {
                pw::string(&mut status, 4, &record.error);
            }
            if !record.last_error.is_empty() {
                pw::string(&mut status, 5, &record.last_error);
            }
        } else if !record.error.is_empty() {
            pw::string(&mut status, 5, &record.error);
        }
        if record.state == "connected" {
            let ipv4: Vec<&String> = record
                .addresses
                .iter()
                .filter(|a| !a.contains(':'))
                .collect();
            let ipv6: Vec<&String> = record
                .addresses
                .iter()
                .filter(|a| a.contains(':'))
                .collect();
            let mut tunnel = Vec::new();
            match &endpoint.kind {
                option::EndpointKind::OpenConnect(options) => {
                    pw::string(&mut tunnel, 1, &options.server);
                    pw::string(
                        &mut tunnel,
                        2,
                        if options.flavor.is_empty() {
                            "anyconnect"
                        } else {
                            &options.flavor
                        },
                    );
                    // CSTP-only here (DTLS unimplemented).
                    pw::string(&mut tunnel, 3, "tcp");
                    for address in &ipv4 {
                        pw::string(&mut tunnel, 4, address);
                    }
                    for address in &ipv6 {
                        pw::string(&mut tunnel, 5, address);
                    }
                    if record.mtu > 0 {
                        pw::uint32(&mut tunnel, 7, record.mtu);
                    }
                    if record.connected_since > 0 {
                        pw::int64(&mut tunnel, 8, record.connected_since as i64);
                    }
                }
                option::EndpointKind::OpenVpnClient(options) => {
                    let server = if !options.server.is_empty() {
                        options.server.clone()
                    } else {
                        options
                            .servers
                            .first()
                            .map(|remote| remote.server.clone())
                            .unwrap_or_default()
                    };
                    pw::string(&mut tunnel, 1, &server);
                    pw::string(
                        &mut tunnel,
                        3,
                        if options.network.is_empty() {
                            "udp"
                        } else {
                            &options.network
                        },
                    );
                    for address in &ipv4 {
                        pw::string(&mut tunnel, 4, address);
                    }
                    for address in &ipv6 {
                        pw::string(&mut tunnel, 5, address);
                    }
                    if record.mtu > 0 {
                        pw::uint32(&mut tunnel, 7, record.mtu);
                    }
                    if record.connected_since > 0 {
                        pw::int64(&mut tunnel, 8, record.connected_since as i64);
                    }
                    if !options.cipher.is_empty() {
                        pw::string(&mut tunnel, 9, &options.cipher);
                    }
                }
                option::EndpointKind::IkeV2Client(options) => {
                    pw::string(&mut tunnel, 1, &options.server);
                    pw::string(
                        &mut tunnel,
                        2,
                        if options.transport.is_empty() {
                            "udp"
                        } else {
                            &options.transport
                        },
                    );
                    for address in &ipv4 {
                        pw::string(&mut tunnel, 5, address);
                    }
                    for address in &ipv6 {
                        pw::string(&mut tunnel, 6, address);
                    }
                    if record.mtu > 0 {
                        pw::uint32(&mut tunnel, 8, record.mtu);
                    }
                    if record.connected_since > 0 {
                        pw::int64(&mut tunnel, 9, record.connected_since as i64);
                    }
                }
                _ => {}
            }
            pw::message(&mut status, 6, &tunnel);
        }
        pw::message(&mut out, 1, &status);
    }
    out
}

// ---- api STUN / network-quality tests (`common/stun`,
// `common/networkquality`) ----

/// daemon resolveOutbound: empty tag = default outbound
/// (route.final, else first, else implicit direct).
fn api_resolve_outbound(engine: &Engine, tag: &str) -> Result<String, (i32, String)> {
    if !tag.is_empty() {
        let known = engine.options.outbounds.iter().any(|o| o.tag == tag)
            || engine.options.endpoints.iter().any(|e| e.tag == tag)
            || tag == "direct";
        if known {
            return Ok(tag.to_string());
        }
        return Err((GRPC_NOT_FOUND_EARLY, format!("outbound not found: {tag}")));
    }
    Ok(engine
        .options
        .route
        .final_outbound
        .clone()
        .or_else(|| engine.options.outbounds.first().map(|o| o.tag.clone()))
        .unwrap_or_else(|| "direct".into()))
}

struct StunResponse {
    external: Option<std::net::SocketAddr>,
    other: Option<std::net::SocketAddr>,
}

fn stun_parse_address(data: &[u8], xor_key: Option<&[u8; 16]>) -> Option<std::net::SocketAddr> {
    if data.len() < 4 {
        return None;
    }
    let family = data[1];
    let mut port = u16::from_be_bytes([data[2], data[3]]);
    if xor_key.is_some() {
        port ^= 0x2112;
    }
    match family {
        0x01 if data.len() >= 8 => {
            let mut ip = [data[4], data[5], data[6], data[7]];
            if xor_key.is_some() {
                let cookie = 0x2112A442u32.to_be_bytes();
                for i in 0..4 {
                    ip[i] ^= cookie[i];
                }
            }
            Some(std::net::SocketAddr::from((ip, port)))
        }
        0x02 if data.len() >= 20 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&data[4..20]);
            if let Some(key) = xor_key {
                for i in 0..16 {
                    ip[i] ^= key[i];
                }
            }
            Some(std::net::SocketAddr::from((ip, port)))
        }
        _ => None,
    }
}

fn stun_parse_response(data: &[u8], tx_id: &[u8; 12]) -> Result<StunResponse, String> {
    if data.len() < 20 {
        return Err("response too short".into());
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    if msg_type & 0xC000 != 0 {
        return Err("invalid STUN message: top 2 bits not zero".into());
    }
    if data[4..8] != 0x2112A442u32.to_be_bytes() {
        return Err("invalid magic cookie".into());
    }
    if &data[8..20] != tx_id {
        return Err("transaction ID mismatch".into());
    }
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if msg_len > data.len() - 20 {
        return Err("message length exceeds data".into());
    }
    let attrs = &data[20..20 + msg_len];
    if msg_type == 0x0111 {
        // Binding error response: ERROR-CODE attribute.
        let mut offset = 0;
        while offset + 4 <= attrs.len() {
            let attr_type = u16::from_be_bytes([attrs[offset], attrs[offset + 1]]);
            let attr_len = u16::from_be_bytes([attrs[offset + 2], attrs[offset + 3]]) as usize;
            if offset + 4 + attr_len > attrs.len() {
                break;
            }
            if attr_type == 0x0009 && attr_len >= 4 {
                let value = &attrs[offset + 4..offset + 4 + attr_len];
                let code = (value[2] & 0x07) as u32 * 100 + value[3] as u32;
                if attr_len > 4 {
                    return Err(format!(
                        "STUN error {code}: {}",
                        String::from_utf8_lossy(&value[4..])
                    ));
                }
                return Err(format!("STUN error {code}"));
            }
            offset += 4 + attr_len + (4 - attr_len % 4) % 4;
        }
        return Err("STUN error response".into());
    }
    if msg_type != 0x0101 {
        return Err(format!("unexpected message type: 0x{msg_type:04x}"));
    }
    let mut xor_key = [0u8; 16];
    xor_key[0..4].copy_from_slice(&0x2112A442u32.to_be_bytes());
    xor_key[4..16].copy_from_slice(tx_id);
    let mut response = StunResponse {
        external: None,
        other: None,
    };
    let mut mapped = None;
    let mut offset = 0;
    while offset + 4 <= attrs.len() {
        let attr_type = u16::from_be_bytes([attrs[offset], attrs[offset + 1]]);
        let attr_len = u16::from_be_bytes([attrs[offset + 2], attrs[offset + 3]]) as usize;
        if offset + 4 + attr_len > attrs.len() {
            break;
        }
        let value = &attrs[offset + 4..offset + 4 + attr_len];
        match attr_type {
            0x0020 => response.external = stun_parse_address(value, Some(&xor_key)),
            0x0001 => mapped = stun_parse_address(value, None),
            0x802c => response.other = stun_parse_address(value, None),
            _ => {}
        }
        offset += 4 + attr_len + (4 - attr_len % 4) % 4;
    }
    if response.external.is_none() {
        response.external = mapped;
    }
    Ok(response)
}

fn stun_tx_id() -> [u8; 12] {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (u64::from(std::process::id()) << 32)
        ^ n.wrapping_mul(0x9E3779B97F4A7C15);
    let mut id = [0u8; 12];
    id[0..8].copy_from_slice(&seed.to_be_bytes());
    id[8..12].copy_from_slice(&(seed >> 17).to_be_bytes()[4..8]);
    id
}

async fn stun_round_trip(
    conn: &adapter::PacketConn,
    destination: &common::UdpAddr,
    change_flags: Option<u8>,
    rto: Duration,
) -> Result<(StunResponse, Duration), String> {
    let tx_id = stun_tx_id();
    let mut request = Vec::with_capacity(28);
    request.extend_from_slice(&0x0001u16.to_be_bytes());
    let attr_len: u16 = if change_flags.is_some() { 8 } else { 0 };
    request.extend_from_slice(&attr_len.to_be_bytes());
    request.extend_from_slice(&0x2112A442u32.to_be_bytes());
    request.extend_from_slice(&tx_id);
    if let Some(flags) = change_flags {
        request.extend_from_slice(&0x0003u16.to_be_bytes());
        request.extend_from_slice(&4u16.to_be_bytes());
        request.extend_from_slice(&[0, 0, 0, flags]);
    }
    let mut current_rto = rto;
    let mut retransmits = 0;
    let mut send_time = Instant::now();
    conn.send_to(&request, destination)
        .await
        .map_err(|e| format!("send STUN request: {e}"))?;
    loop {
        let deadline = send_time + current_rto;
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, conn.recv_from()).await {
            Err(_) => {
                if retransmits < 2 {
                    retransmits += 1;
                    current_rto *= 2;
                    send_time = Instant::now();
                    conn.send_to(&request, destination)
                        .await
                        .map_err(|e| format!("retransmit STUN request: {e}"))?;
                    continue;
                }
                return Err("read STUN response: i/o timeout".into());
            }
            Ok(Err(e)) => return Err(format!("read STUN response: {e}")),
            Ok(Ok((_, data))) => {
                if data.len() < 20
                    || data[0] & 0xC0 != 0
                    || data[4..8] != 0x2112A442u32.to_be_bytes()
                    || data[8..20] != tx_id
                {
                    continue;
                }
                let latency = send_time.elapsed();
                let response = stun_parse_response(&data, &tx_id)?;
                return Ok((response, latency));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn stun_progress_message(
    phase: i32,
    external: &str,
    latency_ms: i32,
    nat_mapping: i32,
    nat_filtering: i32,
    is_final: bool,
    error: &str,
    nat_type_supported: bool,
) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    pw::int32(&mut out, 1, phase);
    if !external.is_empty() {
        pw::string(&mut out, 2, external);
    }
    if latency_ms != 0 {
        pw::int32(&mut out, 3, latency_ms);
    }
    if nat_mapping != 0 {
        pw::int32(&mut out, 4, nat_mapping);
    }
    if nat_filtering != 0 {
        pw::int32(&mut out, 5, nat_filtering);
    }
    if is_final {
        pw::boolean(&mut out, 6, true);
    }
    if !error.is_empty() {
        pw::string(&mut out, 7, error);
    }
    if nat_type_supported {
        pw::boolean(&mut out, 8, true);
    }
    out
}

/// `common/stun` Run over the resolved outbound's packet conn.
async fn api_stun_test(
    engine: &Arc<Engine>,
    request: &[u8],
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    let mut reader = proto_wire::Reader::new(request);
    let server_field = reader.string_field(1).unwrap_or_default();
    let mut reader = proto_wire::Reader::new(request);
    let outbound_tag = reader.string_field(2).unwrap_or_default();
    let outbound = match api_resolve_outbound(engine, &outbound_tag) {
        Ok(tag) => tag,
        Err((code, message)) => return (code, message),
    };
    let server = if server_field.is_empty() {
        "stun.voipgate.com:3478".to_string()
    } else {
        server_field
    };
    let (host, port) = match server.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => (
            host.trim_matches(['[', ']']).to_string(),
            port.parse().unwrap_or(3478),
        ),
        _ => (server.trim_matches(['[', ']']).to_string(), 3478),
    };
    let destination = common::UdpAddr::new(host, port);
    let conn = match engine
        .listen_packet_leaf(&outbound, &destination, "api", 0)
        .await
    {
        Ok(conn) => conn,
        Err(e) => {
            let _ = tx
                .send(stun_progress_message(
                    0,
                    "",
                    0,
                    0,
                    0,
                    true,
                    &format!("create UDP socket: {e}"),
                    false,
                ))
                .await;
            return (GRPC_OK, String::new());
        }
    };
    macro_rules! progress {
        ($phase:expr, $external:expr, $latency:expr, $mapping:expr, $filtering:expr) => {
            if tx
                .send(stun_progress_message(
                    $phase, $external, $latency, $mapping, $filtering, false, "", false,
                ))
                .await
                .is_err()
            {
                return (GRPC_OK, String::new());
            }
        };
    }
    progress!(0, "", 0, 0, 0);
    let (response, latency) =
        match stun_round_trip(&conn, &destination, None, Duration::from_millis(500)).await {
            Ok(v) => v,
            Err(e) => {
                let _ = tx
                    .send(stun_progress_message(
                        0,
                        "",
                        0,
                        0,
                        0,
                        true,
                        &format!("binding request: {e}"),
                        false,
                    ))
                    .await;
                return (GRPC_OK, String::new());
            }
        };
    let rto = Duration::from_millis(250).max(latency * 3);
    let Some(external) = response.external else {
        let _ = tx
            .send(stun_progress_message(
                0,
                "",
                0,
                0,
                0,
                true,
                "no mapped address in response",
                false,
            ))
            .await;
        return (GRPC_OK, String::new());
    };
    let external_text = external.to_string();
    let latency_ms = latency.as_millis() as i32;
    progress!(0, &external_text, latency_ms, 0, 0);
    let Some(other) = response.other else {
        // No OTHER-ADDRESS: NAT type detection unsupported.
        progress!(3, &external_text, latency_ms, 0, 0);
        let _ = tx
            .send(stun_progress_message(
                3,
                &external_text,
                latency_ms,
                0,
                0,
                true,
                "",
                false,
            ))
            .await;
        return (GRPC_OK, String::new());
    };
    // NAT mapping (RFC 5780 4.3).
    progress!(1, &external_text, latency_ms, 0, 0);
    let mut nat_mapping = 0;
    let test_ii = common::UdpAddr::new(other.ip().to_string(), port);
    if let Ok((resp2, _)) = stun_round_trip(&conn, &test_ii, None, rto).await {
        if let Some(external2) = resp2.external {
            if external2 == external {
                nat_mapping = 2;
            } else {
                let test_iii = common::UdpAddr::new(other.ip().to_string(), other.port());
                if let Ok((resp3, _)) = stun_round_trip(&conn, &test_iii, None, rto).await {
                    if let Some(external3) = resp3.external {
                        nat_mapping = if external2 == external3 { 3 } else { 4 };
                    }
                }
            }
        }
    }
    progress!(1, &external_text, latency_ms, nat_mapping, 0);
    // NAT filtering (RFC 5780 4.4).
    progress!(2, &external_text, latency_ms, nat_mapping, 0);
    let nat_filtering = if stun_round_trip(&conn, &destination, Some(0x04 | 0x02), rto)
        .await
        .is_ok()
    {
        1
    } else if stun_round_trip(&conn, &destination, Some(0x02), rto)
        .await
        .is_ok()
    {
        2
    } else {
        3
    };
    progress!(3, &external_text, latency_ms, nat_mapping, nat_filtering);
    let _ = tx
        .send(stun_progress_message(
            3,
            &external_text,
            latency_ms,
            nat_mapping,
            nat_filtering,
            true,
            "",
            true,
        ))
        .await;
    (GRPC_OK, String::new())
}

// Simplified network-quality measurement: the official
// implementation (1416 lines) runs parallel load generators
// with stability tracking; this runs the same config fetch,
// idle-latency probe, one download and one upload transfer
// through the resolved outbound and reports Low accuracy.
// Capacities are measured bytes/time, RPM is the
// 60000/idle-latency approximation.
#[allow(clippy::too_many_arguments)]
fn nq_progress_message(
    phase: i32,
    download_capacity: i64,
    upload_capacity: i64,
    download_rpm: i32,
    upload_rpm: i32,
    idle_latency_ms: i32,
    elapsed_ms: i64,
    is_final: bool,
    error: &str,
) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    pw::int32(&mut out, 1, phase);
    if download_capacity != 0 {
        pw::int64(&mut out, 2, download_capacity);
    }
    if upload_capacity != 0 {
        pw::int64(&mut out, 3, upload_capacity);
    }
    if download_rpm != 0 {
        pw::int32(&mut out, 4, download_rpm);
    }
    if upload_rpm != 0 {
        pw::int32(&mut out, 5, upload_rpm);
    }
    if idle_latency_ms != 0 {
        pw::int32(&mut out, 6, idle_latency_ms);
    }
    if elapsed_ms != 0 {
        pw::int64(&mut out, 7, elapsed_ms);
    }
    if is_final {
        pw::boolean(&mut out, 8, true);
    }
    if !error.is_empty() {
        pw::string(&mut out, 9, error);
    }
    // Accuracy fields stay 0 (Low).
    out
}

async fn nq_http_transfer(
    engine: &Arc<Engine>,
    outbound: &str,
    url: &str,
    upload_bytes: usize,
    byte_cap: usize,
    time_cap: Duration,
) -> Result<(usize, Duration), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid url: {url}"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            (host.to_string(), port.parse().unwrap_or(443))
        }
        _ => (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        ),
    };
    let target = common::Target {
        host: host.clone(),
        port,
        network: "tcp".into(),
        inbound: "api".into(),
        meta: Default::default(),
    };
    let started = Instant::now();
    let stream = tokio::time::timeout(time_cap, engine.dial_leaf(outbound, &target, 0))
        .await
        .map_err(|_| "dial timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let mut stream: BoxStream = if scheme == "https" {
        let tls = option::TlsOptions {
            enabled: true,
            server_name: Some(host.clone()),
            alpn: vec!["http/1.1".into()],
            ..Default::default()
        };
        let config =
            transport::tls::tls_client_config(&tls, &host, None).map_err(|e| e.to_string())?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| "invalid server name".to_string())?;
        let stream = tokio::time::timeout(time_cap, connector.connect(server_name, stream))
            .await
            .map_err(|_| "tls timeout".to_string())?
            .map_err(|e| format!("tls: {e}"))?;
        Box::pin(stream)
    } else {
        stream
    };
    let method = if upload_bytes > 0 { "POST" } else { "GET" };
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: sing-box\r\nConnection: close\r\n"
    );
    if upload_bytes > 0 {
        head.push_str(&format!(
            "Content-Length: {upload_bytes}\r\nContent-Type: application/octet-stream\r\n"
        ));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if upload_bytes > 0 {
        let chunk = vec![0u8; 65536];
        let mut sent = 0;
        while sent < upload_bytes {
            let n = chunk.len().min(upload_bytes - sent);
            tokio::time::timeout(time_cap, stream.write_all(&chunk[..n]))
                .await
                .map_err(|_| "upload timeout".to_string())?
                .map_err(|e| e.to_string())?;
            sent += n;
        }
    }
    let _ = stream.flush().await;
    // Read response (headers + body) until cap/EOF/timeout;
    // for uploads the counted bytes are the sent body.
    let mut received = 0usize;
    let mut body = Vec::new();
    let mut buf = [0u8; 65536];
    let deadline = Instant::now() + time_cap;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Err(e)) => {
                if received == 0 && upload_bytes == 0 {
                    return Err(e.to_string());
                }
                break;
            }
            Ok(Ok(n)) => {
                received += n;
                if body.len() < 1024 * 1024 {
                    body.extend_from_slice(&buf[..n]);
                }
                if received >= byte_cap {
                    break;
                }
            }
        }
    }
    if upload_bytes > 0 {
        return Ok((upload_bytes, started.elapsed()));
    }
    // Strip headers for the config caller via a marker: the
    // caller re-fetches small bodies through nq_http_body.
    let _ = body;
    Ok((received, started.elapsed()))
}

async fn nq_http_body(
    engine: &Arc<Engine>,
    outbound: &str,
    url: &str,
) -> Result<(Vec<u8>, Duration), String> {
    // Reuse the transfer with a 1MiB cap and re-read is not
    // possible; do a dedicated small fetch here.
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid url: {url}"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            (host.to_string(), port.parse().unwrap_or(443))
        }
        _ => (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        ),
    };
    let target = common::Target {
        host: host.clone(),
        port,
        network: "tcp".into(),
        inbound: "api".into(),
        meta: Default::default(),
    };
    let started = Instant::now();
    let stream = engine
        .dial_leaf(outbound, &target, 0)
        .await
        .map_err(|e| e.to_string())?;
    let mut stream: BoxStream = if scheme == "https" {
        let tls = option::TlsOptions {
            enabled: true,
            server_name: Some(host.clone()),
            alpn: vec!["http/1.1".into()],
            ..Default::default()
        };
        let config =
            transport::tls::tls_client_config(&tls, &host, None).map_err(|e| e.to_string())?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| "invalid server name".to_string())?;
        let stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        Box::pin(stream)
    } else {
        stream
    };
    let head = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: sing-box\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match tokio::time::timeout(Duration::from_secs(15), stream.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Err(e)) => return Err(e.to_string()),
            Ok(Ok(n)) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 4 * 1024 * 1024 {
                    break;
                }
            }
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "invalid http response".to_string())?;
    let head_text = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status: u32 = head_text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(format!("unexpected status: {status}"));
    }
    let mut body = raw[split + 4..].to_vec();
    if head_text
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = decode_chunked_body(&body);
    }
    Ok((body, started.elapsed()))
}

fn decode_chunked_body(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    while let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_text = String::from_utf8_lossy(&rest[..line_end]).into_owned();
        let Ok(size) = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
        else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = (start + size).min(rest.len());
        out.extend_from_slice(&rest[start..end]);
        if end + 2 > rest.len() {
            break;
        }
        rest = &rest[end + 2..];
    }
    out
}

/// Parallel-load phase (networkquality): 4 concurrent
/// transfers saturate the link while small-request probes
/// measure loaded latency; RPM derives from the loaded
/// latency median, not the idle latency. This narrows toward
/// the upstream parallel algorithm; it is not identical
/// (upstream ramps connection count and uses its own
/// responsiveness measurement).
#[allow(clippy::too_many_arguments)]
async fn nq_parallel_phase(
    engine: &Arc<Engine>,
    outbound: &str,
    url: &str,
    probe_url: &str,
    upload_bytes: usize,
    byte_cap: usize,
    time_cap: Duration,
) -> Result<(usize, Duration, Option<i32>), String> {
    const STREAMS: usize = 4;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let probe = {
        let engine = engine.clone();
        let outbound = outbound.to_string();
        let probe_url = probe_url.to_string();
        let stop = stop.clone();
        tokio::spawn(async move {
            let mut latencies: Vec<i32> = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                match nq_http_transfer(
                    &engine,
                    &outbound,
                    &probe_url,
                    0,
                    1024 * 1024,
                    Duration::from_secs(5),
                )
                .await
                {
                    Ok((_, elapsed)) => latencies.push(elapsed.as_millis() as i32),
                    Err(_) => break,
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            latencies
        })
    };
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..STREAMS {
        let engine = engine.clone();
        let outbound = outbound.to_string();
        let url = url.to_string();
        tasks.push(tokio::spawn(async move {
            nq_http_transfer(&engine, &outbound, &url, upload_bytes, byte_cap, time_cap).await
        }));
    }
    let mut total = 0usize;
    let mut first_error: Option<String> = None;
    for task in tasks {
        match task.await {
            Ok(Ok((bytes, _))) => total += bytes,
            Ok(Err(e)) => {
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(e.to_string());
                }
            }
        }
    }
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let mut latencies = probe.await.unwrap_or_default();
    if total == 0 {
        if let Some(error) = first_error {
            return Err(error);
        }
    }
    latencies.sort_unstable();
    let loaded = if latencies.is_empty() {
        None
    } else {
        Some(latencies[latencies.len() / 2].max(1))
    };
    Ok((total, elapsed, loaded))
}

async fn api_network_quality_test(
    engine: &Arc<Engine>,
    request: &[u8],
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    let mut reader = proto_wire::Reader::new(request);
    let config_url_field = reader.string_field(1).unwrap_or_default();
    let mut reader = proto_wire::Reader::new(request);
    let outbound_tag = reader.string_field(2).unwrap_or_default();
    let mut reader = proto_wire::Reader::new(request);
    let max_runtime_seconds = reader.varint_field(4).unwrap_or(0) as i64;
    let outbound = match api_resolve_outbound(engine, &outbound_tag) {
        Ok(tag) => tag,
        Err((code, message)) => return (code, message),
    };
    let config_url = if config_url_field.is_empty() {
        "https://mensura.cdn-apple.com/api/v1/gm/config".to_string()
    } else {
        config_url_field
    };
    let max_runtime = if max_runtime_seconds > 0 {
        Duration::from_secs(max_runtime_seconds as u64)
    } else {
        Duration::from_secs(20)
    };
    let started = Instant::now();
    macro_rules! fail {
        ($error:expr) => {{
            let _ = tx
                .send(nq_progress_message(
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    started.elapsed().as_millis() as i64,
                    true,
                    &$error,
                ))
                .await;
            return (GRPC_OK, String::new());
        }};
    }
    let _ = tx
        .send(nq_progress_message(0, 0, 0, 0, 0, 0, 0, false, ""))
        .await;
    let (config_body, _) = match nq_http_body(engine, &outbound, &config_url).await {
        Ok(v) => v,
        Err(e) => fail!(format!("fetch config: {e}")),
    };
    let config: serde_json::Value = match serde_json::from_slice(&config_body) {
        Ok(v) => v,
        Err(e) => fail!(format!("decode config: {e}")),
    };
    let urls = &config["urls"];
    let pick = |keys: &[&str]| -> String {
        for key in keys {
            if let Some(url) = urls[*key].as_str().filter(|u| !u.is_empty()) {
                return url.to_string();
            }
        }
        String::new()
    };
    let small_url = pick(&["small_https_download_url", "small_download_url"]);
    let large_url = pick(&["large_https_download_url", "large_download_url"]);
    let upload_url = pick(&["https_upload_url", "upload_url"]);
    if large_url.is_empty() || upload_url.is_empty() {
        fail!("config missing download/upload urls");
    }
    // Idle latency: small download (or config) round trip.
    let idle_url = if small_url.is_empty() {
        &config_url
    } else {
        &small_url
    };
    let idle_latency_ms = match nq_http_transfer(
        engine,
        &outbound,
        idle_url,
        0,
        1024 * 1024,
        Duration::from_secs(10),
    )
    .await
    {
        Ok((_, elapsed)) => elapsed.as_millis() as i32,
        Err(e) => fail!(format!("idle latency: {e}")),
    };
    let _ = tx
        .send(nq_progress_message(
            0,
            0,
            0,
            0,
            0,
            idle_latency_ms,
            started.elapsed().as_millis() as i64,
            false,
            "",
        ))
        .await;
    let rpm_of = |latency_ms: i32| {
        if latency_ms > 0 {
            (60000 / latency_ms).max(1)
        } else {
            0
        }
    };
    let phase_budget = max_runtime / 2;
    let (download_bytes, download_elapsed, download_loaded) = match nq_parallel_phase(
        engine,
        &outbound,
        &large_url,
        idle_url,
        0,
        256 * 1024 * 1024,
        phase_budget,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => fail!(format!("download: {e}")),
    };
    let download_rpm = rpm_of(download_loaded.unwrap_or(idle_latency_ms));
    let download_capacity = if download_elapsed.as_secs_f64() > 0.0 {
        (download_bytes as f64 * 8.0 / download_elapsed.as_secs_f64()) as i64
    } else {
        0
    };
    let _ = tx
        .send(nq_progress_message(
            1,
            download_capacity,
            0,
            download_rpm,
            0,
            idle_latency_ms,
            started.elapsed().as_millis() as i64,
            false,
            "",
        ))
        .await;
    let (upload_bytes, upload_elapsed, upload_loaded) = match nq_parallel_phase(
        engine,
        &outbound,
        &upload_url,
        idle_url,
        32 * 1024 * 1024,
        usize::MAX,
        phase_budget,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => fail!(format!("upload: {e}")),
    };
    let upload_rpm = rpm_of(upload_loaded.unwrap_or(idle_latency_ms));
    let upload_capacity = if upload_elapsed.as_secs_f64() > 0.0 {
        (upload_bytes as f64 * 8.0 / upload_elapsed.as_secs_f64()) as i64
    } else {
        0
    };
    let _ = tx
        .send(nq_progress_message(
            2,
            download_capacity,
            upload_capacity,
            download_rpm,
            upload_rpm,
            idle_latency_ms,
            started.elapsed().as_millis() as i64,
            false,
            "",
        ))
        .await;
    let _ = tx
        .send(nq_progress_message(
            3,
            download_capacity,
            upload_capacity,
            download_rpm,
            upload_rpm,
            idle_latency_ms,
            started.elapsed().as_millis() as i64,
            true,
            "",
        ))
        .await;
    (GRPC_OK, String::new())
}

/// Produce one server stream; returns the final gRPC status.
/// Messages go to `tx`; a closed receiver means the client
/// disconnected and the producer stops at its next poll.
async fn api_stream_produce(
    engine: Arc<Engine>,
    method: String,
    request: Vec<u8>,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    use proto_wire as pw;
    macro_rules! send {
        ($msg:expr) => {
            if tx.send($msg).await.is_err() {
                return (GRPC_OK, String::new());
            }
        };
    }
    match method.as_str() {
        "SubscribeServiceStatus" => {
            // ServiceStatus{status=STARTED}; this runtime only
            // serves the api once the instance is started.
            let mut out = Vec::new();
            pw::int32(&mut out, 1, 2);
            send!(out);
            api_sleep_or_closed(&tx, Duration::from_secs(3600)).await;
            (GRPC_OK, String::new())
        }
        "SubscribeLog" => {
            // daemon SubscribeLog: initial reset with saved
            // lines, then live entries from the observable
            // push channel.
            let mut subscription = engine.logger().subscribe();
            let saved: Vec<(i32, String)> = engine
                .logger()
                .entries()
                .iter()
                .map(|e| (log_level_proto(e.level), e.payload()))
                .collect();
            let mut out = Vec::new();
            for (level, message) in &saved {
                let mut entry = Vec::new();
                pw::int32(&mut entry, 1, *level);
                pw::string(&mut entry, 2, message);
                pw::message(&mut out, 1, &entry);
            }
            pw::boolean(&mut out, 2, true);
            send!(out);
            loop {
                let entry = tokio::select! {
                    entry = subscription.recv() => entry,
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {
                        if tx.is_closed() {
                            return (GRPC_OK, String::new());
                        }
                        continue;
                    }
                };
                match entry {
                    Ok(entry) => {
                        let mut out = Vec::new();
                        let mut item = Vec::new();
                        pw::int32(&mut item, 1, log_level_proto(entry.level));
                        pw::string(&mut item, 2, &entry.payload());
                        pw::message(&mut out, 1, &item);
                        pw::boolean(&mut out, 2, false);
                        send!(out);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return (GRPC_OK, String::new());
                    }
                }
            }
        }
        "SubscribeStatus" => {
            let interval = api_interval(&request);
            let (mut last_up, mut last_down) = engine.traffic_totals();
            send!(api_status_message(&engine, 0, 0));
            loop {
                if !api_sleep_or_closed(&tx, interval).await {
                    return (GRPC_OK, String::new());
                }
                let (up, down) = engine.traffic_totals();
                let message = api_status_message(
                    &engine,
                    up as i64 - last_up as i64,
                    down as i64 - last_down as i64,
                );
                last_up = up;
                last_down = down;
                send!(message);
            }
        }
        "SubscribeGroups" | "SubscribeOutbounds" | "SubscribeUSBIPServerStatus" => {
            let build = |engine: &Engine| match method.as_str() {
                "SubscribeGroups" => api_groups_message(engine),
                "SubscribeOutbounds" => api_outbounds_message(engine),
                _ => api_usbip_status_message(engine),
            };
            let mut last = build(&engine);
            send!(last.clone());
            loop {
                if !api_sleep_or_closed(&tx, Duration::from_millis(250)).await {
                    return (GRPC_OK, String::new());
                }
                let current = build(&engine);
                if current != last {
                    last = current.clone();
                    send!(current);
                }
            }
        }
        "SubscribeClashMode" => {
            if engine.clash_mode_list().is_empty() {
                // daemon: codes.NotFound "clash mode not available"
                // when no clash mode is configured. This runtime
                // always has a mode list (Rule default), so this
                // is only a guard.
                return (GRPC_NOT_FOUND, "clash mode not available".into());
            }
            let mut last = String::new();
            loop {
                let mode = engine.clash_mode();
                if mode != last {
                    last = mode.clone();
                    let mut out = Vec::new();
                    pw::string(&mut out, 3, &mode);
                    send!(out);
                }
                if !api_sleep_or_closed(&tx, Duration::from_millis(250)).await {
                    return (GRPC_OK, String::new());
                }
            }
        }
        "SubscribeConnections" => {
            let interval = api_interval(&request);
            // daemon buildInitialConnectionState: NEW events +
            // reset. Closed-connection history is not kept by
            // this runtime, so only active connections appear.
            let mut snapshots: HashMap<String, ApiConnSnapshot> = HashMap::new();
            let mut initial = Vec::new();
            {
                let connections = engine.connections.lock().unwrap();
                let mut infos: Vec<_> = connections.values().cloned().collect();
                infos.sort_by(|a, b| a.id.cmp(&b.id));
                for info in infos {
                    let proto = api_connection_proto(&engine, &info);
                    let event = api_connection_event(0, &info.id, Some(&proto), 0, 0, 0);
                    pw::message(&mut initial, 1, &event);
                    snapshots.insert(
                        info.id.clone(),
                        ApiConnSnapshot {
                            uplink: info.upload.load(Ordering::Relaxed) as i64,
                            downlink: info.download.load(Ordering::Relaxed) as i64,
                            had_traffic: false,
                            info: info.clone(),
                        },
                    );
                }
            }
            pw::boolean(&mut initial, 2, true);
            send!(initial);
            loop {
                if !api_sleep_or_closed(&tx, interval).await {
                    return (GRPC_OK, String::new());
                }
                // daemon buildTrafficUpdates.
                let mut events: Vec<Vec<u8>> = Vec::new();
                let infos: Vec<_> = {
                    let connections = engine.connections.lock().unwrap();
                    let mut infos: Vec<_> = connections.values().cloned().collect();
                    infos.sort_by(|a, b| a.id.cmp(&b.id));
                    infos
                };
                let active: std::collections::HashSet<&str> =
                    infos.iter().map(|i| i.id.as_str()).collect();
                for info in &infos {
                    let up = info.upload.load(Ordering::Relaxed) as i64;
                    let down = info.download.load(Ordering::Relaxed) as i64;
                    match snapshots.get_mut(&info.id) {
                        None => {
                            let proto = api_connection_proto(&engine, info);
                            events.push(api_connection_event(0, &info.id, Some(&proto), 0, 0, 0));
                            snapshots.insert(
                                info.id.clone(),
                                ApiConnSnapshot {
                                    uplink: up,
                                    downlink: down,
                                    had_traffic: false,
                                    info: info.clone(),
                                },
                            );
                        }
                        Some(snapshot) => {
                            let up_delta = up - snapshot.uplink;
                            let down_delta = down - snapshot.downlink;
                            if up_delta > 0 || down_delta > 0 {
                                snapshot.uplink = up;
                                snapshot.downlink = down;
                                snapshot.had_traffic = true;
                                events.push(api_connection_event(
                                    1, &info.id, None, up_delta, down_delta, 0,
                                ));
                            } else if snapshot.had_traffic {
                                snapshot.uplink = up;
                                snapshot.downlink = down;
                                snapshot.had_traffic = false;
                                events.push(api_connection_event(1, &info.id, None, 0, 0, 0));
                            }
                        }
                    }
                }
                let closed_ids: Vec<String> = snapshots
                    .keys()
                    .filter(|id| !active.contains(id.as_str()))
                    .cloned()
                    .collect();
                for id in closed_ids {
                    let snapshot = snapshots.remove(&id).unwrap();
                    let closed_at = unix_now() as i64 * 1000;
                    // Final copy with closing totals +
                    // Connection.closedAt (13).
                    let mut proto = api_connection_proto(&engine, &snapshot.info);
                    pw::int64(&mut proto, 13, closed_at);
                    events.push(api_connection_event(2, &id, Some(&proto), 0, 0, closed_at));
                }
                if !events.is_empty() {
                    let mut out = Vec::new();
                    for event in events {
                        pw::message(&mut out, 1, &event);
                    }
                    send!(out);
                }
            }
        }
        "SubscribeNotifications" => {
            // No notification source calls SendNotification in
            // this runtime; the stream stays open like the
            // official one with no events.
            api_sleep_or_closed(&tx, Duration::from_secs(3600)).await;
            (GRPC_OK, String::new())
        }
        "SubscribeOpenConnectStatus" | "SubscribeOpenVPNStatus" | "SubscribeIKEv2Status" => {
            let endpoint_type = match method.as_str() {
                "SubscribeOpenConnectStatus" => "openconnect",
                "SubscribeOpenVPNStatus" => "openvpn-client",
                _ => "ikev2-client",
            };
            // Official subscribeEndpointStatus sends the current
            // status immediately, then on change (poll + dedupe
            // here; the engine records transitions).
            let mut last = api_endpoint_status_message(&engine, endpoint_type);
            send!(last.clone());
            loop {
                if !api_sleep_or_closed(&tx, Duration::from_millis(500)).await {
                    return (GRPC_OK, String::new());
                }
                let next = api_endpoint_status_message(&engine, endpoint_type);
                if next != last {
                    last = next;
                    send!(last.clone());
                }
            }
        }
        "SubscribeTailscaleStatus" | "SubscribeTaildropInbox" => {
            let configured = engine
                .options
                .endpoints
                .iter()
                .any(|e| e.type_name() == "tailscale");
            if configured {
                return (
                    GRPC_UNIMPLEMENTED,
                    format!(
                        "method {method} unimplemented in sing-box-rust api service: \
                         tailscale endpoint runtime is not ported (tsnet)"
                    ),
                );
            }
            // Official taildrop nil provider: one empty update,
            // then block.
            send!(Vec::new());
            api_sleep_or_closed(&tx, Duration::from_secs(3600)).await;
            (GRPC_OK, String::new())
        }
        "ProvideUSBDevices" => {
            // Reached via gRPC-Web (single request message);
            // native h2 and the websocket bridge feed the bidi
            // stream directly.
            let (client_tx, client_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            if !request.is_empty() {
                let _ = client_tx.send(request.clone()).await;
            }
            drop(client_tx);
            api_provide_usb_devices(engine.clone(), client_rx, tx.clone()).await
        }
        "StartSTUNTest" => return api_stun_test(&engine, &request, &tx).await,
        "StartNetworkQualityTest" => return api_network_quality_test(&engine, &request, &tx).await,
        "StartTailscalePing" | "DownloadTaildropFile" => {
            let tag = api_request_endpoint_tag(&request);
            match api_resolve_tailscale_provider(&engine, &tag) {
                Err((code, message)) => (code, message),
                Ok(()) => (
                    GRPC_UNIMPLEMENTED,
                    format!(
                        "method {method} unimplemented in sing-box-rust api service: \
                         tailscale endpoint runtime is not ported (tsnet)"
                    ),
                ),
            }
        }
        "Watch" => {
            // grpc.health.v1.Health/Watch: SERVING, then block.
            let mut out = Vec::new();
            pw::int32(&mut out, 1, 1);
            send!(out);
            api_sleep_or_closed(&tx, Duration::from_secs(3600)).await;
            (GRPC_OK, String::new())
        }
        _ => (
            GRPC_UNIMPLEMENTED,
            format!("method {method} unimplemented in sing-box-rust api service"),
        ),
    }
}

// ---- websocket framing (RFC 6455; shared by the api
// grpc-websockets bridge and the ocm relay) ----

struct WsFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

/// Read one frame; `buffered` carries bytes read past the
/// HTTP upgrade head / previous frame. None on EOF, protocol
/// error, or a payload over `max_payload`.
async fn ws_read_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buffered: &mut Vec<u8>,
    max_payload: usize,
) -> Option<WsFrame> {
    async fn fill<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
        buffered: &mut Vec<u8>,
        count: usize,
    ) -> bool {
        let mut chunk = [0u8; 16384];
        while buffered.len() < count {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => buffered.extend_from_slice(&chunk[..n]),
            }
        }
        true
    }
    if !fill(reader, buffered, 2).await {
        return None;
    }
    let fin = buffered[0] & 0x80 != 0;
    let opcode = buffered[0] & 0x0f;
    let masked = buffered[1] & 0x80 != 0;
    let mut length = (buffered[1] & 0x7f) as usize;
    let mut header_len = 2;
    if length == 126 {
        if !fill(reader, buffered, 4).await {
            return None;
        }
        length = u16::from_be_bytes([buffered[2], buffered[3]]) as usize;
        header_len = 4;
    } else if length == 127 {
        if !fill(reader, buffered, 10).await {
            return None;
        }
        length = u64::from_be_bytes(buffered[2..10].try_into().unwrap()) as usize;
        header_len = 10;
    }
    if length > max_payload || (opcode >= 8 && (!fin || length > 125)) {
        return None;
    }
    let mask_len = if masked { 4 } else { 0 };
    if !fill(reader, buffered, header_len + mask_len + length).await {
        return None;
    }
    let mask: Vec<u8> = buffered[header_len..header_len + mask_len].to_vec();
    let mut payload: Vec<u8> =
        buffered[header_len + mask_len..header_len + mask_len + length].to_vec();
    buffered.drain(..header_len + mask_len + length);
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Some(WsFrame {
        fin,
        opcode,
        payload,
    })
}

fn ws_encode_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    let mask_bit = if mask { 0x80 } else { 0 };
    if payload.len() < 126 {
        out.push(mask_bit | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask {
        let key = random_bytes::<4>();
        out.extend_from_slice(&key);
        out.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ key[index % 4]),
        );
    } else {
        out.extend_from_slice(payload);
    }
    out
}

fn ws_accept_key(key: &str) -> String {
    use sha1::Digest as _;
    let mut hasher = sha1::Sha1::new();
    hasher.update(key.trim().as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&hasher.finalize())
}

/// gRPC-Web over websocket (`service/api/web_bridge_websocket.go`):
/// subprotocol `grpc-websockets`, first binary message is the
/// request metadata (MIME header block), later binary messages
/// are `0 || body` or a single `1` half-close byte; the server
/// replies with a header metadata frame, gRPC-Web data frames
/// and a trailer metadata frame, pinging every 30s. Read
/// limit 4MiB per message.
async fn handle_api_websocket(
    engine: Arc<Engine>,
    stream: BoxStream,
    service: Arc<option::Service>,
    request: HttpRequest,
    rest: Vec<u8>,
    cors: &[(String, String)],
) {
    let Some(key) = request.header("sec-websocket-key") else {
        return;
    };
    let mut head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: grpc-websockets\r\n",
        ws_accept_key(key)
    );
    for (name, value) in cors {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    if write_half.write_all(head.as_bytes()).await.is_err() || write_half.flush().await.is_err() {
        return;
    }
    let mut buffered = rest;
    // Reassemble one (possibly fragmented) binary message.
    async fn next_message<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
        buffered: &mut Vec<u8>,
    ) -> Option<(u8, Vec<u8>)> {
        let mut opcode = 0u8;
        let mut payload = Vec::new();
        loop {
            let frame = ws_read_frame(reader, buffered, 1 << 22).await?;
            match frame.opcode {
                8 => return None,
                9 | 10 => continue,
                0 => payload.extend_from_slice(&frame.payload),
                op => {
                    opcode = op;
                    payload = frame.payload;
                }
            }
            if frame.fin {
                return Some((opcode, payload));
            }
            if payload.len() > 1 << 22 {
                return None;
            }
        }
    }
    let Some((opcode, first)) = next_message(&mut read_half, &mut buffered).await else {
        return;
    };
    if opcode != 2 {
        return;
    }
    // Metadata header block (parseWebSocketHeader).
    let metadata_text = String::from_utf8_lossy(&first).into_owned();
    let mut metadata: HashMap<String, String> = HashMap::new();
    for line in metadata_text.lines() {
        if let Some((name, value)) = line.split_once(':') {
            metadata.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let authorized = match &service.secret {
        None => true,
        Some(secret) => {
            metadata.get("authorization").map(String::as_str) == Some(&format!("Bearer {secret}"))
        }
    };
    // Body messages until half-close or one complete gRPC
    // frame (server-streaming requests are a single message;
    // the client may keep the socket open afterwards).
    let mut body: Vec<u8> = Vec::new();
    let mut half_closed = false;
    while !half_closed {
        if body.len() >= 5 {
            let len = u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
            if body.len() >= 5 + len {
                break;
            }
        }
        match next_message(&mut read_half, &mut buffered).await {
            Some((2, message)) => match message.first() {
                Some(0) => body.extend_from_slice(&message[1..]),
                Some(1) => half_closed = true,
                _ => {}
            },
            _ => return,
        }
    }
    let payload = grpc_web_unframe(&body).unwrap_or_default();
    let method = request
        .path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    let known_service = request.path.contains("daemon.StartedService")
        || request.path.contains("grpc.health.v1.Health");
    // Header metadata frame (webSocketResponseWriter.WriteHeader).
    let header_frame = grpc_web_frame(b"Content-Type: application/grpc\r\n", true);
    if write_half
        .write_all(&ws_encode_frame(2, &header_frame, false))
        .await
        .is_err()
    {
        return;
    }
    let _ = write_half.flush().await;
    let (status, message) = if !authorized {
        (GRPC_UNAUTHENTICATED, "invalid authorization".to_string())
    } else if !known_service {
        (
            GRPC_UNIMPLEMENTED,
            format!("unknown service {}", request.path),
        )
    } else if api_is_streaming_method(&method) {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        // ProvideUSBDevices is bidi: client messages keep
        // arriving as websocket data frames.
        let mut usb_client_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>> = None;
        let producer = if method == "ProvideUSBDevices" {
            let (client_tx, client_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            if !payload.is_empty() {
                let _ = client_tx.try_send(payload.clone());
            }
            usb_client_tx = Some(client_tx);
            tokio::spawn(api_provide_usb_devices(engine.clone(), client_rx, tx))
        } else {
            tokio::spawn(api_stream_produce(
                engine.clone(),
                method.clone(),
                payload.clone(),
                tx,
            ))
        };
        let mut usb_buffer: Vec<u8> = Vec::new();
        let mut ping = tokio::time::interval(Duration::from_secs(30));
        ping.tick().await;
        let mut client_gone = false;
        loop {
            tokio::select! {
                item = rx.recv() => {
                    match item {
                        Some(message) => {
                            let frame = grpc_web_frame(&message, false);
                            if write_half.write_all(&ws_encode_frame(2, &frame, false)).await.is_err() {
                                client_gone = true;
                                break;
                            }
                            let _ = write_half.flush().await;
                        }
                        None => break,
                    }
                }
                frame = ws_read_frame(&mut read_half, &mut buffered, 1 << 22) => {
                    match frame {
                        Some(frame) if frame.opcode == 9 => {
                            let pong = ws_encode_frame(10, &frame.payload, false);
                            if write_half.write_all(&pong).await.is_err() {
                                client_gone = true;
                                break;
                            }
                            let _ = write_half.flush().await;
                        }
                        Some(frame) if frame.opcode == 8 => {
                            client_gone = true;
                            break;
                        }
                        Some(frame) if frame.opcode == 2 => {
                            // Bidi client data (grpc-websockets:
                            // 0=data, 1=half-close).
                            match frame.payload.first() {
                                Some(0) => {
                                    usb_buffer.extend_from_slice(&frame.payload[1..]);
                                    loop {
                                        if usb_buffer.len() < 5 {
                                            break;
                                        }
                                        let len = u32::from_be_bytes(
                                            usb_buffer[1..5].try_into().unwrap(),
                                        ) as usize;
                                        if usb_buffer.len() < 5 + len {
                                            break;
                                        }
                                        let message =
                                            usb_buffer[5..5 + len].to_vec();
                                        usb_buffer.drain(..5 + len);
                                        if let Some(client_tx) = &usb_client_tx {
                                            let _ = client_tx.try_send(message);
                                        }
                                    }
                                }
                                Some(1) => {
                                    usb_client_tx = None;
                                }
                                _ => {}
                            }
                        }
                        Some(_) => {}
                        None => {
                            client_gone = true;
                            break;
                        }
                    }
                }
                _ = ping.tick() => {
                    if write_half.write_all(&ws_encode_frame(9, &[], false)).await.is_err() {
                        client_gone = true;
                        break;
                    }
                    let _ = write_half.flush().await;
                }
            }
        }
        drop(rx);
        let result = producer.await.unwrap_or((GRPC_OK, String::new()));
        if client_gone {
            return;
        }
        result
    } else {
        let (status, message, response) =
            if request.path.contains("grpc.health.v1.Health") && method == "Check" {
                let mut out = Vec::new();
                proto_wire::int32(&mut out, 1, 1);
                (GRPC_OK, String::new(), out)
            } else {
                api_dispatch(&engine, &method, &payload).await
            };
        if status == GRPC_OK {
            let frame = grpc_web_frame(&response, false);
            if write_half
                .write_all(&ws_encode_frame(2, &frame, false))
                .await
                .is_err()
            {
                return;
            }
            let _ = write_half.flush().await;
        }
        (status, message)
    };
    // Trailer metadata frame + normal close (1000).
    let trailer = format!("grpc-status: {status}\r\ngrpc-message: {message}\r\n");
    let trailer_frame = grpc_web_frame(trailer.as_bytes(), true);
    let _ = write_half
        .write_all(&ws_encode_frame(2, &trailer_frame, false))
        .await;
    let _ = write_half
        .write_all(&ws_encode_frame(8, &1000u16.to_be_bytes(), false))
        .await;
    let _ = write_half.flush().await;
}

/// One flushed HTTP/1.1 chunk carrying a gRPC-Web frame
/// (base64 per flush in text mode, web_bridge.go
/// base64ResponseWriter.Flush).
async fn write_grpc_web_chunk(stream: &mut BoxStream, frame: Vec<u8>, text_mode: bool) -> bool {
    let body = if text_mode {
        base64_encode(&frame).into_bytes()
    } else {
        frame
    };
    let mut chunk = format!("{:x}\r\n", body.len()).into_bytes();
    chunk.extend_from_slice(&body);
    chunk.extend_from_slice(b"\r\n");
    stream.write_all(&chunk).await.is_ok() && stream.flush().await.is_ok()
}

async fn handle_api(engine: Arc<Engine>, mut stream: BoxStream, service: Arc<option::Service>) {
    let Some((request, rest)) = read_http_request(&mut stream, 4 * 1024 * 1024).await else {
        return;
    };
    // service/api/server.go CORS.
    let origin = request.header("origin").unwrap_or_default().to_string();
    let allowed_origins = if service.access_control_allow_origin.is_empty() {
        vec!["*".to_string()]
    } else {
        service.access_control_allow_origin.clone()
    };
    let mut cors: Vec<(String, String)> = Vec::new();
    if allowed_origins.iter().any(|o| o == "*") {
        cors.push(("Access-Control-Allow-Origin".into(), "*".into()));
    } else if allowed_origins.iter().any(|o| o == &origin) {
        cors.push(("Access-Control-Allow-Origin".into(), origin.clone()));
    }
    cors.push((
        "Access-Control-Allow-Methods".into(),
        "GET, POST, OPTIONS".into(),
    ));
    cors.push((
        "Access-Control-Allow-Headers".into(),
        "Content-Type, Authorization, X-Grpc-Web, X-User-Agent, Grpc-Timeout".into(),
    ));
    cors.push((
        "Access-Control-Expose-Headers".into(),
        "Grpc-Status, Grpc-Message, Grpc-Status-Details-Bin".into(),
    ));
    if service.access_control_allow_private_network {
        cors.push(("Access-Control-Allow-Private-Network".into(), "true".into()));
    }
    cors.push(("Access-Control-Max-Age".into(), "300".into()));
    if request.method == "OPTIONS" {
        write_http_response(&mut stream, 204, "text/plain", b"", &cors).await;
        return;
    }
    // web_bridge.go ServeHTTP order: websocket bridge first.
    let is_websocket_grpc = request.header("upgrade").is_some_and(|v| {
        v.split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("websocket"))
    }) && request
        .header("sec-websocket-protocol")
        .is_some_and(|v| v.split(',').any(|t| t.trim() == "grpc-websockets"));
    if is_websocket_grpc {
        handle_api_websocket(engine, stream, service, request, rest, &cors).await;
        return;
    }
    let content_type = request
        .header("content-type")
        .unwrap_or_default()
        .to_string();
    if request.method == "POST" && content_type.starts_with("application/grpc-web") {
        // daemon auth interceptor: Bearer secret when configured.
        let authorized = match &service.secret {
            None => true,
            Some(secret) => request.header("authorization") == Some(&format!("Bearer {secret}")),
        };
        let text_mode = content_type.contains("grpc-web-text");
        let body = if text_mode {
            base64_decode(&String::from_utf8_lossy(&request.body)).unwrap_or_default()
        } else {
            request.body.clone()
        };
        let payload = grpc_web_unframe(&body).unwrap_or_default();
        // Path: /daemon.StartedService/<Method> or
        // /grpc.health.v1.Health/Check.
        let method = request
            .path
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string();
        let method = method.as_str();
        if api_is_streaming_method(method) {
            // Server streaming over gRPC-Web: chunked body,
            // one flushed chunk per gRPC frame, trailer frame
            // last (web_bridge.go webResponseWriter).
            let known_service = request.path.contains("daemon.StartedService")
                || request.path.contains("grpc.health.v1.Health");
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            let producer = if authorized && known_service {
                Some(tokio::spawn(api_stream_produce(
                    engine.clone(),
                    method.to_string(),
                    payload.clone(),
                    tx,
                )))
            } else {
                drop(tx);
                None
            };
            let out_type = if text_mode {
                "application/grpc-web-text"
            } else {
                "application/grpc-web+proto"
            };
            let mut head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {out_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
            );
            for (name, value) in &cors {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str("\r\n");
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            while let Some(message) = rx.recv().await {
                if !write_grpc_web_chunk(&mut stream, grpc_web_frame(&message, false), text_mode)
                    .await
                {
                    break;
                }
            }
            drop(rx);
            let (status, message) = match producer {
                Some(producer) => producer.await.unwrap_or((GRPC_OK, String::new())),
                None if !authorized => (GRPC_UNAUTHENTICATED, "invalid authorization".to_string()),
                None => (
                    GRPC_UNIMPLEMENTED,
                    format!("unknown service {}", request.path),
                ),
            };
            let trailer = format!("grpc-status: {status}\r\ngrpc-message: {message}\r\n");
            let _ = write_grpc_web_chunk(
                &mut stream,
                grpc_web_frame(trailer.as_bytes(), true),
                text_mode,
            )
            .await;
            let _ = stream.write_all(b"0\r\n\r\n").await;
            let _ = stream.flush().await;
            return;
        }
        let (status, message, response) = if !authorized {
            (
                GRPC_UNAUTHENTICATED,
                "invalid authorization".to_string(),
                Vec::new(),
            )
        } else if request.path.contains("grpc.health.v1.Health") && method == "Check" {
            // HealthCheckResponse{status=1 SERVING=1}
            let mut out = Vec::new();
            proto_wire::int32(&mut out, 1, 1);
            (GRPC_OK, String::new(), out)
        } else if request.path.contains("daemon.StartedService") {
            api_dispatch(&engine, method, &payload).await
        } else {
            (
                GRPC_UNIMPLEMENTED,
                format!("unknown service {}", request.path),
                Vec::new(),
            )
        };
        let mut framed = Vec::new();
        if status == GRPC_OK {
            framed.extend_from_slice(&grpc_web_frame(&response, false));
        }
        let trailer = format!("grpc-status: {status}\r\ngrpc-message: {message}\r\n");
        framed.extend_from_slice(&grpc_web_frame(trailer.as_bytes(), true));
        let (out_body, out_type) = if text_mode {
            (
                base64_encode(&framed).into_bytes(),
                "application/grpc-web-text",
            )
        } else {
            (framed, "application/grpc-web+proto")
        };
        write_http_response(&mut stream, 200, out_type, &out_body, &cors).await;
        return;
    }
    // service/api/server.go: observability handler mounted
    // at /observability/v1 with Bearer secret auth.
    if request.path == "/observability/v1" || request.path.starts_with("/observability/v1/") {
        engine
            .handle_observability_api(
                &mut stream,
                service.secret.as_deref(),
                &request.method,
                &request.path,
                &request.query,
                request.header("authorization"),
            )
            .await;
        return;
    }
    // Dashboard static files (service/api/dashboard.go):
    // /dashboard/ prefix, root redirects there.
    if service.dashboard_enabled {
        if request.path == "/" || request.path == "/dashboard" {
            let mut headers = cors.clone();
            headers.push(("Location".into(), "/dashboard/".into()));
            write_http_response(&mut stream, 302, "text/plain", b"", &headers).await;
            return;
        }
        {
            let dir = dashboard_dir(&service);
            let relative = request
                .path
                .strip_prefix("/dashboard/")
                .unwrap_or_else(|| request.path.trim_start_matches('/'));
            let relative = if relative.is_empty() {
                "index.html"
            } else {
                relative
            };
            if !relative.contains("..") {
                let path = std::path::Path::new(&dir).join(relative);
                if let Ok(content) = std::fs::read(&path) {
                    let content_type = match path.extension().and_then(|e| e.to_str()) {
                        Some("html") => "text/html",
                        Some("js") => "text/javascript",
                        Some("css") => "text/css",
                        Some("json") => "application/json",
                        _ => "application/octet-stream",
                    };
                    write_http_response(&mut stream, 200, content_type, &content, &cors).await;
                    return;
                }
            }
        }
    }
    write_http_response(
        &mut stream,
        404,
        "text/plain",
        b"404 page not found\n",
        &cors,
    )
    .await;
}

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 0xf) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let value = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for (i, b) in chunk.iter().enumerate() {
            if *b == b'=' {
                pad += 1;
            } else {
                vals[i] = value(*b)?;
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 && chunk.len() > 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 && chunk.len() > 3 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Some(out)
}

// ---- api dashboard download (service/api/dashboard.go) ----

const DEFAULT_DASHBOARD_URL: &str =
    "https://github.com/SagerNet/sing-box-dashboard/archive/refs/heads/gh-pages.zip";

fn dashboard_dir(service: &option::Service) -> String {
    let path = service
        .dashboard_path
        .clone()
        .unwrap_or_else(|| "dashboard".to_string());
    // os.ExpandEnv subset: $VAR and ${VAR}.
    let mut out = String::new();
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            let braced = chars.peek() == Some(&'{');
            if braced {
                chars.next();
            }
            let mut name = String::new();
            while let Some(&next) = chars.peek() {
                if next.is_ascii_alphanumeric() || next == '_' {
                    name.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            if braced && chars.peek() == Some(&'}') {
                chars.next();
            }
            out.push_str(&std::env::var(&name).unwrap_or_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// dashboard loadState: Empty / Managed (.etag present) /
/// UserProvided (files without .etag).
fn dashboard_state(dir: &str) -> (u8, String, Option<std::time::SystemTime>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries.count(),
        Err(_) => return (0, String::new(), None),
    };
    if entries == 0 {
        return (0, String::new(), None);
    }
    let etag_path = std::path::Path::new(dir).join(".etag");
    match std::fs::read_to_string(&etag_path) {
        Ok(etag) => {
            let modified = std::fs::metadata(&etag_path)
                .and_then(|m| m.modified())
                .ok();
            (1, etag.trim().to_string(), modified)
        }
        Err(_) => (2, String::new(), None),
    }
}

async fn dashboard_fetch(
    engine: &Arc<Engine>,
    service: &option::Service,
    dir: &str,
    etag: &str,
) -> Result<String, CoreError> {
    let url = service
        .dashboard_download_url
        .clone()
        .unwrap_or_else(|| DEFAULT_DASHBOARD_URL.to_string());
    engine.log(
        LogLevel::Info,
        format!("dashboard: updating dashboard from URL: {url}"),
    );
    let client = engine
        .resolve_http_client_direct(&service.dashboard_http_client)
        .map_err(|e| msg(format!("create dashboard http client: {e}")))?;
    let response = engine.http_get(&url, None, etag, &client).await?;
    match response.status {
        200 => {}
        304 => {
            let _ = std::fs::write(std::path::Path::new(dir).join(".etag"), etag);
            engine.log(LogLevel::Info, "dashboard: not modified".to_string());
            return Ok(etag.to_string());
        }
        other => return Err(msg(format!("unexpected status: {other}"))),
    }
    extract_zip_dir(dir, &response.body, &response.etag, "dashboard")?;
    engine.log(LogLevel::Info, "dashboard: updated".to_string());
    Ok(response.etag)
}

/// Minimal zip extraction (archive/zip): central directory,
/// stored + deflate entries, single-top-directory trim,
/// path traversal rejection, atomic dir swap via .tmp. Shared by
/// the api dashboard (service/api/dashboard.go) and clash_api
/// external UI (experimental/clashapi/server.go) downloads; the
/// extracted `.etag` file marks the directory as managed.
pub(crate) fn extract_zip_dir(
    dir: &str,
    body: &[u8],
    etag: &str,
    label: &str,
) -> Result<(), CoreError> {
    let entries = zip_entries(body, label)?;
    let trim_dir = zip_single_directory(&entries);
    let temp_dir = format!("{dir}.tmp");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir)?;
    let extract = || -> Result<(), CoreError> {
        for entry in &entries {
            if entry.name.ends_with('/') {
                continue;
            }
            let mut parts: Vec<&str> = entry.name.split('/').collect();
            if trim_dir {
                parts.drain(..1);
            }
            if parts.is_empty() {
                continue;
            }
            if parts
                .iter()
                .any(|p| *p == ".." || *p == "." || p.is_empty())
            {
                return Err(msg(format!(
                    "invalid {label} archive entry: {}",
                    entry.name
                )));
            }
            let save_path = std::path::Path::new(&temp_dir).join(parts.join("/"));
            if let Some(parent) = save_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&save_path, zip_entry_data(body, entry, label)?)?;
        }
        std::fs::write(std::path::Path::new(&temp_dir).join(".etag"), etag)?;
        Ok(())
    };
    if let Err(e) = extract() {
        let _ = std::fs::remove_dir_all(&temp_dir);
        return Err(e);
    }
    let _ = std::fs::remove_dir_all(dir);
    std::fs::rename(&temp_dir, dir)?;
    Ok(())
}

struct ZipEntry {
    name: String,
    method: u16,
    compressed_size: usize,
    local_offset: usize,
}

fn zip_entries(body: &[u8], label: &str) -> Result<Vec<ZipEntry>, CoreError> {
    // End of central directory record (scan last 64KiB).
    let scan = body.len().saturating_sub(65_557);
    let mut eocd = None;
    for i in (scan..body.len().saturating_sub(21)).rev() {
        if body[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| msg(format!("{label} archive: not a zip file")))?;
    let count = u16::from_le_bytes(body[eocd + 10..eocd + 12].try_into().unwrap()) as usize;
    let mut pos = u32::from_le_bytes(body[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let mut entries = Vec::new();
    for _ in 0..count {
        if pos + 46 > body.len() || body[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(msg(format!("{label} archive: bad central directory")));
        }
        let method = u16::from_le_bytes(body[pos + 10..pos + 12].try_into().unwrap());
        let compressed_size =
            u32::from_le_bytes(body[pos + 20..pos + 24].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(body[pos + 28..pos + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(body[pos + 30..pos + 32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(body[pos + 32..pos + 34].try_into().unwrap()) as usize;
        let local_offset =
            u32::from_le_bytes(body[pos + 42..pos + 46].try_into().unwrap()) as usize;
        let name = String::from_utf8_lossy(&body[pos + 46..pos + 46 + name_len]).into_owned();
        entries.push(ZipEntry {
            name,
            method,
            compressed_size,
            local_offset,
        });
        pos += 46 + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

fn zip_entry_data(body: &[u8], entry: &ZipEntry, label: &str) -> Result<Vec<u8>, CoreError> {
    let pos = entry.local_offset;
    if pos + 30 > body.len() || body[pos..pos + 4] != [0x50, 0x4b, 0x03, 0x04] {
        return Err(msg(format!("{label} archive: bad local header")));
    }
    let name_len = u16::from_le_bytes(body[pos + 26..pos + 28].try_into().unwrap()) as usize;
    let extra_len = u16::from_le_bytes(body[pos + 28..pos + 30].try_into().unwrap()) as usize;
    let start = pos + 30 + name_len + extra_len;
    let end = start + entry.compressed_size;
    if end > body.len() {
        return Err(msg(format!("{label} archive: truncated entry")));
    }
    match entry.method {
        0 => Ok(body[start..end].to_vec()),
        8 => {
            use std::io::Read;
            let mut decoder = flate2::read::DeflateDecoder::new(&body[start..end]);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|e| msg(format!("{label} archive: inflate: {e}")))?;
            Ok(out)
        }
        other => Err(msg(format!(
            "{label} archive: unsupported compression method {other}"
        ))),
    }
}

fn zip_single_directory(entries: &[ZipEntry]) -> bool {
    let mut dir_name = "";
    for entry in entries {
        if entry.name.ends_with('/') {
            continue;
        }
        let parts: Vec<&str> = entry.name.split('/').collect();
        if parts.len() < 2 {
            return false;
        }
        if dir_name.is_empty() {
            dir_name = parts[0];
        } else if dir_name != parts[0] {
            return false;
        }
    }
    !dir_name.is_empty()
}

/// dashboard start + loopUpdate.
fn start_dashboard(engine: &Arc<Engine>, service: &option::Service) {
    if !service.dashboard_enabled {
        return;
    }
    let dir = dashboard_dir(service);
    let (status, etag, modified) = dashboard_state(&dir);
    if status == 2 {
        engine.log(
            LogLevel::Info,
            format!("dashboard: serving user-provided files at {dir}, auto-update disabled"),
        );
        return;
    }
    let interval = service
        .dashboard_update_interval
        .as_deref()
        .and_then(option::parse_duration)
        .filter(|d| !d.is_zero())
        .unwrap_or_else(|| Duration::from_secs(24 * 3600));
    let engine = engine.clone();
    let service = service.clone();
    tokio::spawn(async move {
        let mut etag = etag;
        let mut next_update = if status == 1 {
            modified
                .and_then(|m| m.elapsed().ok())
                .map(|elapsed| std::time::Instant::now() + interval.saturating_sub(elapsed))
                .unwrap_or_else(std::time::Instant::now)
        } else {
            std::time::Instant::now()
        };
        loop {
            let now = std::time::Instant::now();
            if now < next_update {
                tokio::time::sleep(next_update - now).await;
            }
            match dashboard_fetch(&engine, &service, &dir, &etag).await {
                Ok(new_etag) => etag = new_etag,
                Err(e) => engine.log(LogLevel::Error, format!("update dashboard: {e}")),
            }
            next_update = std::time::Instant::now() + interval;
        }
    });
}

/// Stream with a peeked prefix replayed before the inner
/// stream (h2c preface detection for native gRPC).
struct PrefixStream {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: BoxStream,
}

impl tokio::io::AsyncRead for PrefixStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            let position = self.prefix.position();
            let remaining = &self.prefix.get_ref()[position as usize..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.prefix.set_position(position + n as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Native gRPC over HTTP/2 (h2c or TLS h2 ALPN): same
/// StartedService dispatch as gRPC-Web, grpc-status trailers.
async fn handle_api_h2(engine: Arc<Engine>, stream: PrefixStream, service: Arc<option::Service>) {
    let mut builder = h2::server::Builder::new();
    builder.enable_connect_protocol();
    let Ok(mut connection) = builder.handshake(stream).await else {
        return;
    };
    // Per-request tasks: the accept loop keeps polling the
    // connection, which is what flushes streaming responses
    // (handling inline would deadlock server-streaming).
    while let Some(request) = connection.accept().await {
        let Ok((request, respond)) = request else {
            break;
        };
        let engine = engine.clone();
        let service = service.clone();
        tokio::spawn(handle_api_h2_request(engine, request, respond, service));
    }
}

async fn handle_api_h2_request(
    engine: Arc<Engine>,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    service: Arc<option::Service>,
) {
    let path = request.uri().path().to_string();
    let authorized = match &service.secret {
        None => true,
        Some(secret) => {
            request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                == Some(&format!("Bearer {secret}"))
        }
    };
    let mut body = request.into_body();
    let mut raw = Vec::new();
    while let Some(chunk) = body.data().await {
        let Ok(chunk) = chunk else { break };
        let _ = body.flow_control().release_capacity(chunk.len());
        raw.extend_from_slice(&chunk);
        // Server-streaming requests are one message; do not
        // wait for a half-close bidi clients never send.
        if raw.len() >= 5 {
            let len = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
            if raw.len() >= 5 + len {
                break;
            }
        }
    }
    let payload = grpc_web_unframe(&raw).unwrap_or_default();
    let method = path.rsplit('/').next().unwrap_or_default().to_string();
    let method = method.as_str();
    if api_is_streaming_method(method) {
        // Native gRPC server streaming: one DATA frame per
        // message, grpc-status in trailers.
        let known_service =
            path.contains("daemon.StartedService") || path.contains("grpc.health.v1.Health");
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let producer = if authorized && known_service && method == "ProvideUSBDevices" {
            // Bidi: keep reading client messages from the
            // request body stream.
            let (client_tx, client_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            if !payload.is_empty() {
                let _ = client_tx.try_send(payload.clone());
            }
            let mut leftover = raw.clone();
            if leftover.len() >= 5 {
                let len = u32::from_be_bytes(leftover[1..5].try_into().unwrap()) as usize;
                if leftover.len() >= 5 + len {
                    leftover.drain(..5 + len);
                } else {
                    leftover.clear();
                }
            } else {
                leftover.clear();
            }
            tokio::spawn(async move {
                let mut buffer = leftover;
                loop {
                    loop {
                        if buffer.len() < 5 {
                            break;
                        }
                        let len = u32::from_be_bytes(buffer[1..5].try_into().unwrap()) as usize;
                        if buffer.len() < 5 + len {
                            break;
                        }
                        let message = buffer[5..5 + len].to_vec();
                        buffer.drain(..5 + len);
                        if client_tx.send(message).await.is_err() {
                            return;
                        }
                    }
                    match body.data().await {
                        Some(Ok(chunk)) => {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            buffer.extend_from_slice(&chunk);
                        }
                        _ => return,
                    }
                }
            });
            Some(tokio::spawn(api_provide_usb_devices(
                engine.clone(),
                client_rx,
                tx,
            )))
        } else if authorized && known_service {
            Some(tokio::spawn(api_stream_produce(
                engine.clone(),
                method.to_string(),
                payload.clone(),
                tx,
            )))
        } else {
            drop(tx);
            None
        };
        let http_response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let Ok(mut send) = respond.send_response(http_response, false) else {
            return;
        };
        while let Some(message) = rx.recv().await {
            if send
                .send_data(bytes::Bytes::from(grpc_web_frame(&message, false)), false)
                .is_err()
            {
                break;
            }
        }
        drop(rx);
        let (status, message) = match producer {
            Some(producer) => producer.await.unwrap_or((GRPC_OK, String::new())),
            None if !authorized => (GRPC_UNAUTHENTICATED, "invalid authorization".to_string()),
            None => (GRPC_UNIMPLEMENTED, format!("unknown service {path}")),
        };
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", status.to_string().parse().unwrap());
        if !message.is_empty() {
            if let Ok(value) = message.parse() {
                trailers.insert("grpc-message", value);
            }
        }
        let _ = send.send_trailers(trailers);
        return;
    }
    let (status, message, response) = if !authorized {
        (
            GRPC_UNAUTHENTICATED,
            "invalid authorization".to_string(),
            Vec::new(),
        )
    } else if path.contains("grpc.health.v1.Health") && method == "Check" {
        let mut out = Vec::new();
        proto_wire::int32(&mut out, 1, 1);
        (GRPC_OK, String::new(), out)
    } else if path.contains("daemon.StartedService") {
        api_dispatch(&engine, method, &payload).await
    } else {
        (
            GRPC_UNIMPLEMENTED,
            format!("unknown service {path}"),
            Vec::new(),
        )
    };
    let http_response = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let Ok(mut send) = respond.send_response(http_response, false) else {
        return;
    };
    if status == GRPC_OK {
        let _ = send.send_data(bytes::Bytes::from(grpc_web_frame(&response, false)), false);
    }
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", status.to_string().parse().unwrap());
    if !message.is_empty() {
        if let Ok(value) = message.parse() {
            trailers.insert("grpc-message", value);
        }
    }
    let _ = send.send_trailers(trailers);
}

/// Peek the h2c client preface; native gRPC clients send
/// "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", browsers/dashboard use
/// HTTP/1.1 on the same port (service/api server.go muxes
/// h2c + HTTP/1.1 similarly).
async fn handle_api_mux(engine: Arc<Engine>, mut stream: BoxStream, service: Arc<option::Service>) {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut prefix = Vec::new();
    let mut chunk = [0u8; 24];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => prefix.extend_from_slice(&chunk[..n]),
        }
        if prefix.len() >= PREFACE.len() || !PREFACE.starts_with(&prefix) {
            break;
        }
    }
    if prefix.starts_with(PREFACE) {
        handle_api_h2(
            engine,
            PrefixStream {
                prefix: std::io::Cursor::new(prefix),
                inner: stream,
            },
            service,
        )
        .await;
    } else {
        let stream: BoxStream = Box::pin(PrefixStream {
            prefix: std::io::Cursor::new(prefix),
            inner: stream,
        });
        handle_api(engine, stream, service).await;
    }
}

async fn start_api(engine: &Arc<Engine>, service: &option::Service) -> Result<(), CoreError> {
    start_dashboard(engine, service);
    let service = Arc::new(service.clone());
    let service_for_handler = service.clone();
    serve_tcp(
        engine,
        &service,
        &["h2", "http/1.1"],
        move |engine, stream, _| {
            let service = service_for_handler.clone();
            async move {
                handle_api_mux(engine, stream, service).await;
            }
        },
    )
    .await?;
    Ok(())
}

// ---- oom-killer (`service/oomkiller`) ----

/// Pressure state (oomkiller policy.go): 0 normal, 1 armed,
/// 2 triggered.
pub struct OomState {
    /// Shared with TUN stacks as their memory-pressure
    /// source (sing-tun StackOptions.MemoryPressure;
    /// armed=1 Warning, triggered=2 Critical).
    pub pressure: Arc<AtomicU8>,
    pub last_usage: AtomicU64,
    pub triggers: AtomicU64,
    pub recorder: Mutex<Option<Arc<OomRecorder>>>,
    /// Host flag: running under an Apple network extension
    /// (policy.go policyModeNetworkExtension, iOS only).
    pub under_network_extension: AtomicBool,
}

impl Default for OomState {
    fn default() -> Self {
        Self {
            pressure: Arc::new(AtomicU8::new(0)),
            last_usage: AtomicU64::new(0),
            triggers: AtomicU64::new(0),
            recorder: Mutex::new(None),
            under_network_extension: AtomicBool::new(false),
        }
    }
}

/// Process RSS from /proc/self/status (Linux/Android).
pub(crate) fn process_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// MemAvailable from /proc/meminfo (Linux/Android).
pub(crate) fn available_memory_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// `service/oomkiller/timer.go` adaptive timer state machine.
/// Pure (sample + clock in, decision out) so the thresholds,
/// growth-rate trigger, reset suppression and interval
/// adaptation are unit-testable without /proc.
pub struct OomTimer {
    memory_limit: u64,
    safety_margin: u64,
    has_safety_margin: bool,
    min_interval: Duration,
    max_interval: Duration,
    state: u8,
    current_interval: Duration,
    baseline: Option<(u64, Instant)>,
    has_reset: bool,
    best_usage_since_reset: u64,
    best_available_since_reset: u64,
}

pub struct OomDecision {
    pub state: u8,
    pub triggered: bool,
    pub rate_triggered: bool,
    pub interval: Duration,
}

impl OomTimer {
    pub fn new(
        memory_limit: u64,
        safety_margin: Option<u64>,
        min_interval: Duration,
        max_interval: Duration,
    ) -> Self {
        let (safety_margin, has_safety_margin) = match safety_margin {
            Some(margin) if margin > 0 => (margin, true),
            _ if memory_limit > 0 => (5 * 1024 * 1024, true),
            _ => (0, false),
        };
        Self {
            memory_limit,
            safety_margin,
            has_safety_margin,
            min_interval,
            max_interval,
            state: 0,
            current_interval: Duration::ZERO,
            baseline: None,
            has_reset: false,
            best_usage_since_reset: 0,
            best_available_since_reset: 0,
        }
    }

    /// computeLimitThresholds: (trigger, armed, resume).
    pub fn limit_thresholds(&self) -> (u64, u64, u64) {
        let trigger_margin = self.safety_margin.min(self.memory_limit);
        let armed_margin = (trigger_margin * 2).min(self.memory_limit);
        let resume_margin = (trigger_margin * 4).min(self.memory_limit);
        (
            self.memory_limit - trigger_margin,
            self.memory_limit - armed_margin,
            self.memory_limit - resume_margin,
        )
    }

    /// availableThresholds: trigger margin is the configured
    /// safety margin, else clamp(usage/4, 32MiB, 128MiB);
    /// armed 2x, resume 4x (compared against available).
    pub fn available_thresholds(&self, usage: u64) -> (u64, u64, u64) {
        let trigger = if self.has_safety_margin {
            self.safety_margin
        } else if usage == 0 {
            32 * 1024 * 1024
        } else {
            (usage / 4).clamp(32 * 1024 * 1024, 128 * 1024 * 1024)
        };
        (trigger, trigger * 2, trigger * 4)
    }

    fn next_state(&self, usage: u64, available: Option<u64>) -> u8 {
        if self.memory_limit > 0 {
            let (trigger, armed, _) = self.limit_thresholds();
            if usage >= trigger {
                2
            } else if usage >= armed {
                1
            } else {
                0
            }
        } else {
            let Some(available) = available else {
                return 0;
            };
            let (trigger, armed, _) = self.available_thresholds(usage);
            if available <= trigger {
                2
            } else if available <= armed {
                1
            } else {
                0
            }
        }
    }

    fn reset_due(&self, usage: u64, available: Option<u64>) -> bool {
        if !self.has_reset {
            return true;
        }
        if self.memory_limit > 0 {
            let (trigger, armed, _) = self.limit_thresholds();
            usage.saturating_sub(self.best_usage_since_reset) >= trigger - armed
        } else {
            let Some(available) = available else {
                return false;
            };
            let (trigger, armed, _) = self.available_thresholds(usage);
            self.best_available_since_reset.saturating_sub(available) >= armed - trigger
        }
    }

    pub fn poll(&mut self, usage: u64, available: Option<u64>, now: Instant) -> OomDecision {
        if self.baseline.is_none() {
            self.baseline = Some((usage, now));
        }
        self.state = self.next_state(usage, available);
        if self.has_reset {
            self.best_usage_since_reset = self.best_usage_since_reset.min(usage);
            if let Some(available) = available {
                self.best_available_since_reset = self.best_available_since_reset.max(available);
            }
        }
        if self.state == 0 {
            if let Some((_, baseline_time)) = self.baseline {
                if now.duration_since(baseline_time) > self.max_interval {
                    self.baseline = None;
                }
            }
        }
        let interval = if self.state != 0 || self.baseline.is_some() {
            self.current_interval = self.min_interval;
            self.min_interval
        } else if self.current_interval.is_zero() {
            self.current_interval = self.max_interval;
            self.max_interval
        } else {
            self.current_interval = (self.current_interval * 2).min(self.max_interval);
            self.current_interval
        };
        let mut triggered = self.state == 2 && self.reset_due(usage, available);
        let mut rate_triggered = false;
        if !triggered && self.memory_limit > 0 && usage < self.memory_limit {
            if let Some((baseline_usage, baseline_time)) = self.baseline {
                if usage > baseline_usage {
                    let elapsed = now.duration_since(baseline_time);
                    if elapsed >= self.min_interval / 2 && !elapsed.is_zero() {
                        let growth = usage - baseline_usage;
                        let rate = growth as f64 / elapsed.as_secs_f64();
                        let headroom = self.memory_limit - usage;
                        let seconds_until_limit = headroom as f64 / rate;
                        let lookahead = (interval * 2).min(Duration::from_secs(1));
                        if seconds_until_limit < lookahead.as_secs_f64() {
                            triggered = true;
                            rate_triggered = true;
                            self.state = 2;
                        }
                    }
                }
            }
        }
        if triggered {
            self.has_reset = true;
            self.best_usage_since_reset = usage;
            self.best_available_since_reset = available.unwrap_or(0);
            // Next poll re-baselines (pendingPressureBaseline
            // is set by the service on reset upstream).
            self.baseline = None;
        }
        OomDecision {
            state: self.state,
            triggered,
            rate_triggered,
            interval,
        }
    }
}

/// Host-driven OOM recorder (`service/oomkiller/recorder.go`
/// subset): when the host sets a base path, samples/state
/// changes/resets append to `oom_draft/{timeline,events}.jsonl`
/// with `metadata.json`; a pre-existing draft is promoted to
/// `oom_reports/<unix>` on setup (PromoteDraft), and
/// write_oom_report copies the current draft there
/// (WriteReport). Heap dumps / Go runtime stats have no Rust
/// equivalent and are omitted.
pub struct OomRecorder {
    pub base_path: std::path::PathBuf,
    last_row: Mutex<Option<(Instant, u8)>>,
}

impl OomRecorder {
    fn draft_path(&self) -> std::path::PathBuf {
        self.base_path.join("oom_draft")
    }

    fn append_jsonl(&self, file: &str, value: &serde_json::Value) {
        use std::io::Write;
        let draft = self.draft_path();
        let _ = std::fs::create_dir_all(&draft);
        if let Ok(mut handle) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(draft.join(file))
        {
            let _ = writeln!(handle, "{value}");
        }
    }

    fn sample(&self, usage: u64, available: Option<u64>, state: u8, connections: usize) {
        let now = Instant::now();
        let mut last = self.last_row.lock().unwrap();
        let due = match *last {
            None => true,
            Some((at, last_state)) => {
                let interval = if state != 0 || last_state != 0 {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(60)
                };
                now.duration_since(at) >= interval
            }
        };
        if !due {
            return;
        }
        *last = Some((now, state));
        drop(last);
        let mut row = serde_json::json!({
            "at": unix_to_rfc3339(unix_now() as i64),
            "state": match state { 1 => "armed", 2 => "triggered", _ => "normal" },
            "memoryBytes": usage,
        });
        if let Some(available) = available {
            row["availableBytes"] = serde_json::json!(available);
        }
        if connections > 0 {
            row["connections"] = serde_json::json!(connections);
        }
        self.append_jsonl("timeline.jsonl", &row);
    }

    fn event(&self, value: serde_json::Value) {
        self.append_jsonl("events.jsonl", &value);
    }

    fn write_report(&self) -> Result<std::path::PathBuf, CoreError> {
        let draft = self.draft_path();
        if !draft.exists() {
            return Err(msg("oom recorder: no draft to report"));
        }
        let reports = self.base_path.join("oom_reports");
        std::fs::create_dir_all(&reports).map_err(|e| msg(format!("oom recorder: {e}")))?;
        let target = reports.join(unix_now().to_string());
        std::fs::create_dir_all(&target).map_err(|e| msg(format!("oom recorder: {e}")))?;
        for entry in std::fs::read_dir(&draft)
            .map_err(|e| msg(format!("oom recorder: {e}")))?
            .flatten()
        {
            let _ = std::fs::copy(entry.path(), target.join(entry.file_name()));
        }
        self.event(serde_json::json!({
            "t": "report",
            "at": unix_to_rfc3339(unix_now() as i64),
        }));
        Ok(target)
    }
}

fn start_oom_killer(engine: &Arc<Engine>, service: &option::Service) -> Result<(), CoreError> {
    // service/oomkiller/timer.go buildTimerConfig validation.
    let parse_interval =
        |value: &Option<String>, name: &str| -> Result<Option<Duration>, CoreError> {
            match value {
                None => Ok(None),
                Some(text) => {
                    let duration = option::parse_duration(text)
                        .ok_or_else(|| msg(format!("oom-killer: invalid {name}")))?;
                    if duration.is_zero() {
                        return Err(msg(format!("{name} must be greater than 0")));
                    }
                    Ok(Some(duration))
                }
            }
        };
    let min_interval = parse_interval(&service.min_interval, "min_interval")?
        .unwrap_or(Duration::from_millis(100));
    let max_interval =
        parse_interval(&service.max_interval, "max_interval")?.unwrap_or(Duration::from_secs(10));
    if max_interval < min_interval {
        return Err(msg(
            "max_interval must be greater than or equal to min_interval",
        ));
    }
    // policy.go resolvePolicyMode: iOS network extension
    // (50MiB) wins, then memory_limit, then available mode.
    let network_extension = cfg!(target_os = "ios")
        && engine
            .oom_state
            .under_network_extension
            .load(Ordering::Relaxed);
    let memory_limit = if network_extension {
        50 * 1024 * 1024
    } else {
        service.memory_limit.unwrap_or(0)
    };
    if memory_limit == 0 && available_memory_bytes().is_none() {
        return Err(msg(
            "memory pressure monitoring is not available on this platform without memory_limit",
        ));
    }
    let state = engine.oom_state.clone();
    let engine = engine.clone();
    let mut timer = OomTimer::new(
        memory_limit,
        service.safety_margin,
        min_interval,
        max_interval,
    );
    tokio::spawn(async move {
        // First poll after min_interval (timer.go startLocked).
        let mut interval = min_interval;
        let mut previous_state = 0u8;
        loop {
            tokio::time::sleep(interval).await;
            let usage = process_rss_bytes().unwrap_or(0);
            let available = if memory_limit == 0 || network_extension {
                available_memory_bytes()
            } else {
                None
            };
            state.last_usage.store(usage, Ordering::Relaxed);
            let decision = timer.poll(usage, available, Instant::now());
            interval = decision.interval;
            state.pressure.store(decision.state, Ordering::Relaxed);
            let recorder = state.recorder.lock().unwrap().clone();
            if let Some(recorder) = &recorder {
                recorder.sample(usage, available, decision.state, 0);
                if decision.state != previous_state {
                    recorder.event(serde_json::json!({
                        "t": "state",
                        "at": unix_to_rfc3339(unix_now() as i64),
                        "state": match decision.state {
                            1 => "armed",
                            2 => "triggered",
                            _ => "normal",
                        },
                        "memoryBytes": usage,
                    }));
                }
            }
            previous_state = decision.state;
            if decision.triggered {
                state.triggers.fetch_add(1, Ordering::Relaxed);
                if decision.rate_triggered {
                    engine.log(
                        LogLevel::Error,
                        format!(
                            "memory growth rate critical, usage: {usage}, limit: {memory_limit}, resetting network"
                        ),
                    );
                } else if memory_limit > 0 {
                    engine.log(
                        LogLevel::Error,
                        format!(
                            "memory threshold reached, usage: {usage}, limit: {memory_limit}, headroom: {}, resetting network",
                            memory_limit.saturating_sub(usage)
                        ),
                    );
                } else {
                    engine.log(
                        LogLevel::Error,
                        format!(
                            "memory threshold reached, usage: {usage}, available: {}, resetting network",
                            available.unwrap_or(0)
                        ),
                    );
                }
                engine.close_all_connections();
                if let Some(recorder) = &recorder {
                    let after = process_rss_bytes().unwrap_or(0);
                    recorder.event(serde_json::json!({
                        "t": "reset",
                        "at": unix_to_rfc3339(unix_now() as i64),
                        "reason": if decision.rate_triggered { "rate" } else { "threshold" },
                        "memoryBytes": usage,
                        "memoryAfterBytes": after,
                        "memoryLimit": memory_limit,
                    }));
                }
            }
        }
    });
    Ok(())
}

// ---- usbip (`service/usbip`, sing-usbip `protocol.go`) ----

pub(crate) const USBIP_VERSION: u16 = 0x0111;
pub(crate) const USBIP_OP_REQ_DEVLIST: u16 = 0x8005;
pub(crate) const USBIP_OP_REP_DEVLIST: u16 = 0x0005;
pub(crate) const USBIP_OP_REQ_IMPORT: u16 = 0x8003;
pub(crate) const USBIP_OP_REP_IMPORT: u16 = 0x0003;

#[derive(Debug, Clone, Default)]
pub struct UsbDeviceInfo {
    pub path: String,
    pub bus_id: String,
    pub bus_num: u32,
    pub dev_num: u32,
    pub speed: u32,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub device_class: u8,
    pub device_sub_class: u8,
    pub device_protocol: u8,
    pub configuration_value: u8,
    pub num_configurations: u8,
    pub interfaces: Vec<(u8, u8, u8)>,
}

/// DeviceInfoTruncated wire form: 312 bytes, big-endian
/// (sing-usbip protocol.go).
pub(crate) fn usbip_encode_device(device: &UsbDeviceInfo) -> Vec<u8> {
    let mut out = vec![0u8; 312];
    let path = device.path.as_bytes();
    out[..path.len().min(255)].copy_from_slice(&path[..path.len().min(255)]);
    let bus_id = device.bus_id.as_bytes();
    out[256..256 + bus_id.len().min(31)].copy_from_slice(&bus_id[..bus_id.len().min(31)]);
    out[288..292].copy_from_slice(&device.bus_num.to_be_bytes());
    out[292..296].copy_from_slice(&device.dev_num.to_be_bytes());
    out[296..300].copy_from_slice(&device.speed.to_be_bytes());
    out[300..302].copy_from_slice(&device.vendor_id.to_be_bytes());
    out[302..304].copy_from_slice(&device.product_id.to_be_bytes());
    out[304..306].copy_from_slice(&device.bcd_device.to_be_bytes());
    out[306] = device.device_class;
    out[307] = device.device_sub_class;
    out[308] = device.device_protocol;
    out[309] = device.configuration_value;
    out[310] = device.num_configurations;
    out[311] = device.interfaces.len() as u8;
    out
}

pub(crate) fn usbip_decode_device(data: &[u8]) -> Option<UsbDeviceInfo> {
    if data.len() < 312 {
        return None;
    }
    let cstr = |slice: &[u8]| {
        let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end]).into_owned()
    };
    Some(UsbDeviceInfo {
        path: cstr(&data[..256]),
        bus_id: cstr(&data[256..288]),
        bus_num: u32::from_be_bytes(data[288..292].try_into().unwrap()),
        dev_num: u32::from_be_bytes(data[292..296].try_into().unwrap()),
        speed: u32::from_be_bytes(data[296..300].try_into().unwrap()),
        vendor_id: u16::from_be_bytes(data[300..302].try_into().unwrap()),
        product_id: u16::from_be_bytes(data[302..304].try_into().unwrap()),
        bcd_device: u16::from_be_bytes(data[304..306].try_into().unwrap()),
        device_class: data[306],
        device_sub_class: data[307],
        device_protocol: data[308],
        configuration_value: data[309],
        num_configurations: data[310],
        interfaces: Vec::new(),
    })
}

pub(crate) fn usbip_header(code: u16, status: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..2].copy_from_slice(&USBIP_VERSION.to_be_bytes());
    out[2..4].copy_from_slice(&code.to_be_bytes());
    out[4..8].copy_from_slice(&status.to_be_bytes());
    out
}

// Dynamic usbip host (`sing-usbip` DynamicHost +
// daemon/started_service_usbip.go): devices provided over
// the api ProvideUSBDevices bidi stream are shared by the
// usbip-server service; import forwards USB/IP URBs to the
// provider and returns its responses.

pub struct UsbUrbResponse {
    pub status: i32,
    pub actual_length: i32,
    pub in_data: Vec<u8>,
    pub iso_packets: Vec<(i32, i32, i32, i32)>,
}

pub struct UsbipProvidedDevice {
    pub device_id: String,
    pub info: UsbDeviceInfo,
    pub serial: String,
    pub product: String,
    pub attached: AtomicBool,
    closed: AtomicBool,
    seq: AtomicU64,
    pending: Mutex<HashMap<u64, tokio::sync::oneshot::Sender<UsbUrbResponse>>>,
    send: tokio::sync::mpsc::Sender<Vec<u8>>,
}

impl UsbipProvidedDevice {
    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.pending.lock().unwrap().clear();
    }

    fn deliver(&self, seq: u64, response: UsbUrbResponse) {
        if let Some(sender) = self.pending.lock().unwrap().remove(&seq) {
            let _ = sender.send(response);
        }
    }

    /// usbProvidedDevice.Submit: forward one URB to the
    /// provider, await its response (no timeout upstream;
    /// the import connection task owns cancellation).
    #[allow(clippy::too_many_arguments)]
    async fn submit(
        &self,
        endpoint: u8,
        transfer_flags: u32,
        setup: [u8; 8],
        transfer_buffer_length: u32,
        out_data: Vec<u8>,
        number_of_packets: i32,
        start_frame: i32,
        interval: i32,
        iso_packets: Vec<(i32, i32, i32, i32)>,
    ) -> Result<UsbUrbResponse, String> {
        use proto_wire as pw;
        if self.closed.load(Ordering::Relaxed) {
            return Err("device detached".into());
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.pending.lock().unwrap().insert(seq, sender);
        let direction_in = endpoint & 0x80 != 0;
        let mut request = Vec::new();
        pw::string(&mut request, 1, &self.device_id);
        pw::uint64(&mut request, 2, seq);
        pw::uint64(&mut request, 3, u64::from(endpoint));
        if direction_in {
            pw::boolean(&mut request, 4, true);
        }
        if transfer_flags != 0 {
            pw::uint64(&mut request, 5, u64::from(transfer_flags));
        }
        pw::bytes(&mut request, 6, &setup);
        if transfer_buffer_length != 0 {
            pw::uint64(&mut request, 7, u64::from(transfer_buffer_length));
        }
        if !direction_in && !out_data.is_empty() {
            pw::bytes(&mut request, 8, &out_data);
        }
        if number_of_packets != 0 {
            pw::int32(&mut request, 9, number_of_packets);
        }
        if start_frame != 0 {
            pw::int32(&mut request, 10, start_frame);
        }
        if interval != 0 {
            pw::int32(&mut request, 11, interval);
        }
        for (offset, length, actual_length, status) in &iso_packets {
            let mut packet = Vec::new();
            pw::int32(&mut packet, 1, *offset);
            pw::int32(&mut packet, 2, *length);
            pw::int32(&mut packet, 3, *actual_length);
            pw::int32(&mut packet, 4, *status);
            pw::message(&mut request, 12, &packet);
        }
        let mut message = Vec::new();
        pw::message(&mut message, 2, &request);
        if self.send.send(message).await.is_err() {
            self.pending.lock().unwrap().remove(&seq);
            return Err("provider stream closed".into());
        }
        match receiver.await {
            Ok(response) => Ok(response),
            Err(_) => Err("device detached".into()),
        }
    }

    fn abort_endpoint(&self, endpoint: u8) {
        use proto_wire as pw;
        let mut abort = Vec::new();
        pw::string(&mut abort, 1, &self.device_id);
        pw::uint64(&mut abort, 2, u64::from(endpoint));
        let mut message = Vec::new();
        pw::message(&mut message, 3, &abort);
        let _ = self.send.try_send(message);
    }
}

#[derive(Default)]
pub struct UsbipDynamicHost {
    devices: Mutex<HashMap<String, Arc<UsbipProvidedDevice>>>,
}

impl UsbipDynamicHost {
    fn add(&self, device: Arc<UsbipProvidedDevice>) -> Option<Arc<UsbipProvidedDevice>> {
        self.devices
            .lock()
            .unwrap()
            .insert(device.info.bus_id.clone(), device)
    }

    fn remove(&self, bus_id: &str) {
        if let Some(device) = self.devices.lock().unwrap().remove(bus_id) {
            device.close();
        }
    }

    fn get(&self, bus_id: &str) -> Option<Arc<UsbipProvidedDevice>> {
        self.devices.lock().unwrap().get(bus_id).cloned()
    }

    fn list(&self) -> Vec<Arc<UsbipProvidedDevice>> {
        let mut devices: Vec<_> = self.devices.lock().unwrap().values().cloned().collect();
        devices.sort_by(|a, b| a.info.bus_id.cmp(&b.info.bus_id));
        devices
    }
}

fn usbip_dynamic_host(engine: &Engine, tag: &str) -> Arc<UsbipDynamicHost> {
    engine
        .usbip_dynamic
        .lock()
        .unwrap()
        .entry(tag.to_string())
        .or_insert_with(|| Arc::new(UsbipDynamicHost::default()))
        .clone()
}

/// Parse one USBProviderMessage; returns (kind, payload).
fn proto_submessage(request: &[u8], wanted: u32) -> Option<Vec<u8>> {
    let mut reader = proto_wire::Reader::new(request);
    while let Some((field, _, value)) = reader.next_field() {
        if field == wanted {
            if let proto_wire::FieldValue::Bytes(bytes) = value {
                return Some(bytes.to_vec());
            }
        }
    }
    None
}

fn proto_all_submessages(request: &[u8], wanted: u32) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut reader = proto_wire::Reader::new(request);
    while let Some((field, _, value)) = reader.next_field() {
        if field == wanted {
            if let proto_wire::FieldValue::Bytes(bytes) = value {
                out.push(bytes.to_vec());
            }
        }
    }
    out
}

fn proto_varint(request: &[u8], wanted: u32) -> u64 {
    proto_wire::Reader::new(request)
        .varint_field(wanted)
        .unwrap_or(0)
}

fn proto_bytes(request: &[u8], wanted: u32) -> Vec<u8> {
    proto_submessage(request, wanted).unwrap_or_default()
}

/// daemon ProvideUSBDevices bidi stream.
async fn api_provide_usb_devices(
    engine: Arc<Engine>,
    mut client_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    use proto_wire as pw;
    // device_id -> (server_tag, bus_id, device)
    let mut devices: HashMap<String, (String, String, Arc<UsbipProvidedDevice>)> = HashMap::new();
    while let Some(message) = client_rx.recv().await {
        if let Some(attach) = proto_submessage(&message, 1) {
            let server_tag = pw::Reader::new(&attach).string_field(1).unwrap_or_default();
            let descriptor = proto_submessage(&attach, 2);
            let device_id = descriptor
                .as_deref()
                .and_then(|d| pw::Reader::new(d).string_field(1))
                .unwrap_or_default();
            let result = (|| -> Result<Arc<UsbipProvidedDevice>, String> {
                let service = engine
                    .options
                    .services
                    .iter()
                    .find(|s| s.tag == server_tag)
                    .ok_or_else(|| format!("usbip-server not found: {server_tag}"))?;
                if service.service_type != "usbip-server" || service.usbip_provider != "dynamic" {
                    return Err(format!(
                        "service {server_tag} is not a dynamic usbip-server"
                    ));
                }
                let descriptor = descriptor
                    .clone()
                    .ok_or_else(|| "missing device descriptor".to_string())?;
                let mut interfaces = Vec::new();
                for interface in proto_all_submessages(&descriptor, 13) {
                    interfaces.push((
                        proto_varint(&interface, 1) as u8,
                        proto_varint(&interface, 2) as u8,
                        proto_varint(&interface, 3) as u8,
                    ));
                }
                let info = UsbDeviceInfo {
                    path: String::new(),
                    bus_id: device_id.clone(),
                    bus_num: proto_varint(&descriptor, 2) as u32,
                    dev_num: proto_varint(&descriptor, 3) as u32,
                    speed: proto_varint(&descriptor, 4) as u32,
                    vendor_id: proto_varint(&descriptor, 5) as u16,
                    product_id: proto_varint(&descriptor, 6) as u16,
                    bcd_device: proto_varint(&descriptor, 7) as u16,
                    device_class: proto_varint(&descriptor, 8) as u8,
                    device_sub_class: proto_varint(&descriptor, 9) as u8,
                    device_protocol: proto_varint(&descriptor, 10) as u8,
                    configuration_value: proto_varint(&descriptor, 11) as u8,
                    num_configurations: proto_varint(&descriptor, 12) as u8,
                    interfaces,
                };
                Ok(Arc::new(UsbipProvidedDevice {
                    device_id: device_id.clone(),
                    info,
                    serial: pw::Reader::new(&descriptor)
                        .string_field(14)
                        .unwrap_or_default(),
                    product: pw::Reader::new(&descriptor)
                        .string_field(15)
                        .unwrap_or_default(),
                    attached: AtomicBool::new(false),
                    closed: AtomicBool::new(false),
                    seq: AtomicU64::new(0),
                    pending: Mutex::new(HashMap::new()),
                    send: tx.clone(),
                }))
            })();
            match result {
                Ok(device) => {
                    let bus_id = device.info.bus_id.clone();
                    let host = usbip_dynamic_host(&engine, &server_tag);
                    if let Some(previous) = host.add(device.clone()) {
                        previous.close();
                    }
                    if let Some((_, _, previous)) = devices.insert(
                        device_id.clone(),
                        (server_tag.clone(), bus_id.clone(), device),
                    ) {
                        previous.close();
                    }
                    let mut ready = Vec::new();
                    pw::string(&mut ready, 1, &device_id);
                    pw::string(&mut ready, 2, &bus_id);
                    let mut out = Vec::new();
                    pw::message(&mut out, 1, &ready);
                    if tx.send(out).await.is_err() {
                        break;
                    }
                }
                Err(error) => {
                    let mut usb_error = Vec::new();
                    pw::string(&mut usb_error, 1, &device_id);
                    pw::string(&mut usb_error, 2, &error);
                    let mut out = Vec::new();
                    pw::message(&mut out, 4, &usb_error);
                    if tx.send(out).await.is_err() {
                        break;
                    }
                }
            }
        } else if let Some(detach) = proto_submessage(&message, 2) {
            let device_id = pw::Reader::new(&detach).string_field(1).unwrap_or_default();
            if let Some((server_tag, bus_id, device)) = devices.remove(&device_id) {
                usbip_dynamic_host(&engine, &server_tag).remove(&bus_id);
                device.close();
            }
        } else if let Some(response) = proto_submessage(&message, 3) {
            let device_id = pw::Reader::new(&response)
                .string_field(1)
                .unwrap_or_default();
            if let Some((_, _, device)) = devices.get(&device_id) {
                let mut iso_packets = Vec::new();
                for packet in proto_all_submessages(&response, 6) {
                    iso_packets.push((
                        proto_varint(&packet, 1) as i32,
                        proto_varint(&packet, 2) as i32,
                        proto_varint(&packet, 3) as i32,
                        proto_varint(&packet, 4) as i32,
                    ));
                }
                device.deliver(
                    proto_varint(&response, 2),
                    UsbUrbResponse {
                        status: proto_varint(&response, 3) as i32,
                        actual_length: proto_varint(&response, 4) as i32,
                        in_data: proto_bytes(&response, 5),
                        iso_packets,
                    },
                );
            }
        }
    }
    for (server_tag, bus_id, device) in devices.values() {
        usbip_dynamic_host(&engine, server_tag).remove(bus_id);
        device.close();
    }
    (GRPC_OK, String::new())
}

/// USB/IP URB forwarding loop after a successful dynamic
/// import (kernel usbip protocol: CMD_SUBMIT/CMD_UNLINK ->
/// RET_SUBMIT/RET_UNLINK, 48-byte headers).
async fn usbip_forward_urbs(
    _engine: Arc<Engine>,
    stream: BoxStream,
    device: Arc<UsbipProvidedDevice>,
) {
    device.attached.store(true, Ordering::Relaxed);
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let (ret_tx, mut ret_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let writer = tokio::spawn(async move {
        while let Some(frame) = ret_rx.recv().await {
            if write_half.write_all(&frame).await.is_err() {
                break;
            }
            let _ = write_half.flush().await;
        }
    });
    let inflight: Arc<Mutex<HashMap<u32, u8>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut header = [0u8; 48];
    while read_half.read_exact(&mut header).await.is_ok() {
        let u32_at =
            |offset: usize| u32::from_be_bytes(header[offset..offset + 4].try_into().unwrap());
        let command = u32_at(0);
        let seqnum = u32_at(4);
        let direction = u32_at(12);
        let ep = u32_at(16);
        match command {
            1 => {
                // CMD_SUBMIT
                let transfer_flags = u32_at(20);
                let transfer_buffer_length = u32_at(24);
                let start_frame = u32_at(28) as i32;
                let number_of_packets = u32_at(32) as i32;
                let interval = u32_at(36) as i32;
                let mut setup = [0u8; 8];
                setup.copy_from_slice(&header[40..48]);
                let endpoint = (ep as u8) | if direction == 1 { 0x80 } else { 0 };
                let mut out_data = Vec::new();
                if direction == 0 && transfer_buffer_length > 0 {
                    out_data = vec![0u8; transfer_buffer_length as usize];
                    if read_half.read_exact(&mut out_data).await.is_err() {
                        break;
                    }
                }
                let mut iso_packets = Vec::new();
                if number_of_packets > 0 {
                    let mut iso_buf = vec![0u8; number_of_packets as usize * 16];
                    if read_half.read_exact(&mut iso_buf).await.is_err() {
                        break;
                    }
                    for chunk in iso_buf.as_chunks::<16>().0 {
                        let get =
                            |o: usize| i32::from_be_bytes(chunk[o..o + 4].try_into().unwrap());
                        iso_packets.push((get(0), get(4), get(8), get(12)));
                    }
                }
                inflight.lock().unwrap().insert(seqnum, endpoint);
                let device = device.clone();
                let ret_tx = ret_tx.clone();
                let inflight = inflight.clone();
                tokio::spawn(async move {
                    let result = device
                        .submit(
                            endpoint,
                            transfer_flags,
                            setup,
                            transfer_buffer_length,
                            out_data,
                            number_of_packets,
                            start_frame,
                            interval,
                            iso_packets,
                        )
                        .await;
                    inflight.lock().unwrap().remove(&seqnum);
                    let mut frame = Vec::with_capacity(48);
                    frame.extend_from_slice(&3u32.to_be_bytes()); // RET_SUBMIT
                    frame.extend_from_slice(&seqnum.to_be_bytes());
                    frame.extend_from_slice(&0u32.to_be_bytes());
                    frame.extend_from_slice(&direction.to_be_bytes());
                    frame.extend_from_slice(&ep.to_be_bytes());
                    match result {
                        Ok(response) => {
                            frame.extend_from_slice(&response.status.to_be_bytes());
                            let actual = if response.actual_length >= 0 {
                                response.actual_length as u32
                            } else if direction == 1 {
                                response.in_data.len() as u32
                            } else {
                                0
                            };
                            frame.extend_from_slice(&actual.to_be_bytes());
                            frame.extend_from_slice(&start_frame.to_be_bytes());
                            frame.extend_from_slice(
                                &(response.iso_packets.len() as i32).to_be_bytes(),
                            );
                            frame.extend_from_slice(&0i32.to_be_bytes());
                            frame.extend_from_slice(&[0u8; 8]);
                            if direction == 1 {
                                let take = (actual as usize).min(response.in_data.len());
                                frame.extend_from_slice(&response.in_data[..take]);
                            }
                            for (offset, length, actual_length, status) in &response.iso_packets {
                                frame.extend_from_slice(&offset.to_be_bytes());
                                frame.extend_from_slice(&length.to_be_bytes());
                                frame.extend_from_slice(&actual_length.to_be_bytes());
                                frame.extend_from_slice(&status.to_be_bytes());
                            }
                        }
                        Err(_) => {
                            // -ENODEV
                            frame.extend_from_slice(&(-19i32).to_be_bytes());
                            frame.extend_from_slice(&0u32.to_be_bytes());
                            frame.extend_from_slice(&start_frame.to_be_bytes());
                            frame.extend_from_slice(&0i32.to_be_bytes());
                            frame.extend_from_slice(&0i32.to_be_bytes());
                            frame.extend_from_slice(&[0u8; 8]);
                        }
                    }
                    let _ = ret_tx.send(frame).await;
                });
            }
            2 => {
                // CMD_UNLINK
                let seqnum_to_unlink = u32_at(20);
                let endpoint = inflight.lock().unwrap().remove(&seqnum_to_unlink);
                let status: i32 = match endpoint {
                    Some(endpoint) => {
                        device.abort_endpoint(endpoint);
                        -104 // -ECONNRESET
                    }
                    None => 0,
                };
                let mut frame = Vec::with_capacity(48);
                frame.extend_from_slice(&4u32.to_be_bytes()); // RET_UNLINK
                frame.extend_from_slice(&seqnum.to_be_bytes());
                frame.extend_from_slice(&0u32.to_be_bytes());
                frame.extend_from_slice(&0u32.to_be_bytes());
                frame.extend_from_slice(&0u32.to_be_bytes());
                frame.extend_from_slice(&status.to_be_bytes());
                frame.extend_from_slice(&[0u8; 24]);
                if ret_tx.send(frame).await.is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
    device.attached.store(false, Ordering::Relaxed);
    drop(ret_tx);
    writer.abort();
}

/// Enumerate /sys/bus/usb/devices (Linux default provider).
fn usbip_enumerate_sysfs(matches: &[option::UsbipDeviceMatch]) -> Vec<UsbDeviceInfo> {
    let mut devices = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") else {
        return devices;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        // Device dirs look like "1-2" or "1-2.3"; interfaces
        // contain ':' and roots are "usb1".
        if name.contains(':') || name.starts_with("usb") {
            continue;
        }
        let dir = entry.path();
        let read = |file: &str| {
            std::fs::read_to_string(dir.join(file))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let vendor_id = u16::from_str_radix(&read("idVendor"), 16).unwrap_or(0);
        let product_id = u16::from_str_radix(&read("idProduct"), 16).unwrap_or(0);
        if vendor_id == 0 && product_id == 0 {
            continue;
        }
        let serial = read("serial");
        if !matches.is_empty()
            && !matches.iter().any(|m| {
                (m.bus_id.is_empty() || m.bus_id == name)
                    && (m.vendor_id == 0 || m.vendor_id == vendor_id)
                    && (m.product_id == 0 || m.product_id == product_id)
                    && (m.serial.is_empty() || m.serial == serial)
            })
        {
            continue;
        }
        let speed_mbps: f64 = read("speed").parse().unwrap_or(0.0);
        // sing-usbip speed enum: low1 full2 high3 wireless4 super5 superPlus6
        let speed = if speed_mbps >= 10000.0 {
            6
        } else if speed_mbps >= 5000.0 {
            5
        } else if speed_mbps >= 480.0 {
            3
        } else if speed_mbps >= 12.0 {
            2
        } else if speed_mbps > 0.0 {
            1
        } else {
            0
        };
        devices.push(UsbDeviceInfo {
            path: format!("/sys/bus/usb/devices/{name}"),
            bus_id: name,
            bus_num: read("busnum").parse().unwrap_or(0),
            dev_num: read("devnum").parse().unwrap_or(0),
            speed,
            vendor_id,
            product_id,
            bcd_device: u16::from_str_radix(&read("bcdDevice"), 16).unwrap_or(0),
            device_class: u8::from_str_radix(&read("bDeviceClass"), 16).unwrap_or(0),
            device_sub_class: u8::from_str_radix(&read("bDeviceSubClass"), 16).unwrap_or(0),
            device_protocol: u8::from_str_radix(&read("bDeviceProtocol"), 16).unwrap_or(0),
            configuration_value: read("bConfigurationValue").parse().unwrap_or(0),
            num_configurations: read("bNumConfigurations").parse().unwrap_or(0),
            interfaces: Vec::new(),
        });
    }
    devices.sort_by(|a, b| a.bus_id.cmp(&b.bus_id));
    devices
}

async fn handle_usbip_server(
    engine: Arc<Engine>,
    mut stream: BoxStream,
    tag: String,
    provider: String,
    matches: Vec<option::UsbipDeviceMatch>,
) {
    let mut header = [0u8; 8];
    if stream.read_exact(&mut header).await.is_err() {
        return;
    }
    let version = u16::from_be_bytes(header[..2].try_into().unwrap());
    let code = u16::from_be_bytes(header[2..4].try_into().unwrap());
    if version != USBIP_VERSION {
        return;
    }
    match code {
        USBIP_OP_REQ_DEVLIST => {
            let devices = if provider == "dynamic" {
                usbip_dynamic_host(&engine, &tag)
                    .list()
                    .iter()
                    .map(|device| device.info.clone())
                    .collect()
            } else {
                usbip_enumerate_sysfs(&matches)
            };
            let mut out = usbip_header(USBIP_OP_REP_DEVLIST, 0).to_vec();
            out.extend_from_slice(&(devices.len() as u32).to_be_bytes());
            for device in &devices {
                out.extend_from_slice(&usbip_encode_device(device));
                for (class, sub_class, protocol) in &device.interfaces {
                    out.extend_from_slice(&[*class, *sub_class, *protocol, 0]);
                }
            }
            let _ = stream.write_all(&out).await;
            let _ = stream.flush().await;
        }
        USBIP_OP_REQ_IMPORT => {
            let mut bus_id_buf = [0u8; 32];
            if stream.read_exact(&mut bus_id_buf).await.is_err() {
                return;
            }
            let end = bus_id_buf.iter().position(|b| *b == 0).unwrap_or(32);
            let bus_id = String::from_utf8_lossy(&bus_id_buf[..end]).into_owned();
            if provider == "dynamic" {
                match usbip_dynamic_host(&engine, &tag).get(&bus_id) {
                    Some(device) => {
                        let mut out = usbip_header(USBIP_OP_REP_IMPORT, 0).to_vec();
                        out.extend_from_slice(&usbip_encode_device(&device.info));
                        if stream.write_all(&out).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                        usbip_forward_urbs(engine, stream, device).await;
                        return;
                    }
                    None => {
                        // OpStatusDeviceError = 3.
                        let out = usbip_header(USBIP_OP_REP_IMPORT, 3);
                        let _ = stream.write_all(&out).await;
                        let _ = stream.flush().await;
                        return;
                    }
                }
            }
            // Default provider: URB forwarding to a real sysfs
            // device (usbfs) is not ported.
            engine.log(
                LogLevel::Warn,
                format!(
                    "usbip-server: import {bus_id} rejected, default-provider URB forwarding unimplemented"
                ),
            );
            // OpStatusDeviceError = 3.
            let out = usbip_header(USBIP_OP_REP_IMPORT, 3);
            let _ = stream.write_all(&out).await;
            let _ = stream.flush().await;
        }
        _ => {}
    }
}

async fn start_usbip_server(
    engine: &Arc<Engine>,
    service: &option::Service,
) -> Result<(), CoreError> {
    let provider = service.usbip_provider.clone();
    let matches = service.usbip_devices.clone();
    let tag = service.tag.clone();
    if provider == "dynamic" {
        usbip_dynamic_host(engine, &tag);
    }
    serve_tcp(engine, service, &[], move |engine, stream, _| {
        let provider = provider.clone();
        let matches = matches.clone();
        let tag = tag.clone();
        async move {
            handle_usbip_server(engine, stream, tag, provider, matches).await;
        }
    })
    .await?;
    Ok(())
}

/// Dial the usbip server honoring domain_resolver, detour and
/// the full DialerOptions (service/usbip/client.go).
async fn usbip_client_connect(
    engine: &Arc<Engine>,
    service: &option::Service,
) -> Result<BoxStream, CoreError> {
    use adapter::DialContext;
    let server = service.server.clone().unwrap_or_default();
    let port = service.server_port.unwrap_or(3240);
    let resolver = &service.domain_resolver;
    let default_resolver = engine.options.route.default_domain_resolver.as_ref();
    let server_tag = resolver
        .as_ref()
        .and_then(|r| r.server_tag())
        .or_else(|| default_resolver.and_then(|r| r.server_tag()));
    let strategy = resolver
        .as_ref()
        .and_then(|r| r.strategy.as_deref())
        .or_else(|| default_resolver.and_then(|r| r.strategy.as_deref()));
    let ips = engine
        .resolve_domain(&server, server_tag, strategy, &service.tag, true)
        .await?;
    let mut last_err = msg("usbip-client: server did not resolve");
    for ip in ips {
        let target = common::Target {
            host: ip.to_string(),
            port,
            network: "tcp".into(),
            inbound: service.tag.clone(),
            meta: Default::default(),
        };
        let dial = common::with_dialer_options(
            service.dialer.clone(),
            engine.dial_detour(service.detour.as_deref(), &target),
        );
        match dial.await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Parse vhci_hcd status file rows
/// (`hub port sta spd dev sockfd local_busid`); returns the
/// first free (VDEV_ST_NOTASSIGNED=1) port.
fn vhci_free_port(status: &str) -> Option<u32> {
    for line in status.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let Ok(port) = fields[1].parse::<u32>() else {
            continue;
        };
        if fields[2] == "1" {
            return Some(port);
        }
    }
    None
}

/// Attach one imported device through Linux vhci_hcd
/// (sing-usbip client VHCI): raw socket fd handed to the
/// kernel via the sysfs attach file, which then speaks the
/// URB protocol itself. Requires a direct connection (a
/// detour/dialer socket has no usable raw fd) and root.
async fn usbip_vhci_attach(
    engine: &Arc<Engine>,
    service: &option::Service,
    device: &UsbDeviceInfo,
) {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (engine, service);
        engine.log(
            LogLevel::Warn,
            format!(
                "usbip-client: VHCI attach for {} is only supported on Linux",
                device.bus_id
            ),
        );
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if service.detour.is_some() || !service.dialer.is_empty() {
            engine.log(
                LogLevel::Warn,
                format!(
                    "usbip-client: cannot VHCI-attach {} through detour/dialer options (no raw socket fd)",
                    device.bus_id
                ),
            );
            return;
        }
        let status_path = "/sys/devices/platform/vhci_hcd.0/status";
        let status = match std::fs::read_to_string(status_path) {
            Ok(status) => status,
            Err(e) => {
                engine.log(
                    LogLevel::Warn,
                    format!(
                        "usbip-client: vhci_hcd not available for {}: {e}",
                        device.bus_id
                    ),
                );
                return;
            }
        };
        let Some(vhci_port) = vhci_free_port(&status) else {
            engine.log(
                LogLevel::Warn,
                format!("usbip-client: no free vhci port for {}", device.bus_id),
            );
            return;
        };
        // Fresh direct connection for the import.
        let server = service.server.clone().unwrap_or_default();
        let port = service.server_port.unwrap_or(3240);
        let resolver = &service.domain_resolver;
        let default_resolver = engine.options.route.default_domain_resolver.as_ref();
        let server_tag = resolver
            .as_ref()
            .and_then(|r| r.server_tag())
            .or_else(|| default_resolver.and_then(|r| r.server_tag()));
        let strategy = resolver
            .as_ref()
            .and_then(|r| r.strategy.as_deref())
            .or_else(|| default_resolver.and_then(|r| r.strategy.as_deref()));
        let ips = match engine
            .resolve_domain(&server, server_tag, strategy, &service.tag, true)
            .await
        {
            Ok(ips) => ips,
            Err(e) => {
                engine.log(
                    LogLevel::Warn,
                    format!("usbip-client: resolve for VHCI attach failed: {e}"),
                );
                return;
            }
        };
        let mut stream = None;
        for ip in ips {
            if let Ok(connected) =
                tokio::net::TcpStream::connect(std::net::SocketAddr::new(ip, port)).await
            {
                stream = Some(connected);
                break;
            }
        }
        let Some(mut stream) = stream else {
            engine.log(
                LogLevel::Warn,
                format!(
                    "usbip-client: connect for VHCI attach of {} failed",
                    device.bus_id
                ),
            );
            return;
        };
        let mut request = usbip_header(USBIP_OP_REQ_IMPORT, 0).to_vec();
        let mut bus_id = [0u8; 32];
        let bus_bytes = device.bus_id.as_bytes();
        bus_id[..bus_bytes.len().min(31)].copy_from_slice(&bus_bytes[..bus_bytes.len().min(31)]);
        request.extend_from_slice(&bus_id);
        if stream.write_all(&request).await.is_err() {
            return;
        }
        let mut header = [0u8; 8];
        if stream.read_exact(&mut header).await.is_err() {
            return;
        }
        let status_code = u32::from_be_bytes(header[4..8].try_into().unwrap());
        if status_code != 0 {
            engine.log(
                LogLevel::Warn,
                format!(
                    "usbip-client: import {} failed with status {status_code}",
                    device.bus_id
                ),
            );
            return;
        }
        let mut device_buf = vec![0u8; 312];
        if stream.read_exact(&mut device_buf).await.is_err() {
            return;
        }
        let devid = (device.bus_num << 16) | device.dev_num;
        let attach = format!(
            "{} {} {} {}",
            vhci_port,
            stream.as_raw_fd(),
            devid,
            device.speed
        );
        match std::fs::write("/sys/devices/platform/vhci_hcd.0/attach", &attach) {
            Ok(()) => {
                engine.log(
                    LogLevel::Info,
                    format!(
                        "usbip-client: attached {} to vhci port {vhci_port}",
                        device.bus_id
                    ),
                );
                // The kernel owns the socket now; keep the fd
                // open until the port leaves the used state.
                tokio::spawn(async move {
                    let _stream = stream;
                    loop {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        let Ok(status) = std::fs::read_to_string(status_path) else {
                            break;
                        };
                        let still_used = status.lines().any(|line| {
                            let fields: Vec<&str> = line.split_whitespace().collect();
                            fields.len() >= 3
                                && fields[1] == vhci_port.to_string()
                                && fields[2] != "1"
                        });
                        if !still_used {
                            break;
                        }
                    }
                });
            }
            Err(e) => {
                engine.log(
                    LogLevel::Warn,
                    format!("usbip-client: vhci attach {} failed: {e}", device.bus_id),
                );
            }
        }
    }
}

async fn start_usbip_client(
    engine: &Arc<Engine>,
    service: &option::Service,
) -> Result<(), CoreError> {
    let Some(server) = &service.server else {
        return Err(msg("usbip-client: missing server"));
    };
    let port = service.server_port.unwrap_or(3240);
    let server = server.clone();
    let matches = service.usbip_devices.clone();
    let client_service = service.clone();
    let engine = engine.clone();
    tokio::spawn(async move {
        // The client lists devices and VHCI-attaches matches
        // on Linux (direct connections only). The server
        // domain resolves through domain_resolver/domain_strategy
        // (dialer semantics), falling back to route default
        // resolver server for a strategy-only resolver, and the
        // dial honors detour + DialerOptions
        // (service/usbip/client.go dialer.NewWithOptions).
        let connect_result = usbip_client_connect(&engine, &client_service).await;
        match connect_result {
            Ok(mut stream) => {
                let request = usbip_header(USBIP_OP_REQ_DEVLIST, 0);
                if stream.write_all(&request).await.is_err() {
                    return;
                }
                let mut header = [0u8; 8];
                if stream.read_exact(&mut header).await.is_err() {
                    return;
                }
                let mut count_buf = [0u8; 4];
                if stream.read_exact(&mut count_buf).await.is_err() {
                    return;
                }
                let count = u32::from_be_bytes(count_buf).min(4096);
                for _ in 0..count {
                    let mut device_buf = vec![0u8; 312];
                    if stream.read_exact(&mut device_buf).await.is_err() {
                        return;
                    }
                    let Some(device) = usbip_decode_device(&device_buf) else {
                        return;
                    };
                    let interface_count = device_buf[311] as usize;
                    let mut interfaces = vec![0u8; interface_count * 4];
                    if stream.read_exact(&mut interfaces).await.is_err() {
                        return;
                    }
                    let matched = matches.is_empty()
                        || matches.iter().any(|m| {
                            (m.bus_id.is_empty() || m.bus_id == device.bus_id)
                                && (m.vendor_id == 0 || m.vendor_id == device.vendor_id)
                                && (m.product_id == 0 || m.product_id == device.product_id)
                        });
                    engine.log(
                        LogLevel::Info,
                        format!(
                            "usbip-client: device {} {:04x}:{:04x} {}",
                            device.bus_id,
                            device.vendor_id,
                            device.product_id,
                            if matched { "matched" } else { "not matched" }
                        ),
                    );
                    if matched {
                        usbip_vhci_attach(&engine, &client_service, &device).await;
                    }
                }
            }
            Err(e) => {
                engine.log(
                    LogLevel::Warn,
                    format!("usbip-client: connect {server}:{port} failed: {e}"),
                );
            }
        }
    });
    Ok(())
}

// ---- ccm/ocm usage accounting (`service/ccm/service_usage.go`,
// `service/ocm/service_usage.go`) ----
//
// AggregatedUsage: combinations keyed by (model, context
// window, week start[, service tier]) with total + by-user
// stats, persisted as the official AggregatedUsageJSON file
// (costs summary + per-combination cost_usd, 2-space indent,
// tmp-file + rename). Saves are throttled to one per minute
// like scheduleSave (first save immediate). Deviations:
// last_updated is emitted in UTC instead of local offset,
// by_user maps are sorted by name (Go map order is random),
// and there is no shutdown save hook in this runtime, so a
// save scheduled inside the throttle window can be lost on
// abrupt exit (the first save after each start is immediate).

#[derive(Debug, Clone, Copy, Default)]
struct UsageStats {
    request_count: i64,
    messages_count: i64,
    input_tokens: i64,
    output_tokens: i64,
    cached_tokens: i64,
    cache_read_input_tokens: i64,
    cache_creation_input_tokens: i64,
    cache_creation_5m_input_tokens: i64,
    cache_creation_1h_input_tokens: i64,
}

#[derive(Debug, Clone)]
struct UsageCombination {
    model: String,
    service_tier: String,
    context_window: i64,
    week_start_unix: i64,
    total: UsageStats,
    by_user: std::collections::BTreeMap<String, UsageStats>,
}

struct UsageState {
    last_updated_unix: Option<i64>,
    combinations: Vec<UsageCombination>,
}

struct UsageTracker {
    kind: String,
    path: String,
    state: Mutex<UsageState>,
    /// (last save time, a delayed save is pending)
    save_state: Mutex<(Option<Instant>, bool)>,
}

/// service/ccm/service_usage.go modelFamilies: (pattern,
/// standard, premium) pricing per 1M tokens
/// [input, output, cache_read, cache_write_5m, cache_write_1h].
type CcmModelFamily = (&'static str, [f64; 5], Option<[f64; 5]>);
const CCM_MODEL_FAMILIES: &[CcmModelFamily] = &[
    (
        r#"^claude-opus-4-6(?:-|$)"#,
        [5.0, 25.0, 0.5, 6.25, 10.0],
        Some([10.0, 37.5, 1.0, 12.5, 20.0]),
    ),
    (
        r#"^claude-opus-4-5(?:-|$)"#,
        [5.0, 25.0, 0.5, 6.25, 10.0],
        None,
    ),
    (
        r#"^claude-(?:opus-4(?:-|$)|4-opus-)"#,
        [15.0, 75.0, 1.5, 18.75, 30.0],
        None,
    ),
    (
        r#"^claude-(?:opus-3(?:-|$)|3-opus-)"#,
        [15.0, 75.0, 1.5, 18.75, 30.0],
        None,
    ),
    (
        r#"^claude-(?:sonnet-4-6(?:-|$)|4-6-sonnet-)"#,
        [3.0, 15.0, 0.3, 3.75, 6.0],
        Some([6.0, 22.5, 0.6, 7.5, 12.0]),
    ),
    (
        r#"^claude-(?:sonnet-4-5(?:-|$)|4-5-sonnet-)"#,
        [3.0, 15.0, 0.3, 3.75, 6.0],
        Some([6.0, 22.5, 0.6, 7.5, 12.0]),
    ),
    (
        r#"^claude-(?:sonnet-4(?:-|$)|4-sonnet-)"#,
        [3.0, 15.0, 0.3, 3.75, 6.0],
        Some([6.0, 22.5, 0.6, 7.5, 12.0]),
    ),
    (
        r#"^claude-3-7-sonnet(?:-|$)"#,
        [3.0, 15.0, 0.3, 3.75, 6.0],
        None,
    ),
    (
        r#"^claude-3-5-sonnet(?:-|$)"#,
        [3.0, 15.0, 0.3, 3.75, 6.0],
        None,
    ),
    (
        r#"^claude-(?:haiku-4-5(?:-|$)|4-5-haiku-)"#,
        [1.0, 5.0, 0.1, 1.25, 2.0],
        None,
    ),
    (
        r#"^claude-haiku-4(?:-|$)"#,
        [1.0, 5.0, 0.1, 1.25, 2.0],
        None,
    ),
    (
        r#"^claude-3-5-haiku(?:-|$)"#,
        [0.8, 4.0, 0.08, 1.0, 1.6],
        None,
    ),
    (
        r#"^claude-3-haiku(?:-|$)"#,
        [0.25, 1.25, 0.03, 0.3, 0.5],
        None,
    ),
];
const CCM_DEFAULT_PRICING: [f64; 5] = [3.0, 15.0, 0.3, 3.75, 6.0];
type OcmModelFamily = (&'static str, [f64; 3], Option<[f64; 3]>);
/// service/ocm/service_usage.go standardModelFamilies: (pattern, pricing,
/// premium) per 1M tokens [input, output, cached_input].
const OCM_STANDARD_FAMILIES: &[OcmModelFamily] = &[
    (
        r#"^gpt-5\.4-pro(?:$|-)"#,
        [30.0, 180.0, 30.0],
        Some([60.0, 270.0, 60.0]),
    ),
    (
        r#"^gpt-5\.4(?:$|-)"#,
        [2.5, 15.0, 0.25],
        Some([5.0, 22.5, 0.5]),
    ),
    (r#"^gpt-5\.3-codex(?:$|-)"#, [1.75, 14.0, 0.175], None),
    (r#"^gpt-5\.2-codex(?:$|-)"#, [1.75, 14.0, 0.175], None),
    (r#"^gpt-5\.1-codex-max(?:$|-)"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5\.1-codex-mini(?:$|-)"#, [0.25, 2.0, 0.025], None),
    (r#"^gpt-5\.1-codex(?:$|-)"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5-codex-mini(?:$|-)"#, [0.25, 2.0, 0.025], None),
    (r#"^gpt-5-codex(?:$|-)"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5\.2-chat-latest$"#, [1.75, 14.0, 0.175], None),
    (r#"^gpt-5\.1-chat-latest$"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5-chat-latest$"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5\.2-pro(?:$|-)"#, [21.0, 168.0, 21.0], None),
    (r#"^gpt-5-pro(?:$|-)"#, [15.0, 120.0, 15.0], None),
    (r#"^gpt-5-mini(?:$|-)"#, [0.25, 2.0, 0.025], None),
    (r#"^gpt-5-nano(?:$|-)"#, [0.05, 0.4, 0.005], None),
    (r#"^gpt-5\.2(?:$|-)"#, [1.75, 14.0, 0.175], None),
    (r#"^gpt-5\.1(?:$|-)"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5(?:$|-)"#, [1.25, 10.0, 0.125], None),
    (r#"^o4-mini-deep-research(?:$|-)"#, [2.0, 8.0, 0.5], None),
    (r#"^o4-mini(?:$|-)"#, [1.1, 4.4, 0.275], None),
    (r#"^o3-pro(?:$|-)"#, [20.0, 80.0, 20.0], None),
    (r#"^o3-deep-research(?:$|-)"#, [10.0, 40.0, 2.5], None),
    (r#"^o3-mini(?:$|-)"#, [1.1, 4.4, 0.55], None),
    (r#"^o3(?:$|-)"#, [2.0, 8.0, 0.5], None),
    (r#"^o1-pro(?:$|-)"#, [150.0, 600.0, 150.0], None),
    (r#"^o1-mini(?:$|-)"#, [1.1, 4.4, 0.55], None),
    (r#"^o1(?:$|-)"#, [15.0, 60.0, 7.5], None),
    (r#"^gpt-4o-mini-audio(?:$|-)"#, [0.15, 0.6, 0.15], None),
    (r#"^gpt-audio-mini(?:$|-)"#, [0.6, 2.4, 0.6], None),
    (
        r#"^(?:gpt-4o-audio|gpt-audio)(?:$|-)"#,
        [2.5, 10.0, 2.5],
        None,
    ),
    (r#"^gpt-4\.1-nano(?:$|-)"#, [0.1, 0.4, 0.025], None),
    (r#"^gpt-4\.1-mini(?:$|-)"#, [0.4, 1.6, 0.1], None),
    (r#"^gpt-4\.1(?:$|-)"#, [2.0, 8.0, 0.5], None),
    (r#"^gpt-4o-mini(?:$|-)"#, [0.15, 0.6, 0.075], None),
    (r#"^gpt-4o(?:$|-)"#, [2.5, 10.0, 1.25], None),
    (r#"^chatgpt-4o(?:$|-)"#, [2.5, 10.0, 1.25], None),
];
/// service/ocm/service_usage.go flexModelFamilies: (pattern, pricing,
/// premium) per 1M tokens [input, output, cached_input].
const OCM_FLEX_FAMILIES: &[OcmModelFamily] = &[
    (
        r#"^gpt-5\.4-pro(?:$|-)"#,
        [15.0, 90.0, 15.0],
        Some([30.0, 135.0, 30.0]),
    ),
    (
        r#"^gpt-5\.4(?:$|-)"#,
        [1.25, 7.5, 0.125],
        Some([2.5, 11.25, 0.25]),
    ),
    (r#"^gpt-5-mini(?:$|-)"#, [0.125, 1.0, 0.0125], None),
    (r#"^gpt-5-nano(?:$|-)"#, [0.025, 0.2, 0.0025], None),
    (r#"^gpt-5\.2(?:$|-)"#, [0.875, 7.0, 0.0875], None),
    (r#"^gpt-5\.1(?:$|-)"#, [0.625, 5.0, 0.0625], None),
    (r#"^gpt-5(?:$|-)"#, [0.625, 5.0, 0.0625], None),
    (r#"^o4-mini(?:$|-)"#, [0.55, 2.2, 0.138], None),
    (r#"^o3(?:$|-)"#, [1.0, 4.0, 0.25], None),
];
/// service/ocm/service_usage.go priorityModelFamilies: (pattern, pricing,
/// premium) per 1M tokens [input, output, cached_input].
const OCM_PRIORITY_FAMILIES: &[OcmModelFamily] = &[
    (
        r#"^gpt-5\.4(?:$|-)"#,
        [5.0, 30.0, 0.5],
        Some([10.0, 45.0, 1.0]),
    ),
    (r#"^gpt-5\.3-codex(?:$|-)"#, [3.5, 28.0, 0.35], None),
    (r#"^gpt-5\.2-codex(?:$|-)"#, [3.5, 28.0, 0.35], None),
    (r#"^gpt-5\.1-codex-max(?:$|-)"#, [2.5, 20.0, 0.25], None),
    (r#"^gpt-5\.1-codex(?:$|-)"#, [2.5, 20.0, 0.25], None),
    (r#"^gpt-5-codex-mini(?:$|-)"#, [0.45, 3.6, 0.045], None),
    (r#"^gpt-5-codex(?:$|-)"#, [2.5, 20.0, 0.25], None),
    (r#"^gpt-5-mini(?:$|-)"#, [0.45, 3.6, 0.045], None),
    (r#"^gpt-5\.2(?:$|-)"#, [3.5, 28.0, 0.35], None),
    (r#"^gpt-5\.1(?:$|-)"#, [2.5, 20.0, 0.25], None),
    (r#"^gpt-5(?:$|-)"#, [2.5, 20.0, 0.25], None),
    (r#"^o4-mini(?:$|-)"#, [2.0, 8.0, 0.5], None),
    (r#"^o3(?:$|-)"#, [3.5, 14.0, 0.875], None),
    (r#"^gpt-4\.1-nano(?:$|-)"#, [0.2, 0.8, 0.05], None),
    (r#"^gpt-4\.1-mini(?:$|-)"#, [0.7, 2.8, 0.175], None),
    (r#"^gpt-4\.1(?:$|-)"#, [3.5, 14.0, 0.875], None),
    (r#"^gpt-4o-mini(?:$|-)"#, [0.25, 1.0, 0.125], None),
    (r#"^gpt-4o(?:$|-)"#, [4.25, 17.0, 2.125], None),
];
const OCM_DEFAULT_PRICING: [f64; 3] = [2.5, 10.0, 1.25];

fn usage_round_cost(cost: f64) -> f64 {
    // math.Round(cost*100)/100 (round half away from zero).
    (cost * 100.0).round() / 100.0
}

fn ccm_pricing(model: &str, context_window: i64) -> [f64; 5] {
    let premium = context_window >= 1_000_000;
    for (pattern, standard, premium_pricing) in CCM_MODEL_FAMILIES {
        if regex::Regex::new(pattern).is_ok_and(|re| re.is_match(model)) {
            if premium {
                if let Some(pricing) = premium_pricing {
                    return *pricing;
                }
            }
            return *standard;
        }
    }
    CCM_DEFAULT_PRICING
}

fn ccm_cost(stats: &UsageStats, model: &str, context_window: i64) -> f64 {
    let pricing = ccm_pricing(model, context_window);
    let cache_creation_cost =
        if stats.cache_creation_5m_input_tokens > 0 || stats.cache_creation_1h_input_tokens > 0 {
            stats.cache_creation_5m_input_tokens as f64 * pricing[3]
                + stats.cache_creation_1h_input_tokens as f64 * pricing[4]
        } else {
            stats.cache_creation_input_tokens as f64 * pricing[3]
        };
    let cost = (stats.input_tokens as f64 * pricing[0]
        + stats.output_tokens as f64 * pricing[1]
        + stats.cache_read_input_tokens as f64 * pricing[2]
        + cache_creation_cost)
        / 1_000_000.0;
    usage_round_cost(cost)
}

/// service/ccm/service.go detectContextWindow.
fn ccm_detect_context_window(beta_header: &str, total_input_tokens: i64) -> i64 {
    if total_input_tokens > 200_000
        && beta_header
            .split(',')
            .any(|feature| feature.trim().starts_with("context-1m"))
    {
        return 1_000_000;
    }
    200_000
}

fn ocm_normalize_service_tier(service_tier: &str) -> &'static str {
    match service_tier.trim().to_ascii_lowercase().as_str() {
        "flex" => "flex",
        "priority" => "priority",
        // "", auto, default, scale and anything else -> default
        // (normalizeServiceTier).
        _ => "default",
    }
}

fn ocm_families(service_tier: &str) -> &'static [OcmModelFamily] {
    match ocm_normalize_service_tier(service_tier) {
        "flex" => OCM_FLEX_FAMILIES,
        "priority" => OCM_PRIORITY_FAMILIES,
        _ => OCM_STANDARD_FAMILIES,
    }
}

fn ocm_find_pricing(
    model: &str,
    context_window: i64,
    families: &[OcmModelFamily],
) -> Option<[f64; 3]> {
    let premium = context_window >= 1_050_000;
    for (pattern, pricing, premium_pricing) in families {
        if regex::Regex::new(pattern).is_ok_and(|re| re.is_match(model)) {
            if premium {
                if let Some(pricing) = premium_pricing {
                    return Some(*pricing);
                }
            }
            return Some(*pricing);
        }
    }
    None
}

fn ocm_has_premium_pricing(model: &str, families: &[OcmModelFamily]) -> bool {
    for (pattern, _, premium_pricing) in families {
        if regex::Regex::new(pattern).is_ok_and(|re| re.is_match(model)) {
            return premium_pricing.is_some();
        }
    }
    false
}

fn ocm_normalize_gpt5_model(model: &str) -> String {
    if !model.starts_with("gpt-5.") {
        return model.to_string();
    }
    let normalized = if model.contains("-codex-mini") {
        "gpt-5.1-codex-mini"
    } else if model.contains("-codex-max") {
        "gpt-5.1-codex-max"
    } else if model.contains("-codex") {
        "gpt-5.3-codex"
    } else if model.contains("-chat-latest") {
        "gpt-5.2-chat-latest"
    } else if model.contains("-pro") {
        "gpt-5.4-pro"
    } else if model.contains("-mini") {
        "gpt-5-mini"
    } else if model.contains("-nano") {
        "gpt-5-nano"
    } else {
        "gpt-5.4"
    };
    normalized.to_string()
}

fn ocm_pricing(model: &str, service_tier: &str, context_window: i64) -> [f64; 3] {
    let tier = ocm_normalize_service_tier(service_tier);
    let families = ocm_families(tier);
    if let Some(pricing) = ocm_find_pricing(model, context_window, families) {
        return pricing;
    }
    let normalized = ocm_normalize_gpt5_model(model);
    if normalized != model {
        if let Some(pricing) = ocm_find_pricing(&normalized, context_window, families) {
            return pricing;
        }
    }
    if tier != "default" {
        if let Some(pricing) = ocm_find_pricing(model, context_window, OCM_STANDARD_FAMILIES) {
            return pricing;
        }
        if normalized != model {
            if let Some(pricing) =
                ocm_find_pricing(&normalized, context_window, OCM_STANDARD_FAMILIES)
            {
                return pricing;
            }
        }
    }
    OCM_DEFAULT_PRICING
}

/// service/ocm/service_usage.go detectContextWindow.
fn ocm_detect_context_window(model: &str, service_tier: &str, input_tokens: i64) -> i64 {
    if input_tokens <= 272_000 {
        return 272_000;
    }
    let tier = ocm_normalize_service_tier(service_tier);
    let families = ocm_families(tier);
    let normalized = ocm_normalize_gpt5_model(model);
    if ocm_has_premium_pricing(model, families)
        || (normalized != model && ocm_has_premium_pricing(&normalized, families))
    {
        return 1_050_000;
    }
    if tier != "default"
        && (ocm_has_premium_pricing(model, OCM_STANDARD_FAMILIES)
            || (normalized != model && ocm_has_premium_pricing(&normalized, OCM_STANDARD_FAMILIES)))
    {
        return 1_050_000;
    }
    272_000
}

fn ocm_cost(stats: &UsageStats, model: &str, service_tier: &str, context_window: i64) -> f64 {
    let pricing = ocm_pricing(model, service_tier, context_window);
    let regular_input = (stats.input_tokens - stats.cached_tokens).max(0);
    let cost = (regular_input as f64 * pricing[0]
        + stats.output_tokens as f64 * pricing[1]
        + stats.cached_tokens as f64 * pricing[2])
        / 1_000_000.0;
    usage_round_cost(cost)
}

/// Weekly cycle hint -> week_start_unix (deriveWeekStartUnix).
fn usage_week_start(window_minutes: i64, reset_at_unix: i64) -> i64 {
    if window_minutes <= 0 || reset_at_unix <= 0 {
        return 0;
    }
    reset_at_unix - window_minutes * 60
}

/// service/ccm/service.go extractWeeklyCycleHint.
fn ccm_week_start(headers: &HashMap<String, String>) -> i64 {
    let reset = headers
        .get("anthropic-ratelimit-unified-7d-reset")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0);
    usage_week_start(604_800 / 60, reset)
}

/// service/ocm/service.go extractWeeklyCycleHint.
fn ocm_week_start(headers: &HashMap<String, String>) -> i64 {
    fn normalize(identifier: &str) -> String {
        // normalizeRateLimitIdentifier: trim, lower, "_" -> "-".
        identifier.trim().to_ascii_lowercase().replace('_', "-")
    }
    fn for_limit(headers: &HashMap<String, String>, identifier: &str) -> i64 {
        let identifier = normalize(identifier);
        if identifier.is_empty() {
            return 0;
        }
        let window = headers
            .get(&format!("x-{identifier}-secondary-window-minutes"))
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(0);
        let reset = headers
            .get(&format!("x-{identifier}-secondary-reset-at"))
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(0);
        usage_week_start(window, reset)
    }
    if let Some(active) = headers.get("x-codex-active-limit") {
        let hint = for_limit(headers, active);
        if hint != 0 {
            return hint;
        }
    }
    for_limit(headers, "codex")
}

fn usage_format_time(unix: Option<i64>) -> String {
    match unix {
        // Go zero time.Time JSON.
        None => "0001-01-01T00:00:00Z".to_string(),
        Some(unix) => jiff::Timestamp::from_second(unix)
            .map(|t| t.to_string())
            .unwrap_or_else(|_| "0001-01-01T00:00:00Z".to_string()),
    }
}

fn usage_parse_time(text: &str) -> Option<i64> {
    if text.starts_with("0001-01-01") {
        return None;
    }
    text.parse::<jiff::Timestamp>().ok().map(|t| t.as_second())
}

/// formatWeekStartKey: local "2006-01-02 15:04:05 UTC+8".
fn usage_week_key(week_start_unix: i64) -> String {
    let Ok(timestamp) = jiff::Timestamp::from_second(week_start_unix) else {
        return String::new();
    };
    let zoned = timestamp.to_zoned(jiff::tz::TimeZone::system());
    let offset_seconds = zoned.offset().seconds();
    let sign = if offset_seconds < 0 { "-" } else { "+" };
    let abs = offset_seconds.abs();
    let label = if abs % 3600 == 0 {
        format!("UTC{sign}{}", abs / 3600)
    } else {
        format!("UTC{sign}{}:{:02}", abs / 3600, (abs % 3600) / 60)
    };
    format!("{} {label}", zoned.strftime("%Y-%m-%d %H:%M:%S"))
}

fn usage_json_string(value: &str) -> String {
    // Go encoding/json also escapes <, >, &.
    serde_json::to_string(value)
        .unwrap_or_else(|_| "\"\"".into())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

fn usage_json_cost(cost: f64) -> String {
    // Go marshals float64 5 as `5`, not `5.0`.
    if cost.fract() == 0.0 && cost.abs() < 1e15 {
        format!("{}", cost as i64)
    } else {
        serde_json::Number::from_f64(cost)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "0".into())
    }
}

impl UsageTracker {
    /// AggregatedUsage.Load: missing file is fine, a corrupt
    /// file disables tracking (caller logs and drops it).
    fn load(kind: &str, path: &str) -> Result<Arc<Self>, String> {
        let mut state = UsageState {
            last_updated_unix: None,
            combinations: Vec::new(),
        };
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let value: serde_json::Value =
                    serde_json::from_str(&text).map_err(|e| e.to_string())?;
                state.last_updated_unix = value["last_updated"].as_str().and_then(usage_parse_time);
                if let Some(combinations) = value["combinations"].as_array() {
                    for combination in combinations {
                        let read_stats = |stats: &serde_json::Value| UsageStats {
                            request_count: stats["request_count"].as_i64().unwrap_or(0),
                            messages_count: stats["messages_count"].as_i64().unwrap_or(0),
                            // ocm UsageStats.UnmarshalJSON legacy
                            // prompt/completion token names.
                            input_tokens: stats["input_tokens"]
                                .as_i64()
                                .filter(|v| *v != 0)
                                .unwrap_or_else(|| stats["prompt_tokens"].as_i64().unwrap_or(0)),
                            output_tokens: stats["output_tokens"]
                                .as_i64()
                                .filter(|v| *v != 0)
                                .unwrap_or_else(|| {
                                    stats["completion_tokens"].as_i64().unwrap_or(0)
                                }),
                            cached_tokens: stats["cached_tokens"].as_i64().unwrap_or(0),
                            cache_read_input_tokens: stats["cache_read_input_tokens"]
                                .as_i64()
                                .unwrap_or(0),
                            cache_creation_input_tokens: stats["cache_creation_input_tokens"]
                                .as_i64()
                                .unwrap_or(0),
                            cache_creation_5m_input_tokens: stats["cache_creation_5m_input_tokens"]
                                .as_i64()
                                .unwrap_or(0),
                            cache_creation_1h_input_tokens: stats["cache_creation_1h_input_tokens"]
                                .as_i64()
                                .unwrap_or(0),
                        };
                        let mut by_user = std::collections::BTreeMap::new();
                        if let Some(users) = combination["by_user"].as_object() {
                            for (user, stats) in users {
                                by_user.insert(user.clone(), read_stats(stats));
                            }
                        }
                        let mut context_window =
                            combination["context_window"].as_i64().unwrap_or(0);
                        let service_tier = if kind == "ocm" {
                            // normalizeCombinations (ocm).
                            if context_window <= 0 {
                                context_window = 272_000;
                            }
                            ocm_normalize_service_tier(
                                combination["service_tier"].as_str().unwrap_or_default(),
                            )
                            .to_string()
                        } else {
                            String::new()
                        };
                        state.combinations.push(UsageCombination {
                            model: combination["model"]
                                .as_str()
                                .unwrap_or_default()
                                .to_string(),
                            service_tier,
                            context_window,
                            week_start_unix: combination["week_start_unix"].as_i64().unwrap_or(0),
                            total: read_stats(&combination["total"]),
                            by_user,
                        });
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        Ok(Arc::new(Self {
            kind: kind.to_string(),
            path: path.to_string(),
            state: Mutex::new(state),
            save_state: Mutex::new((None, false)),
        }))
    }

    fn combination_cost(&self, combination: &UsageCombination, stats: &UsageStats) -> f64 {
        if self.kind == "ccm" {
            ccm_cost(stats, &combination.model, combination.context_window)
        } else {
            ocm_cost(
                stats,
                &combination.model,
                &combination.service_tier,
                combination.context_window,
            )
        }
    }

    /// AggregatedUsage.ToJSON + MarshalIndent("", "  ").
    fn to_json(&self, state: &UsageState) -> String {
        let stats_json = |combination: &UsageCombination, stats: &UsageStats, indent: &str| {
            let cost = self.combination_cost(combination, stats);
            let mut lines = vec![format!(
                "{indent}\"request_count\": {}",
                stats.request_count
            )];
            if self.kind == "ccm" {
                lines.push(format!(
                    "{indent}\"messages_count\": {}",
                    stats.messages_count
                ));
            }
            lines.push(format!("{indent}\"input_tokens\": {}", stats.input_tokens));
            lines.push(format!(
                "{indent}\"output_tokens\": {}",
                stats.output_tokens
            ));
            if self.kind == "ccm" {
                lines.push(format!(
                    "{indent}\"cache_read_input_tokens\": {}",
                    stats.cache_read_input_tokens
                ));
                lines.push(format!(
                    "{indent}\"cache_creation_input_tokens\": {}",
                    stats.cache_creation_input_tokens
                ));
                if stats.cache_creation_5m_input_tokens != 0 {
                    lines.push(format!(
                        "{indent}\"cache_creation_5m_input_tokens\": {}",
                        stats.cache_creation_5m_input_tokens
                    ));
                }
                if stats.cache_creation_1h_input_tokens != 0 {
                    lines.push(format!(
                        "{indent}\"cache_creation_1h_input_tokens\": {}",
                        stats.cache_creation_1h_input_tokens
                    ));
                }
            } else {
                lines.push(format!(
                    "{indent}\"cached_tokens\": {}",
                    stats.cached_tokens
                ));
            }
            lines.push(format!("{indent}\"cost_usd\": {}", usage_json_cost(cost)));
            format!(
                "{{\n{}\n{}}}",
                lines.join(",\n"),
                &indent[..indent.len() - 2]
            )
        };
        let mut total_cost = 0.0;
        let mut by_user_cost: std::collections::BTreeMap<String, f64> = Default::default();
        let mut by_week_cost: std::collections::BTreeMap<String, f64> = Default::default();
        let mut by_user_week_cost: std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<String, f64>,
        > = Default::default();
        let mut combination_texts: Vec<String> = Vec::new();
        for combination in &state.combinations {
            let combination_cost = self.combination_cost(combination, &combination.total);
            total_cost += combination_cost;
            if combination.week_start_unix > 0 {
                let week_key = usage_week_key(combination.week_start_unix);
                *by_week_cost.entry(week_key.clone()).or_default() += combination_cost;
                for (user, stats) in &combination.by_user {
                    *by_user_week_cost
                        .entry(user.clone())
                        .or_default()
                        .entry(week_key.clone())
                        .or_default() += self.combination_cost(combination, stats);
                }
            }
            let mut lines = vec![format!(
                "      \"model\": {}",
                usage_json_string(&combination.model)
            )];
            if self.kind == "ocm" && !combination.service_tier.is_empty() {
                lines.push(format!(
                    "      \"service_tier\": {}",
                    usage_json_string(&combination.service_tier)
                ));
            }
            lines.push(format!(
                "      \"context_window\": {}",
                combination.context_window
            ));
            if combination.week_start_unix != 0 {
                lines.push(format!(
                    "      \"week_start_unix\": {}",
                    combination.week_start_unix
                ));
            }
            lines.push(format!(
                "      \"total\": {}",
                stats_json(combination, &combination.total, "        ")
            ));
            if combination.by_user.is_empty() {
                lines.push("      \"by_user\": {}".to_string());
            } else {
                let users: Vec<String> = combination
                    .by_user
                    .iter()
                    .map(|(user, stats)| {
                        *by_user_cost.entry(user.clone()).or_default() +=
                            self.combination_cost(combination, stats);
                        format!(
                            "        {}: {}",
                            usage_json_string(user),
                            stats_json(combination, stats, "          ")
                        )
                    })
                    .collect();
                lines.push(format!(
                    "      \"by_user\": {{\n{}\n      }}",
                    users.join(",\n")
                ));
            }
            combination_texts.push(format!("    {{\n{}\n    }}", lines.join(",\n")));
        }
        let cost_map_json = |map: &std::collections::BTreeMap<String, f64>, indent: &str| {
            if map.is_empty() {
                return "{}".to_string();
            }
            let entries: Vec<String> = map
                .iter()
                .map(|(key, cost)| {
                    format!(
                        "{indent}  {}: {}",
                        usage_json_string(key),
                        usage_json_cost(usage_round_cost(*cost))
                    )
                })
                .collect();
            format!("{{\n{}\n{indent}}}", entries.join(",\n"))
        };
        let mut cost_lines = vec![
            format!(
                "    \"total_usd\": {}",
                usage_json_cost(usage_round_cost(total_cost))
            ),
            format!("    \"by_user\": {}", cost_map_json(&by_user_cost, "    ")),
        ];
        if !by_week_cost.is_empty() {
            cost_lines.push(format!(
                "    \"by_week\": {}",
                cost_map_json(&by_week_cost, "    ")
            ));
        }
        if !by_user_week_cost.is_empty() {
            let users: Vec<String> = by_user_week_cost
                .iter()
                .map(|(user, weeks)| {
                    format!(
                        "      {}: {}",
                        usage_json_string(user),
                        cost_map_json(weeks, "      ")
                    )
                })
                .collect();
            cost_lines.push(format!(
                "    \"by_user_and_week\": {{\n{}\n    }}",
                users.join(",\n")
            ));
        }
        let combinations = if combination_texts.is_empty() {
            "[]".to_string()
        } else {
            format!("[\n{}\n  ]", combination_texts.join(",\n"))
        };
        format!(
            "{{\n  \"last_updated\": {},\n  \"costs\": {{\n{}\n  }},\n  \"combinations\": {}\n}}",
            usage_json_string(&usage_format_time(state.last_updated_unix)),
            cost_lines.join(",\n"),
            combinations
        )
    }

    /// AggregatedUsage.Save: tmp file + rename, 0644.
    fn save(&self) -> Result<(), String> {
        let text = {
            let state = self.state.lock().unwrap();
            self.to_json(&state)
        };
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let tmp = format!("{}.tmp", self.path);
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
        }
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        self.save_state.lock().unwrap().0 = Some(Instant::now());
        Ok(())
    }

    /// scheduleSave: at most one save per minute.
    fn schedule_save(self: &Arc<Self>) {
        const SAVE_INTERVAL: Duration = Duration::from_secs(60);
        let delay = {
            let mut save_state = self.save_state.lock().unwrap();
            match save_state.0 {
                None => Some(Duration::ZERO),
                Some(last) if last.elapsed() >= SAVE_INTERVAL => Some(Duration::ZERO),
                Some(last) => {
                    if save_state.1 {
                        None
                    } else {
                        save_state.1 = true;
                        Some(SAVE_INTERVAL - last.elapsed())
                    }
                }
            }
        };
        let Some(delay) = delay else { return };
        let tracker = self.clone();
        tokio::spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
                tracker.save_state.lock().unwrap().1 = false;
            }
            if let Err(e) = tracker.save() {
                eprintln!("save usage statistics: {e}");
            }
        });
    }

    /// AddUsageWithCycleHint (ccm field set; ocm passes
    /// messages/cache fields as 0 and cached_tokens).
    #[allow(clippy::too_many_arguments)]
    fn add_usage(
        self: &Arc<Self>,
        model: &str,
        service_tier: &str,
        context_window: i64,
        week_start_unix: i64,
        user: &str,
        delta: UsageStats,
    ) {
        if model.is_empty() || context_window <= 0 {
            return;
        }
        let service_tier = if self.kind == "ocm" {
            ocm_normalize_service_tier(service_tier).to_string()
        } else {
            String::new()
        };
        {
            let mut state = self.state.lock().unwrap();
            state.last_updated_unix = Some(unix_now() as i64);
            let index = match state.combinations.iter().position(|c| {
                c.model == model
                    && c.service_tier == service_tier
                    && c.context_window == context_window
                    && c.week_start_unix == week_start_unix
            }) {
                Some(index) => index,
                None => {
                    state.combinations.push(UsageCombination {
                        model: model.to_string(),
                        service_tier: service_tier.clone(),
                        context_window,
                        week_start_unix,
                        total: UsageStats::default(),
                        by_user: Default::default(),
                    });
                    state.combinations.len() - 1
                }
            };
            let combination = &mut state.combinations[index];
            let mut delta = delta;
            if delta.cache_creation_input_tokens == 0 {
                delta.cache_creation_input_tokens =
                    delta.cache_creation_5m_input_tokens + delta.cache_creation_1h_input_tokens;
            }
            let apply = |stats: &mut UsageStats| {
                stats.request_count += 1;
                stats.messages_count += delta.messages_count;
                stats.input_tokens += delta.input_tokens;
                stats.output_tokens += delta.output_tokens;
                stats.cached_tokens += delta.cached_tokens;
                stats.cache_read_input_tokens += delta.cache_read_input_tokens;
                stats.cache_creation_input_tokens += delta.cache_creation_input_tokens;
                stats.cache_creation_5m_input_tokens += delta.cache_creation_5m_input_tokens;
                stats.cache_creation_1h_input_tokens += delta.cache_creation_1h_input_tokens;
            };
            apply(&mut combination.total);
            if !user.is_empty() {
                apply(combination.by_user.entry(user.to_string()).or_default());
            }
        }
        self.schedule_save();
    }
}

// ---- ccm/ocm (SBR `service/ccm`, `service/ocm`) ----

struct CredentialProxy {
    kind: String,
    credential_path: String,
    users: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    detour: Option<String>,
    /// Test/host override of the upstream base URL; empty means
    /// the official fixed upstream.
    upstream_override: Mutex<Option<String>>,
    /// Usage accounting when usages_path is configured and
    /// loaded (a corrupt file disables it, official Load).
    usage: Option<Arc<UsageTracker>>,
    /// Credentials read once at Start (service.go Start
    /// platformReadCredentials); refreshed in place when the
    /// OAuth token nears expiry (credential.go needsRefresh).
    credentials: Mutex<Option<serde_json::Value>>,
}

impl CredentialProxy {
    fn default_credential_path(&self) -> String {
        if let Some(path) = &self.credential_path_opt() {
            return path.clone();
        }
        let home = std::env::var("HOME").unwrap_or_default();
        if self.kind == "ccm" {
            // service/ccm/credential.go getDefaultCredentialsPath
            if let Ok(dir) = std::env::var("CLAUDE_CONFIG_DIR") {
                return format!("{dir}/.credentials.json");
            }
            format!("{home}/.claude/.credentials.json")
        } else {
            // service/ocm/credential.go getDefaultCredentialsPath
            if let Ok(dir) = std::env::var("CODEX_HOME") {
                return format!("{dir}/auth.json");
            }
            format!("{home}/.codex/auth.json")
        }
    }
    fn credential_path_opt(&self) -> Option<String> {
        if self.credential_path.is_empty() {
            None
        } else {
            Some(self.credential_path.clone())
        }
    }

    fn load_credentials(&self) -> Result<serde_json::Value, String> {
        let path = self.default_credential_path();
        let raw =
            std::fs::read_to_string(&path).map_err(|e| format!("read credentials {path}: {e}"))?;
        serde_json::from_str(&raw).map_err(|e| e.to_string())
    }

    /// (access token, account id, api-key mode)
    fn access_token(
        &self,
        credentials: &serde_json::Value,
    ) -> Result<(String, String, bool), String> {
        if self.kind == "ccm" {
            let oauth = credentials
                .get("claudeAiOauth")
                .ok_or("claudeAiOauth field not found in credentials")?;
            let token = oauth["accessToken"].as_str().unwrap_or_default();
            if token.is_empty() {
                return Err("accessToken is empty".into());
            }
            Ok((token.to_string(), String::new(), false))
        } else {
            let api_key = credentials["OPENAI_API_KEY"].as_str().unwrap_or_default();
            if !api_key.is_empty() {
                return Ok((api_key.to_string(), String::new(), true));
            }
            let token = credentials["tokens"]["access_token"]
                .as_str()
                .unwrap_or_default();
            if token.is_empty() {
                return Err("access_token is empty".into());
            }
            let account = credentials["tokens"]["account_id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            Ok((token.to_string(), account, false))
        }
    }

    fn cached_credentials(&self) -> Option<serde_json::Value> {
        self.credentials.lock().unwrap().clone()
    }

    fn api_key_mode_cached(&self) -> bool {
        self.kind == "ocm"
            && self
                .cached_credentials()
                .is_some_and(|c| !c["OPENAI_API_KEY"].as_str().unwrap_or_default().is_empty())
    }

    /// credential.go needsRefresh: ccm expiresAt within the
    /// 60s buffer; ocm last_refresh at least 8 days old (or
    /// absent) with a refresh token and no API key.
    fn needs_refresh(&self, credentials: &serde_json::Value) -> bool {
        if self.kind == "ccm" {
            let expires_at = credentials["claudeAiOauth"]["expiresAt"]
                .as_i64()
                .unwrap_or(0);
            expires_at != 0 && (unix_now() as i64) * 1000 >= expires_at - 60_000
        } else {
            if !credentials["OPENAI_API_KEY"]
                .as_str()
                .unwrap_or_default()
                .is_empty()
            {
                return false;
            }
            if credentials["tokens"]["refresh_token"]
                .as_str()
                .unwrap_or_default()
                .is_empty()
            {
                return false;
            }
            match credentials["last_refresh"]
                .as_str()
                .and_then(rfc3339_to_unix)
            {
                None => true,
                Some(last) => unix_now() as i64 - last >= 8 * 24 * 3600,
            }
        }
    }

    /// getAccessToken (service.go): refresh + persist when
    /// needed, else the cached token.
    async fn access_token_refresh(
        &self,
        engine: &Arc<Engine>,
    ) -> Result<(String, String, bool), String> {
        let credentials = match self.cached_credentials() {
            Some(c) => c,
            None => {
                let loaded = self.load_credentials()?;
                *self.credentials.lock().unwrap() = Some(loaded.clone());
                loaded
            }
        };
        if !self.needs_refresh(&credentials) {
            return self.access_token(&credentials);
        }
        let refreshed = self.refresh_credentials(engine, &credentials).await?;
        *self.credentials.lock().unwrap() = Some(refreshed.clone());
        // platformWriteCredentials: 0600, indent 2; a persist
        // failure only warns upstream.
        let path = self.default_credential_path();
        let encoded = serde_json::to_vec_pretty(&refreshed).unwrap_or_default();
        if let Err(e) = std::fs::write(&path, encoded) {
            engine.log(LogLevel::Warn, format!("persist refreshed token: {e}"));
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
        }
        self.access_token(&refreshed)
    }

    async fn refresh_credentials(
        &self,
        engine: &Arc<Engine>,
        credentials: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        // credential.go refreshToken request shapes.
        let (refresh_token, client_id, token_base, token_path, scope) = if self.kind == "ccm" {
            (
                credentials["claudeAiOauth"]["refreshToken"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                "9d1c250a-e61b-44d9-88ed-5944d1962f5e",
                "https://console.anthropic.com",
                "/v1/oauth/token",
                None,
            )
        } else {
            (
                credentials["tokens"]["refresh_token"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                "app_EMoamEEZ73f0CkXaXp7hrann",
                "https://auth.openai.com",
                "/oauth/token",
                Some("openid profile email"),
            )
        };
        if refresh_token.is_empty() {
            return Err("refresh token is empty".into());
        }
        let mut payload = serde_json::json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
        });
        if let Some(scope) = scope {
            payload["scope"] = serde_json::json!(scope);
        }
        let body = serde_json::to_vec(&payload).unwrap_or_default();
        // A host/test upstream override also serves the token
        // endpoint so refresh is testable offline.
        let base = self
            .upstream_override
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| token_base.to_string());
        let (mut upstream, host, base_path) = dial_upstream(engine, self, &base)
            .await
            .map_err(|e| e.to_string())?;
        let head = format!(
            "POST {base_path}{token_path} HTTP/1.1\r\nHost: {host}\r\n             Content-Type: application/json\r\nAccept: application/json\r\n             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        upstream
            .write_all(head.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        upstream.write_all(&body).await.map_err(|e| e.to_string())?;
        let _ = upstream.flush().await;
        let (status, headers, rest) = read_proxy_response_head(&mut upstream)
            .await
            .ok_or("refresh failed: no response")?;
        let (mode, remaining) = if proxy_header(&headers, "transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            (ProxyBodyMode::Chunked, None)
        } else if let Some(length) =
            proxy_header(&headers, "content-length").and_then(|v| v.parse::<usize>().ok())
        {
            (ProxyBodyMode::Length, Some(length))
        } else {
            (ProxyBodyMode::Eof, None)
        };
        let mut decoder = ProxyBodyDecoder::new(rest, mode, remaining);
        let mut response_body = Vec::new();
        while let Some(chunk) = decoder.next_piece(&mut upstream).await {
            response_body.extend_from_slice(&chunk);
            if response_body.len() > 1024 * 1024 {
                break;
            }
        }
        if status != 200 {
            return Err(format!(
                "refresh failed: {status} {}",
                String::from_utf8_lossy(&response_body)
            ));
        }
        let token: serde_json::Value =
            serde_json::from_slice(&response_body).map_err(|e| format!("decode response: {e}"))?;
        let mut refreshed = credentials.clone();
        if self.kind == "ccm" {
            let oauth = &mut refreshed["claudeAiOauth"];
            oauth["accessToken"] = token["access_token"].clone();
            if !token["refresh_token"]
                .as_str()
                .unwrap_or_default()
                .is_empty()
            {
                oauth["refreshToken"] = token["refresh_token"].clone();
            }
            let expires_in = token["expires_in"].as_i64().unwrap_or(0);
            oauth["expiresAt"] = serde_json::json!((unix_now() as i64) * 1000 + expires_in * 1000);
        } else {
            if refreshed["tokens"].is_null() {
                refreshed["tokens"] = serde_json::json!({});
            }
            for (from, to) in [
                ("id_token", "id_token"),
                ("access_token", "access_token"),
                ("refresh_token", "refresh_token"),
            ] {
                if !token[from].as_str().unwrap_or_default().is_empty() {
                    refreshed["tokens"][to] = token[from].clone();
                }
            }
            refreshed["last_refresh"] = serde_json::json!(unix_to_rfc3339(unix_now() as i64));
        }
        Ok(refreshed)
    }

    fn upstream_base(&self, api_key_mode: bool) -> String {
        if let Some(over) = self.upstream_override.lock().unwrap().clone() {
            return over;
        }
        match (self.kind.as_str(), api_key_mode) {
            ("ccm", _) => "https://api.anthropic.com".into(),
            (_, true) => "https://api.openai.com".into(),
            _ => "https://chatgpt.com/backend-api/codex".into(),
        }
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

async fn write_proxy_error(stream: &mut BoxStream, status: u16, error_type: &str, message: &str) {
    // service/ccm/service.go writeJSONError shape.
    write_json(
        stream,
        status,
        &serde_json::json!({
            "type": "error",
            "error": { "type": error_type, "message": message },
        }),
        &[],
    )
    .await;
}

/// Dial the upstream (https via rustls, or plain http for a
/// test override), honoring the configured detour outbound.
async fn dial_upstream(
    engine: &Arc<Engine>,
    proxy: &CredentialProxy,
    base: &str,
) -> Result<(BoxStream, String, String), CoreError> {
    let (scheme, rest) = base
        .split_once("://")
        .ok_or_else(|| msg(format!("invalid upstream base: {base}")))?;
    let (authority, base_path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, String::new()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => {
            (host.to_string(), port.parse::<u16>().unwrap_or(443))
        }
        _ => (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        ),
    };
    let target = common::Target {
        host: host.clone(),
        port,
        network: "tcp".into(),
        inbound: proxy.kind.clone(),
        meta: Default::default(),
    };
    use adapter::DialContext;
    let stream = engine.dial_detour(proxy.detour.as_deref(), &target).await?;
    if scheme == "https" {
        let tls = option::TlsOptions {
            enabled: true,
            server_name: Some(host.clone()),
            alpn: vec!["http/1.1".into()],
            ..Default::default()
        };
        let config = transport::tls::tls_client_config(&tls, &host, None)?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| msg("invalid upstream server name"))?;
        let stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| msg(format!("upstream tls: {e}")))?;
        Ok((Box::pin(stream), host, base_path))
    } else {
        Ok((stream, host, base_path))
    }
}

/// Incremental HTTP/1.1 response body framing decoder
/// (chunked / content-length / read-to-EOF) for the tracked
/// proxy path; the untracked path relays raw bytes.
struct ProxyBodyDecoder {
    buffered: Vec<u8>,
    mode: ProxyBodyMode,
    /// Chunked: bytes left in current chunk (None between
    /// chunks). Length: bytes left in body.
    remaining: Option<usize>,
}

#[derive(Clone, Copy, PartialEq)]
enum ProxyBodyMode {
    Chunked,
    Length,
    Eof,
    Done,
}

impl ProxyBodyDecoder {
    fn new(buffered: Vec<u8>, mode: ProxyBodyMode, remaining: Option<usize>) -> Self {
        Self {
            buffered,
            mode,
            remaining,
        }
    }

    async fn fill(&mut self, upstream: &mut BoxStream) -> bool {
        let mut chunk = [0u8; 16384];
        match upstream.read(&mut chunk).await {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                self.buffered.extend_from_slice(&chunk[..n]);
                true
            }
        }
    }

    /// Next decoded body piece; None at end of body.
    async fn next_piece(&mut self, upstream: &mut BoxStream) -> Option<Vec<u8>> {
        loop {
            match self.mode {
                ProxyBodyMode::Done => return None,
                ProxyBodyMode::Eof => {
                    if !self.buffered.is_empty() {
                        return Some(std::mem::take(&mut self.buffered));
                    }
                    if !self.fill(upstream).await {
                        self.mode = ProxyBodyMode::Done;
                        return None;
                    }
                }
                ProxyBodyMode::Length => {
                    let remaining = self.remaining.unwrap_or(0);
                    if remaining == 0 {
                        self.mode = ProxyBodyMode::Done;
                        return None;
                    }
                    if self.buffered.is_empty() && !self.fill(upstream).await {
                        self.mode = ProxyBodyMode::Done;
                        return None;
                    }
                    let take = remaining.min(self.buffered.len());
                    self.remaining = Some(remaining - take);
                    return Some(self.buffered.drain(..take).collect());
                }
                ProxyBodyMode::Chunked => match self.remaining {
                    None => {
                        // Chunk-size line.
                        let line_end = loop {
                            if let Some(pos) = self.buffered.windows(2).position(|w| w == b"\r\n") {
                                break pos;
                            }
                            if !self.fill(upstream).await {
                                self.mode = ProxyBodyMode::Done;
                                return None;
                            }
                        };
                        let line = String::from_utf8_lossy(&self.buffered[..line_end]).into_owned();
                        self.buffered.drain(..line_end + 2);
                        let size = usize::from_str_radix(
                            line.split(';').next().unwrap_or_default().trim(),
                            16,
                        )
                        .unwrap_or(0);
                        if size == 0 {
                            self.mode = ProxyBodyMode::Done;
                            return None;
                        }
                        self.remaining = Some(size);
                    }
                    Some(0) => {
                        // Trailing CRLF after chunk data.
                        while self.buffered.len() < 2 {
                            if !self.fill(upstream).await {
                                break;
                            }
                        }
                        let skip = self.buffered.len().min(2);
                        self.buffered.drain(..skip);
                        self.remaining = None;
                    }
                    Some(remaining) => {
                        if self.buffered.is_empty() && !self.fill(upstream).await {
                            self.mode = ProxyBodyMode::Done;
                            return None;
                        }
                        let take = remaining.min(self.buffered.len());
                        self.remaining = Some(remaining - take);
                        return Some(self.buffered.drain(..take).collect());
                    }
                },
            }
        }
    }
}

/// Read an upstream HTTP/1.1 response head; returns status,
/// headers (lower-cased names, in order) and leftover bytes.
async fn read_proxy_response_head(
    upstream: &mut BoxStream,
) -> Option<(u16, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match upstream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let status: u16 = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Some((status, headers, buf[header_end..].to_vec()))
}

fn proxy_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn decompress_proxy_body(encoding: &str, body: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    match encoding.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => {
            flate2::read::GzDecoder::new(body)
                .read_to_end(&mut out)
                .ok()?;
        }
        "deflate" => {
            flate2::read::ZlibDecoder::new(body)
                .read_to_end(&mut out)
                .ok()?;
        }
        "br" => {
            brotli::Decompressor::new(body, 8192)
                .read_to_end(&mut out)
                .ok()?;
        }
        "zstd" => {
            zstd::stream::read::Decoder::new(body)
                .ok()?
                .read_to_end(&mut out)
                .ok()?;
        }
        _ => return None,
    }
    Some(out)
}

/// Anthropic usage object (anthropic.Usage) -> stats delta.
fn ccm_usage_delta(usage: &serde_json::Value) -> UsageStats {
    UsageStats {
        input_tokens: usage["input_tokens"].as_i64().unwrap_or(0),
        output_tokens: usage["output_tokens"].as_i64().unwrap_or(0),
        cache_read_input_tokens: usage["cache_read_input_tokens"].as_i64().unwrap_or(0),
        cache_creation_input_tokens: usage["cache_creation_input_tokens"].as_i64().unwrap_or(0),
        cache_creation_5m_input_tokens: usage["cache_creation"]["ephemeral_5m_input_tokens"]
            .as_i64()
            .unwrap_or(0),
        cache_creation_1h_input_tokens: usage["cache_creation"]["ephemeral_1h_input_tokens"]
            .as_i64()
            .unwrap_or(0),
        ..Default::default()
    }
}

/// OpenAI usage extraction: chat completions vs responses
/// shapes (service/ocm/service.go handleResponseWithTracking).
fn ocm_usage_delta(
    value: &serde_json::Value,
    is_chat_completions: bool,
) -> (String, String, UsageStats) {
    let model = value["model"].as_str().unwrap_or_default().to_string();
    let service_tier = value["service_tier"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let usage = &value["usage"];
    let stats = if is_chat_completions {
        UsageStats {
            input_tokens: usage["prompt_tokens"].as_i64().unwrap_or(0),
            output_tokens: usage["completion_tokens"].as_i64().unwrap_or(0),
            cached_tokens: usage["prompt_tokens_details"]["cached_tokens"]
                .as_i64()
                .unwrap_or(0),
            ..Default::default()
        }
    } else {
        UsageStats {
            input_tokens: usage["input_tokens"].as_i64().unwrap_or(0),
            output_tokens: usage["output_tokens"].as_i64().unwrap_or(0),
            cached_tokens: usage["input_tokens_details"]["cached_tokens"]
                .as_i64()
                .unwrap_or(0),
            ..Default::default()
        }
    };
    (model, service_tier, stats)
}

struct TrackedResponse {
    tracker: Arc<UsageTracker>,
    kind: String,
    path: String,
    request_model: String,
    messages_count: i64,
    anthropic_beta: String,
    username: String,
}

/// Relay a tracked upstream response to the client while
/// extracting usage (handleResponseWithTracking in both
/// services). Headers/status go out first like the Go proxy;
/// the body is re-chunked. A content-encoded streaming body
/// is relayed as-is and not parsed (the tracked request path
/// strips Accept-Encoding, so upstreams answer identity).
async fn relay_tracked_response(
    stream: &mut BoxStream,
    upstream: &mut BoxStream,
    tracked: TrackedResponse,
) {
    let Some((status, headers, leftover)) = read_proxy_response_head(upstream).await else {
        write_proxy_error(stream, 502, "api_error", "upstream response read failed").await;
        return;
    };
    let header_map: HashMap<String, String> = headers.iter().cloned().collect();
    let content_type = proxy_header(&headers, "content-type").unwrap_or_default();
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let is_chat_completions = tracked.path == "/v1/chat/completions";
    let track = status == 200
        && (tracked.kind == "ccm"
            || is_chat_completions
            || tracked.path.starts_with("/v1/responses"));
    let mut is_streaming = media_type == "text/event-stream";
    if tracked.kind == "ocm" && !is_streaming && !is_chat_completions && content_type.is_empty() {
        is_streaming = true;
    }
    let content_encoding = proxy_header(&headers, "content-encoding")
        .unwrap_or_default()
        .to_string();
    let decompress = track
        && !is_streaming
        && matches!(
            content_encoding.trim().to_ascii_lowercase().as_str(),
            "gzip" | "x-gzip" | "deflate" | "br" | "zstd"
        );
    // Client head: upstream headers minus hop-by-hop/framing.
    let mut head = format!("HTTP/1.1 {status} {}\r\n", status_text(status));
    for (name, value) in &headers {
        if is_hop_by_hop(name) || name == "content-length" {
            continue;
        }
        if decompress && name == "content-encoding" {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    if stream.write_all(head.as_bytes()).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
    let (mode, remaining) = if proxy_header(&headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        (ProxyBodyMode::Chunked, None)
    } else if let Some(length) =
        proxy_header(&headers, "content-length").and_then(|v| v.parse::<usize>().ok())
    {
        (ProxyBodyMode::Length, Some(length))
    } else {
        (ProxyBodyMode::Eof, None)
    };
    let mut decoder = ProxyBodyDecoder::new(leftover, mode, remaining);
    let week_start = if tracked.kind == "ccm" {
        ccm_week_start(&header_map)
    } else {
        ocm_week_start(&header_map)
    };
    let mut collected: Vec<u8> = Vec::new();
    let mut sse_leftover: Vec<u8> = Vec::new();
    // Streaming accumulators.
    let mut stream_model = String::new();
    let mut stream_tier = String::new();
    let mut stream_stats = UsageStats::default();
    let parse_sse = track && is_streaming && content_encoding.is_empty();
    while let Some(piece) = decoder.next_piece(upstream).await {
        if parse_sse {
            let mut data = std::mem::take(&mut sse_leftover);
            data.extend_from_slice(&piece);
            let mut lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
            sse_leftover = lines.pop().unwrap_or_default().to_vec();
            for line in lines {
                let line = match std::str::from_utf8(line) {
                    Ok(line) => line.trim(),
                    Err(_) => continue,
                };
                let Some(event_data) = line.strip_prefix("data: ") else {
                    continue;
                };
                if event_data == "[DONE]" {
                    continue;
                }
                let Ok(event) = serde_json::from_str::<serde_json::Value>(event_data) else {
                    continue;
                };
                if tracked.kind == "ccm" {
                    match event["type"].as_str() {
                        Some("message_start") => {
                            let message = &event["message"];
                            if let Some(model) = message["model"].as_str() {
                                if !model.is_empty() {
                                    stream_model = model.to_string();
                                }
                            }
                            let delta = ccm_usage_delta(&message["usage"]);
                            if delta.input_tokens > 0 {
                                stream_stats.input_tokens = delta.input_tokens;
                                stream_stats.cache_read_input_tokens =
                                    delta.cache_read_input_tokens;
                                stream_stats.cache_creation_input_tokens =
                                    delta.cache_creation_input_tokens;
                                stream_stats.cache_creation_5m_input_tokens =
                                    delta.cache_creation_5m_input_tokens;
                                stream_stats.cache_creation_1h_input_tokens =
                                    delta.cache_creation_1h_input_tokens;
                            }
                        }
                        Some("message_delta") => {
                            let output = event["usage"]["output_tokens"].as_i64().unwrap_or(0);
                            if output > 0 {
                                stream_stats.output_tokens = output;
                            }
                        }
                        _ => {}
                    }
                } else if is_chat_completions {
                    let (model, tier, delta) = ocm_usage_delta(&event, true);
                    if !model.is_empty() {
                        stream_model = model;
                    }
                    if !tier.is_empty() {
                        stream_tier = tier;
                    }
                    if delta.input_tokens > 0 {
                        stream_stats.input_tokens = delta.input_tokens;
                        stream_stats.cached_tokens = delta.cached_tokens;
                    }
                    if delta.output_tokens > 0 {
                        stream_stats.output_tokens = delta.output_tokens;
                    }
                } else if event["type"].as_str() == Some("response.completed") {
                    let (model, tier, delta) = ocm_usage_delta(&event["response"], false);
                    if !model.is_empty() {
                        stream_model = model;
                    }
                    if !tier.is_empty() {
                        stream_tier = tier;
                    }
                    if delta.input_tokens > 0 {
                        stream_stats.input_tokens = delta.input_tokens;
                        stream_stats.cached_tokens = delta.cached_tokens;
                    }
                    if delta.output_tokens > 0 {
                        stream_stats.output_tokens = delta.output_tokens;
                    }
                }
            }
        } else if track && !is_streaming {
            collected.extend_from_slice(&piece);
        }
        if decompress {
            // Relay after decompression below; body is buffered.
            continue;
        }
        let mut chunk = format!("{:x}\r\n", piece.len()).into_bytes();
        chunk.extend_from_slice(&piece);
        chunk.extend_from_slice(b"\r\n");
        if stream.write_all(&chunk).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
    if decompress {
        let body = decompress_proxy_body(&content_encoding, &collected)
            .unwrap_or_else(|| collected.clone());
        collected = body.clone();
        if !body.is_empty() {
            let mut chunk = format!("{:x}\r\n", body.len()).into_bytes();
            chunk.extend_from_slice(&body);
            chunk.extend_from_slice(b"\r\n");
            let _ = stream.write_all(&chunk).await;
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
    let _ = stream.flush().await;
    if !track {
        return;
    }
    if is_streaming {
        if !parse_sse {
            return;
        }
        let model = if stream_model.is_empty() {
            tracked.request_model.clone()
        } else {
            stream_model
        };
        if model.is_empty() || (stream_stats.input_tokens <= 0 && stream_stats.output_tokens <= 0) {
            return;
        }
        if tracked.kind == "ccm" {
            let total_input = stream_stats.input_tokens
                + stream_stats.cache_creation_input_tokens
                + stream_stats.cache_read_input_tokens;
            let context_window = ccm_detect_context_window(&tracked.anthropic_beta, total_input);
            stream_stats.messages_count = tracked.messages_count;
            tracked.tracker.add_usage(
                &model,
                "",
                context_window,
                week_start,
                &tracked.username,
                stream_stats,
            );
        } else {
            let context_window =
                ocm_detect_context_window(&model, &stream_tier, stream_stats.input_tokens);
            tracked.tracker.add_usage(
                &model,
                &stream_tier,
                context_window,
                week_start,
                &tracked.username,
                stream_stats,
            );
        }
        return;
    }
    // Non-streaming JSON body.
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&collected) else {
        return;
    };
    if tracked.kind == "ccm" {
        let mut delta = ccm_usage_delta(&value["usage"]);
        if delta.input_tokens <= 0 && delta.output_tokens <= 0 {
            return;
        }
        let model = value["model"]
            .as_str()
            .filter(|m| !m.is_empty())
            .unwrap_or(&tracked.request_model)
            .to_string();
        if model.is_empty() {
            return;
        }
        let total_input =
            delta.input_tokens + delta.cache_creation_input_tokens + delta.cache_read_input_tokens;
        let context_window = ccm_detect_context_window(&tracked.anthropic_beta, total_input);
        delta.messages_count = tracked.messages_count;
        tracked.tracker.add_usage(
            &model,
            "",
            context_window,
            week_start,
            &tracked.username,
            delta,
        );
    } else {
        let (model, tier, delta) = ocm_usage_delta(&value, is_chat_completions);
        if delta.input_tokens <= 0 && delta.output_tokens <= 0 {
            return;
        }
        let model = if model.is_empty() {
            tracked.request_model.clone()
        } else {
            model
        };
        if model.is_empty() {
            return;
        }
        let context_window = ocm_detect_context_window(&model, &tier, delta.input_tokens);
        tracked.tracker.add_usage(
            &model,
            &tier,
            context_window,
            week_start,
            &tracked.username,
            delta,
        );
    }
}

/// ocm websocket relay (`service/ocm/service_websocket.go`):
/// dial upstream wss, forward the upgrade, relay whole
/// messages both ways (ping answered, fragmentation
/// reassembled), account usage from response.completed.
/// Deviations: no session registry/shutdown close (this
/// runtime has no service stop hook), client upgrade failure
/// answers 400 JSON instead of a bare close.
#[allow(clippy::too_many_arguments)]
async fn handle_ocm_websocket(
    engine: Arc<Engine>,
    stream: BoxStream,
    proxy: Arc<CredentialProxy>,
    request: HttpRequest,
    rest: Vec<u8>,
    proxy_path: String,
    username: String,
    access_token: String,
    account_id: String,
    api_key_mode: bool,
) {
    let mut stream = stream;
    let base = proxy.upstream_base(api_key_mode);
    let (mut upstream, host, base_path) = match dial_upstream(&engine, &proxy, &base).await {
        Ok(v) => v,
        Err(_) => {
            write_proxy_error(
                &mut stream,
                502,
                "api_error",
                "upstream websocket connection failed",
            )
            .await;
            return;
        }
    };
    let query = if request.query.is_empty() {
        String::new()
    } else {
        let pairs: Vec<String> = request
            .query
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        format!("?{}", pairs.join("&"))
    };
    let upstream_key = base64_encode(&random_bytes::<16>());
    let mut head = format!(
        "GET {base_path}{proxy_path}{query} HTTP/1.1\r\nHost: {host}\r\n\
         Upgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {upstream_key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    // isForwardableWebSocketRequestHeader.
    let mut sent: Vec<String> = Vec::new();
    for (name, value) in &request.headers {
        if is_hop_by_hop(name) || name == "authorization" || name.starts_with("sec-websocket-") {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
        sent.push(name.clone());
    }
    for (name, value) in &proxy.headers {
        if sent.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            // Go Header.Del + Set semantics need the earlier
            // copy dropped; our head is already written, so
            // only append overrides not already sent.
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Authorization: Bearer {access_token}\r\n"));
    if !account_id.is_empty() {
        head.push_str(&format!("ChatGPT-Account-Id: {account_id}\r\n"));
    }
    head.push_str("\r\n");
    if upstream.write_all(head.as_bytes()).await.is_err() || upstream.flush().await.is_err() {
        write_proxy_error(
            &mut stream,
            502,
            "api_error",
            "upstream websocket connection failed",
        )
        .await;
        return;
    }
    let Some((status, upstream_headers, upstream_rest)) =
        read_proxy_response_head(&mut upstream).await
    else {
        write_proxy_error(
            &mut stream,
            502,
            "api_error",
            "upstream websocket connection failed",
        )
        .await;
        return;
    };
    if status != 101 {
        write_proxy_error(
            &mut stream,
            502,
            "api_error",
            "upstream websocket connection failed",
        )
        .await;
        return;
    }
    let header_map: HashMap<String, String> = upstream_headers.iter().cloned().collect();
    let week_start = ocm_week_start(&header_map);
    let Some(client_key) = request.header("sec-websocket-key") else {
        write_proxy_error(
            &mut stream,
            400,
            "invalid_request_error",
            "missing sec-websocket-key",
        )
        .await;
        return;
    };
    let mut client_head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n",
        ws_accept_key(client_key)
    );
    if let Some(protocol) = request.header("sec-websocket-protocol") {
        // Echo the first offered subprotocol if upstream
        // selected one; otherwise leave unselected.
        if let Some(selected) = proxy_header(&upstream_headers, "sec-websocket-protocol") {
            let _ = protocol;
            client_head.push_str(&format!("Sec-WebSocket-Protocol: {selected}\r\n"));
        }
    }
    // isForwardableResponseHeader.
    for (name, value) in &upstream_headers {
        if name.starts_with("x-codex-")
            || name.starts_with("x-reasoning")
            || name == "openai-model"
            || name.contains("-secondary-")
        {
            client_head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    client_head.push_str("\r\n");
    if stream.write_all(client_head.as_bytes()).await.is_err() || stream.flush().await.is_err() {
        return;
    }
    let (client_read, client_write) = tokio::io::split(stream);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let client_write = Arc::new(tokio::sync::Mutex::new(client_write));
    let upstream_write = Arc::new(tokio::sync::Mutex::new(upstream_write));
    // response.create model hand-off (official chan cap 1).
    let model_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let tracker = proxy.usage.clone();

    async fn relay_direction<R: tokio::io::AsyncRead + Unpin>(
        mut reader: R,
        mut buffered: Vec<u8>,
        writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
        pong_writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
        mask_outgoing: bool,
        mut inspect: impl FnMut(u8, &[u8]),
    ) {
        let mut message_opcode = 0u8;
        let mut message: Vec<u8> = Vec::new();
        loop {
            let Some(frame) = ws_read_frame(&mut reader, &mut buffered, 64 * 1024 * 1024).await
            else {
                break;
            };
            match frame.opcode {
                8 => {
                    let close = ws_encode_frame(8, &frame.payload, mask_outgoing);
                    let mut writer = writer.lock().await;
                    let _ = writer.write_all(&close).await;
                    let _ = writer.flush().await;
                    break;
                }
                9 => {
                    // Pong back to the sender (masked when the
                    // sender is the upstream server side... the
                    // pong goes to whoever pinged: client pings
                    // get unmasked pongs, upstream pings masked).
                    let pong = ws_encode_frame(10, &frame.payload, !mask_outgoing);
                    let mut pong_writer = pong_writer.lock().await;
                    if pong_writer.write_all(&pong).await.is_err() {
                        break;
                    }
                    let _ = pong_writer.flush().await;
                }
                10 => {}
                0 => {
                    message.extend_from_slice(&frame.payload);
                    if frame.fin {
                        inspect(message_opcode, &message);
                        let encoded = ws_encode_frame(message_opcode, &message, mask_outgoing);
                        message = Vec::new();
                        let mut writer = writer.lock().await;
                        if writer.write_all(&encoded).await.is_err() {
                            break;
                        }
                        let _ = writer.flush().await;
                    }
                }
                opcode => {
                    message_opcode = opcode;
                    message = frame.payload;
                    if frame.fin {
                        inspect(message_opcode, &message);
                        let encoded = ws_encode_frame(message_opcode, &message, mask_outgoing);
                        message = Vec::new();
                        let mut writer = writer.lock().await;
                        if writer.write_all(&encoded).await.is_err() {
                            break;
                        }
                        let _ = writer.flush().await;
                    }
                }
            }
        }
    }

    let client_to_upstream = {
        let model_slot = model_slot.clone();
        let tracker = tracker.clone();
        relay_direction(
            client_read,
            rest,
            upstream_write.clone(),
            client_write.clone(),
            true,
            move |opcode, data| {
                if opcode == 1 && tracker.is_some() {
                    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
                        if value["type"].as_str() == Some("response.create") {
                            if let Some(model) = value["model"].as_str() {
                                if !model.is_empty() {
                                    let mut slot = model_slot.lock().unwrap();
                                    if slot.is_none() {
                                        *slot = Some(model.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            },
        )
    };
    let upstream_to_client = {
        let model_slot = model_slot.clone();
        let tracker = tracker.clone();
        let mut request_model = String::new();
        relay_direction(
            upstream_read,
            upstream_rest,
            client_write.clone(),
            upstream_write.clone(),
            false,
            move |opcode, data| {
                if opcode != 1 {
                    return;
                }
                let Some(tracker) = &tracker else { return };
                if let Some(model) = model_slot.lock().unwrap().take() {
                    request_model = model;
                }
                let Ok(event) = serde_json::from_slice::<serde_json::Value>(data) else {
                    return;
                };
                if event["type"].as_str() != Some("response.completed") {
                    return;
                }
                let (model, tier, delta) = ocm_usage_delta(&event["response"], false);
                if delta.input_tokens <= 0 && delta.output_tokens <= 0 {
                    return;
                }
                let model = if model.is_empty() {
                    request_model.clone()
                } else {
                    model
                };
                if model.is_empty() {
                    return;
                }
                let context_window = ocm_detect_context_window(&model, &tier, delta.input_tokens);
                tracker.add_usage(&model, &tier, context_window, week_start, &username, delta);
            },
        )
    };
    tokio::select! {
        _ = client_to_upstream => {}
        _ = upstream_to_client => {}
    }
}

async fn handle_credential_proxy(
    engine: Arc<Engine>,
    mut stream: BoxStream,
    proxy: Arc<CredentialProxy>,
) {
    let Some((request, rest)) = read_http_request(&mut stream, 32 * 1024 * 1024).await else {
        return;
    };
    // service/ccm/service.go + service/ocm/service.go ServeHTTP.
    if !request.path.starts_with("/v1/") {
        if proxy.kind == "ccm" {
            write_proxy_error(&mut stream, 404, "not_found_error", "Not found").await;
        } else {
            write_proxy_error(
                &mut stream,
                404,
                "invalid_request_error",
                "path must start with /v1/",
            )
            .await;
        }
        return;
    }
    // ServeHTTP order: path, ocm mode/chat check, user auth,
    // then getAccessToken (with refresh).
    let api_key_mode = proxy.api_key_mode_cached();
    let proxy_path = if proxy.kind == "ocm" && !api_key_mode {
        if request.path == "/v1/chat/completions" {
            write_proxy_error(
                &mut stream,
                400,
                "invalid_request_error",
                "chat completions endpoint is only available in API key mode",
            )
            .await;
            return;
        }
        request
            .path
            .strip_prefix("/v1")
            .unwrap_or(&request.path)
            .to_string()
    } else {
        request.path.clone()
    };
    let mut username = String::new();
    if !proxy.users.is_empty() {
        let auth = request.header("authorization").unwrap_or_default();
        if auth.is_empty() {
            write_proxy_error(&mut stream, 401, "authentication_error", "missing api key").await;
            return;
        }
        let Some(token) = auth.strip_prefix("Bearer ") else {
            write_proxy_error(
                &mut stream,
                401,
                "authentication_error",
                "invalid api key format",
            )
            .await;
            return;
        };
        match proxy.users.iter().find(|(_, t)| t == token) {
            Some((name, _)) => username = name.clone(),
            None => {
                write_proxy_error(&mut stream, 401, "authentication_error", "invalid api key")
                    .await;
                return;
            }
        }
    }
    let (access_token, account_id, api_key_mode) = match proxy.access_token_refresh(&engine).await {
        Ok(v) => v,
        Err(e) => {
            engine.log(LogLevel::Error, format!("get access token: {e}"));
            write_proxy_error(
                &mut stream,
                401,
                "authentication_error",
                "Authentication failed",
            )
            .await;
            return;
        }
    };
    if proxy.kind == "ocm"
        && request
            .header("upgrade")
            .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
        && request.path.starts_with("/v1/responses")
    {
        handle_ocm_websocket(
            engine,
            stream,
            proxy,
            request,
            rest,
            proxy_path,
            username,
            access_token,
            account_id,
            api_key_mode,
        )
        .await;
        return;
    }
    // Request model/messages for usage accounting
    // (ServeHTTP body peek when the tracker is on).
    let (mut request_model, mut messages_count) = (String::new(), 0i64);
    if proxy.usage.is_some() {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&request.body) {
            request_model = value["model"].as_str().unwrap_or_default().to_string();
            if proxy.kind == "ccm" {
                messages_count = value["messages"].as_array().map_or(0, |m| m.len() as i64);
            }
        }
    }
    let base = proxy.upstream_base(api_key_mode);
    let (mut upstream, host, base_path) = match dial_upstream(&engine, &proxy, &base).await {
        Ok(v) => v,
        Err(e) => {
            write_proxy_error(&mut stream, 502, "api_error", &e.to_string()).await;
            return;
        }
    };
    let query = if request.query.is_empty() {
        String::new()
    } else {
        let pairs: Vec<String> = request
            .query
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        format!("?{}", pairs.join("&"))
    };
    let mut head = format!(
        "{} {base_path}{proxy_path}{query} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n",
        request.method,
        request.body.len()
    );
    // Tracked ccm strips Accept-Encoding so the transport
    // decompresses for usage counting (service.go); ocm is
    // stripped too here (deviation: official ocm forwards it
    // and then cannot parse a compressed body).
    let strip_accept_encoding = proxy.usage.is_some()
        && !proxy
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"));
    let mut sent: Vec<String> = Vec::new();
    for (name, value) in &request.headers {
        if is_hop_by_hop(name) || name == "authorization" {
            continue;
        }
        if strip_accept_encoding && name == "accept-encoding" {
            continue;
        }
        if proxy.kind == "ccm" && name == "anthropic-beta" {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
        sent.push(name.clone());
    }
    let anthropic_beta = request
        .header("anthropic-beta")
        .unwrap_or_default()
        .to_string();
    if proxy.kind == "ccm" {
        // anthropic-beta oauth value prepended (service.go).
        let beta = match request.header("anthropic-beta") {
            Some(existing) if !existing.is_empty() => {
                format!("oauth-2025-04-20,{existing}")
            }
            _ => "oauth-2025-04-20".to_string(),
        };
        head.push_str(&format!("anthropic-beta: {beta}\r\n"));
    }
    for (name, value) in &proxy.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Authorization: Bearer {access_token}\r\n"));
    if !account_id.is_empty() {
        head.push_str(&format!("ChatGPT-Account-Id: {account_id}\r\n"));
    }
    head.push_str("\r\n");
    if upstream.write_all(head.as_bytes()).await.is_err()
        || upstream.write_all(&request.body).await.is_err()
        || upstream.flush().await.is_err()
    {
        write_proxy_error(&mut stream, 502, "api_error", "upstream write failed").await;
        return;
    }
    if let Some(tracker) = &proxy.usage {
        relay_tracked_response(
            &mut stream,
            &mut upstream,
            TrackedResponse {
                tracker: tracker.clone(),
                kind: proxy.kind.clone(),
                path: request.path.clone(),
                request_model,
                messages_count,
                anthropic_beta,
                username,
            },
        )
        .await;
        return;
    }
    // Stream the response back verbatim (status line, headers,
    // body); hop-by-hop headers are left as upstream sent them
    // except Connection which we force close. Deviation from
    // the Go proxy which strips hop-by-hop response headers.
    let mut buf = [0u8; 8192];
    loop {
        match upstream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                let _ = stream.flush().await;
            }
        }
    }
}

async fn start_credential_proxy(
    engine: &Arc<Engine>,
    service: &option::Service,
) -> Result<(), CoreError> {
    // usageTracker Load at Start; a corrupt usages file logs
    // and disables tracking (service.go Start).
    let usage = service.usages_path.as_ref().and_then(|path| {
        match UsageTracker::load(&service.service_type, path) {
            Ok(tracker) => Some(tracker),
            Err(e) => {
                engine.log(
                    LogLevel::Error,
                    format!("load usage statistics: {e}, usage tracking and saving disabled"),
                );
                None
            }
        }
    });
    let proxy = Arc::new(CredentialProxy {
        kind: service.service_type.clone(),
        credential_path: service.credential_path.clone().unwrap_or_default(),
        users: service.users.clone(),
        headers: service.headers.clone(),
        detour: service.detour.clone(),
        upstream_override: Mutex::new(
            engine
                .credential_proxy_upstream
                .lock()
                .unwrap()
                .get(&service.tag)
                .cloned(),
        ),
        usage,
        credentials: Mutex::new(None),
    });
    // Start reads credentials and fails startup when they are
    // unreadable (service.go Start platformReadCredentials).
    let credentials = proxy
        .load_credentials()
        .map_err(|e| msg(format!("read credentials: {e}")))?;
    if proxy.kind == "ccm" && credentials.get("claudeAiOauth").is_none() {
        return Err(msg(
            "read credentials: claudeAiOauth field not found in credentials",
        ));
    }
    *proxy.credentials.lock().unwrap() = Some(credentials);
    serve_tcp_http(
        engine,
        service,
        &["h2", "http/1.1"],
        move |engine, stream, _| {
            let proxy = proxy.clone();
            async move {
                handle_credential_proxy(engine, stream, proxy).await;
            }
        },
    )
    .await?;
    Ok(())
}

// ---- dispatch ----

/// Fields of a configured service this runtime cannot honor;
/// startup fails listing all of them.
///
/// Listen `detour` is deliberately not listed: upstream
/// services take the raw TCP listener from
/// `common/listener.Listener.ListenTCP` and serve HTTP on it
/// directly (service/api, ssmapi, derp, ccm, ocm,
/// protocol/hysteria2 realm, usbip server), so the
/// InboundDetour metadata the listener loop would set is never
/// produced; resolved's handler overwrites the inbound tag and
/// goes to the DNS router without consulting it. A service
/// listen detour is therefore accepted and ignored upstream,
/// and here too.
pub(crate) fn service_unimplemented(
    options: &option::Options,
    service: &option::Service,
) -> Vec<String> {
    let mut bad = Vec::new();
    let label = format!("service {}[{}]", service.service_type, service.tag);
    if service.service_type == "derp" {
        // service/derp/service.go Start validation wording.
        for inbound_tag in &service.verify_client_inbound {
            match options.inbounds.iter().find(|i| &i.tag == inbound_tag) {
                None => bad.push(format!(
                    "verify_client_inbound: inbound not found: {inbound_tag}"
                )),
                Some(inbound) => {
                    let is_tailcat = matches!(
                        &inbound.kind,
                        option::InboundKind::Unimplemented { type_name, .. }
                            if type_name == "tailcat"
                    );
                    if is_tailcat {
                        bad.push(format!(
                            "{label} verify_client_inbound[{inbound_tag}] unimplemented: \
                             tailcat inbound runtime is not ported"
                        ));
                    } else {
                        bad.push(format!(
                            "verify_client_inbound: inbound is not Tailcat: {inbound_tag}"
                        ));
                    }
                }
            }
        }
        for endpoint_tag in &service.verify_client_endpoint {
            match options.endpoints.iter().find(|e| &e.tag == endpoint_tag) {
                None => bad.push(format!(
                    "verify_client_endpoint: endpoint not found: {endpoint_tag}"
                )),
                Some(endpoint) if endpoint.type_name() != "tailscale" => bad.push(format!(
                    "verify_client_endpoint: endpoint is not Tailscale: {endpoint_tag}"
                )),
                Some(_) => bad.push(format!(
                    "{label} verify_client_endpoint[{endpoint_tag}] unimplemented: \
                     tailscale endpoint runtime is not ported"
                )),
            }
        }
    }
    bad
}

impl Engine {
    pub(crate) async fn start_service_runtimes(self: &Arc<Self>) -> Result<(), CoreError> {
        // service/resolved/service.go Start: at most one
        // resolved service.
        if self
            .options
            .services
            .iter()
            .filter(|s| s.service_type == "resolved")
            .count()
            > 1
        {
            return Err(msg("multiple resolved service are not supported"));
        }
        for service in self.options.services.clone() {
            match service.service_type.as_str() {
                "api" => start_api(self, &service).await?,
                "resolved" => start_resolved(self, &service).await?,
                "ssm-api" => start_ssm_api(self, &service).await?,
                "derp" => start_derp(self, &service).await?,
                "hysteria-realm" => start_hysteria_realm(self, &service).await?,
                "oom-killer" => start_oom_killer(self, &service)?,
                "usbip-server" => start_usbip_server(self, &service).await?,
                "usbip-client" => start_usbip_client(self, &service).await?,
                "ccm" | "ocm" => start_credential_proxy(self, &service).await?,
                other => {
                    return Err(msg(format!("unknown service type: {other}")));
                }
            }
            self.log(
                LogLevel::Info,
                format!("service {}[{}] started", service.service_type, service.tag),
            );
        }
        Ok(())
    }

    /// Host/test hook: override a ccm/ocm upstream base URL
    /// (official upstreams are fixed https endpoints).
    pub fn set_credential_proxy_upstream(&self, tag: &str, base: &str) {
        self.credential_proxy_upstream
            .lock()
            .unwrap()
            .insert(tag.to_string(), base.to_string());
    }

    /// oom-killer pressure state (0 normal, 1 armed, 2 triggered).
    pub fn oom_pressure(&self) -> u8 {
        self.oom_state.pressure.load(Ordering::Relaxed)
    }

    /// Host: running under an Apple network extension
    /// (oomkiller policyModeNetworkExtension on iOS).
    pub fn set_under_network_extension(&self, enabled: bool) {
        self.oom_state
            .under_network_extension
            .store(enabled, Ordering::Relaxed);
    }

    /// Host: enable the OOM recorder at a base path
    /// (oomkiller.NewRecorder). A draft left by a previous
    /// run is promoted to oom_reports/<unix> first
    /// (PromoteDraft), then a fresh draft starts.
    pub fn set_oom_recorder_path(&self, base_path: &str) -> Result<(), CoreError> {
        let base = std::path::PathBuf::from(base_path);
        let draft = base.join("oom_draft");
        if draft.join("timeline.jsonl").exists() {
            let reports = base.join("oom_reports");
            std::fs::create_dir_all(&reports).map_err(|e| msg(format!("oom recorder: {e}")))?;
            let target = reports.join(unix_now().to_string());
            let _ = std::fs::rename(&draft, &target);
        }
        std::fs::create_dir_all(&draft).map_err(|e| msg(format!("oom recorder: {e}")))?;
        let metadata = serde_json::json!({
            "startedAt": unix_to_rfc3339(unix_now() as i64),
        });
        let _ = std::fs::write(
            draft.join("metadata.json"),
            serde_json::to_string_pretty(&metadata).unwrap_or_default(),
        );
        let recorder = Arc::new(OomRecorder {
            base_path: base,
            last_row: Mutex::new(None),
        });
        recorder.event(serde_json::json!({
            "t": "start",
            "at": unix_to_rfc3339(unix_now() as i64),
        }));
        *self.oom_state.recorder.lock().unwrap() = Some(recorder);
        Ok(())
    }

    /// Host: copy the current OOM draft into oom_reports
    /// (Recorder.WriteReport); returns the report directory.
    pub fn write_oom_report(&self) -> Result<String, CoreError> {
        let recorder = self.oom_state.recorder.lock().unwrap().clone();
        match recorder {
            Some(recorder) => recorder
                .write_report()
                .map(|path| path.to_string_lossy().into_owned()),
            None => Err(msg("oom recorder is not enabled")),
        }
    }

    pub fn started_at_unix(&self) -> u64 {
        self.started_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nacl_box_matches_go_vector() {
        // Vector generated with Go golang.org/x/crypto/nacl/box
        // Seal: alice private key, bob public key (the RFC 7748
        // example keys), fixed nonce, message {"version":2}.
        let alice_private =
            hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").unwrap();
        let bob_public =
            hex_decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f").unwrap();
        let nonce = hex_decode("696e697469616c697a696e67206e6f6e636520666f722063").unwrap();
        let sealed = nacl_box_seal(
            bob_public.as_slice().try_into().unwrap(),
            alice_private.as_slice().try_into().unwrap(),
            nonce.as_slice().try_into().unwrap(),
            br#"{"version":2}"#,
        )
        .unwrap();
        assert_eq!(
            hex_encode(&sealed),
            "99027b1f2eabe5be51eab6e1e3c7aa6b8c0c7b0a730407657970fb0f9d"
        );
    }

    #[test]
    fn derp_frame_layout() {
        // derp.go: type byte + BE u32 length; FrameServerKey
        // payload is the 8-byte magic + 32-byte public key.
        let frame = derp_encode_frame(derp_frame::SERVER_KEY, &DERP_MAGIC);
        assert_eq!(frame[0], 0x01);
        assert_eq!(&frame[1..5], &[0, 0, 0, 8]);
        assert_eq!(&frame[5..], b"DERP\xf0\x9f\x94\x91");
    }

    #[test]
    fn stun_binding_response_layout() {
        // RFC 5389: type 0x0101, cookie, transaction echo,
        // XOR-MAPPED-ADDRESS 192.0.2.1:1234 ->
        // port 1234^0x2112=0x25c0, ip ^0x2112a442.
        let mut request = vec![0u8; 20];
        request[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        request[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        request[8..20].copy_from_slice(&[7u8; 12]);
        let source: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let response = stun_binding_response(&request, source).unwrap();
        assert_eq!(&response[0..2], &[0x01, 0x01]);
        assert_eq!(&response[2..4], &[0, 12]);
        assert_eq!(&response[8..20], &[7u8; 12]);
        assert_eq!(&response[20..24], &[0x00, 0x20, 0x00, 0x08]);
        assert_eq!(&response[24..28], &[0, 0x01, 0x25, 0xc0]);
        let ip = u32::from_be_bytes(response[28..32].try_into().unwrap());
        assert_eq!(ip, u32::from_be_bytes([192, 0, 2, 1]) ^ 0x2112_a442);
    }

    #[test]
    fn usbip_device_layout() {
        // sing-usbip protocol.go DeviceInfoTruncated: 312 bytes.
        let device = UsbDeviceInfo {
            path: "/sys/bus/usb/devices/1-2".into(),
            bus_id: "1-2".into(),
            bus_num: 1,
            dev_num: 2,
            speed: 3,
            vendor_id: 0x1234,
            product_id: 0x5678,
            bcd_device: 0x0100,
            device_class: 0,
            device_sub_class: 0,
            device_protocol: 0,
            configuration_value: 1,
            num_configurations: 1,
            interfaces: vec![(3, 1, 1)],
        };
        let encoded = usbip_encode_device(&device);
        assert_eq!(encoded.len(), 312);
        assert_eq!(&encoded[256..259], b"1-2");
        assert_eq!(&encoded[288..292], &[0, 0, 0, 1]);
        assert_eq!(&encoded[300..302], &[0x12, 0x34]);
        assert_eq!(&encoded[302..304], &[0x56, 0x78]);
        assert_eq!(encoded[311], 1);
        let header = usbip_header(USBIP_OP_REP_DEVLIST, 0);
        assert_eq!(header, [0x01, 0x11, 0x00, 0x05, 0, 0, 0, 0]);
    }

    #[test]
    fn grpc_web_frame_layout() {
        // gRPC-Web: 1 flag byte + BE u32 length; trailer flag
        // 0x80 (service/api/web_bridge.go).
        let frame = grpc_web_frame(b"abc", false);
        assert_eq!(frame, vec![0x00, 0, 0, 0, 3, b'a', b'b', b'c']);
        let trailer = grpc_web_frame(b"grpc-status: 0\r\n", true);
        assert_eq!(trailer[0], 0x80);
        assert_eq!(grpc_web_unframe(&frame).unwrap(), b"abc");
    }
    #[test]
    fn ccm_pricing_and_cost() {
        // service/ccm/service_usage.go pricing tables.
        let stats = UsageStats {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            ..Default::default()
        };
        // opus-4-6 standard 5+25, premium context 10+37.5.
        assert_eq!(ccm_cost(&stats, "claude-opus-4-6", 200_000), 30.0);
        assert_eq!(ccm_cost(&stats, "claude-opus-4-6", 1_000_000), 47.5);
        // Unknown model falls back to sonnet-4 standard 3+15.
        assert_eq!(ccm_cost(&stats, "unknown-model", 200_000), 18.0);
        // Cache creation TTL split pricing (5m 3.75 / 1h 6).
        let cache_stats = UsageStats {
            cache_creation_5m_input_tokens: 1_000_000,
            cache_creation_1h_input_tokens: 1_000_000,
            ..Default::default()
        };
        assert_eq!(ccm_cost(&cache_stats, "claude-sonnet-4-5", 200_000), 9.75);
        assert_eq!(
            ccm_detect_context_window("context-1m-2025-08-07", 200_001),
            1_000_000
        );
        assert_eq!(
            ccm_detect_context_window("context-1m-2025-08-07", 200_000),
            200_000
        );
        assert_eq!(ccm_detect_context_window("", 300_000), 200_000);
    }

    #[test]
    fn ocm_pricing_tiers_and_context() {
        let stats = UsageStats {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            cached_tokens: 1_000_000,
            ..Default::default()
        };
        // gpt-5.2 standard: regular input 0 (all cached):
        // 14 + 0.175 -> 14.18 after rounding.
        assert_eq!(ocm_cost(&stats, "gpt-5.2", "default", 272_000), 14.18);
        // flex gpt-5.2 pricing differs from standard.
        assert_ne!(
            ocm_cost(&stats, "gpt-5.2", "flex", 272_000),
            ocm_cost(&stats, "gpt-5.2", "default", 272_000)
        );
        // Unknown model -> gpt-4o pricing; scale -> default tier.
        assert_eq!(ocm_normalize_service_tier("scale"), "default");
        assert_eq!(ocm_normalize_service_tier(" Priority "), "priority");
        // Premium context only for families with premium pricing.
        assert_eq!(
            ocm_detect_context_window("gpt-5.4", "default", 300_000),
            1_050_000
        );
        // gpt-5.2 normalizes to gpt-5.4 (normalizeGPT5Model),
        // which has premium pricing.
        assert_eq!(
            ocm_detect_context_window("gpt-5.2", "default", 300_000),
            1_050_000
        );
        assert_eq!(
            ocm_detect_context_window("gpt-4o", "default", 300_000),
            272_000
        );
        assert_eq!(
            ocm_detect_context_window("gpt-5.4", "default", 272_000),
            272_000
        );
        // normalizeGPT5Model fallback for future gpt-5.x names.
        assert_eq!(ocm_normalize_gpt5_model("gpt-5.9-codex"), "gpt-5.3-codex");
        assert_eq!(ocm_normalize_gpt5_model("gpt-4o"), "gpt-4o");
    }

    #[tokio::test]
    async fn usage_tracker_save_load_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("singbox-rust-usage-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("usages.json");
        let tracker = UsageTracker::load("ccm", path.to_str().unwrap()).unwrap();
        tracker.add_usage(
            "claude-sonnet-4-5",
            "",
            200_000,
            1_700_000_000,
            "alice",
            UsageStats {
                messages_count: 2,
                input_tokens: 1000,
                output_tokens: 500,
                cache_read_input_tokens: 100,
                cache_creation_5m_input_tokens: 50,
                ..Default::default()
            },
        );
        // First save is immediate (async); poll for the file.
        let mut text = String::new();
        for _ in 0..50 {
            if let Ok(content) = std::fs::read_to_string(&path) {
                text = content;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["combinations"][0]["model"], "claude-sonnet-4-5");
        assert_eq!(value["combinations"][0]["week_start_unix"], 1_700_000_000);
        assert_eq!(value["combinations"][0]["total"]["request_count"], 1);
        assert_eq!(value["combinations"][0]["total"]["messages_count"], 2);
        // cache_creation filled from the 5m split.
        assert_eq!(
            value["combinations"][0]["total"]["cache_creation_input_tokens"],
            50
        );
        assert_eq!(
            value["combinations"][0]["by_user"]["alice"]["input_tokens"],
            1000
        );
        assert!(value["costs"]["by_week"].is_object());
        assert!(value["costs"]["by_user_and_week"]["alice"].is_object());
        // Reload and add again: same combination accumulates.
        let tracker = UsageTracker::load("ccm", path.to_str().unwrap()).unwrap();
        tracker.add_usage(
            "claude-sonnet-4-5",
            "",
            200_000,
            1_700_000_000,
            "alice",
            UsageStats {
                input_tokens: 1000,
                ..Default::default()
            },
        );
        tracker.save().unwrap();
        let value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(value["combinations"].as_array().unwrap().len(), 1);
        assert_eq!(value["combinations"][0]["total"]["request_count"], 2);
        assert_eq!(value["combinations"][0]["total"]["input_tokens"], 2000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ws_frame_masked_roundtrip() {
        let payload = b"hello websocket";
        let encoded = ws_encode_frame(2, payload, true);
        let mut buffered = encoded;
        let mut reader = tokio::io::empty();
        let frame = ws_read_frame(&mut reader, &mut buffered, 1024)
            .await
            .unwrap();
        assert!(frame.fin);
        assert_eq!(frame.opcode, 2);
        assert_eq!(frame.payload, payload);
        // Oversized payload rejected.
        let encoded = ws_encode_frame(2, payload, false);
        let mut buffered = encoded;
        assert!(ws_read_frame(&mut reader, &mut buffered, 4).await.is_none());
    }
    #[test]
    fn oom_timer_thresholds_and_reset_suppression() {
        let mib = 1024 * 1024;
        let mut timer = OomTimer::new(
            100 * mib,
            None,
            Duration::from_millis(100),
            Duration::from_secs(10),
        );
        // Default margin 5MiB: trigger 95, armed 90, resume 80.
        assert_eq!(timer.limit_thresholds(), (95 * mib, 90 * mib, 80 * mib));
        let now = Instant::now();
        let decision = timer.poll(85 * mib, None, now);
        assert_eq!(decision.state, 0);
        assert!(!decision.triggered);
        // Slow growth so the rate trigger stays quiet.
        let decision = timer.poll(92 * mib, None, now + Duration::from_secs(5));
        assert_eq!(decision.state, 1);
        assert!(!decision.triggered);
        let decision = timer.poll(96 * mib, None, now + Duration::from_secs(10));
        assert_eq!(decision.state, 2);
        assert!(decision.triggered);
        // Still above trigger but reset suppressed until usage
        // rises trigger-armed (5MiB) above the best since reset.
        let decision = timer.poll(97 * mib, None, now + Duration::from_secs(11));
        assert_eq!(decision.state, 2);
        assert!(!decision.triggered);
        let decision = timer.poll(102 * mib, None, now + Duration::from_secs(12));
        assert!(decision.triggered);
    }

    #[test]
    fn oom_timer_available_thresholds_and_rate_trigger() {
        let mib = 1024 * 1024;
        let timer = OomTimer::new(0, None, Duration::from_millis(100), Duration::from_secs(10));
        // usage/4 clamped to [32MiB, 128MiB].
        assert_eq!(
            timer.available_thresholds(64 * mib),
            (32 * mib, 64 * mib, 128 * mib)
        );
        assert_eq!(
            timer.available_thresholds(1024 * mib),
            (128 * mib, 256 * mib, 512 * mib)
        );
        // Growth-rate trigger: baseline 50MiB, 100ms later
        // 94MiB with limit 100MiB -> hits limit in ~14ms.
        let mut timer = OomTimer::new(
            100 * mib,
            None,
            Duration::from_millis(100),
            Duration::from_secs(10),
        );
        let now = Instant::now();
        timer.poll(50 * mib, None, now);
        let decision = timer.poll(94 * mib, None, now + Duration::from_millis(100));
        assert!(decision.triggered);
        assert!(decision.rate_triggered);
    }

    #[test]
    fn dbus_message_roundtrip() {
        let body = vec![
            DbusValue::Int32(3),
            DbusValue::Str("example.test".into()),
            DbusValue::Uint64(42),
            DbusValue::Array(vec![DbusValue::Struct(vec![
                DbusValue::Int32(1),
                DbusValue::Int32(2),
                dbus_bytes_value(&[192, 0, 2, 1]),
            ])]),
        ];
        let encoded = dbus_encode_message(
            1,
            7,
            &[
                (
                    1,
                    "o",
                    DbusValue::ObjectPath("/org/freedesktop/resolve1".into()),
                ),
                (
                    2,
                    "s",
                    DbusValue::Str("org.freedesktop.resolve1.Manager".into()),
                ),
                (3, "s", DbusValue::Str("ResolveHostname".into())),
                (6, "s", DbusValue::Str("org.freedesktop.resolve1".into())),
            ],
            "ista(iiay)",
            &body,
        );
        let (message, consumed) = dbus_decode_message(&encoded)
            .expect("complete message")
            .unwrap_or_else(|e| panic!("decode failed: {e}; encoded={encoded:02x?}"));
        assert_eq!(consumed, encoded.len());
        assert_eq!(message.member, "ResolveHostname");
        assert_eq!(message.signature, "ista(iiay)");
        assert_eq!(message.body, body);
        // Truncated input waits for more.
        assert!(dbus_decode_message(&encoded[..10]).is_none());
    }

    #[test]
    fn vhci_status_parse() {
        let status = "hub port sta spd dev sockfd local_busid\n\
                      hs 0 2 3 00020001 5 1-2\n\
                      hs 1 1 0 00000000 0 0-0\n";
        assert_eq!(vhci_free_port(status), Some(1));
        assert_eq!(vhci_free_port("hub port sta\n"), None);
    }

    #[test]
    fn rfc3339_roundtrip() {
        assert_eq!(rfc3339_to_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_to_rfc3339(0), "1970-01-01T00:00:00Z");
        let unix = rfc3339_to_unix("2026-12-19T22:00:00+08:00").unwrap();
        assert_eq!(unix_to_rfc3339(unix), "2026-12-19T14:00:00Z");
    }
}
