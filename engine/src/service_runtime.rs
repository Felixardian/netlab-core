//! Service runtimes (official: `service/` + `include/registry.go`).
//!
//! Implemented subsets, each against the official source:
//! - api (`service/api`, `daemon/started_service.proto`):
//!   gRPC-Web (HTTP/1.1) + native gRPC over h2 (h2c preface
//!   mux) + dashboard static files + CORS + Bearer secret;
//!   unary methods implemented, streaming methods return
//!   gRPC Unimplemented. Websocket bridge not ported.
//! - resolved (`service/resolved`): DNS listener (UDP+TCP,
//!   default 127.0.0.53:53) forwarding into the DNS router.
//!   The D-Bus `org.freedesktop.resolve1` registration is a
//!   Linux platform integration and is not ported (logged).
//! - ssm-api (`service/ssmapi`): user CRUD + traffic stats over
//!   HTTP, wired to managed shadowsocks inbounds.
//! - derp (`service/derp`, tailscale `derp`/`derpserver`):
//!   frame relay (ServerKey/ClientInfo/ServerInfo/SendPacket/
//!   RecvPacket/PeerGone/PeerPresent/Ping/Pong/KeepAlive/
//!   NotePreferred/WatchConns/ClosePeer/ForwardPacket with
//!   mesh key), probe/bootstrap-dns/home/robots/generate_204,
//!   STUN binding responder, mesh dial-out (`mesh_with`:
//!   WatchConns + packet forwarders, reconnect loop).
//!   verify_client_endpoint/inbound require tailscale/tailcat
//!   and fail startup listing them; verify_client_key and
//!   verify_client_url (admission POST) are enforced.
//! - hysteria-realm (`protocol/hysteria2/realm_server.go`):
//!   full HTTP API incl. SSE events and punch connect flow.
//!   Served over HTTP/1.1 (official uses h2 when TLS is on).
//! - oom-killer (`service/oomkiller`): memory_limit / available
//!   pressure monitoring on Linux/Android (/proc), closing
//!   tracked connections on trigger. Recorder/promote and the
//!   iOS network-extension policy are not ported.
//! - usbip-server/client (`service/usbip`, sing-usbip
//!   `protocol.go`): OP_REQ_DEVLIST/OP_REQ_IMPORT wire
//!   protocol; default provider enumerates
//!   /sys/bus/usb/devices on Linux. URB forwarding to real
//!   devices and client VHCI attach are not ported: import
//!   returns DeviceError, the client logs matched devices
//!   without attaching.
//! - ccm/ocm (SBR `service/ccm`, `service/ocm`): credential
//!   loading (incl. OAuth refresh), user Bearer auth, reverse
//!   proxy with Authorization injection. Usage accounting
//!   (`usages_path`) and the ocm websocket relay are not
//!   ported; configuring usages_path fails startup.

use crate::Engine;
use common::{msg, BoxStream, CoreError, LogLevel};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
    let listen = service.listen.clone().unwrap_or_default();
    let (host, port) = listen.tcp_bind();
    let listener = TcpListener::bind((host.as_str(), port))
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
                    Ok(stream) => handler(engine, stream, source).await,
                    Err(e) => eprintln!("service tls accept error: {e}"),
                }
            });
        }
    });
    Ok(addr)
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
    // service/ssmapi/user.go UserObject JSON fields.
    serde_json::json!({
        "username": user.name,
        "uPSK": if with_psk { user.password.clone() } else { String::new() },
        "downlinkBytes": counters[1],
        "uplinkBytes": counters[0],
        "downlinkPackets": counters[3],
        "uplinkPackets": counters[2],
        "tcpSessions": counters[4],
        "udpSessions": counters[5],
    })
}

async fn handle_ssm_api(
    engine: Arc<Engine>,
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
                        write_http_response(
                            &mut stream,
                            404,
                            "text/plain",
                            b"404 page not found\n",
                            &[],
                        )
                        .await;
                    }
                }
            } else {
                write_http_response(&mut stream, 404, "text/plain", b"404 page not found\n", &[])
                    .await;
            }
        }
    }
    if save {
        if let Some(path) = &cache_path {
            ssm_save_cache(&engine, path);
        }
    }
}

/// service/ssmapi/cache.go Cache JSON shape (endpoints keyed by
/// inbound tag here; upstream keys by server path — deviation:
/// our cache is not interchangeable with upstream's).
fn ssm_save_cache(engine: &Engine, path: &str) {
    let states = engine.ssm_states.lock().unwrap().clone();
    let mut endpoints = serde_json::Map::new();
    for (tag, state) in &states {
        let global = state.global.snapshot();
        let mut users = serde_json::Map::new();
        for user in state.current_users() {
            users.insert(user.name.clone(), serde_json::json!(user.password));
        }
        let per_user = state.per_user.lock().unwrap();
        let field = |index: usize| {
            let mut map = serde_json::Map::new();
            for (name, counters) in per_user.iter() {
                map.insert(name.clone(), serde_json::json!(counters.snapshot()[index]));
            }
            serde_json::Value::Object(map)
        };
        endpoints.insert(
            tag.clone(),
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
    let _ = std::fs::write(path, serde_json::to_vec(&cache).unwrap_or_default());
}

fn ssm_load_cache(engine: &Engine, path: &str) {
    let Ok(raw) = std::fs::read(path) else {
        return;
    };
    let Ok(cache) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        engine.log(
            LogLevel::Warn,
            "load cache: invalid ssm-api cache, saving disabled",
        );
        return;
    };
    let states = engine.ssm_states.lock().unwrap().clone();
    for (tag, state) in &states {
        let Some(endpoint) = cache["endpoints"].get(tag) else {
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
            if !restored.is_empty() {
                state.set_users(restored);
            }
        }
        for user in state.current_users() {
            let counters = state.counters_for(&user.name);
            let get_user = |key: &str| {
                endpoint[key]
                    .get(&user.name)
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
    if let Some(path) = &service.cache_path {
        ssm_load_cache(engine, path);
        // service/ssmapi/server.go saves every minute.
        let engine = engine.clone();
        let path = path.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                ssm_save_cache(&engine, &path);
            }
        });
    }
    let routes = Arc::new(routes);
    let cache_path = service.cache_path.clone();
    serve_tcp(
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
    // Deviation: the D-Bus org.freedesktop.resolve1 Manager
    // registration (service/resolved/service.go, Linux only) is
    // not ported; the DNS listener subset runs cross-platform.
    engine.log(
        LogLevel::Warn,
        "resolved service: D-Bus resolve1 registration unimplemented, DNS listener only",
    );
    let listen = service.listen.clone().unwrap_or_default();
    let (host, port) = listen.udp_bind();
    let socket = Arc::new(
        UdpSocket::bind((host.as_str(), port))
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
    serve_tcp(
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
    verify_urls: Vec<(String, option::HttpClient)>,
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
            .resolve_http_client(&verify.http_client, None)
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
        let socket = UdpSocket::bind((host.as_str(), port))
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
    serve_tcp(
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
    pub fn string(out: &mut Vec<u8>, field: u32, value: &str) {
        if value.is_empty() {
            return;
        }
        tag(out, field, 2);
        varint(out, value.len() as u64);
        out.extend_from_slice(value.as_bytes());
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
        "SetGroupExpand" => (GRPC_OK, String::new(), Vec::new()),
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
        _ => (
            GRPC_UNIMPLEMENTED,
            format!("method {method} unimplemented in sing-box-rust api service"),
            Vec::new(),
        ),
    }
}

async fn handle_api(engine: Arc<Engine>, mut stream: BoxStream, service: Arc<option::Service>) {
    let Some((request, _)) = read_http_request(&mut stream, 4 * 1024 * 1024).await else {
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
    let content_type = request.header("content-type").unwrap_or_default();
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
        let method = request.path.rsplit('/').next().unwrap_or_default();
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
        .resolve_http_client(&service.dashboard_http_client, None)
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
    dashboard_extract(dir, &response.body, &response.etag)?;
    engine.log(LogLevel::Info, "dashboard: updated".to_string());
    Ok(response.etag)
}

/// Minimal zip extraction (archive/zip): central directory,
/// stored + deflate entries, single-top-directory trim,
/// path traversal rejection, atomic dir swap via .tmp.
fn dashboard_extract(dir: &str, body: &[u8], etag: &str) -> Result<(), CoreError> {
    let entries = zip_entries(body)?;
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
                    "invalid dashboard archive entry: {}",
                    entry.name
                )));
            }
            let save_path = std::path::Path::new(&temp_dir).join(parts.join("/"));
            if let Some(parent) = save_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&save_path, zip_entry_data(body, entry)?)?;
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

fn zip_entries(body: &[u8]) -> Result<Vec<ZipEntry>, CoreError> {
    // End of central directory record (scan last 64KiB).
    let scan = body.len().saturating_sub(65_557);
    let mut eocd = None;
    for i in (scan..body.len().saturating_sub(21)).rev() {
        if body[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| msg("dashboard archive: not a zip file"))?;
    let count = u16::from_le_bytes(body[eocd + 10..eocd + 12].try_into().unwrap()) as usize;
    let mut pos = u32::from_le_bytes(body[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let mut entries = Vec::new();
    for _ in 0..count {
        if pos + 46 > body.len() || body[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(msg("dashboard archive: bad central directory"));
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

fn zip_entry_data(body: &[u8], entry: &ZipEntry) -> Result<Vec<u8>, CoreError> {
    let pos = entry.local_offset;
    if pos + 30 > body.len() || body[pos..pos + 4] != [0x50, 0x4b, 0x03, 0x04] {
        return Err(msg("dashboard archive: bad local header"));
    }
    let name_len = u16::from_le_bytes(body[pos + 26..pos + 28].try_into().unwrap()) as usize;
    let extra_len = u16::from_le_bytes(body[pos + 28..pos + 30].try_into().unwrap()) as usize;
    let start = pos + 30 + name_len + extra_len;
    let end = start + entry.compressed_size;
    if end > body.len() {
        return Err(msg("dashboard archive: truncated entry"));
    }
    match entry.method {
        0 => Ok(body[start..end].to_vec()),
        8 => {
            use std::io::Read;
            let mut decoder = flate2::read::DeflateDecoder::new(&body[start..end]);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|e| msg(format!("dashboard archive: inflate: {e}")))?;
            Ok(out)
        }
        other => Err(msg(format!(
            "dashboard archive: unsupported compression method {other}"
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
    let Ok(mut connection) = h2::server::handshake(stream).await else {
        return;
    };
    while let Some(request) = connection.accept().await {
        let Ok((request, mut respond)) = request else {
            break;
        };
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
        }
        let payload = grpc_web_unframe(&raw).unwrap_or_default();
        let method = path.rsplit('/').next().unwrap_or_default();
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
            continue;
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
    pub pressure: AtomicU8,
    pub last_usage: AtomicU64,
    pub triggers: AtomicU64,
}

impl Default for OomState {
    fn default() -> Self {
        Self {
            pressure: AtomicU8::new(0),
            last_usage: AtomicU64::new(0),
            triggers: AtomicU64::new(0),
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
    let memory_limit = service.memory_limit.unwrap_or(0);
    // policy.go: memory_limit mode, else available mode when the
    // platform can measure it, else unavailable.
    if memory_limit == 0 && available_memory_bytes().is_none() {
        return Err(msg(
            "memory pressure monitoring is not available on this platform without memory_limit",
        ));
    }
    let safety_margin =
        service
            .safety_margin
            .unwrap_or(if memory_limit > 0 { 5 * 1024 * 1024 } else { 0 });
    let state = engine.oom_state.clone();
    let engine = engine.clone();
    tokio::spawn(async move {
        let mut interval = max_interval;
        loop {
            tokio::time::sleep(interval).await;
            let usage = process_rss_bytes().unwrap_or(0);
            state.last_usage.store(usage, Ordering::Relaxed);
            let triggered = if memory_limit > 0 {
                usage + safety_margin >= memory_limit
            } else {
                // available mode trigger margin 32MiB floor.
                available_memory_bytes().is_some_and(|available| available < 32 * 1024 * 1024)
            };
            if triggered {
                if state.pressure.swap(2, Ordering::Relaxed) != 2 {
                    state.triggers.fetch_add(1, Ordering::Relaxed);
                    engine.log(
                        LogLevel::Warn,
                        format!(
                            "oom-killer: memory pressure triggered (usage {usage} bytes), closing connections"
                        ),
                    );
                    engine.close_all_connections();
                }
                interval = min_interval;
            } else {
                let armed = memory_limit > 0 && usage + safety_margin * 2 >= memory_limit;
                state
                    .pressure
                    .store(if armed { 1 } else { 0 }, Ordering::Relaxed);
                interval = if armed { min_interval } else { max_interval };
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
                // DynamicHost devices arrive via the daemon
                // ProvideUSBDevices stream, not ported: empty.
                Vec::new()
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
            // URB forwarding to a real device is not ported.
            engine.log(
                LogLevel::Warn,
                format!("usbip-server: import {bus_id} rejected, URB forwarding unimplemented"),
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
    serve_tcp(engine, service, &[], move |engine, stream, _| {
        let provider = provider.clone();
        let matches = matches.clone();
        async move {
            handle_usbip_server(engine, stream, provider, matches).await;
        }
    })
    .await?;
    Ok(())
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
    let resolver = service.domain_resolver.clone();
    let matches = service.usbip_devices.clone();
    let engine = engine.clone();
    tokio::spawn(async move {
        // Deviation: VHCI attach is not ported; the client
        // connects, lists devices and logs matches. The server
        // domain resolves through domain_resolver/domain_strategy
        // (dialer semantics), falling back to route default
        // resolver server for a strategy-only resolver.
        let connect_result = async {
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
                .resolve_domain(&server, server_tag, strategy, "", true)
                .await?;
            let mut last_err = msg("usbip-client: server did not resolve");
            for ip in ips {
                match common::connect_tcp(SocketAddr::new(ip, port)).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_err = e.into(),
                }
            }
            Err(last_err)
        }
        .await;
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
                            "usbip-client: device {} {:04x}:{:04x} {} (VHCI attach unimplemented)",
                            device.bus_id,
                            device.vendor_id,
                            device.product_id,
                            if matched { "matched" } else { "not matched" }
                        ),
                    );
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

async fn handle_credential_proxy(
    engine: Arc<Engine>,
    mut stream: BoxStream,
    proxy: Arc<CredentialProxy>,
) {
    let Some((request, _)) = read_http_request(&mut stream, 32 * 1024 * 1024).await else {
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
    let credentials = match proxy.load_credentials() {
        Ok(c) => c,
        Err(_) => {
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
    let (access_token, account_id, api_key_mode) = match proxy.access_token(&credentials) {
        Ok(v) => v,
        Err(_) => {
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
        if !proxy.users.iter().any(|(_, t)| t == token) {
            write_proxy_error(&mut stream, 401, "authentication_error", "invalid api key").await;
            return;
        }
    }
    if proxy.kind == "ocm"
        && request
            .header("upgrade")
            .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
        && request.path.starts_with("/v1/responses")
    {
        // Deviation: ocm websocket relay not ported.
        write_proxy_error(
            &mut stream,
            501,
            "api_error",
            "ocm websocket relay unimplemented",
        )
        .await;
        return;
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
    let mut sent: Vec<String> = Vec::new();
    for (name, value) in &request.headers {
        if is_hop_by_hop(name) || name == "authorization" {
            continue;
        }
        if proxy.kind == "ccm" && name == "anthropic-beta" {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
        sent.push(name.clone());
    }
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
    });
    serve_tcp(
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
pub(crate) fn service_unimplemented(service: &option::Service) -> Vec<String> {
    let mut bad = Vec::new();
    let label = format!("service {}[{}]", service.service_type, service.tag);
    match service.service_type.as_str() {
        "derp" => {
            if !service.verify_client_endpoint.is_empty() {
                bad.push(format!("{label} verify_client_endpoint unimplemented"));
            }
            if !service.verify_client_inbound.is_empty() {
                bad.push(format!("{label} verify_client_inbound unimplemented"));
            }
        }
        "usbip-client" => {
            if !service.unimplemented_dialer.is_empty() {
                bad.push(format!(
                    "{label} dialer fields unimplemented: {}",
                    service.unimplemented_dialer.join(", ")
                ));
            }
            if service.detour.is_some() {
                bad.push(format!("{label} detour unimplemented"));
            }
        }
        "ccm" | "ocm" if service.usages_path.is_some() => {
            bad.push(format!(
                "{label} usages_path usage accounting unimplemented"
            ));
        }
        _ => {}
    }
    if let Some(listen) = &service.listen {
        if listen.detour.is_some() {
            bad.push(format!("{label} listen detour unimplemented"));
        }
    }
    bad
}

impl Engine {
    pub(crate) async fn start_service_runtimes(self: &Arc<Self>) -> Result<(), CoreError> {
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
}
