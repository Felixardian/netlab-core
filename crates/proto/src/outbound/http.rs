//! HTTP outbound client (official: `protocol/http/outbound.go`,
//! `transport/http/`; split from `protocol.rs`,
//! layout batch 3, pure move).

use super::prefixed::{fast_open_stream, PrefixedStream};
use common::msg;
use common::BoxStream;
use common::CoreError;
use common::Target;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use transport::stream::base64_encode;
pub struct HttpParams<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub path: &'a str,
    pub headers: &'a [(String, String)],
    pub del_host: bool,
}

/// Dial deadline for HTTP proxy handshakes (official dial ctx
/// constant.TCPTimeout).
const HTTP_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Perf A2: h2 bridge buffering. The duplex is enlarged from
/// 64 KiB so a fast peer is not throttled by downstream write
/// stalls, and the reader returns flow-control capacity as
/// soon as a chunk is queued (not after it is written out).
/// Backpressure stays bounded: the queue holds at most
/// `H2_READER_QUEUE_CHUNKS` pieces of at most
/// `H2_READER_CHUNK` bytes (512 KiB), plus one duplex buffer;
/// beyond that the reader stops polling the h2 stream, the
/// receive window (A1) exhausts, and the peer is throttled
/// by flow control instead of unbounded local buffering.
const H2_BRIDGE_DUPLEX: usize = 256 * 1024;
const H2_READER_CHUNK: usize = 16 * 1024;
const H2_READER_QUEUE_CHUNKS: usize = 32;

/// HTTP/1 CONNECT (transport/http/client.go connect).
pub async fn http_connect_dial(
    mut stream: BoxStream,
    params: &HttpParams<'_>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let destination = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let host_header = params
        .headers
        .iter()
        .find(|(k, v)| k.eq_ignore_ascii_case("host") && !v.is_empty())
        .map(|(_, v)| v.clone());
    // Path is a verbatim suffix on the CONNECT request line
    // (e.g. "@gw.example.com" camouflage suffix, SBR extension
    // usage); no slash is inserted.
    let request_target = format!("{destination}{}", params.path);
    let mut request = format!("CONNECT {request_target} HTTP/1.1\r\n");
    // Go http.Request.Write emits Host first; a configured Host
    // header replaces the destination authority. del_host (SBR
    // extension) omits the Host header entirely.
    if !params.del_host {
        request.push_str(&format!(
            "Host: {}\r\n",
            host_header.as_deref().unwrap_or(&destination)
        ));
    }
    request.push_str("Proxy-Connection: Keep-Alive\r\n");
    if !params.username.is_empty() {
        let credentials = format!("{}:{}", params.username, params.password);
        request.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(credentials.as_bytes())
        ));
    }
    for (name, value) in params.headers {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    // Official dial ctx carries constant.TCPTimeout (15s): a
    // proxy that accepts TCP but never answers CONNECT must
    // fail the dial instead of hanging it forever.
    let deadline = tokio::time::Instant::now() + HTTP_DIAL_TIMEOUT;
    tokio::time::timeout_at(deadline, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| msg("write request: timeout"))?
        .map_err(|e| msg(format!("write request: {e}")))?;
    // Skip informational 1xx heads (100/103) like Go
    // http.ReadResponse; 101 is not a valid CONNECT reply.
    let mut buf: Vec<u8> = Vec::new();
    let status_code = loop {
        let (status, _headers) =
            tokio::time::timeout_at(deadline, read_http1_head(&mut stream, &mut buf))
                .await
                .map_err(|_| msg("read response: timeout"))??;
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        break status;
    };
    // transport/http/client.go statusError.
    match status_code {
        200 => {}
        407 => return Err(msg("authentication required")),
        405 => return Err(msg("method not allowed")),
        _ => return Err(msg(format!("unexpected status: {status_code}"))),
    }
    if buf.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::pin(PrefixedStream {
            prefix: buf.into(),
            inner: stream,
        }))
    }
}

// ---- HTTP outbound client (transport/http) ----
//
// Reference (official sing-box): `protocol/http/outbound.go`,
// `transport/http/client.go` (ResolveVersion, version fallback,
// statusError), `client_h2.go` (plain CONNECT :authority,
// extended CONNECT :protocol=connect-udp), `client_h3.go`
// (same over HTTP/3, capsule fallback), `tunnel_client.go`
// (HTTP/1 CONNECT-UDP upgrade), `capsule.go` +
// `connect_udp.go` (RFC 9298 capsule framing, bound
// destination, /.well-known/masque/udp/{host}/{port}/).
//
// Deviations (explicit): the local TLS layer does not expose
// negotiated ALPN, so HTTP/2 support is probed by the h2
// handshake + first round trip (5s timeout); failure before
// any successful round trip is treated as ALPN mismatch and
// falls back, HTTP/1 fallback redials instead of reusing the
// connection. HTTP/3 CONNECT-UDP uses capsules only (the h3
// crate has no datagram send/receive API; official prefers
// QUIC datagrams, capsule is the RFC 9298 fallback).
// HTTP2Options idle_timeout/keep_alive_period have no h2
// crate equivalent and are not applied. HTTP/3 through a
// detour is unimplemented (reported unavailable by the
// caller, so version fallback applies; explicit error when
// fallback is disabled).

/// transport/http/client.go statusError.
pub fn http_status_error(status: http::StatusCode) -> CoreError {
    match status.as_u16() {
        407 => msg("authentication required"),
        405 => msg("method not allowed"),
        _ => msg(format!("unexpected status: {status}")),
    }
}

/// ALPN set the connect closure should offer for an attempt
/// (transport/http/client.go NewClientWithTLS defaults).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HttpAlpn {
    H2OrH1,
    H1Only,
}

#[derive(Clone)]
pub struct HttpClientParams {
    pub username: String,
    pub password: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub version: i64,
    pub disable_version_fallback: bool,
    /// option/simple.go udp_fast_open (transport/http
    /// tunnel_client.go fastOpen): CONNECT-UDP returns once the
    /// request is sent; writes go out immediately, the response
    /// is verified asynchronously (handshake timeout) and any
    /// failure surfaces on the first read.
    pub udp_fast_open: bool,
    pub del_host: bool,
    /// option/http.go ConnectionRotationInterval
    /// (transport/http client_h2.go http2client /
    /// client_h3.go rotateAt): the pooled HTTP/2 session
    /// and cached HTTP/3 connection stop taking new
    /// streams once this old; in-flight streams drain on
    /// the rotated-out connection.
    pub connection_rotation_interval: Option<std::time::Duration>,
    /// Proxy server authority (for extended CONNECT URI).
    pub authority: String,
    pub tls_enabled: bool,
    pub quic: common::QuicOptions,
}

impl HttpClientParams {
    /// transport/http ResolveVersion.
    pub fn resolved_version(&self) -> i64 {
        if self.version != 0 {
            self.version
        } else if !self.path.is_empty()
            || self.del_host
            || self
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("host") && !v.is_empty())
        {
            1
        } else {
            2
        }
    }
    fn authorization(&self) -> Option<String> {
        if self.username.is_empty() {
            None
        } else {
            Some(format!(
                "Basic {}",
                base64_encode(format!("{}:{}", self.username, self.password).as_bytes())
            ))
        }
    }
    fn apply_headers(
        &self,
        mut builder: http::request::Builder,
        capsule: bool,
    ) -> http::request::Builder {
        if let Some(auth) = self.authorization() {
            builder = builder.header("proxy-authorization", auth);
        }
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case("host") {
                continue;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
        if capsule {
            builder = builder.header("capsule-protocol", "?1");
        }
        builder
    }
}

#[derive(Default)]
struct HttpFlags {
    h2_unsupported: bool,
    /// A round trip got an HTTP/2 response: the peer really
    /// speaks h2, later transport errors are not fallback.
    h2_verified: bool,
    h2_ext_unsupported: bool,
    h3_ext_unsupported: bool,
    h3_broken_until: Option<std::time::Instant>,
    h3_backoff: Option<std::time::Duration>,
}

pub struct HttpClient {
    params: HttpClientParams,
    /// Pooled HTTP/2 session + creation time (rotation
    /// expiry, see HttpClientParams).
    h2: tokio::sync::Mutex<Option<(h2::client::SendRequest<bytes::Bytes>, std::time::Instant)>>,
    flags: std::sync::Arc<std::sync::Mutex<HttpFlags>>,
}

#[allow(clippy::large_enum_variant)]
enum HttpOpenKind {
    Tcp(Target),
    Udp(common::UdpAddr),
}

enum H2OpenError {
    Unsupported,
    /// ready()/response exceeded the dial deadline; a cached
    /// session is retried fresh once, otherwise it is a dial
    /// error (not an ALPN-mismatch fallback signal).
    Timeout,
    ExtendedConnectUnsupported,
    Status(CoreError),
    Other(CoreError),
}

fn authority_of(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// RFC 9298 connect-udp path (transport/http/connect_udp.go):
/// /.well-known/masque/udp/{host}/{port}/ with the host
/// percent-escaped as a path segment (IPv6 ':' -> %3A).
pub fn connect_udp_path(dst: &common::UdpAddr) -> String {
    let mut host = String::new();
    for b in dst.host.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                host.push(b as char)
            }
            _ => host.push_str(&format!("%{b:02X}")),
        }
    }
    format!("/.well-known/masque/udp/{host}/{}/", dst.port)
}

impl HttpClient {
    pub fn new(params: HttpClientParams) -> Self {
        Self {
            params,
            h2: tokio::sync::Mutex::new(None),
            flags: std::sync::Arc::new(std::sync::Mutex::new(HttpFlags::default())),
        }
    }

    pub async fn dial_tcp<F, Fut, H, HFut>(
        &self,
        target: &Target,
        connect: F,
        http3: H,
    ) -> Result<BoxStream, CoreError>
    where
        F: Fn(HttpAlpn) -> Fut + Send + Sync,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>> + Send,
        H: Fn(http::Request<()>, bool, bool) -> HFut + Send + Sync,
        HFut: std::future::Future<Output = Result<BoxStream, crate::outbound::quic::Http3OpenError>>
            + Send,
    {
        self.open(HttpOpenKind::Tcp(target.clone()), &connect, &http3)
            .await
    }

    pub async fn listen_packet<F, Fut, H, HFut>(
        &self,
        dst: &common::UdpAddr,
        connect: F,
        http3: H,
    ) -> Result<std::sync::Arc<dyn adapter::PacketConnection>, CoreError>
    where
        F: Fn(HttpAlpn) -> Fut + Send + Sync,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>> + Send,
        H: Fn(http::Request<()>, bool, bool) -> HFut + Send + Sync,
        HFut: std::future::Future<Output = Result<BoxStream, crate::outbound::quic::Http3OpenError>>
            + Send,
    {
        let stream = self
            .open(HttpOpenKind::Udp(dst.clone()), &connect, &http3)
            .await?;
        let (read, write) = tokio::io::split(stream);
        Ok(std::sync::Arc::new(CapsulePacketConn {
            write: tokio::sync::Mutex::new(write),
            read: tokio::sync::Mutex::new(read),
            destination: dst.clone(),
            buf: tokio::sync::Mutex::new(Vec::new()),
        }))
    }

    fn request_for(&self, kind: &HttpOpenKind) -> Result<(http::Request<()>, bool), CoreError> {
        match kind {
            HttpOpenKind::Tcp(target) => {
                let builder = http::Request::builder()
                    .method(http::Method::CONNECT)
                    .uri(authority_of(&target.host, target.port));
                let request = self
                    .params
                    .apply_headers(builder, false)
                    .body(())
                    .map_err(|e| msg(format!("http request: {e}")))?;
                Ok((request, false))
            }
            HttpOpenKind::Udp(dst) => {
                let uri = format!("https://{}{}", self.params.authority, connect_udp_path(dst));
                let builder = http::Request::builder()
                    .method(http::Method::CONNECT)
                    .uri(uri);
                let request = self
                    .params
                    .apply_headers(builder, true)
                    .body(())
                    .map_err(|e| msg(format!("http request: {e}")))?;
                Ok((request, true))
            }
        }
    }

    async fn open<F, Fut, H, HFut>(
        &self,
        kind: HttpOpenKind,
        connect: &F,
        http3: &H,
    ) -> Result<BoxStream, CoreError>
    where
        F: Fn(HttpAlpn) -> Fut + Send + Sync,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>> + Send,
        H: Fn(http::Request<()>, bool, bool) -> HFut + Send + Sync,
        HFut: std::future::Future<Output = Result<BoxStream, crate::outbound::quic::Http3OpenError>>
            + Send,
    {
        let resolved = self.params.resolved_version();
        let fallback = !self.params.disable_version_fallback;
        // udp_fast_open applies to CONNECT-UDP only
        // (transport/http/client.go listenPacket).
        let fast_open = self.params.udp_fast_open && matches!(kind, HttpOpenKind::Udp(_));
        // HTTP/3 first when version 3 (client_h3.go); broken
        // marking with 5s -> 5m backoff, extended-connect
        // unsupported remembered, both fall back unless
        // disable_version_fallback.
        if resolved == 3 {
            let (broken, ext_unsupported) = {
                let flags = self.flags.lock().unwrap();
                (
                    flags
                        .h3_broken_until
                        .is_some_and(|until| until > std::time::Instant::now()),
                    flags.h3_ext_unsupported,
                )
            };
            let is_udp = matches!(kind, HttpOpenKind::Udp(_));
            if broken || (is_udp && ext_unsupported) {
                if !fallback {
                    return Err(msg(if broken {
                        "http outbound: HTTP/3 unavailable"
                    } else {
                        "http outbound: HTTP/3 extended CONNECT unsupported"
                    }));
                }
            } else {
                let (request, extended) = self.request_for(&kind)?;
                match http3(request, extended, fast_open).await {
                    Ok(stream) => return Ok(stream),
                    Err(crate::outbound::quic::Http3OpenError::Unavailable(e)) => {
                        let mut flags = self.flags.lock().unwrap();
                        let backoff = flags
                            .h3_backoff
                            .map(|b| (b * 2).min(std::time::Duration::from_secs(300)))
                            .unwrap_or(std::time::Duration::from_secs(5));
                        flags.h3_backoff = Some(backoff);
                        flags.h3_broken_until = Some(std::time::Instant::now() + backoff);
                        if !fallback {
                            return Err(e);
                        }
                    }
                    Err(crate::outbound::quic::Http3OpenError::ExtendedConnectUnsupported) => {
                        self.flags.lock().unwrap().h3_ext_unsupported = true;
                        if !fallback {
                            return Err(msg("http outbound: HTTP/3 extended CONNECT unsupported"));
                        }
                    }
                    Err(crate::outbound::quic::Http3OpenError::Other(e)) => return Err(e),
                }
            }
        }
        // HTTP/2 when resolved >= 2 and TLS is on (plain h2c is
        // not used upstream; without TLS version 2 falls back
        // to HTTP/1, or errors at config time when fallback is
        // disabled).
        if resolved >= 2 && self.params.tls_enabled {
            let (unsupported, ext_unsupported) = {
                let flags = self.flags.lock().unwrap();
                (flags.h2_unsupported, flags.h2_ext_unsupported)
            };
            let is_udp = matches!(kind, HttpOpenKind::Udp(_));
            if unsupported || (is_udp && ext_unsupported) {
                if !fallback {
                    return Err(msg(if unsupported {
                        "http outbound: HTTP/2 unsupported by server"
                    } else {
                        "http outbound: HTTP/2 extended CONNECT unsupported"
                    }));
                }
            } else {
                match self.open_h2(&kind, connect, fast_open).await {
                    Ok(stream) => return Ok(stream),
                    Err(H2OpenError::Unsupported) => {
                        self.flags.lock().unwrap().h2_unsupported = true;
                        if !fallback {
                            return Err(msg("http outbound: HTTP/2 unsupported by server"));
                        }
                    }
                    Err(H2OpenError::ExtendedConnectUnsupported) => {
                        self.flags.lock().unwrap().h2_ext_unsupported = true;
                        if !fallback {
                            return Err(msg("http outbound: HTTP/2 extended CONNECT unsupported"));
                        }
                    }
                    Err(H2OpenError::Other(e)) | Err(H2OpenError::Status(e)) => return Err(e),
                    Err(H2OpenError::Timeout) => {
                        return Err(msg("HTTP/2 CONNECT: timeout"));
                    }
                }
            }
        } else if resolved >= 2 && !fallback {
            return Err(msg("http outbound: HTTP/2 requires TLS"));
        }
        // HTTP/1 (client.go connect / tunnel_client.go upgrade).
        let stream = connect(HttpAlpn::H1Only).await?;
        self.open_h1(stream, &kind, fast_open).await
    }

    async fn open_h2<F, Fut>(
        &self,
        kind: &HttpOpenKind,
        connect: &F,
        fast_open: bool,
    ) -> Result<BoxStream, H2OpenError>
    where
        F: Fn(HttpAlpn) -> Fut + Send + Sync,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>> + Send,
    {
        // One retry with a fresh session when a cached session
        // fails (official redials on a dead h2 conn).
        for attempt in 0..2 {
            let (mut send_request, cached) = match self.h2_session(connect).await {
                Ok(pair) => pair,
                Err(e) => return Err(e),
            };
            match self.h2_round_trip(&mut send_request, kind, fast_open).await {
                Ok(stream) => {
                    self.flags.lock().unwrap().h2_verified = true;
                    return Ok(stream);
                }
                Err(H2OpenError::Status(e)) => {
                    self.flags.lock().unwrap().h2_verified = true;
                    return Err(H2OpenError::Status(e));
                }
                Err(H2OpenError::Timeout) if cached && attempt == 0 => {
                    *self.h2.lock().await = None;
                    continue;
                }
                Err(H2OpenError::Timeout) => {
                    return Err(H2OpenError::Other(msg("HTTP/2 CONNECT: timeout")));
                }
                Err(H2OpenError::Other(e)) if cached && attempt == 0 => {
                    let _ = e;
                    *self.h2.lock().await = None;
                    continue;
                }
                Err(H2OpenError::Other(e)) => {
                    // The h2 handshake alone does not prove the
                    // peer speaks HTTP/2 (it completes before
                    // server SETTINGS); an HTTP/1-only server
                    // answers the preface with an HTTP/1
                    // response that fails frame parsing here.
                    // Until a round trip succeeds that is the
                    // ALPN mismatch official detects up front.
                    if self.flags.lock().unwrap().h2_verified {
                        return Err(H2OpenError::Other(e));
                    }
                    *self.h2.lock().await = None;
                    return Err(H2OpenError::Unsupported);
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    async fn h2_session<F, Fut>(
        &self,
        connect: &F,
    ) -> Result<(h2::client::SendRequest<bytes::Bytes>, bool), H2OpenError>
    where
        F: Fn(HttpAlpn) -> Fut + Send + Sync,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>> + Send,
    {
        let mut guard = self.h2.lock().await;
        if let Some((send_request, created)) = guard.as_ref() {
            if !crate::outbound::naive::connection_expired(
                *created,
                std::time::Instant::now(),
                self.params.connection_rotation_interval,
            ) {
                return Ok((send_request.clone(), true));
            }
            // Rotated out: dropping the pooled handle stops
            // new streams on this session; in-flight streams
            // hold their own halves and drain.
            *guard = None;
        }
        let stream = connect(HttpAlpn::H2OrH1)
            .await
            .map_err(H2OpenError::Other)?;
        let mut builder = h2::client::Builder::new();
        // HTTP2Options (option/http.go); idle_timeout /
        // keep_alive_period have no h2 crate equivalent.
        let (stream_window, connection_window) = common::h2_receive_windows(
            self.params.quic.stream_receive_window,
            self.params.quic.connection_receive_window,
        );
        builder.initial_window_size(stream_window);
        builder.initial_connection_window_size(connection_window);
        if self.params.quic.max_concurrent_streams > 0 {
            builder.max_concurrent_streams(self.params.quic.max_concurrent_streams as u32);
        }
        let handshake = builder.handshake(stream);
        let (send_request, connection) =
            match tokio::time::timeout(std::time::Duration::from_secs(5), handshake).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(_)) | Err(_) => {
                    return if self.flags.lock().unwrap().h2_verified {
                        Err(H2OpenError::Other(msg("http2 handshake failed")))
                    } else {
                        Err(H2OpenError::Unsupported)
                    }
                }
            };
        runtime::spawn_scoped(async move {
            let _ = connection.await;
        });
        *guard = Some((send_request.clone(), std::time::Instant::now()));
        Ok((send_request, false))
    }

    async fn h2_round_trip(
        &self,
        send_request: &mut h2::client::SendRequest<bytes::Bytes>,
        kind: &HttpOpenKind,
        fast_open: bool,
    ) -> Result<BoxStream, H2OpenError> {
        let (mut request, extended) = self.request_for(kind).map_err(H2OpenError::Other)?;
        if extended {
            // Wait briefly for peer SETTINGS
            // (SETTINGS_ENABLE_CONNECT_PROTOCOL, RFC 8441).
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
            while !send_request.is_extended_connect_protocol_enabled() {
                if std::time::Instant::now() >= deadline {
                    return Err(H2OpenError::ExtendedConnectUnsupported);
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            request
                .extensions_mut()
                .insert(h2::ext::Protocol::from_static("connect-udp"));
        }
        let mut ready = tokio::time::timeout(HTTP_DIAL_TIMEOUT, send_request.clone().ready())
            .await
            .map_err(|_| H2OpenError::Timeout)?
            .map_err(|e| H2OpenError::Other(msg(format!("HTTP/2 CONNECT: {e}"))))?;
        let (response, send_stream) = ready
            .send_request(request, false)
            .map_err(|e| H2OpenError::Other(msg(format!("HTTP/2 CONNECT: {e}"))))?;
        if fast_open {
            // Request HEADERS are on the wire: return the stream
            // now (client_h2.go roundTripHTTP2FastOpen); capsule
            // writes flow through the bridge immediately, the
            // response status is verified in the background and
            // a rejection/timeout surfaces on the first read.
            let (app, peer) = tokio::io::duplex(H2_BRIDGE_DUPLEX);
            let (app_read, app_write) = tokio::io::split(Box::pin(app) as BoxStream);
            let (peer_read, peer_write) = tokio::io::split(peer);
            spawn_h2_writer(send_stream, peer_read);
            let flags = self.flags.clone();
            let handshake = async move {
                let response = tokio::time::timeout(HTTP_DIAL_TIMEOUT, response)
                    .await
                    .map_err(|_| msg("HTTP/2 CONNECT: timeout"))?
                    .map_err(|e| msg(format!("HTTP/2 CONNECT: {e}")))?;
                flags.lock().unwrap().h2_verified = true;
                if response.status() != http::StatusCode::OK {
                    return Err(http_status_error(response.status()));
                }
                spawn_h2_reader(response.into_body(), peer_write);
                Ok((app_read, Vec::new()))
            };
            return Ok(fast_open_stream(app_write, handshake));
        }
        let response = tokio::time::timeout(HTTP_DIAL_TIMEOUT, response)
            .await
            .map_err(|_| H2OpenError::Timeout)?
            .map_err(|e| H2OpenError::Other(msg(format!("HTTP/2 CONNECT: {e}"))))?;
        if response.status() != http::StatusCode::OK {
            return Err(H2OpenError::Status(http_status_error(response.status())));
        }
        let recv_stream = response.into_body();
        Ok(h2_body_bridge(send_stream, recv_stream))
    }

    async fn open_h1(
        &self,
        mut stream: BoxStream,
        kind: &HttpOpenKind,
        fast_open: bool,
    ) -> Result<BoxStream, CoreError> {
        let params = HttpParams {
            del_host: self.params.del_host,
            username: &self.params.username,
            password: &self.params.password,
            path: &self.params.path,
            headers: &self.params.headers,
        };
        match kind {
            HttpOpenKind::Tcp(target) => http_connect_dial(stream, &params, target).await,
            HttpOpenKind::Udp(dst) => {
                // tunnel_client.go: GET upgrade request.
                let path = connect_udp_path(dst);
                let host_header = self
                    .params
                    .headers
                    .iter()
                    .find(|(k, v)| k.eq_ignore_ascii_case("host") && !v.is_empty())
                    .map(|(_, v)| v.as_str())
                    .unwrap_or(&self.params.authority);
                let mut request = format!("GET {path} HTTP/1.1\r\n");
                if !self.params.del_host {
                    request.push_str(&format!("Host: {host_header}\r\n"));
                }
                request.push_str("Connection: Upgrade\r\n");
                request.push_str("Upgrade: connect-udp\r\n");
                request.push_str("Capsule-Protocol: ?1\r\n");
                if let Some(auth) = self.params.authorization() {
                    request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
                }
                for (name, value) in &self.params.headers {
                    if name.eq_ignore_ascii_case("host") {
                        continue;
                    }
                    request.push_str(&format!("{name}: {value}\r\n"));
                }
                request.push_str("\r\n");
                let deadline = tokio::time::Instant::now() + HTTP_DIAL_TIMEOUT;
                tokio::time::timeout_at(deadline, stream.write_all(request.as_bytes()))
                    .await
                    .map_err(|_| msg("write request: timeout"))?
                    .map_err(|e| msg(format!("write request: {e}")))?;
                if fast_open {
                    // tunnel_client.go http1EarlyConn: request is
                    // sent, return now; writes (capsules) go out
                    // immediately on the write half while the
                    // upgrade response is verified in the
                    // background under the handshake timeout.
                    let (mut read_half, write_half) = tokio::io::split(stream);
                    let handshake = async move {
                        let mut leftover: Vec<u8> = Vec::new();
                        let (status, headers) = tokio::time::timeout(
                            HTTP_DIAL_TIMEOUT,
                            read_http1_head(&mut read_half, &mut leftover),
                        )
                        .await
                        .map_err(|_| msg("read response: timeout"))??;
                        if status != 101 {
                            return Err(http_status_error(
                                http::StatusCode::from_u16(status)
                                    .unwrap_or(http::StatusCode::BAD_GATEWAY),
                            ));
                        }
                        let upgrade_ok = headers.iter().any(|(k, v)| {
                            k.eq_ignore_ascii_case("upgrade")
                                && v.to_ascii_lowercase().contains("connect-udp")
                        });
                        if !upgrade_ok {
                            return Err(msg("connect-udp: missing Upgrade: connect-udp response"));
                        }
                        Ok((read_half, leftover))
                    };
                    return Ok(fast_open_stream(write_half, handshake));
                }
                let mut leftover: Vec<u8> = Vec::new();
                let (status, headers) =
                    tokio::time::timeout_at(deadline, read_http1_head(&mut stream, &mut leftover))
                        .await
                        .map_err(|_| msg("read response: timeout"))??;
                if status != 101 {
                    return Err(http_status_error(
                        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::BAD_GATEWAY),
                    ));
                }
                let upgrade_ok = headers.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("upgrade")
                        && v.to_ascii_lowercase().contains("connect-udp")
                });
                if !upgrade_ok {
                    return Err(msg("connect-udp: missing Upgrade: connect-udp response"));
                }
                if leftover.is_empty() {
                    Ok(stream)
                } else {
                    Ok(Box::pin(PrefixedStream {
                        prefix: leftover.into(),
                        inner: stream,
                    }))
                }
            }
        }
    }
}

/// Read one HTTP/1 response head from `buf` + stream; bytes
/// past the head stay in `buf` for the caller (tunnel data or
/// the next 1xx head). Bare-LF heads are accepted like Go
/// textproto (some simple gateways answer with `\n\n`).
async fn read_http1_head<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> Result<(u16, Vec<(String, String)>), CoreError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let crlf = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
        let lf = buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2);
        if let Some(end) = [crlf, lf].into_iter().flatten().min() {
            break end;
        }
        if buf.len() > 64 * 1024 {
            return Err(msg("read response: headers too large"));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| msg(format!("read response: {e}")))?;
        if n == 0 {
            return Err(msg("read response: unexpected EOF"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    buf.drain(..header_end);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default().to_string();
    if !status_line.starts_with("HTTP/") {
        return Err(msg(format!(
            "read response: invalid status line: {status_line}"
        )));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| msg(format!("read response: invalid status line: {status_line}")))?;
    let headers = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_string(), value.trim().to_string()))
        })
        .collect();
    Ok((status, headers))
}

/// Bridge an h2 request/response body pair to a duplex byte
/// stream, honoring flow-control capacity on send.
fn h2_body_bridge(
    send_stream: h2::SendStream<bytes::Bytes>,
    recv_stream: h2::RecvStream,
) -> BoxStream {
    let (app, peer) = tokio::io::duplex(H2_BRIDGE_DUPLEX);
    let (peer_read, peer_write) = tokio::io::split(peer);
    spawn_h2_writer(send_stream, peer_read);
    spawn_h2_reader(recv_stream, peer_write);
    Box::pin(app)
}

fn spawn_h2_writer(
    send_stream: h2::SendStream<bytes::Bytes>,
    mut peer_read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
) {
    let send_stream = std::sync::Arc::new(tokio::sync::Mutex::new(send_stream));
    runtime::spawn_scoped(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match peer_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut data = bytes::Bytes::copy_from_slice(&buf[..n]);
                    while !data.is_empty() {
                        let mut send = send_stream.lock().await;
                        send.reserve_capacity(data.len());
                        let capacity = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
                        match capacity {
                            Some(Ok(cap)) if cap > 0 => {
                                let take = cap.min(data.len());
                                let chunk = data.split_to(take);
                                if send.send_data(chunk, false).is_err() {
                                    return;
                                }
                            }
                            _ => return,
                        }
                    }
                }
            }
        }
        let mut send = send_stream.lock().await;
        let _ = send.send_data(bytes::Bytes::new(), true);
    });
}

fn spawn_h2_reader(
    mut recv_stream: h2::RecvStream,
    mut peer_write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    // Bounded queue between the h2 reader and the duplex
    // writer (perf A2): capacity is returned to the peer as
    // soon as a piece is queued, so WINDOW_UPDATE is not
    // delayed by a full duplex / slow downstream. When the
    // queue is full the reader blocks before releasing more
    // capacity, which is the backpressure bound.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(H2_READER_QUEUE_CHUNKS);
    runtime::spawn_scoped(async move {
        while let Some(piece) = rx.recv().await {
            if peer_write.write_all(&piece).await.is_err() {
                return;
            }
        }
        let _ = peer_write.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        while let Some(Ok(mut data)) = recv_stream.data().await {
            while !data.is_empty() {
                let take = data.len().min(H2_READER_CHUNK);
                let piece = data.split_to(take);
                if tx.send(piece).await.is_err() {
                    return;
                }
                let _ = recv_stream.flow_control().release_capacity(take);
            }
        }
    });
}

// ---- CONNECT-UDP capsules (RFC 9298, transport/http/capsule.go) ----

fn capsule_varint_encode(mut value: u64, out: &mut Vec<u8>) {
    // QUIC varint (RFC 9000 section 16).
    if value < 64 {
        out.push(value as u8);
    } else if value < 16384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < (1 << 30) {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        value |= 0xc000_0000_0000_0000;
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn capsule_varint_decode(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        value = (value << 8) | b as u64;
    }
    Some((value, len))
}

/// Datagram capsule: [type=0][length][context ID=0][payload].
pub fn capsule_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    capsule_varint_encode(0, &mut out);
    capsule_varint_encode((payload.len() + 1) as u64, &mut out);
    capsule_varint_encode(0, &mut out);
    out.extend_from_slice(payload);
    out
}

/// CONNECT-UDP packet conn bound to one destination
/// (transport/http/connect_udp.go): sending elsewhere errors,
/// unknown capsules and non-zero context IDs are skipped,
/// capsule length is capped at 1<<20.
pub struct CapsulePacketConn {
    write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    destination: common::UdpAddr,
    buf: tokio::sync::Mutex<Vec<u8>>,
}

impl adapter::PacketConnection for CapsulePacketConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a common::UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if dst.host != self.destination.host || dst.port != self.destination.port {
                return Err(msg(format!(
                    "connect-udp: destination mismatch: {}:{} != {}:{}",
                    dst.host, dst.port, self.destination.host, self.destination.port
                )));
            }
            let frame = capsule_encode(payload);
            let mut write = self.write.lock().await;
            write.write_all(&frame).await?;
            Ok(())
        })
    }
    fn recv_from<'a>(
        &'a self,
    ) -> adapter::BoxFuture<'a, Result<(common::UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let mut read = self.read.lock().await;
            let mut buf = self.buf.lock().await;
            loop {
                if let Some((capsule_type, used)) = capsule_varint_decode(&buf) {
                    if let Some((length, used2)) = capsule_varint_decode(&buf[used..]) {
                        if length > (1 << 20) {
                            return Err(msg("connect-udp: capsule too large"));
                        }
                        let total = used + used2 + length as usize;
                        if buf.len() >= total {
                            let body = buf[used + used2..total].to_vec();
                            buf.drain(..total);
                            if capsule_type != 0 {
                                continue; // unknown capsule: skip
                            }
                            let Some((context_id, used3)) = capsule_varint_decode(&body) else {
                                return Err(msg("connect-udp: malformed capsule"));
                            };
                            if context_id != 0 {
                                continue;
                            }
                            return Ok((self.destination.clone(), body[used3..].to_vec()));
                        }
                    }
                }
                let mut chunk = [0u8; 16384];
                let n = read.read(&mut chunk).await?;
                if n == 0 {
                    return Err(msg("connect-udp: stream closed"));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
        })
    }
}
