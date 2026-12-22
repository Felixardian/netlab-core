//! Shadowsocks / VLESS / Trojan outbounds, outbound TLS, ws transport.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `protocol/shadowsocks/outbound.go`, `protocol/vless/outbound.go`,
//!   `protocol/trojan/outbound.go`: construction, packet_encoding and flow
//!   validation, transport/tls layering order (dialer -> tls -> transport
//!   -> protocol header).
//! - Trojan wire format: `transport/trojan/protocol.go`
//!   (hex(sha224(password)) CRLF command socksaddr CRLF).
//! - VLESS wire format: sagernet/sing-vmess `vless/protocol.go`
//!   (version 0, uuid, addons protobuf flow, command, addrport) and
//!   `vless/client.go` (non-UUID string -> UUIDv5 nil namespace).
//! - Shadowsocks AEAD: sagernet/sing-shadowsocks `shadowaead`
//!   (EVP_BytesToKey master key, HKDF-SHA1 "ss-subkey", salt, chunked
//!   AEAD length+payload, little-endian nonce counter).
//! - TLS client options: `common/tls` (server_name defaults to server).
//! - ws transport: `transport/v2raywebsocket` (HTTP upgrade, binary
//!   frames; path default "/").
//! - HTTP outbound: `option/simple.go` HTTPOutboundOptions,
//!   `protocol/http/outbound.go`, `transport/http/client.go`
//!   (ResolveVersion, CONNECT request, Proxy-Connection:
//!   Keep-Alive, Proxy-Authorization Basic only when username
//!   set, Host header override, path, status errors
//!   407/405/other, version fallback), `client_h2.go` /
//!   `client_h3.go` (CONNECT + extended CONNECT-UDP),
//!   `tunnel_client.go` (HTTP/1 CONNECT-UDP upgrade),
//!   `capsule.go` / `connect_udp.go` (RFC 9298 capsules). See
//!   the HttpClient section for deviations.
//!
//! Shadowsocks 2022: sagernet/sing-shadowsocks `shadowaead_2022`
//! (protocol.go: base64 PSK list, blake3 session/identity subkeys,
//! extended identity headers, fixed+variable request header, response
//! header validation) over `shadowaead` chunk framing.
//!
//! Shadowsocks legacy stream ciphers: sagernet/sing-shadowsocks
//! `shadowstream` (EVP_BytesToKey master key, IV prefix, continuous
//! stream cipher over socksaddr+payload; UDP IV per packet).
//! Deviations (explicit): plugin/udp_over_tcp layering lives in
//! engine/transport. Vision padding: see vision.rs
//! (no direct splice). SS2022 app-data chunk size is 0x3FFF (official
//! writer allows up to MaxPacketSize); wire format identical.

use aes_gcm::aead::{Aead, KeyInit};
use common::{msg, socksaddr, BoxStream, CoreError, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::stream::{base64_encode, random_bytes};

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn vless_dial(
    stream: BoxStream,
    uuid: &str,
    flow: Option<&str>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        vless_dial_inner(stream, uuid, flow, target).await?,
        underlay_fd,
    ))
}

async fn vless_dial_inner(
    mut stream: BoxStream,
    uuid: &str,
    flow: Option<&str>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let mut header = vec![0u8]; // version
    header.extend_from_slice(&parse_uuid_pub(uuid));
    if let Some(flow) = flow {
        // addons protobuf: field 1 (flow), wire type 2. Both
        // the protobuf field length and the outer addons
        // length are single bytes: reject instead of letting
        // `as u8` truncate and desync the peer's parser.
        if flow.len() > 253 {
            return Err(msg("vless: flow addons too long"));
        }
        let mut addons = vec![(1 << 3) | 2, flow.len() as u8];
        addons.extend_from_slice(flow.as_bytes());
        header.push(addons.len() as u8);
        header.extend_from_slice(&addons);
    } else {
        header.push(0);
    }
    header.push(0x01); // CommandTCP (sing-vmess protocol.go)
                       // vmess AddressSerializer: port first, then address.
    header.extend_from_slice(&target.port.to_be_bytes());
    header.extend_from_slice(&vmess_addr_pub(&target.host)?);
    let header_len = header.len() as u64;
    stream.write_all(&header).await?;
    let vision_uuid = if flow == Some("xtls-rprx-vision") {
        Some(parse_uuid_pub(uuid))
    } else {
        None
    };
    Ok(super::vision::wrap_vless_response(
        stream,
        vision_uuid,
        header_len,
    ))
}

pub fn vmess_addr_pub(host: &str) -> Result<Vec<u8>, CoreError> {
    // sing-vmess AddressSerializer types: 1=ipv4, 2=domain, 3=ipv6.
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(3);
        out.extend_from_slice(&ip.octets());
    } else {
        // Domain length is a single byte (sing-vmess
        // AddressSerializer): reject >255 instead of
        // truncating the length while appending all bytes,
        // which would desync every following field.
        if host.len() > u8::MAX as usize {
            return Err(msg("vmess/vless: domain too long"));
        }
        out.push(2);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    Ok(out)
}

pub fn parse_uuid_pub(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() == 32 {
        let mut out = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                Ok(b) => out[i] = b,
                Err(_) => ok = false,
            }
        }
        if ok {
            return out;
        }
    }
    // sing-vmess/vless/client.go: uuid.NewV5(uuid.Nil, userId).
    use sha1::Digest;
    let mut hasher = sha1::Sha1::new();
    hasher.update([0u8; 16]);
    hasher.update(s.as_bytes());
    let hash = hasher.finalize();
    let mut out: [u8; 16] = hash[..16].try_into().unwrap();
    out[6] = (out[6] & 0x0F) | 0x50;
    out[8] = (out[8] & 0x3F) | 0x80;
    out
}

/// Stream with bytes already read past the CONNECT response
/// headers prepended (transport/http/client.go CachedConn).
struct PrefixedStream {
    prefix: std::collections::VecDeque<u8>,
    inner: BoxStream,
}

impl tokio::io::AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let chunk: Vec<u8> = self.prefix.drain(..n).collect();
            buf.put_slice(&chunk);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixedStream {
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
    pub quic: option::QuicOptions,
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
        if let Some(window) = self.params.quic.stream_receive_window.filter(|w| *w > 0) {
            builder.initial_window_size(window.min(u32::MAX as u64) as u32);
        }
        if let Some(window) = self
            .params
            .quic
            .connection_receive_window
            .filter(|w| *w > 0)
        {
            builder.initial_connection_window_size(window.min(u32::MAX as u64) as u32);
        }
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
            let (app, peer) = tokio::io::duplex(64 * 1024);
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
    let (app, peer) = tokio::io::duplex(64 * 1024);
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
    runtime::spawn_scoped(async move {
        while let Some(Ok(data)) = recv_stream.data().await {
            let len = data.len();
            if peer_write.write_all(&data).await.is_err() {
                return;
            }
            let _ = recv_stream.flow_control().release_capacity(len);
        }
        let _ = peer_write.shutdown().await;
    });
}

// ---- udp_fast_open early stream (tunnel_client.go) ----

/// Stream returned before the CONNECT-UDP response arrives:
/// writes go out immediately; the first read waits for the
/// background handshake verification and surfaces its error
/// (rejection status / timeout) instead of tunnel data. After
/// a failed handshake writes fail too (official closes the
/// connection).
struct EarlyStream {
    write: tokio::io::WriteHalf<BoxStream>,
    failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    read: EarlyRead,
}

type HandshakeResult = Result<(tokio::io::ReadHalf<BoxStream>, Vec<u8>), CoreError>;

enum EarlyRead {
    Pending(tokio::sync::oneshot::Receiver<HandshakeResult>),
    Ready(tokio::io::ReadHalf<BoxStream>, Vec<u8>),
    Failed,
}

/// Wrap `write` plus a background handshake future (resolving
/// to the read half and any bytes past the response head) as
/// one stream. The handshake future owns its timeout.
pub(crate) fn fast_open_stream<F>(write: tokio::io::WriteHalf<BoxStream>, handshake: F) -> BoxStream
where
    F: std::future::Future<Output = Result<(tokio::io::ReadHalf<BoxStream>, Vec<u8>), CoreError>>
        + Send
        + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failed_task = failed.clone();
    runtime::spawn_scoped(async move {
        let result = handshake.await;
        if result.is_err() {
            failed_task.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let _ = tx.send(result);
    });
    Box::pin(EarlyStream {
        write,
        failed,
        read: EarlyRead::Pending(rx),
    })
}

impl tokio::io::AsyncRead for EarlyStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            match &mut self.read {
                EarlyRead::Pending(rx) => {
                    match std::future::Future::poll(std::pin::Pin::new(rx), cx) {
                        std::task::Poll::Pending => return std::task::Poll::Pending,
                        std::task::Poll::Ready(Ok(Ok((read_half, leftover)))) => {
                            self.read = EarlyRead::Ready(read_half, leftover);
                        }
                        std::task::Poll::Ready(Ok(Err(e))) => {
                            self.read = EarlyRead::Failed;
                            return std::task::Poll::Ready(Err(std::io::Error::other(
                                e.to_string(),
                            )));
                        }
                        std::task::Poll::Ready(Err(_)) => {
                            self.read = EarlyRead::Failed;
                            return std::task::Poll::Ready(Err(std::io::Error::other(
                                "connect-udp: handshake task closed",
                            )));
                        }
                    }
                }
                EarlyRead::Ready(read_half, leftover) => {
                    if !leftover.is_empty() {
                        let take = leftover.len().min(buf.remaining());
                        buf.put_slice(&leftover[..take]);
                        leftover.drain(..take);
                        return std::task::Poll::Ready(Ok(()));
                    }
                    return std::pin::Pin::new(read_half).poll_read(cx, buf);
                }
                EarlyRead::Failed => {
                    return std::task::Poll::Ready(Err(std::io::Error::other(
                        "connect-udp: handshake failed",
                    )));
                }
            }
        }
    }
}

impl tokio::io::AsyncWrite for EarlyStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.failed.load(std::sync::atomic::Ordering::SeqCst) {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connect-udp: handshake failed",
            )));
        }
        std::pin::Pin::new(&mut self.write).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.write).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.write).poll_shutdown(cx)
    }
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

/// transport/trojan/protocol.go Key: hex(sha224(password)).
pub fn trojan_key_hex(password: &str) -> String {
    use sha2::Digest;
    hex_encode(&sha2::Sha224::digest(password.as_bytes()))
}

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn trojan_dial(
    stream: BoxStream,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        trojan_dial_inner(stream, password, target).await?,
        underlay_fd,
    ))
}

async fn trojan_dial_inner(
    mut stream: BoxStream,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let mut header = trojan_key_hex(password).into_bytes();
    header.extend_from_slice(b"\r\n");
    header.push(0x01); // CommandTCP, transport/trojan/protocol.go
    header.extend_from_slice(&socksaddr(&target.host, target.port));
    header.extend_from_slice(b"\r\n");
    stream.write_all(&header).await?;
    Ok(stream)
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

// ---- Shadowsocks AEAD (shadowaead) ----

pub enum Cipher {
    Aes128(aes_gcm::Aes128Gcm),
    Aes192(aes_gcm::AesGcm<aes_gcm::aes::Aes192, aes_gcm::aead::consts::U12>),
    Aes256(aes_gcm::Aes256Gcm),
    ChaCha(chacha20poly1305::ChaCha20Poly1305),
    XChaCha(chacha20poly1305::XChaCha20Poly1305),
}

impl Cipher {
    fn nonce_len(&self) -> usize {
        match self {
            Cipher::XChaCha(_) => 24,
            _ => 12,
        }
    }
    fn encrypt(&self, nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
        match self {
            Cipher::Aes128(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::Aes192(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::Aes256(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::ChaCha(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::XChaCha(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
        }
    }
    fn decrypt(&self, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let r = match self {
            Cipher::Aes128(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::Aes192(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::Aes256(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::ChaCha(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::XChaCha(c) => c.decrypt(nonce.into(), ciphertext),
        };
        r.map_err(|_| msg("shadowsocks: AEAD decrypt failed"))
    }
}

fn ss_key_len(method: &str) -> Option<usize> {
    match method {
        "aes-128-gcm" => Some(16),
        "aes-192-gcm" => Some(24),
        "aes-256-gcm" | "chacha20-ietf-poly1305" | "xchacha20-ietf-poly1305" => Some(32),
        _ => None,
    }
}

/// EVP_BytesToKey with MD5, no salt, 1 iteration (shadowaead Key()).
fn evp_bytes_to_key(password: &str, key_len: usize) -> Vec<u8> {
    use md5::Digest;
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = md5::Md5::new();
        h.update(&prev);
        h.update(password.as_bytes());
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn ss_cipher(method: &str, subkey: &[u8]) -> Cipher {
    match method {
        "aes-128-gcm" => Cipher::Aes128(aes_gcm::Aes128Gcm::new(subkey.into())),
        "aes-192-gcm" => Cipher::Aes192(aes_gcm::AesGcm::new(subkey.into())),
        "aes-256-gcm" => Cipher::Aes256(aes_gcm::Aes256Gcm::new(subkey.into())),
        "chacha20-ietf-poly1305" => {
            Cipher::ChaCha(chacha20poly1305::ChaCha20Poly1305::new(subkey.into()))
        }
        _ => Cipher::XChaCha(chacha20poly1305::XChaCha20Poly1305::new(subkey.into())),
    }
}

fn ss_subkey(master: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let hk = hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), master);
    let mut out = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut out).unwrap();
    out
}

fn nonce(counter: u64, len: usize) -> Vec<u8> {
    let mut n = vec![0u8; len];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

// ---- Shadowsocks legacy stream ciphers (shadowstream) ----

/// (key_len, iv_len) for legacy stream methods
/// (option/shadowsocks.go outbound enum; inbound enum excludes
/// them officially).
fn ss_stream_params(method: &str) -> Option<(usize, usize)> {
    match method {
        "aes-128-ctr" | "aes-128-cfb" => Some((16, 16)),
        "aes-192-ctr" | "aes-192-cfb" => Some((24, 16)),
        "aes-256-ctr" | "aes-256-cfb" => Some((32, 16)),
        "rc4-md5" => Some((16, 16)),
        "chacha20-ietf" => Some((32, 12)),
        "xchacha20" => Some((32, 24)),
        _ => None,
    }
}

enum AesBlock {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl AesBlock {
    fn new(key: &[u8]) -> Self {
        use aes::cipher::KeyInit as _;
        match key.len() {
            16 => Self::A128(aes::Aes128::new(key.into())),
            24 => Self::A192(aes::Aes192::new(key.into())),
            _ => Self::A256(aes::Aes256::new(key.into())),
        }
    }
    fn encrypt(&self, block: &mut [u8; 16]) {
        use aes::cipher::BlockEncrypt as _;
        match self {
            Self::A128(c) => c.encrypt_block(block.into()),
            Self::A192(c) => c.encrypt_block(block.into()),
            Self::A256(c) => c.encrypt_block(block.into()),
        }
    }
}

fn chacha_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    fn qr(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(12);
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(7);
    }
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let initial = state;
    for _ in 0..10 {
        qr(&mut state, 0, 4, 8, 12);
        qr(&mut state, 1, 5, 9, 13);
        qr(&mut state, 2, 6, 10, 14);
        qr(&mut state, 3, 7, 11, 15);
        qr(&mut state, 0, 5, 10, 15);
        qr(&mut state, 1, 6, 11, 12);
        qr(&mut state, 2, 7, 8, 13);
        qr(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].wrapping_add(initial[i]).to_le_bytes());
    }
    out
}

fn hchacha20(key: &[u8; 32], nonce16: &[u8]) -> [u8; 32] {
    fn qr(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(12);
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(7);
    }
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 0..4 {
        state[12 + i] = u32::from_le_bytes(nonce16[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for _ in 0..10 {
        qr(&mut state, 0, 4, 8, 12);
        qr(&mut state, 1, 5, 9, 13);
        qr(&mut state, 2, 6, 10, 14);
        qr(&mut state, 3, 7, 11, 15);
        qr(&mut state, 0, 5, 10, 15);
        qr(&mut state, 1, 6, 11, 12);
        qr(&mut state, 2, 7, 8, 13);
        qr(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for (j, i) in [0usize, 1, 2, 3, 12, 13, 14, 15].into_iter().enumerate() {
        out[j * 4..j * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

/// Continuous legacy stream cipher state. `encrypt` selects the
/// CFB feedback direction (other modes are symmetric).
enum StreamCipher {
    AesCtr {
        cipher: AesBlock,
        counter: [u8; 16],
        keystream: [u8; 16],
        pos: usize,
    },
    AesCfb {
        cipher: AesBlock,
        feedback: [u8; 16],
        keystream: [u8; 16],
        pos: usize,
        encrypt: bool,
    },
    ChaCha {
        key: [u8; 32],
        nonce: [u8; 12],
        counter: u32,
        keystream: [u8; 64],
        pos: usize,
    },
    Rc4 {
        state: [u8; 256],
        i: usize,
        j: usize,
    },
}

impl StreamCipher {
    fn new(method: &str, master: &[u8], iv: &[u8], encrypt: bool) -> Self {
        match method {
            "aes-128-ctr" | "aes-192-ctr" | "aes-256-ctr" => {
                let cipher = AesBlock::new(master);
                let mut counter = [0u8; 16];
                counter.copy_from_slice(iv);
                let mut keystream = counter;
                cipher.encrypt(&mut keystream);
                Self::AesCtr {
                    cipher,
                    counter,
                    keystream,
                    pos: 0,
                }
            }
            "aes-128-cfb" | "aes-192-cfb" | "aes-256-cfb" => {
                let cipher = AesBlock::new(master);
                let mut feedback = [0u8; 16];
                feedback.copy_from_slice(iv);
                let mut keystream = feedback;
                cipher.encrypt(&mut keystream);
                Self::AesCfb {
                    cipher,
                    feedback,
                    keystream,
                    pos: 0,
                    encrypt,
                }
            }
            "chacha20-ietf" => {
                let key: [u8; 32] = master.try_into().unwrap();
                let nonce: [u8; 12] = iv.try_into().unwrap();
                Self::ChaCha {
                    keystream: chacha_block(&key, &nonce, 0),
                    key,
                    nonce,
                    counter: 0,
                    pos: 0,
                }
            }
            "xchacha20" => {
                let key32: [u8; 32] = master.try_into().unwrap();
                let subkey = hchacha20(&key32, &iv[..16]);
                let mut nonce = [0u8; 12];
                nonce[4..].copy_from_slice(&iv[16..24]);
                Self::ChaCha {
                    keystream: chacha_block(&subkey, &nonce, 0),
                    key: subkey,
                    nonce,
                    counter: 0,
                    pos: 0,
                }
            }
            _ => {
                // rc4-md5: RC4 key = MD5(master || iv)
                // (shadowstream rc4md5.go).
                use md5::Digest;
                let mut h = md5::Md5::new();
                h.update(master);
                h.update(iv);
                let rc4_key = h.finalize();
                let mut state = [0u8; 256];
                for (i, b) in state.iter_mut().enumerate() {
                    *b = i as u8;
                }
                let mut j = 0usize;
                for i in 0..256 {
                    j = (j + state[i] as usize + rc4_key[i % 16] as usize) % 256;
                    state.swap(i, j);
                }
                Self::Rc4 { state, i: 0, j: 0 }
            }
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::AesCtr {
                cipher,
                counter,
                keystream,
                pos,
            } => {
                for byte in data.iter_mut() {
                    *byte ^= keystream[*pos];
                    *pos += 1;
                    if *pos == 16 {
                        *pos = 0;
                        for k in (0..16).rev() {
                            counter[k] = counter[k].wrapping_add(1);
                            if counter[k] != 0 {
                                break;
                            }
                        }
                        *keystream = *counter;
                        cipher.encrypt(keystream);
                    }
                }
            }
            Self::AesCfb {
                cipher,
                feedback,
                keystream,
                pos,
                encrypt,
            } => {
                for byte in data.iter_mut() {
                    let input = *byte;
                    *byte ^= keystream[*pos];
                    feedback[*pos] = if *encrypt { *byte } else { input };
                    *pos += 1;
                    if *pos == 16 {
                        *pos = 0;
                        *keystream = *feedback;
                        cipher.encrypt(keystream);
                    }
                }
            }
            Self::ChaCha {
                key,
                nonce,
                counter,
                keystream,
                pos,
            } => {
                for byte in data.iter_mut() {
                    *byte ^= keystream[*pos];
                    *pos += 1;
                    if *pos == 64 {
                        *pos = 0;
                        *counter = counter.wrapping_add(1);
                        *keystream = chacha_block(key, nonce, *counter);
                    }
                }
            }
            Self::Rc4 { state, i, j } => {
                for byte in data.iter_mut() {
                    *i = (*i + 1) % 256;
                    *j = (*j + state[*i] as usize) % 256;
                    state.swap(*i, *j);
                    let k = state[(state[*i] as usize + state[*j] as usize) % 256];
                    *byte ^= k;
                }
            }
        }
    }
}

async fn shadowsocks_stream_dial(
    mut stream: BoxStream,
    method: &str,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let (key_len, iv_len) = ss_stream_params(method).unwrap();
    let master = evp_bytes_to_key(password, key_len);
    let iv = random_bytes(iv_len);
    let mut enc = StreamCipher::new(method, &master, &iv, true);
    let mut first = socksaddr(&target.host, target.port);
    enc.apply(&mut first);
    let mut head = iv;
    head.extend_from_slice(&first);
    stream.write_all(&head).await?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut chunk = buf[..n].to_vec();
                    enc.apply(&mut chunk);
                    if wr.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    let method = method.to_string();
    runtime::spawn_scoped(async move {
        let mut server_iv = vec![0u8; iv_len];
        if rd.read_exact(&mut server_iv).await.is_err() {
            return;
        }
        let mut dec = StreamCipher::new(&method, &master, &server_iv, false);
        let mut buf = [0u8; 16 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut chunk = buf[..n].to_vec();
                    dec.apply(&mut chunk);
                    if app_wr.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn shadowsocks_dial(
    stream: BoxStream,
    method: &str,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        shadowsocks_dial_inner(stream, method, password, target).await?,
        underlay_fd,
    ))
}

async fn shadowsocks_dial_inner(
    mut stream: BoxStream,
    method: &str,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let addr = socksaddr(&target.host, target.port);
    if method == "none" {
        stream.write_all(&addr).await?;
        return Ok(stream);
    }
    if method.starts_with("2022-blake3-") {
        return shadowsocks2022_dial(stream, method, password, target).await;
    }
    if ss_stream_params(method).is_some() {
        return shadowsocks_stream_dial(stream, method, password, target).await;
    }
    let Some(key_len) = ss_key_len(method) else {
        return Err(msg(format!("shadowsocks method {method} unimplemented")));
    };
    let master = evp_bytes_to_key(password, key_len);
    let salt = random_bytes(key_len);
    let enc = ss_cipher(method, &ss_subkey(&master, &salt, key_len));
    stream.write_all(&salt).await?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let method_w = method.to_string();
    // app -> encrypted chunks; first chunk carries the address header.
    runtime::spawn_scoped(async move {
        let mut counter = 0u64;
        let mut first = Some(addr);
        let mut buf = [0u8; 0x3FFF];
        loop {
            let payload = match first.take() {
                Some(mut header) => match app_rd.read(&mut buf).await {
                    Ok(0) => header,
                    Ok(n) => {
                        header.extend_from_slice(&buf[..n]);
                        header
                    }
                    Err(_) => break,
                },
                None => match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf[..n].to_vec(),
                },
            };
            for chunk in payload.chunks(0x3FFF) {
                let len_ct = enc.encrypt(
                    &nonce(counter, enc.nonce_len()),
                    &(chunk.len() as u16).to_be_bytes(),
                );
                counter += 1;
                let body_ct = enc.encrypt(&nonce(counter, enc.nonce_len()), chunk);
                counter += 1;
                if wr.write_all(&len_ct).await.is_err() || wr.write_all(&body_ct).await.is_err() {
                    return;
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    // encrypted chunks -> app; first reads server salt.
    runtime::spawn_scoped(async move {
        let mut salt = vec![0u8; key_len];
        if rd.read_exact(&mut salt).await.is_err() {
            return;
        }
        let dec = ss_cipher(&method_w, &ss_subkey(&master, &salt, key_len));
        let mut counter = 0u64;
        loop {
            let mut len_ct = [0u8; 18];
            if rd.read_exact(&mut len_ct).await.is_err() {
                break;
            }
            let Ok(len_pt) = dec.decrypt(&nonce(counter, dec.nonce_len()), &len_ct) else {
                break;
            };
            counter += 1;
            let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            if len > 0x3FFF {
                break;
            }
            let mut body_ct = vec![0u8; len + 16];
            if rd.read_exact(&mut body_ct).await.is_err() {
                break;
            }
            let Ok(body) = dec.decrypt(&nonce(counter, dec.nonce_len()), &body_ct) else {
                break;
            };
            counter += 1;
            if app_wr.write_all(&body).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}

fn base64_decode_std(s: &str) -> Result<Vec<u8>, CoreError> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(msg("shadowsocks 2022: decode key: bad base64 length"));
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut vals = [0u32; 4];
        let mut pad = 0;
        for (i, c) in chunk.iter().enumerate() {
            if *c == b'=' {
                pad += 1;
            } else if pad > 0 {
                return Err(msg("shadowsocks 2022: decode key: bad base64"));
            } else {
                vals[i] = T
                    .iter()
                    .position(|t| t == c)
                    .ok_or_else(|| msg("shadowsocks 2022: decode key: bad base64"))?
                    as u32;
            }
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

fn blake3_derive(context: &str, material: &[u8], out_len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(material);
    let mut out = vec![0u8; out_len];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn ss2022_cipher(method: &str, key: &[u8]) -> Cipher {
    match method {
        "2022-blake3-aes-128-gcm" => Cipher::Aes128(aes_gcm::Aes128Gcm::new(key.into())),
        "2022-blake3-aes-256-gcm" => Cipher::Aes256(aes_gcm::Aes256Gcm::new(key.into())),
        _ => Cipher::ChaCha(chacha20poly1305::ChaCha20Poly1305::new(key.into())),
    }
}

fn aes_block_encrypt(key: &[u8], block: &mut [u8; 16]) {
    use aes::cipher::{BlockEncrypt, KeyInit as _};
    match key.len() {
        16 => aes::Aes128::new(key.into()).encrypt_block(block.into()),
        _ => aes::Aes256::new(key.into()).encrypt_block(block.into()),
    }
}

pub fn aes_block_encrypt_pub(key: &[u8], block: &mut [u8; 16]) {
    aes_block_encrypt(key, block)
}

pub fn aes_block_decrypt_pub(key: &[u8], block: &mut [u8; 16]) {
    use aes::cipher::{BlockDecrypt, KeyInit as _};
    match key.len() {
        16 => aes::Aes128::new(key.into()).decrypt_block(block.into()),
        _ => aes::Aes256::new(key.into()).decrypt_block(block.into()),
    }
}

/// AEAD seal/open helpers for the UDP codecs in `udp.rs`.
pub fn cipher_encrypt(cipher: &Cipher, nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
    cipher.encrypt(nonce, plaintext)
}

pub fn cipher_decrypt(
    cipher: &Cipher,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    cipher.decrypt(nonce, ciphertext)
}

pub fn ss2022_cipher_pub(method: &str, key: &[u8]) -> Cipher {
    ss2022_cipher(method, key)
}

/// XChaCha20-Poly1305 with the raw PSK (shadowaead_2022 udpCipher).
pub fn ss2022_xchacha(psk: &[u8]) -> Cipher {
    Cipher::XChaCha(chacha20poly1305::XChaCha20Poly1305::new(psk.into()))
}

/// Session subkey (shadowaead_2022 SessionKey).
pub fn ss2022_session_key(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut material = psk.to_vec();
    material.extend_from_slice(salt);
    blake3_derive("shadowsocks 2022 session subkey", &material, key_len)
}

/// PSK list parsing/validation shared by TCP and UDP
/// (shadowaead_2022 NewWithPassword/New): returns
/// (key_len, psk_list, psk_hash for identity headers).
#[allow(clippy::type_complexity)]
pub fn ss2022_psk_list(
    method: &str,
    password: &str,
) -> Result<(usize, Vec<Vec<u8>>, Vec<[u8; 16]>), CoreError> {
    if password.is_empty() {
        return Err(msg("shadowsocks 2022: missing psk"));
    }
    let key_len = if method == "2022-blake3-aes-128-gcm" {
        16
    } else {
        32
    };
    let mut psk_list: Vec<Vec<u8>> = Vec::new();
    for part in password.split(':') {
        psk_list.push(base64_decode_std(part)?);
    }
    if method == "2022-blake3-chacha20-poly1305" && psk_list.len() > 1 {
        return Err(msg(
            "shadowsocks 2022: chacha20-poly1305 does not support multiple psks",
        ));
    }
    for psk in psk_list.iter_mut() {
        if psk.len() < key_len {
            return Err(msg("shadowsocks 2022: bad key (psk too short)"));
        } else if psk.len() > key_len {
            use sha2::Digest;
            *psk = sha2::Sha256::digest(&*psk)[..key_len].to_vec();
        }
    }
    let psk_hash: Vec<[u8; 16]> = psk_list[1..]
        .iter()
        .map(|psk| blake3::hash(psk).as_bytes()[..16].try_into().unwrap())
        .collect();
    Ok((key_len, psk_list, psk_hash))
}

fn ss_chunk_encrypt(cipher: &Cipher, counter: &mut u64, data: &[u8]) -> Vec<u8> {
    let mut out = cipher.encrypt(&nonce(*counter, 12), &(data.len() as u16).to_be_bytes());
    *counter += 1;
    out.extend_from_slice(&cipher.encrypt(&nonce(*counter, 12), data));
    *counter += 1;
    out
}

async fn ss_chunk_decrypt(
    rd: &mut tokio::io::ReadHalf<BoxStream>,
    cipher: &Cipher,
    counter: &mut u64,
) -> Result<Vec<u8>, CoreError> {
    let mut len_ct = [0u8; 18];
    rd.read_exact(&mut len_ct).await?;
    let len_pt = cipher.decrypt(&nonce(*counter, 12), &len_ct)?;
    *counter += 1;
    let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
    // SIP022 chunk length is a u16 with no 0x3FFF cap
    // (that cap is classic shadowaead only; official
    // SS2022 writers emit 16384-byte chunks, proven by
    // interop). Allocation is therefore bounded by
    // 65535+16 by construction; no extra check needed.
    let mut body_ct = vec![0u8; len + 16];
    rd.read_exact(&mut body_ct).await?;
    let body = cipher.decrypt(&nonce(*counter, 12), &body_ct)?;
    *counter += 1;
    Ok(body)
}

async fn shadowsocks2022_dial(
    mut stream: BoxStream,
    method: &str,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let (key_len, psk_list, psk_hash) = ss2022_psk_list(method, password)?;
    let salt = random_bytes(key_len);
    let last_psk = psk_list.last().unwrap().clone();
    let session_key = move |salt: &[u8]| {
        let mut material = last_psk.clone();
        material.extend_from_slice(salt);
        blake3_derive("shadowsocks 2022 session subkey", &material, key_len)
    };
    let enc = ss2022_cipher(method, &session_key(&salt));

    // writeRequest: salt + identity headers + fixed chunk + variable chunk.
    let mut request = salt.clone();
    if psk_list.len() > 1 {
        for (i, psk) in psk_list.iter().enumerate() {
            let mut material = vec![0u8; key_len * 2];
            material[..key_len].copy_from_slice(psk);
            material[key_len..].copy_from_slice(&salt);
            let identity_subkey =
                blake3_derive("shadowsocks 2022 identity subkey", &material, key_len);
            let mut header = psk_hash[i];
            aes_block_encrypt(&identity_subkey, &mut header);
            request.extend_from_slice(&header);
            if i == psk_list.len() - 2 {
                break;
            }
        }
    }
    let now = runtime::unix_now_secs();
    // Padding: payload empty at dial, official picks 1..=900.
    let padding_len = 1 + (u16::from_be_bytes(random_bytes(2).try_into().unwrap()) % 900) as usize;
    let addr = socksaddr(&target.host, target.port);
    let variable_len = addr.len() + 2 + padding_len;
    let mut fixed = vec![0u8]; // HeaderTypeClient
    fixed.extend_from_slice(&now.to_be_bytes());
    fixed.extend_from_slice(&(variable_len as u16).to_be_bytes());
    let mut variable = addr;
    variable.extend_from_slice(&(padding_len as u16).to_be_bytes());
    variable.resize(variable.len() + padding_len, 0);
    // SIP022: fixed/variable headers are single AEAD messages
    // (nonce 0/1), app-data chunks follow from nonce 2.
    request.extend_from_slice(&enc.encrypt(&nonce(0, 12), &fixed));
    request.extend_from_slice(&enc.encrypt(&nonce(1, 12), &variable));
    let mut counter = 2u64;
    stream.write_all(&request).await?;

    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 0x3FFF];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = ss_chunk_encrypt(&enc, &mut counter, &buf[..n]);
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    let method_owned = method.to_string();
    runtime::spawn_scoped(async move {
        // readResponse validation.
        let mut resp_salt = vec![0u8; key_len];
        if rd.read_exact(&mut resp_salt).await.is_err() {
            return;
        }
        let dec = ss2022_cipher(&method_owned, &session_key(&resp_salt));
        let mut fixed_ct = vec![0u8; 1 + 8 + key_len + 2 + 16];
        if rd.read_exact(&mut fixed_ct).await.is_err() {
            return;
        }
        let Ok(fixed) = dec.decrypt(&nonce(0, 12), &fixed_ct) else {
            return;
        };
        if fixed.len() != 1 + 8 + key_len + 2 || fixed[0] != 1 {
            return; // bad header type
        }
        let epoch = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
        let now = runtime::unix_now_secs();
        if now.abs_diff(epoch) > 30 {
            return; // bad timestamp
        }
        if fixed[9..9 + key_len] != salt[..] {
            return; // bad request salt
        }
        let var_len =
            u16::from_be_bytes(fixed[9 + key_len..11 + key_len].try_into().unwrap()) as usize;
        let mut variable_ct = vec![0u8; var_len + 16];
        if rd.read_exact(&mut variable_ct).await.is_err() {
            return;
        }
        let Ok(variable) = dec.decrypt(&nonce(1, 12), &variable_ct) else {
            return;
        };
        if variable.len() != var_len {
            return;
        }
        // Response variable header carries initial payload.
        if !variable.is_empty() && app_wr.write_all(&variable).await.is_err() {
            return;
        }
        let mut rcounter = 2u64;
        while let Ok(body) = ss_chunk_decrypt(&mut rd, &dec, &mut rcounter).await {
            if app_wr.write_all(&body).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}

// ---- Shadowsocks classic UDP (shadowaead clientPacketConn) ----

pub fn ss_udp_supported(method: &str) -> bool {
    ss_key_len(method).is_some() || ss_stream_params(method).is_some()
}

/// Per-packet salt + AEAD(socksaddr || payload) with zero nonce.
pub fn ss_udp_encode(
    method: &str,
    password: &str,
    dst: &common::UdpAddr,
    payload: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if let Some((key_len, iv_len)) = ss_stream_params(method) {
        let master = evp_bytes_to_key(password, key_len);
        let iv = random_bytes(iv_len);
        let mut cipher = StreamCipher::new(method, &master, &iv, true);
        let mut plain = socksaddr(&dst.host, dst.port);
        plain.extend_from_slice(payload);
        cipher.apply(&mut plain);
        let mut out = iv;
        out.extend_from_slice(&plain);
        return Ok(out);
    }
    let key_len = ss_key_len(method)
        .ok_or_else(|| msg(format!("shadowsocks method {method} unimplemented")))?;
    let master = evp_bytes_to_key(password, key_len);
    let salt = random_bytes(key_len);
    let cipher = ss_cipher(method, &ss_subkey(&master, &salt, key_len));
    let mut plain = socksaddr(&dst.host, dst.port);
    plain.extend_from_slice(payload);
    let mut out = salt;
    out.extend_from_slice(&cipher.encrypt(&nonce(0, cipher.nonce_len()), &plain));
    Ok(out)
}

pub fn ss_udp_decode(
    method: &str,
    password: &str,
    packet: &[u8],
) -> Result<(common::UdpAddr, Vec<u8>), CoreError> {
    if let Some((key_len, iv_len)) = ss_stream_params(method) {
        if packet.len() < iv_len {
            return Err(msg("shadowsocks udp: packet too short"));
        }
        let master = evp_bytes_to_key(password, key_len);
        let mut cipher = StreamCipher::new(method, &master, &packet[..iv_len], false);
        let mut plain = packet[iv_len..].to_vec();
        cipher.apply(&mut plain);
        let (dst, used) = common::parse_socksaddr(&plain)?;
        return Ok((dst, plain[used..].to_vec()));
    }
    let key_len = ss_key_len(method)
        .ok_or_else(|| msg(format!("shadowsocks method {method} unimplemented")))?;
    if packet.len() < key_len {
        return Err(msg("shadowsocks udp: packet too short"));
    }
    let master = evp_bytes_to_key(password, key_len);
    let cipher = ss_cipher(method, &ss_subkey(&master, &packet[..key_len], key_len));
    let plain = cipher.decrypt(&nonce(0, cipher.nonce_len()), &packet[key_len..])?;
    let (dst, used) = common::parse_socksaddr(&plain)?;
    Ok((dst, plain[used..].to_vec()))
}

/// VLESS packet request (sing-vmess vless/protocol.go
/// WritePacketRequest): version, uuid, zero addons (flow addons
/// are commented out upstream for packet requests), CommandUDP,
/// vmess addrport. Payload length-prefixing is the caller's job.
pub async fn vless_packet_request(
    stream: &mut BoxStream,
    uuid: &str,
    host: &str,
    port: u16,
) -> Result<(), CoreError> {
    let mut header = vec![0u8];
    header.extend_from_slice(&parse_uuid_pub(uuid));
    header.push(0); // addons length
    header.push(0x02); // CommandUDP
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&vmess_addr_pub(host)?);
    stream.write_all(&header).await?;
    Ok(())
}

// ---- Shadowsocks server (sing-shadowsocks shadowaead /
// shadowaead_2022 server side, reversed from the client above) ----

/// Accept one shadowsocks TCP connection: try each password
/// (users), decrypt the first chunk, parse the socksaddr header.
/// Returns the plaintext stream (leftover included), target and
/// matched password index. Wrong password = decrypt failure for
/// every candidate, connection dropped (official behavior).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn shadowsocks_accept(
    stream: BoxStream,
    method: &str,
    passwords: &[String],
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, addr, used) = shadowsocks_accept_inner(stream, method, passwords).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), addr, used))
}

async fn shadowsocks_accept_inner(
    mut stream: BoxStream,
    method: &str,
    passwords: &[String],
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    if method == "none" {
        let mut buf = vec![0u8; 512];
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(msg("shadowsocks: empty connection"));
        }
        buf.truncate(n);
        let (dst, used) = common::parse_socksaddr(&buf)?;
        let leftover = buf[used..].to_vec();
        return Ok((prepend(leftover, stream), dst, 0));
    }
    if method.starts_with("2022-blake3-") {
        return shadowsocks2022_accept(stream, method, passwords).await;
    }
    let Some(key_len) = ss_key_len(method) else {
        return Err(msg(format!("shadowsocks method {method} unimplemented")));
    };
    let mut salt = vec![0u8; key_len];
    stream.read_exact(&mut salt).await?;
    // First chunk: len_ct(18) + body_ct. Read len with each key.
    let mut len_ct = [0u8; 18];
    stream.read_exact(&mut len_ct).await?;
    let mut matched: Option<(usize, Cipher, usize)> = None;
    for (index, password) in passwords.iter().enumerate() {
        let master = evp_bytes_to_key(password, key_len);
        let dec = ss_cipher(method, &ss_subkey(&master, &salt, key_len));
        if let Ok(len_pt) = dec.decrypt(&nonce(0, dec.nonce_len()), &len_ct) {
            let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            if len <= 0x3FFF {
                matched = Some((index, dec, len));
                break;
            }
        }
    }
    let (index, dec, first_len) =
        matched.ok_or_else(|| msg("shadowsocks: AEAD decrypt failed (bad password)"))?;
    let mut body_ct = vec![0u8; first_len + 16];
    stream.read_exact(&mut body_ct).await?;
    let first = dec.decrypt(&nonce(1, dec.nonce_len()), &body_ct)?;
    let (dst, used) = common::parse_socksaddr(&first)?;
    let leftover = first[used..].to_vec();

    // Response direction: own salt + chunk writer.
    let master = evp_bytes_to_key(&passwords[index], key_len);
    let resp_salt = random_bytes(key_len);
    let enc = ss_cipher(method, &ss_subkey(&master, &resp_salt, key_len));
    stream.write_all(&resp_salt).await?;

    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        if !leftover.is_empty() && app_wr.write_all(&leftover).await.is_err() {
            return;
        }
        let mut counter = 2u64;
        loop {
            let mut len_ct = [0u8; 18];
            if rd.read_exact(&mut len_ct).await.is_err() {
                break;
            }
            let Ok(len_pt) = dec.decrypt(&nonce(counter, dec.nonce_len()), &len_ct) else {
                break;
            };
            counter += 1;
            let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            if len > 0x3FFF {
                break;
            }
            let mut body_ct = vec![0u8; len + 16];
            if rd.read_exact(&mut body_ct).await.is_err() {
                break;
            }
            let Ok(body) = dec.decrypt(&nonce(counter, dec.nonce_len()), &body_ct) else {
                break;
            };
            counter += 1;
            if app_wr.write_all(&body).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        let mut counter = 0u64;
        let mut buf = [0u8; 0x3FFF];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    for chunk in buf[..n].chunks(0x3FFF) {
                        let len_ct = enc.encrypt(
                            &nonce(counter, enc.nonce_len()),
                            &(chunk.len() as u16).to_be_bytes(),
                        );
                        counter += 1;
                        let body_ct = enc.encrypt(&nonce(counter, enc.nonce_len()), chunk);
                        counter += 1;
                        if wr.write_all(&len_ct).await.is_err()
                            || wr.write_all(&body_ct).await.is_err()
                        {
                            return;
                        }
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    Ok((Box::pin(app), dst, index))
}

fn prepend(prefix: Vec<u8>, inner: BoxStream) -> BoxStream {
    crate::inbound::server::prefixed(prefix, inner)
}

async fn shadowsocks2022_accept(
    stream: BoxStream,
    method: &str,
    passwords: &[String],
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    shadowsocks2022_accept_timeout(
        stream,
        method,
        passwords,
        std::time::Duration::from_secs(10),
    )
    .await
}

async fn shadowsocks2022_accept_timeout(
    mut stream: BoxStream,
    method: &str,
    passwords: &[String],
    handshake_timeout: std::time::Duration,
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    // Server PSK is the first (identity) key; user PSKs follow in
    // the client list. With a single configured password the
    // client must present exactly it. Multi-user: each configured
    // password is tried as the session PSK (identity headers for
    // intermediate keys are consumed when present).
    let key_len = if method == "2022-blake3-aes-128-gcm" {
        16
    } else {
        32
    };
    // One deadline for the whole handshake (salt, fixed
    // header, variable header): a peer that authenticates
    // the fixed header then stalls the variable header must
    // not hold the accept task forever.
    let deadline = tokio::time::Instant::now() + handshake_timeout;
    let mut salt = vec![0u8; key_len];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut salt))
        .await
        .map_err(|_| msg("shadowsocks 2022: handshake timeout"))??;
    // Peek identity headers + fixed chunk: we must decide how
    // many identity headers precede the fixed chunk. Try 0..=8
    // headers against each password by buffering.
    let mut buffered: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    // Incremental: the client may send only the header and wait
    // for the response, so parse as soon as enough bytes arrive
    // instead of buffering a fixed amount.
    let mut found: Option<(usize, Cipher, usize, Vec<u8>)> = None;
    while found.is_none() {
        'outer: for (index, password) in passwords.iter().enumerate() {
            let Ok((_, psk_list, _)) = ss2022_psk_list(method, password) else {
                continue;
            };
            let last_psk = psk_list.last().unwrap().clone();
            let session_key = ss2022_session_key(&last_psk, &salt, key_len);
            let dec = ss2022_cipher(method, &session_key);
            for identity_count in 0..=8usize {
                let offset = identity_count * 16;
                // SIP022 fixed header: single AEAD of 11 bytes.
                if buffered.len() < offset + 11 + 16 {
                    continue;
                }
                let Ok(fixed) = dec.decrypt(&nonce(0, 12), &buffered[offset..offset + 11 + 16])
                else {
                    continue;
                };
                if fixed.len() != 11 || fixed[0] != 0 {
                    continue;
                }
                let epoch = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
                let now = runtime::unix_now_secs();
                if now.abs_diff(epoch) > 30 {
                    continue;
                }
                let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
                found = Some((index, dec, offset + 11 + 16, {
                    let mut v = Vec::new();
                    v.extend_from_slice(&(var_len as u16).to_be_bytes());
                    v
                }));
                break 'outer;
            }
        }
        if found.is_some() {
            break;
        }
        if buffered.len() > 16 * 8 + 27 + 4096 {
            break;
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buffered.extend_from_slice(&chunk[..n]),
        }
    }
    let (index, dec, mut consumed, var_len_bytes) =
        found.ok_or_else(|| msg("shadowsocks 2022: bad request header (bad password)"))?;
    let var_len = u16::from_be_bytes([var_len_bytes[0], var_len_bytes[1]]) as usize;
    // Variable header: single AEAD (nonce 1).
    let need = consumed + var_len + 16;
    while buffered.len() < need {
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| msg("shadowsocks 2022: handshake timeout"))??;
        if n == 0 {
            return Err(msg("shadowsocks 2022: truncated variable header"));
        }
        buffered.extend_from_slice(&chunk[..n]);
    }
    let variable = dec.decrypt(&nonce(1, 12), &buffered[consumed..consumed + var_len + 16])?;
    consumed += var_len + 16;
    let (dst, used) = common::parse_socksaddr(&variable)?;
    // variable: socksaddr + padding_len u16 + padding.
    if variable.len() < used + 2 {
        return Err(msg("shadowsocks 2022: short variable header"));
    }
    let padding_len = u16::from_be_bytes([variable[used], variable[used + 1]]) as usize;
    if used + 2 + padding_len > variable.len() {
        return Err(msg("shadowsocks 2022: bad padding length"));
    }
    let initial_payload = variable[used + 2 + padding_len..].to_vec();
    let leftover_cipher = buffered[consumed..].to_vec();

    // Response: salt + fixed(type1, ts, request salt, varlen=0)
    // + variable(empty) chunks, then app data.
    let (_, psk_list, _) = ss2022_psk_list(method, &passwords[index])?;
    let last_psk = psk_list.last().unwrap().clone();
    let resp_salt = random_bytes(key_len);
    let enc = ss2022_cipher(method, &ss2022_session_key(&last_psk, &resp_salt, key_len));
    let now = runtime::unix_now_secs();
    let mut fixed = vec![1u8];
    fixed.extend_from_slice(&now.to_be_bytes());
    fixed.extend_from_slice(&salt);
    fixed.extend_from_slice(&0u16.to_be_bytes());
    let mut response = resp_salt.clone();
    response.extend_from_slice(&enc.encrypt(&nonce(0, 12), &fixed));
    response.extend_from_slice(&enc.encrypt(&nonce(1, 12), &[]));
    let mut counter = 2u64;
    stream.write_all(&response).await?;

    let stream = prepend(leftover_cipher, stream);
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        if !initial_payload.is_empty() && app_wr.write_all(&initial_payload).await.is_err() {
            return;
        }
        let mut rcounter = 2u64;
        loop {
            let Ok(body) = ss_chunk_decrypt(&mut rd, &dec, &mut rcounter).await else {
                break;
            };
            if app_wr.write_all(&body).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 0x3FFF];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = ss_chunk_encrypt(&enc, &mut counter, &buf[..n]);
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    Ok((Box::pin(app), dst, index))
}

#[cfg(test)]
mod ss_stream_tests {
    use super::*;

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn aes_ctr_known_vector() {
        // NIST SP 800-38A F.5.1 CTR-AES128.
        let key: Vec<u8> = (0..16)
            .map(|i| {
                [
                    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09,
                    0xcf, 0x4f, 0x3c,
                ][i]
            })
            .collect();
        let iv = [
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
            0xfe, 0xff,
        ];
        let mut cipher = StreamCipher::new("aes-128-ctr", &key, &iv, true);
        let mut data = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        cipher.apply(&mut data);
        assert_eq!(hex(&data), "874d6191b620e3261bef6864990db6ce");
    }

    #[test]
    fn aes_cfb_known_vector() {
        // NIST SP 800-38A F.3.13 CFB128-AES128.
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut cipher = StreamCipher::new("aes-128-cfb", &key, &iv, true);
        let mut data = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51,
        ];
        cipher.apply(&mut data);
        assert_eq!(
            hex(&data),
            "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"
        );
    }

    #[test]
    fn chacha20_known_vector() {
        // RFC 8439 A.1 vector #1 keystream (counter 0).
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let block = chacha_block(&key, &nonce, 0);
        assert_eq!(hex(&block[..16]), "76b8e0ada0f13d90405d6ae55386bd28");
    }

    #[test]
    fn rc4_known_vector() {
        // RFC 6229: key 010203040506, first keystream bytes.
        // Via rc4-md5 construction is keyed differently, so test
        // the raw state machine by seeding through apply on a
        // manually built cipher.
        let key = [1u8, 2, 3, 4, 5, 6];
        let mut state = [0u8; 256];
        for (i, b) in state.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut j = 0usize;
        for i in 0..256 {
            j = (j + state[i] as usize + key[i % key.len()] as usize) % 256;
            state.swap(i, j);
        }
        let mut cipher = StreamCipher::Rc4 { state, i: 0, j: 0 };
        let mut data = [0u8; 16];
        cipher.apply(&mut data);
        assert_eq!(hex(&data), "86b962087a5f11c57fc0174c5c84d88a");
    }

    #[test]
    fn stream_udp_roundtrip_all_methods() {
        for method in [
            "aes-128-ctr",
            "aes-192-cfb",
            "aes-256-ctr",
            "rc4-md5",
            "chacha20-ietf",
            "xchacha20",
        ] {
            let dst = common::UdpAddr {
                host: "127.0.0.1".into(),
                port: 53,
            };
            let packet = ss_udp_encode(method, "pw", &dst, b"hello").unwrap();
            let (got_dst, payload) = ss_udp_decode(method, "pw", &packet).unwrap();
            assert_eq!(got_dst.port, 53, "{method}");
            assert_eq!(payload, b"hello", "{method}");
        }
    }
    fn http_params(del_host: bool) -> HttpClientParams {
        HttpClientParams {
            username: String::new(),
            password: String::new(),
            path: String::new(),
            headers: Vec::new(),
            version: 0,
            disable_version_fallback: false,
            udp_fast_open: false,
            del_host,
            connection_rotation_interval: None,
            authority: "proxy.example:8080".into(),
            tls_enabled: true,
            quic: Default::default(),
        }
    }

    #[test]
    fn del_host_resolves_to_http1() {
        assert_eq!(http_params(true).resolved_version(), 1);
        assert_eq!(http_params(false).resolved_version(), 2);
    }

    #[tokio::test]
    async fn del_host_omits_host_header_on_wire() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let server = runtime::spawn_scoped(async move {
            let mut buf = vec![0u8; 4096];
            let n = server_side.read(&mut buf).await.unwrap();
            server_side
                .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let params = HttpParams {
            username: "",
            password: "",
            path: "",
            headers: &[("Host".to_string(), "camouflage.example".to_string())],
            del_host: true,
        };
        let target = Target {
            host: "example.com".into(),
            port: 443,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        };
        let _stream = http_connect_dial(Box::pin(client_side), &params, &target)
            .await
            .unwrap();
        let request = server.await.unwrap();
        assert!(
            request.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(!request.to_ascii_lowercase().contains("host:"), "{request}");
    }

    #[tokio::test]
    async fn connect_skips_1xx_and_accepts_bare_lf() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 4096];
            let _ = server_side.read(&mut buf).await;
            // 103 head, then a bare-LF 200 head with tunnel bytes.
            server_side
                .write_all(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\n\nhello")
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let params = HttpParams {
            username: "",
            password: "",
            path: "",
            headers: &[],
            del_host: false,
        };
        let target = Target {
            host: "example.com".into(),
            port: 443,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        };
        let mut stream = http_connect_dial(Box::pin(client_side), &params, &target)
            .await
            .unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }

    // OUT-14 udp_fast_open (transport/http tunnel_client.go
    // http1EarlyConn): listen_packet returns before the 101,
    // the first capsule is on the wire before the response.
    #[tokio::test]
    async fn http1_udp_fast_open_sends_before_response() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let client_side = std::sync::Mutex::new(Some(client_side));
        let mut params = http_params(false);
        params.version = 1;
        params.udp_fast_open = true;
        params.tls_enabled = false;
        let client = HttpClient::new(params);
        let dst = common::UdpAddr {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.listen_packet(
                &dst,
                |_alpn| {
                    let stream = client_side.lock().unwrap().take().unwrap();
                    async move { Ok(Box::pin(stream) as BoxStream) }
                },
                |_req, _extended, _fast| async {
                    Err(crate::outbound::quic::Http3OpenError::Unavailable(msg(
                        "no h3 in test",
                    )))
                },
            ),
        )
        .await
        .expect("fast open must not wait for the response")
        .unwrap();
        // Boundary: bound destination mismatch still errors at once.
        let wrong = common::UdpAddr {
            host: "1.1.1.1".into(),
            port: 53,
        };
        assert!(conn.send_to(b"x", &wrong).await.is_err());
        conn.send_to(b"ping", &dst).await.unwrap();
        // Server reads request head + capsule before replying.
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        while !received
            .windows(capsule_encode(b"ping").len())
            .any(|w| w == capsule_encode(b"ping").as_slice())
        {
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                server_side.read(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(n > 0);
            received.extend_from_slice(&buf[..n]);
        }
        let head = String::from_utf8_lossy(&received).into_owned();
        assert!(head.contains("Upgrade: connect-udp"), "{head}");
        server_side
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: connect-udp\r\nConnection: Upgrade\r\n\r\n")
            .await
            .unwrap();
        server_side
            .write_all(&capsule_encode(b"pong"))
            .await
            .unwrap();
        let (src, payload) =
            tokio::time::timeout(std::time::Duration::from_secs(2), conn.recv_from())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(src.port, 53);
        assert_eq!(payload, b"pong");
    }

    // OUT-14 error path: a rejected upgrade surfaces on the
    // first read (not at listen_packet), and later writes fail.
    #[tokio::test]
    async fn http1_udp_fast_open_rejection_surfaces_on_read() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let client_side = std::sync::Mutex::new(Some(client_side));
        let mut params = http_params(false);
        params.version = 1;
        params.udp_fast_open = true;
        params.tls_enabled = false;
        let client = HttpClient::new(params);
        let dst = common::UdpAddr {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let conn = client
            .listen_packet(
                &dst,
                |_alpn| {
                    let stream = client_side.lock().unwrap().take().unwrap();
                    async move { Ok(Box::pin(stream) as BoxStream) }
                },
                |_req, _extended, _fast| async {
                    Err(crate::outbound::quic::Http3OpenError::Unavailable(msg(
                        "no h3 in test",
                    )))
                },
            )
            .await
            .unwrap();
        conn.send_to(b"ping", &dst).await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = server_side.read(&mut buf).await.unwrap();
        server_side
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap();
        let err = tokio::time::timeout(std::time::Duration::from_secs(2), conn.recv_from())
            .await
            .unwrap()
            .unwrap_err();
        assert!(err.to_string().contains("authentication required"), "{err}");
        assert!(conn.send_to(b"ping", &dst).await.is_err());
    }

    // OUT-14 h2: capsule DATA reaches the server before it
    // sends the extended-CONNECT response headers.
    #[tokio::test]
    async fn http2_udp_fast_open_sends_before_response() {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let client_side = std::sync::Mutex::new(Some(client_side));
        let server = runtime::spawn_scoped(async move {
            let mut builder = h2::server::Builder::new();
            builder.enable_connect_protocol();
            let mut connection = builder.handshake(server_side).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            // Drive the connection in the background so DATA
            // frames are delivered to the request body.
            runtime::spawn_scoped(async move {
                while let Some(accepted) = connection.accept().await {
                    drop(accepted);
                }
            });
            assert_eq!(
                request
                    .extensions()
                    .get::<h2::ext::Protocol>()
                    .map(|p| p.as_str()),
                Some("connect-udp")
            );
            let mut body = request.into_body();
            // Read the capsule before responding.
            let mut received = Vec::new();
            while received.len() < capsule_encode(b"ping").len() {
                let data = tokio::time::timeout(std::time::Duration::from_secs(2), body.data())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                let len = data.len();
                received.extend_from_slice(&data);
                body.flow_control().release_capacity(len).unwrap();
            }
            assert_eq!(received, capsule_encode(b"ping"));
            let response = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(bytes::Bytes::from(capsule_encode(b"pong")), false)
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        });
        let mut params = http_params(false);
        params.version = 2;
        params.udp_fast_open = true;
        params.tls_enabled = true;
        let client = HttpClient::new(params);
        let dst = common::UdpAddr {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.listen_packet(
                &dst,
                |_alpn| {
                    let stream = client_side.lock().unwrap().take().unwrap();
                    async move { Ok(Box::pin(stream) as BoxStream) }
                },
                |_req, _extended, _fast| async {
                    Err(crate::outbound::quic::Http3OpenError::Unavailable(msg(
                        "no h3 in test",
                    )))
                },
            ),
        )
        .await
        .expect("fast open must not wait for the response")
        .unwrap();
        conn.send_to(b"ping", &dst).await.unwrap();
        let (_src, payload) =
            tokio::time::timeout(std::time::Duration::from_secs(2), conn.recv_from())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(payload, b"pong");
        server.abort();
    }

    #[test]
    fn vmess_addr_domain_length_checked() {
        assert!(vmess_addr_pub(&"a".repeat(255)).is_ok());
        assert!(vmess_addr_pub(&"a".repeat(256)).is_err());
        assert_eq!(vmess_addr_pub("127.0.0.1").unwrap()[0], 1);
    }

    #[tokio::test]
    async fn vless_addons_length_checked() {
        let (client, _server) = tokio::io::duplex(1024);
        let target = Target {
            host: "example.com".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        let flow = "x".repeat(254);
        let err = match vless_dial_inner(Box::pin(client), "uuid", Some(&flow), &target).await {
            Ok(_) => panic!("oversized addons must error"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("addons too long"), "{err}");
    }

    #[tokio::test]
    async fn ss2022_chunk_16384_accepted() {
        // Official SS2022 writers emit 16384-byte chunks
        // (classic AEAD's 0x3FFF cap does not apply to
        // SIP022; interop echo closed at 16384 when a
        // 0x3FFF cap was tried). Length is u16-bounded.
        let cipher = ss2022_cipher("2022-blake3-aes-128-gcm", &[0u8; 16]);
        let payload = vec![0xABu8; 16384];
        let frame = ss_chunk_encrypt(&cipher, &mut 0, &payload);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client.write_all(&frame).await.unwrap();
        let (mut rd, _wr) = tokio::io::split(Box::pin(server) as BoxStream);
        let mut counter = 0u64;
        let body = ss_chunk_decrypt(&mut rd, &cipher, &mut counter)
            .await
            .unwrap();
        assert_eq!(body, payload);
        assert_eq!(counter, 2);
    }

    #[tokio::test]
    async fn ss2022_variable_header_stall_hits_handshake_deadline() {
        // Valid salt + fixed header, then silence: the
        // variable-header read shares the handshake
        // deadline instead of waiting forever.
        let password = "AAAAAAAAAAAAAAAAAAAAAA==".to_string(); // 16 zero bytes
        let salt = [7u8; 16];
        let key = ss2022_session_key(&[0u8; 16], &salt, 16);
        let enc = ss2022_cipher("2022-blake3-aes-128-gcm", &key);
        let mut fixed = vec![0u8];
        fixed.extend_from_slice(&runtime::unix_now_secs().to_be_bytes());
        fixed.extend_from_slice(&64u16.to_be_bytes()); // variable len
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(&salt).await.unwrap();
        client
            .write_all(&enc.encrypt(&nonce(0, 12), &fixed))
            .await
            .unwrap();
        let err = match shadowsocks2022_accept_timeout(
            Box::pin(server),
            "2022-blake3-aes-128-gcm",
            &[password],
            std::time::Duration::from_millis(200),
        )
        .await
        {
            Ok(_) => panic!("stalled variable header must time out"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("handshake timeout"), "{err}");
        drop(client);
    }
}
