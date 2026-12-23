//! Split from `batch3.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::{decode, decode_object, encode, err, int_value, Object, UiError, UiResult, Value};
#[allow(unused_imports)]
use std::io::{Read, Write};
#[allow(unused_imports)]
use std::net::{IpAddr, ToSocketAddrs};
#[allow(unused_imports)]
use std::sync::atomic::{AtomicBool, Ordering};
#[allow(unused_imports)]
use std::sync::Arc;
#[allow(unused_imports)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------
// Shared HTTP/1.1 transport (ui_http.go / ui_profile.go / ui_warp.go)

/// One HTTP request for the injectable transport. Headers are
/// sent as given; `body` may be empty.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Transport failure classes Go distinguishes: cancellation /
/// deadline, timeout, other network failure. Messages must never
/// contain URLs, bodies or credentials.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NetError {
    Cancelled,
    Timeout,
    Failed,
}

/// Injectable HTTP transport: tests mock it, production uses
/// [`DirectHttpTransport`] (service stopped) or the routed
/// transport in `crate::ui_runtime` (service running).
pub trait HttpTransport: Send + Sync {
    fn round_trip(
        &self,
        request: &HttpRequest,
        cancelled: &AtomicBool,
    ) -> Result<HttpResponse, NetError>;
}

pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_query: String,
    pub userinfo: Option<String>,
}

pub(crate) fn parse_url(url: &str) -> Option<ParsedUrl> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority, path_query) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((user, host)) => (Some(user.to_string()), host),
        None => (None, authority),
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .map(|text| text.parse::<u16>().ok())
            .unwrap_or(Some(if scheme == "https" { 443 } else { 80 }))?;
        (host.to_string(), port)
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port_text)) if !port_text.is_empty() => {
                (host.to_string(), port_text.parse::<u16>().ok()?)
            }
            _ => (
                host_port.to_string(),
                if scheme == "https" { 443 } else { 80 },
            ),
        }
    };
    if host.is_empty() {
        return None;
    }
    let mut path_query = path_query.split('#').next().unwrap_or("/").to_string();
    if path_query.is_empty() {
        path_query = "/".to_string();
    } else if path_query.starts_with('?') {
        path_query = format!("/{path_query}");
    }
    Some(ParsedUrl {
        scheme,
        host,
        port,
        path_query,
        userinfo,
    })
}

pub(crate) fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(value) = u8::from_str_radix(
                std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or(""),
                16,
            ) {
                out.push(value);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn basic_auth_header(userinfo: &str) -> String {
    let decoded = percent_decode(userinfo);
    format!("Basic {}", common::base64_encode(decoded.as_bytes()))
}

/// Resolve a redirect Location against the current URL (RFC 3986
/// subset Go's http.Client applies).
pub(crate) fn resolve_redirect(current: &str, location: &str) -> Option<String> {
    if location.contains("://") {
        return Some(location.to_string());
    }
    let parsed = parse_url(current)?;
    let authority = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    if let Some(rest) = location.strip_prefix("//") {
        return Some(format!("{}://{rest}", parsed.scheme));
    }
    if location.starts_with('/') {
        return Some(format!("{}://{authority}{location}", parsed.scheme));
    }
    let base_path = parsed
        .path_query
        .split('?')
        .next()
        .unwrap_or("/")
        .rsplit_once('/')
        .map(|(dir, _)| format!("{dir}/"))
        .unwrap_or_else(|| "/".to_string());
    Some(format!(
        "{}://{authority}{base_path}{location}",
        parsed.scheme
    ))
}

/// Parse an HTTP/1.1 response head + body from a byte stream.
/// `limit` caps the returned body at limit+1 bytes so callers can
/// detect overflow without unbounded reads.
pub(crate) fn read_http_response<R: Read>(
    reader: &mut R,
    limit: usize,
) -> Result<HttpResponse, NetError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match reader.read(&mut chunk) {
            Ok(0) => return Err(NetError::Failed),
            Ok(read) => buf.extend_from_slice(&chunk[..read]),
            Err(error) => return Err(net_error_of(&error)),
        }
        if buf.len() > 256 * 1024 {
            return Err(NetError::Failed);
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|text| text.parse().ok())
        .ok_or(NetError::Failed)?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
    };
    let mut body: Vec<u8> = buf.split_off(head_end);
    let chunked = header("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    if chunked {
        loop {
            match decode_chunked(&body) {
                Chunked::Done(decoded) => {
                    body = decoded;
                    break;
                }
                Chunked::Incomplete => {
                    if body.len() > limit + 64 * 1024 {
                        // Enough to prove overflow; truncate.
                        body.truncate(limit + 1);
                        break;
                    }
                    match reader.read(&mut chunk) {
                        Ok(0) => return Err(NetError::Failed),
                        Ok(read) => body.extend_from_slice(&chunk[..read]),
                        Err(error) => return Err(net_error_of(&error)),
                    }
                }
                Chunked::Invalid => return Err(NetError::Failed),
            }
        }
    } else if let Some(length) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        while body.len() < length.min(limit + 1) {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => body.extend_from_slice(&chunk[..read]),
                Err(error) => return Err(net_error_of(&error)),
            }
        }
        body.truncate(length.min(body.len()));
    } else {
        // Connection-close body.
        while body.len() <= limit {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => body.extend_from_slice(&chunk[..read]),
                Err(error) => return Err(net_error_of(&error)),
            }
        }
    }
    if body.len() > limit + 1 {
        body.truncate(limit + 1);
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

pub(crate) enum Chunked {
    Done(Vec<u8>),
    Incomplete,
    Invalid,
}

pub(crate) fn decode_chunked(data: &[u8]) -> Chunked {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Chunked::Incomplete;
        };
        let size_text = String::from_utf8_lossy(&data[pos..pos + line_end]).into_owned();
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return Chunked::Invalid;
        };
        pos += line_end + 2;
        if size == 0 {
            return Chunked::Done(out);
        }
        if pos + size + 2 > data.len() {
            return Chunked::Incomplete;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
}

pub(crate) fn net_error_of(error: &std::io::Error) -> NetError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => NetError::Timeout,
        _ => NetError::Failed,
    }
}

pub(crate) fn request_bytes(request: &HttpRequest, parsed: &ParsedUrl) -> Vec<u8> {
    let host_header = if parsed.host.contains(':') {
        format!("[{}]", parsed.host)
    } else {
        parsed.host.clone()
    };
    let default_port = if parsed.scheme == "https" { 443 } else { 80 };
    let host_header = if parsed.port == default_port {
        host_header
    } else {
        format!("{host_header}:{}", parsed.port)
    };
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {host_header}\r\n",
        request.method, parsed.path_query
    );
    let mut has_auth = false;
    let mut has_length = false;
    for (name, value) in &request.headers {
        has_auth |= name.eq_ignore_ascii_case("authorization");
        has_length |= name.eq_ignore_ascii_case("content-length");
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has_auth {
        if let Some(userinfo) = &parsed.userinfo {
            out.push_str(&format!(
                "Authorization: {}\r\n",
                basic_auth_header(userinfo)
            ));
        }
    }
    if !request.body.is_empty() && !has_length {
        out.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&request.body);
    bytes
}

/// Direct (device-network) transport: the service-stopped variant
/// of Go `newUIDirectProbe` / `NewHTTPClient`. Socket protection
/// (Android VpnService.protect) is applied by the host callback
/// registry in `common` when a service installed it; the stopped
/// variant runs without a TUN, as Go admits it only then.
pub struct DirectHttpTransport {
    pub timeout: Duration,
    pub body_limit: usize,
}

impl Default for DirectHttpTransport {
    fn default() -> Self {
        DirectHttpTransport {
            timeout: Duration::from_secs(45),
            body_limit: usize::MAX / 2,
        }
    }
}

impl HttpTransport for DirectHttpTransport {
    fn round_trip(
        &self,
        request: &HttpRequest,
        cancelled: &AtomicBool,
    ) -> Result<HttpResponse, NetError> {
        if cancelled.load(Ordering::SeqCst) {
            return Err(NetError::Cancelled);
        }
        let parsed = parse_url(&request.url).ok_or(NetError::Failed)?;
        let addresses: Vec<_> = (parsed.host.as_str(), parsed.port)
            .to_socket_addrs()
            .map_err(|_| NetError::Failed)?
            .collect();
        let mut last_error = NetError::Failed;
        let mut stream = None;
        for address in addresses {
            match net::connect_tcp_std(address, self.timeout) {
                Ok(connected) => {
                    stream = Some(connected);
                    break;
                }
                Err(error) => last_error = net_error_of(&error),
            }
        }
        let mut stream = stream.ok_or(last_error)?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let bytes = request_bytes(request, &parsed);
        if parsed.scheme == "https" {
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| NetError::Failed)?
            .with_root_certificates(
                tls::cert_store::default_roots()
                    .map(|der| tls::cert_store::root_cert_store(&der))
                    .unwrap_or_else(|_| rustls::RootCertStore::empty()),
            )
            .with_no_client_auth();
            let server_name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
                .map_err(|_| NetError::Failed)?;
            let connection = rustls::ClientConnection::new(Arc::new(config), server_name)
                .map_err(|_| NetError::Failed)?;
            let mut tls = rustls::StreamOwned::new(connection, stream);
            tls.write_all(&bytes).map_err(|e| net_error_of(&e))?;
            if cancelled.load(Ordering::SeqCst) {
                return Err(NetError::Cancelled);
            }
            read_http_response(&mut tls, self.body_limit)
        } else {
            stream.write_all(&bytes).map_err(|e| net_error_of(&e))?;
            if cancelled.load(Ordering::SeqCst) {
                return Err(NetError::Cancelled);
            }
            read_http_response(&mut stream, self.body_limit)
        }
    }
}

// ---------------------------------------------------------------------
// ui_http.go / ui_profile.go UIHTTPTask.ProfileGet

/// Cancellable HTTP task handle (gomobile `UIHTTPTask`): create,
/// `profile_get` blocks, `close` cancels from another thread.
pub struct HttpTask {
    pub(crate) transport: Arc<dyn HttpTransport>,
    pub(crate) cancelled: Arc<AtomicBool>,
}

impl HttpTask {
    pub fn new_direct() -> Self {
        HttpTask {
            transport: Arc::new(DirectHttpTransport {
                timeout: Duration::from_secs(60),
                body_limit: usize::MAX / 2,
            }),
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        HttpTask {
            transport,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn close(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn cancelled_flag(&self) -> Arc<AtomicBool> {
        self.cancelled.clone()
    }

    /// `ProfileGet`: GET with the given User-Agent, follow
    /// redirects (loop = error), gzip decoded, non-200 is
    /// `HTTP <status>` without reading the body into the error.
    /// No size ceiling (Go reads have none).
    pub fn profile_get(&self, link: &str, user_agent: &str) -> Result<String, String> {
        self.get_text(link, user_agent, 0)
    }

    pub(crate) fn get_text(
        &self,
        link: &str,
        user_agent: &str,
        limit: usize,
    ) -> Result<String, String> {
        let parsed = parse_url(link)
            .ok_or_else(|| "invalid HTTP or HTTPS subscription address".to_string())?;
        let _ = parsed;
        let mut current = link.to_string();
        let mut visited: Vec<String> = Vec::new();
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err("context canceled".to_string());
            }
            let mut headers = vec![
                ("User-Agent".to_string(), user_agent.to_string()),
                ("Accept-Encoding".to_string(), "gzip".to_string()),
            ];
            if let Some(userinfo) = parse_url(&current).and_then(|parsed| parsed.userinfo) {
                headers.push(("Authorization".to_string(), basic_auth_header(&userinfo)));
            }
            let request = HttpRequest {
                method: "GET".to_string(),
                url: current.clone(),
                headers,
                body: Vec::new(),
            };
            let response = self
                .transport
                .round_trip(&request, &self.cancelled)
                .map_err(|error| match error {
                    NetError::Cancelled => "context canceled".to_string(),
                    NetError::Timeout => "context deadline exceeded".to_string(),
                    NetError::Failed => "HTTP request failed".to_string(),
                })?;
            if [301, 302, 303, 307, 308].contains(&response.status) {
                if let Some(location) = response.header("location") {
                    let next = resolve_redirect(&current, location)
                        .ok_or_else(|| "invalid HTTP redirect".to_string())?;
                    if visited.contains(&next) || next == current {
                        return Err("HTTP redirect loop".to_string());
                    }
                    visited.push(current.clone());
                    if visited.len() > 10 {
                        return Err("stopped after 10 redirects".to_string());
                    }
                    current = next;
                    continue;
                }
            }
            if response.status != 200 {
                return Err(
                    format!("HTTP {} {}", response.status, status_text(response.status))
                        .trim_end()
                        .to_string(),
                );
            }
            let gzipped = response
                .header("content-encoding")
                .is_some_and(|value| value.eq_ignore_ascii_case("gzip"));
            let mut body = response.body;
            if gzipped {
                let mut decoder = flate2::read::GzDecoder::new(&body[..]);
                let mut decoded = Vec::new();
                decoder
                    .read_to_end(&mut decoded)
                    .map_err(|_| "HTTP response body could not be decoded".to_string())?;
                body = decoded;
            }
            if limit > 0 && (body.len() > limit || std::str::from_utf8(&body).is_err()) {
                return Err(format!(
                    "module must be UTF-8 text no larger than {limit} bytes"
                ));
            }
            return Ok(String::from_utf8_lossy(&body).into_owned());
        }
    }
}

pub(crate) fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// (host, port, scheme, path_query) for runtime diagnostics.
pub fn parse_url_pub(url: &str) -> Option<(String, u16, String, String)> {
    parse_url(url).map(|parsed| (parsed.host, parsed.port, parsed.scheme, parsed.path_query))
}

/// Target URL for ui route-match/probe (ui_route_match.go /
/// ui_endpoint_probe.go accept ws/wss/dns/tls/tcp schemes too).
pub fn parse_target_url_pub(url: &str) -> Option<(String, u16, String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" | "ws" => 80,
        "https" | "wss" | "tls" => 443,
        "dns" => 53,
        "tcp" => 0,
        _ => return None,
    };
    let (authority, path_query) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let host_port = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .map(|text| text.parse::<u16>().ok())
            .unwrap_or(Some(default_port))?;
        (host.to_string(), port)
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port_text)) if !port_text.is_empty() => {
                (host.to_string(), port_text.parse::<u16>().ok()?)
            }
            _ => (host_port.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, scheme, path_query.to_string()))
}

pub fn parsed_url_for(url: &str) -> Option<ParsedUrl> {
    parse_url(url)
}

pub fn request_bytes_pub(request: &HttpRequest, parsed: &ParsedUrl) -> Vec<u8> {
    request_bytes(request, parsed)
}

pub fn read_http_response_pub<R: Read>(
    reader: &mut R,
    limit: usize,
) -> Result<HttpResponse, NetError> {
    read_http_response(reader, limit)
}
