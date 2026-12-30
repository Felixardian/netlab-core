//! Hysteria2 masquerade `proxy` form (IN-36).
//!
//! Reference (reF1nd, read-only): `protocol/hysteria2/inbound.go`
//! builds an `httputil.ReverseProxy` whose Rewrite calls
//! `SetURL(masqueradeURL)` and, unless `rewrite_host` is set,
//! restores `Out.Host = In.Host`; its ErrorHandler answers
//! `502 Bad Gateway` with no body. `option/hysteria2.go` defines
//! the proxy form as `{type:"proxy", url, rewrite_host}` and the
//! `http(s)://` URL-string shorthand (parsed in option).
//!
//! Semantics reproduced here, in our own implementation:
//! - target scheme/host replace the request's; the target path
//!   is joined with the request path (single joining slash) and
//!   the target/request queries are merged with `&`
//!   (Go `ProxyRequest.SetURL` behavior);
//! - `rewrite_host=false` (default) keeps the inbound
//!   `:authority` as the upstream `Host`; `true` uses the
//!   masquerade URL authority;
//! - method, end-to-end headers and body are forwarded;
//!   hop-by-hop headers (including headers named by
//!   `Connection`) are dropped. ReverseProxy.Rewrite strips
//!   Forwarded and X-Forwarded-{For,Host,Proto} before SetURL.
//!   Only the explicit trusted-proxy extension rebuilds XFF.
//! - upstream status, end-to-end headers and body are returned
//!   verbatim (redirects are not followed);
//! - any upstream failure (bad URL at request time, DNS, dial,
//!   TLS, malformed response) answers `502` with an empty body.
//!
//! Deviations (explicit): the upstream connection is HTTP/1.1
//! only (Go's default transport may negotiate h2 over TLS; we
//! offer `http/1.1` ALPN), one fresh connection per request
//! (`Connection: close`, no pooling), and request/response
//! bodies are buffered with a 64 MiB cap instead of streamed
//! (over-cap answers 502). WebSocket/101 upgrades and response
//! trailers are not relayed (101 answers 502). The upstream is
//! dialed directly with the system resolver, matching Go's
//! default transport (no sing-box detour/router involvement).

use common::{msg, BoxStream, CoreError};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Buffered body cap (request and response). Go streams
/// unbounded; see the module deviation note.
pub const MAX_BODY: usize = 64 * 1024 * 1024;
const MAX_HEAD: usize = 1024 * 1024;
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct ProxyRequest {
    pub method: String,
    /// h3 `:path`, origin form including query.
    pub path: String,
    /// h3 `:authority` (or `host` header), if present.
    pub authority: Option<String>,
    /// Regular (non-pseudo) request headers.
    pub headers: Vec<(String, String)>,
    /// F-TR1 rebuilt XFF value; None strips the header.
    pub forwarded_for: Option<String>,
    pub body: Vec<u8>,
}

pub struct ProxyResponse {
    pub status: u16,
    /// End-to-end response headers, excluding content-length /
    /// transfer-encoding (framing is re-derived by the caller).
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Upstream declared content-length, kept so HEAD/304
    /// responses (no body on the wire) can echo it.
    pub declared_content_length: Option<u64>,
}

impl ProxyResponse {
    fn bad_gateway() -> Self {
        Self {
            status: 502,
            headers: Vec::new(),
            body: Vec::new(),
            declared_content_length: None,
        }
    }
}

/// Startup validation mirroring the reference construction:
/// `url.Parse(masquerade.url)` errors abort inbound creation,
/// but a parseable URL with an unsupported scheme (or an empty
/// URL) only fails per request with 502.
pub fn validate_url(url: &str) -> Result<(), CoreError> {
    parse_target(url).map(|_| ())
}

/// Forward one masquerade request; never errors — failures map
/// to the reference ErrorHandler's bare 502.
pub async fn proxy(masquerade: &common::Masquerade, request: ProxyRequest) -> ProxyResponse {
    match proxy_inner(masquerade, &request).await {
        Ok(response) => response,
        Err(_) => ProxyResponse::bad_gateway(),
    }
}

async fn proxy_inner(
    masquerade: &common::Masquerade,
    request: &ProxyRequest,
) -> Result<ProxyResponse, CoreError> {
    let target = parse_target(&masquerade.url)?;
    let https = match target.scheme.as_str() {
        "http" => false,
        "https" => true,
        other => {
            return Err(msg(format!(
                "masquerade proxy: unsupported protocol scheme \"{other}\""
            )))
        }
    };
    if target.host.is_empty() {
        return Err(msg("masquerade proxy: missing host in url"));
    }
    let port = target.port.unwrap_or(if https { 443 } else { 80 });
    if port > u16::MAX as u32 {
        return Err(msg("masquerade proxy: invalid port in url"));
    }
    let port = port as u16;
    if !valid_token(&request.method) {
        return Err(msg("masquerade proxy: invalid request method"));
    }
    let head = build_request_head(&target, masquerade.rewrite_host, request);
    let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
        DIAL_TIMEOUT,
        tokio::net::lookup_host((target.host.as_str(), port)),
    )
    .await
    .map_err(|_| msg("masquerade proxy: dns timeout"))?
    .map_err(|e| msg(format!("masquerade proxy: dns: {e}")))?
    .collect();
    let tcp = tokio::time::timeout(DIAL_TIMEOUT, net::connect_tcp_any(&addrs))
        .await
        .map_err(|_| msg("masquerade proxy: dial timeout"))?
        .map_err(|e| msg(format!("masquerade proxy: dial: {e}")))?;
    let mut stream: BoxStream = Box::pin(tcp);
    if https {
        let tls = common::TlsOptions {
            enabled: true,
            alpn: vec!["http/1.1".into()],
            ..Default::default()
        };
        stream = tls::tls::tls_wrap(stream, &tls, &target.host).await?;
    }
    stream.write_all(head.as_bytes()).await?;
    if !request.body.is_empty() {
        stream.write_all(&request.body).await?;
    }
    stream.flush().await?;
    read_response(stream, &request.method).await
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    scheme: String,
    /// Authority as written (host[:port], no userinfo); used as
    /// the upstream Host when `rewrite_host` is set.
    authority: String,
    /// Dial host: brackets stripped, zone/percent decoded.
    host: String,
    port: Option<u32>,
    userinfo: Option<String>,
    path: String,
    query: String,
}

/// Parse the masquerade URL with Go `url.Parse`-shaped error
/// boundaries for the cases that matter here: control
/// characters, invalid percent escapes, invalid port and a
/// missing scheme before `://` are parse errors; relative or
/// opaque URLs parse but fail later at request time.
fn parse_target(url: &str) -> Result<Target, CoreError> {
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(msg("parse masquerade URL: invalid control character"));
    }
    check_percent_escapes(url)?;
    let Some((scheme, rest)) = url.split_once("://") else {
        // Relative/opaque reference: url.Parse accepts it; the
        // reverse proxy then has no scheme/host and every
        // request fails with 502.
        if let Some((scheme, _)) = url.split_once(':') {
            if valid_scheme(scheme) {
                return Ok(Target {
                    scheme: scheme.to_ascii_lowercase(),
                    authority: String::new(),
                    host: String::new(),
                    port: None,
                    userinfo: None,
                    path: String::new(),
                    query: String::new(),
                });
            }
        }
        return Ok(Target {
            scheme: String::new(),
            authority: String::new(),
            host: String::new(),
            port: None,
            userinfo: None,
            path: String::new(),
            query: String::new(),
        });
    };
    if !valid_scheme(scheme) {
        return Err(msg(format!(
            "parse masquerade URL: first path segment in URL cannot contain colon \"{scheme}\""
        )));
    }
    // Fragment is never sent upstream.
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority_part, path_query) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (userinfo, authority) = match authority_part.rsplit_once('@') {
        Some((user, auth)) => (Some(user.to_string()), auth),
        None => (None, authority_part),
    };
    if authority.contains([' ', '^', '`', '{', '|', '}']) {
        return Err(msg("parse masquerade URL: invalid character in host name"));
    }
    let (host, port) = split_authority(authority)?;
    let (path, query) = match path_query.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (path_query.to_string(), String::new()),
    };
    Ok(Target {
        scheme: scheme.to_ascii_lowercase(),
        authority: authority.to_string(),
        host,
        port,
        userinfo,
        path,
        query,
    })
}

fn split_authority(authority: &str) -> Result<(String, Option<u32>), CoreError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(msg("parse masquerade URL: missing ']' in host"));
        };
        let port = match tail.strip_prefix(':') {
            Some(port) => Some(parse_port(port)?),
            None if tail.is_empty() => None,
            None => return Err(msg("parse masquerade URL: invalid authority")),
        };
        // IPv6 zone: %25 in the URL is a literal % for dialing.
        return Ok((host.replace("%25", "%"), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Ok((percent_decode(host), Some(parse_port(port)?))),
        None => Ok((percent_decode(authority), None)),
    }
}

fn parse_port(port: &str) -> Result<u32, CoreError> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(msg(format!(
            "parse masquerade URL: invalid port \":{port}\" after host"
        )));
    }
    port.parse::<u32>()
        .map_err(|_| msg("parse masquerade URL: invalid port after host"))
}

fn valid_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn check_percent_escapes(url: &str) -> Result<(), CoreError> {
    let bytes = url.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3);
            if !matches!(hex, Some(h) if h.iter().all(|b| b.is_ascii_hexdigit())) {
                let bad: String = url[i..].chars().take(3).collect();
                return Err(msg(format!(
                    "parse masquerade URL: invalid URL escape \"{bad}\""
                )));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && matches!(bytes.get(i + 1..i + 3), Some(h) if h.iter().all(|b| b.is_ascii_hexdigit()))
        {
            let value = u8::from_str_radix(&text[i + 1..i + 3], 16).unwrap_or(b'%');
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Go `ProxyRequest.SetURL` path/query joining.
fn joined_request_target(target: &Target, request_path: &str) -> String {
    let (req_path, req_query) = match request_path.split_once('?') {
        Some((path, query)) => (path, query),
        None => (request_path, ""),
    };
    let req_path = if req_path.is_empty() { "/" } else { req_path };
    let path = single_joining_slash(&target.path, req_path);
    let query = match (target.query.is_empty(), req_query.is_empty()) {
        (true, _) => req_query.to_string(),
        (_, true) => target.query.clone(),
        (false, false) => format!("{}&{}", target.query, req_query),
    };
    let mut out = escape_request_target(&path, false);
    if out.is_empty() {
        out.push('/');
    }
    if !query.is_empty() {
        out.push('?');
        out.push_str(&escape_request_target(&query, true));
    }
    out
}

fn single_joining_slash(a: &str, b: &str) -> String {
    match (a.ends_with('/'), b.starts_with('/')) {
        (true, true) => format!("{}{}", a, &b[1..]),
        (false, false) => {
            if a.is_empty() {
                b.to_string()
            } else {
                format!("{a}/{b}")
            }
        }
        _ => format!("{a}{b}"),
    }
}

/// Percent-encode bytes that cannot appear raw in a request
/// target (space, controls, non-ASCII, `"`/`<`/`>`/`\`/`^`/backtick/
/// `{`/`|`/`}`), preserving existing `%XX` escapes.
fn escape_request_target(text: &str, _query: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%'
            && matches!(bytes.get(i + 1..i + 3), Some(h) if h.iter().all(|c| c.is_ascii_hexdigit()))
        {
            out.push_str(&text[i..i + 3]);
            i += 3;
            continue;
        }
        if b.is_ascii_graphic()
            && !matches!(
                b,
                b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            )
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
        i += 1;
    }
    out
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn connection_named(headers: &[(String, String)]) -> Vec<String> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| {
            value
                .split(',')
                .map(|part| part.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .filter(|name| !name.is_empty())
        .collect()
}

fn is_hop_by_hop(name: &str, connection_named: &[String]) -> bool {
    HOP_BY_HOP.iter().any(|hop| name.eq_ignore_ascii_case(hop))
        || connection_named
            .iter()
            .any(|named| name.eq_ignore_ascii_case(named))
}

fn valid_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn valid_header_value(value: &str) -> bool {
    !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn build_request_head(target: &Target, rewrite_host: bool, request: &ProxyRequest) -> String {
    let request_target = joined_request_target(target, &request.path);
    let mut head = format!("{} {} HTTP/1.1\r\n", request.method, request_target);
    let inbound_host = request
        .authority
        .as_deref()
        .filter(|host| !host.is_empty() && valid_header_value(host) && !host.contains(' '));
    let host = if rewrite_host {
        target.authority.as_str()
    } else {
        inbound_host.unwrap_or(target.authority.as_str())
    };
    head.push_str(&format!("Host: {host}\r\n"));
    let named = connection_named(&request.headers);
    let mut has_user_agent = false;
    let mut has_authorization = false;
    for (name, value) in &request.headers {
        if name.starts_with(':')
            || name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("x-forwarded-for")
            || name.eq_ignore_ascii_case("forwarded")
            || name.eq_ignore_ascii_case("x-forwarded-host")
            || name.eq_ignore_ascii_case("x-forwarded-proto")
            || name.eq_ignore_ascii_case("content-length")
            || is_hop_by_hop(name, &named)
            || !valid_token(name)
            || !valid_header_value(value)
        {
            continue;
        }
        has_user_agent |= name.eq_ignore_ascii_case("user-agent");
        has_authorization |= name.eq_ignore_ascii_case("authorization");
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(forwarded_for) = &request.forwarded_for {
        head.push_str(&format!("X-Forwarded-For: {forwarded_for}\r\n"));
    }
    if !has_authorization {
        if let Some(userinfo) = &target.userinfo {
            let decoded = percent_decode(userinfo);
            let credentials = if decoded.contains(':') {
                decoded
            } else {
                format!("{decoded}:")
            };
            head.push_str(&format!(
                "Authorization: Basic {}\r\n",
                common::base64_encode(credentials.as_bytes())
            ));
        }
    }
    if !has_user_agent {
        // Go's default transport sends this when the inbound
        // request carried no User-Agent.
        head.push_str("User-Agent: Go-http-client/1.1\r\n");
    }
    if !request.body.is_empty()
        || matches!(
            request.method.as_str(),
            "POST" | "PUT" | "PATCH" | "post" | "put" | "patch"
        )
    {
        head.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    head
}

struct Buffered {
    stream: BoxStream,
    buf: Vec<u8>,
    pos: usize,
}

impl Buffered {
    async fn fill(&mut self) -> Result<usize, CoreError> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut chunk = [0u8; 16 * 1024];
        let n = tokio::time::timeout(READ_IDLE_TIMEOUT, self.stream.read(&mut chunk))
            .await
            .map_err(|_| msg("masquerade proxy: upstream read timeout"))??;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    /// One CRLF/LF-terminated line without the terminator.
    async fn read_line(&mut self, limit: usize) -> Result<Option<String>, CoreError> {
        loop {
            if let Some(end) = self.buf[self.pos..].iter().position(|b| *b == b'\n') {
                let line = &self.buf[self.pos..self.pos + end];
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let text = String::from_utf8_lossy(line).into_owned();
                self.pos += end + 1;
                return Ok(Some(text));
            }
            if self.buf.len() - self.pos > limit {
                return Err(msg("masquerade proxy: upstream head too large"));
            }
            if self.fill().await? == 0 {
                if self.pos == self.buf.len() {
                    return Ok(None);
                }
                let text = String::from_utf8_lossy(&self.buf[self.pos..]).into_owned();
                self.pos = self.buf.len();
                return Ok(Some(text));
            }
        }
    }

    async fn read_exact_vec(&mut self, count: usize) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::with_capacity(count.min(1024 * 1024));
        while out.len() < count {
            let available = &self.buf[self.pos..];
            if !available.is_empty() {
                let take = available.len().min(count - out.len());
                out.extend_from_slice(&available[..take]);
                self.pos += take;
                continue;
            }
            if self.fill().await? == 0 {
                return Err(msg("masquerade proxy: unexpected EOF from upstream"));
            }
        }
        Ok(out)
    }

    async fn read_to_eof(&mut self, cap: usize) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::new();
        loop {
            let available = &self.buf[self.pos..];
            if !available.is_empty() {
                out.extend_from_slice(available);
                self.pos = self.buf.len();
                if out.len() > cap {
                    return Err(msg("masquerade proxy: upstream body too large"));
                }
                continue;
            }
            if self.fill().await? == 0 {
                return Ok(out);
            }
        }
    }

    async fn read_chunked(&mut self, cap: usize) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::new();
        loop {
            let line = self
                .read_line(8192)
                .await?
                .ok_or_else(|| msg("masquerade proxy: unexpected EOF in chunked body"))?;
            let size_text = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_text, 16)
                .map_err(|_| msg("masquerade proxy: invalid chunk size"))?;
            if size == 0 {
                // Trailers end at an empty line; not relayed.
                loop {
                    match self.read_line(8192).await? {
                        Some(line) if !line.is_empty() => continue,
                        _ => break,
                    }
                }
                return Ok(out);
            }
            if out.len() + size > cap {
                return Err(msg("masquerade proxy: upstream body too large"));
            }
            out.extend_from_slice(&self.read_exact_vec(size).await?);
            // Chunk-terminating CRLF.
            let crlf = self.read_exact_vec(2).await?;
            if crlf != b"\r\n" {
                return Err(msg("masquerade proxy: invalid chunk terminator"));
            }
        }
    }
}

async fn read_response(stream: BoxStream, method: &str) -> Result<ProxyResponse, CoreError> {
    let mut reader = Buffered {
        stream,
        buf: Vec::new(),
        pos: 0,
    };
    // Skip interim 1xx heads (100 Continue, 103 Early Hints);
    // 101 Switching Protocols is an upgrade we do not relay.
    let (status, raw_headers) = loop {
        let status_line = reader
            .read_line(MAX_HEAD)
            .await?
            .ok_or_else(|| msg("masquerade proxy: upstream closed without response"))?;
        let mut parts = status_line.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") && version != "HTTP/1" {
            return Err(msg("masquerade proxy: malformed upstream status line"));
        }
        let status: u16 = parts
            .next()
            .and_then(|code| code.parse().ok())
            .filter(|code| (100..=999).contains(code))
            .ok_or_else(|| msg("masquerade proxy: malformed upstream status code"))?;
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut head_bytes = status_line.len();
        loop {
            let line = reader
                .read_line(MAX_HEAD)
                .await?
                .ok_or_else(|| msg("masquerade proxy: unexpected EOF in upstream head"))?;
            if line.is_empty() {
                break;
            }
            head_bytes += line.len();
            if head_bytes > MAX_HEAD {
                return Err(msg("masquerade proxy: upstream head too large"));
            }
            if line.starts_with([' ', '\t']) {
                // obs-fold continuation of the previous header.
                if let Some((_, value)) = headers.last_mut() {
                    value.push(' ');
                    value.push_str(line.trim());
                    continue;
                }
                return Err(msg("masquerade proxy: malformed upstream header"));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| msg("masquerade proxy: malformed upstream header"))?;
            let name = name.trim().to_ascii_lowercase();
            if !valid_token(&name) {
                return Err(msg("masquerade proxy: malformed upstream header name"));
            }
            headers.push((name, value.trim().to_string()));
        }
        if (100..200).contains(&status) {
            if status == 101 {
                return Err(msg("masquerade proxy: upstream upgrade not relayed"));
            }
            continue;
        }
        break (status, headers);
    };

    let header_values = |name: &str| -> Vec<String> {
        raw_headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .collect()
    };
    let declared_content_length = {
        let values = header_values("content-length");
        let mut parsed: Option<u64> = None;
        for value in &values {
            for part in value.split(',') {
                let length: u64 = part
                    .trim()
                    .parse()
                    .map_err(|_| msg("masquerade proxy: invalid upstream content-length"))?;
                if parsed.is_some_and(|existing| existing != length) {
                    return Err(msg("masquerade proxy: conflicting upstream content-length"));
                }
                parsed = Some(length);
            }
        }
        parsed
    };
    let chunked = header_values("transfer-encoding").iter().any(|value| {
        value
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
    });

    let no_body = method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304;
    let body = if no_body {
        Vec::new()
    } else if chunked {
        reader.read_chunked(MAX_BODY).await?
    } else if let Some(length) = declared_content_length {
        let length = usize::try_from(length)
            .map_err(|_| msg("masquerade proxy: upstream body too large"))?;
        if length > MAX_BODY {
            return Err(msg("masquerade proxy: upstream body too large"));
        }
        reader.read_exact_vec(length).await?
    } else {
        reader.read_to_eof(MAX_BODY).await?
    };

    let named = connection_named(&raw_headers);
    let headers = raw_headers
        .into_iter()
        .filter(|(name, value)| {
            name != "content-length" && !is_hop_by_hop(name, &named) && valid_header_value(value)
        })
        .collect();
    Ok(ProxyResponse {
        status,
        headers,
        body,
        declared_content_length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masquerade(url: &str, rewrite_host: bool) -> common::Masquerade {
        common::Masquerade {
            kind: "proxy".into(),
            url: url.into(),
            rewrite_host,
            ..Default::default()
        }
    }

    fn request(method: &str, path: &str) -> ProxyRequest {
        ProxyRequest {
            method: method.into(),
            path: path.into(),
            authority: Some("probe.example:443".into()),
            headers: vec![("user-agent".into(), "probe/1".into())],
            forwarded_for: None,
            body: Vec::new(),
        }
    }

    #[test]
    fn parse_target_forms() {
        let target = parse_target("https://example.com/base?x=1#frag").unwrap();
        assert_eq!(target.scheme, "https");
        assert_eq!(target.authority, "example.com");
        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, None);
        assert_eq!(target.path, "/base");
        assert_eq!(target.query, "x=1");

        let target = parse_target("http://user:pass@[::1]:8080/a").unwrap();
        assert_eq!(target.authority, "[::1]:8080");
        assert_eq!(target.host, "::1");
        assert_eq!(target.port, Some(8080));
        assert_eq!(target.userinfo.as_deref(), Some("user:pass"));

        // Parseable but unusable URLs validate; they 502 later.
        assert!(validate_url("").is_ok());
        assert!(validate_url("ftp://example.com").is_ok());
        assert!(validate_url("example.com/path").is_ok());
        assert!(validate_url("http://example.com:99999").is_ok());
        // url.Parse-shaped startup errors.
        assert!(validate_url("http://example.com:bad").is_err());
        assert!(validate_url("http://example.com/%zz").is_err());
        assert!(validate_url("://example.com").is_err());
        assert!(validate_url("http://exa mple.com").is_err());
        assert!(validate_url("http://example.com/\u{1}").is_err());
    }

    #[test]
    fn joined_target_path_and_query() {
        let join = |url: &str, path: &str| joined_request_target(&parse_target(url).unwrap(), path);
        assert_eq!(join("https://example.com", "/a?b=1"), "/a?b=1");
        assert_eq!(join("https://example.com/base", "/a"), "/base/a");
        assert_eq!(join("https://example.com/base/", "/a"), "/base/a");
        assert_eq!(join("https://example.com/base", "/"), "/base/");
        assert_eq!(
            join("https://example.com/base?x=1", "/a?y=2"),
            "/base/a?x=1&y=2"
        );
        assert_eq!(join("https://example.com/base?x=1", "/a"), "/base/a?x=1");
        assert_eq!(join("https://example.com/base", "/a?y=2"), "/base/a?y=2");
        assert_eq!(join("https://example.com", ""), "/");
        assert_eq!(join("https://example.com", "/a%20b"), "/a%20b");
        assert_eq!(join("https://example.com", "/a b"), "/a%20b");
    }

    #[test]
    fn request_head_host_and_hop_by_hop() {
        let target = parse_target("http://upstream.example:8080/base").unwrap();
        let mut req = request("POST", "/submit?q=1");
        req.headers = vec![
            (":method".into(), "POST".into()),
            ("host".into(), "ignored.example".into()),
            ("connection".into(), "X-Remove-Me, keep-alive".into()),
            ("x-remove-me".into(), "1".into()),
            ("keep-alive".into(), "timeout=5".into()),
            ("transfer-encoding".into(), "chunked".into()),
            ("content-length".into(), "999".into()),
            ("content-type".into(), "text/plain".into()),
            ("x-forwarded-for".into(), "203.0.113.1".into()),
            ("Forwarded".into(), "for=192.0.2.1".into()),
            ("X-Forwarded-Host".into(), "test.invalid".into()),
            ("x-forwarded-proto".into(), "http".into()),
        ];
        req.body = b"hello".to_vec();

        // rewrite_host=false keeps the inbound authority.
        let head = build_request_head(&target, false, &req);
        assert!(
            head.starts_with("POST /base/submit?q=1 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains("Host: probe.example:443\r\n"), "{head}");
        assert!(head.contains("content-type: text/plain\r\n"), "{head}");
        assert!(!head.to_ascii_lowercase().contains("forwarded"));
        // ReverseProxy.Rewrite: inbound X-Forwarded-For is stripped by
        // default, never forwarded verbatim or generated.
        assert!(
            !head.to_ascii_lowercase().contains("x-forwarded-for"),
            "{head}"
        );
        // Trusted-proxy policy: only the rebuilt value rides.
        req.forwarded_for = Some("203.0.113.7, 10.0.0.1".into());
        let head = build_request_head(&target, false, &req);
        assert!(
            head.contains("X-Forwarded-For: 203.0.113.7, 10.0.0.1\r\n"),
            "{head}"
        );
        assert!(!head.contains("203.0.113.1"), "{head}");
        req.forwarded_for = None;
        assert!(head.contains("Content-Length: 5\r\n"), "{head}");
        assert!(!head.to_ascii_lowercase().contains("x-remove-me"), "{head}");
        assert!(!head.to_ascii_lowercase().contains("keep-alive"), "{head}");
        assert!(
            !head.to_ascii_lowercase().contains("transfer-encoding"),
            "{head}"
        );

        // rewrite_host=true uses the masquerade authority.
        let head = build_request_head(&target, true, &req);
        assert!(head.contains("Host: upstream.example:8080\r\n"), "{head}");

        // No inbound authority falls back to the target.
        req.authority = None;
        let head = build_request_head(&target, false, &req);
        assert!(head.contains("Host: upstream.example:8080\r\n"), "{head}");
    }

    #[test]
    fn request_head_defaults() {
        let target = parse_target("http://user:pass@upstream.example").unwrap();
        let mut req = request("GET", "/");
        req.headers = Vec::new();
        let head = build_request_head(&target, false, &req);
        assert!(
            head.contains("Authorization: Basic dXNlcjpwYXNz\r\n"),
            "{head}"
        );
        assert!(
            head.contains("User-Agent: Go-http-client/1.1\r\n"),
            "{head}"
        );
        assert!(!head.contains("Content-Length"), "{head}");

        // Empty-body POST still declares Content-Length: 0.
        let req = request("POST", "/");
        let head = build_request_head(&target, false, &req);
        assert!(head.contains("Content-Length: 0\r\n"), "{head}");
    }

    /// Loopback upstream: captures the request head+body and
    /// replies with the canned response bytes.
    async fn upstream(
        response: &'static [u8],
    ) -> (String, tokio::sync::oneshot::Receiver<Vec<u8>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        runtime::spawn_scoped(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            let mut chunk = [0u8; 4096];
            // Read until the head is complete and any declared
            // body arrived (tests keep bodies small).
            loop {
                let n = stream.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..n]);
                if let Some(head_end) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&received[..head_end]).into_owned();
                    let length: usize = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if received.len() >= head_end + 4 + length {
                        break;
                    }
                }
            }
            let _ = tx.send(received);
            stream.write_all(response).await.unwrap();
            let _ = stream.shutdown().await;
        });
        (format!("http://{addr}"), rx)
    }

    #[tokio::test]
    async fn proxy_get_round_trip() {
        let (url, received) = upstream(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Up: 1\r\nConnection: X-Drop\r\nX-Drop: 1\r\nContent-Length: 5\r\n\r\nhello",
        )
        .await;
        let response = proxy(
            &masquerade(&format!("{url}/base?x=1"), false),
            request("GET", "/page?y=2"),
        )
        .await;
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello");
        assert!(response
            .headers
            .iter()
            .any(|(n, v)| n == "content-type" && v == "text/html"));
        assert!(!response.headers.iter().any(|(n, _)| n == "x-drop"));
        assert!(!response.headers.iter().any(|(n, _)| n == "content-length"));
        let received = String::from_utf8(received.await.unwrap()).unwrap();
        assert!(
            received.starts_with("GET /base/page?x=1&y=2 HTTP/1.1\r\n"),
            "{received}"
        );
        assert!(
            received.contains("Host: probe.example:443\r\n"),
            "{received}"
        );
        assert!(received.contains("user-agent: probe/1\r\n"), "{received}");
    }

    #[tokio::test]
    async fn proxy_post_body_and_chunked_response() {
        let (url, received) = upstream(
            b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-T: 1\r\n\r\n",
        )
        .await;
        let mut req = request("POST", "/submit");
        req.headers
            .push(("content-type".into(), "text/plain".into()));
        req.body = b"payload".to_vec();
        let response = proxy(&masquerade(&url, true), req).await;
        assert_eq!(response.status, 201);
        assert_eq!(response.body, b"Wikipedia");
        let received = received.await.unwrap();
        assert!(received.ends_with(b"\r\n\r\npayload"), "{received:?}");
        let head = String::from_utf8_lossy(&received).into_owned();
        assert!(head.contains("Content-Length: 7\r\n"), "{head}");
    }

    #[tokio::test]
    async fn proxy_redirect_and_head_passthrough() {
        let (url, _received) = upstream(
            b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let response = proxy(&masquerade(&url, false), request("GET", "/")).await;
        assert_eq!(response.status, 302);
        assert!(response
            .headers
            .iter()
            .any(|(n, v)| n == "location" && v == "https://elsewhere.example/"));

        let (url, _received) = upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n").await;
        let response = proxy(&masquerade(&url, false), request("HEAD", "/")).await;
        assert_eq!(response.status, 200);
        assert!(response.body.is_empty());
        assert_eq!(response.declared_content_length, Some(1234));
    }

    #[tokio::test]
    async fn proxy_interim_1xx_then_final() {
        let (url, _received) = upstream(
            b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\nContent-Length: 2\n\nok",
        )
        .await;
        let response = proxy(&masquerade(&url, false), request("GET", "/")).await;
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
    }

    #[tokio::test]
    async fn proxy_failures_are_502() {
        // Unsupported scheme / empty URL: per-request 502.
        for url in ["ftp://example.com", "", "example.com/path"] {
            let response = proxy(&masquerade(url, false), request("GET", "/")).await;
            assert_eq!(response.status, 502, "{url}");
            assert!(response.body.is_empty());
        }
        // Connection refused.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let response = proxy(
            &masquerade(&format!("http://{addr}"), false),
            request("GET", "/"),
        )
        .await;
        assert_eq!(response.status, 502);
        // Malformed upstream response.
        let (url, _received) = upstream(b"not http at all\r\n\r\n").await;
        let response = proxy(&masquerade(&url, false), request("GET", "/")).await;
        assert_eq!(response.status, 502);
        // Truncated body.
        let (url, _received) =
            upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort").await;
        let response = proxy(&masquerade(&url, false), request("GET", "/")).await;
        assert_eq!(response.status, 502);
        // Conflicting content-length.
        let (url, _received) =
            upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok").await;
        let response = proxy(&masquerade(&url, false), request("GET", "/")).await;
        assert_eq!(response.status, 502);
    }
}
