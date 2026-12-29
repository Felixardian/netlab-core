//! Split from `cloudflared.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ----------------------------------------------------------------
// Remote ingress configuration (updateConfiguration JSON:
// {"ingress":[{hostname,path,service,originRequest}],
//  "originRequest":{...}, "warp-routing":{...}})
// ----------------------------------------------------------------

#[derive(Debug, Clone)]
pub(super) struct OriginRequest {
    pub(super) connect_timeout: Duration,
    pub(super) tls_timeout: Duration,
    pub(super) no_tls_verify: bool,
    pub(super) origin_server_name: String,
    pub(super) match_sni_to_host: bool,
    pub(super) http_host_header: String,
    pub(super) ca_pool: String,
    pub(super) disable_chunked_encoding: bool,
    /// Unsupported fields present in the config, named for
    /// the explicit warning log.
    pub(super) unsupported: Vec<String>,
}

impl Default for OriginRequest {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(30),
            tls_timeout: Duration::from_secs(10),
            no_tls_verify: false,
            origin_server_name: String::new(),
            match_sni_to_host: false,
            http_host_header: String::new(),
            ca_pool: String::new(),
            disable_chunked_encoding: false,
            unsupported: Vec::new(),
        }
    }
}

pub(super) fn parse_config_duration(value: &serde_json::Value) -> Option<Duration> {
    match value {
        serde_json::Value::String(text) => common::parse_duration(text),
        serde_json::Value::Number(n) => {
            let v = n.as_f64()?;
            if v < 0.0 {
                return None;
            }
            // Remote config sends seconds; a huge value is
            // nanoseconds (Go duration JSON encoding).
            if v > 1_000_000.0 {
                Some(Duration::from_nanos(v as u64))
            } else {
                Some(Duration::from_secs_f64(v))
            }
        }
        _ => None,
    }
}

impl OriginRequest {
    pub(super) fn apply_json(&mut self, obj: &serde_json::Map<String, serde_json::Value>) {
        for (key, value) in obj {
            match key.as_str() {
                "connectTimeout" => {
                    if let Some(d) = parse_config_duration(value) {
                        self.connect_timeout = d;
                    }
                }
                "tlsTimeout" => {
                    if let Some(d) = parse_config_duration(value) {
                        self.tls_timeout = d;
                    }
                }
                "noTLSVerify" => self.no_tls_verify = value.as_bool().unwrap_or(false),
                "originServerName" => {
                    self.origin_server_name = value.as_str().unwrap_or_default().to_string()
                }
                "matchSNItoHost" => self.match_sni_to_host = value.as_bool().unwrap_or(false),
                "httpHostHeader" => {
                    self.http_host_header = value.as_str().unwrap_or_default().to_string()
                }
                "caPool" => self.ca_pool = value.as_str().unwrap_or_default().to_string(),
                "disableChunkedEncoding" => {
                    self.disable_chunked_encoding = value.as_bool().unwrap_or(false)
                }
                // Known upstream fields this implementation
                // does not honor; named explicitly.
                "tcpKeepAlive"
                | "noHappyEyeballs"
                | "keepAliveTimeout"
                | "keepAliveConnections"
                | "bastionMode"
                | "proxyAddress"
                | "proxyPort"
                | "proxyType"
                | "ipRules"
                | "http2Origin"
                | "access" => {
                    let active = match value {
                        serde_json::Value::Bool(b) => *b,
                        serde_json::Value::String(s) => !s.is_empty(),
                        serde_json::Value::Array(a) => !a.is_empty(),
                        serde_json::Value::Object(o) => {
                            // access: only flag when required.
                            o.get("required").and_then(|v| v.as_bool()).unwrap_or(false)
                                || key != "access"
                        }
                        serde_json::Value::Null => false,
                        serde_json::Value::Number(_) => true,
                    };
                    if active && !self.unsupported.contains(key) {
                        self.unsupported.push(key.clone());
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct IngressRule {
    pub(super) hostname: String,
    pub(super) path: Option<regex::Regex>,
    pub(super) service: String,
    pub(super) origin: OriginRequest,
}

#[derive(Debug, Clone, Default)]
pub(super) struct IngressConfig {
    pub(super) rules: Vec<IngressRule>,
    pub(super) warp_connect_timeout: Duration,
}

impl IngressConfig {
    pub(super) fn parse(json_bytes: &[u8]) -> Result<Self, String> {
        let value: serde_json::Value = serde_json::from_slice(json_bytes)
            .map_err(|e| format!("remote config is not valid JSON: {e}"))?;
        let obj = value
            .as_object()
            .ok_or("remote config is not a JSON object")?;
        let mut global_origin = OriginRequest::default();
        if let Some(global) = obj.get("originRequest").and_then(|v| v.as_object()) {
            global_origin.apply_json(global);
        }
        let mut rules = Vec::new();
        let ingress = obj
            .get("ingress")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for (index, rule) in ingress.iter().enumerate() {
            let rule = rule
                .as_object()
                .ok_or_else(|| format!("ingress rule {index} is not an object"))?;
            let hostname = rule
                .get("hostname")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let path = match rule.get("path").and_then(|v| v.as_str()) {
                Some(pattern) if !pattern.is_empty() => Some(
                    regex::Regex::new(pattern)
                        .map_err(|e| format!("ingress rule {index}: invalid path regex: {e}"))?,
                ),
                _ => None,
            };
            let service = rule
                .get("service")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if service.is_empty() {
                return Err(format!("ingress rule {index} has no service"));
            }
            let mut origin = global_origin.clone();
            if let Some(local) = rule.get("originRequest").and_then(|v| v.as_object()) {
                origin.apply_json(local);
            }
            rules.push(IngressRule {
                hostname,
                path,
                service,
                origin,
            });
        }
        let mut warp_connect_timeout = Duration::from_secs(5);
        if let Some(warp) = obj.get("warp-routing").and_then(|v| v.as_object()) {
            if let Some(d) = warp.get("connectTimeout").and_then(parse_config_duration) {
                warp_connect_timeout = d;
            }
        }
        Ok(Self {
            rules,
            warp_connect_timeout,
        })
    }

    /// First matching rule wins (upstream ingress order).
    pub(super) fn match_rule(&self, host: &str, path: &str) -> Option<&IngressRule> {
        let host = host
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
            .map(|(h, _)| h)
            .unwrap_or(host)
            .to_ascii_lowercase();
        let path_only = path.split('?').next().unwrap_or(path);
        self.rules.iter().find(|rule| {
            hostname_matches(&rule.hostname, &host)
                && rule.path.as_ref().is_none_or(|re| re.is_match(path_only))
        })
    }

    pub(super) fn unsupported_fields(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for rule in &self.rules {
            for field in &rule.origin.unsupported {
                if !out.contains(field) {
                    out.push(field.clone());
                }
            }
        }
        out
    }
}

pub(super) fn hostname_matches(pattern: &str, host: &str) -> bool {
    if pattern.is_empty() {
        return true; // catch-all
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.';
    }
    pattern == host
}

pub(super) struct OriginHttpRequest {
    pub(super) method: String,
    /// Host header value from the edge (may include port).
    pub(super) host: String,
    /// Path + query.
    pub(super) path: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: BoxRead,
}

pub(super) struct OriginHttpResponse {
    pub(super) status: u16,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: BoxRead,
}

pub(super) fn target_for(shared: &Shared, host: &str, port: u16) -> Target {
    Target {
        host: host.to_string(),
        port,
        network: "tcp".to_string(),
        inbound: shared.tag.clone(),
        meta: Default::default(),
    }
}

/// Dial an origin TCP service through tunnel_dialer
/// (detour outbound, or direct with socket options).
pub(super) async fn dial_origin(
    shared: &Shared,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream, CoreError> {
    let dialer = &shared.options.tunnel_dialer;
    let target = target_for(shared, host, port);
    let dial = async {
        match &dialer.detour {
            Some(detour) => {
                shared
                    .ctx
                    .dial_resolved_server(Some(detour), dialer.domain_resolver.as_ref(), &target)
                    .await
            }
            None => {
                net::with_dialer_options(
                    dialer.dialer.clone(),
                    shared
                        .ctx
                        .dial_resolved_server(None, dialer.domain_resolver.as_ref(), &target),
                )
                .await
            }
        }
    };
    tokio::time::timeout(timeout, dial)
        .await
        .map_err(|_| msg(format!("cloudflared: dial origin {host}:{port} timeout")))?
}

/// Parse "host:port" / "[v6]:port" / "host" with a default
/// port.
pub(super) fn parse_host_port(text: &str, default_port: u16) -> Option<(String, u16)> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Some((host.to_string(), port));
    }
    match text.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Some((host.to_string(), port.parse().ok()?)),
        _ => Some((text.to_string(), default_port)),
    }
}

pub(super) enum ServiceKind {
    Http {
        tls: bool,
        host: String,
        port: u16,
        base_path: String,
    },
    Tcp {
        host: String,
        port: u16,
    },
    Unix {
        path: String,
        tls: bool,
    },
    HttpStatus(u16),
    HelloWorld,
}

pub(super) fn parse_service(service: &str) -> Result<ServiceKind, String> {
    let service = service.trim();
    if let Some(code) = service.strip_prefix("http_status:") {
        let code: u16 = code
            .parse()
            .map_err(|_| format!("invalid http_status service: {service}"))?;
        return Ok(ServiceKind::HttpStatus(code));
    }
    if service == "hello_world" {
        return Ok(ServiceKind::HelloWorld);
    }
    let (scheme, rest) = service
        .split_once("://")
        .ok_or_else(|| format!("unsupported ingress service: {service}"))?;
    match scheme {
        "http" | "https" => {
            let (authority, base_path) = match rest.split_once('/') {
                Some((a, p)) => (a, format!("/{p}")),
                None => (rest, String::new()),
            };
            let default_port = if scheme == "https" { 443 } else { 80 };
            let (host, port) = parse_host_port(authority, default_port)
                .ok_or_else(|| format!("invalid ingress service: {service}"))?;
            Ok(ServiceKind::Http {
                tls: scheme == "https",
                host,
                port,
                base_path: if base_path == "/" {
                    String::new()
                } else {
                    base_path
                },
            })
        }
        "tcp" | "ssh" | "rdp" | "smb" => {
            let default_port = match scheme {
                "ssh" => 22,
                "rdp" => 3389,
                "smb" => 445,
                _ => 0,
            };
            let (host, port) = parse_host_port(rest, default_port)
                .filter(|(_, port)| *port != 0)
                .ok_or_else(|| format!("invalid ingress service: {service}"))?;
            Ok(ServiceKind::Tcp { host, port })
        }
        "unix" => Ok(ServiceKind::Unix {
            path: rest.to_string(),
            tls: false,
        }),
        "unix+tls" => Ok(ServiceKind::Unix {
            path: rest.to_string(),
            tls: true,
        }),
        other => Err(format!(
            "unsupported ingress service scheme {other}: {service}"
        )),
    }
}

pub(super) const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub(super) fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name.to_ascii_lowercase().as_str())
}

/// Proxy one HTTP/websocket request to the matched ingress
/// rule's service. Errors are (status, message) for the
/// edge-facing error response.
pub(super) async fn proxy_http(
    shared: &Arc<Shared>,
    request: OriginHttpRequest,
) -> Result<OriginHttpResponse, (u16, String)> {
    let config = shared.current_config().ok_or((
        502,
        "cloudflared: no remote configuration applied yet".to_string(),
    ))?;
    let rule = config
        .match_rule(&request.host, &request.path)
        .ok_or((
            404,
            format!(
                "cloudflared: no ingress rule matches host {} path {}",
                request.host, request.path
            ),
        ))?
        .clone();
    let service = parse_service(&rule.service).map_err(|e| (502, format!("cloudflared: {e}")))?;
    match service {
        ServiceKind::HttpStatus(code) => Ok(OriginHttpResponse {
            status: code,
            headers: vec![("content-type".into(), "text/plain".into())],
            body: Box::pin(std::io::Cursor::new(
                format!("{code} {}\n", status_text(code)).into_bytes(),
            )),
        }),
        ServiceKind::HelloWorld => Ok(OriginHttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/html".into())],
            body: Box::pin(std::io::Cursor::new(
                b"<!doctype html><title>cloudflared</title><h1>Hello World</h1>\n".to_vec(),
            )),
        }),
        ServiceKind::Tcp { .. } => Err((
            502,
            format!(
                "cloudflared: ingress service {} is TCP, not HTTP",
                rule.service
            ),
        )),
        ServiceKind::Http {
            tls,
            host,
            port,
            base_path,
        } => {
            let stream = dial_origin(shared, &host, port, rule.origin.connect_timeout)
                .await
                .map_err(|e| (502, e.to_string()))?;
            let stream: BoxStream = if tls {
                let boxed = origin_tls(shared, &rule, &host, &request.host, stream)
                    .await
                    .map_err(|e| (502, e.to_string()))?;
                boxed
            } else {
                stream
            };
            http_exchange(shared, &rule, &base_path, request, stream).await
        }
        ServiceKind::Unix { path, tls } => {
            let stream = dial_unix(&path, rule.origin.connect_timeout)
                .await
                .map_err(|e| (502, e.to_string()))?;
            let stream: BoxStream = if tls {
                origin_tls(shared, &rule, "localhost", &request.host, stream)
                    .await
                    .map_err(|e| (502, e.to_string()))?
            } else {
                stream
            };
            http_exchange(shared, &rule, "", request, stream).await
        }
    }
}

pub(super) async fn dial_unix(path: &str, timeout: Duration) -> Result<BoxStream, CoreError> {
    #[cfg(unix)]
    {
        let stream = tokio::time::timeout(timeout, tokio::net::UnixStream::connect(path))
            .await
            .map_err(|_| msg(format!("cloudflared: dial unix {path} timeout")))?
            .map_err(|e| msg(format!("cloudflared: dial unix {path}: {e}")))?;
        Ok(Box::pin(stream))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, timeout);
        Err(msg(format!(
            "cloudflared: unix ingress service unsupported on this platform: {path}"
        )))
    }
}

pub(super) async fn origin_tls(
    shared: &Shared,
    rule: &IngressRule,
    service_host: &str,
    request_host: &str,
    stream: BoxStream,
) -> Result<BoxStream, CoreError> {
    let server_name = if !rule.origin.origin_server_name.is_empty() {
        rule.origin.origin_server_name.clone()
    } else if rule.origin.match_sni_to_host {
        request_host
            .rsplit_once(':')
            .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| request_host.to_string())
    } else {
        service_host.to_string()
    };
    let roots = if rule.origin.ca_pool.is_empty() {
        (*tls::cert_store::default_roots()?).clone()
    } else {
        let pem = std::fs::read_to_string(&rule.origin.ca_pool).map_err(|e| {
            msg(format!(
                "cloudflared: read origin caPool {}: {e}",
                rule.origin.ca_pool
            ))
        })?;
        let roots = parse_pem_certificates(&pem);
        if roots.is_empty() {
            return Err(msg(format!(
                "cloudflared: origin caPool {} contains no certificates",
                rule.origin.ca_pool
            )));
        }
        roots
    };
    let _ = shared;
    let config = tls_client_config(&roots, &[b"http/1.1"], false, rule.origin.no_tls_verify)?;
    let tls_stream = tls_connect(stream, config, &server_name, rule.origin.tls_timeout).await?;
    Ok(Box::pin(tls_stream))
}

pub(super) fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        101 => "Switching Protocols",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// HTTP/1.1 exchange with the origin: write request head,
/// pump the request body in a task, parse the response
/// head, stream the response body with its framing.
pub(super) async fn http_exchange(
    shared: &Arc<Shared>,
    rule: &IngressRule,
    base_path: &str,
    mut request: OriginHttpRequest,
    stream: BoxStream,
) -> Result<OriginHttpResponse, (u16, String)> {
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let path = format!("{base_path}{}", request.path);
    let host_header = if !rule.origin.http_host_header.is_empty() {
        rule.origin.http_host_header.clone()
    } else {
        request.host.clone()
    };
    let is_upgrade = request
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("upgrade"));
    let mut head = format!("{} {} HTTP/1.1\r\n", request.method, path);
    head.push_str(&format!("Host: {host_header}\r\n"));
    let mut has_content_length = false;
    for (name, value) in &request.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host" || lower.starts_with("cf-cloudflared-") {
            continue;
        }
        if is_hop_by_hop(&lower) && !(is_upgrade && (lower == "upgrade" || lower == "connection")) {
            continue;
        }
        if lower == "content-length" {
            has_content_length = true;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    let chunked_request = !has_content_length && !is_upgrade;
    if rule.origin.disable_chunked_encoding && chunked_request {
        // Buffer the body to send a Content-Length instead.
        let mut body = Vec::new();
        let mut limited = (&mut request.body).take(64 * 1024 * 1024);
        limited
            .read_to_end(&mut body)
            .await
            .map_err(|e| (502, format!("cloudflared: read request body: {e}")))?;
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        head.push_str("Connection: close\r\n\r\n");
        write_half
            .write_all(head.as_bytes())
            .await
            .map_err(|e| (502, format!("cloudflared: write origin request: {e}")))?;
        write_half
            .write_all(&body)
            .await
            .map_err(|e| (502, format!("cloudflared: write origin request: {e}")))?;
        let _ = write_half.shutdown().await;
    } else {
        if chunked_request && !rule.origin.disable_chunked_encoding {
            head.push_str("Transfer-Encoding: chunked\r\n");
        }
        if !is_upgrade {
            head.push_str("Connection: close\r\n");
        }
        head.push_str("\r\n");
        write_half
            .write_all(head.as_bytes())
            .await
            .map_err(|e| (502, format!("cloudflared: write origin request: {e}")))?;
        // Pump request body (chunked framing when needed).
        // For upgrades this keeps relaying raw frames.
        let mut body = request.body;
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 32 * 1024];
            loop {
                match body.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let result = if chunked_request {
                            write_chunk(&mut write_half, &buf[..n]).await
                        } else {
                            write_half.write_all(&buf[..n]).await
                        };
                        if result.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if chunked_request {
                let _ = write_half.write_all(b"0\r\n\r\n").await;
            }
            if !is_upgrade {
                let _ = write_half.shutdown().await;
            }
        });
    }
    let (status, headers, leftover) = read_http_head(&mut read_half).await?;
    let _ = shared;
    let body = framed_body(read_half, &request.method, status, &headers, leftover);
    Ok(OriginHttpResponse {
        status,
        headers: headers
            .into_iter()
            .filter(|(name, _)| !is_hop_by_hop(name))
            .collect(),
        body,
    })
}

pub(super) async fn write_chunk<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> std::io::Result<()> {
    writer
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    writer.write_all(data).await?;
    writer.write_all(b"\r\n").await
}

/// Read an HTTP response head; returns status, headers and
/// any body bytes already read past the head.
pub(super) async fn read_http_head<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), (u16, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HTTP_HEAD {
            return Err((502, "cloudflared: origin response head too large".into()));
        }
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| (502, format!("cloudflared: read origin response: {e}")))?;
        if n == 0 {
            return Err((502, "cloudflared: origin closed without a response".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let leftover = buf.split_off(head_end);
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            (
                502,
                format!("cloudflared: invalid origin status line: {status_line}"),
            )
        })?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok((status, headers, leftover))
}

pub(super) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Response body reader honoring content-length / chunked /
/// close-delimited framing. 101 and no-body statuses stream
/// raw (websocket) or empty.
pub(super) fn framed_body<R: AsyncRead + Send + Unpin + 'static>(
    reader: R,
    method: &str,
    status: u16,
    headers: &[(String, String)],
    leftover: Vec<u8>,
) -> BoxRead {
    let prefixed = PrefixedReader {
        prefix: std::io::Cursor::new(leftover),
        inner: reader,
    };
    if status == 101 {
        return Box::pin(prefixed);
    }
    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        return Box::pin(std::io::Cursor::new(Vec::new()));
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    if let Some(te) = header("transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return Box::pin(ChunkedReader::new(prefixed));
        }
    }
    if let Some(length) = header("content-length").and_then(|v| v.parse::<u64>().ok()) {
        return Box::pin(prefixed.take(length));
    }
    Box::pin(prefixed)
}

pub(super) struct PrefixedReader<R> {
    pub(super) prefix: std::io::Cursor<Vec<u8>>,
    pub(super) inner: R,
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            return std::pin::Pin::new(&mut self.prefix).poll_read(cx, buf);
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

pub(super) struct ChunkedReader<R> {
    pub(super) inner: R,
    pub(super) state: ChunkState,
    pub(super) buffer: Vec<u8>,
}

pub(super) enum ChunkState {
    SizeLine,
    Data(usize),
    Trailer,
    Done,
}

impl<R> ChunkedReader<R> {
    pub(super) fn new(inner: R) -> Self {
        Self {
            inner,
            state: ChunkState::SizeLine,
            buffer: Vec::new(),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ChunkedReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        loop {
            match self.state {
                ChunkState::Done => return Poll::Ready(Ok(())),
                ChunkState::Data(remaining) => {
                    if remaining == 0 {
                        self.state = ChunkState::Trailer;
                        continue;
                    }
                    if !self.buffer.is_empty() {
                        let take = remaining.min(self.buffer.len()).min(buf.remaining());
                        let data: Vec<u8> = self.buffer.drain(..take).collect();
                        buf.put_slice(&data);
                        self.state = ChunkState::Data(remaining - take);
                        return Poll::Ready(Ok(()));
                    }
                    // Fall through to fill the buffer.
                }
                ChunkState::SizeLine | ChunkState::Trailer => {
                    if let Some(pos) = find_subslice(&self.buffer, b"\r\n") {
                        let line: Vec<u8> = self.buffer.drain(..pos + 2).collect();
                        if matches!(self.state, ChunkState::Trailer) {
                            self.state = ChunkState::SizeLine;
                            continue;
                        }
                        let text = String::from_utf8_lossy(&line);
                        let size_text = text.trim().split(';').next().unwrap_or("0");
                        let size = usize::from_str_radix(size_text, 16).unwrap_or(0);
                        if size == 0 {
                            self.state = ChunkState::Done;
                            return Poll::Ready(Ok(()));
                        }
                        self.state = ChunkState::Data(size);
                        continue;
                    }
                    if self.buffer.len() > MAX_HTTP_HEAD {
                        self.state = ChunkState::Done;
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "chunk size line too large",
                        )));
                    }
                }
            }
            let mut storage = [0u8; 16384];
            let mut read_buf = tokio::io::ReadBuf::new(&mut storage);
            match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled().len();
                    if filled == 0 {
                        self.state = ChunkState::Done;
                        return Poll::Ready(Ok(()));
                    }
                    self.buffer.extend_from_slice(&storage[..filled]);
                }
                other => return other,
            }
        }
    }
}

/// Bidirectional relay between an edge stream and an origin
/// stream (TCP ingress / warp routing).
pub(super) async fn relay_bidirectional(
    mut edge_read: BoxRead,
    mut edge_write: BoxWrite,
    origin: BoxStream,
) {
    let (mut origin_read, mut origin_write) = tokio::io::split(origin);
    let to_origin = async {
        let _ = tokio::io::copy(&mut edge_read, &mut origin_write).await;
        let _ = origin_write.shutdown().await;
    };
    let to_edge = async {
        let _ = tokio::io::copy(&mut origin_read, &mut edge_write).await;
        let _ = edge_write.shutdown().await;
    };
    tokio::join!(to_origin, to_edge);
}
