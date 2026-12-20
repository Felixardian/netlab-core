// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ================= HTTP message =================

#[derive(Debug, Clone, Default)]
pub struct HttpMessage {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpMessage {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn set_header(&mut self, name: &str, values: Vec<String>) {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        for value in values {
            self.headers.push((name.to_string(), value));
        }
    }
}

pub(crate) fn canonical_header(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

pub(crate) struct BufferedStream<S> {
    pub(crate) inner: S,
    pub(crate) buf: Vec<u8>,
}

impl<S: tokio::io::AsyncRead + Unpin> BufferedStream<S> {
    pub(crate) async fn fill_until(
        &mut self,
        needle: &[u8],
        limit: usize,
    ) -> Result<Option<usize>, CoreError> {
        loop {
            if let Some(pos) = self
                .buf
                .windows(needle.len())
                .position(|window| window == needle)
            {
                return Ok(Some(pos + needle.len()));
            }
            if self.buf.len() > limit {
                return Err(msg("http head too large"));
            }
            let mut chunk = [0u8; 8192];
            let n = self.inner.read(&mut chunk).await?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    pub(crate) async fn read_exact_buf(&mut self, count: usize) -> Result<Vec<u8>, CoreError> {
        while self.buf.len() < count {
            let mut chunk = vec![0u8; (count - self.buf.len()).max(8192)];
            let n = self.inner.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
        let take = count.min(self.buf.len());
        Ok(self.buf.drain(..take).collect())
    }

    pub(crate) async fn read_line(&mut self) -> Result<String, CoreError> {
        match self.fill_until(b"\n", 64 * 1024).await? {
            Some(end) => {
                let line: Vec<u8> = self.buf.drain(..end).collect();
                Ok(String::from_utf8_lossy(&line)
                    .trim_end_matches(['\r', '\n'])
                    .to_string())
            }
            None => Ok(String::new()),
        }
    }

    pub(crate) async fn read_body(
        &mut self,
        headers: &[(String, String)],
    ) -> Result<Vec<u8>, CoreError> {
        let get = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        if get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
            let mut body = Vec::new();
            loop {
                let line = self.read_line().await?;
                let size = usize::from_str_radix(line.split(';').next().unwrap_or("0").trim(), 16)
                    .unwrap_or(0);
                if size == 0 {
                    // Trailer lines until empty line.
                    loop {
                        if self.read_line().await?.is_empty() {
                            break;
                        }
                    }
                    break;
                }
                body.extend_from_slice(&self.read_exact_buf(size).await?);
                let _ = self.read_exact_buf(2).await?; // CRLF
            }
            return Ok(body);
        }
        if let Some(length) = get("content-length").and_then(|v| v.trim().parse::<usize>().ok()) {
            return self.read_exact_buf(length).await;
        }
        Ok(Vec::new())
    }
}

pub(crate) fn parse_head(head: &str) -> (String, Vec<(String, String)>) {
    let mut lines = head.lines();
    let first = lines.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((canonical_header(name.trim()), value.trim().to_string()));
        }
    }
    (first, headers)
}

pub(crate) async fn read_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut BufferedStream<S>,
    scheme: &str,
    authority: &str,
) -> Result<Option<HttpMessage>, CoreError> {
    let Some(head_end) = stream.fill_until(b"\r\n\r\n", 1024 * 1024).await? else {
        return Ok(None);
    };
    let head: Vec<u8> = stream.buf.drain(..head_end).collect();
    let (first, headers) = parse_head(&String::from_utf8_lossy(&head));
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    if method.is_empty() {
        return Ok(None);
    }
    let host = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| authority.to_string());
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        target
    } else {
        format!("{scheme}://{host}{target}")
    };
    let body = stream.read_body(&headers).await?;
    Ok(Some(HttpMessage {
        method,
        url,
        status: 0,
        headers,
        body,
    }))
}

pub(crate) async fn read_response<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut BufferedStream<S>,
    method: &str,
) -> Result<HttpMessage, CoreError> {
    loop {
        let Some(head_end) = stream.fill_until(b"\r\n\r\n", 1024 * 1024).await? else {
            return Err(msg("upstream closed without response"));
        };
        let head: Vec<u8> = stream.buf.drain(..head_end).collect();
        let (first, headers) = parse_head(&String::from_utf8_lossy(&head));
        let status: u16 = first
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let body = if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
            Vec::new()
        } else if headers.iter().any(|(n, _)| {
            n.eq_ignore_ascii_case("content-length") || n.eq_ignore_ascii_case("transfer-encoding")
        }) {
            stream.read_body(&headers).await?
        } else {
            // Close-delimited body.
            let mut body = std::mem::take(&mut stream.buf);
            let mut chunk = [0u8; 8192];
            loop {
                let n = stream.inner.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            body
        };
        return Ok(HttpMessage {
            method: String::new(),
            url: String::new(),
            status,
            headers,
            body,
        });
    }
}

pub(crate) fn write_message_head(message: &HttpMessage, is_request: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if is_request {
        let path = url_path_query(&message.url);
        out.extend_from_slice(format!("{} {} HTTP/1.1\r\n", message.method, path).as_bytes());
    } else {
        out.extend_from_slice(
            format!(
                "HTTP/1.1 {} {}\r\n",
                message.status,
                status_text(message.status)
            )
            .as_bytes(),
        );
    }
    for (name, value) in &message.headers {
        if option::protected_rewrite_header(name) {
            continue;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n", message.body.len()).as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

pub(crate) fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedUrl {
    pub(crate) scheme: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path_query: String,
}

pub(crate) fn parse_url(url: &str) -> Result<ParsedUrl, CoreError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| msg(format!("invalid URL {url:?}")))?;
    if scheme != "http" && scheme != "https" {
        return Err(msg(format!("invalid URL scheme {scheme:?}")));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err(msg("rewrite produced an invalid HTTP(S) URL"));
    }
    let (host, port) = split_authority(authority, if scheme == "https" { 443 } else { 80 });
    if !option::valid_host(&option::normalize_host(&host)) {
        return Err(msg("rewrite produced an invalid HTTP(S) URL"));
    }
    Ok(ParsedUrl {
        scheme: scheme.to_string(),
        host,
        port,
        path_query: if path.is_empty() {
            "/".into()
        } else {
            path.to_string()
        },
    })
}

pub(crate) fn split_authority(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            (host.to_string(), port.parse().unwrap_or(default_port))
        }
        _ => (authority.to_string(), default_port),
    }
}

pub(crate) fn url_path_query(url: &str) -> String {
    parse_url(url)
        .map(|u| u.path_query)
        .unwrap_or_else(|_| "/".into())
}

pub(crate) fn authority_of(url: &ParsedUrl) -> String {
    let host = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    let default = if url.scheme == "https" { 443 } else { 80 };
    if url.port == default {
        host
    } else {
        format!("{host}:{}", url.port)
    }
}
