//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

pub(super) const DEFAULT_USER_AGENT: &str = "AnyConnect-compatible OpenConnect VPN Agent v9.21";
pub(super) const DEFAULT_VERSION: &str = "v9.21";

pub(super) struct ServerUrl {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) path: String,
}

pub(super) fn parse_server(server: &str) -> Result<ServerUrl, CoreError> {
    let rest = server
        .strip_prefix("https://")
        .unwrap_or(server)
        .trim_end_matches('/');
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') || authority.contains('?') || authority.contains('#') {
        return Err(msg(
            "openconnect: server URL userinfo/query/fragment unsupported",
        ));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or_else(|| msg("openconnect: invalid server URL"))?;
        let host = stripped[..end].to_string();
        let port = stripped[end + 1..]
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| msg("openconnect: invalid server port"))?
            .unwrap_or(443);
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| msg("openconnect: invalid server port"))?,
            ),
            None => (authority.to_string(), 443),
        }
    };
    if host.is_empty() {
        return Err(msg("openconnect: missing server host"));
    }
    Ok(ServerUrl { host, port, path })
}

pub(super) fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub(super) fn xml_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Extract inner text of the first `<tag ...>...</tag>`.
pub(super) fn xml_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let after = &xml[start + open.len()..];
    let gt = after.find('>')?;
    if after[..gt].ends_with('/') {
        return Some(String::new());
    }
    let body = &after[gt + 1..];
    let end = body.find(&format!("</{tag}>"))?;
    Some(xml_unescape(body[..end].trim()))
}

pub(super) fn xml_attr(tag_text: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let start = tag_text.find(&needle)? + needle.len();
    let end = tag_text[start..].find('"')? + start;
    Some(xml_unescape(&tag_text[start..end]))
}

pub(super) const MAX_HTTP_BODY: usize = 16 << 20;

pub(super) struct HttpResponse {
    pub(super) status: u16,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
    /// Bytes read past the header terminator (CSTP frames for
    /// CONNECT, body start otherwise).
    pub(super) rest: Vec<u8>,
}

impl HttpResponse {
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub(super) fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

pub(super) struct HttpConn {
    pub(super) stream: BoxStream,
    pub(super) buffer: Vec<u8>,
    /// DTLS PSK from the CSTP TLS exporter
    /// (EXPORTER-openconnect-psk), when DTLS is enabled.
    pub(super) dtls_psk: Option<Vec<u8>>,
}

impl HttpConn {
    pub(super) async fn read_more(&mut self) -> Result<usize, CoreError> {
        let mut chunk = [0u8; 16384];
        let n = self
            .stream
            .read(&mut chunk)
            .await
            .map_err(|e| msg(format!("openconnect: read: {e}")))?;
        if n == 0 {
            return Err(msg("openconnect: connection closed"));
        }
        self.buffer.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    pub(super) async fn read_until(&mut self, needle: &[u8]) -> Result<Vec<u8>, CoreError> {
        loop {
            if let Some(index) = self
                .buffer
                .windows(needle.len())
                .position(|window| window == needle)
            {
                let out = self.buffer[..index].to_vec();
                self.buffer.drain(..index + needle.len());
                return Ok(out);
            }
            if self.buffer.len() > 1 << 20 {
                return Err(msg("openconnect: response headers too large"));
            }
            self.read_more().await?;
        }
    }

    pub(super) async fn read_exact(&mut self, count: usize) -> Result<Vec<u8>, CoreError> {
        while self.buffer.len() < count {
            self.read_more().await?;
        }
        Ok(self.buffer.drain(..count).collect())
    }

    pub(super) async fn request(
        &mut self,
        request: &str,
        read_body: bool,
    ) -> Result<HttpResponse, CoreError> {
        self.stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| msg(format!("openconnect: write: {e}")))?;
        let head = self.read_until(b"\r\n\r\n").await?;
        let head = String::from_utf8_lossy(&head).into_owned();
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or_default();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| msg(format!("openconnect: invalid status line: {status_line}")))?;
        let mut headers = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_string(), value.trim().to_string()));
            }
        }
        let mut response = HttpResponse {
            status,
            headers,
            body: Vec::new(),
            rest: Vec::new(),
        };
        if !read_body {
            response.rest = std::mem::take(&mut self.buffer);
            return Ok(response);
        }
        if response
            .header("transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            loop {
                let size_line = self.read_until(b"\r\n").await?;
                let size_text = String::from_utf8_lossy(&size_line);
                let size =
                    usize::from_str_radix(size_text.trim().split(';').next().unwrap_or("0"), 16)
                        .map_err(|_| msg("openconnect: invalid chunk size"))?;
                if size == 0 {
                    // Trailer part ends with an empty line.
                    let _ = self.read_until(b"\r\n").await;
                    break;
                }
                if response.body.len() + size > MAX_HTTP_BODY {
                    return Err(msg("openconnect: response body too large"));
                }
                let chunk = self.read_exact(size).await?;
                response.body.extend_from_slice(&chunk);
                let _ = self.read_exact(2).await?; // CRLF
            }
        } else if let Some(length) = response
            .header("content-length")
            .and_then(|value| value.parse::<usize>().ok())
        {
            if length > MAX_HTTP_BODY {
                return Err(msg("openconnect: response body too large"));
            }
            response.body = self.read_exact(length).await?;
        } else if response
            .header("connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("close"))
        {
            response.body = std::mem::take(&mut self.buffer);
            let mut chunk = [0u8; 16384];
            loop {
                match self.stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if response.body.len() + n > MAX_HTTP_BODY {
                            return Err(msg("openconnect: response body too large"));
                        }
                        response.body.extend_from_slice(&chunk[..n])
                    }
                    Err(_) => break,
                }
            }
        }
        Ok(response)
    }
}
