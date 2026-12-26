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
    /// OIDC access token (token.mode=oidc): sent as RFC 6750
    /// Bearer only after a 401 Bearer challenge, retrying the
    /// request once (sing-openconnect oidc.go).
    pub(super) oidc_token: Option<String>,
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
        let response = self.request_once(request, read_body).await?;
        let Some(token) = self.oidc_token.clone() else {
            return Ok(response);
        };
        if response.status != 401
            || request_has_authorization(request)
            || !has_bearer_challenge(&response.headers_all("www-authenticate"))
        {
            return Ok(response);
        }
        // Discard the challenge body (already read when
        // read_body, still on the wire for CONNECT) and retry
        // the identical request with the Bearer token, once.
        if !read_body {
            self.discard_body(&response).await?;
        }
        let retry = insert_authorization_header(request, &token);
        self.request_once(&retry, read_body).await
    }

    /// Consume a response body that request_once left unread
    /// (read_body=false), so the connection can be reused.
    async fn discard_body(&mut self, response: &HttpResponse) -> Result<(), CoreError> {
        let mut buffered = response.rest.clone();
        buffered.extend_from_slice(&self.buffer);
        self.buffer = buffered;
        let _ = self.read_response_body(&response.headers).await?;
        Ok(())
    }

    async fn request_once(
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
        response.body = self.read_response_body(&response.headers).await?;
        Ok(response)
    }

    async fn read_response_body(
        &mut self,
        headers: &[(String, String)],
    ) -> Result<Vec<u8>, CoreError> {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let mut body = Vec::new();
        if header("transfer-encoding")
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
                if body.len() + size > MAX_HTTP_BODY {
                    return Err(msg("openconnect: response body too large"));
                }
                let chunk = self.read_exact(size).await?;
                body.extend_from_slice(&chunk);
                let _ = self.read_exact(2).await?; // CRLF
            }
        } else if let Some(length) =
            header("content-length").and_then(|value| value.parse::<usize>().ok())
        {
            if length > MAX_HTTP_BODY {
                return Err(msg("openconnect: response body too large"));
            }
            body = self.read_exact(length).await?;
        } else if header("connection").is_some_and(|value| value.eq_ignore_ascii_case("close")) {
            body = std::mem::take(&mut self.buffer);
            let mut chunk = [0u8; 16384];
            loop {
                match self.stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if body.len() + n > MAX_HTTP_BODY {
                            return Err(msg("openconnect: response body too large"));
                        }
                        body.extend_from_slice(&chunk[..n])
                    }
                    Err(_) => break,
                }
            }
        }
        Ok(body)
    }
}

fn request_has_authorization(request: &str) -> bool {
    request
        .split("\r\n\r\n")
        .next()
        .unwrap_or(request)
        .lines()
        .skip(1)
        .any(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"))
        })
}

fn insert_authorization_header(request: &str, token: &str) -> String {
    match request.find("\r\n\r\n") {
        Some(index) => format!(
            "{}\r\nAuthorization: Bearer {token}{}",
            &request[..index],
            &request[index..]
        ),
        None => format!("{request}\r\nAuthorization: Bearer {token}\r\n\r\n"),
    }
}

/// Whether any WWW-Authenticate value carries a Bearer
/// challenge (RFC 7235: comma-separated challenges, auth
/// params are token "=" value and quoted strings may contain
/// commas). A scheme token is a token at the start or after
/// a comma that is not followed by "=".
pub(super) fn has_bearer_challenge(values: &[&str]) -> bool {
    for value in values {
        let bytes = value.as_bytes();
        let mut index = 0;
        let mut at_challenge_start = true;
        while index < bytes.len() {
            // Skip separators.
            while index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b',') {
                if bytes[index] == b',' {
                    at_challenge_start = true;
                }
                index += 1;
            }
            if index >= bytes.len() {
                break;
            }
            if bytes[index] == b'"' {
                // Quoted string (auth-param value).
                index += 1;
                while index < bytes.len() && bytes[index] != b'"' {
                    if bytes[index] == b'\\' {
                        index += 1;
                    }
                    index += 1;
                }
                index = (index + 1).min(bytes.len());
                at_challenge_start = false;
                continue;
            }
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric()
                    || b"!#$%&'*+-.^_`|~".contains(&bytes[index]))
            {
                index += 1;
            }
            if index == start {
                index += 1;
                continue;
            }
            let token = &value[start..index];
            // Look ahead past whitespace for "=" (auth-param).
            let mut lookahead = index;
            while lookahead < bytes.len() && matches!(bytes[lookahead], b' ' | b'\t') {
                lookahead += 1;
            }
            let is_param = lookahead < bytes.len() && bytes[lookahead] == b'=';
            if at_challenge_start && !is_param && token.eq_ignore_ascii_case("bearer") {
                return true;
            }
            at_challenge_start = false;
        }
    }
    false
}

#[cfg(test)]
mod bearer_tests {
    use super::*;

    #[test]
    fn bearer_challenge_detection() {
        assert!(has_bearer_challenge(&["Bearer"]));
        assert!(has_bearer_challenge(&["Bearer realm=\"vpn\""]));
        assert!(has_bearer_challenge(&["Basic realm=\"x\", Bearer"]));
        assert!(has_bearer_challenge(&[
            "Digest username=\"a,b\", qop=auth, Bearer realm=\"y\""
        ]));
        assert!(has_bearer_challenge(&[
            "Basic",
            "bearer error=\"invalid_token\""
        ]));
        assert!(!has_bearer_challenge(&["Basic realm=\"Bearer\""]));
        assert!(!has_bearer_challenge(&["BearerXYZ realm=\"x\""]));
        assert!(!has_bearer_challenge(&[]));
    }

    #[test]
    fn authorization_insertion() {
        let request = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\nab";
        let retry = insert_authorization_header(request, "tok");
        assert_eq!(
            retry,
            "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\nAuthorization: Bearer tok\r\n\r\nab"
        );
        assert!(!request_has_authorization(request));
        assert!(request_has_authorization(&retry));
    }
}
