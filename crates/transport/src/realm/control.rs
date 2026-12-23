//! Split from `realm.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- control client (control.go) ----

/// Dial closure: (host, port, https) -> connected stream
/// (TLS already wrapped for https). Caller resolves the
/// http_client detour/TLS/resolver semantics.
pub type ControlDial = Arc<
    dyn Fn(String, u16, bool) -> Pin<Box<dyn Future<Output = Result<BoxStream, CoreError>> + Send>>
        + Send
        + Sync,
>;

pub struct ControlClient {
    pub(super) scheme: String,
    pub(super) authority: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) base_path: String,
    pub(super) token: String,
    pub(super) dial: ControlDial,
    pub(super) headers: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct Registration {
    pub session_id: String,
    pub ttl: i64,
}

#[derive(Debug, Clone)]
pub struct ConnectOutcome {
    pub addresses: Vec<SocketAddr>,
    pub metadata: PunchMetadata,
}

pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn hex_decode(text: &str) -> Result<Vec<u8>, CoreError> {
    if !text.len().is_multiple_of(2) {
        return Err(msg("encoding/hex: odd length hex string"));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| msg("encoding/hex: invalid byte"))
        })
        .collect()
}

pub(super) fn decode_wire_metadata(
    nonce_hex: &str,
    obfs_hex: &str,
) -> Result<PunchMetadata, CoreError> {
    let nonce = hex_decode(nonce_hex).map_err(|e| msg(format!("decode nonce: {e}")))?;
    if nonce.len() != 16 {
        return Err(msg(format!("invalid nonce length: {}", nonce.len())));
    }
    let obfs = hex_decode(obfs_hex).map_err(|e| msg(format!("decode obfs: {e}")))?;
    if obfs.len() != 32 {
        return Err(msg(format!("invalid obfs length: {}", obfs.len())));
    }
    Ok(PunchMetadata {
        nonce: nonce.try_into().unwrap(),
        obfuscation_key: obfs.try_into().unwrap(),
    })
}

pub(super) fn parse_addresses(value: &serde_json::Value) -> Vec<SocketAddr> {
    value
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|item| item.as_str())
                .filter_map(|text| text.parse::<SocketAddr>().ok())
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn addresses_json(addresses: &[SocketAddr]) -> serde_json::Value {
    serde_json::Value::Array(
        addresses
            .iter()
            .map(|a| serde_json::Value::String(a.to_string()))
            .collect(),
    )
}

pub(super) struct HttpResponse {
    pub(super) status: u16,
    pub(super) body: Vec<u8>,
    pub(super) stream: Option<BoxStream>,
    pub(super) rest: Vec<u8>,
    pub(super) chunked: bool,
}

impl ControlClient {
    pub fn new(server_url: &str, token: &str, dial: ControlDial) -> Result<Self, CoreError> {
        if server_url.is_empty() {
            return Err(msg("control server URL is required"));
        }
        let server_url = server_url.trim_end_matches('/').to_string();
        let (scheme, rest) = server_url
            .split_once("://")
            .ok_or_else(|| msg(format!("parse realm server_url: {server_url}")))?;
        let scheme = scheme.to_string();
        let rest = rest.to_string();
        let rest = rest.as_str();
        let (authority, base_path) = match rest.find('/') {
            Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
            None => (rest.to_string(), String::new()),
        };
        let authority = authority
            .rsplit_once('@')
            .map(|(_, host)| host.to_string())
            .unwrap_or(authority);
        let default_port = if scheme == "https" { 443 } else { 80 };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') || host.starts_with('[') => (
                host.trim_matches(['[', ']']).to_string(),
                port.parse().unwrap_or(default_port),
            ),
            _ => (authority.clone(), default_port),
        };
        if host.is_empty() {
            return Err(msg("missing host in realm server_url"));
        }
        Ok(Self {
            scheme,
            authority,
            host,
            port,
            base_path,
            token: token.to_string(),
            dial,
            headers: Vec::new(),
        })
    }

    /// http_client headers (option/http.go Headers).
    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers = headers;
        self
    }

    pub(super) fn realm_path(&self, realm_id: &str, sub: &str) -> String {
        format!("{}/v1/{}{}", self.base_path, percent_escape(realm_id), sub)
    }

    pub(super) async fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<&serde_json::Value>,
        accept_sse: bool,
    ) -> Result<HttpResponse, CoreError> {
        let mut stream = (self.dial)(self.host.clone(), self.port, self.scheme == "https").await?;
        let body_bytes = body.map(|b| serde_json::to_vec(b).unwrap_or_default());
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.authority
        );
        if body_bytes.is_some() {
            request.push_str("Content-Type: application/json\r\n");
        }
        if !token.is_empty() {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if accept_sse {
            request.push_str("Accept: text/event-stream\r\n");
        }
        for (key, value) in &self.headers {
            if !key.eq_ignore_ascii_case("host")
                && !key.eq_ignore_ascii_case("authorization")
                && !key.eq_ignore_ascii_case("content-length")
            {
                request.push_str(&format!("{key}: {value}\r\n"));
            }
        }
        if let Some(bytes) = &body_bytes {
            request.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await?;
        if let Some(bytes) = &body_bytes {
            stream.write_all(bytes).await?;
        }
        // Read head.
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(msg("control: unexpected EOF"));
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > 64 * 1024 {
                return Err(msg("control: response head too large"));
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| msg("control: bad status line"))?;
        let header = |name: &str| -> Option<String> {
            head.lines().skip(1).find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_string())
            })
        };
        let chunked =
            header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let rest = buf[head_end..].to_vec();
        if accept_sse && (200..300).contains(&status) {
            return Ok(HttpResponse {
                status,
                body: Vec::new(),
                stream: Some(stream),
                rest,
                chunked,
            });
        }
        let mut body = rest;
        if chunked {
            loop {
                match decode_chunked(&body) {
                    Some(decoded) => {
                        body = decoded;
                        break;
                    }
                    None => {
                        let n = stream.read(&mut chunk).await?;
                        if n == 0 {
                            body = decode_chunked(&body).unwrap_or_default();
                            break;
                        }
                        body.extend_from_slice(&chunk[..n]);
                    }
                }
            }
        } else if let Some(length) = header("content-length").and_then(|v| v.parse::<usize>().ok())
        {
            while body.len() < length {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            body.truncate(length);
        } else {
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
                if body.len() > 1024 * 1024 {
                    break;
                }
            }
        }
        Ok(HttpResponse {
            status,
            body,
            stream: None,
            rest: Vec::new(),
            chunked: false,
        })
    }

    pub(super) async fn do_json(
        &self,
        method: &str,
        realm_id: &str,
        sub: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> Result<Option<serde_json::Value>, CoreError> {
        let path = self.realm_path(realm_id, sub);
        let response = self
            .request(method, &path, token, body.as_ref(), false)
            .await?;
        check_status(response.status, &response.body)?;
        if response.body.is_empty() {
            return Ok(None);
        }
        let value: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|e| msg(format!("decode response: {e}")))?;
        Ok(Some(value))
    }

    pub async fn register(
        &self,
        realm_id: &str,
        addresses: &[SocketAddr],
    ) -> Result<Registration, CoreError> {
        let value = self
            .do_json(
                "POST",
                realm_id,
                "",
                &self.token.clone(),
                Some(serde_json::json!({"addresses": addresses_json(addresses)})),
            )
            .await
            .map_err(|e| msg(format!("register: {e}")))?;
        let value = value.unwrap_or_default();
        Ok(Registration {
            session_id: value["session_id"].as_str().unwrap_or_default().to_string(),
            ttl: value["ttl"].as_i64().unwrap_or(0),
        })
    }

    pub async fn deregister(&self, realm_id: &str, session_token: &str) -> Result<(), CoreError> {
        self.do_json("DELETE", realm_id, "", session_token, None)
            .await
            .map_err(|e| msg(format!("deregister: {e}")))?;
        Ok(())
    }

    pub async fn heartbeat(
        &self,
        realm_id: &str,
        session_token: &str,
        addresses: Option<&[SocketAddr]>,
    ) -> Result<i64, CoreError> {
        let body = match addresses {
            Some(addresses) => serde_json::json!({"addresses": addresses_json(addresses)}),
            None => serde_json::json!({}),
        };
        let value = self
            .do_json("POST", realm_id, "/heartbeat", session_token, Some(body))
            .await
            .map_err(|e| msg(format!("heartbeat: {e}")))?;
        Ok(value.as_ref().and_then(|v| v["ttl"].as_i64()).unwrap_or(0))
    }

    pub async fn connect(
        &self,
        realm_id: &str,
        addresses: &[SocketAddr],
        metadata: &PunchMetadata,
    ) -> Result<ConnectOutcome, CoreError> {
        let value = self
            .do_json(
                "POST",
                realm_id,
                "/connect",
                &self.token.clone(),
                Some(serde_json::json!({
                    "addresses": addresses_json(addresses),
                    "nonce": hex_encode(&metadata.nonce),
                    "obfs": hex_encode(&metadata.obfuscation_key),
                })),
            )
            .await
            .map_err(|e| msg(format!("connect: {e}")))?;
        let value = value.unwrap_or_default();
        let metadata = decode_wire_metadata(
            value["nonce"].as_str().unwrap_or_default(),
            value["obfs"].as_str().unwrap_or_default(),
        )
        .map_err(|e| msg(format!("decode connect response metadata: {e}")))?;
        Ok(ConnectOutcome {
            addresses: parse_addresses(&value["addresses"]),
            metadata,
        })
    }

    pub async fn connect_response(
        &self,
        realm_id: &str,
        session_token: &str,
        nonce_hex: &str,
        addresses: &[SocketAddr],
    ) -> Result<(), CoreError> {
        let sub = format!("/connects/{}", percent_escape(nonce_hex));
        self.do_json(
            "POST",
            realm_id,
            &sub,
            session_token,
            Some(serde_json::json!({"addresses": addresses_json(addresses)})),
        )
        .await
        .map_err(|e| msg(format!("connect response: {e}")))?;
        Ok(())
    }

    pub async fn events(
        &self,
        realm_id: &str,
        session_token: &str,
    ) -> Result<EventStream, CoreError> {
        let path = self.realm_path(realm_id, "/events");
        let response = self
            .request("GET", &path, session_token, None, true)
            .await
            .map_err(|e| msg(format!("open event stream: {e}")))?;
        if !(200..300).contains(&response.status) {
            // SSE error body was not read; status alone.
            return Err(status_error(response.status, &[]));
        }
        Ok(EventStream {
            stream: response.stream.unwrap(),
            buffer: response.rest,
            chunked: response.chunked,
            chunk_rest: Vec::new(),
        })
    }
}

pub(super) fn percent_escape(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub(super) fn status_error(status: u16, body: &[u8]) -> CoreError {
    let value: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let code = value["error"].as_str().unwrap_or_default();
    let message = value["message"].as_str().unwrap_or_default();
    if message.is_empty() {
        msg(format!("control {status}/{code}"))
    } else {
        msg(format!("control {status}/{code}: {message}"))
    }
}

pub(super) fn check_status(status: u16, body: &[u8]) -> Result<(), CoreError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    Err(status_error(status, &body[..body.len().min(64 * 1024)]))
}

pub(super) fn decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// SSE event stream (control.go EventStream.Next): only
/// `event: punch` with decodable metadata is yielded.
pub struct EventStream {
    pub(super) stream: BoxStream,
    pub(super) buffer: Vec<u8>,
    pub(super) chunked: bool,
    pub(super) chunk_rest: Vec<u8>,
}

impl EventStream {
    pub(super) async fn read_more(&mut self) -> Result<bool, CoreError> {
        let mut chunk = [0u8; 4096];
        let n = self
            .stream
            .read(&mut chunk)
            .await
            .map_err(|e| msg(format!("read event stream: {e}")))?;
        if n == 0 {
            return Ok(false);
        }
        if self.chunked {
            self.chunk_rest.extend_from_slice(&chunk[..n]);
            // Decode complete chunks incrementally.
            while let Some(line_end) = self.chunk_rest.windows(2).position(|w| w == b"\r\n") {
                let Ok(size_text) = std::str::from_utf8(&self.chunk_rest[..line_end]) else {
                    break;
                };
                let Ok(size) =
                    usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                else {
                    break;
                };
                if size == 0 {
                    self.chunk_rest.clear();
                    return Ok(false);
                }
                if self.chunk_rest.len() < line_end + 2 + size + 2 {
                    break;
                }
                let data: Vec<u8> = self.chunk_rest[line_end + 2..line_end + 2 + size].to_vec();
                self.chunk_rest.drain(..line_end + 2 + size + 2);
                self.buffer.extend_from_slice(&data);
            }
        } else {
            self.buffer.extend_from_slice(&chunk[..n]);
        }
        Ok(true)
    }

    pub(super) async fn next_line(&mut self) -> Result<Option<String>, CoreError> {
        loop {
            if let Some(pos) = self.buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=pos).collect();
                return Ok(Some(
                    String::from_utf8_lossy(&line)
                        .trim_end_matches(['\r', '\n'])
                        .to_string(),
                ));
            }
            if !self.read_more().await? {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                let line = String::from_utf8_lossy(&self.buffer).into_owned();
                self.buffer.clear();
                return Ok(Some(line));
            }
        }
    }

    pub async fn next_event(&mut self) -> Result<Option<ConnectOutcome>, CoreError> {
        let mut event_type = String::new();
        let mut data = String::new();
        loop {
            let Some(line) = self.next_line().await? else {
                return Ok(None);
            };
            if line.is_empty() {
                if event_type == "punch" && !data.is_empty() {
                    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&data) {
                        if let Ok(metadata) = decode_wire_metadata(
                            value["nonce"].as_str().unwrap_or_default(),
                            value["obfs"].as_str().unwrap_or_default(),
                        ) {
                            return Ok(Some(ConnectOutcome {
                                addresses: parse_addresses(&value["addresses"]),
                                metadata,
                            }));
                        }
                    }
                }
                event_type.clear();
                data.clear();
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let Some((field, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match field {
                "event" => event_type = value.to_string(),
                "data" => {
                    if !data.is_empty() {
                        data.push('\n');
                    }
                    data.push_str(value);
                }
                _ => {}
            }
        }
    }
}
