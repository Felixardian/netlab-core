// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- ccm/ocm (SBR `service/ccm`, `service/ocm`) ----

pub(crate) struct CredentialProxy {
    pub(crate) kind: String,
    pub(crate) tag: String,
    pub(crate) credential_path: String,
    pub(crate) users: Vec<(String, String)>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) detour: Option<String>,
    /// Test/host override of the upstream base URL; empty means
    /// the official fixed upstream.
    pub(crate) upstream_override: Mutex<Option<String>>,
    /// Usage accounting when usages_path is configured and
    /// loaded (a corrupt file disables it, official Load).
    pub(crate) usage: Option<Arc<UsageTracker>>,
    /// Credentials read once at Start (service.go Start
    /// platformReadCredentials); refreshed in place when the
    /// OAuth token nears expiry (credential.go needsRefresh).
    pub(crate) credentials: Mutex<Option<serde_json::Value>>,
}

impl CredentialProxy {
    pub(crate) fn log_tag(&self) -> String {
        common::instance_log_tag("service", &self.kind, &self.tag)
    }
    pub(crate) fn default_credential_path(&self) -> String {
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
    pub(crate) fn credential_path_opt(&self) -> Option<String> {
        if self.credential_path.is_empty() {
            None
        } else {
            Some(self.credential_path.clone())
        }
    }

    pub(crate) fn load_credentials(&self) -> Result<serde_json::Value, String> {
        let path = self.default_credential_path();
        let raw =
            std::fs::read_to_string(&path).map_err(|e| format!("read credentials {path}: {e}"))?;
        serde_json::from_str(&raw).map_err(|e| e.to_string())
    }

    /// (access token, account id, api-key mode)
    pub(crate) fn access_token(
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

    pub(crate) fn cached_credentials(&self) -> Option<serde_json::Value> {
        self.credentials.lock().unwrap().clone()
    }

    pub(crate) fn api_key_mode_cached(&self) -> bool {
        self.kind == "ocm"
            && self
                .cached_credentials()
                .is_some_and(|c| !c["OPENAI_API_KEY"].as_str().unwrap_or_default().is_empty())
    }

    /// credential.go needsRefresh: ccm expiresAt within the
    /// 60s buffer; ocm last_refresh at least 8 days old (or
    /// absent) with a refresh token and no API key.
    pub(crate) fn needs_refresh(&self, credentials: &serde_json::Value) -> bool {
        if self.kind == "ccm" {
            let expires_at = credentials["claudeAiOauth"]["expiresAt"]
                .as_i64()
                .unwrap_or(0);
            expires_at != 0 && (unix_now() as i64) * 1000 >= expires_at - 60_000
        } else {
            if !credentials["OPENAI_API_KEY"]
                .as_str()
                .unwrap_or_default()
                .is_empty()
            {
                return false;
            }
            if credentials["tokens"]["refresh_token"]
                .as_str()
                .unwrap_or_default()
                .is_empty()
            {
                return false;
            }
            match credentials["last_refresh"]
                .as_str()
                .and_then(rfc3339_to_unix)
            {
                None => true,
                Some(last) => unix_now() as i64 - last >= 8 * 24 * 3600,
            }
        }
    }

    /// getAccessToken (service.go): refresh + persist when
    /// needed, else the cached token.
    pub(crate) async fn access_token_refresh(
        &self,
        engine: &Arc<ServiceManager>,
    ) -> Result<(String, String, bool), String> {
        let credentials = match self.cached_credentials() {
            Some(c) => c,
            None => {
                let loaded = self.load_credentials()?;
                *self.credentials.lock().unwrap() = Some(loaded.clone());
                loaded
            }
        };
        if !self.needs_refresh(&credentials) {
            return self.access_token(&credentials);
        }
        let refreshed = self.refresh_credentials(engine, &credentials).await?;
        *self.credentials.lock().unwrap() = Some(refreshed.clone());
        // platformWriteCredentials: 0600, indent 2; a persist
        // failure only warns upstream.
        let path = self.default_credential_path();
        let encoded = serde_json::to_vec_pretty(&refreshed).unwrap_or_default();
        if let Err(e) = std::fs::write(&path, encoded) {
            engine.log_tagged(
                LogLevel::Warn,
                &self.log_tag(),
                format!("persist refreshed token: {e}"),
            );
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
        }
        self.access_token(&refreshed)
    }

    pub(crate) async fn refresh_credentials(
        &self,
        engine: &Arc<ServiceManager>,
        credentials: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        // credential.go refreshToken request shapes.
        let (refresh_token, client_id, token_base, token_path, scope) = if self.kind == "ccm" {
            (
                credentials["claudeAiOauth"]["refreshToken"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                "9d1c250a-e61b-44d9-88ed-5944d1962f5e",
                "https://console.anthropic.com",
                "/v1/oauth/token",
                None,
            )
        } else {
            (
                credentials["tokens"]["refresh_token"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                "app_EMoamEEZ73f0CkXaXp7hrann",
                "https://auth.openai.com",
                "/oauth/token",
                Some("openid profile email"),
            )
        };
        if refresh_token.is_empty() {
            return Err("refresh token is empty".into());
        }
        let mut payload = serde_json::json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
        });
        if let Some(scope) = scope {
            payload["scope"] = serde_json::json!(scope);
        }
        let body = serde_json::to_vec(&payload).unwrap_or_default();
        // A host/test upstream override also serves the token
        // endpoint so refresh is testable offline.
        let base = self
            .upstream_override
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| token_base.to_string());
        let (mut upstream, host, base_path) = dial_upstream(engine, self, &base)
            .await
            .map_err(|e| e.to_string())?;
        let head = format!(
            "POST {base_path}{token_path} HTTP/1.1\r\nHost: {host}\r\n             Content-Type: application/json\r\nAccept: application/json\r\n             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        upstream
            .write_all(head.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        upstream.write_all(&body).await.map_err(|e| e.to_string())?;
        let _ = upstream.flush().await;
        let (status, headers, rest) = read_proxy_response_head(&mut upstream)
            .await
            .ok_or("refresh failed: no response")?;
        let (mode, remaining) = if proxy_header(&headers, "transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            (ProxyBodyMode::Chunked, None)
        } else if let Some(length) =
            proxy_header(&headers, "content-length").and_then(|v| v.parse::<usize>().ok())
        {
            (ProxyBodyMode::Length, Some(length))
        } else {
            (ProxyBodyMode::Eof, None)
        };
        let mut decoder = ProxyBodyDecoder::new(rest, mode, remaining);
        let mut response_body = Vec::new();
        while let Some(chunk) = decoder.next_piece(&mut upstream).await {
            response_body.extend_from_slice(&chunk);
            if response_body.len() > 1024 * 1024 {
                break;
            }
        }
        if status != 200 {
            return Err(format!(
                "refresh failed: {status} {}",
                String::from_utf8_lossy(&response_body)
            ));
        }
        let token: serde_json::Value =
            serde_json::from_slice(&response_body).map_err(|e| format!("decode response: {e}"))?;
        let mut refreshed = credentials.clone();
        if self.kind == "ccm" {
            let oauth = &mut refreshed["claudeAiOauth"];
            oauth["accessToken"] = token["access_token"].clone();
            if !token["refresh_token"]
                .as_str()
                .unwrap_or_default()
                .is_empty()
            {
                oauth["refreshToken"] = token["refresh_token"].clone();
            }
            let expires_in = token["expires_in"].as_i64().unwrap_or(0);
            oauth["expiresAt"] = serde_json::json!((unix_now() as i64) * 1000 + expires_in * 1000);
        } else {
            if refreshed["tokens"].is_null() {
                refreshed["tokens"] = serde_json::json!({});
            }
            for (from, to) in [
                ("id_token", "id_token"),
                ("access_token", "access_token"),
                ("refresh_token", "refresh_token"),
            ] {
                if !token[from].as_str().unwrap_or_default().is_empty() {
                    refreshed["tokens"][to] = token[from].clone();
                }
            }
            refreshed["last_refresh"] = serde_json::json!(unix_to_rfc3339(unix_now() as i64));
        }
        Ok(refreshed)
    }

    pub(crate) fn upstream_base(&self, api_key_mode: bool) -> String {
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

pub(crate) fn is_hop_by_hop(name: &str) -> bool {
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

pub(crate) async fn write_proxy_error(
    stream: &mut BoxStream,
    status: u16,
    error_type: &str,
    message: &str,
) {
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
pub(crate) async fn dial_upstream(
    engine: &Arc<ServiceManager>,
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
    let stream = engine
        .host()
        .dial_detour(proxy.detour.as_deref(), &target)
        .await?;
    if scheme == "https" {
        let tls = common::TlsOptions {
            enabled: true,
            server_name: Some(host.clone()),
            alpn: vec!["http/1.1".into()],
            ..Default::default()
        };
        let config = tls::tls::tls_tcp_client_config(&tls, &host, None)?;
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

/// Incremental HTTP/1.1 response body framing decoder
/// (chunked / content-length / read-to-EOF) for the tracked
/// proxy path; the untracked path relays raw bytes.
pub(crate) struct ProxyBodyDecoder {
    pub(crate) buffered: Vec<u8>,
    pub(crate) mode: ProxyBodyMode,
    /// Chunked: bytes left in current chunk (None between
    /// chunks). Length: bytes left in body.
    pub(crate) remaining: Option<usize>,
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum ProxyBodyMode {
    Chunked,
    Length,
    Eof,
    Done,
}

impl ProxyBodyDecoder {
    pub(crate) fn new(buffered: Vec<u8>, mode: ProxyBodyMode, remaining: Option<usize>) -> Self {
        Self {
            buffered,
            mode,
            remaining,
        }
    }

    pub(crate) async fn fill(&mut self, upstream: &mut BoxStream) -> bool {
        let mut chunk = [0u8; 16384];
        match upstream.read(&mut chunk).await {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                self.buffered.extend_from_slice(&chunk[..n]);
                true
            }
        }
    }

    /// Next decoded body piece; None at end of body.
    pub(crate) async fn next_piece(&mut self, upstream: &mut BoxStream) -> Option<Vec<u8>> {
        loop {
            match self.mode {
                ProxyBodyMode::Done => return None,
                ProxyBodyMode::Eof => {
                    if !self.buffered.is_empty() {
                        return Some(std::mem::take(&mut self.buffered));
                    }
                    if !self.fill(upstream).await {
                        self.mode = ProxyBodyMode::Done;
                        return None;
                    }
                }
                ProxyBodyMode::Length => {
                    let remaining = self.remaining.unwrap_or(0);
                    if remaining == 0 {
                        self.mode = ProxyBodyMode::Done;
                        return None;
                    }
                    if self.buffered.is_empty() && !self.fill(upstream).await {
                        self.mode = ProxyBodyMode::Done;
                        return None;
                    }
                    let take = remaining.min(self.buffered.len());
                    self.remaining = Some(remaining - take);
                    return Some(self.buffered.drain(..take).collect());
                }
                ProxyBodyMode::Chunked => match self.remaining {
                    None => {
                        // Chunk-size line.
                        let line_end = loop {
                            if let Some(pos) = self.buffered.windows(2).position(|w| w == b"\r\n") {
                                break pos;
                            }
                            if !self.fill(upstream).await {
                                self.mode = ProxyBodyMode::Done;
                                return None;
                            }
                        };
                        let line = String::from_utf8_lossy(&self.buffered[..line_end]).into_owned();
                        self.buffered.drain(..line_end + 2);
                        let size = usize::from_str_radix(
                            line.split(';').next().unwrap_or_default().trim(),
                            16,
                        )
                        .unwrap_or(0);
                        if size == 0 {
                            self.mode = ProxyBodyMode::Done;
                            return None;
                        }
                        self.remaining = Some(size);
                    }
                    Some(0) => {
                        // Trailing CRLF after chunk data.
                        while self.buffered.len() < 2 {
                            if !self.fill(upstream).await {
                                break;
                            }
                        }
                        let skip = self.buffered.len().min(2);
                        self.buffered.drain(..skip);
                        self.remaining = None;
                    }
                    Some(remaining) => {
                        if self.buffered.is_empty() && !self.fill(upstream).await {
                            self.mode = ProxyBodyMode::Done;
                            return None;
                        }
                        let take = remaining.min(self.buffered.len());
                        self.remaining = Some(remaining - take);
                        return Some(self.buffered.drain(..take).collect());
                    }
                },
            }
        }
    }
}

/// Read an upstream HTTP/1.1 response head; returns status,
/// headers (lower-cased names, in order) and leftover bytes.
pub(crate) async fn read_proxy_response_head(
    upstream: &mut BoxStream,
) -> Option<(u16, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match upstream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let status: u16 = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Some((status, headers, buf[header_end..].to_vec()))
}

pub(crate) fn proxy_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

pub(crate) fn decompress_proxy_body(encoding: &str, body: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    match encoding.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => {
            flate2::read::GzDecoder::new(body)
                .read_to_end(&mut out)
                .ok()?;
        }
        "deflate" => {
            flate2::read::ZlibDecoder::new(body)
                .read_to_end(&mut out)
                .ok()?;
        }
        "br" => {
            brotli::Decompressor::new(body, 8192)
                .read_to_end(&mut out)
                .ok()?;
        }
        "zstd" => {
            zstd::stream::read::Decoder::new(body)
                .ok()?
                .read_to_end(&mut out)
                .ok()?;
        }
        _ => return None,
    }
    Some(out)
}
