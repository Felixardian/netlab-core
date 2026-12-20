// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) fn providers_json(&self) -> Value {
        // providers.go getProviders shape (panel subset).
        let mut providers = Map::new();
        for provider in &self.options.providers {
            let vehicle = match &provider.kind {
                option::ProviderKind::Remote { .. } => "HTTP",
                option::ProviderKind::Local { .. } => "File",
                option::ProviderKind::Inline { .. } => "Compatible",
            };
            // provider.go providerInfo: updatedAt is the
            // provider's real UpdatedAt, subscriptionInfo is
            // present when the remote provider has one.
            let updated_at = self
                .provider_updated_at(&provider.tag)
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            // provider.go providerInfo.proxies: the provider's own
            // nodes. group_members(provider.tag) was wrong here —
            // a provider tag is not a group outbound, so it always
            // returned empty and panels showed 0/0.
            let members = self.provider_nodes(&provider.tag);
            let proxies: Vec<Value> = members
                .iter()
                .filter_map(|tag| self.proxy_info_json(tag))
                .collect();
            // providerInfo.testUrl: the health-check URL panels
            // probe with; empty made panel delay tests no-ops.
            let test_url = match &provider.kind {
                option::ProviderKind::Remote { health_check, .. }
                | option::ProviderKind::Local { health_check, .. }
                | option::ProviderKind::Inline { health_check, .. } => health_check
                    .url
                    .clone()
                    .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into()),
            };
            let mut info = json!({
                "name": provider.tag,
                "type": "Proxy",
                "vehicleType": vehicle,
                "updatedAt": jiff::Timestamp::from_second(updated_at).map(|t| t.to_string()).unwrap_or_default(),
                "proxies": proxies,
                "testUrl": test_url,
                "expectedStatus": "",
            });
            if let Some(sub) = self.provider_subscription_info(&provider.tag) {
                info["subscriptionInfo"] = json!({
                    "Upload": sub.upload,
                    "Download": sub.download,
                    "Total": sub.total,
                    "Expire": sub.expire,
                });
            }
            providers.insert(provider.tag.clone(), info);
        }
        json!({"providers": providers})
    }

    pub(crate) async fn handle_provider(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        rest: &str,
    ) {
        // provider.go: chi /{name}[/healthcheck] +
        // getEscapeParam; provider tags may contain '/'
        // (percent-encoded by panels, decoded with our path).
        // Prefer a whole-rest known tag, then a known tag
        // before a trailing /healthcheck, over splitting at
        // the first '/' (which 404'd slash tags).
        let known = |tag: &str| self.options.providers.iter().any(|p| p.tag == tag);
        let (name, sub) = if known(rest) {
            (rest, None)
        } else if let Some(name) = rest.strip_suffix("/healthcheck").filter(|name| known(name)) {
            (name, Some("healthcheck"))
        } else {
            match rest.split_once('/') {
                Some((name, sub)) => (name, Some(sub)),
                None => (rest, None),
            }
        };
        let exists = self.options.providers.iter().any(|p| p.tag == name);
        if !exists {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        match (request.method.as_str(), sub) {
            ("GET", None) => {
                let value = self
                    .providers_json()
                    .get("providers")
                    .and_then(|p| p.get(name))
                    .cloned()
                    .unwrap_or(Value::Null);
                self.respond_json(stream, api, 200, value).await;
            }
            ("PUT", None) => match self.refresh_provider(name).await {
                Ok(()) => self.respond(stream, api, 204, "text/plain", b"", "").await,
                Err(e) => self.respond_error(stream, api, 503, &e.to_string()).await,
            },
            ("GET", Some("healthcheck")) => {
                // provider.go healthcheck: actually probe every
                // node (delays land in history, which panels
                // count as alive x/y). Returning 204 without
                // probing left providers at 0/N forever.
                match self.provider_health_check(name).await {
                    Ok(_) => self.respond(stream, api, 204, "text/plain", b"", "").await,
                    Err(e) => self.respond_error(stream, api, 503, &e.to_string()).await,
                }
            }
            (_, None) | (_, Some("healthcheck")) => {
                self.respond(stream, api, 405, "text/plain", b"", "").await;
            }
            _ => {
                self.respond_error(stream, api, 404, "Resource not found")
                    .await;
            }
        }
    }

    pub(crate) async fn stream_traffic(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) {
        // server.go traffic(): one {"up":n,"down":n} per second
        // with per-second deltas, websocket when upgraded.
        let websocket = self.websocket_upgrade(stream, api, request).await;
        if !websocket {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n{}\r\n",
                self.cors_headers(api)
            );
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
        }
        let (mut last_up, mut last_down) = self.traffic_totals();
        loop {
            // server.go traffic(): first frame after one tick.
            tokio::time::sleep(Duration::from_secs(1)).await;
            let (up, down) = self.traffic_totals();
            let line = format!(
                "{{\"up\":{},\"down\":{}}}",
                up.saturating_sub(last_up),
                down.saturating_sub(last_down)
            );
            last_up = up;
            last_down = down;
            let payload = if websocket {
                websocket_frame(line.as_bytes())
            } else {
                format!("{line}\n").into_bytes()
            };
            if stream.write_all(&payload).await.is_err() || stream.flush().await.is_err() {
                return;
            }
        }
    }

    pub(crate) async fn stream_logs(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) {
        // server.go getLogs(): ?level= defaults to info, invalid
        // level is 400; lines are {"type":level,"payload":msg}.
        let level_text = request
            .query
            .get("level")
            .map(String::as_str)
            .unwrap_or("info");
        let Some(level) = LogLevel::parse(level_text) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        let websocket = self.websocket_upgrade(stream, api, request).await;
        if !websocket {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n{}\r\n",
                self.cors_headers(api)
            );
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
        }
        // Observable subscription is live-only upstream: entries
        // from before this subscription are not replayed. Push
        // channel (observable.go), capacity 128; lagging drops.
        let mut subscription = self.logger.subscribe();
        loop {
            match subscription.recv().await {
                Ok(entry) => {
                    if entry.level > level {
                        continue;
                    }
                    let line =
                        json!({"type": entry.level.name(), "payload": entry.payload()}).to_string();
                    let payload = if websocket {
                        websocket_frame(line.as_bytes())
                    } else {
                        format!("{line}\n").into_bytes()
                    };
                    if stream.write_all(&payload).await.is_err() {
                        return;
                    }
                    if stream.flush().await.is_err() {
                        return;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
    }

    pub(crate) async fn serve_external_ui(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        rest: &str,
    ) {
        let Some(dir) = &api.external_ui else {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        };
        let rel = if rest.is_empty() { "index.html" } else { rest };
        // Path traversal guard: reject parent segments, absolute
        // paths (Path::join would replace the UI root) and
        // backslashes; the canonical check below also stops
        // symlink escapes. The request path is already
        // percent-decoded, so %2e%2e lands here as "..".
        if rel.starts_with('/') || rel.contains('\\') || rel.split('/').any(|part| part == "..") {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        let root = std::path::Path::new(dir);
        let index = root.join("index.html");
        let path = root.join(rel);
        let path = if path.is_dir() {
            path.join("index.html")
        } else {
            path
        };
        let resolved = match (std::fs::canonicalize(root), std::fs::canonicalize(&path)) {
            (Ok(root_real), Ok(path_real)) if path_real.starts_with(&root_real) => Some(path_real),
            _ => None,
        };
        if let Some(path) = resolved {
            if let Ok(body) = std::fs::read(&path) {
                let content_type = match path.extension().and_then(|e| e.to_str()) {
                    Some("html") => "text/html; charset=utf-8",
                    Some("js") | Some("mjs") => "text/javascript",
                    Some("css") => "text/css",
                    Some("json") => "application/json",
                    Some("png") => "image/png",
                    Some("jpg") | Some("jpeg") => "image/jpeg",
                    Some("gif") => "image/gif",
                    Some("svg") => "image/svg+xml",
                    Some("ico") => "image/x-icon",
                    Some("webp") => "image/webp",
                    Some("woff") => "font/woff",
                    Some("woff2") => "font/woff2",
                    Some("ttf") => "font/ttf",
                    Some("map") => "application/json",
                    Some("txt") => "text/plain; charset=utf-8",
                    Some("wasm") => "application/wasm",
                    _ => "application/octet-stream",
                };
                // index.html must revalidate so a re-downloaded UI
                // is picked up; hashed assets may cache.
                let extra = if content_type.starts_with("text/html") {
                    "Cache-Control: no-cache\r\n"
                } else {
                    ""
                };
                self.respond(stream, api, 200, content_type, &body, extra)
                    .await;
                return;
            }
        }
        if !index.is_file() {
            // Not downloaded yet (or the download failed): the API
            // keeps serving and startup was never blocked; say so
            // explicitly instead of a bare 404.
            let body = b"<!doctype html><html><head><meta charset=\"utf-8\"><title>external UI</title></head><body><h1>External UI not ready</h1><p>The web UI is still downloading in the background, or its download failed. Check the core log, then reload this page.</p></body></html>";
            self.respond(
                stream,
                api,
                503,
                "text/html; charset=utf-8",
                body,
                "Cache-Control: no-store\r\nRetry-After: 5\r\n",
            )
            .await;
            return;
        }
        // SPA fallback: an extensionless route is a client-side
        // route, serve the app shell. Missing assets (with an
        // extension) stay a real 404.
        let last = rel.rsplit('/').next().unwrap_or(rel);
        if !last.contains('.') {
            if let Ok(body) = std::fs::read(&index) {
                self.respond(
                    stream,
                    api,
                    200,
                    "text/html; charset=utf-8",
                    &body,
                    "Cache-Control: no-cache\r\n",
                )
                .await;
                return;
            }
        }
        self.respond_error(stream, api, 404, "Resource not found")
            .await;
    }
}
