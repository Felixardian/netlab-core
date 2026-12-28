// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceManager {
    pub(crate) fn providers_json(&self) -> Value {
        // providers.go getProviders shape (panel subset).
        let mut providers = Map::new();
        for provider in &self.options.providers {
            // constant/provider.go ProviderDisplayName
            // (reF1nd): Remote/Local/Inline, not the mihomo
            // HTTP/File/Compatible vehicle names.
            let vehicle = match &provider.kind {
                common::ProviderKind::Remote { .. } => "Remote",
                common::ProviderKind::Local { .. } => "Local",
                common::ProviderKind::Inline { .. } => "Inline",
            };
            // provider.go providerInfo: updatedAt is the
            // provider's real UpdatedAt, subscriptionInfo is
            // present when the remote provider has one.
            let updated_at = self
                .host()
                .provider_updated_at(&provider.tag)
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64);
            // provider.go providerInfo.proxies: the provider's own
            // nodes. group_members(provider.tag) was wrong here —
            // a provider tag is not a group outbound, so it always
            // returned empty and panels showed 0/0.
            let members = self.host().provider_nodes(&provider.tag);
            let proxies: Vec<Value> = members
                .iter()
                .filter_map(|tag| self.proxy_info_json(tag))
                .collect();
            // providerInfo.testUrl: the health-check URL panels
            // probe with; empty made panel delay tests no-ops.
            let test_url = match &provider.kind {
                common::ProviderKind::Remote { health_check, .. }
                | common::ProviderKind::Local { health_check, .. }
                | common::ProviderKind::Inline { health_check, .. } => health_check
                    .url
                    .clone()
                    .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into()),
            };
            let mut info = json!({
                "name": provider.tag,
                "type": "Proxy",
                "vehicleType": vehicle,
                // Go zero time when never updated.
                "updatedAt": updated_at.map(|ms| rfc3339_ms(ms.max(0) as u64)).unwrap_or_else(|| "0001-01-01T00:00:00Z".to_string()),
                "proxies": proxies,
                "testUrl": test_url,
                "expectedStatus": "",
            });
            if let Some(sub) = self.host().provider_subscription_info(&provider.tag) {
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
        api: &common::ClashApiOptions,
        request: &Request,
        rest: &str,
    ) {
        // provider.go routes: /{name}, /{name}/healthcheck,
        // /{name}/{proxyName}/healthcheck (single-node delay,
        // getProxyDelay). Provider and node tags may contain
        // '/' (percent-encoded by panels, decoded with our
        // path), so resolve against known tags instead of
        // splitting at the first '/': whole-rest provider,
        // then provider + /healthcheck, then every split of
        // provider/proxy before a trailing /healthcheck where
        // the proxy belongs to that provider.
        let known = |tag: &str| self.options.providers.iter().any(|p| p.tag == tag);
        if known(rest) {
            match request.method.as_str() {
                "GET" => {
                    let value = self
                        .providers_json()
                        .get("providers")
                        .and_then(|p| p.get(rest))
                        .cloned()
                        .unwrap_or(Value::Null);
                    self.respond_json(stream, api, 200, value).await;
                }
                "PUT" => {
                    // provider.go updateProvider: only remote
                    // providers implement ProviderUpdater;
                    // local/inline answer 204 without action
                    // (their watchers reload on change), a
                    // remote failure is 503.
                    let is_remote = self.options.providers.iter().any(|p| {
                        p.tag == rest && matches!(p.kind, common::ProviderKind::Remote { .. })
                    });
                    if !is_remote {
                        self.respond(stream, api, 204, "text/plain", b"", "").await;
                    } else {
                        // Bounded handler wait: a stalled
                        // subscription fetch must not pin the
                        // connection (and its admission
                        // permit) indefinitely; the provider's
                        // own loop keeps its schedule.
                        match tokio::time::timeout(
                            Duration::from_secs(30),
                            self.host().refresh_provider(rest),
                        )
                        .await
                        {
                            Ok(Ok(())) => {
                                self.respond(stream, api, 204, "text/plain", b"", "").await
                            }
                            Ok(Err(e)) => {
                                self.respond_error(stream, api, 503, &e.to_string()).await
                            }
                            Err(_) => {
                                self.respond_error(stream, api, 503, "provider refresh timeout")
                                    .await
                            }
                        }
                    }
                }
                _ => {
                    self.respond(stream, api, 405, "text/plain", b"", "").await;
                }
            }
            return;
        }
        if let Some(name) = rest.strip_suffix("/healthcheck").filter(|name| known(name)) {
            // provider.go healthcheckProvider: probe every
            // node, always 204.
            if request.method != "GET" {
                self.respond(stream, api, 405, "text/plain", b"", "").await;
                return;
            }
            // Bounded handler wait (still always 204): a
            // wedged probe batch must not pin the connection.
            if tokio::time::timeout(
                Duration::from_secs(30),
                self.host().provider_health_check(name),
            )
            .await
            .is_err()
            {
                self.log_tagged(
                    LogLevel::Warn,
                    "clash-api",
                    "provider healthcheck timed out after 30s",
                );
            }
            self.respond(stream, api, 204, "text/plain", b"", "").await;
            return;
        }
        if let Some(inner) = rest.strip_suffix("/healthcheck") {
            // {name}/{proxyName}: try splits longest-provider
            // first so slash tags on either side resolve.
            let mut splits: Vec<usize> = inner.match_indices('/').map(|(i, _)| i).collect();
            splits.reverse();
            for at in splits {
                let (name, proxy) = (&inner[..at], &inner[at + 1..]);
                if !known(name) {
                    continue;
                }
                // Panels send the full node tag from the
                // provider's proxies list (`<provider>/<node>`);
                // accept the bare node name too.
                let nodes = self.host().provider_nodes(name);
                let full = format!("{name}/{proxy}");
                let target = if nodes.iter().any(|n| n == proxy) {
                    Some(proxy.to_string())
                } else if nodes.iter().any(|n| n == &full) {
                    Some(full)
                } else {
                    None
                };
                if let Some(target) = target {
                    if request.method != "GET" {
                        self.respond(stream, api, 405, "text/plain", b"", "").await;
                        return;
                    }
                    self.handle_proxy_delay(stream, api, request, &target).await;
                    return;
                }
            }
        }
        self.respond_error(stream, api, 404, "Resource not found")
            .await;
    }

    pub(crate) async fn stream_traffic(
        &self,
        stream: &mut TcpStream,
        api: &common::ClashApiOptions,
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
            if !write_bounded(stream, head.as_bytes()).await {
                return;
            }
        }
        let (mut last_up, mut last_down) = self.traffic_totals();
        let mut peer = StreamPeer::new(websocket, &request.leftover);
        loop {
            // server.go traffic(): first frame after one tick.
            // The tick wait also reads the peer, so a close
            // frame / hangup ends the stream at once instead
            // of at the next failed write.
            if await_peer(
                stream,
                &mut peer,
                tokio::time::sleep(Duration::from_secs(1)),
            )
            .await
            .is_none()
            {
                return;
            }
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
            if !write_bounded(stream, &payload).await {
                return;
            }
        }
    }

    pub(crate) async fn stream_logs(
        &self,
        stream: &mut TcpStream,
        api: &common::ClashApiOptions,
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
        // Subscribe before writing the response head: the
        // subscription is live-only (entries from before it
        // are not replayed, observable.go push channel,
        // capacity 128, lagging drops), so subscribing after
        // the head lost every line logged while the head was
        // in flight — a panel that saw the 200 and then
        // logged a probe could miss its own line.
        let mut subscription = self.logger.subscribe();
        let websocket = self.websocket_upgrade(stream, api, request).await;
        if !websocket {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n{}\r\n",
                self.cors_headers(api)
            );
            if !write_bounded(stream, head.as_bytes()).await {
                return;
            }
        }
        // Heartbeat: without it a disconnected client is
        // only noticed on the next log line, so quiet
        // periods accumulate dead stream tasks (the
        // goroutine-leak class reF1nd.1 fixed upstream).
        // WebSocket gets a ping frame, plain HTTP a blank
        // line panels skip; a failed heartbeat write ends
        // the stream. Writes are time-bounded so a
        // half-open slow consumer cannot pin the task.
        // await_peer additionally reads the socket during
        // the wait, so a close frame / hangup (and client
        // pings, answered with pong) are handled at once
        // instead of at the next heartbeat write.
        let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
        heartbeat.tick().await;
        let mut peer = StreamPeer::new(websocket, &request.leftover);
        loop {
            enum Wake {
                Heartbeat,
                Entry(Result<common::LogEntry, tokio::sync::broadcast::error::RecvError>),
            }
            let wake = await_peer(stream, &mut peer, async {
                tokio::select! {
                    _ = heartbeat.tick() => Wake::Heartbeat,
                    received = subscription.recv() => Wake::Entry(received),
                }
            })
            .await;
            let entry = match wake {
                None => return,
                Some(Wake::Heartbeat) => {
                    let payload: &[u8] = if websocket { &[0x89, 0x00] } else { b"\n" };
                    if !write_bounded(stream, payload).await {
                        return;
                    }
                    continue;
                }
                Some(Wake::Entry(received)) => received,
            };
            match entry {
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
                    if !write_bounded(stream, &payload).await {
                        return;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    // Batch 4: lag is counted, not logged.
                    self.logger.record_broadcast_lagged(skipped);
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
    }

    pub(crate) async fn serve_external_ui(
        &self,
        stream: &mut TcpStream,
        api: &common::ClashApiOptions,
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
        // All filesystem work (canonicalize + read of a
        // possibly multi-MB asset) runs on the blocking
        // pool: on the async workers a slow disk / large
        // bundle stalled every other clash_api handler and
        // the engine tasks sharing the runtime.
        enum UiFile {
            Served {
                content_type: &'static str,
                body: Vec<u8>,
                no_cache: bool,
            },
            NotReady,
            NotFound,
        }
        let dir = dir.clone();
        let rel = rel.to_string();
        let outcome = tokio::task::spawn_blocking(move || {
            let root = std::path::Path::new(&dir);
            let index = root.join("index.html");
            let path = root.join(&rel);
            let path = if path.is_dir() {
                path.join("index.html")
            } else {
                path
            };
            let resolved = match (std::fs::canonicalize(root), std::fs::canonicalize(&path)) {
                (Ok(root_real), Ok(path_real)) if path_real.starts_with(&root_real) => {
                    Some(path_real)
                }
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
                    // index.html must revalidate so a
                    // re-downloaded UI is picked up; hashed
                    // assets may cache.
                    return UiFile::Served {
                        no_cache: content_type.starts_with("text/html"),
                        content_type,
                        body,
                    };
                }
            }
            if !index.is_file() {
                return UiFile::NotReady;
            }
            // SPA fallback: an extensionless route is a
            // client-side route, serve the app shell.
            // Missing assets (with an extension) stay a
            // real 404.
            let last = rel.rsplit('/').next().unwrap_or(&rel);
            if !last.contains('.') {
                if let Ok(body) = std::fs::read(&index) {
                    return UiFile::Served {
                        content_type: "text/html; charset=utf-8",
                        body,
                        no_cache: true,
                    };
                }
            }
            UiFile::NotFound
        })
        .await;
        match outcome {
            Ok(UiFile::Served {
                content_type,
                body,
                no_cache,
            }) => {
                let extra = if no_cache {
                    "Cache-Control: no-cache\r\n"
                } else {
                    ""
                };
                self.respond(stream, api, 200, content_type, &body, extra)
                    .await;
            }
            Ok(UiFile::NotReady) => {
                // Not downloaded yet (or the download
                // failed): the API keeps serving and startup
                // was never blocked; say so explicitly
                // instead of a bare 404.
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
            }
            Ok(UiFile::NotFound) => {
                self.respond_error(stream, api, 404, "Resource not found")
                    .await;
            }
            Err(_) => {
                self.respond_error(stream, api, 500, "external UI read failed")
                    .await;
            }
        }
    }
}
