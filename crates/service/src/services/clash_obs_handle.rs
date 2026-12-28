// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceManager {
    /// experimental/observability http.go, mounted at
    /// /observability/v1 inside clash_api.
    pub(crate) async fn handle_observability_api(
        self: &Arc<Self>,
        stream: &mut common::BoxStream,
        secret: Option<&str>,
        method: &str,
        path: &str,
        query: &HashMap<String, String>,
        authorization: Option<&str>,
    ) {
        // service/api/server.go authenticateObservability.
        if let Some(secret) = secret.filter(|secret| !secret.is_empty()) {
            if authorization != Some(&format!("Bearer {secret}")) {
                let body = br#"{"error":{"code":"unauthorized","message":"unauthorized"}}
"#;
                let head = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                if write_bounded(stream, head.as_bytes()).await {
                    let _ = write_bounded(stream, body).await;
                }
                return;
            }
        }
        let api = common::ClashApiOptions::default();
        let request = Request {
            method: method.to_string(),
            path: path.to_string(),
            query: query.clone(),
            headers: HashMap::new(),
            body: Vec::new(),
            leftover: Vec::new(),
        };
        self.handle_observability(stream, &api, method, path, &request)
            .await;
    }

    pub(crate) async fn handle_observability<W: tokio::io::AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream: &mut W,
        api: &common::ClashApiOptions,
        method: &str,
        path: &str,
        request: &Request,
    ) {
        let started = Instant::now();
        let Some(state) = self.observability_state() else {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        };
        let sub = path
            .trim_start_matches("/observability/v1")
            .trim_end_matches('/');
        let endpoint = match sub {
            "" => "root",
            "/capabilities" => "capabilities",
            "/metrics" => "metrics",
            "/status" => "status",
            "/connections/active" => "connections/active",
            "/connections/recent" => "connections/recent",
            "/top" => "top",
            "/events" => "events",
            _ => "unknown",
        };
        if method != "GET" {
            let body = obs_error_body("method_not_allowed", "method not allowed", None, None);
            state.observe_api(endpoint, 405, body.len(), started.elapsed());
            self.respond(
                stream,
                api,
                405,
                "application/json",
                &body,
                "Allow: GET\r\n",
            )
            .await;
            return;
        }
        // experimental/observability/http.go validates query
        // parameters only on the parameterized endpoints;
        // root/capabilities/metrics/status ignore them and an
        // unknown path is a plain 404.
        let allowed: Option<&[&str]> = match sub {
            "/connections/active" => Some(&["cursor", "limit"]),
            "/connections/recent" => Some(&["cursor", "limit", "window"]),
            "/top" => Some(&["dimension", "limit", "window"]),
            "/events" => Some(&["heartbeat"]),
            _ => None,
        };
        for key in request.query.keys() {
            let Some(allowed) = allowed else { break };
            if !allowed.contains(&key.as_str()) {
                let body = obs_error_body(
                    "unknown_query_parameter",
                    &format!("unsupported query parameter: {key}"),
                    Some(key),
                    None,
                );
                state.observe_api(endpoint, 400, body.len(), started.elapsed());
                self.respond(stream, api, 400, "application/json", &body, "")
                    .await;
                return;
            }
        }
        let result: Result<(u16, &'static str, Vec<u8>), ObsHttpError> = match sub {
            "" => Ok((
                200,
                "application/json",
                serde_json::to_vec(&json!({
                    "name": "sing-box observability API",
                    "version": 1,
                    "endpoints": ["capabilities", "metrics", "status", "connections/active", "connections/recent", "events", "top"],
                }))
                .unwrap_or_default(),
            )),
            "/capabilities" => Ok((
                200,
                "application/json",
                serde_json::to_vec(&json!({
                    "apiVersion": 1,
                    "endpoints": ["capabilities", "metrics", "status", "connections/active", "connections/recent", "events", "top"],
                    "topDimensions": ["network", "inbound", "outbound", "rule", "domain", "destination_ip", "source", "process", "user"],
                    "sensitiveDimensions": ["rule", "domain", "destination_ip", "source", "process", "user"],
                    "exposeSensitive": state.expose_sensitive,
                    "recentLimit": state.recent_limit,
                    "recentTTL": go_duration_string(state.recent_ttl),
                    "topKLimit": state.top_k,
                    "activePageLimit": 500,
                    "cursorPagination": true,
                    "eventReplay": false,
                }))
                .unwrap_or_default(),
            )),
            "/status" => Ok((
                200,
                "application/json",
                serde_json::to_vec(&self.observability_status(&state)).unwrap_or_default(),
            )),
            "/metrics" => Ok((
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                self.observability_metrics(&state).into_bytes(),
            )),
            "/connections/active" => self
                .observability_connections_page(&state, request, false)
                .map(|value| (200, "application/json", serde_json::to_vec(&value).unwrap_or_default())),
            "/connections/recent" => self
                .observability_connections_page(&state, request, true)
                .map(|value| (200, "application/json", serde_json::to_vec(&value).unwrap_or_default())),
            "/top" => self
                .observability_top(&state, request)
                .map(|value| (200, "application/json", serde_json::to_vec(&value).unwrap_or_default())),
            "/events" => {
                self.observability_events(stream, api, &state, request, started)
                    .await;
                return;
            }
            _ => Err(ObsHttpError {
                status: 404,
                code: "not_found",
                message: "not found".into(),
                parameter: None,
                maximum: None,
            }),
        };
        match result {
            Ok((status, content_type, body)) => {
                state.observe_api(endpoint, status, body.len(), started.elapsed());
                self.respond(stream, api, status, content_type, &body, "")
                    .await;
            }
            Err(error) => {
                let body = obs_error_body(
                    error.code,
                    &error.message,
                    error.parameter.as_deref(),
                    error.maximum.as_deref(),
                );
                state.observe_api(endpoint, error.status, body.len(), started.elapsed());
                self.respond(stream, api, error.status, "application/json", &body, "")
                    .await;
            }
        }
    }

    pub(crate) fn observability_status(&self, state: &ObservabilityState) -> Value {
        let (up, down) = self.traffic_totals();
        json!({
            "version": concat!("sing-box-rust ", env!("CARGO_PKG_VERSION")),
            "uptimeSeconds": state.started_at.elapsed().as_secs_f64(),
            "memoryBytes": process_memory_bytes(),
            "goroutines": process_thread_count(),
            "activeConnections": self.host().connection_count(),
            "recentConnections": self.recent_in_window(state.recent_ttl).len(),
            "connectionsTotal": state.connections_total.load(Ordering::Relaxed),
            "uploadBytesTotal": up,
            "downloadBytesTotal": down,
            "recentConnectionLimit": state.recent_limit,
            "recentTTL": go_duration_string(state.recent_ttl),
            "topKSize": state.top_k,
            "exposeSensitive": state.expose_sensitive,
        })
    }

    pub(crate) fn recent_in_window(&self, window: Duration) -> Vec<Arc<ConnectionInfo>> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let cutoff = now_ms.saturating_sub(window.as_millis() as u64);
        let recent = self.host().recent_connections_snapshot();
        let mut out = Vec::new();
        for info in recent.iter().rev() {
            if info.closed_unix_ms.load(Ordering::Relaxed) < cutoff {
                break;
            }
            out.push(info.clone());
        }
        out
    }

    pub(crate) fn observability_connections_page(
        &self,
        state: &ObservabilityState,
        request: &Request,
        recent: bool,
    ) -> Result<Value, ObsHttpError> {
        let (default_limit, max_limit) = if recent {
            (state.recent_limit.min(100), state.recent_limit)
        } else {
            (100, 500)
        };
        let limit = parse_obs_limit(request, default_limit, max_limit)?;
        let cursor = parse_obs_cursor(request)?;
        let mut infos: Vec<Arc<ConnectionInfo>> = if recent {
            let window = parse_obs_window(request, state.recent_ttl)?;
            self.recent_in_window(window)
        } else {
            self.host().connections_snapshot()
        };
        let key = |info: &ConnectionInfo| {
            if recent {
                info.closed_unix_ms.load(Ordering::Relaxed)
            } else {
                info.start_unix_ms
            }
        };
        infos.sort_by(|a, b| key(b).cmp(&key(a)).then_with(|| b.id.cmp(&a.id)));
        let total = infos.len();
        if let Some((cursor_ms, cursor_id)) = &cursor {
            infos.retain(|info| {
                let item_ms = key(info);
                item_ms < *cursor_ms || (item_ms == *cursor_ms && info.id < *cursor_id)
            });
        }
        let has_more = infos.len() > limit;
        let page: Vec<&Arc<ConnectionInfo>> = infos.iter().take(limit).collect();
        let mut out = Map::new();
        out.insert(
            "data".into(),
            Value::Array(
                page.iter()
                    .map(|info| state.connection_json(info))
                    .collect(),
            ),
        );
        out.insert("total".into(), json!(total));
        if has_more {
            if let Some(last) = page.last() {
                out.insert(
                    "nextCursor".into(),
                    json!(encode_obs_cursor(key(last), &last.id)),
                );
            }
        }
        out.insert("hasMore".into(), json!(has_more));
        Ok(Value::Object(out))
    }

    pub(crate) fn observability_top(
        &self,
        state: &ObservabilityState,
        request: &Request,
    ) -> Result<Value, ObsHttpError> {
        let dimension = request
            .query
            .get("dimension")
            .map(String::as_str)
            .unwrap_or("outbound");
        const DIMENSIONS: [&str; 9] = [
            "network",
            "inbound",
            "outbound",
            "rule",
            "domain",
            "destination_ip",
            "source",
            "process",
            "user",
        ];
        const SENSITIVE: [&str; 6] = [
            "rule",
            "domain",
            "destination_ip",
            "source",
            "process",
            "user",
        ];
        if !DIMENSIONS.contains(&dimension) {
            return Err(ObsHttpError::invalid(
                "dimension",
                format!("unsupported dimension: {dimension}"),
                None,
            ));
        }
        if SENSITIVE.contains(&dimension) && !state.expose_sensitive {
            return Err(ObsHttpError::invalid(
                "dimension",
                "sensitive dimensions are disabled".into(),
                None,
            ));
        }
        let limit = parse_obs_limit(request, state.top_k, state.top_k)?;
        let window = parse_obs_window(request, state.recent_ttl)?;
        let mut totals: HashMap<String, (u64, u64, u64)> = HashMap::new();
        for info in self.recent_in_window(window) {
            let value = match dimension {
                "network" => info.network.clone(),
                "inbound" => inbound_name(&info),
                "outbound" => outbound_chain_name(&info),
                "rule" => info.rule.clone().unwrap_or_else(|| "final".into()),
                "domain" => info.domain.clone(),
                "destination_ip" => info
                    .destination_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_default(),
                "source" => {
                    if !info.source_hostname.is_empty() {
                        info.source_hostname.clone()
                    } else {
                        info.source_ip.map(|ip| ip.to_string()).unwrap_or_default()
                    }
                }
                "process" => {
                    if !info.process_path.is_empty() {
                        info.process_path.clone()
                    } else {
                        info.package_name.clone()
                    }
                }
                "user" => info.user.clone(),
                _ => String::new(),
            };
            if value.is_empty() {
                continue;
            }
            let entry = totals.entry(value).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += info.upload.load(Ordering::Relaxed);
            entry.2 += info.download.load(Ordering::Relaxed);
        }
        let total = totals.len();
        let mut rows: Vec<(String, u64, u64, u64)> = totals
            .into_iter()
            .map(|(value, (count, up, down))| (value, count, up, down))
            .collect();
        rows.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)).then_with(|| a.0.cmp(&b.0)));
        let data: Vec<Value> = rows
            .iter()
            .take(limit)
            .map(|(value, count, up, down)| {
                json!({
                    "value": value,
                    "connections": count,
                    "upload": up,
                    "download": down,
                    "total": up + down,
                })
            })
            .collect();
        Ok(json!({
            "dimension": dimension,
            "window": go_duration_string(window),
            "data": data,
            "total": total,
        }))
    }
}
