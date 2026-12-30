// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceManager {
    pub(crate) fn cors_headers(&self, api: &common::ClashApiOptions) -> String {
        // experimental/clashapi/server.go CORS defaults.
        let origin = if api.access_control_allow_origin.is_empty() {
            "*".to_string()
        } else {
            api.access_control_allow_origin.join(", ")
        };
        let mut headers = format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE\r\n\
             Access-Control-Allow-Headers: Content-Type, Authorization\r\n\
             Access-Control-Max-Age: 300\r\n"
        );
        if api.access_control_allow_private_network {
            headers.push_str("Access-Control-Allow-Private-Network: true\r\n");
        }
        headers
    }

    pub(crate) async fn respond<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: &mut W,
        api: &common::ClashApiOptions,
        status: u16,
        content_type: &str,
        body: &[u8],
        extra_headers: &str,
    ) {
        let head = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{}{extra_headers}\r\n",
            status_text(status),
            body.len(),
            self.cors_headers(api),
        );
        if write_bounded(stream, head.as_bytes()).await {
            let _ = write_bounded(stream, body).await;
        }
    }

    pub(crate) async fn respond_json<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: &mut W,
        api: &common::ClashApiOptions,
        status: u16,
        value: Value,
    ) {
        let body = json_line(&value);
        self.respond(stream, api, status, "application/json", &body, "")
            .await;
    }

    pub(crate) async fn respond_error<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: &mut W,
        api: &common::ClashApiOptions,
        status: u16,
        message: &str,
    ) {
        // experimental/clashapi/errors.go HTTPError.
        self.respond_json(stream, api, status, json!({"message": message}))
            .await;
    }

    pub(crate) async fn handle_clash_api(
        self: &Arc<Self>,
        mut stream: TcpStream,
        api: &common::ClashApiOptions,
    ) {
        let Some(request) = read_request(&mut stream).await else {
            return;
        };
        if request.websocket() && !request.origin_allowed(api) {
            self.respond_error(&mut stream, api, 403, "Forbidden").await;
            return;
        }
        if request.method == "OPTIONS" {
            self.respond(&mut stream, api, 204, "text/plain", b"", "")
                .await;
            return;
        }
        // External UI is mounted outside the auth group upstream.
        if api.external_ui.is_some() && request.path == "/ui" {
            self.respond(
                &mut stream,
                api,
                301,
                "text/plain",
                b"",
                "Location: /ui/\r\n",
            )
            .await;
            return;
        }
        if let Some(rest) = request
            .path
            .strip_prefix("/ui/")
            .filter(|_| api.external_ui.is_some())
        {
            self.serve_external_ui(&mut stream, api, rest).await;
            return;
        }
        // authentication() in server.go.
        if let Some(secret) = api.secret.as_ref().filter(|value| !value.is_empty()) {
            // server.go authentication: websocket upgrade with
            // a non-empty token query checks the token,
            // everything else checks the Bearer header.
            let token = request.query.get("token").filter(|t| !t.is_empty());
            let websocket = request.websocket();
            let authorized = if websocket && token.is_some() {
                token == Some(secret)
            } else {
                request
                    .headers
                    .get("authorization")
                    .and_then(|header| header.split_once(' '))
                    .is_some_and(|(bearer, value)| bearer == "Bearer" && value == secret)
            };
            if !authorized {
                self.respond_error(&mut stream, api, 401, "Unauthorized")
                    .await;
                return;
            }
        }
        let path = request.path.trim_end_matches('/');
        let path = if path.is_empty() { "/" } else { path };
        match (request.method.as_str(), path) {
            ("GET", "/") => {
                if api.external_ui.is_some()
                    && request
                        .headers
                        .get("content-type")
                        .is_none_or(|v| v != "application/json")
                {
                    self.respond(
                        &mut stream,
                        api,
                        307,
                        "text/plain",
                        b"",
                        "Location: /ui/\r\n",
                    )
                    .await;
                } else {
                    self.respond_json(&mut stream, api, 200, json!({"hello": "clash"}))
                        .await;
                }
            }
            ("GET", "/version") => {
                self.respond_json(
                    &mut stream,
                    api,
                    200,
                    json!({
                        "version": clash_version(),
                        "premium": true,
                        "meta": true,
                    }),
                )
                .await;
            }
            ("GET", "/configs") => {
                // configs.go getConfigs (ports are not tracked).
                let level = match self.logger.level() {
                    LogLevel::Trace => LogLevel::Debug,
                    level if level < LogLevel::Error => LogLevel::Error,
                    level => level,
                };
                // configSchema is a struct. Its field order is observable on the wire.
                let body = ordered_line(&[
                    ("port", json!(0)),
                    ("socks-port", json!(0)),
                    ("redir-port", json!(0)),
                    ("tproxy-port", json!(0)),
                    ("mixed-port", json!(0)),
                    ("allow-lan", json!(true)),
                    ("bind-address", json!("*")),
                    ("mode", json!(self.clash_mode())),
                    ("mode-list", json!(self.mode_list)),
                    ("modes", json!(self.mode_list)),
                    ("log-level", json!(level.name())),
                    ("ipv6", json!(false)),
                    ("tun", json!(null)),
                ]);
                self.respond(&mut stream, api, 200, "application/json", &body, "")
                    .await;
            }
            ("PATCH", "/configs") => match decode_clash_body(&request.body, BodyKind::Config) {
                Ok(body) => {
                    if let Some(mode) = body.get("mode").and_then(Value::as_str) {
                        if !mode.is_empty() {
                            self.set_clash_mode(mode);
                        }
                    }
                    self.respond(&mut stream, api, 204, "text/plain", b"", "")
                        .await;
                }
                Err(_) => {
                    self.respond_error(&mut stream, api, 400, "Body invalid")
                        .await;
                }
            },
            ("PUT", "/configs") => {
                // configs.go configRouter + reload.go: PUT is
                // mounted only with a ConfigChecker (CLI run);
                // without one chi answers 405. Body is capped
                // at 64KiB (413), a path/payload is rejected
                // (only reloading the startup files), a failed
                // check is 400 with the check error, success
                // is 204 flushed before the reload triggers.
                if !self.host().has_config_reload_checker() {
                    self.respond(&mut stream, api, 405, "text/plain", b"", "")
                        .await;
                } else if request.body.len() > 64 * 1024 {
                    self.respond_error(&mut stream, api, 413, "request body too large")
                        .await;
                } else {
                    let parsed = if request.body.iter().all(|b| b.is_ascii_whitespace()) {
                        Ok(Value::Object(Map::new()))
                    } else {
                        decode_clash_body(&request.body, BodyKind::Reload)
                    };
                    match parsed {
                        Err(_) => {
                            self.respond_error(&mut stream, api, 400, "Body invalid")
                                .await;
                        }
                        Ok(body)
                            if body
                                .get("path")
                                .and_then(Value::as_str)
                                .is_some_and(|v| !v.is_empty())
                                || body
                                    .get("payload")
                                    .and_then(Value::as_str)
                                    .is_some_and(|v| !v.is_empty()) =>
                        {
                            self.respond_error(
                                &mut stream,
                                api,
                                400,
                                "only reloading the configuration files sing-box was started with is supported",
                            )
                            .await;
                        }
                        Ok(_) => {
                            // The checker re-reads and re-parses
                            // the startup config files
                            // synchronously; on an async worker
                            // that stalls every other handler
                            // and engine task sharing the
                            // runtime.
                            let host = self.host();
                            let checked =
                                tokio::task::spawn_blocking(move || host.check_config_reload())
                                    .await;
                            match checked {
                                Err(_) => {
                                    self.respond_error(
                                        &mut stream,
                                        api,
                                        500,
                                        "config check failed",
                                    )
                                    .await;
                                }
                                Ok(None) => {
                                    self.respond(&mut stream, api, 405, "text/plain", b"", "")
                                        .await;
                                }
                                Ok(Some(Err(error))) => {
                                    self.respond_error(&mut stream, api, 400, &error).await;
                                }
                                Ok(Some(Ok(()))) => {
                                    self.respond(&mut stream, api, 204, "text/plain", b"", "")
                                        .await;
                                    if stream.flush().await.is_err() {
                                        return;
                                    }
                                    self.log_tagged(
                                        LogLevel::Warn,
                                        "clash-api",
                                        "sing-box reloading...",
                                    );
                                    self.host().request_config_reload();
                                }
                            }
                        }
                    }
                }
            }
            ("GET", "/proxies") => {
                let value = self.proxies_json();
                self.respond_proxy_json(&mut stream, api, value).await;
            }
            ("GET", "/rules") => {
                let value = self.rules_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("PUT", path) if path.starts_with("/rules/") => {
                // experimental/clashapi/rules.go changeRuleStatus:
                // toggle disabled by UUID, 404 when unknown.
                let uuid = path.trim_start_matches("/rules/").trim_end_matches('/');
                if self.host().toggle_rule_status(uuid) {
                    self.respond(&mut stream, api, 204, "text/plain", b"", "")
                        .await;
                } else {
                    self.respond_error(&mut stream, api, 404, "Resource not found")
                        .await;
                }
            }
            ("GET", "/connections") => {
                if request.websocket() {
                    let Some(interval) = request.connection_interval() else {
                        self.respond_error(&mut stream, api, 400, "Body invalid")
                            .await;
                        return;
                    };
                    if self.websocket_upgrade(&mut stream, api, &request).await != Some(true) {
                        return;
                    }
                    let mut peer = StreamPeer::new(true, &request.leftover);
                    loop {
                        let frame = websocket_frame(&json_line(&self.connections_json()));
                        if !write_bounded(&mut stream, &frame).await {
                            break;
                        }
                        // Read the peer during the interval
                        // wait: a close frame / hangup ends
                        // the stream now, not one interval
                        // later at a failed write.
                        if await_peer(&mut stream, &mut peer, tokio::time::sleep(interval))
                            .await
                            .is_none()
                        {
                            break;
                        }
                    }
                } else {
                    let value = self.connections_json();
                    self.respond_json(&mut stream, api, 200, value).await;
                }
            }
            ("GET", "/memory") => {
                let Some(websocket) = self.websocket_upgrade(&mut stream, api, &request).await
                else {
                    return;
                };
                if !websocket {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{}Connection: close\r\n\r\n",
                        self.cors_headers(api)
                    );
                    if !write_bounded(&mut stream, head.as_bytes()).await {
                        return;
                    }
                }
                let mut peer = StreamPeer::new(websocket, &request.leftover);
                let mut first = true;
                loop {
                    if await_peer(
                        &mut stream,
                        &mut peer,
                        tokio::time::sleep(Duration::from_secs(1)),
                    )
                    .await
                    .is_none()
                    {
                        break;
                    }
                    let inuse = if first { 0 } else { clash_memory_inuse_bytes() };
                    let oslimit = clash_memory_oslimit_bytes();
                    first = false;
                    let line = format!("{{\"inuse\":{inuse},\"oslimit\":{oslimit}}}");
                    let payload = if websocket {
                        stream_payload(true, &line)
                    } else {
                        format!("{:x}\r\n{line}\n\r\n", line.len() + 1).into_bytes()
                    };
                    if !write_bounded(&mut stream, &payload).await {
                        break;
                    }
                }
            }
            ("GET", "/providers/rules") => {
                let value = self.rule_providers_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("GET", "/dns/query") => {
                self.handle_dns_query(&mut stream, api, &request).await;
            }
            ("POST", "/cache/fakeip/flush") => {
                // Batch 3 clear race: durable clear first
                // (barrier closes, in-flight leases are
                // epoch-superseded), then the in-memory
                // flush. The reverse order let a query
                // starting between the two lease+insert a
                // mapping the storage clear then dropped
                // underneath it, resurrecting it in memory.
                if let Some(cache_file) = self.cache_file() {
                    if cache_file.store_fakeip {
                        cache_file.clear_fakeip();
                    }
                }
                self.host().dns_flush_fakeip();
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("POST", "/cache/dns/flush") => {
                // api_meta.go flushDNS (router ClearCache).
                self.clear_dns_cache();
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("POST", "/upgrade/ui") => {
                // api_meta.go upgradeUI.
                match &api.external_ui {
                    None => {
                        self.respond_error(&mut stream, api, 404, "external UI not enabled")
                            .await;
                    }
                    Some(dir) => {
                        self.log_tagged(LogLevel::Info, "clash-api", "upgrading external UI");
                        let url = api
                            .external_ui_download_url
                            .clone()
                            .unwrap_or_else(|| DEFAULT_EXTERNAL_UI_URL.to_string());
                        // Bounded handler wait: the download
                        // itself has no default timeout
                        // (upstream semantics, opt-in
                        // external_ui_download_timeout), but a
                        // panel request must not pin its
                        // connection on a stalled UI host or
                        // behind another download holding the
                        // external-UI lock.
                        match tokio::time::timeout(
                            Duration::from_secs(60),
                            self.check_and_download_external_ui(api, dir, &url, true),
                        )
                        .await
                        {
                            Ok(Ok(())) => {
                                self.respond_json(&mut stream, api, 200, json!({"status": "ok"}))
                                    .await;
                            }
                            Ok(Err(error)) => {
                                self.log_tagged(
                                    LogLevel::Error,
                                    "clash-api",
                                    format!("upgrade external UI: {error}"),
                                );
                                self.respond_error(&mut stream, api, 500, &error.to_string())
                                    .await;
                            }
                            Err(_) => {
                                self.log_tagged(
                                    LogLevel::Error,
                                    "clash-api",
                                    "upgrade external UI: timed out after 60s",
                                );
                                self.respond_error(
                                    &mut stream,
                                    api,
                                    500,
                                    "external UI upgrade timeout",
                                )
                                .await;
                            }
                        }
                    }
                }
            }
            ("POST", "/script") => {
                // script.go: upstream stub.
                self.respond_error(&mut stream, api, 400, "not implemented")
                    .await;
            }
            ("PATCH", "/script") => {
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("GET", "/profile/tracing") => {
                // profile.go: upstream stub.
                self.respond_error(&mut stream, api, 404, "Resource not found")
                    .await;
            }
            ("POST", "/restart") => {
                // api_meta.go restart: not mounted with a
                // platform interface (libbox host).
                if self.host().platform_host() {
                    self.respond_error(&mut stream, api, 404, "Resource not found")
                        .await;
                } else if self.restart_in_progress.swap(true, Ordering::Relaxed) {
                    self.respond_error(&mut stream, api, 409, "restart already in progress")
                        .await;
                } else {
                    self.respond_json(&mut stream, api, 200, json!({"status": "ok"}))
                        .await;
                    let _ = stream.flush().await;
                    self.log_tagged(LogLevel::Info, "clash-api", "sing-box restarting");
                    runtime::spawn_scoped(async move {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        restart_process();
                    });
                }
            }
            (method, path)
                if path == "/observability/v1" || path.starts_with("/observability/v1/") =>
            {
                self.handle_observability(&mut stream, api, method, path, &request)
                    .await;
            }
            ("GET", "/providers/proxies") | ("GET", "/providers") => {
                let value = self.providers_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("GET", "/group") => {
                // api_meta_group.go getGroups: only outbound
                // groups, under the "proxies" key.
                let mut tags: Vec<String> = self
                    .options
                    .outbounds
                    .iter()
                    .map(|o| o.tag.clone())
                    .collect();
                let mut dynamic: Vec<String> = self.host().dynamic_outbound_tags();
                dynamic.sort();
                tags.extend(dynamic);
                let groups: Vec<Value> = tags
                    .iter()
                    .filter(|tag| self.is_group(tag))
                    .filter_map(|tag| self.proxy_info_json(tag))
                    .collect();
                self.respond_json(&mut stream, api, 200, json!({"proxies": groups}))
                    .await;
            }
            ("DELETE", "/connections") => {
                // connections.go closeAllConnections:
                // CloseAllConnections + ResetNetwork (the
                // latter also closes all, closes idle HTTP
                // transports, resets DNS and force-rechecks
                // urltest groups).
                self.host().reset_network();
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("GET", "/traffic") => {
                self.stream_traffic(&mut stream, api, &request).await;
            }
            ("GET", "/logs") => {
                self.stream_logs(&mut stream, api, &request).await;
            }
            _ => {
                if (path.starts_with("/rules/") && request.method != "PUT")
                    || (path.starts_with("/group/") && request.method != "GET")
                {
                    self.respond(&mut stream, api, 405, "text/plain", b"", "")
                        .await;
                } else if let Some(rest) = path.strip_prefix("/providers/rules/") {
                    self.handle_rule_provider(&mut stream, api, &request, rest)
                        .await;
                } else if let Some(rest) = path.strip_prefix("/providers/proxies/") {
                    self.handle_provider(&mut stream, api, &request, rest).await;
                } else if let Some(rest) = path
                    .strip_prefix("/providers/")
                    .filter(|rest| !matches!(*rest, "rules" | "proxies"))
                {
                    // Compatibility alias (deviation from
                    // upstream, which only mounts
                    // /providers/proxies/{name}): older panels
                    // and clients refresh subscriptions via
                    // PUT /providers/{name} and got 404.
                    self.handle_provider(&mut stream, api, &request, rest).await;
                } else if let Some(rest) = path.strip_prefix("/group/") {
                    // /group/{name} and /group/{name}/delay
                    // (api_meta_group.go): a non-group outbound
                    // is 404, not its proxy info. Tags may
                    // contain '/' (percent-encoded, decoded
                    // with the path): whole-rest known group
                    // first (a group may literally be named
                    // "x/delay"), then the /delay suffix form.
                    if request.method != "GET" {
                        self.respond(&mut stream, api, 405, "text/plain", b"", "")
                            .await;
                    } else if self.is_group(rest) {
                        let info = self.proxy_info_json(rest).unwrap_or(Value::Null);
                        self.respond_json(&mut stream, api, 200, info).await;
                    } else if let Some(name) = rest
                        .strip_suffix("/delay")
                        .filter(|name| self.is_group(name))
                    {
                        self.handle_group_delay(&mut stream, api, &request, name)
                            .await;
                    } else {
                        self.respond_error(&mut stream, api, 404, "Resource not found")
                            .await;
                    }
                } else if let Some(rest) = path.strip_prefix("/proxies/") {
                    self.handle_proxy(&mut stream, api, &request, rest).await;
                } else if let Some(id) = path.strip_prefix("/connections/") {
                    if request.method == "DELETE" {
                        self.host().close_connection(id);
                        self.respond(&mut stream, api, 204, "text/plain", b"", "")
                            .await;
                    } else {
                        // chi: known path, unregistered method.
                        self.respond(&mut stream, api, 405, "text/plain", b"", "")
                            .await;
                    }
                } else if matches!(
                    path,
                    "/" | "/version"
                        | "/configs"
                        | "/proxies"
                        | "/rules"
                        | "/connections"
                        | "/providers/rules"
                        | "/providers/proxies"
                        | "/dns/query"
                        | "/cache/fakeip/flush"
                        | "/cache/dns/flush"
                        | "/upgrade/ui"
                        | "/script"
                        | "/profile/tracing"
                        | "/restart"
                        | "/group"
                        | "/traffic"
                        | "/logs"
                        | "/memory"
                ) {
                    // chi MethodNotAllowed (e.g. PUT /configs
                    // without a ConfigChecker, configs.go).
                    self.respond(&mut stream, api, 405, "text/plain", b"", "")
                        .await;
                } else {
                    self.respond_error(&mut stream, api, 404, "Resource not found")
                        .await;
                }
            }
        }
    }
}

impl ServiceManager {
    // proxies.go writes MarshalJSON directly, unlike render.JSON.
    pub(super) async fn respond_proxy_json(
        &self,
        stream: &mut TcpStream,
        api: &common::ClashApiOptions,
        value: Value,
    ) {
        let body = escape_json(value.to_string());
        self.respond(stream, api, 200, "application/json", body.as_bytes(), "")
            .await;
    }
}

pub(super) enum BodyKind {
    Config,
    Reload,
    Selector,
}

// Go decodes into a typed struct. Missing and null fields keep zero values.
// Unknown fields are ignored but a mistyped known field fails the whole request.
pub(super) fn decode_clash_body(raw: &[u8], kind: BodyKind) -> Result<Value, ()> {
    let parsed: Value = serde_json::from_slice(raw).map_err(|_| ())?;
    let fields = match parsed {
        Value::Null => return Ok(json!({})),
        Value::Object(map) => map,
        _ => return Err(()),
    };
    let mut out = Map::new();
    for (name, value) in fields {
        if value.is_null() {
            continue;
        }
        let key = name.to_ascii_lowercase();
        let valid = match (&kind, key.as_str()) {
            (BodyKind::Selector, "name")
            | (BodyKind::Reload, "path" | "payload")
            | (BodyKind::Config, "mode" | "log-level" | "bind-address") => value.is_string(),
            (
                BodyKind::Config,
                "port" | "socks-port" | "redir-port" | "tproxy-port" | "mixed-port",
            ) => value.is_i64(),
            (BodyKind::Config, "allow-lan" | "ipv6") => value.is_boolean(),
            (BodyKind::Config, "mode-list" | "modes") => value
                .as_array()
                .is_some_and(|items| items.iter().all(|v| v.is_string() || v.is_null())),
            (BodyKind::Config, "tun") => value.is_object(),
            _ => continue,
        };
        if !valid {
            return Err(());
        }
        out.insert(key, value);
    }
    Ok(Value::Object(out))
}

fn ordered_line(fields: &[(&str, Value)]) -> Vec<u8> {
    let mut line = String::from("{");
    for (i, (name, value)) in fields.iter().enumerate() {
        if i > 0 {
            line.push(',');
        }
        line.push_str(&json!(name).to_string());
        line.push(':');
        line.push_str(&value.to_string());
    }
    line.push_str("}\n");
    escape_json(line).into_bytes()
}
