// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ================= exchange pipeline =================

pub(crate) fn data_path_hint(
    rule: &CompiledRule<MapLocal>,
    _rewrite: &Option<RewriteProgram>,
) -> String {
    if rule.options.data_type == "file" {
        rule.options.data.clone()
    } else {
        rule.options.resource.clone()
    }
}

pub(crate) fn content_type_for_path(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    let path = lower.split('?').next().unwrap_or("");
    if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".html") || path.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") {
        "text/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".jpg") || path.ends_with(".jpeg") {
        "image/jpeg"
    } else if path.ends_with(".gif") {
        "image/gif"
    } else if path.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

impl Processing {
    /// One HTTP exchange through rewrite + scripts
    /// (`rewrite.go` request/response pipelines). `dial` opens the
    /// routed upstream stream for a (possibly rewritten) target.
    pub async fn exchange<F, Fut>(
        &self,
        engine: &Arc<crate::Engine>,
        mut request: HttpMessage,
        target: &Target,
        dial: F,
    ) -> Result<HttpMessage, CoreError>
    where
        F: Fn(Target) -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        self.parsed_requests.fetch_add(1, Ordering::Relaxed);
        let mut notes: Vec<String> = Vec::new();
        let mut note = |text: &str| notes.push(text.to_string());
        decode_body(&mut request);
        // Request header rewrite.
        let request_snapshot = request.clone();
        self.rewrite_headers("request", &mut request, &request_snapshot, &mut note);
        // URL rewrite / reject / redirect (first match wins).
        if let Some(rewrite) = &self.rewrite {
            for rule in &rewrite.urls {
                let match_message = MatchMessage {
                    url: &request.url,
                    method: &request.method,
                    request_headers: &request.headers,
                    status: None,
                    response_headers: None,
                };
                if !rule_matches(rule, &match_message) {
                    continue;
                }
                note(&rule.label);
                match rule.options.action.as_str() {
                    "reject" => {
                        return Ok(local_response(
                            403,
                            Vec::new(),
                            b"Request rejected by SBR rewrite\n".to_vec(),
                        ))
                    }
                    "reject-200" => {
                        return Ok(local_response(
                            200,
                            vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
                            Vec::new(),
                        ))
                    }
                    "reject-dict" => {
                        return Ok(local_response(
                            200,
                            vec![("Content-Type".into(), "application/json".into())],
                            b"{}".to_vec(),
                        ))
                    }
                    "reject-tinygif" => {
                        return Ok(local_response(
                            200,
                            vec![("Content-Type".into(), "image/gif".into())],
                            option::base64_decode_strict(
                                "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
                            )
                            .unwrap_or_default(),
                        ))
                    }
                    action => {
                        let next = rule
                            .pattern
                            .replace(&request.url, rule.options.replacement.as_str())
                            .into_owned();
                        let next = if action == "header" {
                            next.strip_prefix("ws://")
                                .map(|rest| format!("http://{rest}"))
                                .unwrap_or(next)
                        } else {
                            next
                        };
                        if parse_url(&next).is_err() {
                            note(&format!("{}: invalid rewritten URL discarded", rule.label));
                            break;
                        }
                        if action == "302" || action == "307" {
                            return Ok(local_response(
                                action.parse().unwrap_or(302),
                                vec![("Location".into(), next)],
                                Vec::new(),
                            ));
                        }
                        request.url = next;
                        if let Ok(parsed) = parse_url(&request.url) {
                            request.set_header("Host", vec![authority_of(&parsed)]);
                        }
                        break;
                    }
                }
            }
            // Map remote (first match wins).
            for rule in &rewrite.remote {
                let match_message = MatchMessage {
                    url: &request.url,
                    method: &request.method,
                    request_headers: &request.headers,
                    status: None,
                    response_headers: None,
                };
                if !rule_matches(rule, &match_message) {
                    continue;
                }
                let next = rule
                    .pattern
                    .replace(&request.url, rule.options.replacement.as_str())
                    .into_owned();
                let parsed = parse_url(&next)?;
                request.url = next;
                if !rule.options.preserve_host {
                    request.set_header("Host", vec![authority_of(&parsed)]);
                }
                note(&rule.label);
                break;
            }
        }
        let request_grpc = GrpcBody::prepare(&mut request);
        // Request body rewrite (never on gRPC framing).
        if request_grpc.is_some() && self.has_body_rules("request", &request) {
            note("body rewrite skipped: gRPC framing is not rewritten");
        } else if self.has_body_rules("request", &request) {
            let snapshot = request.clone();
            let mut body = std::mem::take(&mut request.body);
            self.rewrite_body("request", &snapshot, None, &mut body, &mut note);
            request.body = body;
        }
        // Request scripts.
        for rule in self.scripts_for("request", &request) {
            if request_grpc.is_some() && rule.options.requires_body && !grpc_unary_script(rule) {
                note(&format!(
                    "{}: skipped on gRPC (needs grpc_mode unary + binary_body)",
                    rule.label
                ));
                continue;
            }
            let result = self.run_http_script(engine, rule, &request, None, &mut note);
            let result = match result {
                Ok(result) => result,
                Err(e) => {
                    note(&format!(
                        "{}: script skipped; original message preserved: {e}",
                        rule.label
                    ));
                    continue;
                }
            };
            if result.abort {
                return Err(msg("HTTP processing aborted by script"));
            }
            if let Some(headers) = result.headers {
                let host = headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone());
                request.headers = headers
                    .into_iter()
                    .filter(|(n, _)| !n.eq_ignore_ascii_case("host"))
                    .collect();
                if let Some(host) = host {
                    request.set_header("Host", vec![host]);
                }
            }
            if let Some(url) = result.url {
                parse_url(&url)?;
                request.url = url;
                if let Ok(parsed) = parse_url(&request.url) {
                    request.set_header("Host", vec![authority_of(&parsed)]);
                }
            }
            if let Some(method) = result.method {
                request.method = method;
            }
            if let Some(body) = result.body {
                request.body = body;
            }
            if let Some(response) = result.response {
                return Ok(response);
            }
        }
        if let Some(grpc) = request_grpc {
            if let Err(e) = grpc.finish(&mut request) {
                note(&format!("gRPC request restored: {e}"));
            }
        }
        // Map local (first match wins).
        if let Some(rewrite) = &self.rewrite {
            for (rule, data) in &rewrite.local {
                let match_message = MatchMessage {
                    url: &request.url,
                    method: &request.method,
                    request_headers: &request.headers,
                    status: None,
                    response_headers: None,
                };
                if !rule_matches(rule, &match_message) {
                    continue;
                }
                // File/URL data loads through the resource
                // store off the async runtime; a load failure
                // skips map-local and continues upstream (SBR).
                let data = match data {
                    LocalData::Embedded(data) => data.clone(),
                    LocalData::Resource(spec) => {
                        let store = self.resources.clone();
                        let spec = spec.clone();
                        let dial = engine.script_dial_closure();
                        let skip_verify = self
                            .mitm
                            .as_ref()
                            .is_some_and(|m| m.skip_server_cert_verify);
                        match tokio::task::spawn_blocking(move || {
                            store.load(&spec, dial, skip_verify)
                        })
                        .await
                        {
                            Ok(Ok(data)) => data,
                            Ok(Err(e)) => {
                                note(&format!("{}: Map Local skipped: {e}", rule.label));
                                continue;
                            }
                            Err(e) => {
                                note(&format!("{}: Map Local skipped: {e}", rule.label));
                                continue;
                            }
                        }
                    }
                };
                let mut headers: Vec<(String, String)> = rule
                    .options
                    .headers
                    .iter()
                    .map(|h| (canonical_header(&h.name), h.value.clone()))
                    .collect();
                if !headers
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
                {
                    let content_type =
                        if rule.options.data_type == "file" || !rule.options.resource.is_empty() {
                            content_type_for_path(&data_path_hint(rule, &self.rewrite))
                        } else {
                            match rule.options.data_type.as_str() {
                                "tiny-gif" => "image/gif",
                                "base64" => "application/octet-stream",
                                _ => "text/plain; charset=utf-8",
                            }
                        };
                    headers.push(("Content-Type".into(), content_type.into()));
                }
                note(&format!("{}: local response", rule.label));
                let status = if rule.options.status == 0 {
                    200
                } else {
                    rule.options.status as u16
                };
                return Ok(local_response(status, headers, data));
            }
        }
        // Upstream exchange.
        let parsed = parse_url(&request.url)?;
        let mut upstream_target = target.clone();
        upstream_target.host = parsed.host.clone();
        // The URL usually carries no explicit port; the routed
        // destination port wins (SBR binds upstream to it).
        let default_port = if parsed.scheme == "https" { 443 } else { 80 };
        upstream_target.port = if parsed.port == default_port
            && target.port != default_port
            && parsed.host.eq_ignore_ascii_case(&target.host)
        {
            target.port
        } else {
            parsed.port
        };
        let stream = dial(upstream_target.clone()).await.map_err(|e| {
            msg(format!(
                "dial {}:{}: {e}",
                upstream_target.host, upstream_target.port
            ))
        })?;
        let mut response = if parsed.scheme == "https" {
            let skip_verify = self
                .mitm
                .as_ref()
                .is_some_and(|m| m.skip_server_cert_verify);
            let config = tls_client_config(skip_verify, &["http/1.1"]);
            let server_name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
                .map_err(|e| msg(format!("invalid server name: {e}")))?;
            let connector = tokio_rustls::TlsConnector::from(config);
            let tls = connector
                .connect(server_name, stream)
                .await
                .map_err(|e| msg(format!("upstream TLS: {e}")))?;
            self.exchange_upstream(tls, &request).await?
        } else {
            self.exchange_upstream(stream, &request).await?
        };
        decode_body(&mut response);
        let response_grpc = GrpcBody::prepare(&mut response);
        // Response header rewrite.
        let snapshot = response.clone();
        self.rewrite_headers("response", &mut response, &request, &mut note);
        let _ = snapshot;
        // Response body rewrite (never on gRPC framing).
        if response_grpc.is_some() && self.has_body_rules("response", &request) {
            note("body rewrite skipped: gRPC framing is not rewritten");
        } else if self.has_body_rules("response", &request) {
            let snapshot = response.clone();
            let mut body = std::mem::take(&mut response.body);
            self.rewrite_body("response", &request, Some(&snapshot), &mut body, &mut note);
            response.body = body;
        }
        // Response scripts.
        for rule in self.scripts_for("response", &request) {
            if response_grpc.is_some() && rule.options.requires_body && !grpc_unary_script(rule) {
                note(&format!(
                    "{}: skipped on gRPC (needs grpc_mode unary + binary_body)",
                    rule.label
                ));
                continue;
            }
            if rule.options.requires_body
                && exceeds_limit(response.body.len(), rule.options.max_body_bytes)
            {
                note(&format!(
                    "{}: skipped unavailable or oversized response body",
                    rule.label
                ));
                continue;
            }
            let result = self.run_http_script(engine, rule, &request, Some(&response), &mut note);
            let result = match result {
                Ok(result) => result,
                Err(e) => {
                    note(&format!(
                        "{}: script skipped; original message preserved: {e}",
                        rule.label
                    ));
                    continue;
                }
            };
            if result.abort {
                return Err(msg("HTTP processing aborted by script"));
            }
            if let Some(status) = result.status {
                response.status = status;
            }
            if let Some(headers) = result.headers {
                response.headers = headers;
            }
            if let Some(body) = result.body {
                response.body = body;
            }
        }
        if let Some(grpc) = response_grpc {
            if let Err(e) = grpc.finish(&mut response) {
                note(&format!("gRPC response restored: {e}"));
            }
        }
        for line in notes {
            engine.log(LogLevel::Debug, format!("processing: {line}"));
        }
        Ok(response)
    }

    pub(crate) async fn exchange_upstream<S>(
        &self,
        stream: S,
        request: &HttpMessage,
    ) -> Result<HttpMessage, CoreError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut buffered = BufferedStream {
            inner: stream,
            buf: Vec::new(),
        };
        let mut out = write_message_head(request, true);
        out.extend_from_slice(&request.body);
        buffered.inner.write_all(&out).await?;
        buffered.inner.flush().await?;
        read_response(&mut buffered, &request.method).await
    }

    pub(crate) fn run_http_script(
        &self,
        engine: &Arc<crate::Engine>,
        rule: &CompiledRule<HttpScript>,
        request: &HttpMessage,
        response: Option<&HttpMessage>,
        note: &mut dyn FnMut(&str),
    ) -> Result<ScriptResult, CoreError> {
        let dial = engine.script_dial_closure();
        let source = self.script_source(
            dial.as_ref(),
            &rule.options.source,
            &rule.options.resource,
            &rule.options.script_path,
            rule.options.script_update_interval,
            rule.options.debug,
        )?;
        if rule.options.requires_body && !rule.options.binary_body {
            let body = response.map_or(&request.body, |r| &r.body);
            if std::str::from_utf8(body).is_err() {
                note(&format!(
                    "{}: skipped non-UTF-8 body (use binary_body)",
                    rule.label
                ));
                return Ok(ScriptResult::default());
            }
        }
        let invocation = ScriptInvocation {
            label: rule.label.clone(),
            kind: format!("http-{}", rule.options.phase),
            source,
            argument: rule.options.argument.clone(),
            timeout_ms: rule.options.timeout_ms,
            binary_body: rule.options.binary_body,
            request: Some(request.clone()),
            response: response.cloned(),
            requires_body: rule.options.requires_body,
            full_headers: rule.options.full_headers,
            http_client: rule.options.http_client.clone(),
            storage_namespace: rule.options.storage_namespace.clone(),
            storage_key: script_storage_key(&rule.options.source, &rule.options.resource),
            extra_globals: Vec::new(),
            network: engine_network(engine),
            stream: false,
        };
        let result = self.run_script(invocation, dial, note)?;
        note(&rule.label);
        Ok(result)
    }

    /// Generic/event/cron task execution (`script_tasks.go`).
    pub fn run_task(
        &self,
        engine: &Arc<crate::Engine>,
        kind: &str,
        index: usize,
        extra_globals: Vec<(String, serde_json::Value)>,
    ) -> Result<(), CoreError> {
        let scripts = self
            .scripts
            .as_ref()
            .ok_or_else(|| msg("scripts not enabled"))?;
        let (
            label,
            source,
            resource,
            script_path,
            interval,
            debug,
            argument,
            timeout_ms,
            http_client,
            namespace,
        ) = match kind {
            "generic" => {
                let rule = scripts
                    .generic
                    .get(index)
                    .ok_or_else(|| msg(format!("generic script {index} not found")))?;
                (
                    format!("scripts.generic[{index}] {}", rule.name),
                    rule.source.clone(),
                    rule.resource.clone(),
                    rule.script_path.clone(),
                    rule.script_update_interval,
                    rule.debug,
                    rule.argument.clone(),
                    rule.timeout_ms,
                    rule.http_client.clone(),
                    rule.storage_namespace.clone(),
                )
            }
            "event" => {
                let rule = scripts
                    .event
                    .get(index)
                    .ok_or_else(|| msg(format!("event script {index} not found")))?;
                (
                    format!("scripts.event[{index}] {}", rule.name),
                    rule.source.clone(),
                    rule.resource.clone(),
                    rule.script_path.clone(),
                    rule.script_update_interval,
                    rule.debug,
                    rule.argument.clone(),
                    rule.timeout_ms,
                    rule.http_client.clone(),
                    rule.storage_namespace.clone(),
                )
            }
            "cron" => {
                let rule = scripts
                    .cron
                    .get(index)
                    .ok_or_else(|| msg(format!("cron script {index} not found")))?;
                (
                    format!("scripts.cron[{index}] {}", rule.name),
                    rule.source.clone(),
                    rule.resource.clone(),
                    rule.script_path.clone(),
                    rule.script_update_interval,
                    rule.debug,
                    rule.argument.clone(),
                    rule.timeout_ms,
                    rule.http_client.clone(),
                    rule.storage_namespace.clone(),
                )
            }
            _ => return Err(msg(format!("unknown script task kind {kind}"))),
        };
        let dial = engine.script_dial_closure();
        let source = self.script_source(
            dial.as_ref(),
            &source,
            &resource,
            &script_path,
            interval,
            debug,
        )?;
        let invocation = ScriptInvocation {
            label,
            kind: kind.to_string(),
            source,
            argument,
            timeout_ms,
            binary_body: false,
            request: None,
            response: None,
            requires_body: false,
            full_headers: false,
            http_client,
            storage_namespace: namespace,
            storage_key: script_storage_key("", &resource),
            extra_globals,
            network: engine_network(engine),
            stream: false,
        };
        let mut note = |text: &str| engine.log(LogLevel::Info, text);
        self.run_script(invocation, dial, &mut note)?;
        Ok(())
    }

    /// Fire event scripts (`script_tasks.go` notify).
    pub fn notify_event(&self, engine: &Arc<crate::Engine>, event: &str) {
        let Some(scripts) = &self.scripts else {
            return;
        };
        for (index, rule) in scripts.event.iter().enumerate() {
            if rule.disabled || rule.event != event {
                continue;
            }
            let extra = vec![(
                "$event".to_string(),
                serde_json::json!({"name": event, "data": null}),
            )];
            if let Err(e) = self.run_task(engine, "event", index, extra) {
                engine.log(LogLevel::Warn, format!("script event {event}: {e}"));
            }
        }
    }

    /// Cron scheduler (`script_cron.go`): fields match in the
    /// job timezone; a job never overlaps itself and missed
    /// minutes are not caught up.
    pub fn start_cron(self: &Arc<Self>, engine: Arc<crate::Engine>) {
        let Some(scripts) = &self.scripts else {
            return;
        };
        if scripts.cron.iter().all(|rule| rule.disabled) {
            return;
        }
        let running: Arc<Vec<AtomicBool>> = Arc::new(
            scripts
                .cron
                .iter()
                .map(|_| AtomicBool::new(false))
                .collect(),
        );
        let processing = self.clone();
        tokio::spawn(async move {
            let mut last_minute = -1i64;
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let now = unix_now();
                let minute = now.div_euclid(60);
                if minute == last_minute {
                    continue;
                }
                last_minute = minute;
                let Some(scripts) = &processing.scripts else {
                    return;
                };
                for (index, rule) in scripts.cron.iter().enumerate() {
                    if rule.disabled || !cron_matches_tz(&rule.cron, &rule.timezone, now) {
                        continue;
                    }
                    if running[index].swap(true, Ordering::SeqCst) {
                        continue;
                    }
                    let processing = processing.clone();
                    let engine = engine.clone();
                    let running = running.clone();
                    let extra = vec![(
                        "$cronexp".to_string(),
                        serde_json::Value::String(rule.cron.clone()),
                    )];
                    tokio::task::spawn_blocking(move || {
                        if let Err(e) = processing.run_task(&engine, "cron", index, extra) {
                            engine.log(LogLevel::Warn, format!("script cron: {e}"));
                        }
                        running[index].store(false, Ordering::SeqCst);
                    });
                }
            }
        });
    }
}

pub(crate) fn script_storage_key(source: &str, resource: &str) -> String {
    use sha2::Digest;
    let seed = if !resource.is_empty() {
        resource
    } else {
        source
    };
    let hash = sha2::Sha256::digest(seed.as_bytes());
    format!(
        "script.{}",
        hash[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}
