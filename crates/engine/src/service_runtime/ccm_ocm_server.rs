// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) async fn handle_credential_proxy(
    engine: Arc<Engine>,
    mut stream: BoxStream,
    proxy: Arc<CredentialProxy>,
) {
    let Some((request, rest)) = read_http_request(&mut stream, 32 * 1024 * 1024).await else {
        return;
    };
    // service/ccm/service.go + service/ocm/service.go ServeHTTP.
    if !request.path.starts_with("/v1/") {
        if proxy.kind == "ccm" {
            write_proxy_error(&mut stream, 404, "not_found_error", "Not found").await;
        } else {
            write_proxy_error(
                &mut stream,
                404,
                "invalid_request_error",
                "path must start with /v1/",
            )
            .await;
        }
        return;
    }
    // ServeHTTP order: path, ocm mode/chat check, user auth,
    // then getAccessToken (with refresh).
    let api_key_mode = proxy.api_key_mode_cached();
    let proxy_path = if proxy.kind == "ocm" && !api_key_mode {
        if request.path == "/v1/chat/completions" {
            write_proxy_error(
                &mut stream,
                400,
                "invalid_request_error",
                "chat completions endpoint is only available in API key mode",
            )
            .await;
            return;
        }
        request
            .path
            .strip_prefix("/v1")
            .unwrap_or(&request.path)
            .to_string()
    } else {
        request.path.clone()
    };
    let mut username = String::new();
    if !proxy.users.is_empty() {
        let auth = request.header("authorization").unwrap_or_default();
        if auth.is_empty() {
            write_proxy_error(&mut stream, 401, "authentication_error", "missing api key").await;
            return;
        }
        let Some(token) = auth.strip_prefix("Bearer ") else {
            write_proxy_error(
                &mut stream,
                401,
                "authentication_error",
                "invalid api key format",
            )
            .await;
            return;
        };
        match proxy.users.iter().find(|(_, t)| t == token) {
            Some((name, _)) => username = name.clone(),
            None => {
                write_proxy_error(&mut stream, 401, "authentication_error", "invalid api key")
                    .await;
                return;
            }
        }
    }
    let (access_token, account_id, api_key_mode) = match proxy.access_token_refresh(&engine).await {
        Ok(v) => v,
        Err(e) => {
            engine.log_tagged(
                LogLevel::Error,
                &proxy.log_tag(),
                format!("get access token: {e}"),
            );
            write_proxy_error(
                &mut stream,
                401,
                "authentication_error",
                "Authentication failed",
            )
            .await;
            return;
        }
    };
    if proxy.kind == "ocm"
        && request
            .header("upgrade")
            .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
        && request.path.starts_with("/v1/responses")
    {
        handle_ocm_websocket(
            engine,
            stream,
            proxy,
            request,
            rest,
            proxy_path,
            username,
            access_token,
            account_id,
            api_key_mode,
        )
        .await;
        return;
    }
    // Request model/messages for usage accounting
    // (ServeHTTP body peek when the tracker is on).
    let (mut request_model, mut messages_count) = (String::new(), 0i64);
    if proxy.usage.is_some() {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&request.body) {
            request_model = value["model"].as_str().unwrap_or_default().to_string();
            if proxy.kind == "ccm" {
                messages_count = value["messages"].as_array().map_or(0, |m| m.len() as i64);
            }
        }
    }
    let base = proxy.upstream_base(api_key_mode);
    let (mut upstream, host, base_path) = match dial_upstream(&engine, &proxy, &base).await {
        Ok(v) => v,
        Err(e) => {
            write_proxy_error(&mut stream, 502, "api_error", &e.to_string()).await;
            return;
        }
    };
    let query = if request.query.is_empty() {
        String::new()
    } else {
        let pairs: Vec<String> = request
            .query
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        format!("?{}", pairs.join("&"))
    };
    let mut head = format!(
        "{} {base_path}{proxy_path}{query} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n",
        request.method,
        request.body.len()
    );
    // Tracked ccm strips Accept-Encoding so the transport
    // decompresses for usage counting (service.go); ocm is
    // stripped too here (deviation: official ocm forwards it
    // and then cannot parse a compressed body).
    let strip_accept_encoding = proxy.usage.is_some()
        && !proxy
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"));
    let mut sent: Vec<String> = Vec::new();
    for (name, value) in &request.headers {
        if is_hop_by_hop(name) || name == "authorization" {
            continue;
        }
        if strip_accept_encoding && name == "accept-encoding" {
            continue;
        }
        if proxy.kind == "ccm" && name == "anthropic-beta" {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
        sent.push(name.clone());
    }
    let anthropic_beta = request
        .header("anthropic-beta")
        .unwrap_or_default()
        .to_string();
    if proxy.kind == "ccm" {
        // anthropic-beta oauth value prepended (service.go).
        let beta = match request.header("anthropic-beta") {
            Some(existing) if !existing.is_empty() => {
                format!("oauth-2025-04-20,{existing}")
            }
            _ => "oauth-2025-04-20".to_string(),
        };
        head.push_str(&format!("anthropic-beta: {beta}\r\n"));
    }
    for (name, value) in &proxy.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Authorization: Bearer {access_token}\r\n"));
    if !account_id.is_empty() {
        head.push_str(&format!("ChatGPT-Account-Id: {account_id}\r\n"));
    }
    head.push_str("\r\n");
    if upstream.write_all(head.as_bytes()).await.is_err()
        || upstream.write_all(&request.body).await.is_err()
        || upstream.flush().await.is_err()
    {
        write_proxy_error(&mut stream, 502, "api_error", "upstream write failed").await;
        return;
    }
    if let Some(tracker) = &proxy.usage {
        relay_tracked_response(
            &mut stream,
            &mut upstream,
            TrackedResponse {
                tracker: tracker.clone(),
                kind: proxy.kind.clone(),
                path: request.path.clone(),
                request_model,
                messages_count,
                anthropic_beta,
                username,
            },
        )
        .await;
        return;
    }
    // Stream the response back verbatim (status line, headers,
    // body); hop-by-hop headers are left as upstream sent them
    // except Connection which we force close. Deviation from
    // the Go proxy which strips hop-by-hop response headers.
    let mut buf = [0u8; 8192];
    loop {
        match upstream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                let _ = stream.flush().await;
            }
        }
    }
}

pub(crate) async fn start_credential_proxy(
    engine: &Arc<Engine>,
    service: &option::Service,
) -> Result<(), CoreError> {
    // usageTracker Load at Start; a corrupt usages file logs
    // and disables tracking (service.go Start).
    let usage = service.usages_path.as_ref().and_then(|path| {
        match UsageTracker::load(
            &service.service_type,
            path,
            Some(engine.logger().clone()),
            common::instance_log_tag("service", &service.service_type, &service.tag),
        ) {
            Ok(tracker) => Some(tracker),
            Err(e) => {
                engine.log_tagged(
                    LogLevel::Error,
                    &common::instance_log_tag("service", &service.service_type, &service.tag),
                    format!("load usage statistics: {e}, usage tracking and saving disabled"),
                );
                None
            }
        }
    });
    let proxy = Arc::new(CredentialProxy {
        kind: service.service_type.clone(),
        tag: service.tag.clone(),
        credential_path: service.credential_path.clone().unwrap_or_default(),
        users: service.users.clone(),
        headers: service.headers.clone(),
        detour: service.detour.clone(),
        upstream_override: Mutex::new(
            engine
                .service
                .credential_proxy_upstream
                .lock()
                .unwrap()
                .get(&service.tag)
                .cloned(),
        ),
        usage,
        credentials: Mutex::new(None),
    });
    // Start reads credentials and fails startup when they are
    // unreadable (service.go Start platformReadCredentials).
    let credentials = proxy
        .load_credentials()
        .map_err(|e| msg(format!("read credentials: {e}")))?;
    if proxy.kind == "ccm" && credentials.get("claudeAiOauth").is_none() {
        return Err(msg(
            "read credentials: claudeAiOauth field not found in credentials",
        ));
    }
    *proxy.credentials.lock().unwrap() = Some(credentials);
    serve_tcp_http(
        engine,
        service,
        &["h2", "http/1.1"],
        move |engine, stream, _| {
            let proxy = proxy.clone();
            async move {
                handle_credential_proxy(engine, stream, proxy).await;
            }
        },
    )
    .await?;
    Ok(())
}
