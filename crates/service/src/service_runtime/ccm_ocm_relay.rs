// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Anthropic usage object (anthropic.Usage) -> stats delta.
pub(crate) fn ccm_usage_delta(usage: &serde_json::Value) -> UsageStats {
    UsageStats {
        input_tokens: usage["input_tokens"].as_i64().unwrap_or(0),
        output_tokens: usage["output_tokens"].as_i64().unwrap_or(0),
        cache_read_input_tokens: usage["cache_read_input_tokens"].as_i64().unwrap_or(0),
        cache_creation_input_tokens: usage["cache_creation_input_tokens"].as_i64().unwrap_or(0),
        cache_creation_5m_input_tokens: usage["cache_creation"]["ephemeral_5m_input_tokens"]
            .as_i64()
            .unwrap_or(0),
        cache_creation_1h_input_tokens: usage["cache_creation"]["ephemeral_1h_input_tokens"]
            .as_i64()
            .unwrap_or(0),
        ..Default::default()
    }
}

/// OpenAI usage extraction: chat completions vs responses
/// shapes (service/ocm/service.go handleResponseWithTracking).
pub(crate) fn ocm_usage_delta(
    value: &serde_json::Value,
    is_chat_completions: bool,
) -> (String, String, UsageStats) {
    let model = value["model"].as_str().unwrap_or_default().to_string();
    let service_tier = value["service_tier"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let usage = &value["usage"];
    let stats = if is_chat_completions {
        UsageStats {
            input_tokens: usage["prompt_tokens"].as_i64().unwrap_or(0),
            output_tokens: usage["completion_tokens"].as_i64().unwrap_or(0),
            cached_tokens: usage["prompt_tokens_details"]["cached_tokens"]
                .as_i64()
                .unwrap_or(0),
            ..Default::default()
        }
    } else {
        UsageStats {
            input_tokens: usage["input_tokens"].as_i64().unwrap_or(0),
            output_tokens: usage["output_tokens"].as_i64().unwrap_or(0),
            cached_tokens: usage["input_tokens_details"]["cached_tokens"]
                .as_i64()
                .unwrap_or(0),
            ..Default::default()
        }
    };
    (model, service_tier, stats)
}

pub(crate) struct TrackedResponse {
    pub(crate) tracker: Arc<UsageTracker>,
    pub(crate) kind: String,
    pub(crate) path: String,
    pub(crate) request_model: String,
    pub(crate) messages_count: i64,
    pub(crate) anthropic_beta: String,
    pub(crate) username: String,
}

/// Relay a tracked upstream response to the client while
/// extracting usage (handleResponseWithTracking in both
/// services). Headers/status go out first like the Go proxy;
/// the body is re-chunked. A content-encoded streaming body
/// is relayed as-is and not parsed (the tracked request path
/// strips Accept-Encoding, so upstreams answer identity).
pub(crate) async fn relay_tracked_response(
    stream: &mut BoxStream,
    upstream: &mut BoxStream,
    tracked: TrackedResponse,
) {
    let Some((status, headers, leftover)) = read_proxy_response_head(upstream).await else {
        write_proxy_error(stream, 502, "api_error", "upstream response read failed").await;
        return;
    };
    let header_map: HashMap<String, String> = headers.iter().cloned().collect();
    let content_type = proxy_header(&headers, "content-type").unwrap_or_default();
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let is_chat_completions = tracked.path == "/v1/chat/completions";
    let track = status == 200
        && (tracked.kind == "ccm"
            || is_chat_completions
            || tracked.path.starts_with("/v1/responses"));
    let mut is_streaming = media_type == "text/event-stream";
    if tracked.kind == "ocm" && !is_streaming && !is_chat_completions && content_type.is_empty() {
        is_streaming = true;
    }
    let content_encoding = proxy_header(&headers, "content-encoding")
        .unwrap_or_default()
        .to_string();
    let decompress = track
        && !is_streaming
        && matches!(
            content_encoding.trim().to_ascii_lowercase().as_str(),
            "gzip" | "x-gzip" | "deflate" | "br" | "zstd"
        );
    // Client head: upstream headers minus hop-by-hop/framing.
    let mut head = format!("HTTP/1.1 {status} {}\r\n", status_text(status));
    for (name, value) in &headers {
        if is_hop_by_hop(name) || name == "content-length" {
            continue;
        }
        if decompress && name == "content-encoding" {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    if stream.write_all(head.as_bytes()).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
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
    let mut decoder = ProxyBodyDecoder::new(leftover, mode, remaining);
    let week_start = if tracked.kind == "ccm" {
        ccm_week_start(&header_map)
    } else {
        ocm_week_start(&header_map)
    };
    let mut collected: Vec<u8> = Vec::new();
    let mut sse_leftover: Vec<u8> = Vec::new();
    // Streaming accumulators.
    let mut stream_model = String::new();
    let mut stream_tier = String::new();
    let mut stream_stats = UsageStats::default();
    let parse_sse = track && is_streaming && content_encoding.is_empty();
    while let Some(piece) = decoder.next_piece(upstream).await {
        if parse_sse {
            let mut data = std::mem::take(&mut sse_leftover);
            data.extend_from_slice(&piece);
            let mut lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
            sse_leftover = lines.pop().unwrap_or_default().to_vec();
            for line in lines {
                let line = match std::str::from_utf8(line) {
                    Ok(line) => line.trim(),
                    Err(_) => continue,
                };
                let Some(event_data) = line.strip_prefix("data: ") else {
                    continue;
                };
                if event_data == "[DONE]" {
                    continue;
                }
                let Ok(event) = serde_json::from_str::<serde_json::Value>(event_data) else {
                    continue;
                };
                if tracked.kind == "ccm" {
                    match event["type"].as_str() {
                        Some("message_start") => {
                            let message = &event["message"];
                            if let Some(model) = message["model"].as_str() {
                                if !model.is_empty() {
                                    stream_model = model.to_string();
                                }
                            }
                            let delta = ccm_usage_delta(&message["usage"]);
                            if delta.input_tokens > 0 {
                                stream_stats.input_tokens = delta.input_tokens;
                                stream_stats.cache_read_input_tokens =
                                    delta.cache_read_input_tokens;
                                stream_stats.cache_creation_input_tokens =
                                    delta.cache_creation_input_tokens;
                                stream_stats.cache_creation_5m_input_tokens =
                                    delta.cache_creation_5m_input_tokens;
                                stream_stats.cache_creation_1h_input_tokens =
                                    delta.cache_creation_1h_input_tokens;
                            }
                        }
                        Some("message_delta") => {
                            let output = event["usage"]["output_tokens"].as_i64().unwrap_or(0);
                            if output > 0 {
                                stream_stats.output_tokens = output;
                            }
                        }
                        _ => {}
                    }
                } else if is_chat_completions {
                    let (model, tier, delta) = ocm_usage_delta(&event, true);
                    if !model.is_empty() {
                        stream_model = model;
                    }
                    if !tier.is_empty() {
                        stream_tier = tier;
                    }
                    if delta.input_tokens > 0 {
                        stream_stats.input_tokens = delta.input_tokens;
                        stream_stats.cached_tokens = delta.cached_tokens;
                    }
                    if delta.output_tokens > 0 {
                        stream_stats.output_tokens = delta.output_tokens;
                    }
                } else if event["type"].as_str() == Some("response.completed") {
                    let (model, tier, delta) = ocm_usage_delta(&event["response"], false);
                    if !model.is_empty() {
                        stream_model = model;
                    }
                    if !tier.is_empty() {
                        stream_tier = tier;
                    }
                    if delta.input_tokens > 0 {
                        stream_stats.input_tokens = delta.input_tokens;
                        stream_stats.cached_tokens = delta.cached_tokens;
                    }
                    if delta.output_tokens > 0 {
                        stream_stats.output_tokens = delta.output_tokens;
                    }
                }
            }
        } else if track && !is_streaming {
            collected.extend_from_slice(&piece);
        }
        if decompress {
            // Relay after decompression below; body is buffered.
            continue;
        }
        let mut chunk = format!("{:x}\r\n", piece.len()).into_bytes();
        chunk.extend_from_slice(&piece);
        chunk.extend_from_slice(b"\r\n");
        if stream.write_all(&chunk).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
    if decompress {
        let body = decompress_proxy_body(&content_encoding, &collected)
            .unwrap_or_else(|| collected.clone());
        collected = body.clone();
        if !body.is_empty() {
            let mut chunk = format!("{:x}\r\n", body.len()).into_bytes();
            chunk.extend_from_slice(&body);
            chunk.extend_from_slice(b"\r\n");
            let _ = stream.write_all(&chunk).await;
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
    let _ = stream.flush().await;
    if !track {
        return;
    }
    if is_streaming {
        if !parse_sse {
            return;
        }
        let model = if stream_model.is_empty() {
            tracked.request_model.clone()
        } else {
            stream_model
        };
        if model.is_empty() || (stream_stats.input_tokens <= 0 && stream_stats.output_tokens <= 0) {
            return;
        }
        if tracked.kind == "ccm" {
            let total_input = stream_stats.input_tokens
                + stream_stats.cache_creation_input_tokens
                + stream_stats.cache_read_input_tokens;
            let context_window = ccm_detect_context_window(&tracked.anthropic_beta, total_input);
            stream_stats.messages_count = tracked.messages_count;
            tracked.tracker.add_usage(
                &model,
                "",
                context_window,
                week_start,
                &tracked.username,
                stream_stats,
            );
        } else {
            let context_window =
                ocm_detect_context_window(&model, &stream_tier, stream_stats.input_tokens);
            tracked.tracker.add_usage(
                &model,
                &stream_tier,
                context_window,
                week_start,
                &tracked.username,
                stream_stats,
            );
        }
        return;
    }
    // Non-streaming JSON body.
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&collected) else {
        return;
    };
    if tracked.kind == "ccm" {
        let mut delta = ccm_usage_delta(&value["usage"]);
        if delta.input_tokens <= 0 && delta.output_tokens <= 0 {
            return;
        }
        let model = value["model"]
            .as_str()
            .filter(|m| !m.is_empty())
            .unwrap_or(&tracked.request_model)
            .to_string();
        if model.is_empty() {
            return;
        }
        let total_input =
            delta.input_tokens + delta.cache_creation_input_tokens + delta.cache_read_input_tokens;
        let context_window = ccm_detect_context_window(&tracked.anthropic_beta, total_input);
        delta.messages_count = tracked.messages_count;
        tracked.tracker.add_usage(
            &model,
            "",
            context_window,
            week_start,
            &tracked.username,
            delta,
        );
    } else {
        let (model, tier, delta) = ocm_usage_delta(&value, is_chat_completions);
        if delta.input_tokens <= 0 && delta.output_tokens <= 0 {
            return;
        }
        let model = if model.is_empty() {
            tracked.request_model.clone()
        } else {
            model
        };
        if model.is_empty() {
            return;
        }
        let context_window = ocm_detect_context_window(&model, &tier, delta.input_tokens);
        tracked.tracker.add_usage(
            &model,
            &tier,
            context_window,
            week_start,
            &tracked.username,
            delta,
        );
    }
}

/// ocm websocket relay (`service/ocm/service_websocket.go`):
/// dial upstream wss, forward the upgrade, relay whole
/// messages both ways (ping answered, fragmentation
/// reassembled), account usage from response.completed.
/// Deviations: no session registry/shutdown close (this
/// runtime has no service stop hook), client upgrade failure
/// answers 400 JSON instead of a bare close.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_ocm_websocket(
    engine: Arc<ServiceManager>,
    stream: BoxStream,
    proxy: Arc<CredentialProxy>,
    request: HttpRequest,
    rest: Vec<u8>,
    proxy_path: String,
    username: String,
    access_token: String,
    account_id: String,
    api_key_mode: bool,
) {
    let mut stream = stream;
    let base = proxy.upstream_base(api_key_mode);
    let (mut upstream, host, base_path) = match dial_upstream(&engine, &proxy, &base).await {
        Ok(v) => v,
        Err(_) => {
            write_proxy_error(
                &mut stream,
                502,
                "api_error",
                "upstream websocket connection failed",
            )
            .await;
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
    let upstream_key = base64_encode(&random_bytes::<16>());
    let mut head = format!(
        "GET {base_path}{proxy_path}{query} HTTP/1.1\r\nHost: {host}\r\n\
         Upgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {upstream_key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    // isForwardableWebSocketRequestHeader.
    let mut sent: Vec<String> = Vec::new();
    for (name, value) in &request.headers {
        if is_hop_by_hop(name) || name == "authorization" || name.starts_with("sec-websocket-") {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
        sent.push(name.clone());
    }
    for (name, value) in &proxy.headers {
        if sent.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            // Go Header.Del + Set semantics need the earlier
            // copy dropped; our head is already written, so
            // only append overrides not already sent.
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Authorization: Bearer {access_token}\r\n"));
    if !account_id.is_empty() {
        head.push_str(&format!("ChatGPT-Account-Id: {account_id}\r\n"));
    }
    head.push_str("\r\n");
    if upstream.write_all(head.as_bytes()).await.is_err() || upstream.flush().await.is_err() {
        write_proxy_error(
            &mut stream,
            502,
            "api_error",
            "upstream websocket connection failed",
        )
        .await;
        return;
    }
    let Some((status, upstream_headers, upstream_rest)) =
        read_proxy_response_head(&mut upstream).await
    else {
        write_proxy_error(
            &mut stream,
            502,
            "api_error",
            "upstream websocket connection failed",
        )
        .await;
        return;
    };
    if status != 101 {
        write_proxy_error(
            &mut stream,
            502,
            "api_error",
            "upstream websocket connection failed",
        )
        .await;
        return;
    }
    let header_map: HashMap<String, String> = upstream_headers.iter().cloned().collect();
    let week_start = ocm_week_start(&header_map);
    let Some(client_key) = request.header("sec-websocket-key") else {
        write_proxy_error(
            &mut stream,
            400,
            "invalid_request_error",
            "missing sec-websocket-key",
        )
        .await;
        return;
    };
    let mut client_head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n",
        ws_accept_key(client_key)
    );
    if let Some(protocol) = request.header("sec-websocket-protocol") {
        // Echo the first offered subprotocol if upstream
        // selected one; otherwise leave unselected.
        if let Some(selected) = proxy_header(&upstream_headers, "sec-websocket-protocol") {
            let _ = protocol;
            client_head.push_str(&format!("Sec-WebSocket-Protocol: {selected}\r\n"));
        }
    }
    // isForwardableResponseHeader.
    for (name, value) in &upstream_headers {
        if name.starts_with("x-codex-")
            || name.starts_with("x-reasoning")
            || name == "openai-model"
            || name.contains("-secondary-")
        {
            client_head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    client_head.push_str("\r\n");
    if stream.write_all(client_head.as_bytes()).await.is_err() || stream.flush().await.is_err() {
        return;
    }
    let (client_read, client_write) = tokio::io::split(stream);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let client_write = Arc::new(tokio::sync::Mutex::new(client_write));
    let upstream_write = Arc::new(tokio::sync::Mutex::new(upstream_write));
    // response.create model hand-off (official chan cap 1).
    let model_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let tracker = proxy.usage.clone();

    async fn relay_direction<R: tokio::io::AsyncRead + Unpin>(
        mut reader: R,
        mut buffered: Vec<u8>,
        writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
        pong_writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
        mask_outgoing: bool,
        mut inspect: impl FnMut(u8, &[u8]),
    ) {
        let mut message_opcode = 0u8;
        let mut message: Vec<u8> = Vec::new();
        loop {
            let Some(frame) = ws_read_frame(&mut reader, &mut buffered, 64 * 1024 * 1024).await
            else {
                break;
            };
            match frame.opcode {
                8 => {
                    let close = ws_encode_frame(8, &frame.payload, mask_outgoing);
                    let mut writer = writer.lock().await;
                    let _ = writer.write_all(&close).await;
                    let _ = writer.flush().await;
                    break;
                }
                9 => {
                    // Pong back to the sender (masked when the
                    // sender is the upstream server side... the
                    // pong goes to whoever pinged: client pings
                    // get unmasked pongs, upstream pings masked).
                    let pong = ws_encode_frame(10, &frame.payload, !mask_outgoing);
                    let mut pong_writer = pong_writer.lock().await;
                    if pong_writer.write_all(&pong).await.is_err() {
                        break;
                    }
                    let _ = pong_writer.flush().await;
                }
                10 => {}
                0 => {
                    message.extend_from_slice(&frame.payload);
                    if frame.fin {
                        inspect(message_opcode, &message);
                        let encoded = ws_encode_frame(message_opcode, &message, mask_outgoing);
                        message = Vec::new();
                        let mut writer = writer.lock().await;
                        if writer.write_all(&encoded).await.is_err() {
                            break;
                        }
                        let _ = writer.flush().await;
                    }
                }
                opcode => {
                    message_opcode = opcode;
                    message = frame.payload;
                    if frame.fin {
                        inspect(message_opcode, &message);
                        let encoded = ws_encode_frame(message_opcode, &message, mask_outgoing);
                        message = Vec::new();
                        let mut writer = writer.lock().await;
                        if writer.write_all(&encoded).await.is_err() {
                            break;
                        }
                        let _ = writer.flush().await;
                    }
                }
            }
        }
    }

    let client_to_upstream = {
        let model_slot = model_slot.clone();
        let tracker = tracker.clone();
        relay_direction(
            client_read,
            rest,
            upstream_write.clone(),
            client_write.clone(),
            true,
            move |opcode, data| {
                if opcode == 1 && tracker.is_some() {
                    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
                        if value["type"].as_str() == Some("response.create") {
                            if let Some(model) = value["model"].as_str() {
                                if !model.is_empty() {
                                    let mut slot = model_slot.lock().unwrap();
                                    if slot.is_none() {
                                        *slot = Some(model.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            },
        )
    };
    let upstream_to_client = {
        let model_slot = model_slot.clone();
        let tracker = tracker.clone();
        let mut request_model = String::new();
        relay_direction(
            upstream_read,
            upstream_rest,
            client_write.clone(),
            upstream_write.clone(),
            false,
            move |opcode, data| {
                if opcode != 1 {
                    return;
                }
                let Some(tracker) = &tracker else { return };
                if let Some(model) = model_slot.lock().unwrap().take() {
                    request_model = model;
                }
                let Ok(event) = serde_json::from_slice::<serde_json::Value>(data) else {
                    return;
                };
                if event["type"].as_str() != Some("response.completed") {
                    return;
                }
                let (model, tier, delta) = ocm_usage_delta(&event["response"], false);
                if delta.input_tokens <= 0 && delta.output_tokens <= 0 {
                    return;
                }
                let model = if model.is_empty() {
                    request_model.clone()
                } else {
                    model
                };
                if model.is_empty() {
                    return;
                }
                let context_window = ocm_detect_context_window(&model, &tier, delta.input_tokens);
                tracker.add_usage(&model, &tier, context_window, week_start, &username, delta);
            },
        )
    };
    tokio::select! {
        _ = client_to_upstream => {}
        _ = upstream_to_client => {}
    }
}
