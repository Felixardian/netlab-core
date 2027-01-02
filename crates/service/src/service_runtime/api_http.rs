// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// One flushed HTTP/1.1 chunk carrying a gRPC-Web frame
/// (base64 per flush in text mode, web_bridge.go
/// base64ResponseWriter.Flush).
pub(crate) async fn write_grpc_web_chunk(
    stream: &mut BoxStream,
    frame: Vec<u8>,
    text_mode: bool,
) -> bool {
    let body = if text_mode {
        base64_encode(&frame).into_bytes()
    } else {
        frame
    };
    let mut chunk = format!("{:x}\r\n", body.len()).into_bytes();
    chunk.extend_from_slice(&body);
    chunk.extend_from_slice(b"\r\n");
    stream.write_all(&chunk).await.is_ok() && stream.flush().await.is_ok()
}

pub(crate) async fn handle_api(
    engine: Arc<ServiceManager>,
    mut stream: BoxStream,
    service: Arc<common::Service>,
) {
    let Some((request, rest)) = read_http_request(&mut stream, 4 * 1024 * 1024).await else {
        return;
    };
    // service/api/server.go CORS.
    let origin = request.header("origin").unwrap_or_default().to_string();
    let allowed_origins = if service.access_control_allow_origin.is_empty() {
        vec!["*".to_string()]
    } else {
        service.access_control_allow_origin.clone()
    };
    let mut cors: Vec<(String, String)> = Vec::new();
    if allowed_origins.iter().any(|o| o == "*") {
        cors.push(("Access-Control-Allow-Origin".into(), "*".into()));
    } else if allowed_origins.iter().any(|o| o == &origin) {
        cors.push(("Access-Control-Allow-Origin".into(), origin.clone()));
    }
    cors.push((
        "Access-Control-Allow-Methods".into(),
        "GET, POST, OPTIONS".into(),
    ));
    cors.push((
        "Access-Control-Allow-Headers".into(),
        "Content-Type, Authorization, X-Grpc-Web, X-User-Agent, Grpc-Timeout".into(),
    ));
    cors.push((
        "Access-Control-Expose-Headers".into(),
        "Grpc-Status, Grpc-Message, Grpc-Status-Details-Bin".into(),
    ));
    if service.access_control_allow_private_network {
        cors.push(("Access-Control-Allow-Private-Network".into(), "true".into()));
    }
    cors.push(("Access-Control-Max-Age".into(), "300".into()));
    if request.method == "OPTIONS" {
        write_http_response(&mut stream, 204, "text/plain", b"", &cors).await;
        return;
    }
    // web_bridge.go ServeHTTP order: websocket bridge first.
    let is_websocket_grpc = request.header("upgrade").is_some_and(|v| {
        v.split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("websocket"))
    }) && request
        .header("sec-websocket-protocol")
        .is_some_and(|v| v.split(',').any(|t| t.trim() == "grpc-websockets"));
    if is_websocket_grpc {
        handle_api_websocket(engine, stream, service, request, rest, &cors).await;
        return;
    }
    let content_type = request
        .header("content-type")
        .unwrap_or_default()
        .to_string();
    if request.method == "POST" && content_type.starts_with("application/grpc-web") {
        // daemon auth interceptor: Bearer secret when configured.
        let authorized = match &service.secret {
            None => true,
            Some(secret) => request.header("authorization") == Some(&format!("Bearer {secret}")),
        };
        let text_mode = content_type.contains("grpc-web-text");
        let body = if text_mode {
            base64_decode(&String::from_utf8_lossy(&request.body)).unwrap_or_default()
        } else {
            request.body.clone()
        };
        let payload = grpc_web_unframe(&body).unwrap_or_default();
        // Path: /daemon.StartedService/<Method> or
        // /grpc.health.v1.Health/Check.
        let method = request
            .path
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string();
        let method = method.as_str();
        if api_is_streaming_method(method) {
            // Server streaming over gRPC-Web: chunked body,
            // one flushed chunk per gRPC frame, trailer frame
            // last (web_bridge.go webResponseWriter).
            let known_service = request.path.contains("daemon.StartedService")
                || request.path.contains("grpc.health.v1.Health");
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            let producer = if authorized && known_service {
                Some(runtime::spawn_scoped(api_stream_produce(
                    engine.clone(),
                    method.to_string(),
                    payload.clone(),
                    tx,
                )))
            } else {
                drop(tx);
                None
            };
            let out_type = if text_mode {
                "application/grpc-web-text"
            } else {
                "application/grpc-web+proto"
            };
            let mut head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {out_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
            );
            for (name, value) in &cors {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str("\r\n");
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            // A status subscription can stay unchanged indefinitely. After its
            // initial frame, notice disconnects even without a subsequent write.
            let mut watch_disconnect = false;
            while let Some(message) = tokio::select! {
                next = rx.recv() => next,
                _ = stream.read_u8(), if watch_disconnect => None,
            } {
                watch_disconnect = method == "SubscribeTailscaleStatus";
                if !write_grpc_web_chunk(&mut stream, grpc_web_frame(&message, false), text_mode)
                    .await
                {
                    break;
                }
            }
            drop(rx);
            let (status, message) = match producer {
                Some(producer) => producer.await.unwrap_or((GRPC_OK, String::new())),
                None if !authorized => (GRPC_UNAUTHENTICATED, "invalid authorization".to_string()),
                None => (
                    GRPC_UNIMPLEMENTED,
                    format!("unknown service {}", request.path),
                ),
            };
            let trailer = format!("grpc-status: {status}\r\ngrpc-message: {message}\r\n");
            let _ = write_grpc_web_chunk(
                &mut stream,
                grpc_web_frame(trailer.as_bytes(), true),
                text_mode,
            )
            .await;
            let _ = stream.write_all(b"0\r\n\r\n").await;
            let _ = stream.flush().await;
            return;
        }
        let (status, message, response) = if !authorized {
            (
                GRPC_UNAUTHENTICATED,
                "invalid authorization".to_string(),
                Vec::new(),
            )
        } else if request.path.contains("grpc.health.v1.Health") && method == "Check" {
            // HealthCheckResponse{status=1 SERVING=1}
            let mut out = Vec::new();
            proto_wire::int32(&mut out, 1, 1);
            (GRPC_OK, String::new(), out)
        } else if request.path.contains("daemon.StartedService") {
            api_dispatch(&engine, method, &payload).await
        } else {
            (
                GRPC_UNIMPLEMENTED,
                format!("unknown service {}", request.path),
                Vec::new(),
            )
        };
        let mut framed = Vec::new();
        if status == GRPC_OK {
            framed.extend_from_slice(&grpc_web_frame(&response, false));
        }
        let trailer = format!("grpc-status: {status}\r\ngrpc-message: {message}\r\n");
        framed.extend_from_slice(&grpc_web_frame(trailer.as_bytes(), true));
        let (out_body, out_type) = if text_mode {
            (
                base64_encode(&framed).into_bytes(),
                "application/grpc-web-text",
            )
        } else {
            (framed, "application/grpc-web+proto")
        };
        write_http_response(&mut stream, 200, out_type, &out_body, &cors).await;
        return;
    }
    // service/api/server.go: observability handler mounted
    // at /observability/v1 with Bearer secret auth.
    if request.path == "/observability/v1" || request.path.starts_with("/observability/v1/") {
        engine
            .handle_observability_api(
                &mut stream,
                service.secret.as_deref(),
                &request.method,
                &request.path,
                &request.query,
                request.header("authorization"),
            )
            .await;
        return;
    }
    // Dashboard static files (service/api/dashboard.go):
    // /dashboard/ prefix, root redirects there.
    if service.dashboard_enabled {
        if request.path == "/" || request.path == "/dashboard" {
            let mut headers = cors.clone();
            headers.push(("Location".into(), "/dashboard/".into()));
            write_http_response(&mut stream, 302, "text/plain", b"", &headers).await;
            return;
        }
        {
            let dir = dashboard_dir(&service);
            let relative = request
                .path
                .strip_prefix("/dashboard/")
                .unwrap_or_else(|| request.path.trim_start_matches('/'));
            let relative = if relative.is_empty() {
                "index.html"
            } else {
                relative
            };
            if !relative.contains("..") {
                let path = std::path::Path::new(&dir).join(relative);
                if let Ok(content) = std::fs::read(&path) {
                    let content_type = match path.extension().and_then(|e| e.to_str()) {
                        Some("html") => "text/html",
                        Some("js") => "text/javascript",
                        Some("css") => "text/css",
                        Some("json") => "application/json",
                        _ => "application/octet-stream",
                    };
                    write_http_response(&mut stream, 200, content_type, &content, &cors).await;
                    return;
                }
            }
        }
    }
    write_http_response(
        &mut stream,
        404,
        "text/plain",
        b"404 page not found\n",
        &cors,
    )
    .await;
}

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 0xf) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let value = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for (i, b) in chunk.iter().enumerate() {
            if *b == b'=' {
                pad += 1;
            } else {
                vals[i] = value(*b)?;
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 && chunk.len() > 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 && chunk.len() > 3 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Some(out)
}
