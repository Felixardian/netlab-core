// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// HTTP/2 server bridging each request to the HTTP/1.1
/// handler over an in-memory duplex: the request is replayed
/// as HTTP/1.1, the handler's response (content-length,
/// chunked, or close-delimited streaming such as SSE) is
/// forwarded as h2 DATA. Connection upgrades (DERP,
/// websocket) run as RFC 8441 extended CONNECT tunnels: the
/// handler sees a synthesized HTTP/1.1 upgrade request, its
/// 101 becomes the h2 200, and DATA frames pipe both ways.
/// (Upstream Go cannot hijack an h2 stream, so this is a
/// superset; plain h1 upgrade semantics are unchanged.)
pub(crate) async fn handle_http_h2_bridge<F, Fut>(
    engine: Arc<Engine>,
    stream: PrefixStream,
    handler: Arc<F>,
    source: SocketAddr,
) where
    F: Fn(Arc<Engine>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder.enable_connect_protocol();
    let Ok(mut connection) = builder.handshake(stream).await else {
        return;
    };
    while let Some(request) = connection.accept().await {
        let Ok((request, respond)) = request else {
            break;
        };
        let engine = engine.clone();
        let handler = handler.clone();
        common::spawn_scoped(async move {
            handle_http_h2_request(engine, request, respond, handler, source).await;
        });
    }
}

pub(crate) async fn h2_send_data(send: &mut h2::SendStream<bytes::Bytes>, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let capacity = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
        let capacity = match capacity {
            Some(Ok(capacity)) if capacity > 0 => capacity.min(data.len()),
            _ => return false,
        };
        if send
            .send_data(bytes::Bytes::copy_from_slice(&data[..capacity]), false)
            .is_err()
        {
            return false;
        }
        data = &data[capacity..];
    }
    true
}

/// Extended CONNECT tunnel: replay as an HTTP/1.1 upgrade
/// request to the handler; on its 101 answer the h2 stream
/// with 200 and pipe DATA frames <-> handler bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_http_h2_tunnel<F, Fut>(
    engine: Arc<Engine>,
    method: String,
    path: String,
    authority: Option<String>,
    headers: Vec<(String, String)>,
    upgrade: String,
    mut body_stream: h2::RecvStream,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    handler: Arc<F>,
    source: SocketAddr,
) where
    F: Fn(Arc<Engine>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let handler_task = common::spawn_scoped(handler(engine, Box::pin(server_side), source));
    let (mut read_half, mut write_half) = tokio::io::split(client_side);
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    if let Some(authority) = &authority {
        head.push_str(&format!("Host: {authority}\r\n"));
    }
    for (name, value) in &headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
        ) {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Connection: Upgrade\r\nUpgrade: {upgrade}\r\n\r\n"
    ));
    if write_half.write_all(head.as_bytes()).await.is_err() || write_half.flush().await.is_err() {
        handler_task.abort();
        return;
    }
    // Read the handler response head.
    let mut buffered: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buffered.len() > 64 * 1024 {
            handler_task.abort();
            return;
        }
        match read_half.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                handler_task.abort();
                return;
            }
            Ok(n) => buffered.extend_from_slice(&chunk[..n]),
        }
    };
    let head_text = String::from_utf8_lossy(&buffered[..head_end]).into_owned();
    let mut lines = head_text.lines();
    let status: u16 = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(502);
    let mut builder = http::Response::builder().status(if status == 101 { 200 } else { status });
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "connection" | "keep-alive" | "upgrade" | "content-length" | "transfer-encoding"
        ) {
            continue;
        }
        builder = builder.header(name.as_str(), value.trim());
    }
    let Ok(mut send) = respond.send_response(builder.body(()).unwrap(), false) else {
        handler_task.abort();
        return;
    };
    let rest = buffered.split_off(head_end);
    if !rest.is_empty() && !h2_send_data(&mut send, &rest).await {
        handler_task.abort();
        return;
    }
    if status != 101 {
        // Non-upgrade answer: forward the rest close-delimited.
        loop {
            match read_half.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !h2_send_data(&mut send, &chunk[..n]).await {
                        break;
                    }
                }
            }
        }
        let _ = send.send_data(bytes::Bytes::new(), true);
        handler_task.abort();
        return;
    }
    // Bidirectional pipe until either side closes.
    loop {
        tokio::select! {
            data = body_stream.data() => {
                match data {
                    Some(Ok(chunk)) => {
                        let _ = body_stream.flow_control().release_capacity(chunk.len());
                        if write_half.write_all(&chunk).await.is_err()
                            || write_half.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            read = read_half.read(&mut chunk) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if !h2_send_data(&mut send, &chunk[..n]).await {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = send.send_data(bytes::Bytes::new(), true);
    handler_task.abort();
}

pub(crate) async fn handle_http_h2_request<F, Fut>(
    engine: Arc<Engine>,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    handler: Arc<F>,
    source: SocketAddr,
) where
    F: Fn(Arc<Engine>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let method = request.method().to_string();
    let uri = request.uri().clone();
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    let authority = uri.authority().map(|a| a.to_string());
    let headers: Vec<(String, String)> = request
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect();
    // RFC 8441 extended CONNECT (CONNECT + :protocol) or a
    // stray Upgrade header: tunnel instead of buffering.
    let protocol = request
        .extensions()
        .get::<h2::ext::Protocol>()
        .map(|p| p.as_str().to_string());
    let upgrade = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
        .map(|(_, value)| value.clone());
    if protocol.is_some() || upgrade.is_some() {
        let tunnel_method = if protocol.is_some() {
            "GET".to_string()
        } else {
            method.clone()
        };
        let tunnel_upgrade = protocol.or(upgrade).unwrap_or_default();
        handle_http_h2_tunnel(
            engine,
            tunnel_method,
            path,
            authority,
            headers,
            tunnel_upgrade,
            request.into_body(),
            respond,
            handler,
            source,
        )
        .await;
        return;
    }
    let mut body_stream = request.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = body_stream.data().await {
        let Ok(chunk) = chunk else { return };
        let _ = body_stream.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(&chunk);
        if body.len() > 64 * 1024 * 1024 {
            let response = http::Response::builder().status(413).body(()).unwrap();
            if let Ok(mut send) = respond.send_response(response, false) {
                let _ = send.send_data(bytes::Bytes::from_static(b"request too large\n"), true);
            }
            return;
        }
    }
    let (mut client_side, server_side) = tokio::io::duplex(64 * 1024);
    let handler_task = common::spawn_scoped(handler(engine, Box::pin(server_side), source));
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    if let Some(authority) = &authority {
        head.push_str(&format!("Host: {authority}\r\n"));
    }
    for (name, value) in &headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "connection" | "transfer-encoding" | "te" | "trailer"
        ) {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    if client_side.write_all(head.as_bytes()).await.is_err()
        || client_side.write_all(&body).await.is_err()
        || client_side.flush().await.is_err()
    {
        handler_task.abort();
        return;
    }
    // Read the handler response head.
    let mut buffered: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buffered.len() > 64 * 1024 {
            handler_task.abort();
            return;
        }
        match client_side.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                handler_task.abort();
                return;
            }
            Ok(n) => buffered.extend_from_slice(&chunk[..n]),
        }
    };
    let head_text = String::from_utf8_lossy(&buffered[..head_end]).into_owned();
    let mut lines = head_text.lines();
    let status: u16 = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(502);
    if status == 101 {
        // Upgrade protocols need HTTP/1.1 (see bridge docs).
        let response = http::Response::builder()
            .status(426)
            .header("content-type", "text/plain")
            .body(())
            .unwrap();
        if let Ok(mut send) = respond.send_response(response, false) {
            let _ = send.send_data(
                bytes::Bytes::from_static(b"connection upgrade requires HTTP/1.1\n"),
                true,
            );
        }
        handler_task.abort();
        return;
    }
    let mut builder = http::Response::builder().status(status);
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => content_length = value.parse().ok(),
            "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
            "connection"
            | "keep-alive"
            | "upgrade"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer" => {}
            _ => {
                builder = builder.header(name.as_str(), value);
            }
        }
    }
    let Ok(mut send) = respond.send_response(builder.body(()).unwrap(), false) else {
        handler_task.abort();
        return;
    };
    let mut rest = buffered.split_off(head_end);
    // Forward the body per its framing.
    if chunked {
        // Incremental dechunking.
        let mut pending = rest;
        'outer: loop {
            // Read one chunk-size line.
            let line_end = loop {
                if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                    break pos;
                }
                match client_side.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            };
            let size_text = String::from_utf8_lossy(&pending[..line_end]).into_owned();
            let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
                .unwrap_or(0);
            pending.drain(..line_end + 2);
            if size == 0 {
                break;
            }
            let mut remaining = size;
            while remaining > 0 {
                if pending.is_empty() {
                    match client_side.read(&mut chunk).await {
                        Ok(0) | Err(_) => break 'outer,
                        Ok(n) => pending.extend_from_slice(&chunk[..n]),
                    }
                    continue;
                }
                let take = remaining.min(pending.len());
                if !h2_send_data(&mut send, &pending[..take]).await {
                    handler_task.abort();
                    return;
                }
                pending.drain(..take);
                remaining -= take;
            }
            // Consume the trailing CRLF.
            while pending.len() < 2 {
                match client_side.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            }
            pending.drain(..2);
        }
    } else if let Some(length) = content_length {
        let mut remaining = length;
        while remaining > 0 {
            if rest.is_empty() {
                match client_side.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rest.extend_from_slice(&chunk[..n]),
                }
                continue;
            }
            let take = remaining.min(rest.len());
            if !h2_send_data(&mut send, &rest[..take]).await {
                handler_task.abort();
                return;
            }
            rest.drain(..take);
            remaining -= take;
        }
    } else {
        // Close-delimited (SSE): stream until the handler ends.
        if !rest.is_empty() && !h2_send_data(&mut send, &rest).await {
            handler_task.abort();
            return;
        }
        loop {
            match client_side.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !h2_send_data(&mut send, &chunk[..n]).await {
                        handler_task.abort();
                        return;
                    }
                }
            }
        }
    }
    let _ = send.send_data(bytes::Bytes::new(), true);
    handler_task.abort();
}
