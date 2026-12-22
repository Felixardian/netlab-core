// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// HTTP/2 server bridging each request to the HTTP/1.1
/// handler over an in-memory duplex: the request is replayed
/// as HTTP/1.1 with its body streamed (content-length framing
/// when the client declared one, chunked otherwise; no
/// bridge-imposed body cap, matching Go's http.Server — each
/// handler's own limit applies, e.g. realm's official
/// middleware.RequestSize(4096)), and the handler's response
/// (content-length, chunked, or close-delimited streaming
/// such as SSE) is forwarded as h2 DATA. Connection upgrades
/// are not tunneled: upstream Go cannot hijack an h2 stream
/// and does not advertise RFC 8441 extended CONNECT, so the
/// Upgrade header is stripped like Go's h2 server strips
/// connection-specific headers and the handler answers as it
/// would upstream (e.g. DERP 426); plain h1 upgrade semantics
/// are unchanged.
pub(crate) async fn handle_http_h2_bridge<F, Fut>(
    engine: Arc<ServiceManager>,
    stream: PrefixStream,
    handler: Arc<F>,
    source: SocketAddr,
) where
    F: Fn(Arc<ServiceManager>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    // No enable_connect_protocol: upstream Go's http.Server
    // does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL.
    let builder = h2::server::Builder::new();
    let Ok(mut connection) = builder.handshake(stream).await else {
        return;
    };
    while let Some(request) = connection.accept().await {
        let Ok((request, respond)) = request else {
            break;
        };
        let engine = engine.clone();
        let handler = handler.clone();
        runtime::spawn_scoped(async move {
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

pub(crate) async fn handle_http_h2_request<F, Fut>(
    engine: Arc<ServiceManager>,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    handler: Arc<F>,
    source: SocketAddr,
) where
    F: Fn(Arc<ServiceManager>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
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
    // Extended CONNECT is not advertised (see bridge docs);
    // a client sending :protocol anyway gets 501 instead of
    // a tunnel, as upstream Go cannot hijack the stream.
    if request.extensions().get::<h2::ext::Protocol>().is_some() {
        let response = http::Response::builder()
            .status(501)
            .header("content-type", "text/plain")
            .body(())
            .unwrap();
        if let Ok(mut send) = respond.send_response(response, false) {
            let _ = send.send_data(
                bytes::Bytes::from_static(b"extended CONNECT not supported\n"),
                true,
            );
        }
        return;
    }
    let content_length: Option<u64> = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok());
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let handler_task = runtime::spawn_scoped(handler(engine, Box::pin(server_side), source));
    let (mut client_read, mut client_write) = tokio::io::split(client_side);
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    if let Some(authority) = &authority {
        head.push_str(&format!("Host: {authority}\r\n"));
    }
    for (name, value) in &headers {
        let lower = name.to_ascii_lowercase();
        // Connection-specific headers are stripped by Go's h2
        // server (upgrade included); expect is answered by
        // the h2 layer, never forwarded to the handler.
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
                | "expect"
        ) {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    match content_length {
        Some(length) => head.push_str(&format!(
            "Content-Length: {length}\r\nConnection: close\r\n\r\n"
        )),
        None => head.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"),
    }
    // Stream the request body to the handler concurrently
    // with reading its response: no bridge body cap and no
    // whole-body buffering (Go http.Server semantics; the
    // handler's own limit still applies and may answer
    // early, which aborts this writer below).
    let mut body_stream = request.into_body();
    let writer_task = runtime::spawn_scoped(async move {
        if client_write.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        while let Some(chunk) = body_stream.data().await {
            let Ok(chunk) = chunk else { return };
            let _ = body_stream.flow_control().release_capacity(chunk.len());
            let written = if content_length.is_some() {
                client_write.write_all(&chunk).await
            } else if chunk.is_empty() {
                Ok(())
            } else {
                let frame = format!("{:x}\r\n", chunk.len());
                match client_write.write_all(frame.as_bytes()).await {
                    Ok(()) => match client_write.write_all(&chunk).await {
                        Ok(()) => client_write.write_all(b"\r\n").await,
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            };
            if written.is_err() || client_write.flush().await.is_err() {
                return;
            }
        }
        if content_length.is_none() {
            let _ = client_write.write_all(b"0\r\n\r\n").await;
        }
        let _ = client_write.flush().await;
        let _ = client_write.shutdown().await;
    });
    // Abort both tasks on every exit path (early handler
    // response, client disconnect, normal completion).
    struct AbortOnDrop(tokio::task::JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _handler_task = AbortOnDrop(handler_task);
    let _writer_task = AbortOnDrop(writer_task);
    // Read the handler response head.
    let mut buffered: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buffered.len() > 64 * 1024 {
            return;
        }
        match client_read.read(&mut chunk).await {
            Ok(0) | Err(_) => {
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
                match client_read.read(&mut chunk).await {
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
                    match client_read.read(&mut chunk).await {
                        Ok(0) | Err(_) => break 'outer,
                        Ok(n) => pending.extend_from_slice(&chunk[..n]),
                    }
                    continue;
                }
                let take = remaining.min(pending.len());
                if !h2_send_data(&mut send, &pending[..take]).await {
                    return;
                }
                pending.drain(..take);
                remaining -= take;
            }
            // Consume the trailing CRLF.
            while pending.len() < 2 {
                match client_read.read(&mut chunk).await {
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
                match client_read.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rest.extend_from_slice(&chunk[..n]),
                }
                continue;
            }
            let take = remaining.min(rest.len());
            if !h2_send_data(&mut send, &rest[..take]).await {
                return;
            }
            rest.drain(..take);
            remaining -= take;
        }
    } else {
        // Close-delimited (SSE): stream until the handler ends.
        if !rest.is_empty() && !h2_send_data(&mut send, &rest).await {
            return;
        }
        loop {
            match client_read.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !h2_send_data(&mut send, &chunk[..n]).await {
                        return;
                    }
                }
            }
        }
    }
    let _ = send.send_data(bytes::Bytes::new(), true);
}
