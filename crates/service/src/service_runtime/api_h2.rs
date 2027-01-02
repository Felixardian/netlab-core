// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Stream with a peeked prefix replayed before the inner
/// stream (h2c preface detection for native gRPC).
pub(crate) struct PrefixStream {
    pub(crate) prefix: std::io::Cursor<Vec<u8>>,
    pub(crate) inner: BoxStream,
}

impl tokio::io::AsyncRead for PrefixStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            let position = self.prefix.position();
            let remaining = &self.prefix.get_ref()[position as usize..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.prefix.set_position(position + n as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Native gRPC over HTTP/2 (h2c or TLS h2 ALPN): same
/// StartedService dispatch as gRPC-Web, grpc-status trailers.
pub(crate) async fn handle_api_h2(
    engine: Arc<ServiceManager>,
    stream: PrefixStream,
    service: Arc<common::Service>,
) {
    let mut builder = h2::server::Builder::new();
    builder.enable_connect_protocol();
    let Ok(mut connection) = builder.handshake(stream).await else {
        return;
    };
    // Per-request tasks: the accept loop keeps polling the
    // connection, which is what flushes streaming responses
    // (handling inline would deadlock server-streaming).
    while let Some(request) = connection.accept().await {
        let Ok((request, respond)) = request else {
            break;
        };
        let engine = engine.clone();
        let service = service.clone();
        runtime::spawn_scoped(handle_api_h2_request(engine, request, respond, service));
    }
}

pub(crate) async fn handle_api_h2_request(
    engine: Arc<ServiceManager>,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    service: Arc<common::Service>,
) {
    let path = request.uri().path().to_string();
    let authorized = match &service.secret {
        None => true,
        Some(secret) => {
            request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                == Some(&format!("Bearer {secret}"))
        }
    };
    let mut body = request.into_body();
    let mut raw = Vec::new();
    while let Some(chunk) = body.data().await {
        let Ok(chunk) = chunk else { break };
        let _ = body.flow_control().release_capacity(chunk.len());
        if !service_body_push(&mut raw, &chunk) {
            // Over the 1 MiB raw-body cap: close the stream,
            // never dispatch a truncated/oversized message.
            respond.send_reset(h2::Reason::CANCEL);
            return;
        }
        // Server-streaming requests are one message; do not
        // wait for a half-close bidi clients never send.
        if raw.len() >= 5 {
            let len = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
            if raw.len() >= 5 + len {
                break;
            }
        }
    }
    let payload = grpc_web_unframe(&raw).unwrap_or_default();
    let method = path.rsplit('/').next().unwrap_or_default().to_string();
    let method = method.as_str();
    if api_is_streaming_method(method) {
        // Native gRPC server streaming: one DATA frame per
        // message, grpc-status in trailers.
        let known_service =
            path.contains("daemon.StartedService") || path.contains("grpc.health.v1.Health");
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let producer = if authorized && known_service && api_is_bidi_method(method) {
            // Bidi: keep reading client messages from the
            // request body stream.
            let (client_tx, client_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            if !payload.is_empty() {
                let _ = client_tx.try_send(payload.clone());
            }
            let mut leftover = raw.clone();
            if leftover.len() >= 5 {
                let len = u32::from_be_bytes(leftover[1..5].try_into().unwrap()) as usize;
                if leftover.len() >= 5 + len {
                    leftover.drain(..5 + len);
                } else {
                    leftover.clear();
                }
            } else {
                leftover.clear();
            }
            runtime::spawn_scoped(async move {
                let mut buffer = leftover;
                loop {
                    loop {
                        if buffer.len() < 5 {
                            break;
                        }
                        let len = u32::from_be_bytes(buffer[1..5].try_into().unwrap()) as usize;
                        if buffer.len() < 5 + len {
                            break;
                        }
                        let message = buffer[5..5 + len].to_vec();
                        buffer.drain(..5 + len);
                        if client_tx.send(message).await.is_err() {
                            return;
                        }
                    }
                    match body.data().await {
                        Some(Ok(chunk)) => {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            if !service_body_push(&mut buffer, &chunk) {
                                return;
                            }
                        }
                        _ => return,
                    }
                }
            });
            Some(runtime::spawn_scoped(api_bidi_produce(
                engine.clone(),
                method.to_string(),
                client_rx,
                tx,
            )))
        } else if authorized && known_service {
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
        let http_response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let Ok(mut send) = respond.send_response(http_response, false) else {
            return;
        };
        // A reset must also release a subscription with no new snapshots.
        while let Some(message) = tokio::select! {
            next = rx.recv() => next,
            _ = std::future::poll_fn(|cx| send.poll_reset(cx)), if method == "SubscribeTailscaleStatus" => None,
        } {
            // Capacity-waiting send (http_h2::h2_send_data):
            // a slow gRPC client backpressures the producer
            // channel instead of h2-internal queues.
            if !h2_send_data(&mut send, &grpc_web_frame(&message, false)).await {
                break;
            }
        }
        drop(rx);
        let (status, message) = match producer {
            Some(producer) => producer.await.unwrap_or((GRPC_OK, String::new())),
            None if !authorized => (GRPC_UNAUTHENTICATED, "invalid authorization".to_string()),
            None => (GRPC_UNIMPLEMENTED, format!("unknown service {path}")),
        };
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", status.to_string().parse().unwrap());
        if !message.is_empty() {
            if let Ok(value) = message.parse() {
                trailers.insert("grpc-message", value);
            }
        }
        let _ = send.send_trailers(trailers);
        return;
    }
    let (status, message, response) = if !authorized {
        (
            GRPC_UNAUTHENTICATED,
            "invalid authorization".to_string(),
            Vec::new(),
        )
    } else if path.contains("grpc.health.v1.Health") && method == "Check" {
        let mut out = Vec::new();
        proto_wire::int32(&mut out, 1, 1);
        (GRPC_OK, String::new(), out)
    } else if path.contains("daemon.StartedService") {
        api_dispatch(&engine, method, &payload).await
    } else {
        (
            GRPC_UNIMPLEMENTED,
            format!("unknown service {path}"),
            Vec::new(),
        )
    };
    let http_response = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let Ok(mut send) = respond.send_response(http_response, false) else {
        return;
    };
    if status == GRPC_OK {
        let _ = h2_send_data(&mut send, &grpc_web_frame(&response, false)).await;
    }
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", status.to_string().parse().unwrap());
    if !message.is_empty() {
        if let Ok(value) = message.parse() {
            trailers.insert("grpc-message", value);
        }
    }
    let _ = send.send_trailers(trailers);
}

/// Peek the h2c client preface; native gRPC clients send
/// "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", browsers/dashboard use
/// HTTP/1.1 on the same port (service/api server.go muxes
/// h2c + HTTP/1.1 similarly).
pub(crate) async fn handle_api_mux(
    engine: Arc<ServiceManager>,
    mut stream: BoxStream,
    service: Arc<common::Service>,
) {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut prefix = Vec::new();
    let mut chunk = [0u8; 24];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => prefix.extend_from_slice(&chunk[..n]),
        }
        if prefix.len() >= PREFACE.len() || !PREFACE.starts_with(&prefix) {
            break;
        }
    }
    if prefix.starts_with(PREFACE) {
        handle_api_h2(
            engine,
            PrefixStream {
                prefix: std::io::Cursor::new(prefix),
                inner: stream,
            },
            service,
        )
        .await;
    } else {
        let stream: BoxStream = Box::pin(PrefixStream {
            prefix: std::io::Cursor::new(prefix),
            inner: stream,
        });
        handle_api(engine, stream, service).await;
    }
}

pub(crate) async fn start_api(
    engine: &Arc<ServiceManager>,
    service: &common::Service,
) -> Result<(), CoreError> {
    start_dashboard(engine, service);
    let service = Arc::new(service.clone());
    let service_for_handler = service.clone();
    serve_tcp(
        engine,
        &service,
        &["h2", "http/1.1"],
        move |engine, stream, _| {
            let service = service_for_handler.clone();
            async move {
                handle_api_mux(engine, stream, service).await;
            }
        },
    )
    .await?;
    Ok(())
}
