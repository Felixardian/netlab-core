//! Split from `quic_server.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- naive h3 server ----

pub async fn serve_naive_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<common::User>,
) {
    serve_connect_h3(engine, endpoint, tag, users, true).await
}

/// HTTP inbound over h3 (CONNECT, no naive padding).
pub async fn serve_http_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<common::User>,
) {
    serve_connect_h3(engine, endpoint, tag, users, false).await
}

pub(super) async fn serve_connect_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<common::User>,
    padding: bool,
) {
    let users = Arc::new(users);
    let gate = quic_accept_gate();
    while let Some(incoming) = endpoint.accept().await {
        let Some((incoming, permit)) = admit_incoming(&gate, incoming) else {
            continue;
        };
        let engine = engine.clone();
        let tag = tag.clone();
        let users = users.clone();
        runtime::spawn_scoped(async move {
            let _permit = permit;
            let source = incoming.remote_address();
            let Ok(conn) = incoming.await else { return };
            let Ok(mut h3_conn) =
                h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
                    .await
            else {
                return;
            };
            while let Ok(Some(resolver)) = h3_conn.accept().await {
                let engine = engine.clone();
                let tag = tag.clone();
                let users = users.clone();
                runtime::spawn_scoped(async move {
                    let _ = naive_h3_request(engine, resolver, &tag, source, &users, padding).await;
                });
            }
        });
    }
}

pub(super) async fn naive_h3_request(
    engine: Arc<dyn DialContext>,
    resolver: h3::server::RequestResolver<h3_quinn::Connection, bytes::Bytes>,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
    padding: bool,
) -> Result<(), CoreError> {
    let (request, mut stream) = resolver
        .resolve_request()
        .await
        .map_err(|e| msg(format!("naive h3 resolve: {e}")))?;
    let rejection = if padding {
        super::super::naive::naive_reject(request.method(), request.headers())
    } else {
        (request.method() != http::Method::CONNECT).then_some(405)
    };
    if let Some(code) = rejection {
        let response = http::Response::builder().status(code).body(()).unwrap();
        let _ = stream.send_response(response).await;
        let _ = stream.finish().await;
        return Err(msg("naive h3: only CONNECT"));
    }
    let mut auth_user: Option<String> = None;
    if !users.is_empty() {
        // metadata.User feeds auth_user routing (official
        // naive/http inbound); scheme case-insensitive.
        let ok = match request
            .headers()
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| super::super::server::basic_auth_user(v, users))
        {
            Some(matched) => {
                auth_user = matched;
                true
            }
            None => false,
        };
        if !ok {
            let response = http::Response::builder()
                .status(407)
                .header(http::header::PROXY_AUTHENTICATE, "Basic")
                .body(())
                .unwrap();
            let _ = stream.send_response(response).await;
            let _ = stream.finish().await;
            return Err(msg("naive h3: auth required"));
        }
    }
    let authority = request
        .uri()
        .authority()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let (host, port) = common::split_host_port(&authority, 443);
    let source = crate::inbound::accept::forwarded_http_source(
        request.headers(),
        source,
        &engine.forwarded_policy(),
    );
    let target = target_of(tag, host, port, "tcp", Some(source), auth_user);
    let plan = engine.route_plan(&target, 0, false)?;
    if plan.decision.as_ref().is_some_and(|d| d.is_reject()) {
        let response = http::Response::builder().status(403).body(()).unwrap();
        let _ = stream.send_response(response).await;
        let _ = stream.finish().await;
        return Err(msg("naive h3: rejected by route rule"));
    }
    let mut target = target;
    plan.apply_override(&mut target);
    let upstream = match engine.dial(&target).await {
        Ok(upstream) => upstream,
        Err(e) => {
            let response = http::Response::builder().status(502).body(()).unwrap();
            let _ = stream.send_response(response).await;
            let _ = stream.finish().await;
            return Err(e);
        }
    };
    let mut builder = http::Response::builder().status(200);
    if padding {
        builder = builder.header("padding", crate::outbound::naive::generate_padding_header());
    }
    let response = builder.body(()).unwrap();
    stream
        .send_response(response)
        .await
        .map_err(|e| msg(format!("naive h3 response: {e}")))?;
    let (mut up_rd, mut up_wr) = tokio::io::split(upstream);
    let (data_tx, mut data_rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(64);
    runtime::spawn_scoped(async move {
        let mut writer = crate::outbound::naive::PaddingWriter::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match up_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let framed = if padding {
                        writer.encode(&buf[..n])
                    } else {
                        buf[..n].to_vec()
                    };
                    if data_tx.send(bytes::Bytes::from(framed)).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut reader = crate::outbound::naive::PaddingReader::default();
    loop {
        tokio::select! {
            data = stream.recv_data() => {
                match data {
                    Ok(Some(chunk)) => {
                        use bytes::Buf;
                        let decoded = if padding {
                            reader.decode(chunk.chunk())
                        } else {
                            chunk.chunk().to_vec()
                        };
                        if !decoded.is_empty() {
                            up_wr.write_all(&decoded).await?;
                        }
                    }
                    _ => break,
                }
            }
            data = data_rx.recv() => {
                match data {
                    Some(data) => {
                        if stream.send_data(data).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    let _ = stream.finish().await;
    let _ = up_wr.shutdown().await;
    Ok(())
}
