// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Version 0/2 (http2_transport.go): HTTP/2 when ALPN
/// negotiates h2; on mismatch fall back to HTTP/1.1 and
/// remember the authority (unless fallback is disabled).
pub(crate) async fn http2_round_trip(
    ctx: &Arc<dyn HttpClientContext>,
    transport: &HttpTransport,
    spec: &RequestSpec,
    resource_download: bool,
) -> Result<HttpResponse, CoreError> {
    let client = &transport.client;
    let authority = spec.url.pool_authority();
    let fallback = !client.disable_version_fallback;
    if fallback
        && transport
            .shared
            .state
            .lock()
            .unwrap()
            .h2_fallback
            .contains(&authority)
    {
        return http1_round_trip(ctx, transport, spec, resource_download).await;
    }
    match http2_round_trip_inner(ctx, transport, spec, resource_download).await {
        Ok(response) => Ok(response),
        Err(H2Error::AlpnMismatch) => {
            if !fallback {
                return Err(msg("fallback to HTTP/1.1"));
            }
            transport
                .shared
                .state
                .lock()
                .unwrap()
                .h2_fallback
                .insert(authority);
            http1_round_trip(ctx, transport, spec, resource_download).await
        }
        Err(H2Error::Other(e)) => {
            // Go Transport retries idempotent requests on a
            // fresh connection when the h2 stream dies
            // (broken pipe through a detour leaf); fall back
            // to HTTP/1.1 once for GET instead of failing
            // the whole provider/rule-set fetch.
            if fallback && spec.method == "GET" {
                ctx.log_tagged(
                    common::LogLevel::Warn,
                    "httpclient",
                    format!("http2 fetch failed ({e}); retrying over http/1.1"),
                );
                return http1_round_trip(ctx, transport, spec, resource_download).await;
            }
            Err(e)
        }
    }
}

pub(crate) async fn http2_round_trip_inner(
    ctx: &Arc<dyn HttpClientContext>,
    transport: &HttpTransport,
    spec: &RequestSpec,
    resource_download: bool,
) -> Result<HttpResponse, H2Error> {
    let client = &transport.client;
    let (headers, host_override, client_accept_encoding) =
        effective_headers(client, spec).map_err(H2Error::Other)?;
    let key = http_pool_key(&**ctx, client, spec);
    // Pooled session first; a dead pooled session is
    // retried once on a fresh connection.
    // Unpooled concurrent session must stay alive for the
    // exchange; dropping it aborts its connection task.
    let mut _unpooled: Option<H2Session> = None;
    for attempt in 0..2 {
        let pooled = if attempt == 0 {
            transport.shared.state.lock().unwrap().pools[pool_index(resource_download)]
                .h2
                .get(&key)
                .map(|session| {
                    (
                        session.send.clone(),
                        session.task.id(),
                        session.active.clone(),
                    )
                })
        } else {
            None
        };
        let reused = pooled.is_some();
        let pooled_task = pooled.as_ref().map(|(_, id, _)| *id);
        let mut active = pooled.as_ref().map(|(_, _, active)| active.clone());
        let mut send_request = match pooled {
            Some((send_request, _, _)) => send_request,
            None => {
                let alpn: &[&str] = if client.disable_version_fallback {
                    &["h2"]
                } else {
                    &["h2", "http/1.1"]
                };
                let (stream, negotiated) =
                    http_dial_tcp(ctx, client, &spec.url.host, spec.url.port, Some(alpn))
                        .await
                        .map_err(H2Error::Other)?;
                if negotiated.as_deref() != Some("h2") {
                    return Err(H2Error::AlpnMismatch);
                }
                let mut builder = h2::client::Builder::new();
                // HTTP2Options (http2_config.go): windows and
                // stream cap; keep-alive ping mapping is in
                // the module docs. Windows clamp to
                // 2^31-1, the largest legal HTTP/2 flow
                // window (Go passes the int through and the
                // peer rejects larger SETTINGS values).
                if let Some(window) = client.quic.stream_receive_window.filter(|w| *w > 0) {
                    builder.initial_window_size(window.min(i32::MAX as u64) as u32);
                }
                if let Some(window) = client.quic.connection_receive_window.filter(|w| *w > 0) {
                    builder.initial_connection_window_size(window.min(i32::MAX as u64) as u32);
                }
                if client.quic.max_concurrent_streams > 0 {
                    builder.max_concurrent_streams(
                        client.quic.max_concurrent_streams.min(u32::MAX as i64) as u32,
                    );
                }
                // C-TR-2: bound the h2 handshake by the
                // official TCPTimeout (15s); a peer stalling
                // after TLS otherwise hangs the fetch forever.
                let (send_request, mut connection) =
                    tokio::time::timeout(Duration::from_secs(15), builder.handshake(stream))
                        .await
                        .map_err(|_| H2Error::Other(msg("http2 handshake timeout")))?
                        .map_err(|e| H2Error::Other(msg(format!("http2 handshake: {e}"))))?;
                // HTTP2Options keep_alive_period /
                // idle_timeout (Go SendPingTimeout /
                // PingTimeout): ping on the period, close
                // the session when no pong arrives within
                // idle_timeout (default 15s, Go's default).
                let keep_alive_period = client
                    .quic
                    .keep_alive_period
                    .as_deref()
                    .and_then(common::parse_duration)
                    .filter(|d| !d.is_zero());
                let ping_pong = connection.ping_pong();
                let (ping_pong, probe) = if keep_alive_period.is_some() {
                    (ping_pong, None)
                } else {
                    (None, ping_pong)
                };
                let connection_task = runtime::spawn_scoped(async move {
                    let _ = connection.await;
                });
                let abort_handle = connection_task.abort_handle();
                // C-TR-2: the h2 handshake only sends the
                // client preface; a PING ack proves the peer
                // speaks h2 within TCPTimeout instead of
                // hanging the fetch on a stalled peer.
                if let Some(mut probe) = probe {
                    match tokio::time::timeout(
                        Duration::from_secs(15),
                        probe.ping(h2::Ping::opaque()),
                    )
                    .await
                    {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => {
                            connection_task.abort();
                            return Err(H2Error::Other(msg(format!("http2 handshake: {e}"))));
                        }
                        Err(_) => {
                            connection_task.abort();
                            return Err(H2Error::Other(msg("http2 handshake timeout")));
                        }
                    }
                }
                if let (Some(period), Some(mut ping_pong)) = (keep_alive_period, ping_pong) {
                    let pong_timeout = client
                        .quic
                        .idle_timeout
                        .as_deref()
                        .and_then(common::parse_duration)
                        .filter(|d| !d.is_zero())
                        .unwrap_or(Duration::from_secs(15));
                    let shared = transport.shared.clone();
                    let pool_key = key.clone();
                    let pool_index = pool_index(resource_download);
                    runtime::spawn_scoped(async move {
                        loop {
                            tokio::time::sleep(period).await;
                            let ping = ping_pong.ping(h2::Ping::opaque());
                            match tokio::time::timeout(pong_timeout, ping).await {
                                Ok(Ok(_)) => {}
                                _ => {
                                    shared.state.lock().unwrap().pools[pool_index]
                                        .h2
                                        .remove(&pool_key);
                                    connection_task.abort();
                                    break;
                                }
                            }
                        }
                    });
                }
                // Concurrent dials to the same authority
                // (two providers, same subscription URL):
                // inserting over a live session drops it,
                // and H2Session::drop aborts its connection
                // task, killing the other fetch mid-stream
                // (prism.15 Provider3 never loaded). Keep
                // the first session pooled; ours stays
                // unpooled for this request only.
                // NOTE: entry().or_insert(session) would
                // construct the session even when occupied
                // and drop it, aborting OUR connection task
                // (broken pipe on concurrent same-URL fetch).
                let session = H2Session {
                    send: send_request.clone(),
                    task: abort_handle,
                    active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                };
                active = Some(session.active.clone());
                match transport.shared.state.lock().unwrap().pools[pool_index(resource_download)]
                    .h2
                    .entry(key.clone())
                {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(session);
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {
                        _unpooled = Some(session);
                    }
                }
                send_request
            }
        };
        let _active_guard = active.as_ref().map(ActiveGuard::new);
        match http2_exchange(
            &mut send_request,
            spec,
            &headers,
            host_override.as_deref(),
            client_accept_encoding,
        )
        .await
        {
            Ok(mut response) => {
                finish_response(&mut response, client_accept_encoding).map_err(H2Error::Other)?;
                return Ok(response);
            }
            Err(e) => {
                if reused && attempt == 0 {
                    // Remove only the session we reused, not a
                    // concurrent newer one.
                    let mut state = transport.shared.state.lock().unwrap();
                    let pool = &mut state.pools[pool_index(resource_download)].h2;
                    if pool
                        .get(&key)
                        .is_some_and(|s| Some(s.task.id()) == pooled_task)
                    {
                        pool.remove(&key);
                    }
                    drop(state);
                    continue;
                }
                return Err(H2Error::Other(e));
            }
        }
    }
    unreachable!()
}
