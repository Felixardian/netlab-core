// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Version 3 (http3_transport.go): HTTP/3 with, unless
/// fallback is disabled, a cached-conn fast path and a
/// fallback_delay race against the HTTP/2 transport;
/// failures mark the authority broken with backoff.
pub(crate) async fn http3_round_trip(
    ctx: &Arc<dyn HttpClientContext>,
    transport: &HttpTransport,
    spec: &RequestSpec,
    resource_download: bool,
) -> Result<HttpResponse, CoreError> {
    let client = &transport.client;
    if client
        .tls
        .as_ref()
        .and_then(|tls| tls.reality.as_ref())
        .is_some_and(|reality| reality.enabled)
    {
        // client.go: STDConfig() rejects reality for QUIC.
        return Err(msg("unsupported usage for reality"));
    }
    let authority = spec.url.pool_authority();
    if client.disable_version_fallback {
        let session = http3_session(ctx, transport, spec, resource_download, false).await?;
        return http3_exchange(ctx, transport, &session, spec).await;
    }
    let broken = {
        let mut state = transport.shared.state.lock().unwrap();
        match state.h3_broken.get(&authority) {
            Some((until, _)) if *until > Instant::now() => true,
            Some(_) => {
                state.h3_broken.remove(&authority);
                false
            }
            None => false,
        }
    };
    if broken {
        return http2_round_trip(ctx, transport, spec, resource_download).await;
    }
    // Cached connection fast path (OnlyCachedConn). Pool
    // entries live under http_pool_key (authority|leaf), the
    // same key http3_session inserts/looks up (B-H1: looking
    // up the bare authority never hit).
    let pool_key = http_pool_key(&**ctx, client, spec);
    let cached = transport.shared.state.lock().unwrap().pools[pool_index(resource_download)]
        .h3
        .get(&pool_key)
        .cloned();
    if let Some(session) = cached {
        match http3_exchange(ctx, transport, &session, spec).await {
            Ok(response) => {
                transport
                    .shared
                    .state
                    .lock()
                    .unwrap()
                    .h3_broken
                    .remove(&authority);
                return Ok(response);
            }
            Err(_) => {
                mark_h3_broken(transport, &authority);
                transport.shared.state.lock().unwrap().pools[pool_index(resource_download)]
                    .h3
                    .remove(&pool_key);
                return http2_round_trip(ctx, transport, spec, resource_download).await;
            }
        }
    }
    // Race: HTTP/3 now, HTTP/2 after fallback_delay
    // (dialer fallback_delay, default 300ms).
    let fallback_delay = client
        .dialer
        .fallback_delay
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_millis(300));
    let h3_attempt = async {
        let session = http3_session(ctx, transport, spec, resource_download, true).await?;
        http3_exchange(ctx, transport, &session, spec).await
    };
    tokio::pin!(h3_attempt);
    let timer = tokio::time::sleep(fallback_delay);
    tokio::pin!(timer);
    let mut h3_error: Option<CoreError> = None;
    type BoxedResponse = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<HttpResponse, CoreError>> + Send>,
    >;
    let mut h2_attempt: Option<BoxedResponse> = None;
    loop {
        tokio::select! {
            result = &mut h3_attempt, if h3_error.is_none() => {
                match result {
                    Ok(response) => {
                        transport.shared.state.lock().unwrap()
                            .h3_broken.remove(&authority);
                        return Ok(response);
                    }
                    Err(e) => {
                        mark_h3_broken(transport, &authority);
                        h3_error = Some(e);
                        if h2_attempt.is_none() {
                            return http2_round_trip(ctx, transport, spec, resource_download)
                                .await;
                        }
                    }
                }
            }
            _ = &mut timer, if h2_attempt.is_none() && h3_error.is_none() => {
                let engine = ctx.clone();
                let transport = transport.clone();
                let spec = spec.clone();
                h2_attempt = Some(Box::pin(async move {
                    http2_round_trip(&engine, &transport, &spec, resource_download).await
                }));
            }
            result = async { h2_attempt.as_mut().unwrap().await },
                if h2_attempt.is_some() => {
                match result {
                    Ok(response) => return Ok(response),
                    Err(e) => {
                        if let Some(h3_error) = h3_error {
                            return Err(msg(format!("{h3_error}; {e}")));
                        }
                        // HTTP/2 failed first; HTTP/3 may
                        // still win. Prevent re-arming the
                        // timer branch.
                        timer.as_mut().reset(
                            tokio::time::Instant::now() + Duration::from_secs(86400),
                        );
                        match h3_attempt.await {
                            Ok(response) => {
                                transport.shared.state.lock().unwrap()
                                    .h3_broken.remove(&authority);
                                return Ok(response);
                            }
                            Err(h3_error) => {
                                mark_h3_broken(transport, &authority);
                                return Err(msg(format!("{h3_error}; {e}")));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Evict every pooled h3 session for `authority` (all
/// detour-leaf variants) from one pool map.
pub(crate) fn evict_h3_authority<V>(
    pool: &mut std::collections::HashMap<String, V>,
    authority: &str,
) {
    let prefix = format!("{authority}|");
    pool.retain(|key, _| !key.starts_with(&prefix));
}

pub(crate) fn mark_h3_broken(transport: &HttpTransport, authority: &str) {
    let mut state = transport.shared.state.lock().unwrap();
    let backoff = state
        .h3_broken
        .get(authority)
        .map(|(_, backoff)| (*backoff * 2).min(Duration::from_secs(48 * 3600)))
        .unwrap_or(Duration::from_secs(5 * 60));
    state
        .h3_broken
        .insert(authority.to_string(), (Instant::now() + backoff, backoff));
    for pool in &mut state.pools {
        evict_h3_authority(&mut pool.h3, authority);
    }
}

pub(crate) async fn http3_session(
    ctx: &Arc<dyn HttpClientContext>,
    transport: &HttpTransport,
    spec: &RequestSpec,
    resource_download: bool,
    pool: bool,
) -> Result<H3Session, CoreError> {
    let client = &transport.client;
    let key = http_pool_key(&**ctx, client, spec);
    if let Some(session) = transport.shared.state.lock().unwrap().pools
        [pool_index(resource_download)]
    .h3
    .get(&key)
    .cloned()
    {
        return Ok(session);
    }
    let session = http3_dial(ctx, client, &spec.url.host, spec.url.port).await?;
    if pool {
        transport.shared.state.lock().unwrap().pools[pool_index(resource_download)]
            .h3
            .entry(key)
            .or_insert_with(|| session.clone());
    }
    Ok(session)
}

/// (stream, connection) receive windows from QUICOptions.
/// Official NewQUICConfig maps stream_receive_window only
/// to Initial/MaxStreamReceiveWindow and
/// connection_receive_window only to
/// Initial/MaxConnectionReceiveWindow; the stream value
/// must not leak into the connection window (B-H2).
pub(crate) fn h3_receive_windows(
    client: &HttpClient,
) -> (Option<quinn::VarInt>, Option<quinn::VarInt>) {
    let stream = client
        .quic
        .stream_receive_window
        .filter(|w| *w > 0)
        .map(|w| quinn::VarInt::from_u64(w.min(u32::MAX as u64)).unwrap_or(quinn::VarInt::MAX));
    let connection = client
        .quic
        .connection_receive_window
        .filter(|w| *w > 0)
        .map(|w| quinn::VarInt::from_u64(w).unwrap_or(quinn::VarInt::MAX));
    (stream, connection)
}

/// QUIC dial for HTTP/3 (http3_transport.go Dial): UDP
/// through the detour packet connection, or a protected
/// direct UDP socket with the client's dialer options.
pub(crate) async fn http3_dial(
    ctx: &Arc<dyn HttpClientContext>,
    client: &HttpClient,
    host: &str,
    port: u16,
) -> Result<H3Session, CoreError> {
    let mut tls = client.tls.clone().unwrap_or_default();
    tls.enabled = true;
    tls.alpn = vec!["h3".to_string()];
    let mut config = tls::tls::tls_client_config(&tls, host, Some(&[&rustls::version::TLS13]))?;
    config.enable_early_data = true;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config))
        .map_err(|e| msg(format!("http3 tls: {e}")))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport_config = quinn::TransportConfig::default();
    // Bounded baseline; QUICOptions below override.
    quic::apply_bounded_windows(&mut transport_config);
    transport_config.max_concurrent_bidi_streams(
        quinn::VarInt::from_u64(quic::DEFAULT_MAX_CONCURRENT_STREAMS).unwrap(),
    );
    transport_config.max_concurrent_uni_streams(
        quinn::VarInt::from_u64(quic::DEFAULT_MAX_CONCURRENT_STREAMS).unwrap(),
    );
    // QUICOptions (http3_transport.go NewQUICConfig).
    let (stream_window, connection_window) = h3_receive_windows(client);
    if let Some(window) = stream_window {
        transport_config.stream_receive_window(window);
    }
    if let Some(window) = connection_window {
        transport_config.receive_window(window);
    }
    if client.quic.max_concurrent_streams > 0 {
        transport_config.max_concurrent_bidi_streams(
            quinn::VarInt::from_u64(client.quic.max_concurrent_streams as u64)
                .unwrap_or(quinn::VarInt::MAX),
        );
    }
    if let Some(idle) = client
        .quic
        .idle_timeout
        .as_deref()
        .and_then(common::parse_duration)
        .filter(|d| !d.is_zero())
    {
        transport_config.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(idle).map_err(|_| msg("http3: invalid idle_timeout"))?,
        ));
    }
    if let Some(keep_alive) = client
        .quic
        .keep_alive_period
        .as_deref()
        .and_then(common::parse_duration)
        .filter(|d| !d.is_zero())
    {
        transport_config.keep_alive_interval(Some(keep_alive));
    }
    if client.quic.initial_packet_size > 0 {
        transport_config.initial_mtu(client.quic.initial_packet_size as u16);
    }
    if client.quic.disable_path_mtu_discovery {
        transport_config.mtu_discovery_config(None);
    }
    client_config.transport_config(Arc::new(transport_config));

    let (endpoint, remote) = match http_detour_tag(&**ctx, client) {
        Some(detour_tag) => {
            let leaf = http_detour_leaf(&**ctx, client, &detour_tag)?;
            let has_resolver = client
                .domain_resolver
                .as_ref()
                .and_then(|r| r.server_tag())
                .is_some();
            // B-H3: with a domain_resolver the official
            // ResolveDialer resolves locally and dials IPs
            // through the detour; without one the domain
            // itself goes to the leaf for remote resolution
            // (http3_transport.go Dial passes the destination
            // socksaddr to the raw dialer). Quinn needs a
            // concrete remote, so the domain case connects
            // to a placeholder and the socket rewrites both
            // directions — never a local DNS lookup.
            let (destination, remote) = if has_resolver {
                let ips = http_resolve(ctx, client, host, true).await?;
                let ip = ips
                    .first()
                    .copied()
                    .ok_or_else(|| msg("http client host did not resolve"))?;
                (
                    UdpAddr::new(ip.to_string(), port),
                    SocketAddr::new(ip, port),
                )
            } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                (
                    UdpAddr::new(host.to_string(), port),
                    SocketAddr::new(ip, port),
                )
            } else {
                (
                    UdpAddr::new(host.to_string(), port),
                    SocketAddr::new(std::net::IpAddr::from([192, 0, 2, 1]), port),
                )
            };
            let packet = ctx.listen_packet_leaf(&leaf, &destination).await?;
            let local: SocketAddr = if remote.is_ipv6() {
                "[::1]:0".parse().unwrap()
            } else {
                "127.0.0.1:0".parse().unwrap()
            };
            let socket: Arc<dyn quinn::AsyncUdpSocket> =
                Arc::new(quic::quic::PacketConnSocket::new_fixed_destination(
                    packet,
                    local,
                    destination,
                    remote,
                ));
            let runtime = quinn::default_runtime().ok_or_else(|| msg("http3: no async runtime"))?;
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                socket,
                runtime,
            )
            .map_err(|e| msg(format!("http3 endpoint: {e}")))?;
            (endpoint, remote)
        }
        None => {
            let ips = http_resolve(ctx, client, host, false).await?;
            let ip = ips
                .first()
                .copied()
                .ok_or_else(|| msg("http client host did not resolve"))?;
            let remote = SocketAddr::new(ip, port);
            let bind: SocketAddr = if remote.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let socket =
                net::with_dialer_options(
                    client.dialer.clone(),
                    async move { net::bind_udp_std(bind) },
                )
                .await
                .map_err(|e| msg(format!("http3 socket: {e}")))?;
            let runtime = quinn::default_runtime().ok_or_else(|| msg("http3: no async runtime"))?;
            let endpoint =
                quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
                    .map_err(|e| msg(format!("http3 endpoint: {e}")))?;
            (endpoint, remote)
        }
    };
    let mut endpoint = endpoint;
    endpoint.set_default_client_config(client_config);
    let server_name = tls.server_name.clone().unwrap_or_else(|| host.to_string());
    let connecting = endpoint
        .connect(remote, &server_name)
        .map_err(|e| msg(format!("http3 connect: {e}")))?;
    // Handshake timeout: tls.handshake_timeout, else the
    // dialer connect timeout (default 5s).
    // Explicit zero means unset (official `> 0` rule), not an
    // immediate timeout.
    let handshake_timeout = common::parse_duration(&tls.handshake_timeout)
        .filter(|timeout| !timeout.is_zero())
        .or(client.dialer.connect_timeout)
        .unwrap_or(Duration::from_secs(5));
    let conn = tokio::time::timeout(handshake_timeout, connecting)
        .await
        .map_err(|_| msg("http3: handshake timeout"))?
        .map_err(|e| msg(format!("http3: {e}")))?;
    let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| msg(format!("http3: {e}")))?;
    runtime::spawn_scoped(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    Ok(H3Session {
        send: send_request,
        _endpoint: Arc::new(endpoint),
        _conn: conn,
        active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    })
}

pub(crate) async fn http3_exchange(
    _ctx: &Arc<dyn HttpClientContext>,
    transport: &HttpTransport,
    session: &H3Session,
    spec: &RequestSpec,
) -> Result<HttpResponse, CoreError> {
    let _active_guard = ActiveGuard::new(&session.active);
    let client = &transport.client;
    let (headers, host_override, client_accept_encoding) = effective_headers(client, spec)?;
    let mut send_request = session.send.clone();
    let request = build_h2_h3_request(
        spec,
        &headers,
        host_override.as_deref(),
        client_accept_encoding,
        "Go-http-client/3.0",
    )?;
    let mut stream = send_request
        .send_request(request)
        .await
        .map_err(|e| msg(format!("http3 send request: {e}")))?;
    if let Some(body) = &spec.body {
        stream
            .send_data(bytes::Bytes::from(body.clone()))
            .await
            .map_err(|e| msg(format!("http3 send body: {e}")))?;
    }
    stream
        .finish()
        .await
        .map_err(|e| msg(format!("http3 finish: {e}")))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|e| msg(format!("http3 response: {e}")))?;
    if response
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|len| len > MAX_HTTP_RESPONSE_BODY)
    {
        return Err(msg("http client: response body too large"));
    }
    let mut body = Vec::new();
    if spec.method != "HEAD" {
        while let Some(chunk) = stream
            .recv_data()
            .await
            .map_err(|e| msg(format!("http3 body: {e}")))?
        {
            use bytes::Buf;
            extend_body_capped(&mut body, chunk.chunk())?;
        }
    }
    let mut response = response_from_headers(response.status().as_u16(), response.headers(), body);
    finish_response(&mut response, client_accept_encoding)?;
    Ok(response)
}
