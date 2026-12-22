// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// Version 3 (http3_transport.go): HTTP/3 with, unless
    /// fallback is disabled, a cached-conn fast path and a
    /// fallback_delay race against the HTTP/2 transport;
    /// failures mark the authority broken with backoff.
    pub(crate) async fn http3_round_trip(
        self: &Arc<Self>,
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
            let session = self
                .http3_session(transport, spec, resource_download, false)
                .await?;
            return self.http3_exchange(transport, &session, spec).await;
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
            return self
                .http2_round_trip(transport, spec, resource_download)
                .await;
        }
        // Cached connection fast path (OnlyCachedConn).
        let cached = transport.shared.state.lock().unwrap().pools
            [Self::pool_index(resource_download)]
        .h3
        .get(&authority)
        .cloned();
        if let Some(session) = cached {
            match self.http3_exchange(transport, &session, spec).await {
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
                    self.mark_h3_broken(transport, &authority);
                    transport.shared.state.lock().unwrap().pools
                        [Self::pool_index(resource_download)]
                    .h3
                    .remove(&authority);
                    return self
                        .http2_round_trip(transport, spec, resource_download)
                        .await;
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
            let session = self
                .http3_session(transport, spec, resource_download, true)
                .await?;
            self.http3_exchange(transport, &session, spec).await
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
                            self.mark_h3_broken(transport, &authority);
                            h3_error = Some(e);
                            if h2_attempt.is_none() {
                                return self.http2_round_trip(
                                    transport, spec, resource_download,
                                ).await;
                            }
                        }
                    }
                }
                _ = &mut timer, if h2_attempt.is_none() && h3_error.is_none() => {
                    let engine = self.clone();
                    let transport = transport.clone();
                    let spec = spec.clone();
                    h2_attempt = Some(Box::pin(async move {
                        engine.http2_round_trip(&transport, &spec, resource_download).await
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
                                    self.mark_h3_broken(transport, &authority);
                                    return Err(msg(format!("{h3_error}; {e}")));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn mark_h3_broken(&self, transport: &HttpTransport, authority: &str) {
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
            pool.h3.remove(authority);
        }
    }

    pub(crate) async fn http3_session(
        self: &Arc<Self>,
        transport: &HttpTransport,
        spec: &RequestSpec,
        resource_download: bool,
        pool: bool,
    ) -> Result<H3Session, CoreError> {
        let client = &transport.client;
        let key = self.http_pool_key(client, spec);
        if let Some(session) = transport.shared.state.lock().unwrap().pools
            [Self::pool_index(resource_download)]
        .h3
        .get(&key)
        .cloned()
        {
            return Ok(session);
        }
        let session = self
            .http3_dial(client, &spec.url.host, spec.url.port)
            .await?;
        if pool {
            transport.shared.state.lock().unwrap().pools[Self::pool_index(resource_download)]
                .h3
                .entry(key)
                .or_insert_with(|| session.clone());
        }
        Ok(session)
    }

    /// QUIC dial for HTTP/3 (http3_transport.go Dial): UDP
    /// through the detour packet connection, or a protected
    /// direct UDP socket with the client's dialer options.
    pub(crate) async fn http3_dial(
        self: &Arc<Self>,
        client: &HttpClient,
        host: &str,
        port: u16,
    ) -> Result<H3Session, CoreError> {
        let mut tls = client.tls.clone().unwrap_or_default();
        tls.enabled = true;
        tls.alpn = vec!["h3".to_string()];
        let mut config =
            transport::tls::tls_client_config(&tls, host, Some(&[&rustls::version::TLS13]))?;
        config.enable_early_data = true;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config))
            .map_err(|e| msg(format!("http3 tls: {e}")))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport_config = quinn::TransportConfig::default();
        // QUICOptions (http3_transport.go NewQUICConfig).
        if let Some(window) = client.quic.stream_receive_window.filter(|w| *w > 0) {
            transport_config.stream_receive_window((window.min(u32::MAX as u64) as u32).into());
            transport_config
                .receive_window(quinn::VarInt::from_u64(window).unwrap_or(quinn::VarInt::MAX));
        }
        if let Some(window) = client.quic.connection_receive_window.filter(|w| *w > 0) {
            transport_config
                .receive_window(quinn::VarInt::from_u64(window).unwrap_or(quinn::VarInt::MAX));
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
            .and_then(option::parse_duration)
            .filter(|d| !d.is_zero())
        {
            transport_config.max_idle_timeout(Some(
                quinn::IdleTimeout::try_from(idle)
                    .map_err(|_| msg("http3: invalid idle_timeout"))?,
            ));
        }
        if let Some(keep_alive) = client
            .quic
            .keep_alive_period
            .as_deref()
            .and_then(option::parse_duration)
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

        let (endpoint, remote) = match self.http_detour_tag(client) {
            Some(detour_tag) => {
                let leaf = self.http_detour_leaf(client, &detour_tag)?;
                let has_resolver = client
                    .domain_resolver
                    .as_ref()
                    .and_then(|r| r.server_tag())
                    .is_some();
                let (dst_host, remote) = if has_resolver {
                    let ips = self.http_resolve(client, host, true).await?;
                    let ip = ips
                        .first()
                        .copied()
                        .ok_or_else(|| msg("http client host did not resolve"))?;
                    (ip.to_string(), SocketAddr::new(ip, port))
                } else {
                    // The packet connection resolves the domain
                    // at the leaf; quinn still needs a concrete
                    // remote for path validation, so resolve
                    // locally for the address only.
                    let ips = self.http_resolve(client, host, true).await?;
                    let ip = ips
                        .first()
                        .copied()
                        .ok_or_else(|| msg("http client host did not resolve"))?;
                    (host.to_string(), SocketAddr::new(ip, port))
                };
                let packet = self
                    .listen_packet_leaf(&leaf, &UdpAddr::new(dst_host, port), "", 0)
                    .await?;
                let local: SocketAddr = if remote.is_ipv6() {
                    "[::1]:0".parse().unwrap()
                } else {
                    "127.0.0.1:0".parse().unwrap()
                };
                let socket: Arc<dyn quinn::AsyncUdpSocket> =
                    Arc::new(transport::quic::PacketConnSocket::new(packet, local));
                let runtime =
                    quinn::default_runtime().ok_or_else(|| msg("http3: no async runtime"))?;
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
                let ips = self.http_resolve(client, host, false).await?;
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
                let socket = platform::with_dialer_options(client.dialer.clone(), async move {
                    platform::bind_udp_std(bind)
                })
                .await
                .map_err(|e| msg(format!("http3 socket: {e}")))?;
                let runtime =
                    quinn::default_runtime().ok_or_else(|| msg("http3: no async runtime"))?;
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
        let handshake_timeout = option::parse_duration(&tls.handshake_timeout)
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
        self: &Arc<Self>,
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
        let mut response =
            response_from_headers(response.status().as_u16(), response.headers(), body);
        finish_response(&mut response, client_accept_encoding)?;
        Ok(response)
    }
}
