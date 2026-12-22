// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// The outbound tag a detour/default client dials through,
    /// if any (common/dialer/dialer.go NewWithOptions).
    pub(crate) fn http_detour_tag(&self, client: &HttpClient) -> Option<String> {
        if let Some(detour) = &client.detour {
            return Some(detour.clone());
        }
        if client.default_outbound {
            // adapter/outbound manager Default(): route.final,
            // else the first outbound; with neither, an implicit
            // direct outbound (dial directly here).
            return Some(self.default_outbound_tag());
        }
        None
    }

    /// detour.go Dialer(): resolve the detour leaf and reject
    /// an empty direct outbound unless exempt.
    pub(crate) fn http_detour_leaf(
        &self,
        client: &HttpClient,
        detour_tag: &str,
    ) -> Result<String, CoreError> {
        if self.kind_clone(detour_tag).is_none() && !self.is_endpoint(detour_tag) {
            return Err(msg(format!("outbound detour not found: {detour_tag}")));
        }
        let leaf = self.resolve_group(detour_tag, 0)?;
        if client.detour.is_some() && !client.disable_empty_direct_check {
            // detour.go Dialer(): the empty-direct check applies
            // to the detour outbound itself, not the group leaf it
            // currently resolves to — a selector/urltest detour
            // whose selected member is an empty direct is allowed
            // upstream (only a direct detour target errors).
            if let Some(OutboundKind::Direct {
                detour,
                domain_resolver,
                proxy_protocol,
            }) = self.kind_clone(detour_tag)
            {
                // protocol/direct IsEmpty: no proxy protocol, no
                // direct domain strategy, empty dialer options.
                let dialer_empty = self
                    .options
                    .outbounds
                    .iter()
                    .find(|o| o.tag == detour_tag)
                    .is_some_and(|o| o.dialer.is_empty() && o.network.is_empty());
                let resolver_empty = domain_resolver
                    .as_ref()
                    .is_none_or(|r| r.server.is_none() && r.strategy.is_none());
                if detour.is_none() && proxy_protocol == 0 && resolver_empty && dialer_empty {
                    return Err(msg("detour to an empty direct outbound makes no sense"));
                }
            }
        }
        Ok(leaf)
    }

    /// Resolve the URL host for a direct dial (or a detour with
    /// an explicit domain_resolver): client resolver first,
    /// then route.default_domain_resolver for direct dials.
    pub(crate) async fn http_resolve(
        self: &Arc<Self>,
        client: &HttpClient,
        host: &str,
        detour: bool,
    ) -> Result<Vec<std::net::IpAddr>, CoreError> {
        let resolver = client.domain_resolver.as_ref();
        let default_resolver = if detour {
            None
        } else {
            self.options.route.default_domain_resolver.as_ref()
        };
        let server = resolver
            .and_then(|r| r.server_tag())
            .or_else(|| default_resolver.and_then(|r| r.server_tag()));
        let strategy = resolver
            .and_then(|r| r.strategy.as_deref())
            .or_else(|| default_resolver.and_then(|r| r.strategy.as_deref()));
        self.resolve_domain(host, server, strategy, "", true).await
    }

    /// Dial TCP to host:port through the client's dialer, then
    /// wrap TLS when `alpn` is set (https). ALPN is overwritten
    /// per version and TLS fields are retained with enabled
    /// forced (client.go NewTransport + prepareTLSConfig).
    pub(crate) async fn http_dial_tcp(
        self: &Arc<Self>,
        client: &HttpClient,
        host: &str,
        port: u16,
        alpn: Option<&[&str]>,
    ) -> Result<(BoxStream, Option<String>), CoreError> {
        let dial_start = std::time::Instant::now();
        let detour_desc = self
            .http_detour_tag(client)
            .map(|tag| {
                let leaf = self.resolve_group(&tag, 0).unwrap_or_else(|_| tag.clone());
                format!("detour {tag} leaf {leaf}")
            })
            .unwrap_or_else(|| "direct".to_string());
        let stream: BoxStream = match self.http_detour_tag(client) {
            Some(detour_tag) => {
                let leaf = self.http_detour_leaf(client, &detour_tag)?;
                let has_resolver = client
                    .domain_resolver
                    .as_ref()
                    .and_then(|r| r.server_tag())
                    .is_some();
                if has_resolver {
                    // ResolveDialer on the detour: resolve with
                    // the client's resolver, dial IPs through it.
                    let ips = self.http_resolve(client, host, true).await?;
                    let mut last_err = msg("http client host did not resolve");
                    let mut connected = None;
                    for ip in ips {
                        let target = Target {
                            host: ip.to_string(),
                            port,
                            network: "tcp".into(),
                            inbound: String::new(),
                            meta: Default::default(),
                        };
                        match self.dial_leaf(&leaf, &target, 0).await {
                            Ok(stream) => {
                                connected = Some(stream);
                                break;
                            }
                            Err(e) => last_err = e,
                        }
                    }
                    connected.ok_or(last_err)?
                } else {
                    let target = Target {
                        host: host.to_string(),
                        port,
                        network: "tcp".into(),
                        inbound: String::new(),
                        meta: Default::default(),
                    };
                    self.dial_leaf(&leaf, &target, 0).await?
                }
            }
            None => {
                let ips = self.http_resolve(client, host, false).await?;
                let addrs: Vec<SocketAddr> = ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect();
                if addrs.is_empty() {
                    return Err(msg("http client host did not resolve"));
                }
                let stream = platform::with_dialer_options(
                    client.dialer.clone(),
                    platform::connect_tcp_any(&addrs),
                )
                .await?;
                Box::pin(stream)
            }
        };
        self.log_tagged(
            common::LogLevel::Info,
            "httpclient",
            format!(
                "fetch dial {host}:{port} via {detour_desc} tcp {}ms",
                dial_start.elapsed().as_millis()
            ),
        );
        match alpn {
            Some(alpn) => {
                let mut tls = client.tls.clone().unwrap_or_default();
                tls.enabled = true;
                tls.alpn = alpn.iter().map(|a| a.to_string()).collect();
                let (stream, negotiated) =
                    transport::tls::tls_wrap_alpn(stream, &tls, host).await?;
                Ok((stream, negotiated))
            }
            None => Ok((stream, None)),
        }
    }

    pub(crate) async fn http_round_trip(
        self: &Arc<Self>,
        transport: &HttpTransport,
        spec: &RequestSpec,
        resource_download: bool,
    ) -> Result<HttpResponse, CoreError> {
        let client = &transport.client;
        if client.engine.as_deref() == Some("apple") {
            return self.apple_round_trip(client, spec).await;
        }
        let https = spec.url.scheme == "https";
        // requestRequiresHTTP1: websocket upgrade stays HTTP/1.
        let websocket_upgrade = client.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("upgrade")
        }) && client
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"));
        if !https || client.version == 1 || websocket_upgrade {
            return self
                .http1_round_trip(transport, spec, resource_download)
                .await;
        }
        // connection_rotation_interval (managed_transport.go
        // acquireEpoch): only https requests that do not
        // require HTTP/1 rotate the transport epoch.
        if let Some(interval) = client
            .connection_rotation_interval
            .as_deref()
            .and_then(option::parse_duration)
            .filter(|d| !d.is_zero())
        {
            transport.shared.rotate_if_due(interval, Instant::now());
        }
        match client.version {
            0 | 2 => {
                self.http2_round_trip(transport, spec, resource_download)
                    .await
            }
            3 => {
                self.http3_round_trip(transport, spec, resource_download)
                    .await
            }
            other => Err(msg(format!("unknown HTTP version: {other}"))),
        }
    }

    /// Pool key includes the resolved detour leaf: after a
    /// selector switch (or cache wipe emptying a group) a pooled
    /// session from the previous leaf must not be reused.
    pub(crate) fn http_pool_key(&self, client: &HttpClient, spec: &RequestSpec) -> String {
        let leaf = self
            .http_detour_tag(client)
            .and_then(|tag| self.resolve_group(&tag, 0).ok())
            .unwrap_or_default();
        format!("{}|{}", spec.url.pool_authority(), leaf)
    }

    pub(crate) fn pool_index(resource_download: bool) -> usize {
        usize::from(resource_download)
    }

    pub(crate) async fn http1_round_trip(
        self: &Arc<Self>,
        transport: &HttpTransport,
        spec: &RequestSpec,
        resource_download: bool,
    ) -> Result<HttpResponse, CoreError> {
        let client = &transport.client;
        let (headers, host_override, client_accept_encoding) = effective_headers(client, spec)?;
        let key = self.http_pool_key(client, spec);
        // Reuse a pooled connection; a stale one is retried
        // once on a fresh dial (Go Transport retry on reused
        // connections for replayable requests).
        for attempt in 0..2 {
            let pooled = if attempt == 0 {
                let mut state = transport.shared.state.lock().unwrap();
                state.pools[Self::pool_index(resource_download)]
                    .h1
                    .get_mut(&key)
                    .and_then(|conns| conns.pop())
            } else {
                None
            };
            let reused = pooled.is_some();
            let (mut stream, mut buf) = match pooled {
                Some(pooled) => (pooled.stream, pooled.buf),
                None => {
                    let alpn: Option<&[&str]> = if spec.url.scheme == "https" {
                        Some(&["http/1.1"])
                    } else {
                        None
                    };
                    let (stream, _) = self
                        .http_dial_tcp(client, &spec.url.host, spec.url.port, alpn)
                        .await?;
                    (stream, Vec::new())
                }
            };
            let request = build_http1_request(
                spec,
                &headers,
                host_override.as_deref(),
                client_accept_encoding,
            );
            let exchange = async {
                stream.write_all(&request).await?;
                if let Some(body) = &spec.body {
                    stream.write_all(body).await?;
                }
                read_http1_response(&mut stream, &mut buf, &spec.method).await
            };
            match exchange.await {
                Ok((mut response, reusable)) => {
                    finish_response(&mut response, client_accept_encoding)?;
                    if reusable {
                        let mut state = transport.shared.state.lock().unwrap();
                        let conns = state.pools[Self::pool_index(resource_download)]
                            .h1
                            .entry(key.clone())
                            .or_default();
                        // DefaultMaxIdleConnsPerHost.
                        if conns.len() < 2 {
                            conns.push(PooledH1 { stream, buf });
                        }
                    }
                    return Ok(response);
                }
                Err(e) => {
                    if reused && attempt == 0 {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        unreachable!()
    }
}
