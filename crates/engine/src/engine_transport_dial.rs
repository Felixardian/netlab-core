// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// Dial the proxy server and layer tls + v2ray transport
    /// (official outbound constructors). QUIC transport dials UDP
    /// directly; xhttp packet-up/stream-up redial per request.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn dial_transport_stream(
        self: &Arc<Self>,
        server: &str,
        server_port: u16,
        detour: Option<&str>,
        domain_resolver: Option<&option::DomainResolver>,
        tls: Option<&option::TlsOptions>,
        transport: Option<&option::Transport>,
        target: &Target,
        depth: usize,
    ) -> Result<BoxStream, CoreError> {
        match transport {
            Some(option::Transport::Quic) => {
                let resolver =
                    domain_resolver.or(self.options.route.default_domain_resolver.as_ref());
                let ips = self
                    .resolve_domain(
                        server,
                        resolver.and_then(|r| r.server_tag()),
                        resolver.and_then(|r| r.strategy.as_deref()),
                        &target.inbound,
                        true,
                    )
                    .await?;
                let ip = ips
                    .into_iter()
                    .next()
                    .ok_or_else(|| msg("quic transport: server did not resolve"))?;
                let addr = std::net::SocketAddr::new(ip, server_port);
                let packet = match detour {
                    Some(detour) => {
                        let dst = common::UdpAddr::new(ip.to_string(), server_port);
                        // Erased future breaks the async recursion
                        // (listen_packet_leaf -> dial_transport_stream).
                        let ctx: Arc<dyn DialContext> = self.clone();
                        Some(
                            adapter::DialContext::listen_packet_leaf(
                                &*ctx,
                                detour,
                                &dst,
                                &target.inbound,
                                depth,
                            )
                            .await?,
                        )
                    }
                    None => None,
                };
                transport::stream::quic_transport_dial(addr, tls, server, packet).await
            }
            Some(option::Transport::XHttp(options)) => {
                // client.go decideHTTPVersion per leg (upload
                // TLS here, download_settings TLS below): ALPN
                // exactly ["h3"] selects XHTTP/3 (QUIC dial in
                // make_dial), stream-one included.
                transport::xhttp::decide_http_version(tls)?;
                let reality = tls
                    .and_then(|t| t.reality.as_ref())
                    .is_some_and(|r| r.enabled);
                // One redial closure per leg (upload, and the
                // download_settings endpoint when enabled):
                // connect_server + tls_wrap_alpn, decided
                // version + negotiated ALPN resolved to the
                // effective version per connection, like
                // wrap_tls_transport. A non-empty
                // download dialer replaces the upload dialer
                // wholesale (xhttp.go newDownloadEndpoint
                // reflect-IsZero check); download TLS is its
                // own (absent/disabled = plaintext download leg
                // even when upload uses TLS).
                let make_dial =
                    |leg_server: String,
                     leg_port: u16,
                     leg_detour: Option<String>,
                     leg_resolver: Option<option::DomainResolver>,
                     leg_tls: Option<option::TlsOptions>,
                     leg_dialer: platform::DialerOptions,
                     leg_options: option::XHttpOptions| {
                        let engine = self.clone();
                        let target_owned = target.clone();
                        move || {
                            let engine = engine.clone();
                            let leg_server = leg_server.clone();
                            let leg_detour = leg_detour.clone();
                            let leg_resolver = leg_resolver.clone();
                            let leg_tls = leg_tls.clone();
                            let leg_dialer = leg_dialer.clone();
                            let leg_options = leg_options.clone();
                            let target_owned = target_owned.clone();
                            async move {
                                platform::with_dialer_options(leg_dialer, async move {
                                    let decided =
                                        transport::xhttp::decide_http_version(leg_tls.as_ref())?;
                                    if decided == transport::xhttp::XHttpVersion::H3 {
                                        // h3.go buildH3Transport Dial:
                                        // UDP to the server address
                                        // (detour packet conn when
                                        // set), QUIC + HTTP/3.
                                        let tls = leg_tls
                                            .as_ref()
                                            .filter(|t| t.enabled)
                                            .ok_or_else(|| msg("xhttp h3: TLS required"))?;
                                        let resolver = leg_resolver.as_ref().or(engine
                                            .options
                                            .route
                                            .default_domain_resolver
                                            .as_ref());
                                        let ips = engine
                                            .resolve_domain(
                                                &leg_server,
                                                resolver.and_then(|r| r.server_tag()),
                                                resolver.and_then(|r| r.strategy.as_deref()),
                                                &target_owned.inbound,
                                                true,
                                            )
                                            .await?;
                                        let mut last_err = msg("xhttp h3: server did not resolve");
                                        for ip in ips {
                                            let packet = match leg_detour.as_deref() {
                                                Some(detour) => {
                                                    let dst = common::UdpAddr::new(
                                                        ip.to_string(),
                                                        leg_port,
                                                    );
                                                    let ctx: Arc<dyn DialContext> = engine.clone();
                                                    match adapter::DialContext::listen_packet_leaf(
                                                        &*ctx,
                                                        detour,
                                                        &dst,
                                                        &target_owned.inbound,
                                                        depth,
                                                    )
                                                    .await
                                                    {
                                                        Ok(packet) => Some(packet),
                                                        Err(e) => {
                                                            last_err = e;
                                                            continue;
                                                        }
                                                    }
                                                }
                                                None => None,
                                            };
                                            match transport::xhttp::xhttp_h3_dial(
                                                std::net::SocketAddr::new(ip, leg_port),
                                                tls,
                                                &leg_server,
                                                packet,
                                                &leg_options,
                                            )
                                            .await
                                            {
                                                Ok(client) => {
                                                    return Ok(transport::xhttp::XHttpDialed::H3(
                                                        client,
                                                    ))
                                                }
                                                Err(e) => last_err = e,
                                            }
                                        }
                                        return Err(last_err);
                                    }
                                    let stream = engine
                                        .connect_server(
                                            &leg_server,
                                            leg_port,
                                            leg_detour.as_deref(),
                                            leg_resolver.as_ref(),
                                            &target_owned,
                                            depth,
                                        )
                                        .await?;
                                    let mut leg_tls = leg_tls;
                                    if let Some(t) = leg_tls.as_mut() {
                                        if let Some(alpn) =
                                            transport::xhttp::default_alpn(t, decided)
                                        {
                                            t.alpn = alpn;
                                        }
                                    }
                                    match leg_tls.as_ref().filter(|t| t.enabled) {
                                        Some(t) => {
                                            let (stream, negotiated) =
                                                transport::tls::tls_wrap_alpn(
                                                    stream,
                                                    t,
                                                    &leg_server,
                                                )
                                                .await?;
                                            let version = transport::xhttp::effective_version(
                                                decided,
                                                negotiated.as_deref(),
                                            )?;
                                            Ok(transport::xhttp::XHttpDialed::Tcp(stream, version))
                                        }
                                        None => {
                                            Ok(transport::xhttp::XHttpDialed::Tcp(stream, decided))
                                        }
                                    }
                                })
                                .await
                            }
                        }
                    };
                let upload_dial = make_dial(
                    server.to_string(),
                    server_port,
                    detour.map(str::to_string),
                    domain_resolver.cloned(),
                    tls.cloned(),
                    // Upload leg uses this node's own dialer
                    // (the scope dial_leaf installed); passing
                    // empty would now clear it.
                    platform::current_dialer_options(),
                    (**options).clone(),
                );
                let download_dial = match options
                    .download_settings
                    .as_ref()
                    .filter(|d| d.enabled != Some(false))
                {
                    Some(download) => {
                        transport::xhttp::decide_http_version(download.tls.as_ref())
                            .map_err(|e| msg(format!("xhttp download_settings: {e}")))?;
                        let dialer_empty = download.detour.is_none()
                            && download.domain_resolver.is_none()
                            && download.dialer.is_empty();
                        Some(make_dial(
                            if download.server.is_empty() {
                                server.to_string()
                            } else {
                                download.server.clone()
                            },
                            if download.server_port == 0 {
                                server_port
                            } else {
                                download.server_port
                            },
                            if dialer_empty {
                                detour.map(str::to_string)
                            } else {
                                download.detour.clone()
                            },
                            if dialer_empty {
                                domain_resolver.cloned()
                            } else {
                                download.domain_resolver.clone()
                            },
                            download.tls.clone(),
                            download.dialer.clone(),
                            download.options.clone(),
                        ))
                    }
                    None => None,
                };
                // Boxed like xhttp_serve: keep the large xhttp
                // future out of dial_transport_stream/dial_leaf.
                Box::pin(transport::xhttp::xhttp_dial(
                    options,
                    server,
                    reality,
                    upload_dial,
                    download_dial,
                ))
                .await
            }
            _ => {
                let stream = self
                    .connect_server(server, server_port, detour, domain_resolver, target, depth)
                    .await?;
                transport::stream::wrap_tls_transport(stream, tls, transport, server).await
            }
        }
    }

    /// Connect to a proxy server: via detour leaf, else resolve the server
    /// domain through domain_resolver/default resolver and TCP connect
    /// (common/dialer + ServerOptions semantics).
    pub(crate) async fn connect_server(
        self: &Arc<Self>,
        server: &str,
        server_port: u16,
        detour: Option<&str>,
        domain_resolver: Option<&option::DomainResolver>,
        target: &Target,
        depth: usize,
    ) -> Result<BoxStream, CoreError> {
        if let Some(detour) = detour {
            let leaf = self.resolve_group(detour, 0)?;
            let server_target = Target {
                host: server.to_string(),
                port: server_port,
                network: "tcp".into(),
                inbound: target.inbound.clone(),
                meta: Default::default(),
            };
            // Chain context: the bare tail error (e.g. connect
            // to the detour's own server) otherwise reads as if
            // the target itself were that address.
            return Box::pin(self.dial_leaf(&leaf, &server_target, depth + 1))
                .await
                .map_err(|e| msg(format!("detour {leaf} -> {server}:{server_port}: {e}")));
        }
        let resolver = domain_resolver.or(self.options.route.default_domain_resolver.as_ref());
        let ips = self
            .resolve_domain(
                server,
                resolver.and_then(|r| r.server_tag()),
                resolver.and_then(|r| r.strategy.as_deref()),
                &target.inbound,
                true,
            )
            .await?;
        let addrs: Vec<std::net::SocketAddr> = ips
            .iter()
            .map(|ip| std::net::SocketAddr::new(*ip, server_port))
            .collect();
        // Race addresses (staggered) instead of serial 5s
        // timeouts per blackholed IP (see connect_tcp_any).
        match platform::connect_tcp_any(&addrs).await {
            Ok(stream) => Ok(Box::pin(stream)),
            Err(e) => Err(msg(format!("connect {server}:{server_port}: {e}"))),
        }
    }
}
