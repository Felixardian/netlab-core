// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;
use common::dialer::DialStage;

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
                // Pooled QUIC session + single-flight
                // establishment (official v2rayquic pools one
                // connection per outbound): concurrent dials
                // share the leader's handshake, each opens its
                // own bidirectional stream. A dead pooled
                // session is invalidated and redialed once.
                let pool = self.v2ray_pool(self.v2ray_pool_key(
                    server,
                    server_port,
                    detour,
                    domain_resolver,
                    tls,
                    transport,
                ));
                let mut last_err = msg("quic transport: dial failed");
                for attempt in 0..2 {
                    let engine = self.clone();
                    let server_owned = server.to_string();
                    let detour_owned = detour.map(str::to_string);
                    let resolver_owned = domain_resolver.cloned();
                    let tls_owned = tls.cloned();
                    let target_owned = target.clone();
                    let (id, session, _reused) = pool
                        .get_or_dial(move || async move {
                            let domain = quic::remote_domain(
                                &server_owned,
                                detour_owned.as_deref(),
                                resolver_owned.as_ref(),
                            );
                            let ips = if domain.is_some() {
                                vec![quic::RELAY_IP]
                            } else {
                                DialContext::resolve_server(
                                    &*engine,
                                    &server_owned,
                                    resolver_owned.as_ref(),
                                    &target_owned.inbound,
                                )
                                .await?
                            };
                            let ip = ips
                                .into_iter()
                                .next()
                                .ok_or_else(|| msg("quic transport: server did not resolve"))?;
                            let addr = std::net::SocketAddr::new(ip, server_port);
                            let packet = match detour_owned.as_deref() {
                                Some(detour) => {
                                    let dst = common::UdpAddr::new(
                                        domain.map_or_else(|| ip.to_string(), str::to_owned),
                                        server_port,
                                    );
                                    // Erased future breaks the async recursion
                                    // (listen_packet_leaf -> dial_transport_stream).
                                    let ctx: Arc<dyn DialContext> = engine.clone();
                                    Some(quic::relay_packet(
                                        adapter::DialContext::listen_packet_leaf(
                                            &*ctx,
                                            detour,
                                            &dst,
                                            &target_owned.inbound,
                                            depth + 1,
                                        )
                                        .await?,
                                        domain,
                                    ))
                                }
                                None => None,
                            };
                            let (endpoint, connection) = transport::stream::quic_dial_connection(
                                addr,
                                tls_owned.as_ref(),
                                &server_owned,
                                packet,
                            )
                            .await?;
                            Ok(transport::stream::V2raySession::Quic {
                                endpoint,
                                connection,
                            })
                        })
                        .await?;
                    let connection = match &session {
                        transport::stream::V2raySession::Quic { connection, .. } => {
                            connection.clone()
                        }
                        transport::stream::V2raySession::H2(_) => {
                            pool.invalidate(id).await;
                            return Err(msg("quic transport: pooled session kind mismatch"));
                        }
                    };
                    match transport::stream::open_quic_stream(&connection).await {
                        Ok(stream) => return Ok(stream),
                        Err(open) => {
                            last_err = open.error;
                            if open.conn_dead {
                                pool.invalidate(id).await;
                                if attempt == 0 {
                                    continue;
                                }
                            }
                            return Err(last_err);
                        }
                    }
                }
                Err(last_err)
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
                     leg_dialer: common::DialerOptions,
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
                                net::with_dialer_options(leg_dialer, async move {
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
                                        let domain = quic::remote_domain(
                                            &leg_server,
                                            leg_detour.as_deref(),
                                            leg_resolver.as_ref(),
                                        );
                                        let ips = if domain.is_some() {
                                            vec![quic::RELAY_IP]
                                        } else {
                                            DialContext::resolve_server(
                                                &*engine,
                                                &leg_server,
                                                leg_resolver.as_ref(),
                                                &target_owned.inbound,
                                            )
                                            .await?
                                        };
                                        let mut last_err = msg("xhttp h3: server did not resolve");
                                        for ip in ips {
                                            let packet = match leg_detour.as_deref() {
                                                Some(detour) => {
                                                    let dst = common::UdpAddr::new(
                                                        domain.map_or_else(
                                                            || ip.to_string(),
                                                            str::to_owned,
                                                        ),
                                                        leg_port,
                                                    );
                                                    let ctx: Arc<dyn DialContext> = engine.clone();
                                                    match adapter::DialContext::listen_packet_leaf(
                                                        &*ctx,
                                                        detour,
                                                        &dst,
                                                        &target_owned.inbound,
                                                        depth + 1,
                                                    )
                                                    .await
                                                    {
                                                        Ok(packet) => {
                                                            Some(quic::relay_packet(packet, domain))
                                                        }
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
                                                tls::tls::tls_wrap_alpn(stream, t, &leg_server)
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
                    net::current_dialer_options(),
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
            _ if transport::stream::poolable_h2(transport, tls) => {
                // Pooled h2 session + single-flight
                // establishment (official v2raygrpc/v2rayhttp
                // pool one connection per outbound): concurrent
                // dials share the leader's TCP+TLS+h2 handshake,
                // each opens its own stream. A dead pooled
                // session is invalidated and redialed once; an
                // HTTP status rejection keeps the session.
                // The pooled stream has no single underlay fd
                // to pass through (multiplex brutal setsockopt
                // cannot apply to a shared session).
                let transport = transport.expect("poolable_h2 implies transport");
                let pool = self.v2ray_pool(self.v2ray_pool_key(
                    server,
                    server_port,
                    detour,
                    domain_resolver,
                    tls,
                    Some(transport),
                ));
                let authority = transport::stream::transport_authority(tls, server);
                let mut last_err = msg("transport: dial failed");
                for attempt in 0..2 {
                    let engine = self.clone();
                    let server_owned = server.to_string();
                    let detour_owned = detour.map(str::to_string);
                    let resolver_owned = domain_resolver.cloned();
                    let tls_owned = tls.cloned();
                    let transport_owned = transport.clone();
                    let target_owned = target.clone();
                    let (id, session, _reused) = pool
                        .get_or_dial(move || async move {
                            let stream = engine
                                .connect_server(
                                    &server_owned,
                                    server_port,
                                    detour_owned.as_deref(),
                                    resolver_owned.as_ref(),
                                    &target_owned,
                                    depth,
                                )
                                .await?;
                            let send = transport::stream::dial_h2_session(
                                stream,
                                tls_owned.as_ref(),
                                &transport_owned,
                                &server_owned,
                            )
                            .await?;
                            Ok(transport::stream::V2raySession::H2(send))
                        })
                        .await?;
                    let send = match &session {
                        transport::stream::V2raySession::H2(send) => send.clone(),
                        transport::stream::V2raySession::Quic { .. } => {
                            pool.invalidate(id).await;
                            return Err(msg("transport: pooled session kind mismatch"));
                        }
                    };
                    let opened = match transport {
                        option::Transport::Grpc { service_name, .. } => {
                            transport::stream::open_grpc_stream(send, service_name, &authority)
                                .await
                        }
                        option::Transport::Http {
                            host: hosts,
                            path,
                            method,
                            headers,
                            ..
                        } => {
                            let (host, path, method) = transport::stream::http_target(
                                hosts, path, method, &authority, true,
                            );
                            transport::stream::open_http_h2_stream(
                                send, &host, &path, &method, headers,
                            )
                            .await
                        }
                        _ => unreachable!("poolable_h2 only grpc/http"),
                    };
                    match opened {
                        Ok(stream) => return Ok(stream),
                        Err(open) => {
                            last_err = open.error;
                            if open.conn_dead {
                                pool.invalidate(id).await;
                                if attempt == 0 {
                                    continue;
                                }
                            }
                            return Err(last_err);
                        }
                    }
                }
                Err(last_err)
            }
            _ => {
                let stream = self
                    .connect_server(server, server_port, detour, domain_resolver, target, depth)
                    .await?;
                DialStage::Transport.mark();
                transport::stream::wrap_tls_transport(stream, tls, transport, server).await
            }
        }
    }

    /// Pool identity for a v2ray grpc/http/quic dial: server,
    /// resolved detour leaf (selector switch = new key), and a
    /// hash of the full tls/transport/domain-resolver/dialer
    /// identity so sessions never cross configurations that
    /// differ only in sub-fields. Hashed so key material from
    /// the Debug form is not retained verbatim.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn v2ray_pool_key(
        &self,
        server: &str,
        server_port: u16,
        detour: Option<&str>,
        domain_resolver: Option<&option::DomainResolver>,
        tls: Option<&option::TlsOptions>,
        transport: Option<&option::Transport>,
    ) -> String {
        use std::hash::{Hash, Hasher};
        let leaf = detour
            .map(|detour| {
                self.resolve_group(detour, 0)
                    .unwrap_or_else(|_| detour.to_string())
            })
            .unwrap_or_default();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        format!(
            "{tls:?}|{transport:?}|{domain_resolver:?}|{:?}",
            net::current_dialer_options()
        )
        .hash(&mut hasher);
        format!(
            "{server}:{server_port}:{}:{leaf}:{:x}",
            detour.unwrap_or(""),
            hasher.finish()
        )
    }

    pub(crate) fn v2ray_pool(&self, key: String) -> Arc<transport::stream::V2rayPool> {
        self.proto_cache
            .v2ray_pools
            .lock()
            .unwrap()
            .entry(key)
            .or_insert_with(|| Arc::new(transport::stream::V2rayPool::new()))
            .clone()
    }

    /// protocol/naive/outbound.go opts into ResolverOnDetour. Resolve
    /// only the proxy server. Its TLS name remains with the caller.
    pub(crate) async fn connect_naive_server(
        self: &Arc<Self>,
        server: &str,
        port: u16,
        detour: Option<&str>,
        resolver: Option<&option::DomainResolver>,
        target: &Target,
        depth: usize,
    ) -> Result<BoxStream, CoreError> {
        if detour.is_none()
            || common::is_ip(server)
            || resolver.is_some_and(|r| r.explicit_for_detour())
        {
            return self
                .connect_server(server, port, detour, resolver, target, depth)
                .await;
        }
        DialStage::Resolve.mark();
        let ips = DialContext::resolve_server(&**self, server, resolver, &target.inbound).await?;
        let mut last = msg("naive: server did not resolve");
        for ip in ips {
            match self
                .connect_server(&ip.to_string(), port, detour, None, target, depth)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error,
            }
        }
        Err(last)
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
            DialStage::Detour.mark();
            // common/dialer/{dialer,resolve}.go: only an explicit, nonempty
            // server tag wraps a detour. Never resolve the application target
            // here or replace the server name used by TLS and the transport.
            // The TCP connection is to this hop's server, regardless of
            // whether its caller is a DNS client, UDP association or UoT.
            if let Some(resolver) =
                domain_resolver.filter(|r| r.explicit_for_detour() && !common::is_ip(server))
            {
                DialStage::Resolve.mark();
                let ips = self
                    .dns
                    .resolve_detour_server(server, resolver, &target.inbound)
                    .await?;
                // A detour dials serially in resolver order. No detached
                // attempts: dropping this future cancels the current dial.
                let mut errors = Vec::new();
                for ip in ips {
                    let leaf = self.resolve_group(detour, 0)?;
                    let hop = Target {
                        host: ip.to_string(),
                        port: server_port,
                        network: "tcp".into(),
                        inbound: target.inbound.clone(),
                        meta: Default::default(),
                    };
                    DialStage::Detour.mark();
                    match self.dial_leaf(&leaf, &hop, depth + 1).await {
                        Ok(stream) => return Ok(stream),
                        Err(e) => errors.push(format!(
                            "detour {leaf} -> {server}:{server_port} ({}): {e}",
                            std::net::SocketAddr::new(ip, server_port)
                        )),
                    }
                }
                return Err(if errors.is_empty() {
                    msg(format!("dns: no addresses for {server}"))
                } else {
                    msg(errors.join(" | "))
                });
            }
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
        DialStage::Resolve.mark();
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
        DialStage::Socket.mark();
        match net::connect_tcp_any(&addrs).await {
            Ok(stream) => Ok(Box::pin(stream)),
            Err(e) => Err(msg(format!("connect {server}:{server_port}: {e}"))),
        }
    }
}
