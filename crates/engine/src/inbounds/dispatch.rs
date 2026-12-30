use super::proxy_protocol::read_proxy_protocol;
use crate::Engine;
use adapter::DialContext;
use common::{msg, BoxStream, CoreError};
use option::{Inbound, InboundKind};
use proto::inbound::{mixed, server};
use std::net::SocketAddr;
use std::sync::Arc;

impl Engine {
    /// Dispatch one accepted TCP connection into an inbound,
    /// following listen.detour injection (route/route.go
    /// InboundDetour, loop detection).
    pub(super) fn dispatch_conn<'a>(
        self: &'a Arc<Self>,
        inbound: Inbound,
        stream: BoxStream,
        source: SocketAddr,
        local: SocketAddr,
        mut visited: Vec<String>,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let (mut stream, mut source) = (stream, source);
            if inbound.listen().is_some_and(|l| l.proxy_protocol) && visited.is_empty() {
                let accept_no_header = inbound
                    .listen()
                    .is_some_and(|l| l.proxy_protocol_accept_no_header);
                match read_proxy_protocol(stream, accept_no_header).await {
                    Ok((restored, real_source)) => {
                        stream = restored;
                        if let Some(real_source) = real_source {
                            source = real_source;
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            if visited.contains(&inbound.tag) {
                return Err(msg(format!(
                    "inbound detour loop: {}",
                    visited.join(" -> ")
                )));
            }
            visited.push(inbound.tag.clone());
            // Inbound detour (route/route.go InboundDetour): the
            // source protocol is decoded first, then the stream
            // is injected into the detour inbound instead of
            // being routed. Implemented as a DialContext whose
            // dial() bridges into dispatch_conn(detour).
            let engine: Arc<dyn DialContext> = match inbound.listen().and_then(|l| l.detour.clone())
            {
                Some(detour) => {
                    let target = self
                        .options
                        .inbounds
                        .iter()
                        .find(|i| i.tag == detour)
                        .cloned()
                        .ok_or_else(|| msg(format!("inbound detour not found: {detour}")))?;
                    Arc::new(DetourContext {
                        engine: self.clone(),
                        detour: target,
                        source,
                        local,
                        visited: visited.clone(),
                    })
                }
                None => self.clone(),
            };
            let tag = inbound.tag.clone();
            let xff_policy = self.options.experimental.x_forwarded_for.clone();
            let udp_timeout = inbound
                .listen()
                .map(|l| l.udp_timeout_duration())
                .unwrap_or(std::time::Duration::from_secs(300));
            match &inbound.kind {
                InboundKind::Mixed {
                    users,
                    tls,
                    domain_resolver,
                    ..
                } => {
                    let stream = server::accept_tls_optional(
                        stream,
                        tls.as_ref().map(|t| &t.inner),
                        &["http/1.1"],
                    )
                    .await?;
                    mixed::handle_mixed(
                        engine,
                        stream,
                        &tag,
                        users,
                        udp_timeout,
                        source,
                        local,
                        domain_resolver.as_ref(),
                        &inbound
                            .listen()
                            .map(|l| l.dialer.clone())
                            .unwrap_or_default(),
                    )
                    .await
                }
                InboundKind::Socks {
                    users,
                    domain_resolver,
                    ..
                } => {
                    mixed::handle_socks(
                        engine,
                        stream,
                        &tag,
                        users,
                        udp_timeout,
                        source,
                        local,
                        domain_resolver.as_ref(),
                        &inbound
                            .listen()
                            .map(|l| l.dialer.clone())
                            .unwrap_or_default(),
                    )
                    .await
                }
                InboundKind::Http {
                    users,
                    tls,
                    domain_resolver,
                    versions,
                    quic,
                    ..
                } => {
                    let has_tls = tls.as_ref().is_some_and(|t| t.enabled);
                    if has_tls {
                        let alpn: Vec<&str> = match (versions.contains(&1), versions.contains(&2)) {
                            (true, true) => vec!["h2", "http/1.1"],
                            (false, true) => vec!["h2"],
                            _ => vec!["http/1.1"],
                        };
                        let (stream, negotiated) = server::accept_tls_alpn(
                            stream,
                            tls.as_ref().map(|t| &t.inner),
                            &alpn,
                            "http inbound",
                        )
                        .await?;
                        if negotiated.as_deref() == Some("h2") {
                            proto::inbound::http::handle_http_h2_options(
                                engine, stream, &tag, source, users, quic,
                            )
                            .await
                        } else {
                            mixed::handle_http_inbound(
                                engine,
                                stream,
                                &tag,
                                users,
                                source,
                                domain_resolver.as_ref(),
                            )
                            .await
                        }
                    } else if versions.contains(&2) && !versions.contains(&1) {
                        // h2c prior knowledge.
                        proto::inbound::http::handle_http_h2_options(
                            engine, stream, &tag, source, users, quic,
                        )
                        .await
                    } else {
                        if versions.contains(&2) {
                            return mixed::handle_http_versions(
                                engine,
                                stream,
                                &tag,
                                users,
                                source,
                                domain_resolver.as_ref(),
                                quic,
                            )
                            .await;
                        }
                        mixed::handle_http_inbound(
                            engine,
                            stream,
                            &tag,
                            users,
                            source,
                            domain_resolver.as_ref(),
                        )
                        .await
                    }
                }
                InboundKind::Direct {
                    override_address,
                    override_port,
                    ..
                } => {
                    server::handle_direct_at(
                        engine,
                        stream,
                        &tag,
                        source,
                        local,
                        override_address.clone(),
                        *override_port,
                    )
                    .await
                }
                InboundKind::Shadowsocks {
                    method,
                    password,
                    users,
                    managed,
                    destinations,
                    obfs_mode,
                    ..
                } => {
                    // transport/simple-obfs server wrap (TCP only).
                    let stream: BoxStream = match obfs_mode.as_str() {
                        "http" => transport::sip003::http_obfs_server_wrap(stream),
                        "tls" => transport::sip003::tls_obfs_server_wrap(stream),
                        _ => stream,
                    };
                    if !destinations.is_empty() {
                        server::handle_shadowsocks_destinations(
                            engine,
                            stream,
                            &tag,
                            source,
                            method,
                            destinations,
                        )
                        .await
                    } else if *managed {
                        let current = self
                            .ssm_state(&tag)
                            .map(|state| state.current_users())
                            .unwrap_or_else(|| users.clone());
                        server::handle_shadowsocks_with(
                            engine,
                            stream,
                            &tag,
                            source,
                            method,
                            password,
                            &current,
                            self.ssm_tracker(&tag),
                        )
                        .await
                    } else {
                        server::handle_shadowsocks(
                            engine, stream, &tag, source, method, password, users,
                        )
                        .await
                    }
                }
                InboundKind::Vless {
                    users,
                    decryption,
                    tls,
                    transport,
                    ..
                } => {
                    let (stream, negotiated_alpn) = server::accept_tls_optional_alpn(
                        stream,
                        tls.as_ref().map(|t| &t.inner),
                        &["h2", "http/1.1"],
                    )
                    .await?;
                    // Decryption handshake runs inside TLS +
                    // transport, directly under the VLESS header
                    // (mirrors the outbound encryption order).
                    let decryption_server = self.vless_decryption_server(&tag, decryption)?;
                    let users = users.clone();
                    let scope = tag.clone();
                    server::accept_transport_handler(
                        stream,
                        source,
                        &xff_policy,
                        transport,
                        Arc::new(move |stream, forwarded| {
                            let engine = engine.clone();
                            let tag = tag.clone();
                            let users = users.clone();
                            let decryption_server = decryption_server.clone();
                            Box::pin(async move {
                                let stream = match &decryption_server {
                                    Some(server) => match server.handshake(stream).await {
                                        Ok(stream) => stream,
                                        Err(e) => {
                                            engine.log_tagged(
                                                common::LogLevel::Warn,
                                                &common::instance_log_tag("inbound", "vless", &tag),
                                                format!("vless decryption handshake: {e}"),
                                            );
                                            return;
                                        }
                                    },
                                    None => stream,
                                };
                                let source = match forwarded {
                                    Some(addr) if addr.port() != 0 => addr,
                                    Some(addr) => {
                                        std::net::SocketAddr::new(addr.ip(), source.port())
                                    }
                                    None => source,
                                };
                                let _ = server::handle_vless(
                                    engine,
                                    stream,
                                    &tag,
                                    source,
                                    &users,
                                    udp_timeout,
                                )
                                .await;
                            })
                        }),
                        negotiated_alpn.as_deref(),
                        &scope,
                    )
                    .await
                }
                InboundKind::Vmess {
                    authenticated_length_mode,
                    users,
                    tls,
                    transport,
                    ..
                } => {
                    let (stream, negotiated_alpn) = server::accept_tls_optional_alpn(
                        stream,
                        tls.as_ref().map(|t| &t.inner),
                        &["h2", "http/1.1"],
                    )
                    .await?;
                    let authenticated_length_mode = *authenticated_length_mode;
                    let users = users.clone();
                    let scope = tag.clone();
                    server::accept_transport_handler(
                        stream,
                        source,
                        &xff_policy,
                        transport,
                        Arc::new(move |stream, forwarded| {
                            let engine = engine.clone();
                            let tag = tag.clone();
                            let users = users.clone();
                            Box::pin(async move {
                                let source = match forwarded {
                                    Some(addr) if addr.port() != 0 => addr,
                                    Some(addr) => {
                                        std::net::SocketAddr::new(addr.ip(), source.port())
                                    }
                                    None => source,
                                };
                                let _ = server::handle_vmess_with_mode(
                                    engine,
                                    stream,
                                    &tag,
                                    source,
                                    &users,
                                    udp_timeout,
                                    authenticated_length_mode,
                                )
                                .await;
                            })
                        }),
                        negotiated_alpn.as_deref(),
                        &scope,
                    )
                    .await
                }
                InboundKind::Trojan {
                    users,
                    tls,
                    transport,
                    fallback,
                    fallback_for_alpn,
                    ..
                } => {
                    let (stream, alpn) = server::accept_tls_alpn(
                        stream,
                        tls.as_ref().map(|t| &t.inner),
                        &["h2", "http/1.1"],
                        "trojan inbound",
                    )
                    .await?;
                    let fallback = alpn
                        .as_deref()
                        .and_then(|alpn| {
                            fallback_for_alpn
                                .iter()
                                .find(|(name, _, _)| name == alpn)
                                .map(|(_, host, port)| (host.clone(), *port))
                        })
                        .or_else(|| fallback.clone());
                    let users = users.clone();
                    let scope = tag.clone();
                    server::accept_transport_handler(
                        stream,
                        source,
                        &xff_policy,
                        transport,
                        Arc::new(move |stream, forwarded| {
                            let engine = engine.clone();
                            let tag = tag.clone();
                            let users = users.clone();
                            let fallback = fallback.clone();
                            Box::pin(async move {
                                let source = match forwarded {
                                    Some(addr) if addr.port() != 0 => addr,
                                    Some(addr) => {
                                        std::net::SocketAddr::new(addr.ip(), source.port())
                                    }
                                    None => source,
                                };
                                let _ = server::handle_trojan(
                                    engine,
                                    stream,
                                    &tag,
                                    source,
                                    &users,
                                    fallback,
                                    udp_timeout,
                                )
                                .await;
                            })
                        }),
                        alpn.as_deref(),
                        &scope,
                    )
                    .await
                }
                InboundKind::AnyTls {
                    users,
                    tls,
                    padding_scheme,
                    fallback,
                    fallback_for_alpn,
                    ..
                } => {
                    let (stream, alpn) = server::accept_tls_alpn(
                        stream,
                        tls.as_ref().map(|t| &t.inner),
                        &["h2", "http/1.1"],
                        "anytls inbound",
                    )
                    .await?;
                    let fallback = alpn
                        .as_deref()
                        .and_then(|alpn| {
                            fallback_for_alpn
                                .iter()
                                .find(|(name, _, _)| name == alpn)
                                .map(|(_, host, port)| (host.clone(), *port))
                        })
                        .or_else(|| fallback.clone());
                    server::handle_anytls(
                        engine,
                        stream,
                        &tag,
                        source,
                        users,
                        padding_scheme,
                        fallback,
                        udp_timeout,
                    )
                    .await
                }
                InboundKind::ShadowTls {
                    version,
                    password,
                    users,
                    handshake,
                    handshake_for_server_name,
                    strict_mode,
                    ..
                } => {
                    server::handle_shadowtls(
                        engine,
                        stream,
                        &tag,
                        source,
                        *version,
                        password,
                        users,
                        handshake.clone(),
                        handshake_for_server_name,
                        *strict_mode,
                        local,
                    )
                    .await
                }
                InboundKind::Naive { users, tls, .. } => {
                    let (stream, alpn) = server::accept_tls_alpn(
                        stream,
                        tls.as_ref().map(|t| &t.inner),
                        &["h2", "http/1.1"],
                        "naive inbound",
                    )
                    .await?;
                    if alpn.as_deref() != Some("h2") {
                        return proto::inbound::naive::handle_naive_h1(
                            engine, stream, &tag, source, users,
                        )
                        .await;
                    }
                    server::handle_naive_h2(engine, stream, &tag, source, users).await
                }
                InboundKind::Snell {
                    version,
                    psk,
                    users,
                    obfs_mode,
                    mode,
                    multi_user_authentication,
                    ..
                } => {
                    proto::outbound::snell::handle_snell_server(
                        engine,
                        stream,
                        &tag,
                        source,
                        proto::outbound::snell::SnellServerParams {
                            version: *version,
                            psk: psk.clone(),
                            users: users
                                .iter()
                                .map(|u| (u.name.clone(), u.userkey.clone()))
                                .collect(),
                            user_psks: if multi_user_authentication == "psk" {
                                users
                                    .iter()
                                    .map(|u| (u.name.clone(), u.psk.clone()))
                                    .collect()
                            } else {
                                Vec::new()
                            },
                            obfs_mode: obfs_mode.clone(),
                            mode: mode.clone(),
                        },
                        udp_timeout,
                    )
                    .await
                }
                InboundKind::Cns {
                    key,
                    password,
                    flag,
                    ..
                } => {
                    server::handle_cns(
                        engine,
                        stream,
                        &tag,
                        source,
                        key,
                        password,
                        flag,
                        udp_timeout,
                    )
                    .await
                }
                InboundKind::Redirect { .. } | InboundKind::TProxy { .. } => {
                    server::handle_direct_at(engine, stream, &tag, source, local, None, 0).await
                }
                InboundKind::Hysteria { .. }
                | InboundKind::Hysteria2 { .. }
                | InboundKind::Tuic { .. } => Err(msg(format!(
                    "inbound {} is QUIC-only and cannot accept TCP detour injection",
                    inbound.tag
                ))),
                InboundKind::Tun(_) => Err(msg(format!(
                    "inbound {} is tun and cannot accept TCP detour injection",
                    inbound.tag
                ))),
                InboundKind::Cloudflared(_) => Err(msg(format!(
                    "inbound {} is cloudflared and cannot accept TCP detour injection",
                    inbound.tag
                ))),
                InboundKind::Tailcat(_) => Err(msg(format!(
                    "inbound {} is tailcat and cannot accept TCP detour injection",
                    inbound.tag
                ))),
                InboundKind::Unimplemented { type_name, reason } => Err(msg(format!(
                    "inbound {} ({type_name}) unimplemented: {reason}",
                    inbound.tag
                ))),
            }
        })
    }
}

/// DialContext that injects dialed streams into a detour
/// inbound (see dispatch_conn).
struct DetourContext {
    engine: Arc<Engine>,
    detour: Inbound,
    source: SocketAddr,
    local: SocketAddr,
    visited: Vec<String>,
}

impl DialContext for DetourContext {
    fn forwarded_policy(&self) -> common::XForwardedForOptions {
        self.engine.forwarded_policy()
    }

    fn default_domain_resolver(&self) -> Option<common::DomainResolver> {
        DialContext::default_domain_resolver(&*self.engine)
    }
    fn http_client_by_tag(&self, tag: &str) -> Option<adapter::ResolvedHttpClient> {
        DialContext::http_client_by_tag(&*self.engine, tag)
    }
    fn validate_http_client(&self, client: &adapter::ResolvedHttpClient) -> Result<(), CoreError> {
        DialContext::validate_http_client(&*self.engine, client)
    }
    fn detour_is_empty_direct(&self, tag: &str) -> bool {
        DialContext::detour_is_empty_direct(&*self.engine, tag)
    }
    fn engine_scope(&self) -> Option<runtime::EngineScope> {
        DialContext::engine_scope(&*self.engine)
    }
    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> adapter::BoxFuture<'a, Result<Vec<std::net::IpAddr>, CoreError>> {
        DialContext::resolve_domain(&*self.engine, host, server, strategy, inbound, tcp)
    }
    fn dial<'a>(
        &'a self,
        _target: &'a common::Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        let engine = self.engine.clone();
        let detour = self.detour.clone();
        let source = self.source;
        let local = self.local;
        let visited = self.visited.clone();
        Box::pin(async move {
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            runtime::spawn_scoped(async move {
                let _ = engine
                    .dispatch_conn(detour, Box::pin(bridge), source, local, visited)
                    .await;
            });
            Ok(Box::pin(app) as BoxStream)
        })
    }
    fn route(&self, _target: &common::Target) -> Result<adapter::RouteDecision, CoreError> {
        Ok(adapter::RouteDecision::Outbound(self.detour.tag.clone()))
    }
    fn route_plan(
        &self,
        _target: &common::Target,
        _from_index: usize,
        _allow_sniff: bool,
    ) -> Result<adapter::RoutePlan, CoreError> {
        Ok(adapter::RoutePlan::terminal(
            adapter::RouteDecision::Outbound(self.detour.tag.clone()),
        ))
    }
    fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError> {
        DialContext::resolve_group_network(&*self.engine, tag, depth, network)
    }
    fn listen_packet_leaf<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a common::UdpAddr,
        inbound: &'a str,
        depth: usize,
    ) -> adapter::BoxFuture<'a, Result<adapter::PacketConn, CoreError>> {
        DialContext::listen_packet_leaf(&*self.engine, tag, dst, inbound, depth)
    }
    fn udp_forward<'a>(
        &'a self,
        inbound: &'a str,
        src: (std::net::IpAddr, u16),
        dst: &'a common::UdpAddr,
        payload: &'a [u8],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: adapter::ReplySink,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        DialContext::udp_forward(
            &*self.engine,
            inbound,
            src,
            dst,
            payload,
            timeout,
            mapping,
            filtering,
            nat_max,
            reply,
        )
    }
    fn dns_exchange_raw<'a>(
        &'a self,
        query: &'a [u8],
        inbound: &'a str,
    ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        DialContext::dns_exchange_raw(&*self.engine, query, inbound)
    }
    fn reverse_domain(&self, ip: std::net::IpAddr) -> Option<String> {
        DialContext::reverse_domain(&*self.engine, ip)
    }
    fn handle_hijack_dns<'a>(
        &'a self,
        stream: BoxStream,
        inbound: &'a str,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        DialContext::handle_hijack_dns(&*self.engine, stream, inbound)
    }
}
