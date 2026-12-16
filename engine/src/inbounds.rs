//! Inbound startup and connection dispatch.
//!
//! Reference (official): `box.go` inbound start stages,
//! `common/listener` (TCP default 127.0.0.1, UDP default
//! 0.0.0.0), `route/route.go` InboundDetour injection with loop
//! detection, per-protocol `protocol/*/inbound.go` listener
//! wiring (TLS -> transport -> protocol).

use crate::Engine;
use adapter::DialContext;
use common::{msg, BoxStream, CoreError};
use option::{Inbound, InboundKind};
use proto::inbound::{mixed, quic_server, server};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

fn network_has(network: &[String], want: &str) -> bool {
    network.is_empty() || network.iter().any(|n| n == want)
}

impl Engine {
    /// Start every non-tun inbound; returns bound addresses by
    /// tag. Unimplemented inbound types error listing all of
    /// them at once (never silently skipped).
    pub async fn start_all_inbounds(
        self: &Arc<Self>,
    ) -> Result<HashMap<String, SocketAddr>, CoreError> {
        let unimplemented: Vec<String> = self
            .options
            .inbounds
            .iter()
            .filter_map(|inbound| match &inbound.kind {
                InboundKind::Unimplemented { type_name, reason } => {
                    Some(format!("{} ({type_name}): {reason}", inbound.tag))
                }
                _ => None,
            })
            .collect();
        if !unimplemented.is_empty() {
            return Err(msg(format!(
                "unimplemented inbound(s): {}",
                unimplemented.join("; ")
            )));
        }
        // ShadowTLS v1/v3 servers are not ported; fail at start
        // listing all, not per-connection.
        let shadowtls_bad: Vec<String> = self
            .options
            .inbounds
            .iter()
            .filter_map(|inbound| match &inbound.kind {
                InboundKind::ShadowTls { version, .. } if *version != 2 => {
                    Some(format!("{} (shadowtls v{version})", inbound.tag))
                }
                _ => None,
            })
            .collect();
        if !shadowtls_bad.is_empty() {
            return Err(msg(format!(
                "shadowtls inbound server only implements v2; unimplemented: {}",
                shadowtls_bad.join(", ")
            )));
        }
        let mut addrs = HashMap::new();
        for inbound in &self.options.inbounds {
            if matches!(inbound.kind, InboundKind::Tun(_)) {
                continue;
            }
            let addr = self.start_inbound(inbound).await?;
            if let Some(addr) = addr {
                addrs.insert(inbound.tag.clone(), addr);
            }
        }
        Ok(addrs)
    }

    async fn start_inbound(
        self: &Arc<Self>,
        inbound: &Inbound,
    ) -> Result<Option<SocketAddr>, CoreError> {
        let listen = inbound
            .listen()
            .ok_or_else(|| msg(format!("inbound {} has no listen options", inbound.tag)))?;
        let udp_timeout = listen.udp_timeout_duration();
        match &inbound.kind {
            InboundKind::Hysteria2 {
                obfs_type,
                obfs_password,
                users,
                tls,
                quic,
                masquerade,
                bbr_profile,
                ..
            } => {
                let tls = tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| msg("hysteria2 inbound: tls.enabled is required"))?;
                let bind: SocketAddr = format!("{}:{}", listen.udp_bind().0, listen.udp_bind().1)
                    .parse()
                    .map_err(|_| msg("hysteria2 inbound: bad listen address"))?;
                let obfs = (obfs_type == "salamander" && !obfs_password.is_empty())
                    .then_some(obfs_password.as_str());
                let endpoint = quic_server::quic_endpoint(
                    bind,
                    tls,
                    &["h3"],
                    quic,
                    obfs,
                    !bbr_profile.is_empty(),
                )
                .await?;
                let addr = endpoint.local_addr().ok();
                tokio::spawn(quic_server::serve_hysteria2(
                    self.clone() as Arc<dyn DialContext>,
                    endpoint,
                    inbound.tag.clone(),
                    quic_server::Hy2ServerParams {
                        users: users.clone(),
                        masquerade: masquerade.clone(),
                        udp_timeout,
                    },
                ));
                Ok(addr)
            }
            InboundKind::Tuic {
                users,
                congestion_control,
                tls,
                quic,
                ..
            } => {
                let tls = tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| msg("tuic inbound: tls.enabled is required"))?;
                let bind: SocketAddr = format!("{}:{}", listen.udp_bind().0, listen.udp_bind().1)
                    .parse()
                    .map_err(|_| msg("tuic inbound: bad listen address"))?;
                let endpoint = quic_server::quic_endpoint(
                    bind,
                    tls,
                    &["h3"],
                    quic,
                    None,
                    congestion_control == "bbr",
                )
                .await?;
                let addr = endpoint.local_addr().ok();
                tokio::spawn(quic_server::serve_tuic(
                    self.clone() as Arc<dyn DialContext>,
                    endpoint,
                    inbound.tag.clone(),
                    quic_server::TuicServerParams {
                        users: users.clone(),
                        udp_timeout,
                    },
                ));
                Ok(addr)
            }
            InboundKind::Naive {
                users,
                network,
                quic_congestion_control,
                tls,
                ..
            } => {
                let mut addr = None;
                if network_has(network, "udp") {
                    let tls = tls
                        .as_ref()
                        .filter(|t| t.enabled)
                        .ok_or_else(|| msg("naive inbound: tls.enabled is required"))?;
                    let bind: SocketAddr =
                        format!("{}:{}", listen.udp_bind().0, listen.udp_bind().1)
                            .parse()
                            .map_err(|_| msg("naive inbound: bad listen address"))?;
                    let endpoint = quic_server::quic_endpoint(
                        bind,
                        tls,
                        &["h3"],
                        &option::QuicOptions::default(),
                        None,
                        quic_congestion_control == "bbr",
                    )
                    .await?;
                    addr = endpoint.local_addr().ok();
                    tokio::spawn(quic_server::serve_naive_h3(
                        self.clone() as Arc<dyn DialContext>,
                        endpoint,
                        inbound.tag.clone(),
                        users.clone(),
                    ));
                }
                if network_has(network, "tcp") {
                    addr = Some(self.start_tcp_inbound(inbound).await?);
                }
                Ok(addr)
            }
            InboundKind::Http {
                users,
                versions,
                tls,
                ..
            } if versions.contains(&3) => {
                let tls = tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| msg("http inbound version 3: tls.enabled is required"))?;
                let bind: SocketAddr = format!("{}:{}", listen.udp_bind().0, listen.udp_bind().1)
                    .parse()
                    .map_err(|_| msg("http inbound: bad listen address"))?;
                let endpoint = quic_server::quic_endpoint(
                    bind,
                    tls,
                    &["h3"],
                    &option::QuicOptions::default(),
                    None,
                    false,
                )
                .await?;
                let mut addr = endpoint.local_addr().ok();
                tokio::spawn(quic_server::serve_http_h3(
                    self.clone() as Arc<dyn DialContext>,
                    endpoint,
                    inbound.tag.clone(),
                    users.clone(),
                ));
                if versions.iter().any(|v| *v == 1 || *v == 2) {
                    addr = Some(self.start_tcp_inbound(inbound).await?);
                }
                Ok(addr)
            }
            InboundKind::Direct { network, .. } => {
                let mut addr = None;
                if network_has(network, "udp") {
                    addr = Some(self.start_direct_udp(inbound).await?);
                }
                if network_has(network, "tcp") {
                    addr = Some(self.start_tcp_inbound(inbound).await?);
                }
                Ok(addr)
            }
            InboundKind::Shadowsocks {
                network,
                method,
                password,
                users,
                managed,
                ..
            } => {
                let mut addr = None;
                if network_has(network, "udp") {
                    let bind = listen.udp_bind();
                    let socket =
                        Arc::new(tokio::net::UdpSocket::bind((bind.0.as_str(), bind.1)).await?);
                    addr = socket.local_addr().ok();
                    if *managed {
                        // ssm-api managed: users re-read per packet.
                        let state = self.ssm_state(&inbound.tag);
                        let initial = users.clone();
                        let users_fn: Arc<dyn Fn() -> Vec<option::NamedUser> + Send + Sync> =
                            Arc::new(move || match &state {
                                Some(state) => state.current_users(),
                                None => initial.clone(),
                            });
                        tokio::spawn(server::serve_shadowsocks_udp_dynamic(
                            self.clone() as Arc<dyn DialContext>,
                            socket,
                            inbound.tag.clone(),
                            method.clone(),
                            users_fn,
                            self.ssm_tracker(&inbound.tag),
                            udp_timeout,
                        ));
                    } else {
                        tokio::spawn(server::serve_shadowsocks_udp(
                            self.clone() as Arc<dyn DialContext>,
                            socket,
                            inbound.tag.clone(),
                            method.clone(),
                            password.clone(),
                            users.clone(),
                            udp_timeout,
                        ));
                    }
                }
                if network_has(network, "tcp") {
                    addr = Some(self.start_tcp_inbound(inbound).await?);
                }
                Ok(addr)
            }
            _ => Ok(Some(self.start_tcp_inbound(inbound).await?)),
        }
    }

    async fn start_tcp_inbound(
        self: &Arc<Self>,
        inbound: &Inbound,
    ) -> Result<SocketAddr, CoreError> {
        let listen = inbound.listen().unwrap();
        let (host, port) = listen.tcp_bind();
        let listener = TcpListener::bind((host.as_str(), port)).await?;
        let addr = listener.local_addr()?;
        let engine = self.clone();
        let inbound = inbound.clone();
        tokio::spawn(async move {
            while let Ok((stream, source)) = listener.accept().await {
                let engine = engine.clone();
                let inbound = inbound.clone();
                tokio::spawn(async move {
                    if let Err(e) = engine
                        .dispatch_conn(inbound, Box::pin(stream), source, addr, Vec::new())
                        .await
                    {
                        eprintln!("inbound dispatch error: {e}");
                    }
                });
            }
        });
        Ok(addr)
    }

    async fn start_direct_udp(
        self: &Arc<Self>,
        inbound: &Inbound,
    ) -> Result<SocketAddr, CoreError> {
        let InboundKind::Direct {
            listen,
            override_address,
            override_port,
            ..
        } = &inbound.kind
        else {
            unreachable!()
        };
        let bind = listen.udp_bind();
        let socket = Arc::new(tokio::net::UdpSocket::bind((bind.0.as_str(), bind.1)).await?);
        let addr = socket.local_addr()?;
        let engine: Arc<dyn DialContext> = self.clone();
        let tag = inbound.tag.clone();
        let override_address = override_address.clone();
        let override_port = *override_port;
        let udp_timeout = listen.udp_timeout_duration();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, source)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let payload = buf[..n].to_vec();
                let dst = common::UdpAddr {
                    host: override_address
                        .clone()
                        .unwrap_or_else(|| addr.ip().to_string()),
                    port: if override_port != 0 {
                        override_port
                    } else {
                        addr.port()
                    },
                };
                let (reply_tx, mut reply_rx) =
                    tokio::sync::mpsc::channel::<(common::UdpAddr, Vec<u8>)>(16);
                {
                    let socket = socket.clone();
                    tokio::spawn(async move {
                        while let Some((_src, data)) = reply_rx.recv().await {
                            let _ = socket.send_to(&data, source).await;
                        }
                    });
                }
                let _ = server::forward_udp(
                    &engine,
                    &tag,
                    source,
                    &dst,
                    &payload,
                    udp_timeout,
                    adapter::ReplySink::Channel(reply_tx),
                )
                .await;
            }
        });
        Ok(addr)
    }

    /// Dispatch one accepted TCP connection into an inbound,
    /// following listen.detour injection (route/route.go
    /// InboundDetour, loop detection).
    fn dispatch_conn<'a>(
        self: &'a Arc<Self>,
        inbound: Inbound,
        stream: BoxStream,
        source: SocketAddr,
        local: SocketAddr,
        mut visited: Vec<String>,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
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
                    let stream = server::accept_tls_optional(stream, tls, &["http/1.1"]).await?;
                    mixed::handle_mixed(
                        engine,
                        stream,
                        &tag,
                        users,
                        udp_timeout,
                        source,
                        local,
                        domain_resolver.as_ref(),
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
                    )
                    .await
                }
                InboundKind::Http {
                    users,
                    tls,
                    domain_resolver,
                    versions,
                    ..
                } => {
                    let has_tls = tls.as_ref().is_some_and(|t| t.enabled);
                    if has_tls {
                        let alpn: Vec<&str> = match (versions.contains(&1), versions.contains(&2)) {
                            (true, true) => vec!["h2", "http/1.1"],
                            (false, true) => vec!["h2"],
                            _ => vec!["http/1.1"],
                        };
                        let (stream, negotiated) =
                            server::accept_tls_alpn(stream, tls, &alpn, "http inbound").await?;
                        if negotiated.as_deref() == Some("h2") {
                            server::handle_http_h2(engine, stream, &tag, source, users).await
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
                        server::handle_http_h2(engine, stream, &tag, source, users).await
                    } else {
                        // Plaintext [1,2]: h2c upgrade is not
                        // implemented; HTTP/1.1 only (deviation).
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
                    ..
                } => {
                    if *managed {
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
                    tls,
                    transport,
                    ..
                } => {
                    let stream =
                        server::accept_tls_optional(stream, tls, &["h2", "http/1.1"]).await?;
                    let stream = server::accept_transport(stream, transport).await?;
                    server::handle_vless(engine, stream, &tag, source, users, udp_timeout).await
                }
                InboundKind::Vmess {
                    users,
                    tls,
                    transport,
                    ..
                } => {
                    let stream =
                        server::accept_tls_optional(stream, tls, &["h2", "http/1.1"]).await?;
                    let stream = server::accept_transport(stream, transport).await?;
                    server::handle_vmess(engine, stream, &tag, source, users, udp_timeout).await
                }
                InboundKind::Trojan {
                    users,
                    tls,
                    transport,
                    fallback,
                    fallback_for_alpn,
                    ..
                } => {
                    let (stream, alpn) =
                        server::accept_tls_alpn(stream, tls, &["h2", "http/1.1"], "trojan inbound")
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
                    let stream = server::accept_transport(stream, transport).await?;
                    server::handle_trojan(
                        engine,
                        stream,
                        &tag,
                        source,
                        users,
                        fallback,
                        udp_timeout,
                    )
                    .await
                }
                InboundKind::AnyTls {
                    users,
                    tls,
                    padding_scheme,
                    ..
                } => {
                    let stream =
                        server::accept_tls(stream, tls, &["h2", "http/1.1"], "anytls inbound")
                            .await?;
                    server::handle_anytls(
                        engine,
                        stream,
                        &tag,
                        source,
                        users,
                        padding_scheme,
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
                    let (stream, alpn) =
                        server::accept_tls_alpn(stream, tls, &["h2"], "naive inbound").await?;
                    if alpn.as_deref() != Some("h2") {
                        return Err(msg("naive inbound: h2 ALPN required"));
                    }
                    server::handle_naive_h2(engine, stream, &tag, source, users).await
                }
                InboundKind::Hysteria2 { .. } | InboundKind::Tuic { .. } => Err(msg(format!(
                    "inbound {} is QUIC-only and cannot accept TCP detour injection",
                    inbound.tag
                ))),
                InboundKind::Tun(_) => Err(msg(format!(
                    "inbound {} is tun and cannot accept TCP detour injection",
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
    fn options(&self) -> &option::Options {
        DialContext::options(&*self.engine)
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
            tokio::spawn(async move {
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
