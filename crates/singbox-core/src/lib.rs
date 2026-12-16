//! sing-box runtime core: outbound graph, route evaluation, mixed inbound.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Mixed inbound dispatch (SOCKS/HTTP on one port): `protocol/mixed/inbound.go`.
//! - Socks outbound handshake: `protocol/socks/outbound.go`.
//! - Selector default/selection semantics: `protocol/group/selector.go`.
//! - URLTest health checking: see `urltest.rs`
//!   (`common/urltest/urltest.go`, `protocol/group/urltest.go`).
//! - Route rule matching order (first match wins, then final, then first
//!   outbound): `route/route.go`, `route/rule/`.
//! - Block outbound rejects dialing: `protocol/block/outbound.go`.
//!
//! DNS layer: see `dns.rs`. Provider injection (SBR extension): see
//! `provider.rs`. TUN inbound: see `tun.rs`. UDP data plane
//! (packet connections, NAT/session table, SOCKS5 UDP ASSOCIATE):
//! see `udp.rs`. Deviations (explicit, until ported): loadbalance
//! is round-robin only.

pub mod anytls;
pub mod dns;
pub mod protocol;
pub mod provider;
pub mod quic;
pub mod shadowtls;
pub mod ssh;
pub mod tun;
pub mod udp;
pub mod urltest;
pub mod vmess;
pub mod wireguard;

use singbox_config::{parse_cidr, InboundKind, Options, OutboundKind, Rule, RuleAction};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("{0}")]
    Msg(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub trait Io: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> Io for T {}
pub type BoxStream = std::pin::Pin<Box<dyn Io + Send + Unpin>>;

fn msg(s: impl Into<String>) -> CoreError {
    CoreError::Msg(s.into())
}

#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub network: String, // "tcp" or "udp"
    pub inbound: String,
}

pub struct Engine {
    pub(crate) options: Options,
    pub(crate) selections: Mutex<HashMap<String, String>>,
    pub(crate) urltest: HashMap<String, Arc<urltest::UrlTestState>>,
    rr: AtomicUsize,
    pub(crate) dns_state: dns::DnsState,
    anytls_clients: Mutex<HashMap<String, Arc<anytls::AnyTlsClient>>>,
    ssh_clients: Mutex<HashMap<String, Arc<ssh::SshClient>>>,
    pub(crate) quic_clients: Mutex<HashMap<String, Arc<quic::QuicCache>>>,
    /// Provider-injected nodes by full tag (`<provider>/<node>`).
    pub(crate) dynamic: Mutex<HashMap<String, singbox_config::Outbound>>,
    pub(crate) providers_state: Mutex<HashMap<String, provider::ProviderState>>,
    pub(crate) providers_updating: Mutex<HashSet<String>>,
    pub(crate) providers_started: std::sync::atomic::AtomicBool,
    pub(crate) provider_load_error: Mutex<Option<String>>,
    pub(crate) udp_sessions: Arc<udp::UdpSessions>,
    pub(crate) wg_clients: tokio::sync::Mutex<HashMap<String, Arc<wireguard::WgEndpoint>>>,
}

pub enum RouteDecision {
    Outbound(String),
    Reject,
    HijackDns,
}

impl Engine {
    pub fn new(options: Options) -> Arc<Self> {
        let urltest = Self::build_urltest_states(&options);
        let engine = Arc::new(Self {
            options,
            selections: Mutex::new(HashMap::new()),
            urltest,
            rr: AtomicUsize::new(0),
            dns_state: dns::DnsState::new(),
            anytls_clients: Mutex::new(HashMap::new()),
            ssh_clients: Mutex::new(HashMap::new()),
            quic_clients: Mutex::new(HashMap::new()),
            dynamic: Mutex::new(HashMap::new()),
            providers_state: Mutex::new(HashMap::new()),
            providers_updating: Mutex::new(HashSet::new()),
            providers_started: std::sync::atomic::AtomicBool::new(false),
            provider_load_error: Mutex::new(None),
            udp_sessions: Arc::new(udp::UdpSessions::new()),
            wg_clients: tokio::sync::Mutex::new(HashMap::new()),
        });
        // Inline providers hold their nodes from construction
        // (provider/local/lcoal.go NewProviderInline UpdateNodes).
        engine.load_inline_providers();
        engine
    }

    pub fn select(&self, group: &str, member: &str) -> Result<(), CoreError> {
        match self.kind_clone(group) {
            Some(OutboundKind::Selector { .. }) => {
                if !self.group_members(group).iter().any(|m| m == member) {
                    return Err(msg(format!("{member} is not a member of {group}")));
                }
                self.selections
                    .lock()
                    .unwrap()
                    .insert(group.to_string(), member.to_string());
                Ok(())
            }
            Some(_) => Err(msg(format!("{group} is not a selector"))),
            None => Err(msg(format!("unknown outbound: {group}"))),
        }
    }

    pub(crate) fn resolve_group(&self, tag: &str, depth: usize) -> Result<String, CoreError> {
        self.resolve_group_network(tag, depth, "tcp")
    }

    pub(crate) fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError> {
        if depth > 16 {
            return Err(msg("outbound group nesting too deep (cycle?)"));
        }
        if self.is_endpoint(tag) {
            return Ok(tag.to_string());
        }
        let kind = self
            .kind_clone(tag)
            .ok_or_else(|| msg(format!("unknown outbound: {tag}")))?;
        match &kind {
            OutboundKind::Selector { default, .. } => {
                // selector.go outboundSelect: explicit selection, then
                // default, then first member (Compatible if empty).
                let members = self.group_members(tag);
                let picked = self
                    .selections
                    .lock()
                    .unwrap()
                    .get(tag)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.clone().filter(|d| members.contains(d)))
                    .unwrap_or_else(|| members[0].clone());
                self.resolve_group_network(&picked, depth + 1, network)
            }
            OutboundKind::UrlTest { .. } => {
                let members = self.group_members(tag);
                let picked = self.urltest_pick_network(tag, &members, network);
                self.resolve_group_network(&picked, depth + 1, network)
            }
            OutboundKind::LoadBalance { .. } => {
                let members = self.group_members(tag);
                let i = self.rr.fetch_add(1, Ordering::Relaxed) % members.len();
                self.resolve_group_network(&members[i], depth + 1, network)
            }
            _ => Ok(tag.to_string()),
        }
    }

    pub(crate) fn route(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        for rule in &self.options.route.rules {
            if !rule_matches(rule, target) {
                continue;
            }
            match &rule.action {
                RuleAction::Reject => return Ok(RouteDecision::Reject),
                // route/route.go: hijack-dns hands the connection to the
                // DNS router.
                RuleAction::HijackDns => return Ok(RouteDecision::HijackDns),
                RuleAction::Route { outbound } => {
                    let leaf = self.resolve_group_network(outbound, 0, &target.network)?;
                    // SBR `pass` extension: continue to next rule.
                    if matches!(self.kind_clone(&leaf), Some(OutboundKind::Pass)) {
                        continue;
                    }
                    return Ok(RouteDecision::Outbound(leaf));
                }
            }
        }
        let final_tag = self
            .options
            .route
            .final_outbound
            .clone()
            .or_else(|| self.options.outbounds.first().map(|o| o.tag.clone()))
            .or_else(|| self.options.endpoints.first().map(|e| e.tag.clone()))
            .ok_or_else(|| msg("no outbound available"))?;
        Ok(RouteDecision::Outbound(self.resolve_group_network(
            &final_tag,
            0,
            &target.network,
        )?))
    }

    /// Outbound kind by tag: static config, provider-injected nodes,
    /// then the implicit Compatible direct fallback.
    pub(crate) fn kind_clone(&self, tag: &str) -> Option<OutboundKind> {
        if let Some(outbound) = self.options.outbounds.iter().find(|o| o.tag == tag) {
            return Some(outbound.kind.clone());
        }
        if let Some(outbound) = self.dynamic.lock().unwrap().get(tag) {
            return Some(outbound.kind.clone());
        }
        if tag == "Compatible" && !self.options.providers.is_empty() {
            return Some(OutboundKind::Direct {
                detour: None,
                domain_resolver: None,
            });
        }
        None
    }

    /// DialerOptions.network restriction for a leaf tag (empty =
    /// unrestricted).
    pub(crate) fn outbound_network(&self, tag: &str) -> Vec<String> {
        if let Some(outbound) = self.options.outbounds.iter().find(|o| o.tag == tag) {
            return outbound.network.clone();
        }
        if let Some(outbound) = self.dynamic.lock().unwrap().get(tag) {
            return outbound.network.clone();
        }
        Vec::new()
    }

    /// Whether a group member supports a network (urltest
    /// Select(network) member filter; adapter Network lists).
    pub(crate) fn member_supports_network(&self, tag: &str, network: &str) -> bool {
        if let Some(wg) = self.endpoint_options(tag) {
            // protocol/wireguard/endpoint.go: tcp/udp/icmp adapter.
            return wg.network.is_empty() || wg.network.iter().any(|n| n == network);
        }
        let restriction = self.outbound_network(tag);
        if !restriction.is_empty() {
            return restriction.iter().any(|n| n == network);
        }
        match self.kind_clone(tag) {
            // protocol/shadowtls/outbound.go and
            // protocol/ssh/outbound.go: TCP only upstream.
            Some(OutboundKind::ShadowTls { .. }) | Some(OutboundKind::Ssh { .. }) => {
                network == "tcp"
            }
            Some(_) => true,
            None => false,
        }
    }

    fn check_network(&self, tag: &str, network: &str) -> Result<(), CoreError> {
        if self.member_supports_network(tag, network) {
            Ok(())
        } else {
            Err(msg(format!(
                "outbound {tag} does not support network {network}"
            )))
        }
    }

    /// Dial `target` through the routed outbound. `via` forces a leaf tag
    /// (used for detour chains).
    pub async fn dial(self: &Arc<Self>, target: &Target) -> Result<BoxStream, CoreError> {
        self.urltest_touch();
        // FakeIP reverse mapping: route/dial by domain (dns/router.go).
        let mut owned;
        let target = if let Ok(ip) = target.host.parse::<IpAddr>() {
            match self.dns_state.fakeip_reverse(ip) {
                Some(domain) => {
                    owned = target.clone();
                    owned.host = domain;
                    &owned
                }
                None => target,
            }
        } else {
            target
        };
        match self.route(target)? {
            RouteDecision::Outbound(leaf) => self.dial_leaf(&leaf, target, 0).await,
            RouteDecision::Reject => Err(msg("rejected by route rule")),
            RouteDecision::HijackDns => Err(msg("hijack-dns handled at inbound")),
        }
    }

    pub(crate) async fn dial_leaf(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
        depth: usize,
    ) -> Result<BoxStream, CoreError> {
        if depth > 16 {
            return Err(msg("detour chain too deep (cycle?)"));
        }
        // Groups resolve to a leaf below; restriction applies to leaves.
        if !matches!(
            self.kind_clone(tag),
            Some(
                OutboundKind::Selector { .. }
                    | OutboundKind::UrlTest { .. }
                    | OutboundKind::LoadBalance { .. }
            )
        ) {
            self.check_network(tag, "tcp")?;
        }
        if self.is_endpoint(tag) {
            self.check_network(tag, "tcp")?;
            return self.dial_endpoint(tag, target).await;
        }
        match self.kind_clone(tag) {
            Some(OutboundKind::Direct {
                detour,
                domain_resolver,
            }) => {
                if let Some(detour) = detour {
                    let leaf = self.resolve_group(&detour, 0)?;
                    return Box::pin(self.dial_leaf(&leaf, target, depth + 1)).await;
                }
                // Domain targets resolve through the DNS layer
                // (protocol/direct/outbound.go + domain_resolver).
                let resolver = domain_resolver.as_ref().or(self
                    .options
                    .route
                    .default_domain_resolver
                    .as_ref());
                let ips = self
                    .resolve_domain(
                        &target.host,
                        resolver.map(|r| r.server.as_str()),
                        resolver.and_then(|r| r.strategy.as_deref()),
                        &target.inbound,
                        true,
                    )
                    .await?;
                let mut last_err = msg("direct: no addresses");
                for ip in ips {
                    match TcpStream::connect((ip, target.port)).await {
                        Ok(stream) => return Ok(Box::pin(stream)),
                        Err(e) => last_err = e.into(),
                    }
                }
                Err(last_err)
            }
            Some(OutboundKind::Block) => Err(msg("blocked by block outbound")),
            Some(OutboundKind::Pass) => Err(msg("pass outbound cannot dial")),
            Some(OutboundKind::Socks {
                server,
                server_port,
                username,
                password,
                detour,
                domain_resolver,
                ..
            }) => {
                let mut stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                socks5_client_handshake(
                    &mut stream,
                    username.as_deref(),
                    password.as_deref(),
                    &target.host,
                    target.port,
                )
                .await?;
                Ok(stream)
            }
            Some(OutboundKind::Shadowsocks {
                server,
                server_port,
                method,
                password,
                detour,
                domain_resolver,
            }) => {
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                protocol::shadowsocks_dial(stream, &method, &password, target).await
            }
            Some(OutboundKind::Vless {
                server,
                server_port,
                uuid,
                flow,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                let stream =
                    protocol::wrap_tls_transport(stream, tls.as_ref(), transport.as_ref(), &server)
                        .await?;
                protocol::vless_dial(stream, &uuid, flow.as_deref(), target).await
            }
            Some(OutboundKind::Vmess {
                server,
                server_port,
                uuid,
                security,
                alter_id,
                global_padding,
                authenticated_length,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                let tls_enabled = tls.as_ref().is_some_and(|t| t.enabled);
                let stream =
                    protocol::wrap_tls_transport(stream, tls.as_ref(), transport.as_ref(), &server)
                        .await?;
                vmess::vmess_dial(
                    stream,
                    &vmess::VmessParams {
                        uuid,
                        security,
                        alter_id,
                        global_padding,
                        authenticated_length,
                        tls_enabled,
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Trojan {
                server,
                server_port,
                password,
                tls,
                transport,
                detour,
                domain_resolver,
            }) => {
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                let stream =
                    protocol::wrap_tls_transport(stream, tls.as_ref(), transport.as_ref(), &server)
                        .await?;
                protocol::trojan_dial(stream, &password, target).await
            }
            Some(OutboundKind::AnyTls {
                server,
                server_port,
                password,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
                client_metadata,
                tls,
                detour,
                domain_resolver,
            }) => {
                let client = {
                    let mut clients = self.anytls_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(anytls::AnyTlsClient::new(anytls::AnyTlsParams {
                                password: password.clone(),
                                client_metadata: client_metadata.clone(),
                                idle_check_interval: idle_session_check_interval
                                    .as_deref()
                                    .and_then(singbox_config::parse_duration)
                                    .unwrap_or_default(),
                                idle_timeout: idle_session_timeout
                                    .as_deref()
                                    .and_then(singbox_config::parse_duration)
                                    .unwrap_or_default(),
                                min_idle_session,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                let tls = tls.clone();
                client
                    .dial(target, move || async move {
                        let stream = engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                target,
                                depth,
                            )
                            .await?;
                        let tls = tls.as_ref().expect("config requires tls");
                        protocol::tls_wrap(stream, tls, &server).await
                    })
                    .await
            }
            Some(OutboundKind::ShadowTls {
                server,
                server_port,
                version,
                password,
                tls,
                detour,
                domain_resolver,
            }) => {
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                let tls = tls.as_ref().expect("config requires tls");
                shadowtls::shadowtls_dial(stream, version, &password, tls, &server).await
            }
            Some(OutboundKind::Hysteria2 {
                server,
                server_port,
                up_mbps,
                down_mbps,
                obfs_password,
                password,
                tls,
                quic: quic_options,
                domain_resolver,
                ..
            }) => {
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                quic::hysteria2_dial(
                    self,
                    &cache,
                    &quic::Hysteria2Params {
                        server: &server,
                        server_port,
                        up_mbps,
                        down_mbps,
                        obfs_password: obfs_password.as_deref(),
                        password: &password,
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Tuic {
                server,
                server_port,
                uuid,
                password,
                congestion_control,
                zero_rtt_handshake,
                heartbeat,
                tls,
                quic: quic_options,
                domain_resolver,
                ..
            }) => {
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                quic::tuic_dial(
                    self,
                    &cache,
                    &quic::TuicParams {
                        server: &server,
                        server_port,
                        uuid: &uuid,
                        password: &password,
                        congestion_control: &congestion_control,
                        udp_relay_mode: "",
                        udp_over_stream: false,
                        zero_rtt_handshake,
                        heartbeat: heartbeat.as_deref(),
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Ssh {
                server,
                server_port,
                user,
                password,
                private_key,
                private_key_path,
                private_key_passphrase,
                host_key,
                host_key_algorithms,
                client_version,
                cipher,
                mac,
                kex_algorithm,
                detour,
                domain_resolver,
            }) => {
                // protocol/ssh/outbound.go: port 0 -> 22.
                let server_port = if server_port == 0 { 22 } else { server_port };
                let client = {
                    let mut clients = self.ssh_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(ssh::SshClient::new(ssh::SshParams {
                                user,
                                password,
                                private_key,
                                private_key_path,
                                private_key_passphrase,
                                host_key,
                                host_key_algorithms,
                                client_version,
                                cipher,
                                mac,
                                kex_algorithm,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                client
                    .dial(target, move || async move {
                        engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                target,
                                depth,
                            )
                            .await
                    })
                    .await
            }
            Some(OutboundKind::Http {
                server,
                server_port,
                username,
                password,
                path,
                headers,
                tls,
                detour,
                domain_resolver,
                ..
            }) => {
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                let stream = match tls.as_ref().filter(|t| t.enabled) {
                    Some(tls) => protocol::tls_wrap(stream, tls, &server).await?,
                    None => stream,
                };
                protocol::http_connect_dial(
                    stream,
                    &protocol::HttpParams {
                        username: &username,
                        password: &password,
                        path: &path,
                        headers: &headers,
                    },
                    target,
                )
                .await
            }
            Some(_) => {
                let leaf = self.resolve_group(tag, 0)?;
                Box::pin(self.dial_leaf(&leaf, target, depth + 1)).await
            }
            None => Err(msg(format!("unknown outbound: {tag}"))),
        }
    }

    pub(crate) fn quic_cache(&self, tag: &str) -> Arc<quic::QuicCache> {
        self.quic_clients
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_insert_with(|| Arc::new(quic::QuicCache::new()))
            .clone()
    }

    /// Connect to a proxy server: via detour leaf, else resolve the server
    /// domain through domain_resolver/default resolver and TCP connect
    /// (common/dialer + ServerOptions semantics).
    pub(crate) async fn connect_server(
        self: &Arc<Self>,
        server: &str,
        server_port: u16,
        detour: Option<&str>,
        domain_resolver: Option<&singbox_config::DomainResolver>,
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
            };
            return Box::pin(self.dial_leaf(&leaf, &server_target, depth + 1)).await;
        }
        let resolver = domain_resolver.or(self.options.route.default_domain_resolver.as_ref());
        let ips = self
            .resolve_domain(
                server,
                resolver.map(|r| r.server.as_str()),
                resolver.and_then(|r| r.strategy.as_deref()),
                &target.inbound,
                true,
            )
            .await?;
        let mut last_err = msg("server did not resolve");
        for ip in ips {
            match TcpStream::connect((ip, server_port)).await {
                Ok(stream) => return Ok(Box::pin(stream)),
                Err(e) => last_err = e.into(),
            }
        }
        Err(last_err)
    }

    /// Open a routed UDP packet connection to `target`
    /// (route/route.go routePacketConnection + outbound
    /// ListenPacket). Reject/hijack-dns route actions error here;
    /// inbounds handle hijack-dns themselves.
    pub async fn listen_packet(
        self: &Arc<Self>,
        target: &Target,
    ) -> Result<udp::PacketConn, CoreError> {
        self.urltest_touch();
        let mut owned;
        let target = if let Ok(ip) = target.host.parse::<IpAddr>() {
            match self.dns_state.fakeip_reverse(ip) {
                Some(domain) => {
                    owned = target.clone();
                    owned.host = domain;
                    owned.network = "udp".into();
                    &owned
                }
                None => target,
            }
        } else {
            target
        };
        let mut udp_target = target.clone();
        udp_target.network = "udp".into();
        match self.route(&udp_target)? {
            RouteDecision::Outbound(leaf) => {
                let dst = udp::UdpAddr::new(udp_target.host.clone(), udp_target.port);
                self.listen_packet_leaf(&leaf, &dst, &udp_target.inbound, 0)
                    .await
            }
            RouteDecision::Reject => Err(msg("rejected by route rule")),
            RouteDecision::HijackDns => Err(msg("hijack-dns handled at inbound")),
        }
    }

    /// Forward one client UDP packet through the NAT/session table
    /// (tun/socks inbounds). Route evaluation happens once per
    /// session, on its first destination.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn udp_forward(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &udp::UdpAddr,
        payload: &[u8],
        timeout: std::time::Duration,
        mapping: udp::NatBehavior,
        filtering: udp::NatBehavior,
        nat_max: u32,
        reply: impl FnOnce() -> udp::ReplySink,
    ) -> Result<(), CoreError> {
        self.urltest_touch();
        // route/splice.go packetTimeout: protocol timeout caps the
        // inbound session timeout.
        let timeout = match udp::protocol_timeout(dst.port) {
            Some(protocol) => timeout.min(protocol),
            None => timeout,
        };
        let engine = self.clone();
        let inbound_owned = inbound.to_string();
        let dst_owned = dst.clone();
        self.udp_sessions
            .forward(
                inbound,
                src,
                dst,
                payload,
                timeout,
                mapping,
                filtering,
                nat_max,
                reply,
                || async move {
                    let target = Target {
                        host: dst_owned.host.clone(),
                        port: dst_owned.port,
                        network: "udp".into(),
                        inbound: inbound_owned,
                    };
                    engine.listen_packet(&target).await
                },
            )
            .await
    }

    pub fn udp_session_count(&self) -> usize {
        self.udp_sessions.count()
    }

    /// Datagram transport to a proxy server: through the detour
    /// outbound's packet connection, else a connected UDP socket
    /// to the resolved server address.
    async fn datagram_transport(
        self: &Arc<Self>,
        server: &str,
        server_port: u16,
        detour: Option<&str>,
        domain_resolver: Option<&singbox_config::DomainResolver>,
        inbound: &str,
        depth: usize,
    ) -> Result<udp::DatagramTransport, CoreError> {
        if let Some(detour) = detour {
            let leaf = self.resolve_group_network(detour, 0, "udp")?;
            let server_addr = udp::UdpAddr::new(server.to_string(), server_port);
            let conn =
                Box::pin(self.listen_packet_leaf(&leaf, &server_addr, inbound, depth + 1)).await?;
            return Ok(udp::DatagramTransport::Packet(Box::new(conn), server_addr));
        }
        let resolver = domain_resolver.or(self.options.route.default_domain_resolver.as_ref());
        let ips = self
            .resolve_domain(
                server,
                resolver.map(|r| r.server.as_str()),
                resolver.and_then(|r| r.strategy.as_deref()),
                inbound,
                false,
            )
            .await?;
        let mut last_err = msg("server did not resolve");
        for ip in ips {
            let local: std::net::SocketAddr = if ip.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            match UdpSocket::bind(local).await {
                Ok(socket) => match socket.connect((ip, server_port)).await {
                    Ok(()) => return Ok(udp::DatagramTransport::Socket(Arc::new(socket))),
                    Err(e) => last_err = e.into(),
                },
                Err(e) => last_err = e.into(),
            }
        }
        Err(last_err)
    }

    pub(crate) async fn listen_packet_leaf(
        self: &Arc<Self>,
        tag: &str,
        dst: &udp::UdpAddr,
        inbound: &str,
        depth: usize,
    ) -> Result<udp::PacketConn, CoreError> {
        if depth > 16 {
            return Err(msg("detour chain too deep (cycle?)"));
        }
        if !matches!(
            self.kind_clone(tag),
            Some(
                OutboundKind::Selector { .. }
                    | OutboundKind::UrlTest { .. }
                    | OutboundKind::LoadBalance { .. }
            )
        ) {
            self.check_network(tag, "udp")?;
        }
        if self.is_endpoint(tag) {
            self.check_network(tag, "udp")?;
            return self.listen_packet_endpoint(tag).await;
        }
        match self.kind_clone(tag) {
            Some(OutboundKind::Direct {
                detour,
                domain_resolver,
            }) => {
                if let Some(detour) = detour {
                    let leaf = self.resolve_group_network(&detour, 0, "udp")?;
                    return Box::pin(self.listen_packet_leaf(&leaf, dst, inbound, depth + 1)).await;
                }
                // protocol/direct/outbound.go ListenPacket: bind an
                // unconnected UDP socket (endpoint-independent
                // replies from any peer reach the NAT filter).
                let resolver = domain_resolver.as_ref().or(self
                    .options
                    .route
                    .default_domain_resolver
                    .as_ref());
                let ips = self
                    .resolve_domain(
                        &dst.host,
                        resolver.map(|r| r.server.as_str()),
                        resolver.and_then(|r| r.strategy.as_deref()),
                        inbound,
                        false,
                    )
                    .await?;
                let v6 = ips.first().is_some_and(|ip| ip.is_ipv6());
                let local: std::net::SocketAddr = if v6 {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                let socket = UdpSocket::bind(local).await?;
                Ok(udp::PacketConn::Direct(Box::new(udp::DirectPacket {
                    socket: Arc::new(socket),
                    engine: self.clone(),
                    inbound: inbound.to_string(),
                    resolver: domain_resolver,
                })))
            }
            Some(OutboundKind::Block) => Err(msg("blocked by block outbound")),
            Some(OutboundKind::Pass) => Err(msg("pass outbound cannot dial")),
            Some(OutboundKind::Socks {
                server,
                server_port,
                username,
                password,
                detour,
                domain_resolver,
                ..
            }) => {
                // sing protocol/socks/client.go DialContext(udp):
                // TCP control + UDP ASSOCIATE for the destination,
                // then datagrams to the reply bind address
                // (unspecified bind falls back to the server).
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                };
                let mut control = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let bind = socks5_client_handshake_cmd(
                    &mut control,
                    username.as_deref(),
                    password.as_deref(),
                    &dst.host,
                    dst.port,
                    0x03,
                )
                .await?;
                let relay = if bind.host == "0.0.0.0" || bind.host == "::" {
                    udp::UdpAddr::new(server.clone(), bind.port)
                } else {
                    bind
                };
                let transport = self
                    .datagram_transport(
                        &relay.host,
                        relay.port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        inbound,
                        depth,
                    )
                    .await?;
                Ok(udp::PacketConn::Socks {
                    transport,
                    _control: tokio::sync::Mutex::new(control),
                })
            }
            Some(OutboundKind::Shadowsocks {
                server,
                server_port,
                method,
                password,
                detour,
                domain_resolver,
            }) => {
                let codec = udp::SsUdpCodec::new(&method, &password)?;
                let transport = self
                    .datagram_transport(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        inbound,
                        depth,
                    )
                    .await?;
                Ok(udp::PacketConn::Shadowsocks { transport, codec })
            }
            Some(OutboundKind::Vless {
                server,
                server_port,
                uuid,
                flow,
                packet_encoding,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                if flow.is_some() {
                    return Err(msg(
                        "vless outbound: flow xtls-rprx-vision UDP unimplemented (vision padding data plane not ported)",
                    ));
                }
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                };
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let mut stream =
                    protocol::wrap_tls_transport(stream, tls.as_ref(), transport.as_ref(), &server)
                        .await?;
                // protocol/vless/outbound.go: absent = xudp.
                match packet_encoding.as_deref() {
                    None | Some("xudp") => {
                        // DialEarlyXUDPPacketConn: request with
                        // CommandMux (no destination), then XUDP
                        // frames carry destinations.
                        let mut header = vec![0u8];
                        header.extend_from_slice(&protocol::parse_uuid_pub(&uuid));
                        header.push(0); // addons length
                        header.push(0x03); // CommandMux
                        stream.write_all(&header).await?;
                        let (read, write) = tokio::io::split(stream);
                        Ok(udp::PacketConn::Xudp(Box::new(udp::XudpPacket {
                            write: tokio::sync::Mutex::new(write),
                            read: tokio::sync::Mutex::new(read),
                            destination: dst.clone(),
                            first: std::sync::atomic::AtomicBool::new(true),
                        })))
                    }
                    Some("packetaddr") => {
                        if !dst.is_ip() {
                            return Err(msg("packetaddr: domain destination is not supported"));
                        }
                        // PacketConn to the packetaddr magic address.
                        protocol::vless_packet_request(
                            &mut stream,
                            &uuid,
                            "sp.packet-addr.v2fly.arpa",
                            0,
                        )
                        .await?;
                        let (read, write) = tokio::io::split(stream);
                        let inner = udp::PacketConn::Vless(Box::new(udp::VlessPacket {
                            write: tokio::sync::Mutex::new(write),
                            read: tokio::sync::Mutex::new(udp::VlessRead {
                                half: read,
                                response_read: false,
                            }),
                            destination: dst.clone(),
                        }));
                        Ok(udp::PacketConn::PacketAddr {
                            inner: Box::new(inner),
                        })
                    }
                    Some("") => {
                        protocol::vless_packet_request(&mut stream, &uuid, &dst.host, dst.port)
                            .await?;
                        let (read, write) = tokio::io::split(stream);
                        Ok(udp::PacketConn::Vless(Box::new(udp::VlessPacket {
                            write: tokio::sync::Mutex::new(write),
                            read: tokio::sync::Mutex::new(udp::VlessRead {
                                half: read,
                                response_read: false,
                            }),
                            destination: dst.clone(),
                        })))
                    }
                    Some(other) => Err(msg(format!("unknown packet encoding: {other}"))),
                }
            }
            Some(OutboundKind::Hysteria2 {
                server,
                server_port,
                up_mbps,
                down_mbps,
                obfs_password,
                password,
                tls,
                quic: quic_options,
                domain_resolver,
                ..
            }) => {
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                let session = quic::hysteria2_listen_packet(
                    self,
                    &cache,
                    &quic::Hysteria2Params {
                        server: &server,
                        server_port,
                        up_mbps,
                        down_mbps,
                        obfs_password: obfs_password.as_deref(),
                        password: &password,
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                    },
                    inbound,
                )
                .await?;
                Ok(udp::PacketConn::Quic(session))
            }
            Some(OutboundKind::Tuic {
                server,
                server_port,
                uuid,
                password,
                congestion_control,
                udp_relay_mode,
                udp_over_stream,
                zero_rtt_handshake,
                heartbeat,
                tls,
                quic: quic_options,
                domain_resolver,
                ..
            }) => {
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                let session = quic::tuic_listen_packet(
                    self,
                    &cache,
                    &quic::TuicParams {
                        server: &server,
                        server_port,
                        uuid: &uuid,
                        password: &password,
                        congestion_control: &congestion_control,
                        udp_relay_mode: &udp_relay_mode,
                        udp_over_stream,
                        zero_rtt_handshake,
                        heartbeat: heartbeat.as_deref(),
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                    },
                    inbound,
                )
                .await?;
                Ok(udp::PacketConn::Quic(session))
            }
            Some(OutboundKind::Vmess {
                server,
                server_port,
                uuid,
                security,
                alter_id,
                global_padding,
                authenticated_length,
                packet_encoding,
                tls,
                transport,
                detour,
                domain_resolver,
            }) => {
                // protocol/vmess/outbound.go ListenPacket.
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                };
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let tls_enabled = tls.as_ref().is_some_and(|t| t.enabled);
                let stream =
                    protocol::wrap_tls_transport(stream, tls.as_ref(), transport.as_ref(), &server)
                        .await?;
                let params = vmess::VmessParams {
                    uuid,
                    security,
                    alter_id,
                    global_padding,
                    authenticated_length,
                    tls_enabled,
                };
                match packet_encoding.as_str() {
                    "" => {
                        let (tx, rx) =
                            vmess::vmess_open(stream, &params, &target, vmess::COMMAND_UDP).await?;
                        Ok(udp::PacketConn::BoundChannel(Box::new(udp::BoundChannel {
                            tx,
                            rx: tokio::sync::Mutex::new(rx),
                            destination: dst.clone(),
                        })))
                    }
                    "packetaddr" => {
                        if !dst.is_ip() {
                            return Err(msg("packetaddr: domain destination is not supported"));
                        }
                        let magic = Target {
                            host: "sp.packet-addr.v2fly.arpa".into(),
                            port: 0,
                            network: "udp".into(),
                            inbound: inbound.to_string(),
                        };
                        let (tx, rx) =
                            vmess::vmess_open(stream, &params, &magic, vmess::COMMAND_UDP).await?;
                        let inner = udp::PacketConn::BoundChannel(Box::new(udp::BoundChannel {
                            tx,
                            rx: tokio::sync::Mutex::new(rx),
                            destination: dst.clone(),
                        }));
                        Ok(udp::PacketConn::PacketAddr {
                            inner: Box::new(inner),
                        })
                    }
                    "xudp" => {
                        let (tx, rx) =
                            vmess::vmess_open(stream, &params, &target, vmess::COMMAND_MUX).await?;
                        Ok(udp::PacketConn::XudpChannel(Box::new(udp::XudpChannel {
                            tx,
                            read: tokio::sync::Mutex::new(udp::XudpChannelRead {
                                rx,
                                buf: Vec::new(),
                            }),
                            destination: dst.clone(),
                            first: std::sync::atomic::AtomicBool::new(true),
                        })))
                    }
                    other => Err(msg(format!("unknown packet encoding: {other}"))),
                }
            }
            Some(OutboundKind::Trojan {
                server,
                server_port,
                password,
                tls,
                transport,
                detour,
                domain_resolver,
            }) => {
                // protocol/trojan/outbound.go ListenPacket +
                // transport/trojan/protocol.go ClientHandshakePacket:
                // key CRLF CommandUDP socksaddr CRLF, prepended to
                // the first packet frame.
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                };
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let stream =
                    protocol::wrap_tls_transport(stream, tls.as_ref(), transport.as_ref(), &server)
                        .await?;
                let mut header = protocol::trojan_key_hex(&password).into_bytes();
                header.extend_from_slice(b"\r\n");
                header.push(0x03); // CommandUDP
                header.extend_from_slice(&protocol::socksaddr(&dst.host, dst.port));
                header.extend_from_slice(b"\r\n");
                let (read, write) = tokio::io::split(stream);
                Ok(udp::PacketConn::Trojan(Box::new(udp::TrojanPacket {
                    write: tokio::sync::Mutex::new(write),
                    read: tokio::sync::Mutex::new(read),
                    pending_header: tokio::sync::Mutex::new(Some(header)),
                })))
            }
            Some(OutboundKind::AnyTls {
                server,
                server_port,
                password,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
                client_metadata,
                tls,
                detour,
                domain_resolver,
            }) => {
                // protocol/anytls/outbound.go ListenPacket: UoT v2
                // over an anytls stream to the magic destination;
                // request isConnect=false + destination, prepended
                // to the first packet.
                let client = {
                    let mut clients = self.anytls_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(anytls::AnyTlsClient::new(anytls::AnyTlsParams {
                                password: password.clone(),
                                client_metadata: client_metadata.clone(),
                                idle_check_interval: idle_session_check_interval
                                    .as_deref()
                                    .and_then(singbox_config::parse_duration)
                                    .unwrap_or_default(),
                                idle_timeout: idle_session_timeout
                                    .as_deref()
                                    .and_then(singbox_config::parse_duration)
                                    .unwrap_or_default(),
                                min_idle_session,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                let tls = tls.clone();
                let magic = Target {
                    host: "sp.v2.udp-over-tcp.arpa".into(),
                    port: 0,
                    network: "tcp".into(),
                    inbound: inbound.to_string(),
                };
                let magic_for_connect = magic.clone();
                let stream = client
                    .dial(&magic, move || async move {
                        let magic = magic_for_connect;
                        let stream = engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &magic,
                                depth,
                            )
                            .await?;
                        let tls = tls.as_ref().expect("config requires tls");
                        protocol::tls_wrap(stream, tls, &server).await
                    })
                    .await?;
                let mut header = vec![0u8]; // isConnect = false
                header.extend_from_slice(&protocol::socksaddr(&dst.host, dst.port));
                let (read, write) = tokio::io::split(stream);
                Ok(udp::PacketConn::Uot(Box::new(udp::UotPacket {
                    write: tokio::sync::Mutex::new(write),
                    read: tokio::sync::Mutex::new(read),
                    pending_header: tokio::sync::Mutex::new(Some(header)),
                })))
            }
            Some(OutboundKind::Ssh { .. }) => {
                Err(msg("ssh outbound: UDP unsupported (TCP only upstream)"))
            }
            Some(OutboundKind::Http { .. }) => Err(msg(
                "http outbound: UDP relay unimplemented (CONNECT-UDP capsule not ported)",
            )),
            Some(OutboundKind::ShadowTls { .. }) => Err(msg(
                "shadowtls outbound: UDP unsupported (TCP only upstream)",
            )),
            Some(_) => {
                let leaf = self.resolve_group_network(tag, 0, "udp")?;
                Box::pin(self.listen_packet_leaf(&leaf, dst, inbound, depth + 1)).await
            }
            None => Err(msg(format!("unknown outbound: {tag}"))),
        }
    }

    /// Start all mixed inbounds; returns bound addresses by tag.
    pub async fn start_inbounds(
        self: &Arc<Self>,
    ) -> Result<HashMap<String, SocketAddr>, CoreError> {
        self.start_providers().await?;
        self.start_endpoints().await?;
        self.urltest_touch();
        let tun_tags: Vec<&str> = self
            .options
            .inbounds
            .iter()
            .filter(|i| matches!(i.kind, InboundKind::Tun(_)))
            .map(|i| i.tag.as_str())
            .collect();
        if !tun_tags.is_empty() {
            return Err(msg(format!(
                "tun inbound(s) {} require a platform packet channel: use start_tun/start_tun_with_platform",
                tun_tags.join(", ")
            )));
        }
        let mut addrs = HashMap::new();
        for inbound in &self.options.inbounds {
            let InboundKind::Mixed {
                listen,
                listen_port,
                users,
                udp_timeout,
            } = &inbound.kind
            else {
                continue;
            };
            let listener = TcpListener::bind((listen.as_str(), *listen_port)).await?;
            addrs.insert(inbound.tag.clone(), listener.local_addr()?);
            let engine = self.clone();
            let tag = inbound.tag.clone();
            let users = users.clone();
            // option/inbound.go UDPTimeoutCompat: default 5m
            // (constant.UDPTimeout).
            let udp_timeout = udp_timeout
                .as_deref()
                .and_then(singbox_config::parse_duration)
                .unwrap_or(udp::UDP_TIMEOUT);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let engine = engine.clone();
                    let tag = tag.clone();
                    let users = users.clone();
                    tokio::spawn(async move {
                        let _ = handle_mixed(engine, stream, &tag, &users, udp_timeout).await;
                    });
                }
            });
        }
        Ok(addrs)
    }
}

fn rule_matches(rule: &Rule, target: &Target) -> bool {
    let mut matched = true;
    if !rule.inbound.is_empty() && !rule.inbound.contains(&target.inbound) {
        matched = false;
    }
    if matched && !rule.network.is_empty() && !rule.network.contains(&target.network) {
        matched = false;
    }
    if matched && !rule.domain.is_empty() && !rule.domain.contains(&target.host) {
        matched = false;
    }
    if matched
        && !rule.domain_suffix.is_empty()
        && !rule
            .domain_suffix
            .iter()
            .any(|s| target.host == *s || target.host.ends_with(&format!(".{s}")))
    {
        matched = false;
    }
    if matched
        && !rule.domain_keyword.is_empty()
        && !rule.domain_keyword.iter().any(|k| {
            target
                .host
                .to_ascii_lowercase()
                .contains(&k.to_ascii_lowercase())
        })
    {
        matched = false;
    }
    if matched && !rule.ip_cidr.is_empty() {
        let ip: Option<IpAddr> = target.host.parse().ok();
        let hit = ip.is_some_and(|ip| {
            rule.ip_cidr.iter().any(|cidr| match parse_cidr(cidr) {
                Some((net, prefix, is_v6)) => {
                    let (addr, bits) = match ip {
                        IpAddr::V4(v4) if !is_v6 => (u32::from(v4) as u128, 32),
                        IpAddr::V6(v6) if is_v6 => (u128::from(v6), 128),
                        _ => return false,
                    };
                    if prefix == 0 {
                        return true;
                    }
                    let shift = bits - prefix;
                    (addr >> shift) == (net >> shift)
                }
                None => false,
            })
        });
        if !hit {
            matched = false;
        }
    }
    if matched && !rule.port.is_empty() && !rule.port.contains(&target.port) {
        matched = false;
    }
    matched ^ rule.invert
}

/// SOCKS5 client handshake (RFC 1928/1929), as used by
/// `protocol/socks/outbound.go`.
async fn socks5_client_handshake(
    stream: &mut BoxStream,
    username: Option<&str>,
    password: Option<&str>,
    host: &str,
    port: u16,
) -> Result<(), CoreError> {
    socks5_client_handshake_cmd(stream, username, password, host, port, 0x01)
        .await
        .map(|_| ())
}

/// SOCKS5 client request with command (0x01 CONNECT, 0x03 UDP
/// ASSOCIATE); returns the reply bind address (sing
/// protocol/socks/client.go, socks5/protocol.go ReadResponse).
async fn socks5_client_handshake_cmd(
    stream: &mut BoxStream,
    username: Option<&str>,
    password: Option<&str>,
    host: &str,
    port: u16,
    command: u8,
) -> Result<udp::UdpAddr, CoreError> {
    if username.is_some() {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 || resp[1] == 0xFF {
        return Err(msg("socks5: no acceptable auth method"));
    }
    if resp[1] == 0x02 {
        let user = username.unwrap_or("");
        let pass = password.unwrap_or("");
        let mut buf = vec![0x01, user.len() as u8];
        buf.extend_from_slice(user.as_bytes());
        buf.push(pass.len() as u8);
        buf.extend_from_slice(pass.as_bytes());
        stream.write_all(&buf).await?;
        stream.read_exact(&mut resp).await?;
        if resp[1] != 0x00 {
            return Err(msg("socks5: auth failed"));
        }
    }
    let mut req = vec![0x05, command, 0x00];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&ip.octets());
    } else {
        req.push(0x03);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0x00 {
        return Err(msg(format!("socks5: connect reply {}", head[1])));
    }
    let bind_host = match head[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Err(msg("socks5: bad address type in reply")),
    };
    let mut bind_port = [0u8; 2];
    stream.read_exact(&mut bind_port).await?;
    Ok(udp::UdpAddr::new(bind_host, u16::from_be_bytes(bind_port)))
}

/// Mixed inbound: first byte 0x05 = SOCKS5, otherwise HTTP
/// (`protocol/mixed/inbound.go`).
async fn handle_mixed(
    engine: Arc<Engine>,
    stream: TcpStream,
    inbound_tag: &str,
    users: &[singbox_config::User],
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let mut first = [0u8; 1];
    stream.peek(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks5(engine, stream, inbound_tag, users, udp_timeout).await
    } else {
        handle_http(engine, stream, inbound_tag, users).await
    }
}

async fn handle_socks5(
    engine: Arc<Engine>,
    mut stream: TcpStream,
    inbound_tag: &str,
    users: &[singbox_config::User],
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(msg("socks5 inbound: bad version"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;
    if users.is_empty() {
        stream.write_all(&[0x05, 0x00]).await?;
    } else {
        if !methods.contains(&0x02) {
            stream.write_all(&[0x05, 0xFF]).await?;
            return Err(msg("socks5 inbound: auth required"));
        }
        stream.write_all(&[0x05, 0x02]).await?;
        let mut auth_head = [0u8; 2];
        stream.read_exact(&mut auth_head).await?;
        let mut user = vec![0u8; auth_head[1] as usize];
        stream.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut pass).await?;
        let ok = users.iter().any(|u| {
            u.username.as_bytes() == user.as_slice() && u.password.as_bytes() == pass.as_slice()
        });
        stream.write_all(&[0x01, if ok { 0 } else { 1 }]).await?;
        if !ok {
            return Err(msg("socks5 inbound: auth failed"));
        }
    }
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[1] != 0x01 && req[1] != 0x03 {
        stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Err(msg("socks5 inbound: only CONNECT/UDP ASSOCIATE supported"));
    }
    let command = req[1];
    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Err(msg("socks5 inbound: bad address type")),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    if command == 0x03 {
        // UDP ASSOCIATE (sing protocol/socks/handshake.go): listen
        // on the TCP connection's local address, port 0, and relay
        // until the control connection closes or the first packet
        // misses the udp timeout.
        return handle_socks5_udp_associate(engine, stream, inbound_tag, udp_timeout).await;
    }
    let target = Target {
        host,
        port: u16::from_be_bytes(port),
        network: "tcp".into(),
        inbound: inbound_tag.to_string(),
    };
    if matches!(engine.route(&target), Ok(RouteDecision::HijackDns)) {
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return handle_hijack_dns(engine, stream, inbound_tag).await;
    }
    match engine.dial(&target).await {
        Ok(mut upstream) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
            Ok(())
        }
        Err(e) => {
            let _ = stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(e)
        }
    }
}

/// SOCKS5 UDP ASSOCIATE relay (sing protocol/socks/handshake.go
/// serverHandleUDP + protocol/socks/packet.go datagram headers).
/// The relay socket is bound on the TCP local address with an
/// ephemeral port; only the first client's source is accepted;
/// the association ends when the TCP control connection closes,
/// or when no first packet arrives within `udp_timeout`.
async fn handle_socks5_udp_associate(
    engine: Arc<Engine>,
    mut stream: TcpStream,
    inbound_tag: &str,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let local = stream.local_addr()?;
    let socket = Arc::new(UdpSocket::bind((local.ip(), 0)).await?);
    let bound = socket.local_addr()?;
    // Reply with the relay bind address (unspecified listen IPs
    // are reported as-is; clients on the same host substitute the
    // TCP peer address, as upstream does).
    let mut reply = vec![0x05, 0x00, 0x00];
    match bound.ip() {
        IpAddr::V4(ip) => {
            reply.push(0x01);
            reply.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            reply.push(0x04);
            reply.extend_from_slice(&ip.octets());
        }
    }
    reply.extend_from_slice(&bound.port().to_be_bytes());
    stream.write_all(&reply).await?;

    let relay = {
        let engine = engine.clone();
        let socket = socket.clone();
        let inbound_tag = inbound_tag.to_string();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            let mut client: Option<std::net::SocketAddr> = None;
            loop {
                let recv = socket.recv_from(&mut buf);
                let (n, src) = if client.is_none() {
                    match tokio::time::timeout(udp_timeout, recv).await {
                        Ok(Ok(pair)) => pair,
                        _ => return,
                    }
                } else {
                    match recv.await {
                        Ok(pair) => pair,
                        Err(_) => return,
                    }
                };
                match client {
                    None => client = Some(src),
                    Some(expected) if expected != src => continue,
                    _ => {}
                }
                let Ok((dst, payload)) = udp::socks_udp_decode(&buf[..n]) else {
                    continue;
                };
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound_tag.clone(),
                };
                // hijack-dns over UDP: answer from the DNS layer.
                if matches!(engine.route(&target), Ok(RouteDecision::HijackDns)) {
                    if let Ok(query) = crate::dns::Message::decode(&payload) {
                        if let Ok(response) = engine.dns_exchange(&query, &inbound_tag).await {
                            let packet = udp::socks_udp_encode(&dst, &response.encode());
                            let _ = socket.send_to(&packet, src).await;
                        }
                    }
                    continue;
                }
                let sink_socket = socket.clone();
                let result = engine
                    .udp_forward(
                        &inbound_tag,
                        (src.ip(), src.port()),
                        &dst,
                        &payload,
                        udp_timeout,
                        udp::NatBehavior::EndpointIndependent,
                        udp::NatBehavior::EndpointIndependent,
                        0,
                        move || udp::ReplySink::Socks {
                            socket: sink_socket,
                            client: src,
                        },
                    )
                    .await;
                if result.is_err() {
                    // Rejected/failed session: end the association
                    // so the client sees the failure instead of
                    // hanging (route reject semantics).
                    return;
                }
            }
        })
    };
    // Hold until the control connection closes.
    let mut sink = [0u8; 64];
    loop {
        match stream.read(&mut sink).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    relay.abort();
    Ok(())
}

async fn handle_http(
    engine: Arc<Engine>,
    mut stream: TcpStream,
    inbound_tag: &str,
    users: &[singbox_config::User],
) -> Result<(), CoreError> {
    // Read request head (until CRLFCRLF), bounded.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("http inbound: empty request"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(msg("http inbound: head too large"));
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines
        .next()
        .ok_or_else(|| msg("http inbound: no request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    if !users.is_empty() {
        let ok = lines.any(|line| {
            let Some((name, value)) = line.split_once(':') else {
                return false;
            };
            if !name.trim().eq_ignore_ascii_case("proxy-authorization") {
                return false;
            }
            let Some(b64) = value.trim().strip_prefix("Basic ") else {
                return false;
            };
            let decoded = base64_decode(b64.trim());
            users
                .iter()
                .any(|u| decoded == format!("{}:{}", u.username, u.password).as_bytes())
        });
        if !ok {
            stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Err(msg("http inbound: auth required"));
        }
    }
    let (host, port, leftover) = if method.eq_ignore_ascii_case("CONNECT") {
        let (h, p) = split_host_port(uri, 443);
        (h, p, Vec::new())
    } else {
        // absolute-form: http://host[:port]/path -> origin-form rewrite
        let rest = uri
            .strip_prefix("http://")
            .ok_or_else(|| msg("http inbound: expected absolute-form or CONNECT"))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (h, p) = split_host_port(authority, 80);
        let mut rewritten = format!("{method} {path} HTTP/1.1\r\n");
        for line in head.lines().skip(1) {
            if line.to_ascii_lowercase().starts_with("proxy-") {
                continue;
            }
            rewritten.push_str(line);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("\r\n");
        (h, p, rewritten.into_bytes())
    };
    let target = Target {
        host,
        port,
        network: "tcp".into(),
        inbound: inbound_tag.to_string(),
    };
    if matches!(engine.route(&target), Ok(RouteDecision::HijackDns)) {
        if method.eq_ignore_ascii_case("CONNECT") {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
        }
        return handle_hijack_dns(engine, stream, inbound_tag).await;
    }
    let mut upstream = engine.dial(&target).await?;
    if method.eq_ignore_ascii_case("CONNECT") {
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
    } else {
        upstream.write_all(&leftover).await?;
    }
    if buf.len() > head_end {
        upstream.write_all(&buf[head_end..]).await?;
    }
    tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

pub(crate) fn split_host_port(s: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match s.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => {
            (host.to_string(), port.parse().unwrap_or(default_port))
        }
        _ => (s.to_string(), default_port),
    }
}

fn base64_decode(s: &str) -> Vec<u8> {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let Some(v) = TABLE.iter().position(|&t| t == c) else {
            return Vec::new();
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// hijack-dns over TCP: length-framed DNS queries into the DNS router
/// (route/route.go HijackDNS).
pub(crate) async fn handle_hijack_dns<S>(
    engine: Arc<Engine>,
    mut stream: S,
    inbound_tag: &str,
) -> Result<(), CoreError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let mut len = [0u8; 2];
        if stream.read_exact(&mut len).await.is_err() {
            return Ok(());
        }
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut buf).await?;
        let query = dns::Message::decode(&buf)?;
        let resp = engine.dns_exchange(&query, inbound_tag).await?;
        let payload = resp.encode();
        stream
            .write_all(&(payload.len() as u16).to_be_bytes())
            .await?;
        stream.write_all(&payload).await?;
    }
}
