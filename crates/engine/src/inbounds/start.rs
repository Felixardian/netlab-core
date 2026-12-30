use crate::Engine;
use adapter::DialContext;
use common::{msg, CoreError};
use option::{Inbound, InboundKind};
use proto::inbound::{cloudflared, quic_server, server};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

fn network_has(network: &[String], want: &str) -> bool {
    network.is_empty() || network.iter().any(|n| n == want)
}

impl Engine {
    /// Construction-time inbound validation (official
    /// protocol/*/inbound.go New constructors, run by box.New
    /// and therefore by `check` / config.check): every pure
    /// config problem that start_inbound would reject, listed
    /// all at once (D-02). Socket binding, certificate file
    /// loading and provider issuance stay start-time.
    pub(crate) fn inbound_construction_problems(&self) -> Vec<String> {
        fn tls_enabled(tls: &Option<option::InboundTlsOptions>) -> bool {
            tls.as_ref().is_some_and(|tls| tls.enabled)
        }
        fn xhttp_h3_problems(
            tag: &str,
            tls: &Option<option::InboundTlsOptions>,
            transport: &Option<option::Transport>,
            problems: &mut Vec<String>,
        ) {
            // transport/v2rayxhttp server.go isH3 arm of
            // start_inbound: download_settings is client-only
            // and quic_congestion must be a known value.
            if let Some(option::Transport::XHttp(xhttp)) = transport {
                if tls.as_ref().is_some_and(|t| t.enabled && t.alpn == ["h3"]) {
                    if xhttp.download_settings.is_some() {
                        problems.push(format!(
                            "inbound[{tag}]: xhttp: download_settings is a client-only option"
                        ));
                    }
                    if !matches!(
                        xhttp.quic_congestion.as_str(),
                        "" | "bbr" | "reno" | "force-brutal"
                    ) {
                        problems.push(format!(
                            "inbound[{tag}]: xhttp: unknown quic_congestion: {}",
                            xhttp.quic_congestion
                        ));
                    }
                }
            }
        }
        let mut problems = Vec::new();
        let mut redirect_registered = false;
        for inbound in &self.options.inbounds {
            let tag = &inbound.tag;
            match &inbound.kind {
                InboundKind::Tun(tun) => {
                    // protocol/tun.NewInbound checks these at construction.
                    // Keep the portable decoder independent of the build target.
                    let linux = cfg!(any(target_os = "linux", target_os = "android"));
                    for (enabled, field) in [
                        (tun.netns.is_some() && !linux, "netns"),
                        (tun.auto_redirect && !linux, "auto_redirect"),
                        (
                            tun.multi_queue
                                && (!linux
                                    || self
                                        .platform_host
                                        .load(std::sync::atomic::Ordering::Relaxed)),
                            "multi_queue",
                        ),
                    ] {
                        if enabled {
                            problems.push(format!(
                                "inbound[{tag}]: `{field}` is only supported on Linux"
                            ));
                        }
                    }
                    if let Some(error) = tun.redirect_conflict(cfg!(target_os = "android")) {
                        problems.push(format!("inbound[{tag}]: {error}"));
                    }
                    if linux && tun.host_redirect_mark().is_some() {
                        if redirect_registered {
                            problems.push("only one auto-redirect can be configured".into());
                        }
                        redirect_registered = true;
                        if self.options.route.default_mark != 0 {
                            problems
                                .push("route.default_mark conflicts with tun.auto_redirect".into());
                        }
                    }
                    for (field, names) in [
                        ("route_address_set", &tun.route_address_set),
                        ("route_exclude_address_set", &tun.route_exclude_address_set),
                    ] {
                        for name in names {
                            if !self
                                .options
                                .route
                                .rule_sets
                                .iter()
                                .any(|set| set.tags.contains(name))
                            {
                                problems.push(format!(
                                    "inbound[{tag}]: parse {field}: rule-set not found: {name}"
                                ));
                            }
                        }
                    }
                }
                InboundKind::Unimplemented { type_name, reason } => {
                    problems.push(format!(
                        "unimplemented inbound {tag} ({type_name}): {reason}"
                    ));
                }
                // snellv6.NewService checks the effective PSK in bytes.
                // Keep the JSON field-presence checks independent of construction.
                InboundKind::Snell {
                    version: 6,
                    psk,
                    users,
                    multi_user_authentication,
                    ..
                } => {
                    let mut check = |value: &str, index: Option<usize>| {
                        if !(12..=255).contains(&value.len()) {
                            let field = index
                                .map_or_else(|| "psk".to_owned(), |i| format!("users[{i}].psk"));
                            problems.push(format!("inbound[{tag}]: snell: {field} length must be between 12 and 255 bytes"));
                        }
                    };
                    if multi_user_authentication == "psk" {
                        for (i, user) in users.iter().enumerate() {
                            check(&user.psk, Some(i));
                        }
                    } else {
                        check(psk, None);
                    }
                }
                InboundKind::Cloudflared(options) => {
                    if let Err(error) = cloudflared::validate(options) {
                        problems.push(format!("inbound[{tag}]: {error}"));
                    }
                }
                InboundKind::Tailcat(options) => {
                    if let Err(error) = endpoint::tailcat::validate_inbound(options) {
                        problems.push(format!("inbound[{tag}]: {error}"));
                    }
                }
                InboundKind::Hysteria { tls, .. } if !tls_enabled(tls) => {
                    problems.push(format!(
                        "inbound[{tag}]: hysteria inbound: tls.enabled is required"
                    ));
                }
                InboundKind::Hysteria2 {
                    tls, masquerade, ..
                } => {
                    if !tls_enabled(tls) {
                        problems.push(format!(
                            "inbound[{tag}]: hysteria2 inbound: tls.enabled is required"
                        ));
                    }
                    if let Some(masquerade) = masquerade.as_ref().filter(|m| m.kind == "proxy") {
                        if let Err(error) =
                            proto::inbound::masquerade_proxy::validate_url(&masquerade.url)
                        {
                            problems.push(format!("inbound[{tag}]: {error}"));
                        }
                    }
                }
                InboundKind::Tuic { tls, .. } if !tls_enabled(tls) => {
                    problems.push(format!(
                        "inbound[{tag}]: tuic inbound: tls.enabled is required"
                    ));
                }
                // Naive serves h3 (UDP) and h2-over-TLS (TCP);
                // both require TLS (accept_tls_alpn).
                InboundKind::Naive { tls, .. } if !tls_enabled(tls) => {
                    problems.push(format!(
                        "inbound[{tag}]: naive inbound: tls.enabled is required"
                    ));
                }
                InboundKind::Http { versions, tls, .. }
                    if versions.contains(&3) && !tls_enabled(tls) =>
                {
                    problems.push(format!(
                        "inbound[{tag}]: http inbound version 3: tls.enabled is required"
                    ));
                }
                InboundKind::Trojan { tls, transport, .. } => {
                    if !tls_enabled(tls) {
                        problems.push(format!(
                            "inbound[{tag}]: trojan inbound: tls.enabled is required"
                        ));
                    }
                    xhttp_h3_problems(tag, tls, transport, &mut problems);
                }
                InboundKind::AnyTls { tls, .. } if !tls_enabled(tls) => {
                    problems.push(format!(
                        "inbound[{tag}]: anytls inbound: tls.enabled is required"
                    ));
                }
                InboundKind::Vless {
                    decryption,
                    tls,
                    transport,
                    ..
                } => {
                    if let Err(error) = self.vless_decryption_server(tag, decryption) {
                        problems.push(format!("inbound[{tag}]: {error}"));
                    }
                    if matches!(transport, Some(option::Transport::Quic)) && !tls_enabled(tls) {
                        problems.push(format!(
                            "inbound[{tag}]: quic transport inbound: tls.enabled is required"
                        ));
                    }
                    xhttp_h3_problems(tag, tls, transport, &mut problems);
                }
                InboundKind::Vmess { tls, transport, .. } => {
                    if matches!(transport, Some(option::Transport::Quic)) && !tls_enabled(tls) {
                        problems.push(format!(
                            "inbound[{tag}]: quic transport inbound: tls.enabled is required"
                        ));
                    }
                    xhttp_h3_problems(tag, tls, transport, &mut problems);
                }
                _ => {}
            }
        }
        problems
    }

    /// Start every non-tun inbound; returns bound addresses by
    /// tag. Unimplemented inbound types error listing all of
    /// them at once (never silently skipped).
    pub async fn start_all_inbounds(
        self: &Arc<Self>,
    ) -> Result<HashMap<String, SocketAddr>, CoreError> {
        self.scoped(Box::pin(self.start_all_inbounds_entry())).await
    }

    async fn start_all_inbounds_entry(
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
        let mut addrs = HashMap::new();
        for inbound in &self.options.inbounds {
            if matches!(inbound.kind, InboundKind::Tun(_)) {
                continue;
            }
            // Name the failing inbound: a bare OS error
            // ("Operation not permitted") gave no clue which
            // of mixed/tproxy/... killed startup. tproxy
            // needs IP_TRANSPARENT (CAP_NET_ADMIN/root); an
            // unprivileged Android app process cannot bind it,
            // so say so instead of looking like a kernel hang.
            let addr = self.start_inbound(inbound).await.map_err(|error| {
                let listen = inbound
                    .listen()
                    .map(|listen| {
                        let (host, port) = listen.tcp_bind();
                        format!(" listen {host}:{port}")
                    })
                    .unwrap_or_default();
                let hint = if matches!(inbound.kind, InboundKind::TProxy { .. })
                    && error.to_string().contains("os error 1")
                {
                    "; tproxy requires CAP_NET_ADMIN/root (IP_TRANSPARENT), which an unprivileged app process does not have — remove the tproxy inbound or run privileged"
                } else {
                    ""
                };
                msg(format!(
                    "start inbound[{}] ({}){listen}: {error}{hint}",
                    inbound.tag,
                    inbound.kind.type_name()
                ))
            })?;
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
        // cloudflared has no listen socket: it dials out to
        // the Cloudflare edge (protocol/cloudflared). Token
        // validation fails startup explicitly; the tunnel
        // itself reconnects in the background.
        // tailcat has no listen socket either: it connects
        // to its DERP region and admits meowing clients
        // (protocol/tailscale/tailcat_inbound.go Start:
        // DERP map resolution is synchronous, so a bad
        // region fails startup).
        if let InboundKind::Tailcat(options) = &inbound.kind {
            let fetcher = if options.derp.derp_servers.is_empty() {
                self.tailcat_map_fetcher(&options.derp.http_client)?
            } else {
                None
            };
            let server = endpoint::tailcat::start_server(
                self.clone() as Arc<dyn DialContext>,
                inbound.tag.clone(),
                options,
                fetcher,
            )
            .await?;
            self.proto_cache
                .tailcat_servers
                .lock()
                .unwrap()
                .insert(inbound.tag.clone(), server);
            return Ok(None);
        }
        if let InboundKind::Cloudflared(options) = &inbound.kind {
            cloudflared::validate(options)?;
            runtime::spawn_scoped(cloudflared::serve(
                self.clone() as Arc<dyn DialContext>,
                inbound.tag.clone(),
                (**options).clone(),
            ));
            return Ok(None);
        }
        let listen = inbound
            .listen()
            .ok_or_else(|| msg(format!("inbound {} has no listen options", inbound.tag)))?;
        let udp_timeout = listen.udp_timeout_duration();
        // Validate (and cache) the VLESS decryption server
        // instance up front so a bad string fails at start.
        if let InboundKind::Vless { decryption, .. } = &inbound.kind {
            self.vless_decryption_server(&inbound.tag, decryption)?;
        }
        let started: Result<Option<SocketAddr>, CoreError> = match &inbound.kind {
            InboundKind::Hysteria {
                obfs,
                users,
                send_bps,
                receive_bps,
                tls,
                quic,
                ..
            } => {
                let tls = tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| msg("hysteria inbound: tls.enabled is required"))?;
                let bind: SocketAddr = listen.udp_socket_addr();
                let endpoint = net::with_dialer_options(
                    listen.dialer.clone(),
                    quic_server::quic_endpoint(
                        bind,
                        tls,
                        &["hysteria"],
                        quic,
                        false,
                        None,
                        (!obfs.is_empty()).then_some(obfs.as_str()),
                        "",
                        None,
                    ),
                )
                .await?;
                let addr = endpoint.local_addr().ok();
                runtime::spawn_scoped(quic_server::serve_hysteria1(
                    self.clone() as Arc<dyn DialContext>,
                    endpoint,
                    inbound.tag.clone(),
                    quic_server::Hy1ServerParams {
                        users: users.clone(),
                        send_bps: *send_bps,
                        receive_bps: *receive_bps,
                        udp_timeout,
                    },
                ));
                Ok(addr)
            }
            InboundKind::Hysteria2 {
                up_mbps,
                down_mbps,
                ignore_client_bandwidth,
                brutal_debug,
                obfs_type,
                obfs_min_packet_size,
                obfs_max_packet_size,
                obfs_password,
                users,
                tls,
                quic,
                masquerade,
                bbr_profile,
                realm,
                ..
            } => {
                let tls = tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| msg("hysteria2 inbound: tls.enabled is required"))?;
                let bind: SocketAddr = listen.udp_socket_addr();
                let obfs = (matches!(obfs_type.as_str(), "salamander" | "gecko")
                    && !obfs_password.is_empty())
                .then_some(obfs_password.as_str());
                let gecko = (obfs_type == "gecko").then_some((
                    if *obfs_min_packet_size > 0 {
                        *obfs_min_packet_size as usize
                    } else {
                        512
                    },
                    if *obfs_max_packet_size > 0 {
                        *obfs_max_packet_size as usize
                    } else {
                        1200
                    },
                ));
                // Masquerade proxy form (protocol/hysteria2/
                // inbound.go): the URL is parsed at construction
                // (parse error aborts start); unsupported schemes
                // only fail per request with 502.
                if let Some(masquerade) = masquerade.as_ref().filter(|m| m.kind == "proxy") {
                    proto::inbound::masquerade_proxy::validate_url(&masquerade.url)?;
                }
                let congestion = if bbr_profile.is_empty() {
                    String::new()
                } else {
                    format!("bbr-profile:{bbr_profile}")
                };
                let (endpoint, server_config) = match realm {
                    // Realm (sing-quic hysteria2/service.go
                    // startWithRealm): raw socket -> demux ->
                    // obfs -> QUIC; registration loop beside it.
                    // No inbound shutdown hook exists, so the
                    // loop deregisters only on process exit
                    // (deviation; session expires by TTL).
                    Some(realm) => {
                        let socket = Arc::new(
                            net::with_dialer_options(listen.dialer.clone(), net::bind_udp(bind))
                                .await?,
                        );
                        let demux = transport::realm::RealmDemux::new(64);
                        let demuxed: Arc<dyn quinn::AsyncUdpSocket> =
                            Arc::new(transport::realm::RealmSocket {
                                inner: Arc::new(quic::quic::UdpSocketWrapper::new(socket.clone())),
                                demux: demux.clone(),
                            });
                        let socket_stack: Arc<dyn quinn::AsyncUdpSocket> = match obfs {
                            Some(password) => Arc::new(quic::quic::SalamanderSocket::new(
                                demuxed,
                                password.as_bytes().to_vec(),
                                gecko,
                            )),
                            None => demuxed,
                        };
                        let server_config = quic_server::quic_server_config(
                            tls,
                            &["h3"],
                            quic,
                            &congestion,
                            false,
                        )?;
                        let endpoint = quic_server::quic_endpoint_with_socket(
                            socket_stack,
                            server_config.clone(),
                        )?;
                        proto::realm::start_realm_server(
                            self.clone() as Arc<dyn DialContext>,
                            (**realm).clone(),
                            socket,
                            demux,
                            inbound.tag.clone(),
                        )?;
                        (endpoint, server_config)
                    }
                    None => {
                        net::with_dialer_options(
                            listen.dialer.clone(),
                            quic_server::quic_endpoint_and_config(
                                bind,
                                tls,
                                &["h3"],
                                quic,
                                false,
                                obfs,
                                None,
                                &congestion,
                                gecko,
                            ),
                        )
                        .await?
                    }
                };
                let addr = endpoint.local_addr().ok();
                runtime::spawn_scoped(quic_server::serve_hysteria2(
                    self.clone() as Arc<dyn DialContext>,
                    endpoint,
                    inbound.tag.clone(),
                    quic_server::Hy2ServerParams {
                        users: users.clone(),
                        masquerade: masquerade.clone(),
                        x_forwarded_for: self.options.experimental.x_forwarded_for.clone(),
                        udp_timeout,
                        up_mbps: *up_mbps,
                        down_mbps: *down_mbps,
                        ignore_client_bandwidth: *ignore_client_bandwidth,
                        brutal_debug: *brutal_debug,
                        bbr_profile: bbr_profile.clone(),
                        quic: quic.clone(),
                        server_config,
                    },
                ));
                Ok(addr)
            }
            InboundKind::Tuic {
                listen,
                users,
                congestion_control,
                auth_timeout,
                zero_rtt_handshake,
                heartbeat,
                tls,
                quic,
            } => {
                let tls = tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| msg("tuic inbound: tls.enabled is required"))?;
                let bind: SocketAddr = listen.udp_socket_addr();
                let endpoint = net::with_dialer_options(
                    listen.dialer.clone(),
                    quic_server::quic_endpoint(
                        bind,
                        tls,
                        &["h3"],
                        quic,
                        *zero_rtt_handshake,
                        None,
                        None,
                        congestion_control,
                        None,
                    ),
                )
                .await?;
                let addr = endpoint.local_addr().ok();
                runtime::spawn_scoped(quic_server::serve_tuic(
                    self.clone() as Arc<dyn DialContext>,
                    endpoint,
                    inbound.tag.clone(),
                    quic_server::TuicServerParams {
                        users: users.clone(),
                        udp_timeout,
                        // sing-quic tuic/service.go defaults:
                        // AuthTimeout 3s, Heartbeat 10s (0 = default).
                        auth_timeout: auth_timeout
                            .as_deref()
                            .and_then(option::parse_duration)
                            .filter(|d| !d.is_zero())
                            .unwrap_or(std::time::Duration::from_secs(3)),
                        heartbeat: heartbeat
                            .as_deref()
                            .and_then(option::parse_duration)
                            .filter(|d| !d.is_zero())
                            .unwrap_or(std::time::Duration::from_secs(10)),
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
                    let bind: SocketAddr = listen.udp_socket_addr();
                    let endpoint = net::with_dialer_options(
                        listen.dialer.clone(),
                        quic_server::quic_endpoint(
                            bind,
                            tls,
                            &["h3"],
                            &option::QuicOptions::default(),
                            true,
                            None,
                            None,
                            quic_congestion_control,
                            None,
                        ),
                    )
                    .await?;
                    addr = endpoint.local_addr().ok();
                    runtime::spawn_scoped(quic_server::serve_naive_h3(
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
                quic,
                h3_congestion_control,
                ..
            } if versions.contains(&3) => {
                let tls = tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| msg("http inbound version 3: tls.enabled is required"))?;
                let bind: SocketAddr = listen.udp_socket_addr();
                let endpoint = net::with_dialer_options(
                    listen.dialer.clone(),
                    quic_server::quic_endpoint(
                        bind,
                        tls,
                        &["h3"],
                        quic,
                        true,
                        None,
                        None,
                        h3_congestion_control,
                        None,
                    ),
                )
                .await?;
                let mut addr = endpoint.local_addr().ok();
                runtime::spawn_scoped(quic_server::serve_http_h3(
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
                destinations,
                ..
            } => {
                let mut addr = None;
                if network_has(network, "udp") {
                    let socket = Arc::new(
                        net::bind_udp_listener(listen.udp_socket_addr(), &listen.dialer).await?,
                    );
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
                        runtime::spawn_scoped(server::serve_shadowsocks_udp_dynamic(
                            self.clone() as Arc<dyn DialContext>,
                            socket,
                            inbound.tag.clone(),
                            method.clone(),
                            users_fn,
                            self.ssm_tracker(&inbound.tag),
                            udp_timeout,
                        ));
                    } else if !destinations.is_empty() {
                        runtime::spawn_scoped(server::serve_shadowsocks_udp_destinations(
                            self.clone() as Arc<dyn DialContext>,
                            socket,
                            inbound.tag.clone(),
                            method.clone(),
                            destinations.clone(),
                            udp_timeout,
                        ));
                    } else {
                        runtime::spawn_scoped(server::serve_shadowsocks_udp(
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
            InboundKind::TProxy { network, .. } => {
                let mut addr = None;
                if network_has(network, "udp") {
                    addr = Some(self.start_tproxy_udp(inbound).await?);
                }
                if network_has(network, "tcp") {
                    addr = Some(self.start_tcp_inbound(inbound).await?);
                }
                Ok(addr)
            }
            InboundKind::Vless {
                tls,
                transport: Some(option::Transport::XHttp(xhttp_options)),
                ..
            }
            | InboundKind::Vmess {
                tls,
                transport: Some(option::Transport::XHttp(xhttp_options)),
                ..
            }
            | InboundKind::Trojan {
                tls,
                transport: Some(option::Transport::XHttp(xhttp_options)),
                ..
            } if tls.as_ref().is_some_and(|t| t.enabled && t.alpn == ["h3"]) => {
                // transport/v2rayxhttp server.go isH3: inbound
                // TLS ALPN exactly ["h3"] serves HTTP/3 over
                // UDP only (ServePacket -> h3.go serveH3), no
                // TCP listener. Congestion from the xhttp
                // options (applyH3CongestionControl).
                let tls = tls.as_ref().unwrap();
                if xhttp_options.download_settings.is_some() {
                    return Err(msg("xhttp: download_settings is a client-only option"));
                }
                let bind: SocketAddr = listen.udp_socket_addr();
                let congestion = match xhttp_options.quic_congestion.as_str() {
                    "" | "bbr" => "bbr".to_string(),
                    "reno" => "new_reno".to_string(),
                    "force-brutal" => format!("brutal:{}", xhttp_options.quic_up),
                    other => {
                        return Err(msg(format!("xhttp: unknown quic_congestion: {other}")));
                    }
                };
                // h3.go serveH3 QUIC config: idle 300s
                // (ConnIdleTimeout). Keep-alive stays at the
                // shared QUIC server default (deviation).
                let quic = option::QuicOptions {
                    idle_timeout: Some("300s".to_string()),
                    ..Default::default()
                };
                let endpoint = net::with_dialer_options(
                    listen.dialer.clone(),
                    quic_server::quic_endpoint(
                        bind,
                        tls,
                        &["h3"],
                        &quic,
                        false,
                        None,
                        None,
                        &congestion,
                        None,
                    ),
                )
                .await?;
                let addr = endpoint.local_addr().ok();
                let local = addr.unwrap_or(bind);
                let mut synthetic = inbound.clone();
                match &mut synthetic.kind {
                    InboundKind::Vless {
                        listen,
                        tls,
                        transport,
                        ..
                    }
                    | InboundKind::Vmess {
                        listen,
                        tls,
                        transport,
                        ..
                    }
                    | InboundKind::Trojan {
                        listen,
                        tls,
                        transport,
                        ..
                    } => {
                        listen.proxy_protocol = false;
                        *tls = None;
                        *transport = None;
                    }
                    _ => unreachable!(),
                }
                let engine = self.clone();
                let scope = synthetic.tag.clone();
                let handler: quic_server::QuicStreamHandler = Arc::new(move |stream, source| {
                    let engine = engine.clone();
                    let synthetic = synthetic.clone();
                    let log_tag = engine.inbound_log_tag(&synthetic.tag);
                    Box::pin(async move {
                        if let Err(e) = engine
                            .dispatch_conn(synthetic, stream, source, local, Vec::new())
                            .await
                        {
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &log_tag,
                                format!("xhttp h3 inbound dispatch error: {e}"),
                            );
                        }
                    })
                });
                runtime::spawn_scoped(quic_server::serve_xhttp_h3(
                    endpoint,
                    (**xhttp_options).clone(),
                    handler,
                    scope,
                ));
                Ok(addr)
            }
            InboundKind::Vless {
                tls,
                transport: Some(option::Transport::Quic),
                ..
            }
            | InboundKind::Vmess {
                tls,
                transport: Some(option::Transport::Quic),
                ..
            }
            | InboundKind::Trojan {
                tls,
                transport: Some(option::Transport::Quic),
                ..
            } => {
                // transport/v2rayquic server: UDP listener, TLS
                // (ALPN h3) is the QUIC crypto layer, each bi
                // stream is a proxy connection. Re-enter
                // dispatch_conn with tls/transport cleared so
                // detour injection and protocol handling reuse
                // the TCP path.
                let tls = tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| msg("quic transport inbound: tls.enabled is required"))?;
                let bind: SocketAddr = listen.udp_socket_addr();
                let endpoint = net::with_dialer_options(
                    listen.dialer.clone(),
                    quic_server::quic_endpoint(
                        bind,
                        tls,
                        &["h3"],
                        &option::QuicOptions::default(),
                        false,
                        None,
                        None,
                        "",
                        None,
                    ),
                )
                .await?;
                let addr = endpoint.local_addr().ok();
                let local = addr.unwrap_or(bind);
                let mut synthetic = inbound.clone();
                match &mut synthetic.kind {
                    InboundKind::Vless {
                        listen,
                        tls,
                        transport,
                        ..
                    }
                    | InboundKind::Vmess {
                        listen,
                        tls,
                        transport,
                        ..
                    }
                    | InboundKind::Trojan {
                        listen,
                        tls,
                        transport,
                        ..
                    } => {
                        listen.proxy_protocol = false;
                        *tls = None;
                        *transport = None;
                    }
                    _ => unreachable!(),
                }
                let engine = self.clone();
                let handler: quic_server::QuicStreamHandler = Arc::new(move |stream, source| {
                    let engine = engine.clone();
                    let synthetic = synthetic.clone();
                    let log_tag = engine.inbound_log_tag(&synthetic.tag);
                    Box::pin(async move {
                        if let Err(e) = engine
                            .dispatch_conn(synthetic, stream, source, local, Vec::new())
                            .await
                        {
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &log_tag,
                                format!("quic transport inbound dispatch error: {e}"),
                            );
                        }
                    })
                });
                runtime::spawn_scoped(quic_server::serve_v2ray_quic(endpoint, handler));
                Ok(addr)
            }
            _ => Ok(Some(self.start_tcp_inbound(inbound).await?)),
        };
        let started = started?;
        // common/listener Start: set_system_proxy after the
        // listener is bound (actual port known), restore on
        // stop/drop. Failure fails the inbound start
        // explicitly (non-Linux / no GNOME), never silent.
        let system_proxy = match &inbound.kind {
            InboundKind::Mixed {
                set_system_proxy: true,
                ..
            } => Some(true),
            InboundKind::Http {
                set_system_proxy: true,
                ..
            } => Some(false),
            _ => None,
        };
        if let (Some(socks), Some(addr)) = (system_proxy, started) {
            let guard = platform::system_proxy::apply(addr, socks)?;
            self.platform.system_proxies.lock().unwrap().push(guard);
        }
        Ok(started)
    }

    /// Restore every applied `set_system_proxy` (reverse
    /// order, so stacked inbounds unwind to the original
    /// settings). Called on shutdown; Engine drop is the
    /// safety net.
    pub fn stop_system_proxies(&self) {
        let guards: Vec<_> = self
            .platform
            .system_proxies
            .lock()
            .unwrap()
            .drain(..)
            .collect();
        for guard in guards.iter().rev() {
            guard.restore();
        }
    }

    /// auto_redirect redirect server (sing-tun
    /// `redirect_server.go` mark mode): TCP listeners on one
    /// port; nftables REDIRECTs TCP here (original destination
    /// via SO_ORIGINAL_DST) while UDP is marked and
    /// policy-routed into the TUN stack. Returns the port.
    pub(crate) async fn start_auto_redirect_listeners(
        self: &Arc<Self>,
        tag: &str,
        want_v6: bool,
        _udp_timeout: std::time::Duration,
    ) -> Result<u16, CoreError> {
        let dialer = common::DialerOptions::default();
        let tcp4 = net::bind_tproxy_tcp("0.0.0.0:0".parse().unwrap(), &dialer).map_err(|e| {
            msg(format!(
                "auto_redirect redirect tcp listen: {e} (CAP_NET_ADMIN required)"
            ))
        })?;
        let port = tcp4.local_addr()?.port();
        let mut tcp_listeners = vec![tcp4];
        if want_v6 {
            let tcp6 = net::bind_tproxy_tcp(
                SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
                &dialer,
            )
            .map_err(|e| msg(format!("auto_redirect redirect tcp6 listen: {e}")))?;
            tcp_listeners.push(tcp6);
        }
        for listener in tcp_listeners {
            let engine = self.clone();
            let tag = tag.to_string();
            // Accept admission: 4096/inbound + global 16384;
            // excess connections drop counted on the gate.
            let gate = Arc::new(runtime::AdmissionGate::new(
                runtime::ACCEPT_PER_INBOUND_LIMIT,
            ));
            runtime::spawn_scoped(async move {
                while let Ok((stream, source)) = listener.accept().await {
                    let Some(permit) = runtime::accept_permit(&gate) else {
                        drop(stream);
                        continue;
                    };
                    let local = stream.local_addr().unwrap_or(source);
                    // REDIRECT rewrites dst to the listener;
                    // SO_ORIGINAL_DST recovers the real target.
                    let target = net::original_destination(&stream).unwrap_or(local);
                    let engine = engine.clone();
                    let tag = tag.clone();
                    runtime::spawn_scoped(async move {
                        let _permit = permit;
                        let ctx: Arc<dyn DialContext> = engine.clone();
                        if let Err(error) = server::handle_direct_at(
                            ctx,
                            Box::pin(stream),
                            &tag,
                            source,
                            target,
                            None,
                            0,
                        )
                        .await
                        {
                            engine.log_tagged_lazy(
                                common::LogLevel::Debug,
                                &engine.inbound_log_tag(&tag),
                                || format!("auto_redirect[{tag}] tcp {target} ended: {error}"),
                            );
                        }
                    });
                }
            });
        }
        Ok(port)
    }

    async fn start_tproxy_udp(
        self: &Arc<Self>,
        inbound: &Inbound,
    ) -> Result<SocketAddr, CoreError> {
        let listen = inbound.listen().unwrap();
        let bind: SocketAddr = listen.udp_socket_addr();
        let socket = Arc::new(net::bind_tproxy_udp(bind, &listen.dialer)?);
        let addr = socket.local_addr()?;
        let engine = self.clone();
        let tag = inbound.tag.clone();
        let udp_timeout = listen.udp_timeout_duration();
        let listen_dialer = listen.dialer.clone();
        // Unified UDP dispatch gate: per-inbound + global
        // caps, excess drops counted (no unbounded per-packet
        // tasks).
        let gate = Arc::new(runtime::UdpGate::new(runtime::UDP_PER_INBOUND_LIMIT));
        runtime::spawn_scoped(async move {
            // Batch receive (recvmmsg + origdst control):
            // one syscall drains a burst, slots reused.
            let mut recv_batch = net::UdpRecvBatch::new();
            let mut datagrams: Vec<(SocketAddr, SocketAddr, Vec<u8>)> = Vec::new();
            loop {
                datagrams.clear();
                if let Err(e) = recv_batch
                    .recv_batch_tproxy(&socket, 64, &mut datagrams)
                    .await
                {
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &engine.inbound_log_tag(&tag),
                        format!("tproxy udp recv error: {e}"),
                    );
                    continue;
                }
                for (source, original, payload) in datagrams.drain(..) {
                    let Some(permit) = runtime::udp_dispatch_permit(&gate) else {
                        continue;
                    };
                    let engine = engine.clone();
                    let tag = tag.clone();
                    let listen_dialer = listen_dialer.clone();
                    runtime::spawn_scoped(async move {
                        let _permit = permit;
                        let (reply_tx, mut reply_rx) =
                            tokio::sync::mpsc::channel::<(common::UdpAddr, Vec<u8>)>(
                                adapter::UDP_REPLY_QUEUE_CAPACITY,
                            );
                        // Write-back from each reply's actual source:
                        // an endpoint-independent session serves many
                        // destinations through one return channel, so
                        // binding only the first packet's original
                        // destination would spoof every later reply
                        // with the first target's address.
                        let engine_log = engine.clone();
                        let log_tag = engine_log.inbound_log_tag(&tag);
                        runtime::spawn_scoped(async move {
                            let mut writebacks: HashMap<SocketAddr, Arc<tokio::net::UdpSocket>> =
                                HashMap::new();
                            while let Some((src, data)) = reply_rx.recv().await {
                                let Some(src_ip) = src.ip() else {
                                    engine_log.log_tagged(
                                        common::LogLevel::Warn,
                                        &log_tag,
                                        "tproxy udp reply without IP source dropped".to_string(),
                                    );
                                    continue;
                                };
                                let reply_source = SocketAddr::new(src_ip, src.port);
                                if let std::collections::hash_map::Entry::Vacant(entry) =
                                    writebacks.entry(reply_source)
                                {
                                    match net::bind_tproxy_writeback(reply_source, &listen_dialer) {
                                        Ok(socket) => {
                                            entry.insert(Arc::new(socket));
                                        }
                                        Err(e) => {
                                            engine_log.log_tagged(
                                                common::LogLevel::Warn,
                                                &log_tag,
                                                format!("tproxy udp writeback bind error: {e}"),
                                            );
                                            continue;
                                        }
                                    }
                                }
                                if let Some(socket) = writebacks.get(&reply_source) {
                                    let _ = socket.send_to(&data, source).await;
                                }
                            }
                        });
                        let dst = common::UdpAddr::new(original.ip().to_string(), original.port());
                        let _ = server::forward_udp(
                            &(engine as Arc<dyn DialContext>),
                            &tag,
                            source,
                            &dst,
                            &payload,
                            udp_timeout,
                            adapter::ReplySink::Channel(reply_tx),
                            None,
                        )
                        .await;
                    });
                }
            }
        });
        Ok(addr)
    }

    async fn start_tcp_inbound(
        self: &Arc<Self>,
        inbound: &Inbound,
    ) -> Result<SocketAddr, CoreError> {
        let listen = inbound.listen().unwrap();
        let bind = listen.tcp_socket_addr();
        let listener = if matches!(inbound.kind, InboundKind::TProxy { .. }) {
            net::bind_tproxy_tcp(bind, &listen.dialer)?
        } else {
            net::bind_tcp_listener(bind, &listen.dialer).await?
        };
        let addr = listener.local_addr()?;
        let engine = self.clone();
        let inbound = inbound.clone();
        // Accept admission: 4096/inbound + global 16384;
        // excess connections drop counted on the gate.
        // Generous by design (official has no cap): only a
        // connection flood is refused.
        let gate = Arc::new(runtime::AdmissionGate::new(
            runtime::ACCEPT_PER_INBOUND_LIMIT,
        ));
        runtime::spawn_scoped(async move {
            while let Ok((stream, source)) = listener.accept().await {
                let Some(permit) = runtime::accept_permit(&gate) else {
                    drop(stream);
                    continue;
                };
                // Go TCPListener accepts with TCP_NODELAY. Do not leave the
                // second SOCKS reply queued when the handshake resets TCP.
                let _ = stream.set_nodelay(true);
                // redirect: SO_ORIGINAL_DST; tproxy: local addr
                // is the original destination (protocol/redirect).
                let local = match &inbound.kind {
                    InboundKind::Redirect { .. } => match net::original_destination(&stream) {
                        Ok(dst) => dst,
                        Err(e) => {
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &engine.inbound_log_tag(&inbound.tag),
                                format!("redirect get original destination: {e}"),
                            );
                            continue;
                        }
                    },
                    InboundKind::TProxy { .. } => stream.local_addr().unwrap_or(addr),
                    _ => addr,
                };
                let engine = engine.clone();
                let inbound = inbound.clone();
                runtime::spawn_scoped(async move {
                    let _permit = permit;
                    let tag = inbound.tag.clone();
                    if let Err(e) = engine
                        .dispatch_conn(inbound, Box::pin(stream), source, local, Vec::new())
                        .await
                    {
                        engine.log_tagged(
                            common::LogLevel::Warn,
                            &engine.inbound_log_tag(&tag),
                            format!("inbound[{tag}] dispatch error: {e}"),
                        );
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
        let mut dialer = listen.dialer.clone();
        // Direct inbound sets UDPFragmentDefault (OUT-22).
        dialer.udp_fragment_default = true;
        let socket = Arc::new(net::bind_udp_listener(listen.udp_socket_addr(), &dialer).await?);
        let addr = socket.local_addr()?;
        let engine: Arc<dyn DialContext> = self.clone();
        let tag = inbound.tag.clone();
        let override_address = override_address.clone();
        let override_port = *override_port;
        let udp_timeout = listen.udp_timeout_duration();
        let gate = Arc::new(runtime::UdpGate::new(runtime::UDP_PER_INBOUND_LIMIT));
        runtime::spawn_scoped(async move {
            // Batch receive (recvmmsg on Linux/Android):
            // one syscall drains a burst; slots and the
            // batch vec are reused across iterations.
            let mut recv_batch = net::UdpRecvBatch::new();
            let mut datagrams: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
            loop {
                datagrams.clear();
                if recv_batch
                    .recv_batch(&socket, 64, &mut datagrams)
                    .await
                    .is_err()
                {
                    break;
                }
                for (source, payload) in datagrams.drain(..) {
                    // Bounded concurrency (was serial: one slow
                    // forward stalled every later packet) under
                    // the same unified gate as tproxy/SS-dynamic.
                    let Some(permit) = runtime::udp_dispatch_permit(&gate) else {
                        continue;
                    };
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
                        tokio::sync::mpsc::channel::<(common::UdpAddr, Vec<u8>)>(
                            adapter::UDP_REPLY_QUEUE_CAPACITY,
                        );
                    {
                        let socket = socket.clone();
                        runtime::spawn_scoped(async move {
                            while let Some((_src, data)) = reply_rx.recv().await {
                                let _ = socket.send_to(&data, source).await;
                            }
                        });
                    }
                    let engine = engine.clone();
                    let tag = tag.clone();
                    runtime::spawn_scoped(async move {
                        let _permit = permit;
                        let _ = server::forward_udp(
                            &engine,
                            &tag,
                            source,
                            &dst,
                            &payload,
                            udp_timeout,
                            adapter::ReplySink::Channel(reply_tx),
                            None,
                        )
                        .await;
                    });
                }
            }
        });
        Ok(addr)
    }
}

#[cfg(test)]
mod batch115_preflight {
    use super::*;
    #[test]
    fn redirect_mark_scope_and_conflicts_precede_listeners() {
        let config = r#"{"inbounds":[{"type":"tun","tag":"lab","address":["192.0.2.1/30"],"auto_route":true,"auto_redirect":true,"auto_redirect_disable_mark_mode":true,"route_address_set":["lab-set"]}],"route":{"rule_set":[{"type":"inline","tag":"lab-set","rules":[{"ip_cidr":["198.51.100.0/24"]}]}]}}"#;
        let e = Engine::new(option::parse(config).unwrap());
        assert!(e
            .construction_error()
            .unwrap()
            .contains("mark mode cannot be disabled"));
    }
}
