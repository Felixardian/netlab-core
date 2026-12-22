//! Hysteria2 realm client/server orchestration (sing-quic
//! `hysteria2/realm/server.go`, `hysteria2/client.go`
//! offerNewRealm/realmOpenFamilies/realmDiscoverFamilies/
//! realmRacePunch; sing-box `protocol/hysteria2/{inbound,
//! outbound}.go` realm wiring).
//!
//! Deviations: realm + dialer detour errors explicitly
//! (official ListenPacket rides the detour; our detour packet
//! relay has no stable local address for STUN/punch); control
//! HTTP is HTTP/1.1 (see transport::realm), so an http_client
//! with version 2/3 and disable_version_fallback, or engine
//! "apple", errors explicitly instead of speaking h2/h3;
//! versions with fallback use HTTP/1.1.

use adapter::DialContext;
use common::{msg, BoxStream, CoreError, LogLevel, Target};
use option::{HttpClient, HttpClientRef, Hy2Realm};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use transport::realm::{
    candidate_punch_addrs, generate_punch_metadata, hex_encode, punch, punch_respond,
    resolve_stun_servers, stun_discover, stun_discover_demuxed, ControlClient, ControlDial,
    PortMapper, PortMappingOptions, PunchEvent, RealmDemux,
};

fn resolve_http_client(
    engine: &Arc<dyn DialContext>,
    realm: &Hy2Realm,
) -> Result<HttpClient, CoreError> {
    // common/httpclient ResolveTransport: an empty client is a
    // fresh direct transport; the route default does not apply.
    let options = engine.options();
    let client = match &realm.http_client {
        Some(HttpClientRef::Tag(tag)) => options
            .http_clients
            .iter()
            .find(|c| &c.tag == tag)
            .cloned()
            .ok_or_else(|| msg(format!("http_client not found: {tag}")))?,
        Some(HttpClientRef::Inline(client)) => (**client).clone(),
        None => HttpClient::default(),
    };
    // Construction validation is lazy (H5): parse keeps a
    // broken referenced client inert until this resolve.
    if let Some(engine) = client.engine.as_deref() {
        if !matches!(engine, "go" | "apple") {
            return Err(msg(format!("unknown HTTP engine: {engine}")));
        }
    }
    if let Some(detour) = &client.detour {
        let provider_node = detour.split_once('/').is_some_and(|(provider, node)| {
            !node.is_empty() && options.providers.iter().any(|p| p.tag == provider)
        });
        let known = options.outbounds.iter().any(|o| &o.tag == detour)
            || options.endpoints.iter().any(|e| &e.tag == detour)
            || provider_node
            || (detour == "Compatible" && !options.providers.is_empty())
            || (detour == "direct" && options.outbounds.is_empty());
        if !known {
            return Err(msg(format!(
                "http_client detour references unknown outbound: {detour}"
            )));
        }
    }
    if let Some(tag) = client.domain_resolver.as_ref().and_then(|r| r.server_tag()) {
        if !options.dns.servers.iter().any(|s| s.tag == tag) {
            return Err(msg(format!(
                "http_client domain_resolver references unknown dns server: {tag}"
            )));
        }
    }
    if client.engine.as_deref() == Some("apple") {
        return Err(msg(
            "Apple HTTP engine is not available on non-Apple platforms \
             (engine \"apple\" unimplemented in this kernel)",
        ));
    }
    if client.version >= 2 && client.disable_version_fallback {
        return Err(msg(format!(
            "http_client{}: version({}) with disable_version_fallback              unimplemented for realm control HTTP (HTTP/1.1 only)",
            if client.tag.is_empty() {
                String::new()
            } else {
                format!("[{}]", client.tag)
            },
            client.version
        )));
    }
    Ok(client)
}

pub fn control_client(
    engine: &Arc<dyn DialContext>,
    realm: &Hy2Realm,
) -> Result<Arc<ControlClient>, CoreError> {
    let client = resolve_http_client(engine, realm)
        .map_err(|e| msg(format!("create realm http client: {e}")))?;
    let headers = client.headers.clone();
    let engine = engine.clone();
    let dial: ControlDial = Arc::new(move |host: String, port: u16, https: bool| {
        let engine = engine.clone();
        let client = client.clone();
        Box::pin(async move {
            let target = Target {
                host: host.clone(),
                port,
                network: "tcp".into(),
                inbound: String::new(),
                meta: Default::default(),
            };
            let mut stream: BoxStream = if let Some(detour) = &client.detour {
                // common/dialer/detour.go: detour to an empty
                // direct outbound errors (explicit http_client
                // detours are not exempt).
                if let Some(outbound) = engine.options().outbounds.iter().find(|o| &o.tag == detour)
                {
                    if let option::OutboundKind::Direct {
                        detour: inner,
                        domain_resolver,
                        ..
                    } = &outbound.kind
                    {
                        let resolver_empty = domain_resolver
                            .as_ref()
                            .is_none_or(|r| r.server.is_none() && r.strategy.is_none());
                        if inner.is_none()
                            && resolver_empty
                            && outbound.dialer.is_empty()
                            && outbound.network.is_empty()
                        {
                            return Err(msg("detour to an empty direct outbound makes no sense"));
                        }
                    }
                }
                // Detour with a domain_resolver resolves first,
                // then dials the IP through the detour.
                let resolver = client.domain_resolver.as_ref();
                if let Some(server) = resolver.and_then(|r| r.server_tag()) {
                    let strategy = resolver.and_then(|r| r.strategy.as_deref());
                    let ips = engine
                        .resolve_domain(&host, Some(server), strategy, "", true)
                        .await?;
                    let mut last_err = msg("realm control host did not resolve");
                    let mut connected = None;
                    for ip in ips {
                        let ip_target = Target {
                            host: ip.to_string(),
                            ..target.clone()
                        };
                        match engine.dial_detour(Some(detour), &ip_target).await {
                            Ok(stream) => {
                                connected = Some(stream);
                                break;
                            }
                            Err(e) => last_err = e,
                        }
                    }
                    connected.ok_or(last_err)?
                } else {
                    engine.dial_detour(Some(detour), &target).await?
                }
            } else {
                let resolver = client.domain_resolver.as_ref();
                let default_resolver = engine.options().route.default_domain_resolver.as_ref();
                let server = resolver
                    .and_then(|r| r.server_tag())
                    .or_else(|| default_resolver.and_then(|r| r.server_tag()));
                let strategy = resolver
                    .and_then(|r| r.strategy.as_deref())
                    .or_else(|| default_resolver.and_then(|r| r.strategy.as_deref()));
                let ips = engine
                    .resolve_domain(&host, server, strategy, "", true)
                    .await?;
                let mut last_err = msg("realm control host did not resolve");
                let mut connected = None;
                for ip in ips {
                    match platform::with_dialer_options(
                        client.dialer.clone(),
                        platform::connect_tcp(SocketAddr::new(ip, port)),
                    )
                    .await
                    {
                        Ok(stream) => {
                            connected = Some(stream);
                            break;
                        }
                        Err(e) => last_err = e.into(),
                    }
                }
                Box::pin(connected.ok_or(last_err)?)
            };
            if https {
                // client.go: TLS forced enabled, fields
                // retained; ALPN overwritten per version.
                let mut tls = client.tls.clone().unwrap_or_default();
                tls.enabled = true;
                tls.alpn = vec!["http/1.1".into()];
                stream = transport::tls::tls_wrap(stream, &tls, &host).await?;
            }
            Ok(stream)
        })
    });
    let client = ControlClient::new(&realm.server_url, &realm.token, dial)
        .map_err(|e| msg(format!("create control client: {e}")))?
        .with_headers(headers);
    Ok(Arc::new(client))
}

async fn resolve_stun(
    engine: &Arc<dyn DialContext>,
    realm: &Hy2Realm,
    ipv4: bool,
    ipv6: bool,
) -> Result<Vec<SocketAddr>, CoreError> {
    let engine = engine.clone();
    let resolver = realm.stun_domain_resolver.clone();
    resolve_stun_servers(&realm.stun_servers, ipv4, ipv6, move |host, v4, v6| {
        let engine = engine.clone();
        let resolver = resolver.clone();
        async move {
            let strategy = match (v4, v6) {
                (true, false) => Some("ipv4_only"),
                (false, true) => Some("ipv6_only"),
                _ => resolver.as_ref().and_then(|r| r.strategy.as_deref()),
            };
            let server = resolver.as_ref().and_then(|r| r.server_tag());
            engine
                .resolve_domain(&host, server, strategy, "", false)
                .await
        }
    })
    .await
}

fn port_mapping_options(realm: &Hy2Realm) -> Option<PortMappingOptions> {
    realm.port_mapping_enabled.then(|| PortMappingOptions {
        timeout: realm
            .port_mapping_timeout
            .as_deref()
            .and_then(option::parse_duration)
            .unwrap_or_default(),
        lifetime: realm
            .port_mapping_lifetime
            .as_deref()
            .and_then(option::parse_duration)
            .unwrap_or_default(),
    })
}

// ---- client (offerNewRealm) ----

pub struct RealmDial {
    pub socket: Arc<tokio::net::UdpSocket>,
    pub peer: SocketAddr,
    pub port_mapper: Option<Arc<PortMapper>>,
}

struct Family {
    name: &'static str,
    ipv4: bool,
    socket: Arc<tokio::net::UdpSocket>,
}

pub async fn realm_dial(
    engine: &Arc<dyn DialContext>,
    realm: &Hy2Realm,
    log_tag: &str,
) -> Result<RealmDial, CoreError> {
    // realmOpenFamilies.
    let mut specs: Vec<(&'static str, bool, SocketAddr)> = vec![
        ("v4", true, "0.0.0.0:0".parse().unwrap()),
        ("v6", false, "[::]:0".parse().unwrap()),
    ];
    match realm.ip_version {
        4 => specs.truncate(1),
        6 => {
            specs.drain(..1);
        }
        _ => {}
    };
    let mut families = Vec::new();
    let mut errs = Vec::new();
    for (name, ipv4, addr) in specs {
        match bind_family(addr).await {
            Ok(socket) => families.push(Family { name, ipv4, socket }),
            Err(e) => errs.push(format!("{name}: {e}")),
        }
    }
    if families.is_empty() {
        return Err(msg(format!("listen UDP for realm: {}", errs.join("; "))));
    }
    // Port mapping before STUN (double-NAT comment upstream).
    let mut port_mapper: Option<Arc<PortMapper>> = None;
    let mut mapped_family: Option<&'static str> = None;
    if let Some(options) = port_mapping_options(realm) {
        if let Some(family) = families.iter().find(|f| f.ipv4) {
            let local_port = family.socket.local_addr().map(|a| a.port()).unwrap_or(0);
            match PortMapper::new(local_port, options).await {
                Ok(mapper) => {
                    mapped_family = Some(family.name);
                    port_mapper = Some(Arc::new(mapper));
                }
                Err(e) => engine.log_tagged(
                    LogLevel::Warn,
                    log_tag,
                    format!("port mapping unavailable; continuing without it: {e}"),
                ),
            }
        }
    }
    // realmDiscoverFamilies.
    let need_v4 = families.iter().any(|f| f.ipv4);
    let need_v6 = families.iter().any(|f| !f.ipv4);
    let stun_servers = resolve_stun(engine, realm, need_v4, need_v6)
        .await
        .map_err(|e| msg(format!("resolve STUN servers: {e}")))?;
    let mut surviving: Vec<Family> = Vec::new();
    let mut local_addresses: Vec<SocketAddr> = Vec::new();
    let mut errs = Vec::new();
    // Sequential per family (official parallel; same result,
    // STUN attempts dominate only on failure).
    for family in families {
        let servers: Vec<SocketAddr> = stun_servers
            .iter()
            .copied()
            .filter(|s| s.is_ipv4() == family.ipv4)
            .collect();
        match stun_discover(&family.socket, &servers).await {
            Ok(addrs) => {
                local_addresses.extend(addrs);
                surviving.push(family);
            }
            Err(e) => errs.push(format!("{}: {e}", family.name)),
        }
    }
    if surviving.is_empty() {
        return Err(msg(format!("realm STUN discovery: {}", errs.join("; "))));
    }
    if let (Some(mapper), Some(mapped)) = (&port_mapper, mapped_family) {
        if surviving.iter().any(|f| f.name == mapped) {
            if let Some(external) = mapper.external_addr() {
                if !local_addresses.contains(&external) {
                    local_addresses.push(external);
                }
            }
        }
    }
    let metadata =
        generate_punch_metadata().map_err(|e| msg(format!("generate punch metadata: {e}")))?;
    let control = control_client(engine, realm)?;
    let response = control
        .connect(&realm.realm_id, &local_addresses, &metadata)
        .await
        .map_err(|e| msg(format!("realm connect: {e}")))?;
    // realmRacePunch.
    let mut errs = Vec::new();
    // Race families concurrently; first success wins.
    let mut join_set = tokio::task::JoinSet::new();
    let family_count = surviving.len();
    for family in surviving {
        let peers: Vec<SocketAddr> = response
            .addresses
            .iter()
            .copied()
            .filter(|p| p.is_ipv4() == family.ipv4)
            .collect();
        let metadata = response.metadata;
        join_set.spawn(async move {
            let result = punch(&family.socket, &peers, &metadata).await;
            (family, result)
        });
    }
    let mut winner: Option<(Family, SocketAddr)> = None;
    while let Some(joined) = join_set.join_next().await {
        let (family, result) = joined.map_err(|e| msg(format!("realm punch: {e}")))?;
        match result {
            Ok(punch_result) => {
                winner = Some((family, punch_result.peer_addr));
                break;
            }
            Err(e) => errs.push(format!("{}: {e}", family.name)),
        }
    }
    join_set.abort_all();
    let _ = family_count;
    let (family, peer) = winner.ok_or_else(|| msg(format!("realm punch: {}", errs.join("; "))))?;
    let mapper = if mapped_family == Some(family.name) {
        port_mapper
    } else {
        None
    };
    Ok(RealmDial {
        socket: family.socket,
        peer,
        port_mapper: mapper,
    })
}

async fn bind_family(addr: SocketAddr) -> Result<Arc<tokio::net::UdpSocket>, CoreError> {
    let socket = platform::bind_udp_exact_std(addr)?;
    Ok(Arc::new(tokio::net::UdpSocket::from_std(socket)?))
}

// ---- server (realm/server.go) ----

struct ServerState {
    session_id: Mutex<String>,
    ttl: Mutex<i64>,
    addresses: Mutex<Option<(Vec<SocketAddr>, std::time::Instant)>>,
    last_published: Mutex<Vec<SocketAddr>>,
    stun_servers: Mutex<Option<Vec<SocketAddr>>>,
    port_mapper: Mutex<Option<Arc<PortMapper>>>,
    stun_lock: tokio::sync::Mutex<()>,
}

/// Start the realm registration loop for a hy2 inbound.
/// `socket` is the inbound UDP socket (shared with QUIC via
/// the demux). Returns a handle whose drop deregisters.
pub fn start_realm_server(
    engine: Arc<dyn DialContext>,
    realm: Hy2Realm,
    socket: Arc<tokio::net::UdpSocket>,
    demux: Arc<RealmDemux>,
    tag: String,
) -> Result<tokio::task::JoinHandle<()>, CoreError> {
    let control = control_client(&engine, &realm)?;
    let state = Arc::new(ServerState {
        session_id: Mutex::new(String::new()),
        ttl: Mutex::new(0),
        addresses: Mutex::new(None),
        last_published: Mutex::new(Vec::new()),
        stun_servers: Mutex::new(None),
        port_mapper: Mutex::new(None),
        stun_lock: tokio::sync::Mutex::new(()),
    });
    // Punch event dispatcher (ServerPuncher.dispatch).
    let attempts: Arc<Mutex<HashMap<String, mpsc::Sender<PunchEvent>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    if let Some(mut punch_rx) = demux.punch_rx.lock().unwrap().take() {
        let attempts = attempts.clone();
        runtime::spawn_scoped(async move {
            while let Some(event) = punch_rx.recv().await {
                let sender = attempts.lock().unwrap().get(&event.attempt_id).cloned();
                if let Some(sender) = sender {
                    let _ = sender.try_send(event);
                }
            }
        });
    }
    let handle = runtime::spawn_scoped(async move {
        // Port mapping before first STUN discovery.
        if let Some(options) = port_mapping_options(&realm) {
            let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
            match PortMapper::new(local_port, options).await {
                Ok(mapper) => {
                    let mapper = Arc::new(mapper);
                    *state.port_mapper.lock().unwrap() = Some(mapper.clone());
                    spawn_port_mapper_keepalive(engine.clone(), tag.clone(), mapper, options.lifetime);
                }
                Err(e) => engine.log_tagged(
                    LogLevel::Warn, &common::instance_log_tag("inbound", "hysteria2", &tag),
                    format!(
                        "hysteria2 inbound[{tag}] port mapping unavailable; continuing without it: {e}"
                    ),
                ),
            }
        }
        // Event stream loop runs beside heartbeat/reset.
        let _events_task = runtime::spawn_scoped(event_stream_loop(
            engine.clone(),
            realm.clone(),
            control.clone(),
            state.clone(),
            socket.clone(),
            demux.clone(),
            attempts.clone(),
            tag.clone(),
        ));
        // Initial reset: discover + register.
        handle_reset(&engine, &realm, &control, &state, &socket, &demux, &tag).await;
        loop {
            let ttl = *state.ttl.lock().unwrap();
            let interval = Duration::from_secs((ttl / 2).max(1) as u64);
            tokio::time::sleep(interval).await;
            handle_heartbeat(&engine, &realm, &control, &state, &tag).await;
        }
        #[allow(unreachable_code)]
        {
            _events_task.abort();
        }
    });
    Ok(handle)
}

fn spawn_port_mapper_keepalive(
    engine: Arc<dyn DialContext>,
    tag: String,
    mapper: Arc<PortMapper>,
    lifetime: Duration,
) {
    let lifetime = if lifetime.is_zero() {
        Duration::from_secs(600)
    } else {
        lifetime
    };
    runtime::spawn_scoped(async move {
        let mut failing = false;
        loop {
            tokio::time::sleep(lifetime / 2).await;
            match mapper.renew().await {
                Ok(_) => failing = false,
                Err(e) => {
                    if !failing {
                        failing = true;
                        engine.log_tagged(
                            LogLevel::Warn,
                            &common::instance_log_tag("inbound", "hysteria2", &tag),
                            format!("renew port mapping: {e}"),
                        );
                    }
                }
            }
        }
    });
}

fn merge_mapped(state: &ServerState, mut addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if let Some(mapper) = state.port_mapper.lock().unwrap().as_ref() {
        if let Some(external) = mapper.external_addr() {
            if !addresses.contains(&external) {
                addresses.push(external);
            }
        }
    }
    addresses
}

async fn connect_addresses(
    engine: &Arc<dyn DialContext>,
    realm: &Hy2Realm,
    state: &ServerState,
    socket: &tokio::net::UdpSocket,
    demux: &RealmDemux,
) -> Result<Vec<SocketAddr>, CoreError> {
    if let Some((addresses, at)) = state.addresses.lock().unwrap().as_ref() {
        if at.elapsed() < Duration::from_secs(10) {
            return Ok(merge_mapped(state, addresses.clone()));
        }
    }
    let servers = {
        let cached = state.stun_servers.lock().unwrap().clone();
        match cached {
            Some(servers) => servers,
            None => {
                let resolved =
                    resolve_stun(engine, realm, realm.ip_version != 6, realm.ip_version != 4)
                        .await?;
                *state.stun_servers.lock().unwrap() = Some(resolved.clone());
                resolved
            }
        }
    };
    let _stun_guard = state.stun_lock.lock().await;
    match stun_discover_demuxed(socket, demux, &servers).await {
        Ok(fresh) => {
            *state.addresses.lock().unwrap() = Some((fresh.clone(), std::time::Instant::now()));
            Ok(merge_mapped(state, fresh))
        }
        Err(e) => {
            let fallback = state
                .addresses
                .lock()
                .unwrap()
                .as_ref()
                .map(|(addresses, _)| addresses.clone());
            match fallback {
                Some(addresses) if !addresses.is_empty() => Ok(merge_mapped(state, addresses)),
                _ => Err(e),
            }
        }
    }
}

async fn re_register(
    engine: &Arc<dyn DialContext>,
    realm: &Hy2Realm,
    control: &ControlClient,
    state: &ServerState,
    tag: &str,
) {
    let addresses = merge_mapped(
        state,
        state
            .addresses
            .lock()
            .unwrap()
            .as_ref()
            .map(|(a, _)| a.clone())
            .unwrap_or_default(),
    );
    match control.register(&realm.realm_id, &addresses).await {
        Ok(registration) => {
            *state.session_id.lock().unwrap() = registration.session_id.clone();
            *state.ttl.lock().unwrap() = registration.ttl;
            *state.last_published.lock().unwrap() = addresses;
            engine.log_tagged(
                LogLevel::Info,
                &common::instance_log_tag("inbound", "hysteria2", tag),
                format!(
                    "hysteria2 inbound[{tag}] re-registered with control, session: {}",
                    registration.session_id
                ),
            );
        }
        Err(e) => engine.log_tagged(
            LogLevel::Warn,
            &common::instance_log_tag("inbound", "hysteria2", tag),
            format!("hysteria2 inbound[{tag}] re-register: {e}"),
        ),
    }
}

async fn handle_heartbeat(
    engine: &Arc<dyn DialContext>,
    realm: &Hy2Realm,
    control: &ControlClient,
    state: &ServerState,
    tag: &str,
) {
    let session_id = state.session_id.lock().unwrap().clone();
    if session_id.is_empty() {
        let have_addresses = state
            .addresses
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(a, _)| !a.is_empty());
        if have_addresses {
            re_register(engine, realm, control, state, tag).await;
        }
        return;
    }
    let current = merge_mapped(
        state,
        state
            .addresses
            .lock()
            .unwrap()
            .as_ref()
            .map(|(a, _)| a.clone())
            .unwrap_or_default(),
    );
    let publish = if current != *state.last_published.lock().unwrap() {
        Some(current)
    } else {
        None
    };
    match control
        .heartbeat(&realm.realm_id, &session_id, publish.as_deref())
        .await
    {
        Ok(ttl) => {
            *state.ttl.lock().unwrap() = ttl;
            if let Some(publish) = publish {
                *state.last_published.lock().unwrap() = publish;
            }
        }
        Err(e) => {
            let text = e.to_string();
            if text.contains("control 401/") || text.contains("control 404/") {
                engine.log_tagged(
                    LogLevel::Warn,
                    &common::instance_log_tag("inbound", "hysteria2", tag),
                    format!("hysteria2 inbound[{tag}] session invalid, re-registering"),
                );
                re_register(engine, realm, control, state, tag).await;
            } else if text.contains("control 400/") {
                engine.log_tagged(
                    LogLevel::Error,
                    &common::instance_log_tag("inbound", "hysteria2", tag),
                    format!("hysteria2 inbound[{tag}] heartbeat fatal error: {e}"),
                );
            } else {
                engine.log_tagged(
                    LogLevel::Error,
                    &common::instance_log_tag("inbound", "hysteria2", tag),
                    format!("hysteria2 inbound[{tag}] heartbeat: {e}"),
                );
            }
        }
    }
}

async fn handle_reset(
    engine: &Arc<dyn DialContext>,
    realm: &Hy2Realm,
    control: &ControlClient,
    state: &ServerState,
    socket: &tokio::net::UdpSocket,
    demux: &RealmDemux,
    tag: &str,
) {
    engine.log_tagged(
        LogLevel::Info,
        &common::instance_log_tag("inbound", "hysteria2", tag),
        format!("hysteria2 inbound[{tag}] network reset, re-discovering"),
    );
    if let Some((_, at)) = state.addresses.lock().unwrap().as_mut() {
        *at = std::time::Instant::now() - Duration::from_secs(11);
    }
    if let Err(e) = connect_addresses(engine, realm, state, socket, demux).await {
        engine.log_tagged(
            LogLevel::Warn,
            &common::instance_log_tag("inbound", "hysteria2", tag),
            format!("hysteria2 inbound[{tag}] STUN re-discovery on reset: {e}"),
        );
        return;
    }
    if state.session_id.lock().unwrap().is_empty() {
        re_register(engine, realm, control, state, tag).await;
    } else {
        handle_heartbeat(engine, realm, control, state, tag).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn event_stream_loop(
    engine: Arc<dyn DialContext>,
    realm: Hy2Realm,
    control: Arc<ControlClient>,
    state: Arc<ServerState>,
    socket: Arc<tokio::net::UdpSocket>,
    demux: Arc<RealmDemux>,
    attempts: Arc<Mutex<HashMap<String, mpsc::Sender<PunchEvent>>>>,
    tag: String,
) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let session_id = state.session_id.lock().unwrap().clone();
        if session_id.is_empty() {
            engine.log_tagged(
                LogLevel::Debug,
                &common::instance_log_tag("inbound", "hysteria2", &tag),
                format!("hysteria2 inbound[{tag}] no session ID, deferring event stream"),
            );
        } else {
            match control.events(&realm.realm_id, &session_id).await {
                Ok(mut stream) => {
                    backoff = Duration::from_secs(1);
                    loop {
                        match stream.next_event().await {
                            Ok(Some(event)) => {
                                spawn_punch_respond(
                                    engine.clone(),
                                    realm.clone(),
                                    control.clone(),
                                    state.clone(),
                                    socket.clone(),
                                    demux.clone(),
                                    attempts.clone(),
                                    tag.clone(),
                                    event.addresses,
                                    event.metadata,
                                );
                            }
                            Ok(None) => break,
                            Err(e) => {
                                engine.log_tagged(
                                    LogLevel::Error,
                                    &common::instance_log_tag("inbound", "hysteria2", &tag),
                                    format!("hysteria2 inbound[{tag}] read event stream: {e}"),
                                );
                                break;
                            }
                        }
                    }
                }
                Err(e) => engine.log_tagged(
                    LogLevel::Error,
                    &common::instance_log_tag("inbound", "hysteria2", &tag),
                    format!("hysteria2 inbound[{tag}] open event stream: {e}"),
                ),
            }
        }
        engine.log_tagged(
            LogLevel::Info,
            &common::instance_log_tag("inbound", "hysteria2", &tag),
            format!(
                "hysteria2 inbound[{tag}] event stream disconnected, reconnecting in {backoff:?}"
            ),
        );
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_punch_respond(
    engine: Arc<dyn DialContext>,
    realm: Hy2Realm,
    control: Arc<ControlClient>,
    state: Arc<ServerState>,
    socket: Arc<tokio::net::UdpSocket>,
    demux: Arc<RealmDemux>,
    attempts: Arc<Mutex<HashMap<String, mpsc::Sender<PunchEvent>>>>,
    tag: String,
    peer_addresses: Vec<SocketAddr>,
    metadata: transport::realm::PunchMetadata,
) {
    runtime::spawn_scoped(async move {
        let peer_addresses: Vec<SocketAddr> = if realm.ip_version != 0 {
            peer_addresses
                .into_iter()
                .filter(|a| a.is_ipv4() == (realm.ip_version == 4))
                .collect()
        } else {
            peer_addresses
        };
        let fresh = connect_addresses(&engine, &realm, &state, &socket, &demux).await;
        let fresh = match fresh {
            Ok(addresses) => addresses,
            Err(e) => {
                engine.log_tagged(
                    LogLevel::Warn, &common::instance_log_tag("inbound", "hysteria2", &tag),
                    format!(
                        "hysteria2 inbound[{tag}] connect STUN failed; using last-known addresses: {e}"
                    ),
                );
                Vec::new()
            }
        };
        let session_id = state.session_id.lock().unwrap().clone();
        if !session_id.is_empty() && !fresh.is_empty() {
            let nonce_hex = hex_encode(&metadata.nonce);
            let post = control.connect_response(&realm.realm_id, &session_id, &nonce_hex, &fresh);
            match tokio::time::timeout(Duration::from_secs(4), post).await {
                Ok(Err(e)) => engine.log_tagged(
                    LogLevel::Warn,
                    &common::instance_log_tag("inbound", "hysteria2", &tag),
                    format!("hysteria2 inbound[{tag}] connect response post: {e}"),
                ),
                Err(_) => engine.log_tagged(
                    LogLevel::Warn,
                    &common::instance_log_tag("inbound", "hysteria2", &tag),
                    format!("hysteria2 inbound[{tag}] connect response post: timeout"),
                ),
                Ok(Ok(())) => {}
            }
        }
        if candidate_punch_addrs(&peer_addresses).is_empty() {
            engine.log_tagged(
                LogLevel::Error,
                &common::instance_log_tag("inbound", "hysteria2", &tag),
                format!("hysteria2 inbound[{tag}] punch respond: no compatible peer addresses"),
            );
            return;
        }
        let attempt_id = {
            let mut buffer = [0u8; 8];
            let _ = getrandom::fill(&mut buffer);
            hex_encode(&buffer)
        };
        let (event_tx, mut event_rx) = mpsc::channel::<PunchEvent>(16);
        attempts
            .lock()
            .unwrap()
            .insert(attempt_id.clone(), event_tx);
        let result = punch_respond(
            &socket,
            &demux,
            &mut event_rx,
            &attempt_id,
            &peer_addresses,
            &metadata,
        )
        .await;
        attempts.lock().unwrap().remove(&attempt_id);
        match result {
            Ok(result) => engine.log_tagged(
                LogLevel::Info,
                &common::instance_log_tag("inbound", "hysteria2", &tag),
                format!(
                    "hysteria2 inbound[{tag}] punch successful, peer: {}",
                    result.peer_addr
                ),
            ),
            Err(e) => engine.log_tagged(
                LogLevel::Error,
                &common::instance_log_tag("inbound", "hysteria2", &tag),
                format!("hysteria2 inbound[{tag}] punch respond: {e}"),
            ),
        }
    });
}
