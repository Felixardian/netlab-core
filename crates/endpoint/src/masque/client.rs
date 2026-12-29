//! Split from `masque.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

/// Client reconnect backoff (transport/masque pool.go):
/// 1s doubling to a 30s cap across consecutive failures and
/// short-lived sessions; a session that stayed up at least
/// 30s resets the sequence.
pub(super) struct ReconnectBackoff {
    pub(super) failures: u32,
}

impl ReconnectBackoff {
    pub(super) const BASE: Duration = Duration::from_secs(1);
    pub(super) const MAX: Duration = Duration::from_secs(30);
    pub(super) const STABLE: Duration = Duration::from_secs(30);

    pub(super) fn new() -> Self {
        Self { failures: 0 }
    }

    pub(super) fn next_delay(&mut self, session_uptime: Option<Duration>) -> Duration {
        if session_uptime.is_some_and(|uptime| uptime >= Self::STABLE) {
            self.failures = 0;
        }
        let shift = self.failures.min(5);
        let delay = Self::BASE
            .checked_mul(1 << shift)
            .unwrap_or(Self::MAX)
            .min(Self::MAX);
        self.failures = self.failures.saturating_add(1);
        delay
    }
}

pub(super) fn expand_path(path: &str) -> String {
    // transport/masque/template.go Expand: target/ipproto become *.
    let template = if path.is_empty() { DEFAULT_PATH } else { path };
    template.replace("{target}", "*").replace("{ipproto}", "*")
}

/// Server-side template match (transport/masque template):
/// the configured path is a URI template whose
/// {target}/{ipproto} variables (and literal `*` from an
/// expanded client path) match one path segment each;
/// every other segment must match exactly. Query strings
/// are not part of the template.
pub(super) fn path_matches(template: &str, actual: &str) -> bool {
    let template = if template.is_empty() {
        DEFAULT_PATH
    } else {
        template
    };
    let actual = actual.split('?').next().unwrap_or(actual);
    let mut template_segments = template.split('/');
    let mut actual_segments = actual.split('/');
    loop {
        match (template_segments.next(), actual_segments.next()) {
            (None, None) => return true,
            (Some(expected), Some(got)) => {
                if matches!(expected, "{target}" | "{ipproto}" | "*") {
                    if got.is_empty() {
                        return false;
                    }
                } else if expected != got {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// One established client session (any HTTP version), owned
/// by the reconnect supervisor. The inner stack outlives it:
/// `packet_tx`/`inbound_rx` are per-session, addresses must
/// match the stack's on every reconnect.
pub(super) struct ClientConnection {
    pub(super) addresses: Vec<(IpAddr, u8)>,
    pub(super) packet_tx: mpsc::Sender<Vec<u8>>,
    pub(super) inbound_rx: mpsc::Receiver<Vec<u8>>,
    pub(super) event_rx: mpsc::Receiver<CapsuleEvent>,
    pub(super) closed_rx: mpsc::Receiver<()>,
    pub(super) initial_peer_routes: Option<Vec<RouteRange>>,
    pub(super) tasks: Vec<tokio::task::JoinHandle<()>>,
    pub(super) close: Option<Box<dyn FnOnce() + Send>>,
}

impl ClientConnection {
    pub(super) fn close(self) {
        if let Some(close) = self.close {
            close();
        }
        for task in self.tasks {
            task.abort();
        }
    }
}

/// `preferred_by` state shared between the supervisor and
/// the stack handle checker (protocol/masque/client.go
/// ClientEndpoint.PreferredAddress: configured && Ready &&
/// RoutesContain(negotiated routes, address, protocol);
/// PreferredDomain is always false). No advertisement
/// received yet means no preferred routes, even though
/// packet forwarding stays unrestricted in that state.
#[derive(Default)]
pub(super) struct ClientPreferredState {
    pub(super) ready: std::sync::atomic::AtomicBool,
    pub(super) routes: std::sync::Mutex<Option<Vec<RouteRange>>>,
}

impl ClientPreferredState {
    pub(super) fn checker(self: &Arc<Self>) -> crate::stack::PreferredChecker {
        let state = self.clone();
        Arc::new(move |network, _domain, address| {
            let Some(address) = address else {
                return false;
            };
            if !state.ready.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            state.routes.lock().unwrap().as_ref().is_some_and(|routes| {
                routes_allow(routes, address, preferred_protocol(network, address))
            })
        })
    }
}

/// Normalize a WARP private key to PKCS8 PEM
/// (protocol/masque/warp_tls.go ParseWARPPrivateKey forms:
/// PEM EC/PKCS8, or base64 SEC1 DER as emitted by
/// `generate warp-masque`). rcgen/tls client_key consume
/// PKCS8 PEM only.
pub(super) fn normalize_warp_private_key(input: &str) -> Result<String, CoreError> {
    let trimmed = input.trim();
    if trimmed.starts_with(concat!("-----BEGIN PRIVATE ", "KEY-----")) {
        return Ok(trimmed.to_string());
    }
    let der = if trimmed.starts_with(concat!("-----BEGIN EC PRIVATE ", "KEY-----")) {
        let body: String = trimmed
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        base64_decode(body.trim())
    } else if trimmed.starts_with("-----BEGIN ") {
        None
    } else {
        base64_decode(trimmed)
    }
    .ok_or_else(|| msg("masque-client warp private_key: invalid key encoding"))?;
    // SEC1 (SEQUENCE { INTEGER 1, ... }) wraps into PKCS8;
    // PKCS8 DER (INTEGER 0) is used as-is.
    let is_sec1 = der.len() > 4 && der[0] == 0x30 && {
        // Skip the SEQUENCE length to reach the version INTEGER.
        let mut index = 1;
        if der[index] & 0x80 != 0 {
            index += 1 + (der[index] & 0x7f) as usize;
        } else {
            index += 1;
        }
        der.get(index) == Some(&0x02) && der.get(index + 2) == Some(&1)
    };
    let pkcs8 = if is_sec1 {
        let mut algorithm = vec![0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        algorithm.extend([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
        let mut body = vec![0x02, 0x01, 0x00];
        body.extend(der_tlv(0x30, &algorithm));
        body.extend(der_tlv(0x04, &der));
        der_tlv(0x30, &body)
    } else {
        der
    };
    let encoded = common::base64_encode(&pkcs8);
    let mut pem = String::from(concat!("-----BEGIN PRIVATE ", "KEY-----\n"));
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str(concat!("-----END PRIVATE ", "KEY-----\n"));
    Ok(pem)
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueClientOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let problems = options.common.start_problems("masque-client");
    if !problems.is_empty() {
        return Err(msg(format!(
            "masque-client endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    let pool = ClientPool::new(options.connection_rotation_interval.as_deref());
    let first = connect_client_with_fallback(engine.clone(), &tag, &options, pool.clone()).await?;
    let addresses = first.addresses.clone();
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses.clone(),
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    let preferred = Arc::new(ClientPreferredState::default());
    handle.set_preferred_checker(preferred.checker());
    runtime::spawn_scoped(run_client_supervisor(
        engine,
        tag,
        options,
        pool,
        first,
        addresses,
        mtu,
        packet_out_rx,
        inner_tx,
        preferred,
    ));
    Ok(handle)
}

/// Version fallback (option/masque.go
/// disable_version_fallback): try the resolved version, then
/// lower HTTP versions; warp on version 2 never falls back.
/// Each attempt is time-bounded so a hung dial cannot stall
/// the reconnect loop forever.
pub(super) async fn connect_client_with_fallback(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: &MasqueClientOptions,
    pool: SharedPool,
) -> Result<ClientConnection, CoreError> {
    let resolved = if options.version == 0 {
        3
    } else {
        options.version
    };
    let warp_enabled = options.warp.as_ref().is_some_and(|w| w.enabled);
    let disable_fallback = options.disable_version_fallback || (warp_enabled && resolved == 2);
    let versions: Vec<i64> = if disable_fallback {
        vec![resolved]
    } else {
        (1..=resolved).rev().collect()
    };
    let mut last_err = msg(format!("masque-client endpoint {tag}: no version"));
    for version in versions {
        let mut attempt = options.clone();
        attempt.version = version;
        let attempt = tokio::time::timeout(
            Duration::from_secs(30),
            connect_client_attempt(engine.clone(), tag.to_string(), attempt, pool.clone()),
        )
        .await;
        match attempt {
            Ok(Ok(connection)) => return Ok(connection),
            Ok(Err(e)) => {
                if version > 1 && !disable_fallback {
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("endpoint", "masque-client", tag),
                        format!(
                            "masque-client endpoint {tag}: HTTP/{version} failed ({e}), falling back"
                        ),
                    );
                }
                last_err = e;
            }
            Err(_) => {
                last_err = msg(format!(
                    "masque-client endpoint {tag}: HTTP/{version} connect timeout"
                ));
                if version > 1 && !disable_fallback {
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("endpoint", "masque-client", tag),
                        format!(
                            "masque-client endpoint {tag}: HTTP/{version} timed out, falling back"
                        ),
                    );
                }
            }
        }
    }
    Err(last_err)
}

/// connection_rotation_interval (option/http.go, embedded
/// in the masque client): the pooled HTTP/2/3 connection
/// stops taking new tunnels once the interval old
/// (http2client rotateAt / client_h3.go acquire); the
/// live tunnel stream is never rotated mid-session. The
/// pool (pool.rs) is per endpoint supervisor: reconnects
/// reuse a live pooled connection, a transport failure
/// on a reused connection evicts it and redials once
/// within the same attempt, and version 1 is never
/// pooled (parse rejects the field there).
///
/// Reconnect supervisor (transport/masque pool.go): owns the
/// stack packet channels across sessions, enforces route
/// advertisements in both directions, synthesizes ICMP errors
/// for enforcement/disconnect drops, and redials with
/// exponential backoff when a session ends. Peer route state
/// is retained across reconnects until the peer advertises a
/// superseding set; a reconnect must retain the stack's
/// addresses or it counts as a failed attempt.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_client_supervisor(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueClientOptions,
    pool: SharedPool,
    first: ClientConnection,
    local_addresses: Vec<(IpAddr, u8)>,
    mtu: usize,
    mut packet_out_rx: mpsc::Receiver<Vec<u8>>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    preferred: Arc<ClientPreferredState>,
) {
    let log_tag = common::instance_log_tag("endpoint", "masque-client", &tag);
    let local_routes = advertised_route_ranges(&options.advertise_routes);
    let mut peer_routes: Option<Vec<RouteRange>> = None;
    let mut backoff = ReconnectBackoff::new();
    let mut limiter = IcmpRateLimiter::new();
    let mut pending: Option<ClientConnection> = Some(first);
    // Reconnects request the stack's addresses explicitly so
    // server assignment cannot silently move the endpoint.
    let mut reconnect_options = options.clone();
    if reconnect_options.address.is_empty() {
        reconnect_options.address = local_addresses
            .iter()
            .map(|(ip, bits)| format!("{ip}/{bits}"))
            .collect();
        reconnect_options.address_mode.clear();
    }
    loop {
        let connection = match pending.take() {
            Some(connection) => connection,
            None => {
                match connect_client_with_fallback(
                    engine.clone(),
                    &tag,
                    &reconnect_options,
                    pool.clone(),
                )
                .await
                {
                    Ok(connection) => {
                        let assigned: HashSet<IpAddr> =
                            connection.addresses.iter().map(|(ip, _)| *ip).collect();
                        let wanted: HashSet<IpAddr> =
                            local_addresses.iter().map(|(ip, _)| *ip).collect();
                        if assigned != wanted {
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &log_tag,
                                format!(
                                    "masque-client endpoint {tag}: reconnect assigned {assigned:?}, want {wanted:?}; retrying"
                                ),
                            );
                            connection.close();
                            let delay = backoff.next_delay(None);
                            if !wait_reconnect(delay, &mut packet_out_rx, &inner_tx, &mut limiter)
                                .await
                            {
                                return;
                            }
                            continue;
                        }
                        engine.log_tagged(
                            common::LogLevel::Info,
                            &log_tag,
                            format!("masque-client endpoint {tag}: reconnected"),
                        );
                        connection
                    }
                    Err(e) => {
                        let delay = backoff.next_delay(None);
                        engine.log_tagged(
                            common::LogLevel::Warn,
                            &log_tag,
                            format!(
                                "masque-client endpoint {tag}: reconnect failed ({e}), retrying in {delay:?}"
                            ),
                        );
                        if !wait_reconnect(delay, &mut packet_out_rx, &inner_tx, &mut limiter).await
                        {
                            return;
                        }
                        continue;
                    }
                }
            }
        };
        if connection.initial_peer_routes.is_some() {
            peer_routes = connection.initial_peer_routes.clone();
            *preferred.routes.lock().unwrap() = peer_routes.clone();
        }
        let session_start = Instant::now();
        let ClientConnection {
            addresses: _,
            packet_tx,
            mut inbound_rx,
            mut event_rx,
            mut closed_rx,
            initial_peer_routes: _,
            tasks,
            close,
        } = connection;
        // Route advertisements that arrived before the stack /
        // supervisor started take effect before any packet is
        // forwarded on this session.
        let mut malformed: Option<CoreError> = None;
        while let Ok(event) = event_rx.try_recv() {
            if let CapsuleEvent::Routes(routes) = event {
                match routes {
                    Ok(routes) => {
                        *preferred.routes.lock().unwrap() = Some(routes.clone());
                        peer_routes = Some(routes);
                    }
                    Err(e) => malformed = Some(e),
                }
            }
        }
        if malformed.is_none() {
            preferred
                .ready
                .store(true, std::sync::atomic::Ordering::SeqCst);
            'session: loop {
                tokio::select! {
                    packet = packet_out_rx.recv() => {
                        let Some(packet) = packet else {
                            preferred
                                .ready
                                .store(false, std::sync::atomic::Ordering::SeqCst);
                            if let Some(close) = close {
                                close();
                            }
                            for task in tasks {
                                task.abort();
                            }
                            return;
                        };
                        match client_outbound_verdict(
                            &packet,
                            &local_addresses,
                            &local_routes,
                            &peer_routes,
                            mtu,
                        ) {
                            PacketVerdict::Forward => {
                                match packet_tx.try_send(packet) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(_)) => {}
                                    Err(mpsc::error::TrySendError::Closed(_)) => break 'session,
                                }
                            }
                            PacketVerdict::Drop => {}
                            PacketVerdict::Reject(kind) => {
                                if let Some(error) =
                                    limiter.synthesize(&packet, None, kind)
                                {
                                    let _ = inner_tx.try_send(error);
                                }
                            }
                        }
                    }
                    packet = inbound_rx.recv() => {
                        let Some(packet) = packet else { break 'session };
                        match client_inbound_verdict(
                            &packet,
                            &local_addresses,
                            &local_routes,
                            mtu,
                        ) {
                            PacketVerdict::Forward => {
                                let _ = inner_tx.try_send(packet);
                            }
                            PacketVerdict::Drop => {}
                            PacketVerdict::Reject(kind) => {
                                let error_src = netstack::stack::parse_ip(&packet)
                                    .and_then(|parsed| {
                                        local_addresses
                                            .iter()
                                            .map(|(ip, _)| *ip)
                                            .find(|ip| ip.is_ipv6() == parsed.src.is_ipv6())
                                    });
                                if let Some(error) =
                                    limiter.synthesize(&packet, error_src, kind)
                                {
                                    let _ = packet_tx.try_send(error);
                                }
                            }
                        }
                    }
                    event = event_rx.recv() => {
                        match event {
                            Some(CapsuleEvent::Routes(Ok(routes))) => {
                                // Each advertisement supersedes
                                // the previous set (RFC 9484
                                // §4.7.3), including an empty one.
                                *preferred.routes.lock().unwrap() =
                                    Some(routes.clone());
                                peer_routes = Some(routes);
                            }
                            Some(CapsuleEvent::Routes(Err(e))) => {
                                malformed = Some(e);
                                break 'session;
                            }
                            Some(_) => {}
                            None => break 'session,
                        }
                    }
                    _ = closed_rx.recv() => break 'session,
                }
            }
        }
        preferred
            .ready
            .store(false, std::sync::atomic::Ordering::SeqCst);
        if let Some(close) = close {
            close();
        }
        for task in tasks {
            task.abort();
        }
        let uptime = session_start.elapsed();
        let delay = backoff.next_delay(Some(uptime));
        match &malformed {
            Some(e) => engine.log_tagged(
                common::LogLevel::Warn,
                &log_tag,
                format!(
                    "masque-client endpoint {tag}: malformed route advertisement ({e}), reconnecting in {delay:?}"
                ),
            ),
            None => engine.log_tagged(
                common::LogLevel::Warn,
                &log_tag,
                format!(
                    "masque-client endpoint {tag}: session closed after {uptime:?}, reconnecting in {delay:?}"
                ),
            ),
        }
        if !wait_reconnect(delay, &mut packet_out_rx, &inner_tx, &mut limiter).await {
            return;
        }
    }
}

/// Backoff wait between sessions: outbound packets are dropped
/// with a synthesized ICMP no-route error rather than queued
/// stale. Returns false when the stack side closed.
pub(super) async fn wait_reconnect(
    delay: Duration,
    packet_out_rx: &mut mpsc::Receiver<Vec<u8>>,
    inner_tx: &mpsc::Sender<Vec<u8>>,
    limiter: &mut IcmpRateLimiter,
) -> bool {
    let deadline = tokio::time::Instant::now() + delay;
    loop {
        tokio::select! {
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else { return false };
                if let Some(error) =
                    limiter.synthesize(&packet, None, IcmpErrorKind::NoRoute)
                {
                    let _ = inner_tx.try_send(error);
                }
            }
            _ = tokio::time::sleep_until(deadline) => return true,
        }
    }
}

pub(super) async fn connect_client_attempt(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueClientOptions,
    pool: SharedPool,
) -> Result<ClientConnection, CoreError> {
    let mut options = options;
    let warp_enabled = options.warp.as_ref().is_some_and(|w| w.enabled);
    if warp_enabled {
        // SBR warp{} shorthand = cf-connect-ip with Cloudflare
        // headers, no capsule context ID, static addresses.
        options.protocol = "cf-connect-ip".into();
        options.disable_capsule_context_id = true;
        if options.path.is_empty() {
            options.path = "/".into();
        }
        for (name, value) in [
            ("Host", "cloudflareaccess.com"),
            ("Cf-Connect-Proto", "cf-connect-ip"),
            ("Pq-Enabled", "false"),
        ] {
            if !options
                .headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(name))
            {
                options.headers.push((name.into(), value.into()));
            }
        }
        let warp = options.warp.clone().unwrap();
        let mut tls = options.tls.clone().unwrap_or_default();
        tls.enabled = true;
        if tls.client_certificate.is_empty() && tls.client_key.is_empty() {
            // Self-signed client certificate from the warp EC key
            // (ui_warp.go enrollment shape).
            let private_key_pem = normalize_warp_private_key(&warp.private_key)?;
            let key_pair = rcgen::KeyPair::from_pem(&private_key_pem)
                .map_err(|e| msg(format!("masque-client warp private_key: {e}")))?;
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
                .map_err(|e| msg(format!("masque-client warp cert: {e}")))?;
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "warp");
            let cert = params
                .self_signed(&key_pair)
                .map_err(|e| msg(format!("masque-client warp cert: {e}")))?;
            tls.client_certificate = vec![cert.pem()];
            tls.client_key = vec![private_key_pem];
        }
        if tls.server_name.is_none() {
            tls.server_name = Some("consumer-masque.cloudflareclient.com".into());
        }
        if !warp.peer_public_key.trim().is_empty() {
            // SPKI pin: SHA256 of the DER SubjectPublicKeyInfo
            // (PEM PUBLIC KEY or base64 DER).
            let der = if warp.peer_public_key.contains("BEGIN") {
                let body: String = warp
                    .peer_public_key
                    .lines()
                    .filter(|line| !line.contains("-----"))
                    .collect();
                base64_decode(body.trim())
            } else {
                base64_decode(warp.peer_public_key.trim())
            }
            .ok_or_else(|| msg("masque-client warp peer_public_key: invalid base64"))?;
            use sha2::Digest;
            let pin = base64_encode(&sha2::Sha256::digest(&der));
            if !tls.certificate_public_key_sha256.contains(&pin) {
                tls.certificate_public_key_sha256.push(pin);
            }
        }
        options.tls = Some(tls);
    }
    if options.version == 2 {
        return connect_client_http2(engine, tag, options, pool).await;
    }
    if options.version == 1 {
        return connect_client_http1(engine, tag, options).await;
    }
    // Pooled connection first; a transport failure on a
    // reused connection evicts it and redials once inside
    // the same attempt, so a half-dead pooled connection
    // costs no extra backoff round.
    let mut pooled = pool.lock().await.take_h3();
    loop {
        let was_pooled = pooled.is_some();
        let entry = match pooled.take() {
            Some(entry) => entry,
            None => dial_h3(engine.clone(), &tag, &options).await?,
        };
        match connect_h3_tunnel(entry, &tag, &options).await {
            Ok((connection, entry)) => {
                pool.lock().await.put_h3(entry);
                return Ok(connection);
            }
            Err((_e, entry, true)) if was_pooled => {
                drop(entry);
                continue;
            }
            Err((e, entry, transport)) => {
                if !transport {
                    pool.lock().await.put_h3(entry);
                }
                return Err(e);
            }
        }
    }
}

/// Dial a fresh HTTP/3 connection for the pool: QUIC +
/// control streams + datagram router. Tunnel streams are
/// opened on it by `connect_h3_tunnel`, possibly several
/// times across reconnects.
async fn dial_h3(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: &MasqueClientOptions,
) -> Result<PooledH3, CoreError> {
    let ips = engine
        .resolve_server(
            &options.server,
            options.common.domain_resolver.as_ref(),
            tag,
        )
        .await?;
    let ip = ips.first().copied().ok_or_else(|| {
        msg(format!(
            "masque-client endpoint {tag}: server did not resolve"
        ))
    })?;
    let addr = SocketAddr::new(ip, options.server_port);
    let mut tls = options.tls.clone().unwrap_or_default();
    tls.enabled = true;
    if tls.alpn.is_empty() {
        tls.alpn = vec!["h3".to_string()];
    }
    let tls_config =
        tls::tls::tls_client_config(&tls, &options.server, Some(&[&rustls::version::TLS13]))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
            .map_err(|e| msg(format!("masque-client tls: {e}")))?,
    ));
    client_config.transport_config(Arc::new(transport_config(
        &options.quic,
        &options.h3_congestion_control,
    )));
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let runtime = quinn::default_runtime().ok_or_else(|| msg("masque-client: no runtime"))?;
    let socket: Arc<dyn quinn::AsyncUdpSocket> = if let Some(detour) = &options.common.detour {
        let leaf = engine.resolve_group_network(detour, 0, "udp")?;
        let dst = common::UdpAddr::new(ip.to_string(), options.server_port);
        let conn = Box::pin(engine.listen_packet_leaf(&leaf, &dst, tag, 0)).await?;
        Arc::new(quic::quic::PacketConnSocket::new(conn, bind))
    } else {
        Arc::new(quic::quic::UdpSocketWrapper::new(Arc::new(
            net::bind_udp(bind).await?,
        )))
    };
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .map_err(|e| msg(format!("masque-client: {e}")))?;
    endpoint.set_default_client_config(client_config);
    let server_name = tls
        .server_name
        .clone()
        .unwrap_or_else(|| options.server.clone());
    let conn = endpoint
        .connect(addr, &server_name)
        .map_err(|e| msg(format!("masque-client: {e}")))?
        .await
        .map_err(|e| msg(format!("masque-client connect: {e}")))?;
    let qpack = open_control_streams(&conn).await?;
    Ok(PooledH3::new(conn, qpack, endpoint))
}

/// Open one CONNECT-IP tunnel stream on a pooled HTTP/3
/// connection. On failure the entry is handed back with a
/// flag telling whether the failure was transport-level
/// (connection suspect: evict) or tunnel-level (refused /
/// no address: connection healthy, keep pooled).
#[allow(clippy::result_large_err)] // cold path; the pooled entry moves back to the caller
async fn connect_h3_tunnel(
    entry: PooledH3,
    tag: &str,
    options: &MasqueClientOptions,
) -> Result<(ClientConnection, PooledH3), (CoreError, PooledH3, bool)> {
    let conn = entry.conn.clone();
    let qpack = entry.qpack.clone();
    let warp_enabled = options.warp.as_ref().is_some_and(|w| w.enabled);
    let server_name = options
        .tls
        .as_ref()
        .and_then(|tls| tls.server_name.clone())
        .unwrap_or_else(|| options.server.clone());
    let (send, recv) = match conn.open_bi().await {
        Ok(pair) => pair,
        Err(e) => return Err((msg(format!("masque-client open stream: {e}")), entry, true)),
    };
    let stream_id = send.id().index() * 4;
    let mut headers: Vec<(String, String)> = vec![
        (":method".into(), "CONNECT".into()),
        (
            ":protocol".into(),
            if options.protocol.is_empty() {
                "connect-ip".into()
            } else {
                options.protocol.clone()
            },
        ),
        (":scheme".into(), "https".into()),
        (
            ":authority".into(),
            // badhttp.FormatHostPort(SNI, port, 443)
            // (official b4ea548 authority unification).
            common::format_host_port(&server_name, options.server_port, 443),
        ),
        (":path".into(), expand_path(&options.path)),
        ("capsule-protocol".into(), "?1".into()),
    ];
    if !options.username.is_empty() || !options.password.is_empty() {
        headers.push((
            "authorization".into(),
            format!(
                "Basic {}",
                base64_encode(format!("{}:{}", options.username, options.password).as_bytes())
            ),
        ));
    }
    headers.extend(options.headers.iter().cloned());
    let session = Arc::new(Session {
        conn: conn.clone(),
        stream_id,
        send: Arc::new(Mutex::new(send)),
        include_context_id: options.include_context_id(),
    });
    if let Err(e) = session
        .send
        .lock()
        .await
        .write_all(&h3_frame(FRAME_HEADERS, &qpack_encode(&headers)))
        .await
    {
        return Err((
            msg(format!("masque-client write request: {e}")),
            entry,
            true,
        ));
    }
    let mut reader = FrameReader {
        recv,
        buf: Vec::new(),
        qpack,
        stream_id,
    };
    let response = match tokio::time::timeout(Duration::from_secs(15), reader.read_headers()).await
    {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => return Err((e, entry, true)),
        Err(_) => return Err((msg("masque-client: response timeout"), entry, true)),
    };
    let status = response
        .iter()
        .find(|(name, _)| name == ":status")
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    if status != "200" {
        // The connection is healthy; only this tunnel was
        // refused, so the entry returns to the pool.
        let _ = session.send.lock().await.reset(0u32.into());
        return Err((
            msg(format!(
                "masque-client endpoint {tag}: unexpected status {status}"
            )),
            entry,
            false,
        ));
    }
    // Request configured addresses (or let the server assign).
    let requested = parse_addresses(&options.address);
    if !requested.is_empty() && options.address_mode != "static" && !warp_enabled {
        let addresses: Vec<(u64, IpAddr, u8)> = requested
            .iter()
            .enumerate()
            .map(|(i, (ip, bits))| (i as u64, *ip, *bits))
            .collect();
        if let Err(e) = session
            .write_capsules(&address_capsule(CAPSULE_ADDRESS_REQUEST, &addresses))
            .await
        {
            return Err((e, entry, true));
        }
    }
    if let Some(routes) = advertised_route_ranges(&options.advertise_routes) {
        if let Err(e) = session.write_capsules(&route_capsule_ranges(&routes)).await {
            return Err((e, entry, true));
        }
    }
    // Wait briefly for ADDRESS_ASSIGN when no address configured,
    // collecting any route advertisement sent alongside it.
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (capsule_tx, mut capsule_rx) = mpsc::channel::<CapsuleEvent>(64);
    let (closed_tx, closed_rx) = mpsc::channel::<()>(4);
    let (inner_buffer_tx, inner_buffer_rx) = mpsc::channel::<Vec<u8>>(1024);
    let tasks = spawn_session_pumps(
        session.clone(),
        entry.router.clone(),
        reader,
        inner_buffer_tx,
        packet_out_rx,
        capsule_tx,
        closed_tx,
    );
    let mut addresses = requested.clone();
    let mut initial_peer_routes = None;
    if addresses.is_empty() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while addresses.is_empty() && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout_at(deadline, capsule_rx.recv()).await {
                Ok(Some(CapsuleEvent::AddressAssign(assigned))) => {
                    addresses.extend(assigned);
                }
                Ok(Some(CapsuleEvent::Routes(routes))) => match routes {
                    Ok(routes) => initial_peer_routes = Some(routes),
                    Err(e) => {
                        entry.router.unregister(stream_id / 4);
                        let _ = session.send.lock().await.reset(0u32.into());
                        for task in tasks {
                            task.abort();
                        }
                        return Err((e, entry, false));
                    }
                },
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    }
    if addresses.is_empty() {
        entry.router.unregister(stream_id / 4);
        let _ = session.send.lock().await.reset(0u32.into());
        for task in tasks {
            task.abort();
        }
        return Err((
            msg(format!(
                "masque-client endpoint {tag}: no address assigned (configure address or server assignment)"
            )),
            entry,
            false,
        ));
    }
    // Session teardown resets only this tunnel stream and
    // unregisters its datagram route; the pooled connection
    // stays up for the next reconnect.
    let close_router = entry.router.clone();
    let close_send = session.send.clone();
    Ok((
        ClientConnection {
            addresses,
            packet_tx: packet_out_tx,
            inbound_rx: inner_buffer_rx,
            event_rx: capsule_rx,
            closed_rx,
            initial_peer_routes,
            tasks,
            close: Some(Box::new(move || {
                close_router.unregister(stream_id / 4);
                runtime::spawn_scoped(async move {
                    let _ = close_send.lock().await.reset(0u32.into());
                });
            })),
        },
        entry,
    ))
}

/// HTTP/2 CONNECT-IP client (version 2; http2_connect_mode plain
/// for cf-connect-ip, extended otherwise). Capsule protocol over
/// the CONNECT stream DATA frames; datagrams as DATAGRAM capsules.
pub(super) async fn connect_client_http2(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueClientOptions,
    pool: SharedPool,
) -> Result<ClientConnection, CoreError> {
    // Pooled connection first, one evict-and-redial on a
    // transport failure (same contract as HTTP/3).
    let mut pooled = pool.lock().await.take_h2();
    loop {
        let was_pooled = pooled.is_some();
        let entry = match pooled.take() {
            Some(entry) => entry,
            None => dial_h2(engine.clone(), &tag, &options).await?,
        };
        match connect_h2_tunnel(entry, &tag, &options).await {
            Ok((connection, entry)) => {
                pool.lock().await.put_h2(entry);
                return Ok(connection);
            }
            Err((_e, entry, true)) if was_pooled => {
                drop(entry);
                continue;
            }
            Err((e, entry, transport)) => {
                if !transport {
                    pool.lock().await.put_h2(entry);
                }
                return Err(e);
            }
        }
    }
}

/// Dial a fresh HTTP/2 connection for the pool (TLS +
/// h2 handshake); tunnel streams are opened on it by
/// `connect_h2_tunnel`, possibly several times across
/// reconnects.
async fn dial_h2(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: &MasqueClientOptions,
) -> Result<PooledH2, CoreError> {
    // HTTP/2 requires TLS (official); without it the attempt
    // fails and version fallback may try HTTP/1.1 plain.
    let mut tls = options
        .tls
        .clone()
        .filter(|tls| tls.enabled)
        .ok_or_else(|| msg(format!("masque-client endpoint {tag}: HTTP/2 requires TLS")))?;
    if tls.alpn.is_empty() {
        tls.alpn = vec!["h2".to_string()];
    }
    let target = common::Target {
        host: options.server.clone(),
        port: options.server_port,
        network: "tcp".into(),
        inbound: tag.to_string(),
        meta: Default::default(),
    };
    let stream = engine
        .dial_resolved_server(
            options.common.detour.as_deref(),
            options.common.domain_resolver.as_ref(),
            &target,
        )
        .await?;
    let tls_stream = tls::tls::tls_wrap(stream, &tls, &options.server).await?;
    let mut builder = h2::client::Builder::new();
    apply_h2_tuning_client(&mut builder, &options.quic);
    let (send_request, connection) = builder
        .handshake(tls_stream)
        .await
        .map_err(|e| msg(format!("masque-client h2: {e}")))?;
    let connection_task = runtime::spawn_scoped(async move {
        let _ = connection.await;
    });
    Ok(PooledH2::new(send_request, connection_task))
}

/// Open one CONNECT-IP tunnel stream on a pooled HTTP/2
/// connection; failure classification matches
/// `connect_h3_tunnel` (transport = evict, tunnel-level =
/// keep pooled).
async fn connect_h2_tunnel(
    entry: PooledH2,
    tag: &str,
    options: &MasqueClientOptions,
) -> Result<(ClientConnection, PooledH2), (CoreError, PooledH2, bool)> {
    let plain = options.http2_connect_mode == "plain"
        || options.protocol == "cf-connect-ip"
        || options.warp.as_ref().is_some_and(|w| w.enabled);
    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!(
            "https://{}:{}{}",
            options.server,
            options.server_port,
            expand_path(&options.path)
        ));
    if !plain {
        // Extended CONNECT :protocol pseudo-header via the h2
        // Protocol extension (http crate rejects pseudo names).
        request = request.extension(h2::ext::Protocol::from_static(
            if options.protocol.is_empty() {
                "connect-ip"
            } else {
                // Protocol::from_static needs &'static; leak is
                // bounded by config lifetime in practice, but use
                // the two known values instead.
                match options.protocol.as_str() {
                    "cf-connect-ip" => "cf-connect-ip",
                    _ => "connect-ip",
                }
            },
        ));
    }
    request = request.header("capsule-protocol", "?1");
    for (name, value) in &options.headers {
        request = request.header(name.as_str(), value.as_str());
    }
    if !options.username.is_empty() || !options.password.is_empty() {
        request = request.header(
            "authorization",
            format!(
                "Basic {}",
                base64_encode(format!("{}:{}", options.username, options.password).as_bytes())
            ),
        );
    }
    let request = match request.body(()) {
        Ok(request) => request,
        Err(e) => return Err((msg(format!("masque-client request: {e}")), entry, false)),
    };
    // A pooled connection may have died or taken GOAWAY
    // since the last tunnel; poll_ready surfaces that
    // before the request is written.
    let mut send_request = entry.send_request.clone();
    if let Err(e) = std::future::poll_fn(|cx| send_request.poll_ready(cx)).await {
        return Err((msg(format!("masque-client h2 ready: {e}")), entry, true));
    }
    let (response, mut send_stream) = match send_request.send_request(request, false) {
        Ok(pair) => pair,
        Err(e) => return Err((msg(format!("masque-client h2 send: {e}")), entry, true)),
    };
    let response = match tokio::time::timeout(Duration::from_secs(15), response).await {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => return Err((msg(format!("masque-client h2 response: {e}")), entry, true)),
        Err(_) => return Err((msg("masque-client: response timeout"), entry, true)),
    };
    if response.status() != http::StatusCode::OK {
        send_stream.send_reset(h2::Reason::CANCEL);
        return Err((
            msg(format!(
                "masque-client endpoint {tag}: unexpected status {}",
                response.status()
            )),
            entry,
            false,
        ));
    }
    let mut recv_stream = response.into_body();
    let include_context_id = options.include_context_id();
    let requested = parse_addresses(&options.address);
    if !requested.is_empty() && options.address_mode != "static" {
        let addresses: Vec<(u64, IpAddr, u8)> = requested
            .iter()
            .enumerate()
            .map(|(i, (ip, bits))| (i as u64, *ip, *bits))
            .collect();
        if let Err(e) = send_stream.send_data(
            bytes::Bytes::from(address_capsule(CAPSULE_ADDRESS_REQUEST, &addresses)),
            false,
        ) {
            return Err((msg(format!("masque-client capsule: {e}")), entry, true));
        }
    }
    if let Some(routes) = advertised_route_ranges(&options.advertise_routes) {
        if let Err(e) =
            send_stream.send_data(bytes::Bytes::from(route_capsule_ranges(&routes)), false)
        {
            return Err((msg(format!("masque-client capsule: {e}")), entry, true));
        }
    }
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (inner_buffer_tx, inner_buffer_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (event_tx, mut event_rx) = mpsc::channel::<CapsuleEvent>(64);
    let (closed_tx, closed_rx) = mpsc::channel::<()>(4);
    // Outbound packets as DATAGRAM capsules.
    let closed_out = closed_tx.clone();
    let outbound_task = runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            let mut payload = Vec::new();
            if include_context_id {
                put_varint(&mut payload, 0);
            }
            payload.extend_from_slice(&packet);
            // Wait for h2 flow-control capacity instead of
            // queueing datagrams inside the h2 crate beyond
            // the peer window (unbounded against a slow peer).
            if !transport::h2_send_data(
                &mut send_stream,
                bytes::Bytes::from(capsule(CAPSULE_DATAGRAM, &payload)),
            )
            .await
            {
                let _ = closed_out.try_send(());
                break;
            }
        }
    });
    // Inbound capsules; ADDRESS_ASSIGN fills addresses when
    // needed, ROUTE_ADVERTISEMENT goes to the supervisor.
    let inbound_task = runtime::spawn_scoped(async move {
        let mut pending: Vec<u8> = Vec::new();
        while let Some(chunk) = recv_stream.data().await {
            let Ok(chunk) = chunk else { break };
            let _ = recv_stream.flow_control().release_capacity(chunk.len());
            pending.extend_from_slice(&chunk);
            // Oversize capsule: close the stream (the
            // supervisor reconnects) instead of buffering.
            let Ok(capsules) = drain_capsules(&mut pending) else {
                break;
            };
            for (capsule_type, payload) in capsules {
                if capsule_type == CAPSULE_DATAGRAM {
                    if include_context_id {
                        if let Some((context_id, used)) = get_varint(&payload) {
                            if context_id == 0 {
                                let _ = inner_buffer_tx.send(payload[used..].to_vec()).await;
                            }
                        }
                    } else {
                        let _ = inner_buffer_tx.send(payload).await;
                    }
                } else if let Some(event) = capsule_event(capsule_type, &payload) {
                    let _ = event_tx.send(event).await;
                }
            }
        }
        let _ = closed_tx.try_send(());
    });
    let mut addresses = requested;
    let mut initial_peer_routes = None;
    if addresses.is_empty() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while addresses.is_empty() && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout_at(deadline, event_rx.recv()).await {
                Ok(Some(CapsuleEvent::AddressAssign(assigned))) => {
                    addresses.extend(assigned);
                }
                Ok(Some(CapsuleEvent::Routes(routes))) => match routes {
                    Ok(routes) => initial_peer_routes = Some(routes),
                    Err(e) => {
                        outbound_task.abort();
                        inbound_task.abort();
                        return Err((e, entry, false));
                    }
                },
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    }
    if addresses.is_empty() {
        outbound_task.abort();
        inbound_task.abort();
        return Err((
            msg(format!(
                "masque-client endpoint {tag}: no address assigned (configure address or server assignment)"
            )),
            entry,
            false,
        ));
    }
    // The connection driver task lives in the pooled
    // entry, not in the session tasks: aborting the
    // session pumps resets this stream and leaves the
    // pooled connection up for the next reconnect.
    Ok((
        ClientConnection {
            addresses,
            packet_tx: packet_out_tx,
            inbound_rx: inner_buffer_rx,
            event_rx,
            closed_rx,
            initial_peer_routes,
            tasks: vec![outbound_task, inbound_task],
            close: None,
        },
        entry,
    ))
}

/// HTTP/1.1 CONNECT-IP client (version 1): CONNECT upgrade,
/// capsule protocol over the raw stream.
pub(super) async fn connect_client_http1(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueClientOptions,
) -> Result<ClientConnection, CoreError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let target = common::Target {
        host: options.server.clone(),
        port: options.server_port,
        network: "tcp".into(),
        inbound: tag.clone(),
        meta: Default::default(),
    };
    let stream = engine
        .dial_resolved_server(
            options.common.detour.as_deref(),
            options.common.domain_resolver.as_ref(),
            &target,
        )
        .await?;
    // Plain HTTP/1.1 when TLS is not configured/enabled.
    let mut tls_stream: common::BoxStream = match options.tls.clone().filter(|tls| tls.enabled) {
        Some(mut tls) => {
            if tls.alpn.is_empty() {
                tls.alpn = vec!["http/1.1".to_string()];
            }
            tls::tls::tls_wrap(stream, &tls, &options.server).await?
        }
        None => stream,
    };
    let protocol = if options.protocol.is_empty() {
        "connect-ip"
    } else {
        &options.protocol
    };
    let authority_host = options
        .tls
        .as_ref()
        .filter(|tls| tls.enabled)
        .and_then(|tls| tls.server_name.as_deref())
        .filter(|name| !name.is_empty())
        .unwrap_or(&options.server);
    let authority = common::format_host_port(
        authority_host,
        options.server_port,
        if options.tls.as_ref().is_some_and(|tls| tls.enabled) {
            443
        } else {
            80
        },
    );
    let mut request = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: {protocol}\r\nCapsule-Protocol: ?1\r\n",
        expand_path(&options.path),
    );
    if !options.username.is_empty() || !options.password.is_empty() {
        request.push_str(&format!(
            "Authorization: Basic {}\r\n",
            base64_encode(format!("{}:{}", options.username, options.password).as_bytes())
        ));
    }
    for (name, value) in &options.headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    tls_stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| msg(format!("masque-client write request: {e}")))?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let n = tls_stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(msg("masque-client: empty response"));
            }
            head.extend_from_slice(&chunk[..n]);
            if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<usize, CoreError>(pos + 4);
            }
            if head.len() > 64 * 1024 {
                return Err(msg("masque-client: response head too large"));
            }
        }
    })
    .await
    .map_err(|_| msg("masque-client: response timeout"))??;
    let status_line = String::from_utf8_lossy(&head[..head_end])
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    if !status_line.contains(" 101") && !status_line.contains(" 200") {
        return Err(msg(format!(
            "masque-client endpoint {tag}: unexpected status: {status_line}"
        )));
    }
    let leftover = head[head_end..].to_vec();
    let include_context_id = options.include_context_id();
    let requested = parse_addresses(&options.address);
    let (mut read_half, mut write_half) = tokio::io::split(tls_stream);
    if !requested.is_empty() && options.address_mode != "static" {
        let addresses: Vec<(u64, IpAddr, u8)> = requested
            .iter()
            .enumerate()
            .map(|(i, (ip, bits))| (i as u64, *ip, *bits))
            .collect();
        write_half
            .write_all(&address_capsule(CAPSULE_ADDRESS_REQUEST, &addresses))
            .await
            .map_err(|e| msg(format!("masque-client capsule: {e}")))?;
    }
    if let Some(routes) = advertised_route_ranges(&options.advertise_routes) {
        write_half
            .write_all(&route_capsule_ranges(&routes))
            .await
            .map_err(|e| msg(format!("masque-client capsule: {e}")))?;
    }
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (closed_tx, closed_rx) = mpsc::channel::<()>(4);
    let closed_out = closed_tx.clone();
    let outbound_task = runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            if write_half
                .write_all(&capsule_datagram(&packet, include_context_id))
                .await
                .is_err()
            {
                let _ = closed_out.try_send(());
                break;
            }
        }
    });
    let (inner_buffer_tx, inner_buffer_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (event_tx, mut event_rx) = mpsc::channel::<CapsuleEvent>(64);
    let inbound_task = runtime::spawn_scoped(async move {
        let mut pending = leftover;
        let mut buf = vec![0u8; 16384];
        // Oversize capsule exits the loop (stream close).
        while let Ok(capsules) = drain_capsules(&mut pending) {
            for (capsule_type, payload) in capsules {
                if capsule_type == CAPSULE_DATAGRAM {
                    if include_context_id {
                        if let Some((context_id, used)) = get_varint(&payload) {
                            if context_id == 0 {
                                let _ = inner_buffer_tx.send(payload[used..].to_vec()).await;
                            }
                        }
                    } else {
                        let _ = inner_buffer_tx.send(payload).await;
                    }
                } else if let Some(event) = capsule_event(capsule_type, &payload) {
                    let _ = event_tx.send(event).await;
                }
            }
            match read_half.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => pending.extend_from_slice(&buf[..n]),
            }
        }
        let _ = closed_tx.try_send(());
    });
    let mut addresses = requested;
    let mut initial_peer_routes = None;
    if addresses.is_empty() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while addresses.is_empty() && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout_at(deadline, event_rx.recv()).await {
                Ok(Some(CapsuleEvent::AddressAssign(assigned))) => {
                    addresses.extend(assigned);
                }
                Ok(Some(CapsuleEvent::Routes(routes))) => {
                    initial_peer_routes = Some(routes?);
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    }
    if addresses.is_empty() {
        outbound_task.abort();
        inbound_task.abort();
        return Err(msg(format!(
            "masque-client endpoint {tag}: no address assigned (configure address or server assignment)"
        )));
    }
    Ok(ClientConnection {
        addresses,
        packet_tx: packet_out_tx,
        inbound_rx: inner_buffer_rx,
        event_rx,
        closed_rx,
        initial_peer_routes,
        tasks: vec![outbound_task, inbound_task],
        close: None,
    })
}
