//! Split from `cert_provider.rs` (layout batch 4, pure move).

use super::*;

// ----------------------------------------------------------------
// Challenge listeners (http-01 / tls-alpn-01 alternative ports)
// ----------------------------------------------------------------

impl ProviderState {
    /// Start http-01 / alternative tls-alpn-01 listeners once
    /// (certmagic challenge servers). Bind failure is logged
    /// and issuance continues with remaining challenge types,
    /// as certmagic does when a challenge port is taken.
    pub(super) fn ensure_challenge_listeners(self: &Arc<Self>, engine: &Arc<ServiceManager>) {
        let mut started = self.listeners_started.lock().unwrap();
        if *started || self.options.provider_type != "acme" || self.options.dns01.is_some() {
            return;
        }
        *started = true;
        if !self.options.disable_http_challenge {
            let port = if self.options.alternative_http_port != 0 {
                self.options.alternative_http_port
            } else {
                80
            };
            let tokens = self.http_tokens.clone();
            let admission = self.challenge_admission.clone();
            let engine = Arc::downgrade(engine);
            let log_tag = common::instance_log_tag(
                "certificate-provider",
                &self.options.provider_type,
                &self.options.tag,
            );
            runtime::spawn_scoped(async move {
                let listener = match bind_dual_stack(port).await {
                    Ok(listener) => listener,
                    Err(error) => {
                        if let Some(engine) = engine.upgrade() {
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &log_tag,
                                format!("acme: http-01 challenge listener on port {port}: {error}"),
                            );
                        }
                        return;
                    }
                };
                loop {
                    let accepted = tokio::select! {
                        accepted = listener.accept() => accepted,
                        _ = tokio::time::sleep(Duration::from_secs(60)) => {
                            if engine.upgrade().is_none() {
                                break;
                            }
                            continue;
                        }
                    };
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let tokens = tokens.clone();
                    let admission = admission.clone();
                    runtime::spawn_scoped(async move {
                        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                        let Ok(_permit) = admission.try_acquire_owned() else {
                            return;
                        };
                        // Read the complete request head (bounded,
                        // timed) instead of trusting one read().
                        let mut buf = Vec::new();
                        let read_head = async {
                            let mut chunk = [0u8; 4096];
                            loop {
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    return true;
                                }
                                if buf.len() > 16 * 1024 {
                                    return false;
                                }
                                match stream.read(&mut chunk).await {
                                    Ok(0) | Err(_) => return !buf.is_empty(),
                                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                }
                            }
                        };
                        if !tokio::time::timeout(Duration::from_secs(10), read_head)
                            .await
                            .unwrap_or(false)
                        {
                            return;
                        }
                        let request = String::from_utf8_lossy(&buf);
                        let path = request
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or_default()
                            .to_string();
                        let token = path
                            .strip_prefix("/.well-known/acme-challenge/")
                            .unwrap_or_default();
                        let body = tokens.lock().unwrap().get(token).cloned();
                        let response = match body {
                            Some(body) => format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            ),
                            None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        };
                        let _ = stream.write_all(response.as_bytes()).await;
                    });
                }
            });
        }
        if !self.options.disable_tls_alpn_challenge && self.options.alternative_tls_port != 0 {
            let port = self.options.alternative_tls_port;
            let state = self.clone();
            let admission = self.challenge_admission.clone();
            let engine = Arc::downgrade(engine);
            let log_tag = common::instance_log_tag(
                "certificate-provider",
                &self.options.provider_type,
                &self.options.tag,
            );
            runtime::spawn_scoped(async move {
                let listener = match bind_dual_stack(port).await {
                    Ok(listener) => listener,
                    Err(error) => {
                        if let Some(engine) = engine.upgrade() {
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &log_tag,
                                format!(
                                    "acme: tls-alpn-01 challenge listener on port {port}: {error}"
                                ),
                            );
                        }
                        return;
                    }
                };
                loop {
                    let accepted = tokio::select! {
                        accepted = listener.accept() => accepted,
                        _ = tokio::time::sleep(Duration::from_secs(60)) => {
                            if engine.upgrade().is_none() {
                                break;
                            }
                            continue;
                        }
                    };
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let state = state.clone();
                    let admission = admission.clone();
                    runtime::spawn_scoped(async move {
                        let Ok(_permit) = admission.try_acquire_owned() else {
                            return;
                        };
                        let resolver = ChallengeResolver(state);
                        let mut config = rustls::ServerConfig::builder()
                            .with_no_client_auth()
                            .with_cert_resolver(Arc::new(resolver));
                        config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
                        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
                        let _ =
                            tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                                .await;
                    });
                }
            });
        }
    }
}

pub(super) async fn bind_dual_stack(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind(("::", port)).await {
        Ok(listener) => Ok(listener),
        Err(_) => tokio::net::TcpListener::bind(("0.0.0.0", port)).await,
    }
}

pub(super) struct ChallengeResolver(pub(super) Arc<ProviderState>);

impl std::fmt::Debug for ChallengeResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeResolver").finish()
    }
}

impl rustls::server::ResolvesServerCert for ChallengeResolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        use tls::cert_provider::CertProvider as _;
        let alpn: Vec<Vec<u8>> = hello
            .alpn()
            .map(|protos| protos.map(|p| p.to_vec()).collect())
            .unwrap_or_default();
        self.0.resolve(hello.server_name(), &alpn)
    }
}

/// Self-signed tls-alpn-01 challenge certificate: SAN = domain,
/// critical acmeIdentifier extension (1.3.6.1.5.5.7.1.31) =
/// OCTET STRING of SHA-256(key authorization) (RFC 8737).
#[doc(hidden)]
pub fn tls_alpn_challenge_cert(
    domain: &str,
    key_authorization: &str,
) -> Result<Arc<rustls::sign::CertifiedKey>, CoreError> {
    let key = SigningKey::generate(KeyKind::P256)?;
    let digest = sha256(key_authorization.as_bytes());
    let now = unix_now();
    let validity = der_seq(&[
        der_tlv(0x17, format_utc_time(now - 3600).as_bytes()),
        der_tlv(0x17, format_utc_time(now + 24 * 3600).as_bytes()),
    ]);
    let san = if let Ok(ip) = domain.parse::<std::net::IpAddr>() {
        let bytes = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        der_tlv(0x87, &bytes)
    } else {
        der_tlv(0x82, domain.as_bytes())
    };
    let extensions = der_tlv(
        0xa3,
        &der_seq(&[
            der_seq(&[der_oid(&[2, 5, 29, 17]), der_tlv(0x04, &der_seq(&[san]))]),
            der_seq(&[
                der_oid(&[1, 3, 6, 1, 5, 5, 7, 1, 31]),
                der_tlv(0x01, &[0xff]),
                der_tlv(0x04, &der_tlv(0x04, &digest)),
            ]),
        ]),
    );
    let name = der_seq(&[der_tlv(
        0x31,
        &der_seq(&[der_oid(&[2, 5, 4, 3]), der_tlv(0x0c, domain.as_bytes())]),
    )]);
    let (alg, _) = key.sign_x509(b"")?;
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[1]),
        alg.clone(),
        name.clone(),
        validity,
        name,
        key.spki_der(),
        extensions,
    ]);
    let (_, signature) = key.sign_x509(&tbs)?;
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(&signature);
    let cert_der = der_seq(&[tbs, alg, der_tlv(0x03, &bit_string)]);
    certified_key(&pem_encode("CERTIFICATE", &cert_der), &key.to_pem())
}

pub(super) fn format_utc_time(unix: i64) -> String {
    // UTCTime YYMMDDHHMMSSZ via civil-from-days.
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z",
        year.rem_euclid(100)
    )
}

// ----------------------------------------------------------------
// DNS-01 solvers (libdns alidns / cloudflare / acmedns shapes)
// ----------------------------------------------------------------

pub(super) type Dns01Cleanup = Box<
    dyn FnOnce()
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CoreError>> + Send>>
        + Send,
>;

pub(super) struct Dns01Record {
    pub(super) cleanup: Option<Dns01Cleanup>,
    pub(super) engine: std::sync::Weak<ServiceManager>,
}

impl Dns01Record {
    /// Awaited cleanup with retry + log (normal obtain /
    /// propagation-failure paths).
    pub(super) async fn cleanup_async(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            run_dns01_cleanup(cleanup, self.engine.clone()).await;
        }
    }
}

pub(super) async fn run_dns01_cleanup(
    cleanup: Dns01Cleanup,
    engine: std::sync::Weak<ServiceManager>,
) {
    // FnOnce: retry needs a re-runnable delete, so the
    // closure returns the future once and retries happen
    // inside provider closures via this single attempt
    // plus caller-visible logging on failure.
    if let Err(error) = cleanup().await {
        if let Some(engine) = engine.upgrade() {
            engine.log_tagged(
                common::LogLevel::Warn,
                "certificate-provider",
                format!("acme: dns01 TXT cleanup failed: {error}"),
            );
        }
    }
}

/// RAII: propagation failure, obtain error, or future
/// cancellation all drop the record, and the TXT record
/// must be deleted on every path, not only on success.
/// Drop cannot await, so it spawns the same cleanup.
impl Drop for Dns01Record {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            if tokio::runtime::Handle::try_current().is_err() {
                return;
            }
            let engine = self.engine.clone();
            runtime::spawn_scoped(async move {
                run_dns01_cleanup(cleanup, engine).await;
            });
        }
    }
}

pub(super) async fn dns01_present(
    engine: &Arc<ServiceManager>,
    state: &Arc<ProviderState>,
    domain: &str,
    key_authorization: &str,
) -> Result<Dns01Record, CoreError> {
    let dns = state
        .options
        .dns01
        .as_ref()
        .ok_or_else(|| msg("acme: dns01 not configured"))?;
    let txt_value = b64url(&sha256(key_authorization.as_bytes()));
    let base_domain = domain.strip_prefix("*.").unwrap_or(domain);
    let challenge_name = if dns.override_domain.is_empty() {
        format!("_acme-challenge.{base_domain}")
    } else {
        dns.override_domain.trim_end_matches('.').to_string()
    };
    let ttl: u32 = dns
        .ttl
        .as_deref()
        .and_then(common::parse_duration)
        .map(|d| d.as_secs() as u32)
        .filter(|ttl| *ttl > 0)
        .unwrap_or(120);
    let cleanup = match dns.provider.as_str() {
        "acmedns" => {
            // service/acme acmeDNSProvider.AppendRecords.
            let body = serde_json::to_vec(&json!({
                "subdomain": dns.subdomain,
                "txt": txt_value,
            }))
            .unwrap();
            let response = engine
                .host()
                .http_request_raw(
                    "POST",
                    &format!("{}/update", dns.server_url.trim_end_matches('/')),
                    &state.transport,
                    &[
                        ("X-Api-User".into(), dns.username.clone()),
                        ("X-Api-Key".into(), dns.password.0.clone()),
                        ("Content-Type".into(), "application/json".into()),
                    ],
                    Some(body),
                )
                .await
                .map_err(|e| msg(format!("update ACME-DNS record: {e}")))?;
            if response.status != 200 {
                return Err(msg(format!(
                    "update ACME-DNS record: HTTP {}",
                    response.status
                )));
            }
            None // DeleteRecords is a no-op upstream.
        }
        "cloudflare" => {
            Some(cloudflare_dns_present(engine, state, &challenge_name, &txt_value, ttl).await?)
        }
        "alidns" => Some(alidns_present(engine, state, &challenge_name, &txt_value, ttl).await?),
        other => {
            return Err(msg(format!(
                "unsupported ACME DNS01 provider type: {other}"
            )))
        }
    };
    // RAII from here on: propagation timeout / cancellation
    // drops this and deletes the TXT record.
    let mut record = Dns01Record {
        cleanup,
        engine: Arc::downgrade(engine),
    };
    // Propagation: delay, then poll TXT until visible or
    // timeout (certmagic DNSManager; -1s disables the check).
    let propagation = async {
        if let Some(delay) = dns
            .propagation_delay
            .as_deref()
            .and_then(common::parse_duration)
        {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        let timeout = match dns.propagation_timeout.as_deref() {
            Some(raw) if raw.starts_with('-') => None,
            Some(raw) => common::parse_duration(raw),
            None => Some(Duration::from_secs(120)),
        };
        if let Some(timeout) = timeout {
            let resolvers = dns_resolvers(dns);
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                if txt_visible(&challenge_name, &txt_value, &resolvers).await {
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(msg(format!(
                        "acme: dns01 propagation timeout for {challenge_name}"
                    )));
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
        Ok::<(), CoreError>(())
    }
    .await;
    if let Err(error) = propagation {
        record.cleanup_async().await;
        return Err(error);
    }
    Ok(record)
}

pub(super) fn dns_resolvers(dns: &common::AcmeDns01Options) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |server: &str| {
        let server = server.trim();
        if !server.is_empty() && !out.iter().any(|s| s == server) {
            out.push(server.to_string());
        }
    };
    if !dns.resolvers.is_empty() {
        for resolver in &dns.resolvers {
            push(resolver);
        }
        return out;
    }
    if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in resolv.lines() {
            if let Some(server) = line.trim().strip_prefix("nameserver") {
                push(server);
            }
        }
    }
    if out.is_empty() {
        out.push("8.8.8.8".to_string());
    }
    out
}

/// Minimal DNS TXT query (UDP) for propagation checks.
pub(super) async fn txt_visible(name: &str, expected: &str, resolvers: &[String]) -> bool {
    for resolver in resolvers {
        let addr = if resolver.contains(':') && !resolver.starts_with('[') {
            // host:port or bare IPv6
            if resolver.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{resolver}]:53")
            } else {
                resolver.to_string()
            }
        } else if resolver.starts_with('[') {
            if resolver.ends_with(']') {
                format!("{resolver}:53")
            } else {
                resolver.to_string()
            }
        } else {
            format!("{resolver}:53")
        };
        if txt_query(&addr, name).await.iter().any(|v| v == expected) {
            return true;
        }
    }
    false
}

pub(super) async fn txt_query(server: &str, name: &str) -> Vec<String> {
    let bind = if server.starts_with('[') {
        std::net::SocketAddr::from(([0u16; 8], 0))
    } else {
        std::net::SocketAddr::from(([0u8; 4], 0))
    };
    let Ok(socket) = net::bind_udp_exact(bind).await else {
        return Vec::new();
    };
    if socket.connect(server).await.is_err() {
        return Vec::new();
    }
    let id = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ u64::from(std::process::id())) as u16;
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0, 16, 0, 1]); // TXT IN
    if socket.send(&query).await.is_err() {
        return Vec::new();
    }
    let mut buf = vec![0u8; 4096];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buf)).await
    else {
        return Vec::new();
    };
    // TC: truncated UDP answer — retry over TCP instead of
    // trusting a partial answer set.
    if n >= 4 && u16::from_be_bytes([buf[2], buf[3]]) & 0x0200 != 0 {
        // Retry the same resolver. The TCP socket needs its own
        // protect decision even when the UDP query was allowed.
        let Ok(peer) = socket.peer_addr() else {
            return Vec::new();
        };
        return txt_query_tcp(peer, &query, id, name).await;
    }
    parse_txt_answers(&buf[..n], id, name)
}

pub(super) async fn txt_query_tcp(
    server: std::net::SocketAddr,
    query: &[u8],
    id: u16,
    name: &str,
) -> Vec<String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let exchange = async {
        let mut stream = net::connect_tcp(server).await.ok()?;
        stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .ok()?;
        stream.write_all(query).await.ok()?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await.ok()?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut buf).await.ok()?;
        Some(buf)
    };
    match tokio::time::timeout(Duration::from_secs(3), exchange).await {
        Ok(Some(buf)) => parse_txt_answers(&buf, id, name),
        _ => Vec::new(),
    }
}

pub(super) fn parse_txt_answers(
    packet: &[u8],
    expected_id: u16,
    expected_name: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    if packet.len() < 12 {
        return out;
    }
    // Validate ID / QR / opcode / RCODE before trusting
    // answers (spoofed or stale responses must not satisfy
    // propagation).
    if u16::from_be_bytes([packet[0], packet[1]]) != expected_id {
        return out;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 || flags & 0x000f != 0 || flags & 0x0200 != 0 {
        return out;
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if qd == 0 {
        return out;
    }
    fn read_name(packet: &[u8], mut pos: usize) -> Option<(String, usize)> {
        let mut labels = Vec::new();
        let mut next = None;
        for _ in 0..32 {
            let len = *packet.get(pos)? as usize;
            if len == 0 {
                return Some((labels.join("."), next.unwrap_or(pos + 1)));
            }
            if len & 0xc0 == 0xc0 {
                let target = ((len & 0x3f) << 8) | *packet.get(pos + 1)? as usize;
                if next.is_none() {
                    next = Some(pos + 2);
                }
                pos = target;
                continue;
            }
            if len & 0xc0 != 0 {
                return None;
            }
            let label = packet.get(pos + 1..pos + 1 + len)?;
            labels.push(String::from_utf8_lossy(label).into_owned());
            pos += 1 + len;
        }
        None
    }
    let expected = expected_name.trim_end_matches('.').to_ascii_lowercase();
    let mut pos = 12usize;
    for i in 0..qd {
        let (name, next) = match read_name(packet, pos) {
            Some(v) => v,
            None => return out,
        };
        pos = next;
        if pos + 4 > packet.len() {
            return out;
        }
        let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        pos += 4;
        if i == 0 && (name.to_ascii_lowercase() != expected || qtype != 16 || qclass != 1) {
            return out;
        }
    }
    // TXT owner must be the challenge name or a CNAME target
    // of it (delegation), not an unrelated owner.
    let mut allowed_owners = vec![expected.clone()];
    let mut answers: Vec<(String, u16, usize, usize)> = Vec::new();
    for _ in 0..an {
        let Some((owner, next)) = read_name(packet, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            break;
        }
        if rtype == 5 {
            if let Some((target, _)) = read_name(packet, pos) {
                if allowed_owners.contains(&owner.to_ascii_lowercase()) {
                    allowed_owners.push(target.to_ascii_lowercase());
                }
            }
        }
        answers.push((owner.to_ascii_lowercase(), rtype, pos, rdlen));
        pos += rdlen;
    }
    for (owner, rtype, start, rdlen) in answers {
        if rtype != 16 || !allowed_owners.contains(&owner) {
            continue;
        }
        let mut value = String::new();
        let mut inner = start;
        let mut valid = true;
        while inner < start + rdlen {
            let len = packet[inner] as usize;
            inner += 1;
            if inner + len > start + rdlen {
                valid = false;
                break;
            }
            value.push_str(&String::from_utf8_lossy(&packet[inner..inner + len]));
            inner += len;
        }
        if valid {
            out.push(value);
        }
    }
    out
}

/// Zone suffix candidates, longest first.
pub(super) fn zone_candidates(name: &str) -> Vec<String> {
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    (0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .collect()
}

pub(super) async fn cloudflare_dns_present(
    engine: &Arc<ServiceManager>,
    state: &Arc<ProviderState>,
    challenge_name: &str,
    txt_value: &str,
    ttl: u32,
) -> Result<Dns01Cleanup, CoreError> {
    let dns = state.options.dns01.as_ref().unwrap();
    let api = "https://api.cloudflare.com/client/v4";
    let mut last_error = String::new();
    for zone_name in zone_candidates(challenge_name) {
        let response = engine
            .host()
            .http_request_raw(
                "GET",
                &format!("{api}/zones?name={zone_name}"),
                &state.transport,
                &[(
                    "Authorization".into(),
                    format!("Bearer {}", dns.api_token.0),
                )],
                None,
            )
            .await?;
        let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        let Some(zone_id) = body["result"]
            .as_array()
            .and_then(|zones| zones.first())
            .and_then(|zone| zone["id"].as_str())
            .map(str::to_string)
        else {
            last_error = format!("zone {zone_name} not found");
            continue;
        };
        let record_token = if dns.zone_token.is_empty() {
            dns.api_token.0.clone()
        } else {
            dns.zone_token.0.clone()
        };
        let create = engine
            .host()
            .http_request_raw(
                "POST",
                &format!("{api}/zones/{zone_id}/dns_records"),
                &state.transport,
                &[
                    ("Authorization".into(), format!("Bearer {record_token}")),
                    ("Content-Type".into(), "application/json".into()),
                ],
                Some(
                    serde_json::to_vec(&json!({
                        "type": "TXT",
                        "name": challenge_name,
                        "content": txt_value,
                        "ttl": ttl.max(60),
                    }))
                    .unwrap(),
                ),
            )
            .await?;
        let body: Value = serde_json::from_slice(&create.body).unwrap_or(Value::Null);
        if create.status >= 300 || body["success"].as_bool() != Some(true) {
            return Err(msg(format!(
                "acme: cloudflare dns01 create record: HTTP {} {}",
                create.status, body["errors"]
            )));
        }
        let record_id = body["result"]["id"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if record_id.is_empty() {
            return Err(msg(
                "acme: cloudflare dns01 create response missing record id",
            ));
        }
        let engine = engine.clone();
        let transport = state.transport.clone();
        return Ok(Box::new(move || {
            Box::pin(async move {
                let mut last = String::new();
                for attempt in 0..3 {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_secs(attempt)).await;
                    }
                    match engine
                        .host()
                        .http_request_raw(
                            "DELETE",
                            &format!("{api}/zones/{zone_id}/dns_records/{record_id}"),
                            &transport,
                            &[("Authorization".into(), format!("Bearer {record_token}"))],
                            None,
                        )
                        .await
                    {
                        Ok(response) if response.status < 300 => return Ok(()),
                        Ok(response) => last = format!("HTTP {}", response.status),
                        Err(error) => last = error.to_string(),
                    }
                }
                Err(msg(format!("acme: cloudflare dns01 delete record: {last}")))
            })
        }));
    }
    Err(msg(format!("acme: cloudflare dns01: {last_error}")))
}

pub(super) fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub(super) fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    use sha1::Digest as _;
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..20].copy_from_slice(&sha1::Sha1::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = key_block
        .iter()
        .map(|b| b ^ 0x36)
        .chain(data.iter().copied())
        .collect();
    let outer: Vec<u8> = key_block
        .iter()
        .map(|b| b ^ 0x5c)
        .chain(sha1::Sha1::digest(&inner).iter().copied())
        .collect();
    sha1::Sha1::digest(&outer).to_vec()
}

pub(super) fn b64_std(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut body = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        body.push(TABLE[(b[0] >> 2) as usize] as char);
        body.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        body.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        body.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    body
}

/// AliDNS RPC (libdns/alidns): signed GET requests.
pub(super) async fn alidns_rpc(
    engine: &Arc<ServiceManager>,
    state: &Arc<ProviderState>,
    action: &str,
    params: &[(&str, String)],
) -> Result<Value, CoreError> {
    let dns = state.options.dns01.as_ref().unwrap();
    let region = if dns.region_id.is_empty() {
        "cn-hangzhou".to_string()
    } else {
        dns.region_id.clone()
    };
    let mut all: Vec<(String, String)> = vec![
        ("Action".into(), action.into()),
        ("Version".into(), "2015-01-09".into()),
        ("Format".into(), "JSON".into()),
        ("AccessKeyId".into(), dns.access_key_id.clone()),
        ("SignatureMethod".into(), "HMAC-SHA1".into()),
        ("SignatureVersion".into(), "1.0".into()),
        (
            "SignatureNonce".into(),
            format!(
                "{:x}-{}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                std::process::id(),
                {
                    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                }
            ),
        ),
        ("Timestamp".into(), format_rfc3339_utc(unix_now())),
        ("RegionId".into(), region),
    ];
    if !dns.security_token.is_empty() {
        all.push(("SecurityToken".into(), dns.security_token.0.clone()));
    }
    for (key, value) in params {
        all.push((key.to_string(), value.clone()));
    }
    all.sort();
    let canonical = all
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("GET&%2F&{}", percent_encode(&canonical));
    let signature = b64_std(&hmac_sha1(
        format!("{}&", dns.access_key_secret.0).as_bytes(),
        string_to_sign.as_bytes(),
    ));
    let url = format!(
        "https://alidns.aliyuncs.com/?{canonical}&Signature={}",
        percent_encode(&signature)
    );
    let response = engine
        .host()
        .http_request_raw("GET", &url, &state.transport, &[], None)
        .await?;
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    if response.status >= 300 || body.get("Code").is_some() {
        return Err(msg(format!(
            "acme: alidns {action}: HTTP {} {}",
            response.status,
            body["Message"].as_str().unwrap_or_default()
        )));
    }
    Ok(body)
}

pub(super) async fn alidns_present(
    engine: &Arc<ServiceManager>,
    state: &Arc<ProviderState>,
    challenge_name: &str,
    txt_value: &str,
    ttl: u32,
) -> Result<Dns01Cleanup, CoreError> {
    let mut last_error = String::new();
    for zone in zone_candidates(challenge_name) {
        let rr = challenge_name
            .strip_suffix(&zone)
            .map(|head| head.trim_end_matches('.').to_string())
            .unwrap_or_else(|| "@".to_string());
        let rr = if rr.is_empty() { "@".to_string() } else { rr };
        match alidns_rpc(
            engine,
            state,
            "AddDomainRecord",
            &[
                ("DomainName", zone.clone()),
                ("RR", rr),
                ("Type", "TXT".into()),
                ("Value", txt_value.to_string()),
                ("TTL", ttl.max(60).to_string()),
            ],
        )
        .await
        {
            Ok(body) => {
                let record_id = body["RecordId"].as_str().unwrap_or_default().to_string();
                if record_id.is_empty() {
                    // Created but unidentifiable: cannot clean
                    // up, and trying the next zone would create
                    // another record. Fail explicitly.
                    return Err(msg(
                        "acme: alidns AddDomainRecord response missing RecordId",
                    ));
                }
                let engine = engine.clone();
                let state = state.clone();
                return Ok(Box::new(move || {
                    Box::pin(async move {
                        let mut last = String::new();
                        for attempt in 0..3 {
                            if attempt > 0 {
                                tokio::time::sleep(Duration::from_secs(attempt)).await;
                            }
                            match alidns_rpc(
                                &engine,
                                &state,
                                "DeleteDomainRecord",
                                &[("RecordId", record_id.clone())],
                            )
                            .await
                            {
                                Ok(_) => return Ok(()),
                                Err(error) => last = error.to_string(),
                            }
                        }
                        Err(msg(format!("acme: alidns DeleteDomainRecord: {last}")))
                    })
                }));
            }
            Err(error) => last_error = error.to_string(),
        }
    }
    Err(msg(format!("acme: alidns dns01: {last_error}")))
}

/// Retry-After: delta-seconds or HTTP-date (IMF-fixdate).
pub(super) fn parse_retry_after(value: &str) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    // Wed, 21 Oct 2015 07:28:00 GMT
    let mut parts = value.split_whitespace();
    let _weekday = parts.next()?;
    let day: i64 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    if parts.next() != Some("GMT") {
        return None;
    }
    let mut hms = time.split(':');
    let (h, m, s): (i64, i64, i64) = (
        hms.next()?.parse().ok()?,
        hms.next()?.parse().ok()?,
        hms.next()?.parse().ok()?,
    );
    // days-from-civil (Howard Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let at = days * 86400 + h * 3600 + m * 60 + s;
    Some(Duration::from_secs((at - unix_now()).max(0) as u64))
}

pub(super) fn format_rfc3339_utc(unix: i64) -> String {
    let utc = format_utc_time(unix);
    // YYMMDDHHMMSSZ -> YYYY-MM-DDTHH:MM:SSZ (20xx window).
    format!(
        "20{}-{}-{}T{}:{}:{}Z",
        &utc[0..2],
        &utc[2..4],
        &utc[4..6],
        &utc[6..8],
        &utc[8..10],
        &utc[10..12]
    )
}
