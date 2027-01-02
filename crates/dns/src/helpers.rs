// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Router-generated responses have their own header and only copy
/// the question. In particular, they do not echo the client's OPT.
pub(crate) fn router_response(query: &Message, flags: u16) -> Message {
    let mut answer = query.response_to(0);
    answer.flags = flags;
    answer.edns = None;
    answer
}

/// dns/client.go FixedResponse[Status] and RuleActionPredefined.Response
/// set QR, AA, RD and RA. Preserve extended rcodes for SBR actions.
pub(crate) fn fixed_response(query: &Message, rcode: u16) -> Message {
    if rcode > 15 {
        return query.response_to(rcode);
    }
    router_response(query, 0x8580 | rcode)
}

/// EDNS Client Subnet option value (RFC 7871): family,
/// source prefix, scope 0, truncated address.
pub fn ecs_option(subnet: &str) -> Option<Vec<u8>> {
    let (addr, prefix) = match subnet.split_once('/') {
        Some((addr, prefix)) => (addr, prefix.parse::<u8>().ok()?),
        // badoption.Prefixable: a bare IP is a host prefix
        // (/32 or /128), not a /24 or /56 network.
        None => (subnet, if subnet.contains(':') { 128 } else { 32 }),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let (family, bytes): (u16, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, v6.octets().to_vec()),
    };
    let prefix = prefix.min((bytes.len() * 8) as u8);
    let keep = (prefix as usize).div_ceil(8);
    let mut out = family.to_be_bytes().to_vec();
    out.push(prefix);
    out.push(0);
    out.extend_from_slice(&bytes[..keep]);
    Some(out)
}

pub fn rand_id() -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    (nanos ^ (nanos >> 16)) as u16
}

pub fn parse_duration(s: &str) -> Option<Duration> {
    // Single central parser (option): Go units plus d/w/y.
    common::parse_duration(s)
}

/// Signed badoption.Duration for DNS timeout fields: official
/// accepts negative values (Go time.ParseDuration). Returns
/// (is_negative, magnitude); malformed input was already
pub use common::parse_signed_timeout;

/// 162: UDP receive size from request OPT UDP Size
/// (default/clamp 512..=65535), never unconditional 65535.
pub fn udp_recv_size(query: &Message) -> usize {
    query
        .edns
        .as_ref()
        .map_or(512, |e| usize::from(e.udp_size).clamp(512, 65535))
}

/// 162: oversize UDP payload marks TC so callers fall
/// back to TCP instead of using a truncated answer.
pub fn mark_tc_if_oversize(query: &Message, payload_len: usize, resp: &mut Message) {
    if payload_len > udp_recv_size(query) {
        resp.flags |= 0x0200;
    }
}

/// UDP exchange; destination is the configured server address
/// (`dns/transport/udp.go`).
///
/// A1 response identity: only a datagram that decodes and
/// passes [`validate_remote_response`] (ID + QR + exact
/// Question) is returned. Malformed datagrams are discarded
/// and the exchange keeps waiting within the same deadline
/// (official `dns/transport/udp.go` readResponse returns
/// nil,nil on unpack failure; `dns/transport/multiplexer.go`
/// recvLoop drops responses matching no pending query ID).
/// A mismatched packet therefore never reaches the caller
/// or the cache; if no valid response arrives, the exchange
/// times out.
pub async fn udp_exchange(
    addr: SocketAddr,
    query: &Message,
    timeout: Duration,
) -> Result<Message, CoreError> {
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = net::bind_udp(bind).await?;
    socket.connect(addr).await?;
    socket.send(&query.encode()).await?;
    common::power::DNS_UDP.inc();
    // +1 byte detects datagrams larger than advertised size.
    let size = udp_recv_size(query);
    let mut buf = vec![0u8; size + 1];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(msg("dns: udp timeout"));
        }
        let n = tokio::time::timeout(remaining, socket.recv(&mut buf))
            .await
            .map_err(|_| msg("dns: udp timeout"))??;
        if n > size {
            // Truncated by our buffer: synthesize TC response
            // for TCP fallback at the caller. The identity of
            // an oversize datagram cannot be checked from a
            // truncated copy, but the synthesized response
            // carries no answer data (nothing to cache); it
            // only forces the TCP retry, which validates.
            let mut resp = query.response_to(0);
            resp.flags |= 0x0200;
            return Ok(resp);
        }
        let Ok(mut resp) = Message::decode(&buf[..n]) else {
            continue; // malformed: discard, keep waiting
        };
        if validate_remote_response(query, &resp).is_err() {
            continue; // wrong ID/QR/Question: discard
        }
        mark_tc_if_oversize(query, n, &mut resp);
        return Ok(resp);
    }
}

/// 160: length-prefixed framing, >65535 rejected pre-write.
pub fn frame_dns_message(payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    if payload.len() > 65535 {
        return Err(msg("dns: message too large for length framing"));
    }
    let mut framed = Vec::with_capacity(payload.len() + 2);
    framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    framed.extend_from_slice(payload);
    Ok(framed)
}

/// 161: remote response must echo original ID, QR=1, and
/// the exact question (name case-insensitive, type, class)
/// before any ID rewriting. TCP/TLS/DoQ unified.
pub fn validate_remote_response(query: &Message, response: &Message) -> Result<(), CoreError> {
    if response.id != query.id {
        return Err(msg("dns: response id mismatch"));
    }
    if response.flags & 0x8000 == 0 {
        return Err(msg("dns: response QR bit not set"));
    }
    if response.questions.len() != query.questions.len()
        || response
            .questions
            .iter()
            .zip(&query.questions)
            .any(|(got, want)| {
                !got.name
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(want.name.trim_end_matches('.'))
                    || got.qtype != want.qtype
                    || got.qclass != want.qclass
            })
    {
        return Err(msg("dns: response question mismatch"));
    }
    Ok(())
}

pub async fn tcp_exchange<S>(
    stream: &mut S,
    query: &Message,
    timeout: Duration,
) -> Result<Message, CoreError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let framed = frame_dns_message(&query.try_encode()?)?;
    tokio::time::timeout(timeout, async {
        stream.write_all(&framed).await?;
        common::power::DNS_STREAM.inc();
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut buf).await?;
        let response = Message::decode(&buf)?;
        validate_remote_response(query, &response)?;
        Ok(response)
    })
    .await
    .map_err(|_| msg("dns: tcp timeout"))?
}

impl DnsRouter {
    /// ECH DNS-HTTPS query handler bound to a DNS server's
    /// own domain_resolver (dns/transport/tls.go NewTLS etc.
    /// pass DomainResolver + DirectResolver to
    /// tls.NewClientWithOptions, common/tls/ech.go).
    pub fn dns_ech_query_handler(self: &Arc<Self>, remote: &RemoteDns) -> tls::tls::EchConfigQuery {
        let router = self.clone();
        // Hold the host context strong in the handler, as
        // the former Arc<Engine> capture did.
        let host = self.ctx();
        let resolver = remote.domain_resolver.clone();
        let owner = remote
            .tls
            .as_ref()
            .and_then(|tls| tls.ech.as_ref())
            .map(|ech| EchOwner::Client(ech.query_scope.clone()));
        Arc::new(move |query_name: String| {
            let router = router.clone();
            let _host = host.clone();
            let owner = tls::ech_query::current_ech_query_scope()
                .map(EchOwner::Client)
                .or_else(|| owner.clone())
                .unwrap_or(EchOwner::Direct);
            let resolver = resolver.clone();
            Box::pin(async move {
                let _host = _host;
                router
                    .fetch_scoped_ech(&query_name, resolver.as_ref(), "", owner, None)
                    .await
            })
        })
    }

    /// TLS handshake for the tls/https DNS transports (D5):
    /// the full OutboundTLSOptions through the shared
    /// transport client (alpn/min/max version/cipher/curve/
    /// certificate*/client cert/pin/ech/utls/reality/
    /// fragment/handshake_timeout; engine/spoof/kernel_*
    /// error explicitly there). `default_alpn` applies only
    /// when the user configured no ALPN (DoT: none,
    /// DoH: h2+http/1.1). Returns the stream and the
    /// negotiated ALPN.
    pub async fn dns_tls_connect(
        self: &Arc<Self>,
        stream: common::BoxStream,
        remote: &RemoteDns,
        default_alpn: &[&str],
    ) -> Result<(common::BoxStream, Option<String>), CoreError> {
        let tls = remote.effective_tls(default_alpn, false);
        // Clear any outer Vision splice: a Vision node dial
        // resolving its server domain via this DoH/DoT server
        // runs inside with_vision_splice, and tls_wrap_alpn
        // would misread that as this connection wanting the
        // TLS1.3-only CustomTls13 backend, breaking plain
        // TLS1.2 DoH upstreams (alert 70 / 0xc02b rejected).
        let port = remote
            .server_port
            .filter(|p| *p != 0)
            .unwrap_or(if default_alpn.is_empty() { 853 } else { 443 });
        let permit = self.dns_state.tls_gate.enter(
            remote.detour.as_deref().unwrap_or(""),
            &remote.server,
            port,
        )?;
        permit
            .run(common::without_vision_splice(async {
                tls::tls::with_ech_config_query(
                    self.dns_ech_query_handler(remote),
                    Box::pin(tls::tls::tls_wrap_alpn(stream, &tls, &remote.server)),
                )
                .await
            }))
            .await
            .map_err(|e| msg(format!("dns: tls handshake: {e}")))
    }
}

/// 135: endpoint-bound UDP DNS response must come from the
/// resolver we queried and answer our question (id + QR +
/// question), mirroring a connected UDP transport.
pub fn dns_udp_response_matches(
    query: &Message,
    response: &Message,
    src: &common::UdpAddr,
    expected: &common::UdpAddr,
) -> bool {
    if src.port != expected.port {
        return false;
    }
    let src_ip = src.host.parse::<IpAddr>().ok();
    let expected_ip = expected.host.parse::<IpAddr>().ok();
    let same_host = match (src_ip, expected_ip) {
        (Some(a), Some(b)) => a == b,
        _ => src.host.eq_ignore_ascii_case(&expected.host),
    };
    if !same_host || response.id != query.id || response.flags & 0x8000 == 0 {
        return false;
    }
    response.questions.len() == query.questions.len()
        && response
            .questions
            .iter()
            .zip(&query.questions)
            .all(|(a, b)| {
                a.qtype == b.qtype
                    && a.qclass == b.qclass
                    && a.name
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(b.name.trim_end_matches('.'))
            })
}

/// CIDR list match (moved to common in Phase 3e so the
/// route domain shares it without depending on dns;
/// re-exported for the existing path).
pub use common::cidr_match;
