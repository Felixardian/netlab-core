// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// EDNS Client Subnet option value (RFC 7871): family,
/// source prefix, scope 0, truncated address.
pub(crate) fn ecs_option(subnet: &str) -> Option<Vec<u8>> {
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

pub(crate) fn rand_id() -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    (nanos ^ (nanos >> 16)) as u16
}

pub fn parse_duration(s: &str) -> Option<Duration> {
    // Single central parser (option): Go units plus d/w/y.
    option::parse_duration(s)
}

/// Signed badoption.Duration for DNS timeout fields: official
/// accepts negative values (Go time.ParseDuration). Returns
/// (is_negative, magnitude); malformed input was already
/// rejected at option parse time.
pub(crate) fn parse_signed_timeout(s: &str) -> Option<(bool, Duration)> {
    let trimmed = s.trim();
    let magnitude = option::parse_signed_duration(trimmed)?;
    Some((trimmed.starts_with('-') && !magnitude.is_zero(), magnitude))
}

/// UDP exchange; destination is the configured server address
/// (`dns/transport/udp.go`).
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
    let socket = common::bind_udp(bind).await?;
    socket.connect(addr).await?;
    socket.send(&query.encode()).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, socket.recv(&mut buf))
        .await
        .map_err(|_| msg("dns: udp timeout"))??;
    Message::decode(&buf[..n])
}

pub(crate) async fn tcp_exchange<S>(
    stream: &mut S,
    query: &Message,
    timeout: Duration,
) -> Result<Message, CoreError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let payload = query.encode();
    let mut framed = Vec::with_capacity(payload.len() + 2);
    framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    framed.extend_from_slice(&payload);
    tokio::time::timeout(timeout, async {
        stream.write_all(&framed).await?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut buf).await?;
        Message::decode(&buf)
    })
    .await
    .map_err(|_| msg("dns: tcp timeout"))?
}

impl Engine {
    /// ECH DNS-HTTPS query handler bound to a DNS server's
    /// own domain_resolver (dns/transport/tls.go NewTLS etc.
    /// pass DomainResolver + DirectResolver to
    /// tls.NewClientWithOptions, common/tls/ech.go).
    pub(crate) fn dns_ech_query_handler(
        self: &Arc<Self>,
        remote: &RemoteDns,
    ) -> transport::tls::EchConfigQuery {
        let engine = self.clone();
        let resolver = remote.domain_resolver.clone();
        Arc::new(move |query_name: String| {
            let engine = engine.clone();
            let resolver = resolver.clone();
            Box::pin(async move {
                engine
                    .fetch_ech_config_list(&query_name, resolver.as_ref(), "")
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
    pub(crate) async fn dns_tls_connect(
        self: &Arc<Self>,
        stream: crate::BoxStream,
        remote: &RemoteDns,
        default_alpn: &[&str],
    ) -> Result<(crate::BoxStream, Option<String>), CoreError> {
        let tls = remote.effective_tls(default_alpn, false);
        transport::tls::with_ech_config_query(
            self.dns_ech_query_handler(remote),
            Box::pin(transport::tls::tls_wrap_alpn(stream, &tls, &remote.server)),
        )
        .await
        .map_err(|e| msg(format!("dns: tls handshake: {e}")))
    }
}
