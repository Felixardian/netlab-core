//! Split from `cloudflared.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ----------------------------------------------------------------
// Edge discovery
// ----------------------------------------------------------------

pub(super) fn edge_hostnames(region: &str) -> [String; 2] {
    if region.is_empty() {
        [
            "region1.v2.argotunnel.com".to_string(),
            "region2.v2.argotunnel.com".to_string(),
        ]
    } else {
        [
            format!("{region}-region1.v2.argotunnel.com"),
            format!("{region}-region2.v2.argotunnel.com"),
        ]
    }
}

/// Published fallback edge IPs (Cloudflare tunnel docs),
/// used only when DNS resolution yields nothing.
pub(super) fn fallback_edge_ips(region_index: usize) -> Vec<IpAddr> {
    let v4: &[u8] = if region_index == 0 {
        &[167, 67, 57, 107, 27, 7, 227, 47, 37, 77]
    } else {
        &[13, 193, 33, 233, 53, 63, 113, 73, 43, 23]
    };
    let (third, v6_base): (u8, u16) = if region_index == 0 {
        (192, 0xa0)
    } else {
        (200, 0xa8)
    };
    let mut out: Vec<IpAddr> = v4
        .iter()
        .map(|last| IpAddr::V4(Ipv4Addr::new(198, 41, third, *last)))
        .collect();
    for i in 1..=10u16 {
        out.push(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, v6_base, 0, 0, 0, 0, i,
        )));
    }
    out
}

pub(super) fn filter_family(ips: Vec<IpAddr>, edge_ip_version: i64) -> Vec<IpAddr> {
    ips.into_iter()
        .filter(|ip| match edge_ip_version {
            4 => ip.is_ipv4(),
            6 => ip.is_ipv6(),
            _ => true,
        })
        .collect()
}

/// Resolve one region's edge addresses (DNS first, published
/// fallback IPs when DNS fails or filters to empty).
pub(super) async fn discover_region(
    region: &str,
    region_index: usize,
    edge_ip_version: i64,
) -> Vec<IpAddr> {
    let host = &edge_hostnames(region)[region_index];
    let resolved: Vec<IpAddr> = match tokio::net::lookup_host((host.as_str(), EDGE_PORT)).await {
        Ok(addrs) => {
            let mut ips: Vec<IpAddr> = Vec::new();
            for addr in addrs {
                if !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
            ips
        }
        Err(_) => Vec::new(),
    };
    let filtered = filter_family(resolved, edge_ip_version);
    if !filtered.is_empty() {
        return filtered;
    }
    filter_family(fallback_edge_ips(region_index), edge_ip_version)
}

/// Exponential reconnect backoff: 1,2,4,... capped at 64s
/// (plus caller-added jitter).
pub(super) fn backoff_delay(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.min(6);
    Duration::from_secs(1u64 << shift)
}

pub(super) fn jitter() -> Duration {
    let mut byte = [0u8; 2];
    let _ = getrandom::fill(&mut byte);
    Duration::from_millis((u16::from_le_bytes(byte) % 1000) as u64)
}

pub(super) fn random_uuid() -> [u8; 16] {
    let mut out = [0u8; 16];
    let _ = getrandom::fill(&mut out);
    out[6] = (out[6] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

// ----------------------------------------------------------------
// TLS
// ----------------------------------------------------------------

pub(super) fn parse_pem_certificates(pem: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            current = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(text) = current.take() {
                if let Some(der) = base64_decode(&text) {
                    out.push(der);
                }
            }
        } else if let Some(text) = current.as_mut() {
            text.push_str(line);
        }
    }
    out
}

/// Roots for edge TLS: system/store roots + Cloudflare
/// internal CAs. Test override replaces both.
pub(super) fn edge_roots(shared: &Shared) -> Result<Vec<Vec<u8>>, CoreError> {
    if let Some(over) = &shared.edge_override {
        return Ok(over.roots_der.clone());
    }
    let mut roots = (*tls::cert_store::default_roots()?).clone();
    roots.extend(parse_pem_certificates(CF_ROOTS_PEM));
    Ok(roots)
}

pub(super) fn tls_client_config(
    roots_der: &[Vec<u8>],
    alpn: &[&[u8]],
    post_quantum_only: bool,
    insecure: bool,
) -> Result<rustls::ClientConfig, CoreError> {
    tls_client_config_versions(roots_der, alpn, post_quantum_only, insecure, false)
}

pub(super) fn tls_client_config_versions(
    roots_der: &[Vec<u8>],
    alpn: &[&[u8]],
    post_quantum_only: bool,
    insecure: bool,
    tls13_only: bool,
) -> Result<rustls::ClientConfig, CoreError> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if post_quantum_only {
        provider
            .kx_groups
            .retain(|group| format!("{:?}", group.name()).contains("MLKEM"));
        if provider.kx_groups.is_empty() {
            return Err(msg(
                "cloudflared: post_quantum requires a post-quantum key exchange group, none available in this build",
            ));
        }
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider));
    let builder = if tls13_only {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(|e| msg(format!("cloudflared: tls config: {e}")))?;
    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(tls::tls::InsecureVerifier))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(tls::cert_store::root_cert_store(roots_der))
            .with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

pub(super) async fn tls_connect<S>(
    stream: S,
    config: rustls::ClientConfig,
    server_name: &str,
    timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<S>, CoreError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(server_name.to_string()).map_err(|_| {
        msg(format!(
            "cloudflared: invalid TLS server name: {server_name}"
        ))
    })?;
    tokio::time::timeout(timeout, connector.connect(name, stream))
        .await
        .map_err(|_| {
            msg(format!(
                "cloudflared: TLS handshake timeout to {server_name}"
            ))
        })?
        .map_err(|e| msg(format!("cloudflared: TLS handshake to {server_name}: {e}")))
}

// ----------------------------------------------------------------
// Origin dialing + HTTP proxy
// ----------------------------------------------------------------

pub(super) type BoxRead = std::pin::Pin<Box<dyn AsyncRead + Send + Unpin>>;
pub(super) type BoxWrite = std::pin::Pin<Box<dyn AsyncWrite + Send + Unpin>>;

/// Pick an edge address: HA connections alternate regions;
/// retries rotate through the region's addresses.
pub(super) async fn pick_edge_addr(
    shared: &Shared,
    conn_index: u8,
    failures: u32,
) -> Option<SocketAddr> {
    if let Some(over) = &shared.edge_override {
        if over.addrs.is_empty() {
            return None;
        }
        let index = (conn_index as usize + failures as usize) % over.addrs.len();
        return Some(over.addrs[index]);
    }
    let region_index = (conn_index as usize) % 2;
    let ips = discover_region(
        &shared.options.region,
        region_index,
        shared.options.edge_ip_version,
    )
    .await;
    if ips.is_empty() {
        return None;
    }
    let index = (conn_index as usize / 2 + failures as usize) % ips.len();
    Some(SocketAddr::new(ips[index], EDGE_PORT))
}
