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

#[allow(deprecated)]
pub(crate) async fn tls_connect(
    stream: crate::BoxStream,
    remote: &RemoteDns,
    alpn_protocols: &[&[u8]],
) -> Result<tokio_rustls::client::TlsStream<crate::BoxStream>, CoreError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = if remote.tls_insecure {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| msg(format!("dns: tls config: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        let roots =
            transport::cert_store::root_cert_store(&transport::cert_store::default_roots()?);
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| msg(format!("dns: tls config: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    // dns/transport/tls.go sets no ALPN for DoT (only a
    // user-configured tls.alpn, not yet modeled — stage-1 D5
    // residual); DoH passes h2+http/1.1 (https.go default).
    config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = remote
        .tls_server_name
        .clone()
        .unwrap_or_else(|| remote.server.clone());
    let name = rustls::pki_types::ServerName::try_from(server_name.as_str())
        .map_err(|_| msg(format!("dns: invalid tls server_name {server_name}")))?
        .to_owned();
    connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("dns: tls handshake: {e}")))
}

#[derive(Debug)]
pub(crate) struct InsecureVerifier;
impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}
