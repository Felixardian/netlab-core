//! Outbound TLS client config and wrap entries (official:
//! `common/tls` std_client.go; split from `tls.rs`,
//! layout batch 3, pure move).

use crate::ech_query::{ech_config_list, resolve_ech_query};
use crate::fragment::{maybe_fragment, maybe_spoof};
use crate::verify::{
    bounded_cache_get, bounded_cache_put, effective_roots, normalize_private_key_der, pem_blocks,
    pem_source_key, read_pem_source, TlsVerifier, VerifierMode,
};
use common::msg;
use common::BoxStream;
use common::CoreError;
use common::TlsOptions;
use std::sync::Arc;
/// Client certificate chain + PKCS#8 key DER, if configured.
#[allow(clippy::type_complexity)]
pub fn client_cert(tls: &TlsOptions) -> Result<Option<(Vec<Vec<u8>>, Vec<u8>)>, CoreError> {
    // Parsed client certificate/key are cached like custom
    // roots: path sources re-read only on stamp change.
    // The key holds the inline material verbatim (already
    // present in the options); it is never logged.
    type CertCache =
        std::sync::Mutex<std::collections::HashMap<Vec<u8>, Option<(Vec<Vec<u8>>, Vec<u8>)>>>;
    static CACHE: std::sync::OnceLock<CertCache> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let key = match (
        pem_source_key(&tls.client_certificate, &tls.client_certificate_path),
        pem_source_key(&tls.client_key, &tls.client_key_path),
    ) {
        (Some(cert), Some(key)) => {
            let mut combined = cert;
            combined.push(0xff);
            combined.extend_from_slice(&key);
            Some(combined)
        }
        (None, None)
            if tls.client_certificate.is_empty()
                && tls.client_certificate_path.is_empty()
                && tls.client_key.is_empty()
                && tls.client_key_path.is_empty() =>
        {
            Some(vec![b'N'])
        }
        _ => None,
    };
    if let Some(key) = &key {
        if let Some(cached) = bounded_cache_get(cache, key) {
            return Ok(cached);
        }
    }
    let parsed = client_cert_uncached(tls)?;
    if let Some(key) = key {
        bounded_cache_put(cache, key, parsed.clone(), 16);
    }
    Ok(parsed)
}

#[allow(clippy::type_complexity)]
fn client_cert_uncached(tls: &TlsOptions) -> Result<Option<(Vec<Vec<u8>>, Vec<u8>)>, CoreError> {
    let cert_pem = read_pem_source(
        &tls.client_certificate,
        &tls.client_certificate_path,
        "client certificate",
    )?;
    let key_pem = read_pem_source(&tls.client_key, &tls.client_key_path, "client key")?;
    match (cert_pem, key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let chain = pem_blocks(&cert_pem, "CERTIFICATE");
            let keys = pem_blocks(&key_pem, "");
            if chain.is_empty() || keys.is_empty() {
                return Err(msg("tls: parse client x509 key pair failed"));
            }
            let key = normalize_private_key_der(&keys.into_iter().next().unwrap())?;
            Ok(Some((chain, key)))
        }
        (None, None) => Ok(None),
        _ => Err(msg(
            "tls: client certificate and client key must be provided together",
        )),
    }
}

/// True when min/max_version explicitly names TLS 1.0/1.1
/// (below TLS 1.2). Empty (the default) never does, so the
/// default minimum stays TLS 1.2 on every path.
pub fn below_tls12_requested(min_version: &str, max_version: &str) -> bool {
    matches!(min_version, "1.0" | "1.1") || matches!(max_version, "1.0" | "1.1")
}

/// Explicit error for a configured TLS 1.0/1.1 bound: support
/// was removed (user decision), so this states the minimum
/// and the fix instead of naming a feature to enable.
pub fn unsupported_tls_version_error(min_version: &str, max_version: &str) -> CoreError {
    let (field, value) = if matches!(min_version, "1.0" | "1.1") {
        ("min_version", min_version)
    } else {
        ("max_version", max_version)
    };
    msg(format!(
        "tls: {field} {value} is unsupported: TLS 1.0/1.1 support was removed and the minimum TLS version is 1.2; set min_version/max_version to 1.2 or 1.3 (or leave them unset)"
    ))
}

/// Capability descriptor for one TLS backend, mirroring the
/// Capability Resolver's routing table (tls_dispatch.rs,
/// which decides): a config's version range / feature
/// combination lands on exactly one backend or an explicit
/// error. `available` is compile-time
/// truth for this build (feature on/off); `excludes` names
/// the config features this backend cannot combine with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsBackendCapability {
    /// Stable backend name: "rustls", "handwritten-tls13",
    /// or "boring-utls".
    pub name: &'static str,
    /// Lowest negotiable version, "1.2".."1.3".
    pub min_version: &'static str,
    /// Highest negotiable version, "1.2".."1.3".
    pub max_version: &'static str,
    pub client: bool,
    pub server: bool,
    /// Cargo feature gating this backend, if any.
    pub feature: Option<&'static str>,
    /// Whether this build compiled the backend in.
    pub available: bool,
    /// Config features that must not combine with it.
    pub excludes: &'static [&'static str],
}

/// Capabilities of all three TLS backends in dispatch order.
/// No backend negotiates below TLS 1.2 (see
/// `below_tls12_requested`).
pub fn tls_backend_capabilities() -> [TlsBackendCapability; 3] {
    [
        TlsBackendCapability {
            name: "rustls",
            min_version: "1.2",
            max_version: "1.3",
            client: true,
            server: true,
            feature: None,
            available: true,
            excludes: &["reality", "vision splice"],
        },
        TlsBackendCapability {
            name: "handwritten-tls13",
            min_version: "1.3",
            max_version: "1.3",
            client: true,
            server: true,
            feature: None,
            available: true,
            excludes: &["ech outside verified TCP chrome with static config"],
        },
        TlsBackendCapability {
            name: "boring-utls",
            min_version: "1.2",
            max_version: "1.3",
            client: true,
            server: false,
            feature: Some("boring-utls"),
            available: cfg!(feature = "boring-utls"),
            excludes: &["ech", "reality", "vision splice", "TLS 1.0/1.1"],
        },
    ]
}

/// common/tls client entry: server_name defaults to the server.
pub async fn tls_wrap(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<BoxStream, CoreError> {
    Ok(tls_wrap_alpn(stream, tls, server).await?.0)
}

// Per-dial snapshot for static or already resolved ECH. Never change
// a shared rustls config or its certificate name-selection policy.
struct StaticEchDial {
    roots: Arc<Vec<Vec<u8>>>,
    retry: Option<Vec<u8>>,
}

fn can_retry_static_ech(tls: &TlsOptions) -> bool {
    can_retry_ech(tls)
        && tls
            .ech
            .as_ref()
            .is_some_and(crate::ech_query::has_static_ech_config)
}

fn can_retry_ech(tls: &TlsOptions) -> bool {
    tls.ech.as_ref().is_some_and(|e| e.enabled)
        && !tls.insecure
        && !tls.disable_sni
        && tls.certificate_server_name.is_empty()
        && tls.certificate_pin_sha256.is_empty()
        && tls.certificate_sha256.is_empty()
        && tls.certificate_public_key_sha256.is_empty()
        && tls.client_certificate.is_empty()
        && tls.client_certificate_path.is_empty()
        && tls.client_key.is_empty()
        && tls.client_key_path.is_empty()
        && tls.utls.as_ref().is_none_or(|u| {
            !u.enabled
                || (crate::tls_dispatch::utls_ech_profile(&u.fingerprint)
                    && tls
                        .ech
                        .as_ref()
                        .is_some_and(crate::ech_query::has_static_ech_config))
        })
        && !tls.reality.as_ref().is_some_and(|r| r.enabled)
}

fn ech_retry_list(err: &std::io::Error) -> Option<Vec<u8>> {
    use rustls::internal::msgs::codec::Codec;
    let rustls::Error::PeerIncompatible(
        rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs)),
    ) = err.get_ref()?.downcast_ref::<rustls::Error>()?
    else {
        return None;
    };
    // rustls emits this after CertificateVerify and Finished. Codec
    // includes the outer uint16 vector length required by EchConfig.
    (!configs.is_empty()).then(|| configs.get_encoding())
}

/// HTTP/1 TCP dial with both static and DNS-sourced ECH retry.
pub async fn tls_wrap_http1<F>(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    redial: impl FnOnce() -> F,
) -> Result<BoxStream, CoreError>
where
    F: std::future::Future<Output = Result<BoxStream, CoreError>>,
{
    tls_wrap_http_tcp(stream, tls, server, true, redial).await
}

/// common/tls/client.go defaultDialer.DialTLSContext. HTTP/1 and HTTP/2
/// TCP dials can retry static or DNS-sourced ECH before application data.
/// Only a DNS lookup can supply an update callback for its own entry.
pub async fn tls_wrap_http_tcp<F>(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    retry_static: bool,
    redial: impl FnOnce() -> F,
) -> Result<BoxStream, CoreError>
where
    F: std::future::Future<Output = Result<BoxStream, CoreError>>,
{
    let mut update = None;
    let resolved = if can_retry_static_ech(tls) {
        if !retry_static {
            return tls_wrap(stream, tls, server).await;
        }
        None
    } else if can_retry_ech(tls) {
        // Preserve capability checks before DNS. Freeze this one lookup
        // for both sockets, including when its DNS TTL is zero.
        crate::tls_dispatch::resolve(
            tls,
            server,
            &crate::tls_dispatch::ResolveContext::tcp(common::current_vision_splice().is_some()),
        )?;
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let options = crate::ech_query::resolve_ech_query_inner(tls, server, Some(tx)).await?;
        update = rx.try_recv().ok();
        options
    } else {
        return tls_wrap(stream, tls, server).await;
    };
    let tls = resolved.as_ref().unwrap_or(tls);
    let mut dial = StaticEchDial {
        roots: effective_roots(tls)?,
        retry: None,
    };
    let fd = common::box_stream_raw_fd(&stream);
    match tls_wrap_alpn_inner(stream, tls, server, Some(&mut dial)).await {
        Ok((stream, _)) => return Ok(common::preserve_raw_fd(stream, fd)),
        Err(err) if dial.retry.is_none() => return Err(err),
        Err(_) => {}
    }
    // common/tls/client.go sets the list on the clone before redial.
    // Only the first authenticated nonempty rejection reaches this point.
    if let (Some(update), Some(list)) = (update, dial.retry.as_deref()) {
        update(list);
    }
    // A new socket, same caller/cancellation scope and handshake budget
    // per attempt. No recursion, plaintext fallback or HTTP request replay.
    // Validate a replacement before opening the next socket. Pin it for
    // this dial, including config_path rotation during a slow redial.
    let mut retry_options;
    let tls = if tls.utls.as_ref().is_some_and(|u| u.enabled) {
        retry_options = tls.clone();
        let ech = retry_options
            .ech
            .as_mut()
            .ok_or_else(|| msg("tls: missing ECH"))?;
        let list = dial
            .retry
            .as_deref()
            .ok_or_else(|| msg("tls: missing ECH retry list"))?;
        ech.config = vec![common::base64_encode(list)];
        ech.config_path.clear();
        crate::tls13::chrome_ech_config(&retry_options)?;
        &retry_options
    } else {
        tls
    };
    let stream = redial().await?;
    let fd = common::box_stream_raw_fd(&stream);
    let (stream, _) = tls_wrap_alpn_inner(stream, tls, server, Some(&mut dial)).await?;
    Ok(common::preserve_raw_fd(stream, fd))
}

/// Like `tls_wrap`, also returning the negotiated ALPN protocol
/// (None when the server selected none). The xhttp transport
/// needs it to speak the HTTP version the peer actually
/// negotiated instead of the configured guess.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn tls_wrap_alpn(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, rest) = tls_wrap_alpn_inner(stream, tls, server, None).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn tls_wrap_alpn_inner(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    static_ech: Option<&mut StaticEchDial>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    // Capability resolution first: unsupported combinations
    // (including an explicit TLS 1.0/1.1 bound) error before
    // ECH query, fragmentation or any handshake byte
    // (tls_dispatch.rs) — checked before the ECH query so a
    // conflicting config fails without a DNS fetch, and never
    // reached by retrying a failed TLS 1.2+ handshake at a
    // lower version (no downgrade).
    let vision = common::current_vision_splice().is_some();
    let context = crate::tls_dispatch::ResolveContext::tcp(vision);
    let (resolved, chrome_ech) = crate::tls_dispatch::resolve_for_handshake(tls, server, &context)?;
    // The static uTLS ECH configuration is frozen. Do not re-open a rotating file or
    // accidentally turn it into a DNS request during this handshake.
    let resolved_tls = if chrome_ech.is_some() {
        None
    } else {
        resolve_ech_query(tls, server).await?
    };
    let tls = resolved_tls.as_ref().unwrap_or(tls);
    let resolved = if resolved_tls.is_some() {
        crate::tls_dispatch::resolve(tls, server, &context)?
    } else {
        resolved
    };
    let stream = maybe_spoof(maybe_fragment(stream, tls)?, Some(tls))?;
    // common/tls: handshake_timeout defaults to TCPTimeout
    // (15s); without it a REALITY dest-fallback or dead node
    // hangs the dial forever with no error.
    let timeout = resolved.handshake_timeout;
    let handshake = async {
        // Exactly one backend, chosen by capability. A failure
        // here is final: no retry on another backend and no
        // version downgrade.
        let (stream, negotiated) = match resolved.backend {
            #[cfg(feature = "boring-utls")]
            crate::tls_dispatch::TlsBackend::BoringUtls => {
                crate::boring_utls::dial_boring(stream, tls, server).await?
            }
            #[cfg(not(feature = "boring-utls"))]
            crate::tls_dispatch::TlsBackend::BoringUtls => {
                return Err(msg(
                    "tls: boringssl-utls backend selected but feature boring-utls is not compiled in",
                ));
            }
            crate::tls_dispatch::TlsBackend::CustomTls13 => {
                if let Some(profile) = resolved.fork_profile() {
                    crate::utls_fork::connect(stream, tls, server, &resolved, profile).await?
                } else {
                    let roots = match &static_ech {
                        Some(dial) => dial.roots.clone(),
                        None => effective_roots(tls)?,
                    };
                    let client = client_cert(tls)?;
                    crate::tls13::dial_tls13_inner(
                        stream,
                        tls,
                        server,
                        &roots,
                        client.as_ref(),
                        chrome_ech,
                        static_ech.map(|dial| &mut dial.retry),
                    )
                    .await?
                }
            }
            crate::tls_dispatch::TlsBackend::Rustls => {
                let (stream, _alpn, _exported, negotiated, _peer_certificate) =
                    rustls_wrap_exporter(stream, tls, server, None, static_ech).await?;
                (stream, negotiated)
            }
        };
        resolved.validate_handshake_result(&negotiated)?;
        Ok((stream, negotiated.alpn))
    };
    tokio::time::timeout(timeout, handshake)
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
}

/// secp521r1 key exchange for rustls. The aws-lc-rs provider
/// ships no P-521 group (rustls 0.23 kx_group: X25519, P-256,
/// P-384, ML-KEM hybrids), while official curve_preferences
/// accepts P521 on client and server (option/tls.go
/// CurvePreference, common/tls std_client.go/std_server.go), so
/// the group is implemented over the p521 crate's ECDH.
/// Wire format is the uncompressed SEC1 point (133 bytes); the
/// shared secret is the 66-byte big-endian x-coordinate, as in
/// Go crypto/tls CurveP521.
#[derive(Debug)]
pub(crate) struct Secp521r1KxGroup;

struct Secp521r1Active {
    secret: p521::SecretKey,
    public: Vec<u8>,
}

/// Fresh P-521 scalar: 66 random bytes masked to 521 bits,
/// rejection-sampled against zero / >= group order (the order
/// is within 2^-~260 of 2^521, so rejection is negligible).
pub(crate) fn p521_secret() -> Result<p521::SecretKey, rustls::Error> {
    for _ in 0..64 {
        let mut bytes = [0u8; 66];
        getrandom::fill(&mut bytes)
            .map_err(|e| rustls::Error::General(format!("p521 key generation: {e}")))?;
        bytes[0] &= 0x01;
        if let Ok(secret) = p521::SecretKey::from_slice(&bytes) {
            return Ok(secret);
        }
    }
    Err(rustls::Error::General(
        "p521 key generation failed".to_string(),
    ))
}

impl rustls::crypto::SupportedKxGroup for Secp521r1KxGroup {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        use p521::elliptic_curve::sec1::ToSec1Point;
        let secret = p521_secret()?;
        let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
        Ok(Box::new(Secp521r1Active { secret, public }))
    }

    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::secp521r1
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
}

impl rustls::crypto::ActiveKeyExchange for Secp521r1Active {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
        // from_sec1_bytes validates the point is on the curve;
        // the identity / all-zero secret is rejected explicitly.
        let peer = p521::PublicKey::from_sec1_bytes(peer_pub_key)
            .map_err(|_| rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = p521::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        let secret = shared.raw_secret_bytes();
        if secret.iter().all(|byte| *byte == 0) {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        Ok(rustls::crypto::SharedSecret::from(secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::secp521r1
    }
}

pub(crate) static SECP521R1: Secp521r1KxGroup = Secp521r1KxGroup;

#[cfg(test)]
#[path = "client_groups.rs"]
mod client_groups;

/// Go crypto/tls sends the first enabled group. The only additional
/// share for X25519MLKEM768 is its X25519 component, when enabled.
/// An unrelated classical group (e.g. P-521) must wait for HRR.
#[derive(Debug)]
struct TcpKeyShares;

impl rustls::client::KeyShareSelector for TcpKeyShares {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        use rustls::NamedGroup::{X25519, X25519MLKEM768};
        let first = rustls::client::KeyShareSelection::new().with(0);
        match groups {
            [hybrid, classical, ..]
                if hybrid.name() == X25519MLKEM768 && classical.name() == X25519 =>
            {
                first.with(1)
            }
            _ => first,
        }
    }
}

/// Map official curve_preferences names to rustls kx groups in
/// configured order (duplicates dropped, first occurrence
/// wins). Shared by the client and server rustls paths so both
/// accept exactly the five official values; anything else is
/// an explicit error listing every unsupported name, never a
/// silently narrowed list.
pub(crate) fn curve_kx_groups(
    preferences: &[String],
) -> Result<Vec<&'static dyn rustls::crypto::SupportedKxGroup>, CoreError> {
    let mut groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = Vec::new();
    let mut unsupported = Vec::new();
    for curve in preferences {
        let group: &'static dyn rustls::crypto::SupportedKxGroup =
            match curve.to_ascii_uppercase().as_str() {
                "X25519" => rustls::crypto::aws_lc_rs::kx_group::X25519,
                "P256" => rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
                "P384" => rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
                "P521" => &SECP521R1,
                "X25519MLKEM768" => rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
                _ => {
                    unsupported.push(curve.clone());
                    continue;
                }
            };
        if !groups
            .iter()
            .any(|existing| existing.name() == group.name())
        {
            groups.push(group);
        }
    }
    if !unsupported.is_empty() {
        return Err(msg(format!(
            "tls: curve_preferences unimplemented: {}",
            unsupported.join(", ")
        )));
    }
    Ok(groups)
}

/// Synchronous TCP users (raw handshake and service connectors) retain
/// configuration-only validation. Do not share QUIC's ticket store.
pub fn tls_tcp_client_config(
    tls: &TlsOptions,
    server: &str,
    force_versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
) -> Result<rustls::ClientConfig, CoreError> {
    let mut config = tls_client_config(tls, server, force_versions)?;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// Config for QUIC and other callers which manage their own session policy.
pub fn tls_client_config(
    tls: &TlsOptions,
    server: &str,
    force_versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
) -> Result<rustls::ClientConfig, CoreError> {
    tls_client_config_entry(
        tls,
        server,
        force_versions,
        crate::tls_dispatch::EntryKind::RustlsConfig,
    )
}

/// `entry` distinguishes the TCP rustls backend (fragment is
/// honored by the stream wrapper, ECH+disable_sni by the SNI
/// handling below) from the synchronous QUIC/config entry,
/// where those fields cannot be honored and must error.
/// Map configured cipher_suites names (Go tls.CipherSuites())
/// to rustls suites. TLS 1.3 names (TLS_AES_128_GCM_SHA256
/// etc.) are in Go's CipherSuites() list and official
/// accepts them (std_client.go/std_server.go append the ID;
/// Go ignores 1.3 IDs in CipherSuites) — C-TLS-6: accept
/// and select the matching rustls 1.3 suite instead of
/// erroring "unknown cipher_suite". TLS 1.3 suites stay
/// enabled regardless, as in Go.
pub(crate) fn rustls_cipher_suites(
    names: &[String],
) -> Result<Vec<rustls::SupportedCipherSuite>, CoreError> {
    use rustls::crypto::aws_lc_rs::cipher_suite as cs;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut suites: Vec<rustls::SupportedCipherSuite> = provider
        .cipher_suites
        .iter()
        .filter(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_)))
        .copied()
        .collect();
    for name in names {
        let suite = match name.to_ascii_uppercase().as_str() {
            "TLS_AES_128_GCM_SHA256" => cs::TLS13_AES_128_GCM_SHA256,
            "TLS_AES_256_GCM_SHA384" => cs::TLS13_AES_256_GCM_SHA384,
            "TLS_CHACHA20_POLY1305_SHA256" => cs::TLS13_CHACHA20_POLY1305_SHA256,
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            }
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            }
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            }
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            }
            // F-T4: official accepts CBC suite names (Go
            // tls.CipherSuites); rustls/aws-lc has no CBC.
            // Explicit deviation error, not "unknown".
            other if other.contains("_CBC_") => {
                return Err(msg(format!(
                    "tls: cipher_suites entry {other} is a CBC suite: accepted by official sing-box but unsupported by this backend (no CBC in rustls/aws-lc)"
                )))
            }
            other => return Err(msg(format!("tls: unknown cipher_suites entry: {other}"))),
        };
        if !suites.contains(&suite) {
            suites.push(suite);
        }
    }
    Ok(suites)
}

/// Cache key for one rustls ClientConfig: every TlsOptions
/// field verbatim (length-prefixed, so no hash collision
/// can substitute a different config), the server, entry
/// kind, forced versions, the dialing engine's scope id
/// (certificate store + NTP clock captured in the
/// verifier), file stamps for path-based PEM material, and
/// the identity of the installed root pool when the
/// verifier will use it (a hot-reloaded store replaces the
/// Arc, which changes the key). `None` = do not cache
/// (a path source cannot be stat'ed, or the root pool
/// cannot be loaded; the uncached build then surfaces the
/// real error). The key contains inline key material
/// already present in the options and is never logged.
fn client_config_cache_key(
    tls: &TlsOptions,
    server: &str,
    force_versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
    entry: crate::tls_dispatch::EntryKind,
) -> Option<Vec<u8>> {
    fn field(key: &mut Vec<u8>, bytes: &[u8]) {
        key.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        key.extend_from_slice(bytes);
    }
    fn text(key: &mut Vec<u8>, value: &str) {
        field(key, value.as_bytes());
    }
    fn flag(key: &mut Vec<u8>, value: bool) {
        key.push(u8::from(value));
    }
    fn list(key: &mut Vec<u8>, values: &[String]) {
        key.extend_from_slice(&(values.len() as u64).to_be_bytes());
        for value in values {
            text(key, value);
        }
    }
    // Reserve for the common fixed fields and the largest variable inputs.
    // This is only a hint. The length-prefixed encoding below defines identity.
    fn list_bytes(values: &[String]) -> usize {
        values.iter().map(|value| 8 + value.len()).sum()
    }
    fn source_bytes(inline: &[String], path: &str) -> usize {
        if inline.is_empty() && !path.is_empty() {
            // Path field plus the tagged path, file length and mtime in pem_source_key.
            2 * path.len() + 8 + 1 + 8 + 16
        } else {
            list_bytes(inline) + path.len()
        }
    }
    let capacity = 256
        + server.len()
        + tls.server_name.as_ref().map_or(0, String::len)
        + list_bytes(&tls.alpn)
        + source_bytes(&tls.certificate, &tls.certificate_path)
        + source_bytes(&tls.client_certificate, &tls.client_certificate_path)
        + source_bytes(&tls.client_key, &tls.client_key_path)
        + tls.ech.as_ref().map_or(0, |ech| {
            32 + source_bytes(&ech.config, &ech.config_path) + ech.query_server_name.len()
        });
    let mut key = Vec::with_capacity(capacity);
    key.push(match entry {
        crate::tls_dispatch::EntryKind::Tcp => 1,
        crate::tls_dispatch::EntryKind::RustlsConfig => 2,
    });
    match force_versions {
        None => key.push(0),
        Some(versions) => {
            key.push(1);
            key.extend_from_slice(&(versions.len() as u64).to_be_bytes());
            for version in versions {
                key.extend_from_slice(&u16::from(version.version).to_be_bytes());
            }
        }
    }
    text(&mut key, server);
    let scope_id = runtime::current_engine_scope()
        .map(|scope| scope.id())
        .unwrap_or(0);
    key.extend_from_slice(&scope_id.to_be_bytes());
    flag(&mut key, tls.enabled);
    text(&mut key, &tls.engine);
    flag(&mut key, tls.disable_sni);
    match &tls.server_name {
        None => key.push(0),
        Some(name) => {
            key.push(1);
            text(&mut key, name);
        }
    }
    text(&mut key, &tls.certificate_server_name);
    text(&mut key, &tls.certificate_pin_sha256);
    flag(&mut key, tls.insecure);
    list(&mut key, &tls.alpn);
    text(&mut key, &tls.min_version);
    text(&mut key, &tls.max_version);
    list(&mut key, &tls.cipher_suites);
    list(&mut key, &tls.curve_preferences);
    list(&mut key, &tls.certificate);
    text(&mut key, &tls.certificate_path);
    list(&mut key, &tls.certificate_sha256);
    list(&mut key, &tls.certificate_public_key_sha256);
    list(&mut key, &tls.client_certificate);
    text(&mut key, &tls.client_certificate_path);
    list(&mut key, &tls.client_key);
    text(&mut key, &tls.client_key_path);
    flag(&mut key, tls.fragment);
    text(&mut key, &tls.fragment_fallback_delay);
    flag(&mut key, tls.record_fragment);
    flag(&mut key, tls.disorder_fragment);
    text(&mut key, &tls.spoof);
    text(&mut key, &tls.spoof_method);
    flag(&mut key, tls.kernel_tx);
    flag(&mut key, tls.kernel_rx);
    text(&mut key, &tls.handshake_timeout);
    match &tls.ech {
        None => key.push(0),
        Some(ech) => {
            key.push(1);
            flag(&mut key, ech.enabled);
            list(&mut key, &ech.config);
            text(&mut key, &ech.config_path);
            text(&mut key, &ech.query_server_name);
            flag(&mut key, ech.pq_signature_schemes_enabled);
            flag(&mut key, ech.dynamic_record_sizing_disabled);
        }
    }
    match &tls.utls {
        None => key.push(0),
        Some(utls) => {
            key.push(1);
            flag(&mut key, utls.enabled);
            text(&mut key, &utls.fingerprint);
        }
    }
    match &tls.reality {
        None => key.push(0),
        Some(reality) => {
            key.push(1);
            flag(&mut key, reality.enabled);
            text(&mut key, &reality.public_key);
            text(&mut key, &reality.short_id);
        }
    }
    // Path-based PEM material: stamp each source that will
    // actually be read (inline wins over path).
    for (inline, path) in [
        (&tls.certificate, &tls.certificate_path),
        (&tls.client_certificate, &tls.client_certificate_path),
        (&tls.client_key, &tls.client_key_path),
    ] {
        if inline.is_empty() && !path.is_empty() {
            field(&mut key, &pem_source_key(inline, path)?);
        }
    }
    if let Some(ech) = tls.ech.as_ref().filter(|ech| ech.enabled) {
        if ech.config.is_empty() && !ech.config_path.is_empty() {
            field(&mut key, &pem_source_key(&ech.config, &ech.config_path)?);
        }
    }
    // Root-pool identity when the verifier will consult it:
    // no pinning, not insecure, no per-outbound custom
    // roots. Otherwise the pool is irrelevant to the config
    // and must not be loaded (it may legitimately error).
    let uses_store_roots = tls.certificate_pin_sha256.is_empty()
        && tls.certificate_sha256.is_empty()
        && tls.certificate_public_key_sha256.is_empty()
        && !tls.insecure
        && tls.certificate.is_empty()
        && tls.certificate_path.is_empty();
    if uses_store_roots {
        let roots = crate::cert_store::default_roots().ok()?;
        key.extend_from_slice(&(Arc::as_ptr(&roots) as usize).to_be_bytes());
        key.extend_from_slice(&(roots.len() as u64).to_be_bytes());
    }
    Some(key)
}

/// `tls_client_config_entry` with a bounded cache: the
/// config (crypto provider, verifier with its root pool,
/// client certificate, ECH config) is built once per
/// distinct options/server/scope instead of on every dial,
/// with resumption disabled for TCP. QUIC retains its ticket
/// store. Callers may mutate their clone
/// (ALPN, early data) without affecting the cached config.
fn tls_client_config_entry(
    tls: &TlsOptions,
    server: &str,
    force_versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
    entry: crate::tls_dispatch::EntryKind,
) -> Result<rustls::ClientConfig, CoreError> {
    type ConfigCache =
        std::sync::Mutex<std::collections::HashMap<Vec<u8>, Arc<rustls::ClientConfig>>>;
    static CACHE: std::sync::OnceLock<ConfigCache> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let key = client_config_cache_key(tls, server, force_versions, entry);
    if let Some(key) = &key {
        if let Some(config) = bounded_cache_get(cache, key) {
            return Ok((*config).clone());
        }
    }
    let config = tls_client_config_build(tls, server, force_versions, entry, None)?;
    if let Some(key) = key {
        bounded_cache_put(cache, key, Arc::new(config.clone()), 64);
    }
    Ok(config)
}

fn tls_client_config_build(
    tls: &TlsOptions,
    server: &str,
    force_versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
    entry: crate::tls_dispatch::EntryKind,
    static_ech: Option<&StaticEchDial>,
) -> Result<rustls::ClientConfig, CoreError> {
    // Unified resolution for the synchronous config entry
    // (QUIC / raw handshake / API): fingerprint, REALITY,
    // Vision and fragment error here instead of being ignored,
    // and transport-mandated versions intersect the configured
    // bounds instead of overriding them.
    let forced: Option<Vec<crate::tls_dispatch::TlsVersion>> = force_versions.map(|versions| {
        versions
            .iter()
            .filter_map(|version| crate::tls_dispatch::TlsVersion::from_rustls(version.version))
            .collect()
    });
    let mut context = crate::tls_dispatch::ResolveContext::rustls_config(forced);
    context.entry = Some(entry);
    if entry == crate::tls_dispatch::EntryKind::Tcp {
        // The TCP dispatcher already chose rustls for this
        // config; building its config must not re-decide.
        context.backend_preference = Some(crate::tls_dispatch::TlsBackend::Rustls);
    }
    let resolved = crate::tls_dispatch::resolve(tls, server, &context)?;
    let ech_list = match static_ech.and_then(|dial| dial.retry.as_ref()) {
        Some(list) => Some(list.clone()),
        None => ech_config_list(tls)?,
    };
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !tls.cipher_suites.is_empty() {
        provider.cipher_suites = rustls_cipher_suites(&tls.cipher_suites)?;
    }
    let mut tcp_shares = false;
    if !tls.curve_preferences.is_empty() {
        provider.kx_groups = curve_kx_groups(&tls.curve_preferences)?;
        use rustls::NamedGroup::{secp256r1, secp384r1, secp521r1, X25519, X25519MLKEM768};
        tcp_shares = entry == crate::tls_dispatch::EntryKind::Tcp
            && ech_list.is_none()
            && resolved
                .offered_versions
                .contains(&crate::tls_dispatch::TlsVersion::V13)
            && provider
                .kx_groups
                .iter()
                .any(|group| matches!(group.name(), secp521r1 | X25519MLKEM768));
        if tcp_shares {
            // Go crypto/tls/common.go treats CurvePreferences as a set.
            // Apply defaults.go order only on this client path. Leave the
            // shared parser, server preferences and QUIC untouched.
            provider.kx_groups.sort_by_key(|group| match group.name() {
                X25519MLKEM768 => 0,
                X25519 => 1,
                secp256r1 => 2,
                secp384r1 => 3,
                secp521r1 => 4,
                _ => 5,
            });
        }
    } else if !provider
        .kx_groups
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::secp521r1)
    {
        // Go's default CurvePreferences include P521; the
        // aws-lc-rs provider does not ship it, so append the
        // p521-crate group (last, like Go) instead of never
        // offering secp521r1 by default.
        provider.kx_groups.push(&SECP521R1);
    }
    let versions: Vec<&'static rustls::SupportedProtocolVersion> = resolved
        .offered_versions
        .iter()
        .filter_map(|version| version.rustls())
        .collect();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider));
    let builder = match &ech_list {
        // ECH handshake via rustls + our HPKE suites (hpke.rs).
        // rustls with_ech does not take protocol versions: the
        // resolver has already enforced ECH => TLS 1.3 only
        // (max_version < 1.3 errors pre-handshake) and the
        // negotiated version is checked after the handshake.
        // ECH+uTLS is never routed through this rustls config path.
        Some(der) => {
            let ech_config = rustls::client::EchConfig::new(
                rustls::pki_types::EchConfigListBytes::from(der.as_slice()),
                crate::hpke::ALL_SUITES,
            )
            .map_err(|e| msg(format!("tls ech: {e}")))?;
            builder
                .with_ech(rustls::client::EchMode::Enable(ech_config))
                .map_err(|e| msg(format!("tls ech: {e}")))?
        }
        None => builder
            .with_protocol_versions(&versions)
            .map_err(|e| msg(format!("tls config: {e}")))?,
    };
    let mut config = verified_client_config(
        tls,
        server,
        resolved.verify_name,
        static_ech.map(|d| &d.roots),
        builder,
    )?;
    // reF1nd common/tls/std_client.go leaves ClientSessionCache nil.
    // Keep provider, verifier and root caching independent of TLS sessions.
    if entry == crate::tls_dispatch::EntryKind::Tcp {
        config.resumption = rustls::client::Resumption::disabled();
    }
    config.alpn_protocols = tls.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    // X6: official disable_sni omits SNI while verification still
    // uses server_name (common/tls/std_client.go). rustls
    // enable_sni=false omits SNI on TCP and QUIC alike; TlsVerifier
    // already verifies against verify_name, not the wire name.
    // ECH keeps enable_sni: the inner hello still needs its SNI
    // (outer omission on TCP comes from tls_server_name's IP hack;
    // QUIC+ECH+disable_sni stays an explicit error in quic.rs).
    if tls.disable_sni && ech_list.is_none() {
        config.enable_sni = false;
    }
    if tcp_shares {
        config.kx_selector = &TcpKeyShares;
    }
    Ok(config)
}

// Apply the same roots, pins, name and client identity on both rustls paths.
pub(crate) fn verified_client_config(
    tls: &TlsOptions,
    server: &str,
    verify_name: String,
    frozen_roots: Option<&Arc<Vec<Vec<u8>>>>,
    builder: rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>,
) -> Result<rustls::ClientConfig, CoreError> {
    let cert_pins = crate::tls13::decode_pins(&tls.certificate_sha256)?;
    let spki_pins = crate::tls13::decode_pins(&tls.certificate_public_key_sha256)?;
    // Pins are never bypassed by insecure (tls_dispatch
    // VerifyPolicy): a configured pin must be checked.
    let mode = if !tls.certificate_pin_sha256.is_empty() {
        VerifierMode::CertificatePin {
            tls: Box::new(tls.clone()),
            server: server.to_string(),
        }
    } else if !cert_pins.is_empty() || !spki_pins.is_empty() {
        VerifierMode::Pinning {
            cert_pins,
            spki_pins,
        }
    } else if tls.insecure {
        VerifierMode::Insecure
    } else {
        VerifierMode::Roots {
            roots_der: match frozen_roots {
                Some(roots) => roots.clone(),
                None => effective_roots(tls)?,
            },
            verify_name: frozen_roots.is_none().then_some(verify_name),
        }
    };
    client_config_with_mode(tls, builder, mode)
}

pub(crate) fn client_config_with_mode(
    tls: &TlsOptions,
    builder: rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>,
    mode: VerifierMode,
) -> Result<rustls::ClientConfig, CoreError> {
    let builder = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TlsVerifier {
            mode,
            scope: runtime::current_engine_scope(),
        }));
    let config = match client_cert(tls)? {
        Some((chain, key_der)) => {
            let certs = chain
                .into_iter()
                .map(rustls::pki_types::CertificateDer::from)
                .collect();
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into());
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| msg(format!("tls: parse client x509 key pair: {e}")))?
        }
        None => builder.with_no_client_auth(),
    };
    Ok(config)
}

fn tls_server_name(
    tls: &TlsOptions,
    server: &str,
) -> Result<rustls::pki_types::ServerName<'static>, CoreError> {
    // disable_sni: IP ServerName makes rustls omit SNI; verification
    // still runs against server_name in TlsVerifier (official
    // InsecureServerNameToVerify).
    let name_str = if tls.disable_sni {
        "127.0.0.1".to_string()
    } else {
        crate::tls_dispatch::client_name(tls, server).to_owned()
    };
    Ok(rustls::pki_types::ServerName::try_from(name_str.as_str())
        .map_err(|_| msg(format!("invalid tls server_name {name_str}")))?
        .to_owned())
}

/// Verification outcome the rustls verifier produced: pins
/// and certificate-pin run even with `insecure` (mode
/// selection in tls_client_config_entry), so only a bare
/// `insecure` policy reports InsecureSkipped.
fn verification_outcome(tls: &TlsOptions) -> crate::tls_dispatch::VerificationOutcome {
    if tls.insecure
        && tls.certificate_sha256.is_empty()
        && tls.certificate_public_key_sha256.is_empty()
        && tls.certificate_pin_sha256.is_empty()
    {
        crate::tls_dispatch::VerificationOutcome::InsecureSkipped
    } else {
        crate::tls_dispatch::VerificationOutcome::Verified
    }
}

pub(crate) fn rustls_negotiated(
    session: &rustls::ClientConnection,
    tls: &TlsOptions,
) -> Result<crate::tls_dispatch::NegotiatedTls, CoreError> {
    Ok(crate::tls_dispatch::NegotiatedTls {
        version: session
            .protocol_version()
            .and_then(crate::tls_dispatch::TlsVersion::from_rustls)
            .ok_or_else(|| msg("tls: negotiated protocol version missing/unsupported"))?,
        cipher: session
            .negotiated_cipher_suite()
            .map(|suite| format!("{:?}", suite.suite())),
        alpn: session
            .alpn_protocol()
            .map(|proto| String::from_utf8_lossy(proto).into_owned()),
        verification: verification_outcome(tls),
    })
}

async fn rustls_wrap_exporter(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    exporter: Option<(&[u8], usize)>,
    static_ech: Option<&mut StaticEchDial>,
) -> Result<
    (
        BoxStream,
        Option<String>,
        Option<Vec<u8>>,
        crate::tls_dispatch::NegotiatedTls,
        Option<Vec<u8>>,
    ),
    CoreError,
> {
    let entry = crate::tls_dispatch::EntryKind::Tcp;
    let config = match static_ech.as_deref() {
        Some(dial) => tls_client_config_build(tls, server, None, entry, Some(dial))?,
        None => tls_client_config_entry(tls, server, None, entry)?,
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = tls_server_name(tls, server)?;
    let tls_stream = connector.connect(name, stream).await.map_err(|e| {
        if let Some(dial) = static_ech {
            if let Some(list) = ech_retry_list(&e) {
                if dial.retry.is_none() {
                    dial.retry = Some(list);
                }
                return msg("tls handshake: ECH rejected with retry configs");
            }
        }
        msg(format!("tls handshake: {e}"))
    })?;
    let session = tls_stream.get_ref().1;
    let negotiated = rustls_negotiated(session, tls)?;
    // RFC 5705 keying-material exporter (OpenConnect DTLS PSK,
    // draft-mavrogiannopoulos-openconnect).
    let exported = exporter.and_then(|(label, length)| {
        let mut material = vec![0u8; length];
        match tls_stream
            .get_ref()
            .1
            .export_keying_material(&mut material, label, None)
        {
            Ok(_) => Some(material),
            Err(_) => None,
        }
    });
    let alpn = negotiated.alpn.clone();
    // Leaf certificate DER (SSTP crypto binding hashes it).
    let peer_certificate = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert.as_ref().to_vec());
    Ok((
        Box::pin(tls_stream),
        alpn,
        exported,
        negotiated,
        peer_certificate,
    ))
}

/// Like `tls_wrap`, also returning RFC 5705 exporter material
/// for `label` when the rustls path is taken (the only path
/// OpenConnect options can select); `None` on other paths or
/// when export fails, so callers fall back explicitly.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn tls_wrap_exporter(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    label: &[u8],
    length: usize,
) -> Result<(BoxStream, Option<Vec<u8>>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, rest) = tls_wrap_exporter_inner(stream, tls, server, label, length).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn tls_wrap_exporter_inner(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    label: &[u8],
    length: usize,
) -> Result<(BoxStream, Option<Vec<u8>>), CoreError> {
    let vision = common::current_vision_splice().is_some();
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(vision),
    )?;
    if resolved.backend != crate::tls_dispatch::TlsBackend::Rustls {
        let (stream, _) = tls_wrap_alpn(stream, tls, server).await?;
        return Ok((stream, None));
    }
    let resolved_tls = resolve_ech_query(tls, server).await?;
    let tls = resolved_tls.as_ref().unwrap_or(tls);
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(vision),
    )?;
    let stream = maybe_spoof(maybe_fragment(stream, tls)?, Some(tls))?;
    let handshake = async {
        let (stream, _alpn, exported, negotiated, _peer_certificate) =
            rustls_wrap_exporter(stream, tls, server, Some((label, length)), None).await?;
        resolved.validate_handshake_result(&negotiated)?;
        Ok((stream, exported))
    };
    tokio::time::timeout(resolved.handshake_timeout, handshake)
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
}

/// Like `tls_wrap`, also returning the peer leaf certificate
/// DER. SSTP crypto binding (MS-SSTP) hashes the server
/// certificate, so a backend that cannot surface it is an
/// explicit error here rather than a silent zero hash.
pub async fn tls_wrap_peer_certificate(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<(BoxStream, Vec<u8>), CoreError> {
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(false),
    )?;
    if resolved.backend != crate::tls_dispatch::TlsBackend::Rustls {
        return Err(msg(
            "tls: peer certificate unavailable on the selected TLS backend (SSTP crypto binding requires it)",
        ));
    }
    let resolved_tls = resolve_ech_query(tls, server).await?;
    let tls = resolved_tls.as_ref().unwrap_or(tls);
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(false),
    )?;
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let stream = maybe_spoof(maybe_fragment(stream, tls)?, Some(tls))?;
    let handshake = async {
        let (stream, _alpn, _exported, negotiated, peer_certificate) =
            rustls_wrap_exporter(stream, tls, server, None, None).await?;
        resolved.validate_handshake_result(&negotiated)?;
        let peer_certificate =
            peer_certificate.ok_or_else(|| msg("tls: peer presented no certificate"))?;
        Ok::<_, CoreError>((stream, peer_certificate))
    };
    let (stream, peer_certificate) = tokio::time::timeout(resolved.handshake_timeout, handshake)
        .await
        .map_err(|_| msg("tls: handshake timeout"))??;
    Ok((
        common::preserve_raw_fd(stream, underlay_fd),
        peer_certificate,
    ))
}

/// TLS handshake only, returning the raw underlying stream
/// (sing-shadowtls client.go v1/v2). Buffered plaintext beyond the
/// handshake is dropped, as in official.
pub async fn tls_handshake_raw<S>(
    stream: S,
    tls: &TlsOptions,
    server: &str,
    tls12_only: bool,
) -> Result<S, CoreError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let config = tls_tcp_client_config(tls, server, Some(versions))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = tls_server_name(tls, server)?;
    let tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("tls handshake: {e}")))?;
    // Negotiated-version check against the configured bounds
    // intersected with the transport mandate (v1 forces 1.2):
    // min_version 1.3 + v1 already errored pre-handshake in
    // tls_client_config; this catches any residual mismatch.
    let forced = if tls12_only {
        vec![crate::tls_dispatch::TlsVersion::V12]
    } else {
        vec![
            crate::tls_dispatch::TlsVersion::V13,
            crate::tls_dispatch::TlsVersion::V12,
        ]
    };
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::rustls_config(Some(forced)),
    )?;
    let session = tls_stream.get_ref().1;
    resolved.validate_handshake_result(&crate::tls_dispatch::NegotiatedTls {
        version: session
            .protocol_version()
            .and_then(crate::tls_dispatch::TlsVersion::from_rustls)
            .ok_or_else(|| msg("tls: negotiated protocol version missing/unsupported"))?,
        cipher: session
            .negotiated_cipher_suite()
            .map(|suite| format!("{:?}", suite.suite())),
        alpn: session
            .alpn_protocol()
            .map(|proto| String::from_utf8_lossy(proto).into_owned()),
        verification: verification_outcome(tls),
    })?;
    let (raw, _session) = tls_stream.into_inner();
    Ok(raw)
}

#[cfg(test)]
mod h23_tests {
    use super::*;
    use crate::ech_query::{with_ech_config_query, EchConfigQuery};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{duplex, AsyncReadExt};
    use tokio::time::{Duration, Instant};

    #[derive(Clone, Copy, Debug)]
    enum Entry {
        Alpn,
        Exporter,
        Peer,
    }

    const ENTRIES: [Entry; 3] = [Entry::Alpn, Entry::Exporter, Entry::Peer];

    async fn failure(entry: Entry, tls: &TlsOptions, stream: BoxStream) -> String {
        let server = "h23.test";
        let err = match entry {
            Entry::Alpn => tls_wrap_alpn(stream, tls, server).await.err(),
            Entry::Exporter => tls_wrap_exporter(stream, tls, server, b"EXPORTER-h23", 32)
                .await
                .err(),
            Entry::Peer => tls_wrap_peer_certificate(stream, tls, server).await.err(),
        };
        err.expect("negative case must fail").to_string()
    }

    fn query_options() -> TlsOptions {
        TlsOptions {
            enabled: true,
            ech: Some(common::EchOptions {
                enabled: true,
                ..Default::default()
            }),
            handshake_timeout: "20ms".into(),
            ..Default::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn version_errors_precede_lookup_and_handshake() {
        let handler: EchConfigQuery = Arc::new(|_| panic!("invalid options reached DNS"));
        for entry in ENTRIES {
            let mut tls = query_options();
            tls.min_version = "1.3".into();
            tls.max_version = "1.2".into();
            tls.engine = "apple".into();
            tls.handshake_timeout = "bad".into();
            let (stream, mut peer) = duplex(8192);
            let err = with_ech_config_query(
                handler.clone(),
                Box::pin(failure(entry, &tls, Box::pin(stream))),
            )
            .await;
            assert_eq!(
                err, "tls: min_version 1.3 greater than max_version 1.2",
                "{entry:?}"
            );
            assert_eq!(
                peer.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn lookup_error_outlives_handshake_budget_without_writing() {
        for entry in ENTRIES {
            let calls = Arc::new(AtomicUsize::new(0));
            let count = calls.clone();
            let handler: EchConfigQuery = Arc::new(move |name| {
                assert_eq!(name, "h23.test");
                count.fetch_add(1, Ordering::Relaxed);
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    Err(msg("h23 lookup failed"))
                })
            });
            let tls = query_options();
            let (stream, mut peer) = duplex(8192);
            let start = Instant::now();
            let err =
                with_ech_config_query(handler, Box::pin(failure(entry, &tls, Box::pin(stream))))
                    .await;
            assert_eq!(err, "h23 lookup failed", "{entry:?}");
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            assert!(start.elapsed() >= Duration::from_millis(80));
            assert_eq!(
                peer.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_peer_times_out_after_client_hello() {
        for entry in ENTRIES {
            for (raw, ms) in [("", 15000), ("0s", 15000), ("20ms", 20)] {
                let tls = TlsOptions {
                    enabled: true,
                    handshake_timeout: raw.into(),
                    ..Default::default()
                };
                let (stream, mut peer) = duplex(65536);
                let start = Instant::now();
                let err = failure(entry, &tls, Box::pin(stream)).await;
                assert_eq!(err, "tls: handshake timeout", "{entry:?}");
                assert!((Duration::from_millis(ms)..=Duration::from_millis(ms + 1))
                    .contains(&start.elapsed()));
                assert_eq!(peer.read_u8().await.unwrap(), 22);
            }
        }
    }
}

#[cfg(test)]
mod config_cache_tests {
    use super::*;

    #[test]
    fn batch100_empty_server_name_and_ech_retry_templates() {
        let mut t = TlsOptions {
            server_name: Some(String::new()),
            ..Default::default()
        };
        assert_eq!(
            tls_server_name(&t, "inside.test").unwrap().to_str(),
            "inside.test"
        );
        assert_eq!(
            crate::tls_dispatch::client_sni(&t, "inside.test.").as_deref(),
            Some("inside.test")
        );
        t.ech = Some(common::EchOptions {
            enabled: true,
            config_path: "fixture.test".into(),
            ..Default::default()
        });
        for name in [
            "",
            "chrome",
            "chrome_psk",
            "chrome_psk_shuffle",
            "chrome_padding_psk_shuffle",
            "chrome_pq",
            "chrome_pq_psk",
            "firefox",
            "edge",
            "randomized",
        ] {
            t.utls = Some(common::UtlsOptions {
                enabled: true,
                fingerprint: name.to_owned(),
            });
            assert_eq!(
                can_retry_static_ech(&t),
                !matches!(name, "edge" | "randomized")
            );
        }
    }

    #[test]
    fn static_ech_requires_a_typed_nonempty_rejection() {
        use rustls::PeerIncompatible::ServerRejectedEncryptedClientHello as Rejected;
        use std::io::{Error, ErrorKind};
        for configs in [None, Some(vec![])] {
            let error = Error::new(
                ErrorKind::InvalidData,
                rustls::Error::PeerIncompatible(Rejected(configs)),
            );
            assert!(ech_retry_list(&error).is_none());
        }
        let text = Error::new(ErrorKind::InvalidData, "ServerRejectedEncryptedClientHello");
        assert!(ech_retry_list(&text).is_none());
    }

    #[test]
    fn dynamic_ech_only_with_standard_verification() {
        let tls = TlsOptions {
            enabled: true,
            ech: Some(common::EchOptions {
                enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(can_retry_ech(&tls));
        assert!(!can_retry_static_ech(&tls));
        let variations: [fn(&mut TlsOptions); 13] = [
            |t| t.ech.as_mut().unwrap().enabled = false,
            |t| t.disable_sni = true,
            |t| t.insecure = true,
            |t| t.certificate_server_name = "override.test".into(),
            |t| t.certificate_pin_sha256 = "unused".into(),
            |t| t.certificate_sha256.push(String::new()),
            |t| t.certificate_public_key_sha256.push(String::new()),
            |t| t.client_certificate.push(String::new()),
            |t| t.client_certificate_path = "unused".into(),
            |t| t.client_key.push(String::new()),
            |t| t.client_key_path = "unused".into(),
            |t| t.utls.get_or_insert_with(Default::default).enabled = true,
            |t| t.reality.get_or_insert_with(Default::default).enabled = true,
        ];
        for change in variations {
            let mut other = tls.clone();
            change(&mut other);
            assert!(!can_retry_ech(&other));
        }
    }

    #[test]
    fn static_ech_excludes_query_only_and_nonstandard_verification() {
        let mut tls = TlsOptions {
            enabled: true,
            ech: Some(common::EchOptions {
                enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!can_retry_static_ech(&tls));
        tls.ech.as_mut().unwrap().config_path = "unused".into();
        assert!(can_retry_static_ech(&tls));
        tls.ech.as_mut().unwrap().config = vec![String::new()];
        assert!(!can_retry_static_ech(&tls));
        tls.ech.as_mut().unwrap().config.clear();
        tls.insecure = true;
        assert!(!can_retry_static_ech(&tls));
        tls.insecure = false;
        tls.certificate_server_name = "override.test".into();
        assert!(!can_retry_static_ech(&tls));
        tls.certificate_server_name.clear();
        tls.certificate_public_key_sha256.push(String::new());
        assert!(!can_retry_static_ech(&tls));
    }

    /// Custom roots from `certificate_path` are read once:
    /// replacing the file with garbage of the same length
    /// and restored mtime (same stamp) still serves the
    /// cached config, while a stamp change rebuilds and
    /// surfaces the parse error.
    #[cfg(unix)]
    #[test]
    fn client_config_cached_and_custom_roots_not_reread() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
        let pem = certified.cert.pem();
        let path = std::env::temp_dir().join(format!(
            "sing-box-tls-config-cache-test-{}.pem",
            std::process::id()
        ));
        std::fs::write(&path, &pem).unwrap();
        let stamp = crate::verify::pem_file_stamp(path.to_str().unwrap()).unwrap();
        let tls = TlsOptions {
            enabled: true,
            certificate_path: path.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let first = tls_client_config(&tls, "example.com", None).unwrap();
        assert!(first.enable_sni);
        // Same length, same mtime, garbage content: a
        // re-read would fail to parse, the cache must not.
        std::fs::write(&path, "x".repeat(pem.len())).unwrap();
        let times = [
            libc::timespec {
                tv_sec: (stamp.1 / 1_000_000_000) as libc::time_t,
                tv_nsec: (stamp.1 % 1_000_000_000) as libc::c_long,
            },
            libc::timespec {
                tv_sec: (stamp.1 / 1_000_000_000) as libc::time_t,
                tv_nsec: (stamp.1 % 1_000_000_000) as libc::c_long,
            },
        ];
        let c_path = std::ffi::CString::new(path.to_string_lossy().as_bytes()).unwrap();
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0);
        assert_eq!(
            crate::verify::pem_file_stamp(path.to_str().unwrap()).unwrap(),
            stamp
        );
        tls_client_config(&tls, "example.com", None)
            .expect("cached config served without re-reading custom roots");
        // Stamp change (different length): rebuild re-reads
        // and the garbage surfaces as an error.
        std::fs::write(&path, "garbage").unwrap();
        assert!(tls_client_config(&tls, "example.com", None).is_err());
        let _ = std::fs::remove_file(&path);
    }

    /// Different options never share a cached config:
    /// disable_sni flips enable_sni per config.
    #[test]
    fn client_config_cache_key_distinguishes_options() {
        let mut tls = TlsOptions {
            enabled: true,
            insecure: true,
            ..Default::default()
        };
        assert!(
            tls_client_config(&tls, "example.com", None)
                .unwrap()
                .enable_sni
        );
        tls.disable_sni = true;
        assert!(
            !tls_client_config(&tls, "example.com", None)
                .unwrap()
                .enable_sni
        );
        tls.disable_sni = false;
        assert!(
            tls_client_config(&tls, "example.com", None)
                .unwrap()
                .enable_sni
        );
    }

    #[test]
    fn cache_key_preserves_variable_field_boundaries() {
        let key = |tls: &TlsOptions| {
            client_config_cache_key(tls, "scope.test", None, crate::tls_dispatch::EntryKind::Tcp)
                .unwrap()
        };
        let mut tls = TlsOptions {
            enabled: true,
            server_name: Some("a.test".into()),
            alpn: vec!["ab".into(), "c".into()],
            certificate: vec!["x".repeat(4096), "yz".into()],
            ..Default::default()
        };
        let original = key(&tls);
        assert_eq!(original, key(&tls.clone()));

        tls.alpn = vec!["a".into(), "bc".into()];
        assert_ne!(original, key(&tls));
        tls.alpn = vec!["ab".into(), "c".into()];
        tls.certificate = vec![format!("{}y", "x".repeat(4096)), "z".into()];
        assert_ne!(original, key(&tls));

        let same_size = key(&tls);
        tls.server_name = Some("b.test".into());
        assert_ne!(same_size, key(&tls));
        let other_name = key(&tls);
        tls.client_certificate.push("client-a".into());
        assert_ne!(other_name, key(&tls));
        let first_client = key(&tls);
        tls.client_certificate[0] = "client-b".into();
        assert_ne!(first_client, key(&tls));
    }

    #[test]
    fn config_cache_preserves_identity_and_verifier_boundaries() {
        use crate::tls_dispatch::EntryKind::{RustlsConfig, Tcp};
        let mut tls = TlsOptions {
            enabled: true,
            insecure: true,
            ..Default::default()
        };
        let server = "scope.test";
        let a = runtime::EngineScope::new();
        let b = runtime::EngineScope::new();
        let get = |scope: &runtime::EngineScope, tls: &TlsOptions, entry| {
            scope.sync_scope(|| tls_client_config_entry(tls, server, None, entry).unwrap())
        };
        let mut original = get(&a, &tls, RustlsConfig);
        let same = |c: &rustls::ClientConfig, d: &rustls::ClientConfig| {
            Arc::ptr_eq(c.crypto_provider(), d.crypto_provider())
        };
        original.alpn_protocols.push(b"test".to_vec());
        let again = get(&a, &tls, RustlsConfig);
        assert!(same(&original, &again));
        assert!(again.alpn_protocols.is_empty());
        assert!(!same(&original, &get(&b, &tls, RustlsConfig)));
        assert!(!same(&original, &get(&a, &tls, Tcp)));
        let forced = a.sync_scope(|| {
            tls_client_config(&tls, server, Some(&[&rustls::version::TLS13])).unwrap()
        });
        assert!(!same(&original, &forced));
        tls.alpn.push("h2".into());
        assert!(!same(&original, &get(&a, &tls, RustlsConfig)));
        tls.alpn.clear();
        tls.insecure = false;
        tls.certificate = vec![rcgen::generate_simple_self_signed(vec![server.into()])
            .unwrap()
            .cert
            .pem()];
        let roots = get(&a, &tls, RustlsConfig);
        assert!(!same(&original, &roots));
        tls.certificate = vec![rcgen::generate_simple_self_signed(vec![server.into()])
            .unwrap()
            .cert
            .pem()];
        assert!(!same(&roots, &get(&a, &tls, RustlsConfig)));
        tls.certificate = vec!["invalid".into()];
        assert!(a
            .sync_scope(|| tls_client_config(&tls, server, None))
            .is_err());
    }
}

#[cfg(test)]
#[path = "client_sessions.rs"]
mod client_sessions;
