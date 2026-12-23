//! Outbound TLS client config and wrap entries (official:
//! `common/tls` std_client.go; split from `tls.rs`,
//! layout batch 3, pure move).

use crate::ech_query::{ech_config_list, resolve_ech_query};
use crate::fragment::{maybe_fragment, maybe_spoof};
use crate::verify::{
    effective_roots, normalize_private_key_der, pem_blocks, read_pem_source, TlsVerifier,
    VerifierMode,
};
use common::msg;
use common::BoxStream;
use common::CoreError;
use common::TlsOptions;
use std::sync::Arc;
/// Client certificate chain + PKCS#8 key DER, if configured.
#[allow(clippy::type_complexity)]
pub fn client_cert(tls: &TlsOptions) -> Result<Option<(Vec<Vec<u8>>, Vec<u8>)>, CoreError> {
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
            excludes: &["ech"],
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
    let (stream, rest) = tls_wrap_alpn_inner(stream, tls, server).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn tls_wrap_alpn_inner(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<(BoxStream, Option<String>), CoreError> {
    // Capability resolution first: unsupported combinations
    // (including an explicit TLS 1.0/1.1 bound) error before
    // ECH query, fragmentation or any handshake byte
    // (tls_dispatch.rs) — checked before the ECH query so a
    // conflicting config fails without a DNS fetch, and never
    // reached by retrying a failed TLS 1.2+ handshake at a
    // lower version (no downgrade).
    let vision = common::current_vision_splice().is_some();
    crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(vision),
    )?;
    // Query-only ECH: fetch the config list from DNS HTTPS
    // before the handshake (common/tls/ech.go).
    let resolved_tls = resolve_ech_query(tls, server).await?;
    let tls = resolved_tls.as_ref().unwrap_or(tls);
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(vision),
    )?;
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
                let roots = effective_roots(tls)?;
                let client = client_cert(tls)?;
                crate::tls13::dial_tls13(stream, tls, server, &roots, client.as_ref()).await?
            }
            crate::tls_dispatch::TlsBackend::Rustls => {
                let (stream, _alpn, _exported, negotiated, _peer_certificate) =
                    rustls_wrap_exporter(stream, tls, server, None).await?;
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
        use p521::elliptic_curve::sec1::ToEncodedPoint;
        let secret = p521_secret()?;
        let public = secret
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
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

fn tls_client_config_entry(
    tls: &TlsOptions,
    server: &str,
    force_versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
    entry: crate::tls_dispatch::EntryKind,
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
    let ech_list = ech_config_list(tls)?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !tls.cipher_suites.is_empty() {
        provider.cipher_suites = rustls_cipher_suites(&tls.cipher_suites)?;
    }
    if !tls.curve_preferences.is_empty() {
        provider.kx_groups = curve_kx_groups(&tls.curve_preferences)?;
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
        // ECH+uTLS errors in the resolver (no backend honors
        // both) instead of losing the fingerprint shape.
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
    let cert_pins = crate::tls13::decode_pins(&tls.certificate_sha256)?;
    let spki_pins = crate::tls13::decode_pins(&tls.certificate_public_key_sha256)?;
    let verify_name = resolved.verify_name.clone();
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
            roots_der: effective_roots(tls)?,
            verify_name,
        }
    };
    let builder = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TlsVerifier {
            mode,
            scope: runtime::current_engine_scope(),
        }));
    let mut config = match client_cert(tls)? {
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
        tls.server_name
            .clone()
            .unwrap_or_else(|| server.to_string())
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

async fn rustls_wrap_exporter(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    exporter: Option<(&[u8], usize)>,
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
    let config = tls_client_config_entry(tls, server, None, crate::tls_dispatch::EntryKind::Tcp)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = tls_server_name(tls, server)?;
    let tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("tls handshake: {e}")))?;
    let session = tls_stream.get_ref().1;
    let negotiated = crate::tls_dispatch::NegotiatedTls {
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
    };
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
            rustls_wrap_exporter(stream, tls, server, Some((label, length))).await?;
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
            rustls_wrap_exporter(stream, tls, server, None).await?;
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
    let config = tls_client_config(tls, server, Some(versions))?;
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
