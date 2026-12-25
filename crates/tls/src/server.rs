//! Inbound TLS server config and accept (official:
//! `common/tls` std_server.go; split from `tls.rs`,
//! layout batch 3, pure move).

use crate::client::{
    below_tls12_requested, curve_kx_groups, rustls_cipher_suites, unsupported_tls_version_error,
    SECP521R1,
};
use crate::verify::{extract_spki, pem_blocks, pin_matches, read_pem_source};
use common::msg;
use common::BoxStream;
use common::CoreError;
use std::sync::Arc;
// ---- Inbound TLS server (official: common/tls std_server.go,
// option/tls.go InboundTLSOptions) ----

/// Build a rustls server config from InboundTLSOptions.
/// `default_alpn` applies when tls.alpn is empty (naive/hy2: h3,
/// http inbound: h2+http/1.1, trojan: http/1.1 upstream default
/// is none; callers pass what their protocol needs).
/// certificate_provider / legacy acme resolve through
/// `cert_provider` registry (std_server.go GetCertificate);
/// a provider miss errors here instead of falling back to a
/// static certificate. Client authentication follows
/// std_server.go exactly (client_auth_plan); insecure without
/// a certificate generates a per-SNI self-signed certificate
/// (F-T2, below).
/// Client authentication plan (common/tls/std_server.go):
/// any client_certificate/path/sha256/public_key_sha256 with
/// mode NoClientCert promotes to RequireAndVerify; pin/CA
/// handling applies only in VerifyIfGiven/RequireAndVerify
/// (request/require-any ignore both, official intent);
/// verify modes with neither CA nor pin, and pin+CA together,
/// are config errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientAuthPlan {
    None,
    /// RequestClientCert / RequireAnyClientCert: any
    /// certificate, proof of possession only.
    Any {
        mandatory: bool,
    },
    VerifyCa {
        mandatory: bool,
    },
    VerifyPin {
        mandatory: bool,
    },
}

pub(crate) fn client_auth_plan(
    tls: &common::InboundTlsOptions,
) -> Result<ClientAuthPlan, CoreError> {
    let has_ca = !tls.client_certificate.is_empty() || !tls.client_certificate_path.is_empty();
    let has_pin = !tls.client_certificate_sha256.is_empty()
        || !tls.client_certificate_public_key_sha256.is_empty();
    let mode = match tls.client_authentication.as_str() {
        "" | "no" if has_ca || has_pin => "require-and-verify",
        "" | "no" => return Ok(ClientAuthPlan::None),
        "request" => return Ok(ClientAuthPlan::Any { mandatory: false }),
        "require-any" => return Ok(ClientAuthPlan::Any { mandatory: true }),
        "verify-if-given" | "require-and-verify" => tls.client_authentication.as_str(),
        other => return Err(msg(format!("tls: unknown client_authentication: {other}"))),
    };
    let mandatory = mode == "require-and-verify";
    if has_pin && has_ca {
        return Err(msg(
            "client_certificate_sha256 or client_certificate_public_key_sha256 is conflict with client_certificate or client_certificate_path",
        ));
    }
    if has_pin {
        Ok(ClientAuthPlan::VerifyPin { mandatory })
    } else if has_ca {
        Ok(ClientAuthPlan::VerifyCa { mandatory })
    } else {
        Err(msg(
            "missing client_certificate, client_certificate_path, client_certificate_sha256 or client_certificate_public_key_sha256 for client authentication",
        ))
    }
}

/// common/tls std_server.go + ech.go (official f081e0e,
/// superseding the 1.14.11 inline-wins reload rule):
/// inline material and a path for the same slot conflict
/// and error, instead of the path being silently ignored
/// (or, for client_certificate, merged).
pub fn validate_inbound_tls_conflicts(tls: &common::InboundTlsOptions) -> Result<(), CoreError> {
    if !tls.certificate.is_empty() && !tls.certificate_path.is_empty() {
        return Err(msg("certificate is conflict with certificate_path"));
    }
    if !tls.key.is_empty() && !tls.key_path.is_empty() {
        return Err(msg("key is conflict with key_path"));
    }
    if !tls.client_certificate.is_empty() && !tls.client_certificate_path.is_empty() {
        return Err(msg(
            "client_certificate is conflict with client_certificate_path",
        ));
    }
    if !tls.ech_key.is_empty() && !tls.ech_key_path.is_empty() {
        return Err(msg("ech.key is conflict with ech.key_path"));
    }
    Ok(())
}

pub fn tls_server_config(
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
) -> Result<Arc<rustls::ServerConfig>, CoreError> {
    validate_inbound_tls_conflicts(tls)?;
    // std_server.go: with a certificate provider the static
    // certificate/key are not read at all, and insecure is an
    // error (errInsecureUnused).
    let cert_provider = match crate::cert_provider::tls_provider_key(tls) {
        Some(key) => {
            if tls.certificate_provider_key.is_some() && tls.acme_provider_key.is_some() {
                return Err(msg("certificate_provider and acme are mutually exclusive"));
            }
            if tls.insecure {
                return Err(msg("tls: insecure is unused with certificate_provider"));
            }
            Some(crate::cert_provider::lookup(&key).ok_or_else(|| {
                msg(format!(
                    "certificate provider not found: {}",
                    key.trim_start_matches('\u{1}')
                ))
            })?)
        }
        None => None,
    };
    // std_server.go: certificate and key both absent +
    // insecure -> GetCertificate generates a per-SNI
    // self-signed certificate (mkcert.go GenerateKeyPair).
    // Only one absent is still missing certificate/key.
    let insecure_fallback = cert_provider.is_none()
        && tls.insecure
        && tls.certificate.is_empty()
        && tls.certificate_path.is_empty()
        && tls.key.is_empty()
        && tls.key_path.is_empty();
    let static_key = if cert_provider.is_none() && !insecure_fallback {
        let cert_pem = read_pem_source(&tls.certificate, &tls.certificate_path, "certificate")?
            .ok_or_else(|| msg("tls: missing certificate"))?;
        let key_pem = read_pem_source(&tls.key, &tls.key_path, "key")?
            .ok_or_else(|| msg("tls: missing key"))?;
        let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
            pem_blocks(&cert_pem, "CERTIFICATE")
                .into_iter()
                .map(rustls::pki_types::CertificateDer::from)
                .collect();
        if chain.is_empty() {
            return Err(msg("tls: failed to parse certificate"));
        }
        let key_der = pem_blocks(&key_pem, "")
            .into_iter()
            .next()
            .ok_or_else(|| msg("tls: failed to parse key"))?;
        Some((chain, key_der))
    } else {
        None
    };
    if below_tls12_requested(&tls.min_version, &tls.max_version) {
        // TLS 1.0/1.1 support was removed on every entry,
        // including QUIC/ECH server configs.
        return Err(unsupported_tls_version_error(
            &tls.min_version,
            &tls.max_version,
        ));
    }
    // Same unified range rules as the client: min > max and
    // explicit below-1.2 bounds error explicitly above
    // instead of one bound silently winning.
    let versions: Vec<&'static rustls::SupportedProtocolVersion> =
        crate::tls_dispatch::resolve_server_versions(&tls.min_version, &tls.max_version)?
            .iter()
            .filter_map(|version| version.rustls())
            .collect();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !tls.cipher_suites.is_empty() {
        provider.cipher_suites = rustls_cipher_suites(&tls.cipher_suites)?;
    }
    if !tls.curve_preferences.is_empty() {
        // Same five-curve set and explicit-error rule as the
        // client path (curve_kx_groups).
        provider.kx_groups = curve_kx_groups(&tls.curve_preferences)?;
    } else if !provider
        .kx_groups
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::secp521r1)
    {
        // Go default CurvePreferences include P521 (see the
        // client path); accept secp521r1 shares by default.
        provider.kx_groups.push(&SECP521R1);
    }
    let provider = Arc::new(provider);
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(|e| msg(format!("tls: config: {e}")))?;
    // Client authentication (common/tls std_server.go).
    let client_roots = {
        let mut roots = rustls::RootCertStore::empty();
        let mut pems: Vec<String> = tls.client_certificate.clone();
        for path in &tls.client_certificate_path {
            pems.push(
                std::fs::read_to_string(path)
                    .map_err(|e| msg(format!("tls: read client certificate: {e}")))?,
            );
        }
        for pem in &pems {
            for der in pem_blocks(pem, "CERTIFICATE") {
                roots
                    .add(rustls::pki_types::CertificateDer::from(der))
                    .map_err(|e| msg(format!("tls: client certificate: {e}")))?;
            }
        }
        roots
    };
    let builder = match client_auth_plan(tls)? {
        ClientAuthPlan::None => builder.with_no_client_auth(),
        ClientAuthPlan::Any { mandatory } => {
            builder.with_client_cert_verifier(Arc::new(AcceptAnyClientVerifier { mandatory }))
        }
        ClientAuthPlan::VerifyPin { mandatory } => {
            builder.with_client_cert_verifier(Arc::new(ClientPinVerifier {
                cert_pins: tls.client_certificate_sha256.clone(),
                spki_pins: tls.client_certificate_public_key_sha256.clone(),
                optional: !mandatory,
            }))
        }
        ClientAuthPlan::VerifyCa { mandatory } => {
            if client_roots.is_empty() {
                return Err(msg("tls: invalid client certificate strings"));
            }
            let mut verifier =
                rustls::server::WebPkiClientVerifier::builder(Arc::new(client_roots));
            if !mandatory {
                verifier = verifier.allow_unauthenticated();
            }
            let verifier = verifier
                .build()
                .map_err(|e| msg(format!("tls: client verifier: {e}")))?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let certified = match static_key {
        Some((chain, key_der)) => {
            let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
                .map_err(|e| msg(format!("tls: parse key: {e}")))?;
            let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
                .map_err(|e| msg(format!("tls: key pair: {e}")))?;
            let certified = rustls::sign::CertifiedKey::new(chain, signing_key);
            // CertifiedKey::new does not verify the pair.
            certified
                .keys_match()
                .map_err(|e| msg(format!("tls: certificate/key mismatch: {e}")))?;
            Some(Arc::new(certified))
        }
        None => None,
    };
    let config_provider = cert_provider.clone();
    let mut config = builder.with_cert_resolver(Arc::new(SniCertResolver {
        certified,
        provider: cert_provider,
        server_names: {
            let mut names = tls.server_names.clone();
            if let Some(name) = &tls.server_name {
                names.push(name.clone());
            }
            names
        },
        reject_unknown_sni: tls.reject_unknown_sni,
        insecure_fallback,
        generated: std::sync::Mutex::new(std::collections::HashMap::new()),
    }));
    config.alpn_protocols = if tls.alpn.is_empty() {
        default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    } else {
        tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    // std_server.go GetConfigForClient: a pure acme-tls/1
    // offer gets the challenge certificate. rustls selects
    // ALPN from this list, so acme-tls/1 must be offered; the
    // resolver only returns the challenge certificate for a
    // pure acme-tls/1 offer, mirroring the clone-config check.
    if let Some(provider) = &config_provider {
        for proto in provider.acme_next_protos() {
            if !config.alpn_protocols.contains(&proto.as_bytes().to_vec()) {
                config.alpn_protocols.push(proto.into_bytes());
            }
        }
    }
    // QUIC 0-RTT is opt-in per protocol (F-Q3): the QUIC
    // server builder raises this only where official sets
    // Allow0RTT (tuic zero_rtt_handshake, naive/http h3).
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// Accept one TLS connection (handshake_timeout honored).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn tls_accept(
    stream: BoxStream,
    config: Arc<rustls::ServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        tls_accept_inner(stream, config, handshake_timeout).await?,
        underlay_fd,
    ))
}

async fn tls_accept_inner(
    stream: BoxStream,
    config: Arc<rustls::ServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
) -> Result<BoxStream, CoreError> {
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let accept = acceptor.accept(stream);
    // None/zero -> official default 15s, never unbounded
    // (common/tls/server.go ServerHandshake).
    let timeout = common::normalize_tls_handshake_timeout(handshake_timeout);
    let tls = tokio::time::timeout(timeout, accept)
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
        .map_err(|e| msg(format!("tls: handshake: {e}")))?;
    Ok(Box::pin(tls))
}

/// Like `tls_accept`, also returning negotiated ALPN
/// (trojan fallback_for_alpn, naive/http h2 selection).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn tls_accept_alpn(
    stream: BoxStream,
    config: Arc<rustls::ServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, rest) = tls_accept_alpn_inner(stream, config, handshake_timeout).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn tls_accept_alpn_inner(
    stream: BoxStream,
    config: Arc<rustls::ServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let accept = acceptor.accept(stream);
    // None/zero -> official default 15s, never unbounded
    // (common/tls/server.go ServerHandshake).
    let timeout = common::normalize_tls_handshake_timeout(handshake_timeout);
    let tls = tokio::time::timeout(timeout, accept)
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
        .map_err(|e| msg(format!("tls: handshake: {e}")))?;
    // The server config already restricts versions to the
    // resolved inbound range; verify a version was actually
    // negotiated rather than assuming it.
    if tls
        .get_ref()
        .1
        .protocol_version()
        .and_then(crate::tls_dispatch::TlsVersion::from_rustls)
        .is_none()
    {
        return Err(msg("tls: negotiated protocol version missing/unsupported"));
    }
    let alpn = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    Ok((Box::pin(tls), alpn))
}

struct SniCertResolver {
    certified: Option<Arc<rustls::sign::CertifiedKey>>,
    provider: Option<Arc<dyn crate::cert_provider::CertProvider>>,
    server_names: Vec<String>,
    reject_unknown_sni: bool,
    /// insecure + no certificate/key: generate per-SNI
    /// self-signed (std_server.go GetCertificate). Cached
    /// per name; official regenerates per handshake, the
    /// observable difference is only certificate stability.
    insecure_fallback: bool,
    generated: std::sync::Mutex<std::collections::HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
}

/// mkcert.go GenerateKeyPair equivalent: self-signed,
/// SAN = SNI (IP SAN for IP names), short validity.
pub(crate) fn generate_self_signed(server_name: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
    let name = if server_name.is_empty() {
        "localhost"
    } else {
        server_name
    };
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).ok()?;
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).ok()?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    params.not_before =
        rcgen::date_time_ymd(1970, 1, 1) + now - std::time::Duration::from_secs(3600);
    params.not_after =
        rcgen::date_time_ymd(1970, 1, 1) + now + std::time::Duration::from_secs(3600);
    let cert = params.self_signed(&key_pair).ok()?;
    let chain = vec![rustls::pki_types::CertificateDer::from(cert.der().to_vec())];
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).ok()?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der).ok()?;
    Some(Arc::new(rustls::sign::CertifiedKey::new(
        chain,
        signing_key,
    )))
}

impl std::fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniCertResolver").finish()
    }
}

impl rustls::server::ResolvesServerCert for SniCertResolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        if self.reject_unknown_sni && !self.server_names.is_empty() {
            let sni = hello.server_name().unwrap_or_default();
            if !self
                .server_names
                .iter()
                .any(|name| name.eq_ignore_ascii_case(sni))
            {
                return None;
            }
        }
        if let Some(provider) = &self.provider {
            let alpn: Vec<Vec<u8>> = hello
                .alpn()
                .map(|protos| protos.map(|p| p.to_vec()).collect())
                .unwrap_or_default();
            return provider.resolve(hello.server_name(), &alpn);
        }
        if self.certified.is_none() && self.insecure_fallback {
            let name = hello.server_name().unwrap_or_default().to_string();
            let mut generated = self.generated.lock().unwrap();
            if let Some(certified) = generated.get(&name) {
                return Some(certified.clone());
            }
            let certified = generate_self_signed(&name)?;
            generated.insert(name, certified.clone());
            return Some(certified);
        }
        self.certified.clone()
    }
}

/// Go RequestClientCert / RequireAnyClientCert: request a
/// certificate, verify only proof of possession
/// (CertificateVerify signature), never the chain.
#[derive(Debug)]
struct AcceptAnyClientVerifier {
    mandatory: bool,
}

impl rustls::server::danger::ClientCertVerifier for AcceptAnyClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct ClientPinVerifier {
    cert_pins: Vec<String>,
    spki_pins: Vec<String>,
    optional: bool,
}

impl rustls::server::danger::ClientCertVerifier for ClientPinVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        !self.optional
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        use sha2::Digest as _;
        let cert_digest = sha2::Sha256::digest(end_entity.as_ref());
        if pin_matches(&self.cert_pins, &cert_digest) {
            return Ok(rustls::server::danger::ClientCertVerified::assertion());
        }
        // SPKI pin: hash the subjectPublicKeyInfo element.
        if let Some(spki) = extract_spki(end_entity.as_ref()) {
            let spki_digest = sha2::Sha256::digest(spki);
            if pin_matches(&self.spki_pins, &spki_digest) {
                return Ok(rustls::server::danger::ClientCertVerified::assertion());
            }
        }
        Err(rustls::Error::General(
            "tls: client certificate pin mismatch".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
