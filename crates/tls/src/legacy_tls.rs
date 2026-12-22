//! Optional TLS 1.0/1.1 legacy backend (feature `legacy-tls`,
//! default off), client and TCP server.
//!
//! Backend: vendored OpenSSL 3 (`openssl` crate `=0.10.82`
//! with `vendored`, i.e. openssl-sys 0.9.118 / openssl-src
//! 300.x with legacy algorithms) + `tokio-openssl`, as a
//! fourth, optional backend beside rustls (main engine), the
//! hand-written TLS 1.3 REALITY/Vision/uTLS path, and the
//! BoringSSL fingerprint backend. It does not take over
//! REALITY/ECH/QUIC/DTLS (dispatchers error on those
//! combinations) and does not change any default: the
//! OpenSSL security level is lowered to 0 only on the fresh
//! per-connection context created here, never globally and
//! never on a shared/default context. openssl-sys init does
//! not load an openssl.cnf, and min/max version plus cipher
//! list are set explicitly, so a system MinProtocol/SECLEVEL
//! config cannot silently block or widen this path.
//!
//! (For the record: the pinned BoringSSL 5.6.1 was verified
//! empirically to still negotiate TLS 1.0/1.1 — client
//! against `openssl s_server -tls1/-tls1_1` and in-process
//! pairs — so TLS<1.2 is not removed there; it stays
//! fingerprint-only by design, and legacy runs on OpenSSL.)
//!
//! Dispatch is explicit and one-way, decided by the
//! Capability Resolver (tls_dispatch.rs) for the client and
//! the accept dispatcher (ech_server.rs) for the server:
//! this module runs only when min_version or max_version
//! names 1.0/1.1. The default minimum stays TLS 1.2, and a
//! failed TLS 1.2+ handshake is never retried here (no
//! downgrade). Without the feature those configs error
//! naming `legacy-tls`.
//!
//! Certificate verification reuses the exact rustls-path
//! semantics instead of OpenSSL's store: the handshake runs
//! with verification deferred, then the peer chain is checked
//! with tls13::verify_chain (effective roots incl. the
//! top-level certificate store, certificate_server_name,
//! NTP-corrected clock) / verify_pinned /
//! verify_certificate_pin before the stream is handed out, so
//! no application data is sent to an unverified peer. The
//! handshake signature itself is still verified by OpenSSL
//! against the presented certificate. Server-side client
//! authentication mirrors tls_server_config's mapping the
//! same way (accept during the handshake, verify after).
//!
//! Security-level scope: level 0 is what lets TLS 1.0/1.1
//! negotiate at all, but a legacy range (e.g. min 1.0 /
//! max 1.3) can also negotiate TLS 1.3, and that handshake
//! must not inherit the relaxation. When the negotiated
//! version is TLS 1.3 the peer chain is therefore checked
//! for weak keys/signatures (RSA < 2048, EC < 256-bit,
//! MD5/SHA1/SHA224 chain signatures) and rejected before
//! the stream is handed out, in every verification mode
//! including `insecure` and correct-pin: those policies
//! waive identity checks, not key strength at TLS 1.3.
//! Negotiated TLS 1.0-1.2 keeps the explicitly configured
//! legacy tolerance.
//!
//! Deviations (explicit): ECH/uTLS/REALITY/Vision and
//! certificate_provider/acme combined with 1.0/1.1 error in
//! the dispatchers / below; no session resumption across
//! dials (fresh context per dial/accept); QUIC/DTLS never
//! reach here.

use common::{msg, BoxStream, CoreError};
use common::{InboundTlsOptions, TlsOptions};
use openssl::pkey::PKey;
use openssl::ssl::{
    AlpnError, NameType, SniError, Ssl, SslConnector, SslContextBuilder, SslMethod, SslOptions,
    SslVerifyMode, SslVersion,
};
use openssl::x509::X509;
use std::pin::Pin;

/// Go crypto/tls default cipher suites for TLS <= 1.2, in
/// OpenSSL names and Go's preference order (ECDHE AEAD,
/// ECDHE CBC, RSA CBC, RSA 3DES last). TLS 1.3 suites are
/// fixed by OpenSSL. Used only on this legacy path; the
/// rustls/boring-utls defaults are untouched.
const LEGACY_DEFAULT_CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:\
    ECDHE-RSA-AES128-GCM-SHA256:\
    ECDHE-ECDSA-AES256-GCM-SHA384:\
    ECDHE-RSA-AES256-GCM-SHA384:\
    ECDHE-ECDSA-CHACHA20-POLY1305:\
    ECDHE-RSA-CHACHA20-POLY1305:\
    ECDHE-ECDSA-AES128-SHA:\
    ECDHE-RSA-AES128-SHA:\
    ECDHE-ECDSA-AES256-SHA:\
    ECDHE-RSA-AES256-SHA:\
    AES128-SHA:\
    AES256-SHA:\
    DES-CBC3-SHA";

/// Map one official cipher_suites name (Go
/// tls.CipherSuites() plus InsecureCipherSuites()) to its
/// OpenSSL name and whether it can run below TLS 1.2.
/// `None` = not a Go name at all.
fn cipher_suite(name: &str) -> Option<(&'static str, bool)> {
    Some(match name {
        // TLS 1.2-only AEAD suites (also the six the rustls
        // path accepts).
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => ("ECDHE-ECDSA-AES128-GCM-SHA256", false),
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => ("ECDHE-RSA-AES128-GCM-SHA256", false),
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => ("ECDHE-ECDSA-AES256-GCM-SHA384", false),
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => ("ECDHE-RSA-AES256-GCM-SHA384", false),
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => ("ECDHE-ECDSA-CHACHA20-POLY1305", false),
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => ("ECDHE-RSA-CHACHA20-POLY1305", false),
        "TLS_RSA_WITH_AES_128_GCM_SHA256" => ("AES128-GCM-SHA256", false),
        "TLS_RSA_WITH_AES_256_GCM_SHA384" => ("AES256-GCM-SHA384", false),
        // Legacy CBC / 3DES suites, usable at TLS 1.0/1.1.
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA" => ("ECDHE-ECDSA-AES128-SHA", true),
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA" => ("ECDHE-ECDSA-AES256-SHA", true),
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" => ("ECDHE-RSA-AES128-SHA", true),
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA" => ("ECDHE-RSA-AES256-SHA", true),
        "TLS_RSA_WITH_AES_128_CBC_SHA" => ("AES128-SHA", true),
        "TLS_RSA_WITH_AES_256_CBC_SHA" => ("AES256-SHA", true),
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA" => ("DES-CBC3-SHA", true),
        // Go insecure-list names; vendored OpenSSL is built
        // with legacy algorithms, so these exist here (they
        // only run when explicitly configured, at security
        // level 0 on this connection's context).
        "TLS_RSA_WITH_RC4_128_SHA" => ("RC4-SHA", true),
        "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA" => ("ECDHE-ECDSA-RC4-SHA", true),
        "TLS_ECDHE_RSA_WITH_RC4_128_SHA" => ("ECDHE-RSA-RC4-SHA", true),
        "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA" => ("ECDHE-RSA-DES-CBC3-SHA", true),
        _ => return None,
    })
}

/// OpenSSL cipher list for a legacy context: the configured
/// cipher_suites in configured order (every name must map,
/// never a silently narrowed list), else the Go-default list
/// above. A configured list with no suite usable under a
/// TLS 1.0/1.1 ceiling errors here instead of failing the
/// handshake opaquely.
fn cipher_list(suites: &[String], max_version: &str) -> Result<String, CoreError> {
    if suites.is_empty() {
        return Ok(LEGACY_DEFAULT_CIPHERS.to_string());
    }
    let mut names: Vec<&str> = Vec::new();
    let mut any_legacy = false;
    for name in suites {
        // C-TLS-6: TLS 1.3 names are accepted by official
        // (Go CipherSuites()); they select nothing below
        // TLS 1.3, so they contribute no OpenSSL cipher.
        if matches!(
            name.as_str(),
            "TLS_AES_128_GCM_SHA256" | "TLS_AES_256_GCM_SHA384" | "TLS_CHACHA20_POLY1305_SHA256"
        ) {
            continue;
        }
        match cipher_suite(name) {
            Some((openssl_name, legacy)) => {
                any_legacy |= legacy;
                if !names.contains(&openssl_name) {
                    names.push(openssl_name);
                }
            }
            None => return Err(msg(format!("tls: unknown cipher_suite: {name}"))),
        }
    }
    if names.is_empty() {
        return Err(msg(format!(
            "tls: cipher_suites {} cannot negotiate TLS {max_version} \
             (all configured suites are TLS 1.3)",
            suites.join(", ")
        )));
    }
    if matches!(max_version, "1.0" | "1.1") && !any_legacy {
        return Err(msg(format!(
            "tls: cipher_suites {} cannot negotiate TLS {max_version} \
             (all configured suites require TLS 1.2)",
            suites.join(", ")
        )));
    }
    Ok(names.join(":"))
}

/// OpenSSL group list for curve_preferences (official five
/// values, configured order, duplicates dropped), or `None`
/// to keep OpenSSL's default groups. Under a TLS 1.0/1.1
/// ceiling only the NIST curves can run ECDHE there, so a
/// list without one errors explicitly.
fn curve_list(preferences: &[String], max_version: &str) -> Result<Option<String>, CoreError> {
    if preferences.is_empty() {
        return Ok(None);
    }
    let mut names: Vec<&str> = Vec::new();
    let mut unsupported = Vec::new();
    let mut any_nist = false;
    for curve in preferences {
        let (name, nist) = match curve.to_ascii_uppercase().as_str() {
            "X25519" => ("X25519", false),
            "P256" => ("prime256v1", true),
            "P384" => ("secp384r1", true),
            "P521" => ("secp521r1", true),
            "X25519MLKEM768" => ("X25519MLKEM768", false),
            _ => {
                unsupported.push(curve.clone());
                continue;
            }
        };
        any_nist |= nist;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if !unsupported.is_empty() {
        return Err(msg(format!(
            "tls: curve_preferences unimplemented: {}",
            unsupported.join(", ")
        )));
    }
    if matches!(max_version, "1.0" | "1.1") && !any_nist {
        return Err(msg(format!(
            "tls: curve_preferences {} cannot negotiate TLS {max_version} \
             (ECDHE below TLS 1.2 needs a NIST curve: P256/P384/P521)",
            preferences.join(", ")
        )));
    }
    Ok(Some(names.join(":")))
}

fn ssl_version(value: &str) -> Option<SslVersion> {
    match value {
        "1.0" => Some(SslVersion::TLS1),
        "1.1" => Some(SslVersion::TLS1_1),
        "1.2" => Some(SslVersion::TLS1_2),
        "1.3" => Some(SslVersion::TLS1_3),
        _ => None,
    }
}

/// Apply the explicit version range. The dispatcher
/// guarantees at least one bound names 1.0/1.1; an unset
/// bound keeps OpenSSL's default for that side (min would
/// be TLS 1.2, max TLS 1.3), except that a legacy max with
/// no min must also lower the min or the range is empty.
fn apply_version_range(
    builder: &mut SslContextBuilder,
    min_version: &str,
    max_version: &str,
) -> Result<(), CoreError> {
    let apply = |what: &str, result: Result<(), openssl::error::ErrorStack>| {
        result.map_err(|e| msg(format!("legacy tls: {what}: {e}")))
    };
    match ssl_version(min_version) {
        Some(min) => apply("min_version", builder.set_min_proto_version(Some(min)))?,
        None if matches!(max_version, "1.0" | "1.1") => {
            // max_version 1.0/1.1 alone: floor is TLS 1.0,
            // matching Go (MinVersion unset = lowest the
            // explicit MaxVersion allows negotiating down to).
            apply(
                "min_version",
                builder.set_min_proto_version(Some(SslVersion::TLS1)),
            )?;
        }
        None => {}
    }
    if let Some(max) = ssl_version(max_version) {
        apply("max_version", builder.set_max_proto_version(Some(max)))?;
    }
    Ok(())
}

fn apply_ciphers_and_curves(
    builder: &mut SslContextBuilder,
    cipher_suites: &[String],
    curve_preferences: &[String],
    max_version: &str,
) -> Result<(), CoreError> {
    builder
        .set_cipher_list(&cipher_list(cipher_suites, max_version)?)
        .map_err(|e| msg(format!("legacy tls: cipher list: {e}")))?;
    if let Some(curves) = curve_list(curve_preferences, max_version)? {
        builder
            .set_groups_list(&curves)
            .map_err(|e| msg(format!("legacy tls: curve_preferences: {e}")))?;
    }
    Ok(())
}

fn alpn_wire(protocols: &[String]) -> Result<Vec<u8>, CoreError> {
    let mut wire = Vec::new();
    for proto in protocols {
        if proto.is_empty() || proto.len() > 255 {
            return Err(msg(format!("tls: invalid alpn protocol: {proto:?}")));
        }
        wire.push(proto.len() as u8);
        wire.extend_from_slice(proto.as_bytes());
    }
    Ok(wire)
}

/// Peer certificate chain as DER, leaf first. On the client
/// OpenSSL's chain already starts at the leaf; on the
/// server it excludes the leaf, which peer_certificate
/// supplies.
fn peer_chain_der(ssl: &openssl::ssl::SslRef, server_side: bool) -> Vec<Vec<u8>> {
    let mut certs: Vec<Vec<u8>> = Vec::new();
    if server_side {
        if let Some(leaf) = ssl.peer_certificate() {
            if let Ok(der) = leaf.to_der() {
                certs.push(der);
            }
        }
    }
    if let Some(chain) = ssl.peer_cert_chain() {
        for cert in chain {
            if let Ok(der) = cert.to_der() {
                if !certs.contains(&der) {
                    certs.push(der);
                }
            }
        }
    }
    if certs.is_empty() {
        if let Some(leaf) = ssl.peer_certificate() {
            if let Ok(der) = leaf.to_der() {
                certs.push(der);
            }
        }
    }
    certs
}

/// One DER TLV: (tag, content, rest). Lengths above the
/// 4-byte long form do not occur in certificate headers.
fn der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len & 0x80 == 0 {
        (usize::from(first_len), rest)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut len = 0usize;
        for &byte in &rest[..count] {
            len = (len << 8) | usize::from(byte);
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Weak chain-signature check for one certificate DER:
/// MD5/SHA1/SHA224 signature algorithms (RSA/ECDSA/DSA),
/// including RSASSA-PSS whose hash lives in the parameters.
/// Returns the weak algorithm description, if any. An
/// unparseable header is weak-by-default here: this only
/// runs on a TLS 1.3 peer chain OpenSSL already accepted,
/// so failing closed costs nothing legitimate.
fn weak_signature_algorithm(cert_der: &[u8]) -> Option<&'static str> {
    // Certificate ::= SEQUENCE { tbs, signatureAlgorithm, sig }
    let parsed = (|| {
        let (_, outer, _) = der_tlv(cert_der)?;
        let (_, _tbs, rest) = der_tlv(outer)?;
        let (_, alg, _) = der_tlv(rest)?;
        der_tlv(alg)
    })();
    let Some((tag, oid, params)) = parsed else {
        return Some("unparseable signature algorithm");
    };
    if tag != 0x06 {
        return Some("unparseable signature algorithm");
    }
    // OID content bytes (tag/length stripped).
    const MD5_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04];
    const SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
    const SHA224_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0e];
    const ECDSA_WITH_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
    const ECDSA_WITH_SHA224: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x01];
    const DSA_WITH_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03];
    const RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
    match oid {
        MD5_WITH_RSA => return Some("MD5 chain signature"),
        SHA1_WITH_RSA | ECDSA_WITH_SHA1 | DSA_WITH_SHA1 => return Some("SHA1 chain signature"),
        SHA224_WITH_RSA | ECDSA_WITH_SHA224 => return Some("SHA224 chain signature"),
        RSASSA_PSS => {
            // PSS parameters carry hashAlgorithm (and the
            // MGF1 hash); a weak hash OID anywhere in them
            // is a weak signature. OID TLVs: 06 <len> <oid>.
            const WEAK_HASH_OID_TLVS: &[&[u8]] = &[
                &[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a], // SHA1
                &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05], // MD5
                &[
                    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04,
                ], // SHA224
            ];
            for weak in WEAK_HASH_OID_TLVS {
                if params.windows(weak.len()).any(|window| window == *weak) {
                    return Some("weak-hash RSASSA-PSS chain signature");
                }
            }
        }
        _ => {}
    }
    None
}

/// Reject a weak peer chain when the legacy range actually
/// negotiated TLS 1.3 (see module docs): security level 0
/// exists for TLS 1.0/1.1 and must not relax a modern
/// handshake. Applies in every verification mode; the
/// caller runs it before handing out the stream.
fn reject_weak_peer_chain_at_tls13(certs: &[Vec<u8>]) -> Result<(), CoreError> {
    use openssl::pkey::Id;
    for der in certs {
        if let Some(weak) = weak_signature_algorithm(der) {
            return Err(msg(format!(
                "legacy tls: weak peer certificate at negotiated TLS 1.3: {weak}; \
                 security-level relaxation applies only to TLS 1.0/1.1"
            )));
        }
        let cert = X509::from_der(der)
            .map_err(|e| msg(format!("legacy tls: parse peer certificate: {e}")))?;
        let key = cert
            .public_key()
            .map_err(|e| msg(format!("legacy tls: peer public key: {e}")))?;
        let weak = match key.id() {
            // pkey size is the modulus byte length for RSA;
            // byte length (not exact bit count) matches the
            // webpki 2048-8192 range, so a 2047-bit modulus
            // in a 256-byte key is not rejected.
            Id::RSA | Id::RSA_PSS if key.size() < 256 => {
                Some(format!("RSA key {} bits (< 2048)", key.size() * 8))
            }
            Id::RSA | Id::RSA_PSS => None,
            Id::EC => match key.ec_key() {
                Ok(ec) if ec.group().order_bits() < 256 => {
                    Some(format!("EC key {} bits (< 256)", ec.group().order_bits()))
                }
                Ok(_) => None,
                Err(_) => Some("unparseable EC key".into()),
            },
            Id::ED25519 | Id::ED448 => None,
            other => Some(format!("{other:?} key")),
        };
        if let Some(weak) = weak {
            return Err(msg(format!(
                "legacy tls: weak peer certificate at negotiated TLS 1.3: {weak}; \
                 security-level relaxation applies only to TLS 1.0/1.1"
            )));
        }
    }
    Ok(())
}

/// Legacy TLS client dial. Caller (tls::tls_wrap_alpn, via
/// the Capability Resolver) guarantees an explicit 1.0/1.1
/// bound and no ECH/uTLS/REALITY/Vision combination. The
/// negotiated result is reported for the Handshake Result
/// Validator, like every other backend.
pub async fn dial_legacy(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<
    (
        BoxStream,
        Option<String>,
        crate::tls_dispatch::NegotiatedTls,
    ),
    CoreError,
> {
    crate::tls::check_legacy_version_pair(&tls.min_version, &tls.max_version)?;
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|e| msg(format!("legacy tls: connector: {e}")))?;
    // Security level 0 on this fresh per-connection context
    // only: TLS 1.0/1.1, CBC/3DES/RC4 suites and legacy-size
    // keys are exactly what the explicit config asked for.
    // No shared or default context is ever lowered.
    builder.set_security_level(0);
    builder
        .verify_param_mut()
        .set_time(runtime::unix_now_secs() as i64);
    apply_version_range(&mut builder, &tls.min_version, &tls.max_version)?;
    apply_ciphers_and_curves(
        &mut builder,
        &tls.cipher_suites,
        &tls.curve_preferences,
        &tls.max_version,
    )?;
    if !tls.alpn.is_empty() {
        builder
            .set_alpn_protos(&alpn_wire(&tls.alpn)?)
            .map_err(|e| msg(format!("legacy tls: alpn: {e}")))?;
    }
    // Verification is deferred to the post-handshake check
    // below (same roots/pins/name semantics as the rustls
    // path); OpenSSL still verifies the handshake signature
    // against the presented certificate.
    builder.set_verify(SslVerifyMode::NONE);
    if let Some((chain, key_der)) = crate::tls::client_cert(tls)? {
        let mut certs = chain.iter();
        let leaf = certs.next().expect("client_cert chain is non-empty");
        let leaf =
            X509::from_der(leaf).map_err(|e| msg(format!("tls: parse client certificate: {e}")))?;
        builder
            .set_certificate(&leaf)
            .map_err(|e| msg(format!("legacy tls: client certificate: {e}")))?;
        for der in certs {
            let cert = X509::from_der(der)
                .map_err(|e| msg(format!("tls: parse client certificate: {e}")))?;
            builder
                .add_extra_chain_cert(cert)
                .map_err(|e| msg(format!("legacy tls: client certificate chain: {e}")))?;
        }
        let key = PKey::private_key_from_der(&key_der)
            .map_err(|e| msg(format!("tls: parse client x509 key pair: {e}")))?;
        builder
            .set_private_key(&key)
            .map_err(|e| msg(format!("legacy tls: client key: {e}")))?;
    }
    let connector = builder.build();
    let mut config = connector
        .configure()
        .map_err(|e| msg(format!("legacy tls: configure: {e}")))?;
    // SNI from server_name (default: server address), omitted
    // for IPs by openssl itself and entirely under disable_sni;
    // hostname verification is the post-handshake check, so
    // openssl's own hostname check stays off.
    let name = tls
        .server_name
        .as_deref()
        .filter(|n| !n.is_empty())
        .unwrap_or(server);
    config.set_use_server_name_indication(!tls.disable_sni);
    config.set_verify_hostname(false);
    let ssl = config
        .into_ssl(name)
        .map_err(|e| msg(format!("legacy tls: configure: {e}")))?;
    let mut tls_stream = tokio_openssl::SslStream::new(ssl, stream)
        .map_err(|e| msg(format!("legacy tls: stream setup: {e}")))?;
    Pin::new(&mut tls_stream)
        .connect()
        .await
        .map_err(|e| msg(format!("legacy tls handshake: {e}")))?;
    let ssl = tls_stream.ssl();
    // SslRef::version() is OpenSSL's version string.
    let version = match ssl.version() {
        "TLSv1" => crate::tls_dispatch::TlsVersion::V10,
        "TLSv1.1" => crate::tls_dispatch::TlsVersion::V11,
        "TLSv1.2" => crate::tls_dispatch::TlsVersion::V12,
        "TLSv1.3" => crate::tls_dispatch::TlsVersion::V13,
        other => {
            return Err(msg(format!(
                "legacy tls: negotiated unexpected version {other}"
            )))
        }
    };
    let cipher = ssl.current_cipher().map(|c| c.name().to_string());
    let selected_alpn = ssl
        .selected_alpn_protocol()
        .map(|proto| String::from_utf8_lossy(proto).into_owned());
    let certs = peer_chain_der(ssl, false);
    // A legacy range that negotiated TLS 1.3 does not
    // inherit the security-level-0 relaxation (module
    // docs), whatever the verification policy below says.
    if version == crate::tls_dispatch::TlsVersion::V13 {
        reject_weak_peer_chain_at_tls13(&certs)?;
    }
    // Post-handshake verification, mirroring the resolver's
    // verify policy: pins are checked even with `insecure`
    // (a configured pin is never bypassed by another field);
    // `insecure` alone is the only no-verification policy.
    let verification = if tls.insecure
        && tls.certificate_pin_sha256.is_empty()
        && tls.certificate_sha256.is_empty()
        && tls.certificate_public_key_sha256.is_empty()
    {
        crate::tls_dispatch::VerificationOutcome::InsecureSkipped
    } else {
        if !tls.certificate_pin_sha256.is_empty() {
            crate::tls13::verify_certificate_pin(tls, server, &certs)?;
        } else {
            let cert_pins = crate::tls13::decode_pins(&tls.certificate_sha256)?;
            let spki_pins = crate::tls13::decode_pins(&tls.certificate_public_key_sha256)?;
            if !cert_pins.is_empty() || !spki_pins.is_empty() {
                crate::tls13::verify_pinned(&cert_pins, &spki_pins, &certs)?;
            } else {
                let roots = crate::tls::effective_roots(tls)?;
                crate::tls13::verify_chain(tls, server, &certs, &roots)?;
            }
        }
        crate::tls_dispatch::VerificationOutcome::Verified
    };
    let negotiated = crate::tls_dispatch::NegotiatedTls {
        version,
        cipher,
        alpn: selected_alpn,
        verification,
    };
    let alpn = negotiated.alpn.clone();
    Ok((Box::pin(tls_stream), alpn, negotiated))
}

/// Verify a presented client certificate chain against the
/// configured client roots (chain + validity + client-auth
/// usage, no name check), mirroring tls_server_config's
/// WebPkiClientVerifier modes.
fn verify_client_chain(certs: &[Vec<u8>], roots_der: &[Vec<u8>]) -> Result<(), CoreError> {
    if certs.is_empty() {
        return Err(msg("tls: missing client certificate"));
    }
    let ee_der = rustls::pki_types::CertificateDer::from(certs[0].clone());
    let ee = webpki::EndEntityCert::try_from(&ee_der)
        .map_err(|e| msg(format!("tls: client certificate: {e}")))?;
    let intermediates: Vec<rustls::pki_types::CertificateDer> = certs[1..]
        .iter()
        .map(|c| rustls::pki_types::CertificateDer::from(c.clone()))
        .collect();
    let anchors = crate::tls13::anchors_for_roots(roots_der);
    if !roots_der.is_empty() && anchors.is_empty() {
        return Err(msg("tls: failed to parse client certificate roots"));
    }
    let anchor_refs: &[rustls::pki_types::TrustAnchor<'_>] = &anchors;
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        anchor_refs,
        &intermediates,
        rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_nanos(
            runtime::unix_now_nanos() as u64,
        )),
        webpki::KeyUsage::client_auth(),
        None,
        None,
    )
    .map(|_| ())
    .map_err(|e| msg(format!("tls: client certificate verify: {e}")))
}

/// Legacy TLS server accept. Caller
/// (ech_server::tls_accept_options) guarantees an explicit
/// 1.0/1.1 bound and no ECH/REALITY combination.
pub async fn accept_legacy(
    stream: BoxStream,
    tls: &InboundTlsOptions,
    default_alpn: &[&str],
) -> Result<(BoxStream, Option<String>), CoreError> {
    crate::tls::check_legacy_version_pair(&tls.min_version, &tls.max_version)?;
    if tls.certificate_provider_key.is_some() || tls.acme_provider_key.is_some() {
        // A provider's CertifiedKey signing key is not
        // exportable to OpenSSL; error instead of silently
        // falling back to a static certificate.
        return Err(msg(
            "tls: certificate_provider/acme cannot be combined with \
             min_version/max_version 1.0/1.1 (legacy TLS backend)",
        ));
    }
    let cert_pem =
        crate::tls::read_pem_source(&tls.certificate, &tls.certificate_path, "certificate")?
            .ok_or_else(|| msg("tls: missing certificate"))?;
    let key_pem = crate::tls::read_pem_source(&tls.key, &tls.key_path, "key")?
        .ok_or_else(|| msg("tls: missing key"))?;
    let chain = crate::tls::pem_blocks(&cert_pem, "CERTIFICATE");
    if chain.is_empty() {
        return Err(msg("tls: failed to parse certificate"));
    }
    let key_der = crate::tls::pem_blocks(&key_pem, "")
        .into_iter()
        .next()
        .ok_or_else(|| msg("tls: failed to parse key"))?;

    // Plain context builder, not SslAcceptor::mozilla_*: those
    // set NO_TLSV1/NO_TLSV1_1, which would defeat this path.
    let mut builder = SslContextBuilder::new(SslMethod::tls_server())
        .map_err(|e| msg(format!("legacy tls: acceptor: {e}")))?;
    // Security level 0 on this fresh per-connection context
    // only (see dial_legacy).
    builder.set_security_level(0);
    builder.set_options(SslOptions::NO_COMPRESSION | SslOptions::CIPHER_SERVER_PREFERENCE);
    apply_version_range(&mut builder, &tls.min_version, &tls.max_version)?;
    apply_ciphers_and_curves(
        &mut builder,
        &tls.cipher_suites,
        &tls.curve_preferences,
        &tls.max_version,
    )?;
    let mut certs = chain.iter();
    let leaf = X509::from_der(certs.next().expect("chain is non-empty"))
        .map_err(|e| msg(format!("tls: failed to parse certificate: {e}")))?;
    builder
        .set_certificate(&leaf)
        .map_err(|e| msg(format!("legacy tls: certificate: {e}")))?;
    for der in certs {
        let cert = X509::from_der(der)
            .map_err(|e| msg(format!("tls: failed to parse certificate: {e}")))?;
        builder
            .add_extra_chain_cert(cert)
            .map_err(|e| msg(format!("legacy tls: certificate chain: {e}")))?;
    }
    let key = PKey::private_key_from_der(&key_der)
        .map_err(|e| msg(format!("tls: failed to parse key: {e}")))?;
    builder
        .set_private_key(&key)
        .map_err(|e| msg(format!("legacy tls: key: {e}")))?;
    builder
        .check_private_key()
        .map_err(|e| msg(format!("tls: certificate/key mismatch: {e}")))?;

    // ALPN: configured list, else the caller's default; no
    // overlap with a client offer is fatal, as in Go/rustls.
    let alpn: Vec<String> = if tls.alpn.is_empty() {
        default_alpn.iter().map(|s| s.to_string()).collect()
    } else {
        tls.alpn.clone()
    };
    if !alpn.is_empty() {
        // Validate lengths up front; selection itself is
        // manual because openssl's callback must return a
        // slice of the client's list (server-preference
        // order, like SSL_select_next_proto).
        let _ = alpn_wire(&alpn)?;
        builder.set_alpn_select_callback(move |_ssl, client_wire| {
            let mut client_protos: Vec<&[u8]> = Vec::new();
            let mut rest = client_wire;
            while let Some((&len, tail)) = rest.split_first() {
                let len = len as usize;
                if tail.len() < len {
                    break;
                }
                client_protos.push(&tail[..len]);
                rest = &tail[len..];
            }
            for proto in &alpn {
                if let Some(found) = client_protos
                    .iter()
                    .find(|candidate| **candidate == proto.as_bytes())
                {
                    return Ok(*found);
                }
            }
            Err(AlpnError::ALERT_FATAL)
        });
    }
    // reject_unknown_sni mirrors SniCertResolver: only when a
    // name list exists, and the single server_name counts.
    let mut server_names = tls.server_names.clone();
    if let Some(name) = &tls.server_name {
        server_names.push(name.clone());
    }
    if tls.reject_unknown_sni && !server_names.is_empty() {
        builder.set_servername_callback(move |ssl, _alert| {
            match ssl.servername(NameType::HOST_NAME) {
                Some(name)
                    if server_names
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(name)) =>
                {
                    Ok(())
                }
                _ => Err(SniError::ALERT_FATAL),
            }
        });
    }
    // Client authentication, mirroring tls_server_config:
    // pins or roots are verified after the handshake; the
    // verify callback accepts any presented certificate so
    // require-any / optional modes are not failed early by
    // OpenSSL's empty store.
    let has_client_pins = !tls.client_certificate_sha256.is_empty()
        || !tls.client_certificate_public_key_sha256.is_empty();
    match tls.client_authentication.as_str() {
        "" | "no" => builder.set_verify(SslVerifyMode::NONE),
        "require-and-verify" => builder.set_verify_callback(
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
            |_preverify_ok, _ctx| true,
        ),
        "request" | "verify-if-given" | "require-any" => {
            builder.set_verify_callback(SslVerifyMode::PEER, |_preverify_ok, _ctx| true)
        }
        other => return Err(msg(format!("tls: unknown client_authentication: {other}"))),
    }

    let context = builder.build();
    let ssl = Ssl::new(&context).map_err(|e| msg(format!("legacy tls: accept setup: {e}")))?;
    let mut tls_stream = tokio_openssl::SslStream::new(ssl, stream)
        .map_err(|e| msg(format!("legacy tls: stream setup: {e}")))?;
    Pin::new(&mut tls_stream)
        .accept()
        .await
        .map_err(|e| msg(format!("legacy tls handshake: {e}")))?;

    // Same security-level scope as the client: a legacy
    // range that negotiated TLS 1.3 does not accept a weak
    // client certificate chain.
    if tls_stream.ssl().version() == "TLSv1.3" {
        let certs = peer_chain_der(tls_stream.ssl(), true);
        if !certs.is_empty() {
            reject_weak_peer_chain_at_tls13(&certs)?;
        }
    }
    if !matches!(tls.client_authentication.as_str(), "" | "no") {
        let certs = peer_chain_der(tls_stream.ssl(), true);
        if tls.client_authentication == "require-and-verify" && certs.is_empty() {
            return Err(msg("tls: client certificate required"));
        }
        if !certs.is_empty() {
            if has_client_pins {
                use sha2::Digest as _;
                let cert_digest = sha2::Sha256::digest(&certs[0]);
                let cert_ok = crate::tls::pin_matches(&tls.client_certificate_sha256, &cert_digest);
                let spki_ok = crate::tls::extract_spki(&certs[0]).is_some_and(|spki| {
                    crate::tls::pin_matches(
                        &tls.client_certificate_public_key_sha256,
                        &sha2::Sha256::digest(spki),
                    )
                });
                if !cert_ok && !spki_ok {
                    return Err(msg("tls: client certificate pin mismatch"));
                }
            } else if tls.client_authentication != "request" {
                // verify-if-given / require-any with roots and
                // require-and-verify verify the chain; plain
                // request only asks (std_server.go mapping in
                // tls_server_config is the same approximation).
                let mut roots_der: Vec<Vec<u8>> = Vec::new();
                let mut pems: Vec<String> = tls.client_certificate.clone();
                for path in &tls.client_certificate_path {
                    pems.push(
                        std::fs::read_to_string(path)
                            .map_err(|e| msg(format!("tls: read client certificate: {e}")))?,
                    );
                }
                for pem in &pems {
                    roots_der.extend(crate::tls::pem_blocks(pem, "CERTIFICATE"));
                }
                if !roots_der.is_empty() || tls.client_authentication == "require-and-verify" {
                    verify_client_chain(&certs, &roots_der)?;
                }
            }
        }
    }
    let alpn = tls_stream
        .ssl()
        .selected_alpn_protocol()
        .map(|proto| String::from_utf8_lossy(proto).into_owned());
    Ok((Box::pin(tls_stream), alpn))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn cipher_and_curve_mapping_is_explicit() {
        // Default list carries legacy CBC/3DES suites.
        let list = cipher_list(&[], "1.1").unwrap();
        assert!(list.contains("ECDHE-RSA-AES128-SHA"), "{list}");
        assert!(list.contains("DES-CBC3-SHA"), "{list}");
        // Configured legacy suite maps; order preserved.
        let list = cipher_list(
            &[
                "TLS_RSA_WITH_AES_128_CBC_SHA".into(),
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
            ],
            "1.0",
        )
        .unwrap();
        assert_eq!(list, "AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256");
        // AEAD-only list under a 1.1 ceiling errors by name.
        let err = cipher_list(&["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()], "1.1")
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot negotiate TLS 1.1"), "{err}");
        // RC4 (Go insecure list) maps on the OpenSSL legacy
        // backend; unknown names error, never silently drop.
        assert_eq!(
            cipher_list(&["TLS_RSA_WITH_RC4_128_SHA".into()], "1.0").unwrap(),
            "RC4-SHA"
        );
        let err = cipher_list(&["TLS_BOGUS".into()], "1.0")
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown cipher_suite"), "{err}");
        // Curves: NIST required below 1.2.
        assert_eq!(
            curve_list(&["P256".into(), "X25519".into()], "1.1")
                .unwrap()
                .as_deref(),
            Some("prime256v1:X25519")
        );
        let err = curve_list(&["X25519".into()], "1.1")
            .unwrap_err()
            .to_string();
        assert!(err.contains("NIST"), "{err}");
        assert!(curve_list(&[], "1.1").unwrap().is_none());
    }

    fn self_signed() -> (String, String) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        (cert.cert.pem(), cert.key_pair.serialize_pem())
    }

    async fn legacy_pair(
        client_tls: TlsOptions,
        server_tls: InboundTlsOptions,
    ) -> Result<(BoxStream, BoxStream), CoreError> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client, server) = tokio::join!(
            dial_legacy(Box::pin(client_io), &client_tls, "localhost"),
            accept_legacy(Box::pin(server_io), &server_tls, &["http/1.1"])
        );
        Ok((client?.0, server?.0))
    }

    /// Client-side outcome only: a post-handshake rejection
    /// (wrong/weak certificate, pin mismatch) still lets the
    /// server accept return Ok, so rejection rows assert on
    /// the dial result and its error text.
    async fn legacy_dial_result(
        client_tls: TlsOptions,
        server_tls: InboundTlsOptions,
    ) -> Result<crate::tls_dispatch::NegotiatedTls, String> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client, _server) = tokio::join!(
            dial_legacy(Box::pin(client_io), &client_tls, "localhost"),
            accept_legacy(Box::pin(server_io), &server_tls, &["http/1.1"])
        );
        client
            .map(|(_, _, negotiated)| negotiated)
            .map_err(|e| e.to_string())
    }

    fn server_tls(cert_pem: &str, key_pem: &str, min: &str, max: &str) -> InboundTlsOptions {
        InboundTlsOptions {
            enabled: true,
            certificate: vec![cert_pem.into()],
            key: vec![key_pem.into()],
            min_version: min.into(),
            max_version: max.into(),
            ..Default::default()
        }
    }

    fn client_tls(min: &str, max: &str) -> TlsOptions {
        TlsOptions {
            enabled: true,
            insecure: true,
            min_version: min.into(),
            max_version: max.into(),
            ..Default::default()
        }
    }

    /// CA + localhost leaf (strong P-256), for roots-mode
    /// verification rows: (ca_pem, leaf_chain_pem, leaf_key).
    fn ca_and_leaf() -> (String, String, String) {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .unwrap();
        (
            ca_cert.pem(),
            format!("{}{}", leaf.pem(), ca_cert.pem()),
            leaf_key.serialize_pem(),
        )
    }

    /// Self-signed RSA certificate with a chosen key size and
    /// signature digest: the weak-certificate rows (RSA-1024
    /// and/or SHA1 signature) that security level 0 exists to
    /// tolerate at TLS 1.0/1.1 only.
    fn rsa_self_signed(bits: u32, digest: openssl::hash::MessageDigest) -> (String, String) {
        use openssl::asn1::Asn1Time;
        use openssl::bn::BigNum;
        use openssl::nid::Nid;
        use openssl::rsa::Rsa;
        use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
        use openssl::x509::{X509Builder, X509NameBuilder};
        let key = PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "localhost")
            .unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder
            .set_not_before(&Asn1Time::from_unix(1_600_000_000).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(3650).unwrap())
            .unwrap();
        builder.set_pubkey(&key).unwrap();
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
        let bc = BasicConstraints::new().ca().build().unwrap();
        builder.append_extension(bc).unwrap();
        builder.sign(&key, digest).unwrap();
        let cert = builder.build();
        (
            String::from_utf8(cert.to_pem().unwrap()).unwrap(),
            String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap(),
        )
    }

    fn cert_der(pem: &str) -> Vec<u8> {
        crate::tls::pem_blocks(pem, "CERTIFICATE")
            .into_iter()
            .next()
            .unwrap()
    }

    fn sha256_hex(data: &[u8]) -> String {
        use sha2::Digest as _;
        sha2::Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn sha256_base64(data: &[u8]) -> String {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(data);
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in digest.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    #[tokio::test]
    async fn legacy_client_server_tls10_and_tls11() {
        let (cert_pem, key_pem) = self_signed();
        for version in ["1.0", "1.1"] {
            let server_tls = InboundTlsOptions {
                enabled: true,
                certificate: vec![cert_pem.clone()],
                key: vec![key_pem.clone()],
                min_version: version.into(),
                max_version: version.into(),
                ..Default::default()
            };
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                min_version: version.into(),
                max_version: version.into(),
                // Force a CBC suite: proves the legacy cipher
                // path, not a 1.2 AEAD fallback.
                cipher_suites: vec!["TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA".into()],
                ..Default::default()
            };
            let (mut client, mut server) = legacy_pair(client_tls, server_tls)
                .await
                .unwrap_or_else(|e| panic!("TLS {version} handshake: {e}"));
            client.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            server.write_all(b"pong").await.unwrap();
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
        }
    }

    /// Both public dispatch entries together: the client
    /// reaches the legacy backend through tls_wrap's
    /// resolver and the server through
    /// ech_server::tls_accept_options, at TLS 1.0 and 1.1,
    /// with ALPN and data flowing. (The pair tests above
    /// call dial_legacy/accept_legacy directly; this pins
    /// the dispatch wiring on both sides.)
    #[tokio::test]
    async fn legacy_public_dispatch_client_and_server() {
        let (cert_pem, key_pem) = self_signed();
        for version in ["1.0", "1.1"] {
            let server_tls = InboundTlsOptions {
                enabled: true,
                certificate: vec![cert_pem.clone()],
                key: vec![key_pem.clone()],
                min_version: version.into(),
                max_version: version.into(),
                ..Default::default()
            };
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                min_version: version.into(),
                max_version: version.into(),
                alpn: vec!["http/1.1".into()],
                ..Default::default()
            };
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let (client, server) = tokio::join!(
                crate::tls::tls_wrap_alpn(Box::pin(client_io), &client_tls, "localhost"),
                crate::ech_server::tls_accept_options(
                    Box::pin(server_io),
                    &server_tls,
                    &["http/1.1"],
                    None,
                )
            );
            let (mut client, client_alpn) =
                client.unwrap_or_else(|e| panic!("TLS {version} client dispatch: {e}"));
            let (mut server, server_alpn) =
                server.unwrap_or_else(|e| panic!("TLS {version} server dispatch: {e}"));
            assert_eq!(client_alpn.as_deref(), Some("http/1.1"));
            assert_eq!(server_alpn.as_deref(), Some("http/1.1"));
            client.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
        }
        // min > max errors on both legacy entries directly,
        // not only through the dispatchers.
        let (client_io, _server_io) = tokio::io::duplex(1024);
        let bad_client = TlsOptions {
            enabled: true,
            min_version: "1.1".into(),
            max_version: "1.0".into(),
            ..Default::default()
        };
        let err = match dial_legacy(Box::pin(client_io), &bad_client, "localhost").await {
            Ok(_) => panic!("min > max client must error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("min_version greater"), "{err}");
        let (_client_io, server_io) = tokio::io::duplex(1024);
        let bad_server = InboundTlsOptions {
            enabled: true,
            certificate: vec![cert_pem],
            key: vec![key_pem],
            min_version: "1.1".into(),
            max_version: "1.0".into(),
            ..Default::default()
        };
        let err = match accept_legacy(Box::pin(server_io), &bad_server, &[]).await {
            Ok(_) => panic!("min > max server must error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("min_version greater"), "{err}");
    }

    #[tokio::test]
    async fn legacy_range_negotiates_up_and_default_stays_12() {
        // min 1.0 with no max against a 1.2-only legacy server
        // negotiates 1.2 (range, not a pin); a default client
        // (min unset, rustls path) against a 1.1-only server
        // fails instead of downgrading.
        let (cert_pem, key_pem) = self_signed();
        let server_tls = InboundTlsOptions {
            enabled: true,
            certificate: vec![cert_pem.clone()],
            key: vec![key_pem.clone()],
            min_version: "1.0".into(),
            max_version: "1.2".into(),
            ..Default::default()
        };
        let client_tls = TlsOptions {
            enabled: true,
            insecure: true,
            min_version: "1.0".into(),
            ..Default::default()
        };
        legacy_pair(client_tls, server_tls)
            .await
            .expect("min 1.0 range handshake");

        // Default client via the public dispatch: no legacy
        // trigger, rustls minimum 1.2, 1.1-only peer fails.
        let server_tls = InboundTlsOptions {
            enabled: true,
            certificate: vec![cert_pem],
            key: vec![key_pem],
            min_version: "1.1".into(),
            max_version: "1.1".into(),
            ..Default::default()
        };
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client_tls = TlsOptions {
            enabled: true,
            insecure: true,
            ..Default::default()
        };
        let (client, _server) = tokio::join!(
            crate::tls::tls_wrap(Box::pin(client_io), &client_tls, "localhost"),
            accept_legacy(Box::pin(server_io), &server_tls, &[])
        );
        let err = match client {
            Ok(_) => panic!("default client must not negotiate TLS 1.1"),
            Err(e) => e.to_string(),
        };
        assert!(!err.contains("legacy-tls"), "{err}");

        // Explicit min 1.2 against the same 1.1-only peer also
        // fails: a failed 1.2 handshake is never retried on
        // the legacy backend.
        let (cert_pem, key_pem) = self_signed();
        let server_tls = InboundTlsOptions {
            enabled: true,
            certificate: vec![cert_pem],
            key: vec![key_pem],
            min_version: "1.1".into(),
            max_version: "1.1".into(),
            ..Default::default()
        };
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client_tls = TlsOptions {
            enabled: true,
            insecure: true,
            min_version: "1.2".into(),
            ..Default::default()
        };
        let (client, _server) = tokio::join!(
            crate::tls::tls_wrap(Box::pin(client_io), &client_tls, "localhost"),
            accept_legacy(Box::pin(server_io), &server_tls, &[])
        );
        assert!(client.is_err(), "min 1.2 must not downgrade to TLS 1.1");
    }

    /// The legacy backend serves the whole explicit range:
    /// min 1.0/1.1 with max 1.3 (or no max) against a
    /// TLS 1.3-only peer negotiates 1.3 on this backend, in
    /// both insecure and roots-verified modes, with data
    /// flowing. (The dispatch layer routes the range here
    /// because only this backend can honor its legacy end.)
    #[tokio::test]
    async fn legacy_range_negotiates_tls13() {
        let (ca_pem, leaf_pem, leaf_key) = ca_and_leaf();
        for (min, max) in [("1.0", "1.3"), ("1.0", ""), ("1.1", "1.3")] {
            let negotiated = legacy_dial_result(
                client_tls(min, max),
                server_tls(&leaf_pem, &leaf_key, "1.3", "1.3"),
            )
            .await
            .unwrap_or_else(|e| panic!("legacy range {min}-{max} vs TLS 1.3 peer: {e}"));
            assert_eq!(negotiated.version.label(), "1.3", "{min}-{max}");
        }
        // Roots-verified (not insecure) at negotiated 1.3.
        let mut verified = client_tls("1.0", "1.3");
        verified.insecure = false;
        verified.certificate = vec![ca_pem];
        let (mut client, mut server) =
            legacy_pair(verified, server_tls(&leaf_pem, &leaf_key, "1.3", "1.3"))
                .await
                .expect("roots-verified legacy range negotiating TLS 1.3");
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    /// Wrong certificates are rejected on the legacy backend
    /// exactly as on rustls: an untrusted chain (roots point
    /// at a different CA) and a name mismatch both fail the
    /// dial, at legacy versions and when the range negotiates
    /// up to TLS 1.3. Post-handshake verification runs before
    /// the stream is handed out, so no application data can
    /// be sent to the unverified peer.
    #[tokio::test]
    async fn legacy_wrong_certificate_rejected() {
        let (ca_pem, leaf_pem, leaf_key) = ca_and_leaf();
        let (other_ca_pem, _other_leaf, _other_key) = ca_and_leaf();
        for (min, max, server_min, server_max) in
            [("1.0", "1.1", "1.1", "1.1"), ("1.0", "1.3", "1.3", "1.3")]
        {
            // Untrusted: roots are a different CA.
            let mut untrusted = client_tls(min, max);
            untrusted.insecure = false;
            untrusted.certificate = vec![other_ca_pem.clone()];
            let err = legacy_dial_result(
                untrusted,
                server_tls(&leaf_pem, &leaf_key, server_min, server_max),
            )
            .await
            .unwrap_err();
            assert!(err.contains("certificate"), "{min}-{max}: {err}");
            // Name mismatch: right CA, wrong verification name.
            let mut wrong_name = client_tls(min, max);
            wrong_name.insecure = false;
            wrong_name.certificate = vec![ca_pem.clone()];
            wrong_name.certificate_server_name = "other.example".into();
            let err = legacy_dial_result(
                wrong_name,
                server_tls(&leaf_pem, &leaf_key, server_min, server_max),
            )
            .await
            .unwrap_err();
            assert!(err.contains("certificate"), "{min}-{max}: {err}");
        }
    }

    /// Certificate pins are never bypassed by `insecure` on
    /// the legacy backend: a wrong pin (both the base64
    /// certificate_sha256 list and the hex
    /// certificate_pin_sha256 fingerprint) rejects the dial
    /// even with insecure set, at TLS 1.1 and at negotiated
    /// TLS 1.3; the correct pin accepts.
    #[tokio::test]
    async fn legacy_certificate_pin_rejected_and_accepted() {
        let (cert_pem, key_pem) = self_signed();
        let leaf_der = cert_der(&cert_pem);
        let wrong_b64 = sha256_base64(b"not the peer certificate");
        let wrong_hex = sha256_hex(b"not the peer certificate");
        for (min, max, server_min, server_max) in
            [("1.0", "1.1", "1.1", "1.1"), ("1.0", "1.3", "1.3", "1.3")]
        {
            let mut wrong_pin = client_tls(min, max);
            wrong_pin.certificate_sha256 = vec![wrong_b64.clone()];
            let err = legacy_dial_result(
                wrong_pin,
                server_tls(&cert_pem, &key_pem, server_min, server_max),
            )
            .await
            .unwrap_err();
            assert!(err.contains("pin"), "{min}-{max}: {err}");

            let mut wrong_fingerprint = client_tls(min, max);
            wrong_fingerprint.certificate_pin_sha256 = wrong_hex.clone();
            let err = legacy_dial_result(
                wrong_fingerprint,
                server_tls(&cert_pem, &key_pem, server_min, server_max),
            )
            .await
            .unwrap_err();
            assert!(err.contains("pin"), "{min}-{max}: {err}");

            let mut right_pin = client_tls(min, max);
            right_pin.certificate_sha256 = vec![sha256_base64(&leaf_der)];
            legacy_dial_result(
                right_pin,
                server_tls(&cert_pem, &key_pem, server_min, server_max),
            )
            .await
            .unwrap_or_else(|e| panic!("correct pin {min}-{max}: {e}"));

            let mut right_fingerprint = client_tls(min, max);
            right_fingerprint.certificate_pin_sha256 = sha256_hex(&leaf_der);
            legacy_dial_result(
                right_fingerprint,
                server_tls(&cert_pem, &key_pem, server_min, server_max),
            )
            .await
            .unwrap_or_else(|e| panic!("correct fingerprint {min}-{max}: {e}"));
        }
    }

    /// Key security row: security level 0 is lowered on the
    /// per-connection context so TLS 1.0/1.1 can negotiate at
    /// all, but that relaxation must not leak into a
    /// handshake that actually negotiates TLS 1.3. A weak
    /// certificate (RSA-1024 key, SHA1 signature) is accepted
    /// at explicitly configured TLS 1.0 (the legacy purpose,
    /// insecure mode), yet the same peer forced to TLS 1.3
    /// under a 1.0-1.3 range is rejected in insecure mode,
    /// with a correct pin, and in roots mode; a strong-key
    /// certificate with a weak SHA1 signature is likewise
    /// rejected at negotiated TLS 1.3.
    #[tokio::test]
    async fn legacy_weak_certificate_not_relaxed_at_tls13() {
        use openssl::hash::MessageDigest;
        let (weak_pem, weak_key) = rsa_self_signed(1024, MessageDigest::sha1());
        // Positive control: explicit TLS 1.0 + insecure is
        // exactly the legacy configuration this backend
        // exists for.
        legacy_dial_result(
            client_tls("1.0", "1.0"),
            server_tls(&weak_pem, &weak_key, "1.0", "1.0"),
        )
        .await
        .expect("weak certificate at explicit TLS 1.0");

        // Same weak peer, range 1.0-1.3, peer pinned to 1.3:
        // negotiated 1.3 must not inherit the relaxation.
        let err = legacy_dial_result(
            client_tls("1.0", "1.3"),
            server_tls(&weak_pem, &weak_key, "1.3", "1.3"),
        )
        .await
        .unwrap_err();
        assert!(err.contains("weak"), "insecure weak at 1.3: {err}");

        // A correct pin identifies the certificate; it does
        // not waive key/signature strength at TLS 1.3.
        let mut pinned = client_tls("1.0", "1.3");
        pinned.certificate_sha256 = vec![sha256_base64(&cert_der(&weak_pem))];
        let err = legacy_dial_result(pinned, server_tls(&weak_pem, &weak_key, "1.3", "1.3"))
            .await
            .unwrap_err();
        assert!(err.contains("weak"), "pinned weak at 1.3: {err}");

        // Roots mode: the weak self-signed certificate as its
        // own root still fails at negotiated TLS 1.3.
        let mut rooted = client_tls("1.0", "1.3");
        rooted.insecure = false;
        rooted.certificate = vec![weak_pem.clone()];
        let err = legacy_dial_result(rooted, server_tls(&weak_pem, &weak_key, "1.3", "1.3"))
            .await
            .unwrap_err();
        assert!(
            err.contains("weak") || err.contains("certificate"),
            "roots weak at 1.3: {err}"
        );

        // Strong key, weak signature: RSA-2048 signed with
        // SHA1, negotiated TLS 1.3, insecure mode.
        let (sha1_pem, sha1_key) = rsa_self_signed(2048, MessageDigest::sha1());
        let err = legacy_dial_result(
            client_tls("1.0", "1.3"),
            server_tls(&sha1_pem, &sha1_key, "1.3", "1.3"),
        )
        .await
        .unwrap_err();
        assert!(err.contains("weak"), "SHA1-signed at 1.3: {err}");

        // Weak key, strong signature: RSA-1024 signed with
        // SHA256, negotiated TLS 1.3, insecure mode.
        let (small_pem, small_key) = rsa_self_signed(1024, MessageDigest::sha256());
        let err = legacy_dial_result(
            client_tls("1.0", "1.3"),
            server_tls(&small_pem, &small_key, "1.3", "1.3"),
        )
        .await
        .unwrap_err();
        assert!(err.contains("weak"), "RSA-1024 at 1.3: {err}");
    }

    /// Interop against the system OpenSSL `s_server` pinned
    /// to TLS 1.1 / TLS 1.0 with a CBC suite (the legacy
    /// servers this backend exists for). Skips when no
    /// `openssl` binary is available; the in-process pair
    /// test above still covers the handshake. CI sets
    /// NC_REQUIRE_OPENSSL_S_SERVER=1 so the interop row
    /// cannot silently skip there.
    #[tokio::test]
    async fn legacy_client_openssl_s_server_tls11_and_tls10() {
        if std::process::Command::new("openssl")
            .arg("version")
            .output()
            .is_err()
        {
            assert!(
                std::env::var_os("NC_REQUIRE_OPENSSL_S_SERVER").is_none(),
                "openssl binary required (NC_REQUIRE_OPENSSL_S_SERVER set) but not found"
            );
            eprintln!("skipping: no openssl binary");
            return;
        }
        let (cert_pem, key_pem) = self_signed();
        let dir = std::env::temp_dir().join(format!("nc-legacy-tls-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        for (version, flag, suite) in [
            ("1.1", "-tls1_1", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
            ("1.0", "-tls1", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
        ] {
            // Reserve a free port, then hand it to s_server.
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let mut child = std::process::Command::new("openssl")
                .args([
                    "s_server",
                    "-accept",
                    &port.to_string(),
                    "-cert",
                    cert_path.to_str().unwrap(),
                    "-key",
                    key_path.to_str().unwrap(),
                    flag,
                    "-cipher",
                    "ECDHE-ECDSA-AES128-SHA:@SECLEVEL=0",
                    "-www",
                    "-naccept",
                    "1",
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            // Wait for s_server to listen.
            let mut tcp = None;
            for _ in 0..50 {
                match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                    Ok(stream) => {
                        tcp = Some(stream);
                        break;
                    }
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                }
            }
            let tcp = tcp.expect("openssl s_server did not start listening");
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                min_version: version.into(),
                max_version: version.into(),
                cipher_suites: vec![suite.into()],
                ..Default::default()
            };
            let (mut stream, _alpn, negotiated) =
                dial_legacy(Box::pin(tcp), &client_tls, "localhost")
                    .await
                    .unwrap_or_else(|e| panic!("openssl s_server TLS {version}: {e}"));
            assert_eq!(negotiated.version.label(), version);
            stream.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
            let mut response = Vec::new();
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                stream.read_to_end(&mut response),
            )
            .await;
            let _ = child.kill();
            let _ = child.wait();
            read.expect("s_server response timeout")
                .expect("s_server response read");
            let response = String::from_utf8_lossy(&response);
            assert!(
                response.contains("HTTP/1.0 200") || response.contains("HTTP/1.1 200"),
                "TLS {version} s_server response: {response:.200}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
