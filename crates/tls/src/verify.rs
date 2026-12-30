//! Certificate verification and PEM/root material (official:
//! `common/tls` std_client.go verification, option/tls.go;
//! split from `tls.rs`, layout batch 3, pure move).

use common::msg;
use common::CoreError;
use common::TlsOptions;
use std::sync::Arc;
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    base64_decode_inner(input, false)
}

pub fn base64_decode_url(input: &str) -> Option<Vec<u8>> {
    base64_decode_inner(input, true)
}

fn base64_decode_inner(input: &str, url: bool) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in input.chars() {
        if c.is_whitespace() || c == '=' {
            continue;
        }
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '+' if !url => 62,
            '/' if !url => 63,
            '-' if url => 62,
            '_' if url => 63,
            // Accept both alphabets for pins/keys (Go []byte JSON is
            // std base64; reality public_key is RawURLEncoding).
            '+' | '-' => 62,
            '/' | '_' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let n = chunk.iter().fold(0u32, |acc, v| (acc << 6) | *v as u32) << (6 * (4 - chunk.len()));
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// PEM blocks of the given type (or any type when `kind` is empty).
pub fn pem_blocks(pem: &str, kind: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in pem.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            let name = rest.trim_end_matches('-').trim().to_string();
            current = Some((name, String::new()));
        } else if line.starts_with("-----END ") {
            if let Some((name, body)) = current.take() {
                if kind.is_empty() || name == kind {
                    if let Some(der) = base64_decode(&body) {
                        out.push(der);
                    }
                }
            }
        } else if let Some((_, body)) = &mut current {
            body.push_str(line);
        }
    }
    out
}

pub(crate) fn read_pem_source(
    inline: &[String],
    path: &str,
    what: &str,
) -> Result<Option<String>, CoreError> {
    if !inline.is_empty() {
        return Ok(Some(inline.join("\n")));
    }
    if !path.is_empty() {
        let content =
            std::fs::read_to_string(path).map_err(|e| msg(format!("tls: read {what}: {e}")))?;
        return Ok(Some(content));
    }
    Ok(None)
}

/// File stamp for cache keys: (length, mtime nanos). A
/// path-based PEM source is re-read only when its stamp
/// changes — the same mtime/size trade-off the top-level
/// certificate store watcher makes. `None` when the file
/// cannot be stat'ed (callers then bypass caches so the
/// real read error surfaces unchanged).
pub(crate) fn pem_file_stamp(path: &str) -> Option<(u64, u128)> {
    let metadata = std::fs::metadata(path).ok()?;
    let modified = metadata
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    Some((metadata.len(), modified))
}

/// Cache key for one PEM source: inline content verbatim,
/// or path + file stamp. `None` = do not cache (unset, or
/// path cannot be stat'ed).
pub(crate) fn pem_source_key(inline: &[String], path: &str) -> Option<Vec<u8>> {
    if !inline.is_empty() {
        let mut key = vec![b'I'];
        for part in inline {
            key.extend_from_slice(&(part.len() as u64).to_be_bytes());
            key.extend_from_slice(part.as_bytes());
        }
        return Some(key);
    }
    if path.is_empty() {
        return None;
    }
    let (len, modified) = pem_file_stamp(path)?;
    let mut key = vec![b'P'];
    key.extend_from_slice(path.as_bytes());
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(&modified.to_be_bytes());
    Some(key)
}

/// Bounded cache shared by custom-roots / client-cert
/// parsing: clear-all when full (entries are few per
/// process; correctness never depends on retention).
pub(crate) fn bounded_cache_get<V: Clone>(
    cache: &std::sync::Mutex<std::collections::HashMap<Vec<u8>, V>>,
    key: &[u8],
) -> Option<V> {
    cache.lock().unwrap().get(key).cloned()
}

pub(crate) fn bounded_cache_put<V>(
    cache: &std::sync::Mutex<std::collections::HashMap<Vec<u8>, V>>,
    key: Vec<u8>,
    value: V,
    capacity: usize,
) {
    let mut cache = cache.lock().unwrap();
    if cache.len() >= capacity && !cache.contains_key(&key) {
        cache.clear();
    }
    cache.insert(key, value);
}

/// Per-outbound custom roots DER (certificate/
/// certificate_path); `None` when unset. Official
/// `common/tls/std_client.go`: a per-outbound certificate
/// replaces the root pool entirely, otherwise the top-level
/// `certificate` store pool applies (RootPoolFromContext).
/// Parsed roots are cached: a `certificate_path` file is
/// not re-read and re-parsed on every dial, only when its
/// stamp changes.
pub fn custom_roots(tls: &TlsOptions) -> Result<Option<Vec<Vec<u8>>>, CoreError> {
    Ok(custom_roots_arc(tls)?.map(|roots| (*roots).clone()))
}

/// `custom_roots` returning the shared cached pool.
pub(crate) fn custom_roots_arc(tls: &TlsOptions) -> Result<Option<Arc<Vec<Vec<u8>>>>, CoreError> {
    if tls.certificate.is_empty() && tls.certificate_path.is_empty() {
        return Ok(None);
    }
    type RootsCache = std::sync::Mutex<std::collections::HashMap<Vec<u8>, Arc<Vec<Vec<u8>>>>>;
    static CACHE: std::sync::OnceLock<RootsCache> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let key = pem_source_key(&tls.certificate, &tls.certificate_path);
    if let Some(key) = &key {
        if let Some(roots) = bounded_cache_get(cache, key) {
            return Ok(Some(roots));
        }
    }
    let pem = read_pem_source(&tls.certificate, &tls.certificate_path, "certificate")?
        .expect("custom roots source checked above");
    let blocks = pem_blocks(&pem, "CERTIFICATE");
    if blocks.is_empty() {
        return Err(msg(format!("tls: failed to parse certificate:\n\n{pem}")));
    }
    let roots = Arc::new(blocks);
    if let Some(key) = key {
        bounded_cache_put(cache, key, roots.clone(), 16);
    }
    Ok(Some(roots))
}

/// Effective root DER list for one TLS client: per-outbound
/// custom roots when set, else the installed top-level
/// certificate store (system/mozilla/chrome/none + custom
/// roots, hot-reloaded), else the plain system store. An
/// empty list is a real empty pool (`store: none` with no
/// custom roots), never a fallback to Mozilla roots.
pub fn effective_roots(tls: &TlsOptions) -> Result<Arc<Vec<Vec<u8>>>, CoreError> {
    match custom_roots_arc(tls)? {
        Some(roots) => Ok(roots),
        None => crate::cert_store::default_roots(),
    }
}

/// Normalize a private key DER to PKCS#8 (F-T3): official
/// tls.X509KeyPair accepts PKCS#8, SEC1 EC and PKCS#1 RSA;
/// rustls client-auth and the tls13 signer only take
/// PKCS#8. SEC1/PKCS#1 are wrapped, not re-encoded.
pub(crate) fn normalize_private_key_der(der: &[u8]) -> Result<Vec<u8>, CoreError> {
    fn der_len(len: usize, out: &mut Vec<u8>) {
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let start = bytes.iter().position(|b| *b != 0).unwrap();
            out.push(0x80 | (bytes.len() - start) as u8);
            out.extend_from_slice(&bytes[start..]);
        }
    }
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        der_len(body.len(), &mut out);
        out.extend_from_slice(body);
        out
    }
    fn wrap(alg_id: &[u8], inner: &[u8]) -> Vec<u8> {
        let mut body = vec![0x02, 0x01, 0x00];
        body.extend_from_slice(alg_id);
        body.extend_from_slice(&tlv(0x04, inner));
        tlv(0x30, &body)
    }
    // Read one TLV header at offset, return (tag, body range,
    // next offset).
    fn read_tlv(der: &[u8], offset: usize) -> Option<(u8, usize, usize, usize)> {
        let tag = *der.get(offset)?;
        let first_len = *der.get(offset + 1)?;
        let (len, header) = if first_len < 0x80 {
            (first_len as usize, 2)
        } else {
            let count = (first_len & 0x7f) as usize;
            if count == 0 || count > 4 {
                return None;
            }
            let mut len = 0usize;
            for i in 0..count {
                len = (len << 8) | *der.get(offset + 2 + i)? as usize;
            }
            (len, 2 + count)
        };
        let start = offset + header;
        let end = start.checked_add(len)?;
        if end > der.len() {
            return None;
        }
        Some((tag, start, end, end))
    }
    match rustls::pki_types::PrivateKeyDer::try_from(der.to_vec()) {
        Ok(rustls::pki_types::PrivateKeyDer::Pkcs8(_)) => Ok(der.to_vec()),
        Ok(rustls::pki_types::PrivateKeyDer::Pkcs1(_)) => {
            // rsaEncryption OID + NULL parameters.
            let alg = tlv(
                0x30,
                &[
                    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
                ],
            );
            Ok(wrap(&alg, der))
        }
        Ok(rustls::pki_types::PrivateKeyDer::Sec1(_)) => {
            // Curve OID from SEC1 parameters [0] if present;
            // openssl SEC1 output carries it. Without it the
            // curve is ambiguous: explicit error.
            let (_, body_start, body_end, _) =
                read_tlv(der, 0).ok_or_else(|| msg("tls: parse client x509 key pair failed"))?;
            let mut offset = body_start;
            let mut curve_oid: Option<Vec<u8>> = None;
            while offset < body_end {
                let (tag, start, end, next) = read_tlv(der, offset)
                    .ok_or_else(|| msg("tls: parse client x509 key pair failed"))?;
                if tag == 0xa0 {
                    // [0] EXPLICIT parameters: inner OID TLV.
                    let (inner_tag, _, _, _) = read_tlv(der, start)
                        .ok_or_else(|| msg("tls: parse client x509 key pair failed"))?;
                    if inner_tag == 0x06 {
                        curve_oid = Some(der[start..end].to_vec());
                    }
                }
                offset = next;
            }
            let curve_oid = curve_oid.ok_or_else(|| {
                msg("tls: SEC1 client key without curve parameters is unsupported")
            })?;
            // id-ecPublicKey OID + curve OID parameters.
            let mut alg_body = vec![0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
            alg_body.extend_from_slice(&curve_oid);
            Ok(wrap(&tlv(0x30, &alg_body), der))
        }
        _ => Err(msg("tls: parse client x509 key pair failed")),
    }
}

// ---- rustls path ----

#[derive(Debug)]
pub(crate) enum VerifierMode {
    Reality {
        binding: Arc<crate::utls_fork::RealityBinding>,
        roots_der: Arc<Vec<Vec<u8>>>,
        verify_name: String,
        insecure: bool,
    },
    Insecure,
    Pinning {
        cert_pins: Vec<Vec<u8>>,
        spki_pins: Vec<Vec<u8>>,
    },
    CertificatePin {
        tls: Box<TlsOptions>,
        server: String,
    },
    Roots {
        roots_der: Arc<Vec<Vec<u8>>>,
        // None only for a strict ECH dial: rustls supplies public_name
        // on rejection and the original server name on acceptance.
        verify_name: Option<String>,
    },
}

#[derive(Debug)]
pub(crate) struct TlsVerifier {
    pub(crate) mode: VerifierMode,
    /// Dialing engine's scope captured at config creation;
    /// roots are already captured in the mode, this carries
    /// the NTP-corrected clock into verify callbacks that
    /// run on foreign tasks (QUIC driver).
    pub(crate) scope: Option<runtime::EngineScope>,
}

impl rustls::client::danger::ServerCertVerifier for TlsVerifier {
    fn verify_server_cert(
        &self,
        ee: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut certs = vec![ee.as_ref().to_vec()];
        certs.extend(intermediates.iter().map(|c| c.as_ref().to_vec()));
        let verify = || match &self.mode {
            VerifierMode::Reality {
                binding,
                roots_der,
                verify_name,
                insecure,
            } => binding.verify(&certs, roots_der, verify_name, *insecure),
            VerifierMode::Insecure => Ok(()),
            VerifierMode::Pinning {
                cert_pins,
                spki_pins,
            } => crate::tls13::verify_pinned(cert_pins, spki_pins, &certs),
            VerifierMode::CertificatePin { tls, server } => {
                crate::tls13::verify_certificate_pin(tls, server, &certs)
            }
            VerifierMode::Roots {
                roots_der,
                verify_name,
            } => {
                let name;
                let verify_name = match verify_name {
                    Some(name) => name.as_str(),
                    None => {
                        name = server_name.to_str();
                        name.as_ref()
                    }
                };
                let fake = TlsOptions {
                    server_name: Some(verify_name.to_owned()),
                    ..Default::default()
                };
                crate::tls13::verify_chain(&fake, verify_name, &certs, roots_der)
            }
        };
        let result = match &self.scope {
            Some(scope) => scope.sync_scope(verify),
            None => verify(),
        };
        result
            .map(|_| rustls::client::danger::ServerCertVerified::assertion())
            .map_err(|e| rustls::Error::General(e.to_string()))
    }
    // `insecure` waives chain/name trust only (Go
    // InsecureSkipVerify, common/tls/std_client.go); the
    // handshake signature (TLS 1.3 CertificateVerify, TLS 1.2
    // ServerKeyExchange) still proves private-key possession
    // and is always verified, in every mode.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_signature_with_webpki(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_signature_with_webpki(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn verify_signature_with_webpki(
    message: &[u8],
    cert: &rustls::pki_types::CertificateDer<'_>,
    dss: &rustls::DigitallySignedStruct,
) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
    verify_signature_scheme(message, cert, dss.scheme, dss.signature())
}

pub(crate) fn verify_signature_scheme(
    message: &[u8],
    cert: &rustls::pki_types::CertificateDer<'_>,
    scheme: rustls::SignatureScheme,
    signature: &[u8],
) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
    use rustls::SignatureScheme as S;
    // Some servers (observed: a DoH endpoint) select an ECDSA
    // scheme whose curve does not match the leaf key curve
    // (e.g. ecdsa_secp521r1_sha512 with a P-256 key, signing
    // ECDSA-SHA512). Go crypto/tls verifies hash-from-scheme
    // against key-from-cert independently and accepts; webpki
    // algorithms bind curve+hash, so try same-hash ECDSA
    // algorithms across curves before failing.
    let ecdsa_algs: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] = match scheme {
        S::ECDSA_NISTP256_SHA256 => &[
            webpki::aws_lc_rs::ECDSA_P256_SHA256,
            webpki::aws_lc_rs::ECDSA_P384_SHA256,
            webpki::aws_lc_rs::ECDSA_P521_SHA256,
        ],
        S::ECDSA_NISTP384_SHA384 => &[
            webpki::aws_lc_rs::ECDSA_P384_SHA384,
            webpki::aws_lc_rs::ECDSA_P256_SHA384,
            webpki::aws_lc_rs::ECDSA_P521_SHA384,
        ],
        S::ECDSA_NISTP521_SHA512 => &[
            webpki::aws_lc_rs::ECDSA_P521_SHA512,
            webpki::aws_lc_rs::ECDSA_P256_SHA512,
            webpki::aws_lc_rs::ECDSA_P384_SHA512,
        ],
        _ => &[],
    };
    if !ecdsa_algs.is_empty() {
        let ee = webpki::EndEntityCert::try_from(cert)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let mut last_err = None;
        for alg in ecdsa_algs {
            match ee.verify_signature(*alg, message, signature) {
                Ok(()) => return Ok(rustls::client::danger::HandshakeSignatureValid::assertion()),
                Err(e) => last_err = Some(e),
            }
        }
        return Err(rustls::Error::General(
            last_err.map(|e| e.to_string()).unwrap_or_default(),
        ));
    }
    let alg: &dyn rustls::pki_types::SignatureVerificationAlgorithm = match scheme {
        S::ECDSA_NISTP256_SHA256 => webpki::aws_lc_rs::ECDSA_P256_SHA256,
        S::ECDSA_NISTP384_SHA384 => webpki::aws_lc_rs::ECDSA_P384_SHA384,
        // Advertised via supported_verify_schemes (aws-lc-rs
        // provider); missing arm made every P-521-cert server
        // (e.g. some DoH endpoints) fail the handshake with
        // "unsupported signature scheme" after we offered it.
        S::ECDSA_NISTP521_SHA512 => webpki::aws_lc_rs::ECDSA_P521_SHA512,
        S::RSA_PSS_SHA256 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        S::RSA_PSS_SHA384 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        S::RSA_PSS_SHA512 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        S::RSA_PKCS1_SHA256 => webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
        S::RSA_PKCS1_SHA384 => webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA384,
        S::RSA_PKCS1_SHA512 => webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA512,
        S::ED25519 => webpki::aws_lc_rs::ED25519,
        other => {
            return Err(rustls::Error::General(format!(
                "unsupported signature scheme {other:?}"
            )))
        }
    };
    let ee =
        webpki::EndEntityCert::try_from(cert).map_err(|e| rustls::Error::General(e.to_string()))?;
    ee.verify_signature(alg, message, signature)
        .map(|_| rustls::client::danger::HandshakeSignatureValid::assertion())
        .map_err(|e| rustls::Error::General(e.to_string()))
}

/// Chain/name verification skipped (`insecure`), handshake
/// signature still verified — same contract as TlsVerifier's
/// Insecure mode (Go InsecureSkipVerify).
#[derive(Debug)]
pub struct InsecureVerifier;
impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _ee: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_signature_with_webpki(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_signature_with_webpki(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) fn pin_matches(pins: &[String], digest: &[u8]) -> bool {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in digest.chunks(3) {
        let mut value = 0u32;
        for (i, byte) in chunk.iter().enumerate() {
            value |= u32::from(*byte) << (16 - 8 * i);
        }
        for i in 0..4 {
            if i <= chunk.len() {
                encoded.push(TABLE[((value >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                encoded.push('=');
            }
        }
    }
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    pins.iter().any(|pin| {
        pin.trim().eq_ignore_ascii_case(&encoded) || pin.trim().eq_ignore_ascii_case(&hex)
    })
}

/// Extract subjectPublicKeyInfo DER from a certificate (TBSCertificate
/// field 6, or 7 with explicit version).
pub(crate) fn extract_spki(cert: &[u8]) -> Option<&[u8]> {
    fn read_tlv(data: &[u8], offset: usize) -> Option<(usize, usize, usize)> {
        let tag = *data.get(offset)?;
        let first_len = *data.get(offset + 1)?;
        let (len, header) = if first_len & 0x80 == 0 {
            (first_len as usize, 2)
        } else {
            let count = (first_len & 0x7f) as usize;
            let mut len = 0usize;
            for i in 0..count {
                len = (len << 8) | *data.get(offset + 2 + i)? as usize;
            }
            (len, 2 + count)
        };
        let _ = tag;
        Some((offset + header, len, offset + header + len))
    }
    let (cert_body, _, _) = read_tlv(cert, 0)?;
    let (tbs_body, _, _) = read_tlv(cert, cert_body)?;
    let mut offset = tbs_body;
    // Optional [0] version.
    if cert.get(offset) == Some(&0xa0) {
        offset = read_tlv(cert, offset)?.2;
    }
    // serial, signature, issuer, validity, subject, spki
    for _ in 0..5 {
        offset = read_tlv(cert, offset)?.2;
    }
    let (_, _, end) = read_tlv(cert, offset)?;
    cert.get(offset..end)
}
