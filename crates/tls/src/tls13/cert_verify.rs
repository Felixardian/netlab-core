//! Split from `tls13.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

/// One DER TLV: (tag, header_len, content_len).
pub(crate) fn der_tlv(data: &[u8]) -> Option<(u8, usize, usize)> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let first_len = data[1];
    if first_len & 0x80 == 0 {
        Some((tag, 2, first_len as usize))
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | data[2 + i] as usize;
        }
        Some((tag, 2 + n, len))
    }
}

pub(crate) fn der_children(content: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < content.len() {
        match der_tlv(&content[pos..]) {
            Some((_, header, len)) if pos + header + len <= content.len() => {
                out.push(&content[pos..pos + header + len]);
                pos += header + len;
            }
            _ => break,
        }
    }
    out
}

pub(crate) fn der_content(tlv: &[u8]) -> &[u8] {
    match der_tlv(tlv) {
        Some((_, header, len)) if header + len <= tlv.len() => &tlv[header..header + len],
        _ => &[],
    }
}

/// (spki_der, signature_bytes, ed25519_public_key) of a leaf cert.
#[allow(clippy::type_complexity)]
pub(crate) fn cert_parts(cert: &[u8]) -> Option<(Vec<u8>, Vec<u8>, Option<Vec<u8>>)> {
    let outer = der_children(der_content(cert));
    if outer.len() != 3 {
        return None;
    }
    let tbs = der_children(der_content(outer[0]));
    // tbs: [0] version?, serial, alg, issuer, validity, subject, spki, ...
    let spki_index = if !tbs.is_empty() && tbs[0][0] == 0xa0 {
        6
    } else {
        5
    };
    let spki = tbs.get(spki_index)?;
    let signature = der_content(outer[2]);
    if signature.is_empty() {
        return None;
    }
    let spki_children = der_children(der_content(spki));
    let mut ed_pub = None;
    if spki_children.len() == 2 {
        let alg_children = der_children(der_content(spki_children[0]));
        if !alg_children.is_empty() {
            // OID 1.3.101.112 = 2b 65 70
            if der_content(alg_children[0]) == [0x2b, 0x65, 0x70] {
                let bit_string = der_content(spki_children[1]);
                if bit_string.len() == 33 && bit_string[0] == 0 {
                    ed_pub = Some(bit_string[1..].to_vec());
                }
            }
        }
    }
    Some((spki.to_vec(), signature[1..].to_vec(), ed_pub))
}

pub(crate) fn sha256_hex(data: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(data).to_vec()
}

/// common/tls VerifyPinnedCertificate: leaf cert SHA256 or SPKI
/// SHA256 must match one of the configured pins.
pub(crate) fn verify_pinned(
    cert_pins: &[Vec<u8>],
    spki_pins: &[Vec<u8>],
    certs: &[Vec<u8>],
) -> Result<(), CoreError> {
    if certs.is_empty() {
        return Err(msg("tls: missing peer certificate"));
    }
    if !cert_pins.is_empty() && cert_pins.contains(&sha256_hex(&certs[0])) {
        return Ok(());
    }
    if !spki_pins.is_empty() {
        if let Some((spki, _, _)) = cert_parts(&certs[0]) {
            if spki_pins.contains(&sha256_hex(&spki)) {
                return Ok(());
            }
        }
    }
    Err(msg("tls: certificate pinning verification failed"))
}

pub(crate) fn decode_pins(pins: &[String]) -> Result<Vec<Vec<u8>>, CoreError> {
    pins.iter()
        .map(|p| {
            crate::tls::base64_decode(p.trim())
                .ok_or_else(|| msg(format!("tls: decode certificate pin: {p}")))
        })
        .collect()
}

type AnchorCache = std::sync::Mutex<
    Option<(
        Vec<u8>,
        std::sync::Arc<Vec<rustls::pki_types::TrustAnchor<'static>>>,
    )>,
>;

/// Trust anchors derived from a root pool, cached by
/// pool content (single-entry): the installed
/// certificate store hands the same pool to every
/// handshake, and re-parsing ~173 roots per handshake
/// was the C2 residual. A different pool (per-outbound
/// custom roots, hot-reloaded store) replaces the entry.
pub(crate) fn anchors_for_roots(
    roots_der: &[Vec<u8>],
) -> std::sync::Arc<Vec<rustls::pki_types::TrustAnchor<'static>>> {
    static CACHE: AnchorCache = std::sync::Mutex::new(None);
    cached_anchors(roots_der, &CACHE)
}

pub(crate) fn cached_anchors(
    roots_der: &[Vec<u8>],
    cache: &AnchorCache,
) -> std::sync::Arc<Vec<rustls::pki_types::TrustAnchor<'static>>> {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    for der in roots_der {
        hasher.update((der.len() as u64).to_be_bytes());
        hasher.update(der);
    }
    let key: Vec<u8> = hasher.finalize().to_vec();
    let mut cache = cache.lock().unwrap();
    if let Some((cached_key, anchors)) = &*cache {
        if *cached_key == key {
            return anchors.clone();
        }
    }
    let anchors: Vec<rustls::pki_types::TrustAnchor<'static>> = roots_der
        .iter()
        .filter_map(|der| {
            let cert = rustls::pki_types::CertificateDer::from(der.as_slice());
            webpki::anchor_from_trusted_cert(&cert).ok().map(|anchor| {
                rustls::pki_types::TrustAnchor {
                    subject: anchor.subject.as_ref().to_vec().into(),
                    subject_public_key_info: anchor
                        .subject_public_key_info
                        .as_ref()
                        .to_vec()
                        .into(),
                    name_constraints: anchor
                        .name_constraints
                        .as_ref()
                        .map(|der| der.as_ref().to_vec().into()),
                }
            })
        })
        .collect();
    let anchors = std::sync::Arc::new(anchors);
    *cache = Some((key, anchors.clone()));
    anchors
}

/// Certificate chain + name + CertificateVerify verification.
/// `roots_der` is the effective root pool (per-outbound
/// custom roots or the top-level certificate store); an
/// empty pool (`store: none`, no custom roots) verifies
/// nothing, matching official's empty CertPool.
pub(crate) fn verify_chain(
    tls: &TlsOptions,
    server: &str,
    certs: &[Vec<u8>],
    roots_der: &[Vec<u8>],
) -> Result<(), CoreError> {
    if certs.is_empty() {
        return Err(msg("tls13: missing certificate"));
    }
    let ee_der = rustls::pki_types::CertificateDer::from(certs[0].clone());
    let ee = webpki::EndEntityCert::try_from(&ee_der)
        .map_err(|e| msg(format!("tls13 certificate: {e}")))?;
    let intermediates: Vec<rustls::pki_types::CertificateDer> = certs[1..]
        .iter()
        .map(|c| rustls::pki_types::CertificateDer::from(c.clone()))
        .collect();
    let anchors = anchors_for_roots(roots_der);
    if !roots_der.is_empty() && anchors.is_empty() {
        return Err(msg("tls13: failed to parse certificate roots"));
    }
    let anchor_refs: &[rustls::pki_types::TrustAnchor<'_>] = &anchors;
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        anchor_refs,
        &intermediates,
        rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_nanos(
            runtime::unix_now_nanos() as u64,
        )),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| msg(format!("tls13 certificate verify: {e}")))?;
    // certificate_server_name overrides the verification
    // name only, not SNI (common/tls std_client.go).
    let name_str = if !tls.certificate_server_name.is_empty() {
        tls.certificate_server_name.clone()
    } else {
        crate::tls_dispatch::client_name(tls, server).to_owned()
    };
    let server_name = rustls::pki_types::ServerName::try_from(name_str.as_str())
        .map_err(|_| msg(format!("invalid tls server_name {name_str}")))?;
    ee.verify_is_valid_for_subject_name(&server_name)
        .map_err(|e| msg(format!("tls13 certificate name: {e}")))
}

/// common/tls/certificate_pin.go: exact leaf fingerprint is
/// sufficient; a pinned issuer must also validate the leaf
/// chain/hostname/validity with the pinned cert as root.
pub(crate) fn verify_certificate_pin(
    tls: &TlsOptions,
    server: &str,
    certs: &[Vec<u8>],
) -> Result<(), CoreError> {
    if certs.is_empty() {
        return Err(msg("tls: missing peer certificate"));
    }
    let fingerprint: String = tls
        .certificate_pin_sha256
        .trim()
        .chars()
        .filter(|c| *c != ':')
        .collect();
    let pin: Vec<u8> = (0..fingerprint.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(fingerprint.get(i..i + 2)?, 16).ok())
        .collect();
    if pin.len() != 32 {
        return Err(msg(
            "tls: certificate_pin_sha256 must be a SHA-256 fingerprint (32 bytes)",
        ));
    }
    if sha256_hex(&certs[0]) == pin {
        return Ok(());
    }
    for (i, cert) in certs.iter().enumerate().skip(1) {
        if sha256_hex(cert) == pin {
            // Chain up to the pinned issuer as trust anchor;
            // intermediates are the certs between leaf and it.
            let mut chain = vec![certs[0].clone()];
            chain.extend_from_slice(&certs[1..i]);
            return verify_chain(tls, server, &chain, std::slice::from_ref(cert));
        }
    }
    Err(msg("tls: certificate pinning verification failed"))
}

pub(crate) fn verify_cv_signature(
    certs: &[Vec<u8>],
    scheme: u16,
    signature: &[u8],
    transcript_before_cv: &[u8],
    suite: Suite,
    client: bool,
) -> Result<(), CoreError> {
    if certs.is_empty() {
        return Err(msg("tls13: CertificateVerify without Certificate"));
    }
    let ee_der = rustls::pki_types::CertificateDer::from(certs[0].clone());
    let ee = webpki::EndEntityCert::try_from(&ee_der)
        .map_err(|e| msg(format!("tls13 certificate: {e}")))?;
    let alg: &dyn rustls::pki_types::SignatureVerificationAlgorithm = match scheme {
        0x0403 => webpki::aws_lc_rs::ECDSA_P256_SHA256,
        0x0503 => webpki::aws_lc_rs::ECDSA_P384_SHA384,
        0x0603 => webpki::aws_lc_rs::ECDSA_P521_SHA512,
        0x0804 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        0x0805 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        0x0806 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        0x0807 => webpki::aws_lc_rs::ED25519,
        other => {
            return Err(msg(format!(
                "tls13: unsupported certificate verify scheme {other:#06x}"
            )))
        }
    };
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(if client {
        b"TLS 1.3, client CertificateVerify".as_slice()
    } else {
        b"TLS 1.3, server CertificateVerify".as_slice()
    });
    signed.push(0);
    signed.extend_from_slice(&suite.hash(transcript_before_cv));
    // Same-hash cross-curve ECDSA fallback: some servers pick
    // ecdsa_secp521r1_sha512 with a P-256 leaf key (Go accepts,
    // webpki binds curve+hash). Try other curves, same hash.
    let alts: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] = match scheme {
        0x0403 => &[
            webpki::aws_lc_rs::ECDSA_P384_SHA256,
            webpki::aws_lc_rs::ECDSA_P521_SHA256,
        ],
        0x0503 => &[
            webpki::aws_lc_rs::ECDSA_P256_SHA384,
            webpki::aws_lc_rs::ECDSA_P521_SHA384,
        ],
        0x0603 => &[
            webpki::aws_lc_rs::ECDSA_P256_SHA512,
            webpki::aws_lc_rs::ECDSA_P384_SHA512,
        ],
        _ => &[],
    };
    let mut result = ee.verify_signature(alg, &signed, signature);
    if result.is_err() {
        for alt in alts {
            result = ee.verify_signature(*alt, &signed, signature);
            if result.is_ok() {
                break;
            }
        }
    }
    result.map_err(|e| msg(format!("tls13 certificate verify signature: {e}")))
}
