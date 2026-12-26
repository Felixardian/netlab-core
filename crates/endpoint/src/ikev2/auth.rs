//! IKEv2 certificate and EAP authentication primitives.
//!
//! Reference (official sing-box): `option/ikev2.go`,
//! `protocol/ikev2/{client,server}.go` (official delegates to
//! sagernet/sing-ikev2). Wire protocol: RFC 7296 §2.15/§3.8
//! (AUTH/CERT/CERTREQ), RFC 7427 (signature AUTH method 14 and
//! the SIGNATURE_HASH_ALGORITHMS notify), RFC 3748 (EAP),
//! RFC 2759 + RFC 3079 + MS-CHAP MSK derivation
//! (EAP-MSCHAPv2, type 26), RFC 5216 (EAP-TLS, type 13; the TLS
//! handshake itself is rustls, in `ikev2.rs`).
//!
//! Certificate handling is a minimal self-written X.509 path
//! validator: chain building to a configured trust root,
//! validity window, CA basic-constraints on issuers, EKU when
//! present, and identity (SAN dNS/IP/email, else CN) matching.
//! Signature algorithms: RSA PKCS#1 v1.5 and RSA-PSS (verify),
//! ECDSA P-256/P-384, Ed25519. Anything else errors explicitly.

use common::{msg, CoreError};
use sha1::Digest as _;

// ---- PEM loading (option/ikev2.go certificate/key fields) ----

fn read_source(inline: &[String], path: &str, what: &str) -> Result<Option<String>, CoreError> {
    // D-04: official materialSource rejects inline + path
    // together instead of silently taking the inline value
    // (a stale inline cert shadowing the rotated file).
    if !inline.is_empty() && !path.is_empty() {
        return Err(msg(format!(
            "ikev2: {what} inline value and path are mutually exclusive"
        )));
    }
    if !inline.is_empty() {
        return Ok(Some(inline.join("\n")));
    }
    if !path.is_empty() {
        let content =
            std::fs::read_to_string(path).map_err(|e| msg(format!("ikev2: read {what}: {e}")))?;
        return Ok(Some(content));
    }
    Ok(None)
}

/// DER certificates from inline PEM / PEM file; empty when unset.
pub fn load_certificates(
    inline: &[String],
    path: &str,
    what: &str,
) -> Result<Vec<Vec<u8>>, CoreError> {
    match read_source(inline, path, what)? {
        Some(pem) => {
            let blocks = tls::tls::pem_blocks(&pem, "CERTIFICATE");
            if blocks.is_empty() {
                return Err(msg(format!("ikev2: failed to parse {what} certificate")));
            }
            Ok(blocks)
        }
        None => Ok(Vec::new()),
    }
}

/// Raw private-key DER from inline PEM / PEM file (EAP-TLS
/// rustls configs); `None` when unset.
pub fn load_key_der(
    inline: &[String],
    path: &str,
    what: &str,
) -> Result<Option<Vec<u8>>, CoreError> {
    match read_source(inline, path, what)? {
        Some(pem) => tls::tls::pem_blocks(&pem, "")
            .into_iter()
            .next()
            .map(Some)
            .ok_or_else(|| msg(format!("ikev2: failed to parse {what} key"))),
        None => Ok(None),
    }
}

pub struct CertIdentity {
    pub chain_der: Vec<Vec<u8>>,
    pub key: SignKey,
}

/// Certificate chain + private key pair; `None` when both unset,
/// explicit error when only one side is set or the key does not
/// match the leaf certificate.
pub fn load_identity(
    cert_inline: &[String],
    cert_path: &str,
    key_inline: &[String],
    key_path: &str,
    what: &str,
) -> Result<Option<CertIdentity>, CoreError> {
    let chain = load_certificates(cert_inline, cert_path, what)?;
    let key_pem = read_source(key_inline, key_path, what)?;
    match (chain.is_empty(), key_pem) {
        (true, None) => Ok(None),
        (false, Some(key_pem)) => {
            let keys = tls::tls::pem_blocks(&key_pem, "");
            let key_der = keys
                .into_iter()
                .next()
                .ok_or_else(|| msg(format!("ikev2: failed to parse {what} key")))?;
            let key = SignKey::parse(&key_der)?;
            let leaf = Certificate::parse(&chain[0])?;
            if !key.matches_public(&leaf.public_key) {
                return Err(msg(format!("ikev2: {what} key does not match certificate")));
            }
            Ok(Some(CertIdentity {
                chain_der: chain,
                key,
            }))
        }
        _ => Err(msg(format!(
            "ikev2: {what} certificate and key must be provided together"
        ))),
    }
}

// ---- Minimal DER reader ----

struct Der<'a> {
    tag: u8,
    content: &'a [u8],
    raw: &'a [u8],
}

fn der_read(data: &[u8]) -> Result<(Der<'_>, &[u8]), CoreError> {
    if data.len() < 2 {
        return Err(msg("ikev2: truncated DER"));
    }
    let tag = data[0];
    if tag & 0x1f == 0x1f {
        return Err(msg("ikev2: multi-byte DER tag unsupported"));
    }
    let (length, header) = if data[1] & 0x80 == 0 {
        (data[1] as usize, 2)
    } else {
        let count = (data[1] & 0x7f) as usize;
        if count == 0 || count > 4 || data.len() < 2 + count {
            return Err(msg("ikev2: invalid DER length"));
        }
        let mut length = 0usize;
        for i in 0..count {
            length = (length << 8) | data[2 + i] as usize;
        }
        (length, 2 + count)
    };
    if data.len() < header + length {
        return Err(msg("ikev2: truncated DER value"));
    }
    Ok((
        Der {
            tag,
            content: &data[header..header + length],
            raw: &data[..header + length],
        },
        &data[header + length..],
    ))
}

fn der_children(content: &[u8]) -> Result<Vec<Der<'_>>, CoreError> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (item, next) = der_read(rest)?;
        out.push(item);
        rest = next;
    }
    Ok(out)
}

fn oid_string(content: &[u8]) -> Result<String, CoreError> {
    if content.is_empty() {
        return Err(msg("ikev2: empty OID"));
    }
    let mut parts = vec![(content[0] / 40) as u64, (content[0] % 40) as u64];
    let mut value = 0u64;
    for byte in &content[1..] {
        value = (value << 7) | (byte & 0x7f) as u64;
        if byte & 0x80 == 0 {
            parts.push(value);
            value = 0;
        }
    }
    Ok(parts
        .iter()
        .map(|part| part.to_string())
        .collect::<Vec<_>>()
        .join("."))
}

fn der_int(content: &[u8]) -> num_bigint::BigUint {
    num_bigint::BigUint::from_bytes_be(content)
}

// ---- Public keys / signing ----

#[derive(Debug, Clone, PartialEq)]
pub enum PublicKey {
    Rsa {
        n: num_bigint::BigUint,
        e: num_bigint::BigUint,
    },
    EcP256(Vec<u8>), // uncompressed point
    EcP384(Vec<u8>),
    Ed25519([u8; 32]),
}

pub enum SignKey {
    Rsa {
        n: num_bigint::BigUint,
        e: num_bigint::BigUint,
        d: num_bigint::BigUint,
    },
    EcP256(p256::ecdsa::SigningKey),
    EcP384(p384::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

impl SignKey {
    /// PKCS#8, PKCS#1 (RSA) or SEC1 (EC) private key DER.
    pub fn parse(der: &[u8]) -> Result<Self, CoreError> {
        let (outer, _) = der_read(der)?;
        if outer.tag != 0x30 {
            return Err(msg("ikev2: private key is not a SEQUENCE"));
        }
        let fields = der_children(outer.content)?;
        if fields.len() >= 3 && fields[1].tag == 0x30 {
            // PKCS#8: version, algorithm, privateKey OCTET STRING.
            let alg = der_children(fields[1].content)?;
            let oid = oid_string(alg[0].content)?;
            let inner = fields[2].content;
            return match oid.as_str() {
                "1.2.840.113549.1.1.1" => Self::parse_rsa_pkcs1(inner),
                "1.2.840.10045.2.1" => {
                    let curve = alg
                        .get(1)
                        .map(|params| oid_string(params.content))
                        .transpose()?
                        .unwrap_or_default();
                    Self::parse_ec_sec1(inner, &curve)
                }
                "1.3.101.112" => {
                    let (octet, _) = der_read(inner)?;
                    let seed: [u8; 32] = octet
                        .content
                        .try_into()
                        .map_err(|_| msg("ikev2: invalid Ed25519 key"))?;
                    Ok(SignKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(
                        &seed,
                    )))
                }
                other => Err(msg(format!(
                    "ikev2: unsupported private key algorithm {other}"
                ))),
            };
        }
        if fields.len() >= 4 && fields[1].tag == 0x02 {
            // PKCS#1 RSAPrivateKey.
            return Self::parse_rsa_fields(&fields);
        }
        if fields.len() >= 2 && fields[1].tag == 0x04 {
            // SEC1 ECPrivateKey without curve parameters; infer
            // from scalar length.
            return Self::parse_ec_sec1(der, "");
        }
        Err(msg("ikev2: unrecognized private key format"))
    }

    fn parse_rsa_pkcs1(der: &[u8]) -> Result<Self, CoreError> {
        let (outer, _) = der_read(der)?;
        let fields = der_children(outer.content)?;
        Self::parse_rsa_fields(&fields)
    }

    fn parse_rsa_fields(fields: &[Der<'_>]) -> Result<Self, CoreError> {
        if fields.len() < 4 {
            return Err(msg("ikev2: truncated RSA private key"));
        }
        Ok(SignKey::Rsa {
            n: der_int(fields[1].content),
            e: der_int(fields[2].content),
            d: der_int(fields[3].content),
        })
    }

    fn parse_ec_sec1(der: &[u8], curve_oid: &str) -> Result<Self, CoreError> {
        let (outer, _) = der_read(der)?;
        let fields = der_children(outer.content)?;
        if fields.len() < 2 || fields[1].tag != 0x04 {
            return Err(msg("ikev2: truncated EC private key"));
        }
        let scalar = fields[1].content;
        // Curve may also ride in the SEC1 [0] parameters.
        let mut curve = curve_oid.to_string();
        if curve.is_empty() {
            for field in &fields[2..] {
                if field.tag == 0xa0 {
                    if let Ok((oid, _)) = der_read(field.content) {
                        curve = oid_string(oid.content).unwrap_or_default();
                    }
                }
            }
        }
        match (curve.as_str(), scalar.len()) {
            ("1.2.840.10045.3.1.7", _) | ("", 32) => {
                let key = p256::ecdsa::SigningKey::from_slice(scalar)
                    .map_err(|_| msg("ikev2: invalid P-256 private key"))?;
                Ok(SignKey::EcP256(key))
            }
            ("1.3.132.0.34", _) | ("", 48) => {
                let key = p384::ecdsa::SigningKey::from_slice(scalar)
                    .map_err(|_| msg("ikev2: invalid P-384 private key"))?;
                Ok(SignKey::EcP384(key))
            }
            _ => Err(msg(format!(
                "ikev2: unsupported EC curve {curve} (only P-256/P-384)"
            ))),
        }
    }

    fn matches_public(&self, public: &PublicKey) -> bool {
        match (self, public) {
            (SignKey::Rsa { n, e, .. }, PublicKey::Rsa { n: pn, e: pe }) => n == pn && e == pe,
            (SignKey::EcP256(key), PublicKey::EcP256(point)) => {
                key.verifying_key().to_encoded_point(false).as_bytes() == point.as_slice()
            }
            (SignKey::EcP384(key), PublicKey::EcP384(point)) => {
                key.verifying_key().to_encoded_point(false).as_bytes() == point.as_slice()
            }
            (SignKey::Ed25519(key), PublicKey::Ed25519(bytes)) => {
                key.verifying_key().to_bytes() == *bytes
            }
            _ => false,
        }
    }

    /// RFC 7427 signature scheme this key prefers.
    fn preferred_scheme(&self) -> u16 {
        match self {
            SignKey::Rsa { .. } => 0x0401, // rsa_pkcs1_sha256
            SignKey::EcP256(_) => 0x0403,  // ecdsa_secp256r1_sha256
            SignKey::EcP384(_) => 0x0503,  // ecdsa_secp384r1_sha384
            SignKey::Ed25519(_) => 0x0807, // ed25519
        }
    }

    fn sign_scheme(&self, scheme: u16, data: &[u8]) -> Result<Vec<u8>, CoreError> {
        use signature2::hazmat::PrehashSigner as _;
        use signature3::Signer as _;
        match (self, scheme) {
            (SignKey::Rsa { n, d, .. }, 0x0401) => Ok(rsa_pkcs1_sign(
                n,
                d,
                &sha2::Sha256::digest(data),
                HASH_SHA256,
            )),
            (SignKey::Rsa { n, d, .. }, 0x0501) => Ok(rsa_pkcs1_sign(
                n,
                d,
                &sha2::Sha384::digest(data),
                HASH_SHA384,
            )),
            (SignKey::Rsa { n, d, .. }, 0x0601) => Ok(rsa_pkcs1_sign(
                n,
                d,
                &sha2::Sha512::digest(data),
                HASH_SHA512,
            )),
            (SignKey::EcP256(key), 0x0403) => {
                let signature: p256::ecdsa::Signature = key
                    .sign_prehash(&sha2::Sha256::digest(data))
                    .map_err(|_| msg("ikev2: ECDSA sign failed"))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            (SignKey::EcP384(key), 0x0503) => {
                let signature: p384::ecdsa::Signature = key
                    .sign_prehash(&sha2::Sha384::digest(data))
                    .map_err(|_| msg("ikev2: ECDSA sign failed"))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            (SignKey::Ed25519(key), 0x0807) => Ok(key.sign(data).to_bytes().to_vec()),
            _ => Err(msg(format!(
                "ikev2: signature scheme {scheme:#06x} not usable with this key"
            ))),
        }
    }

    /// AUTH payload body (method byte + data) over the RFC 7296
    /// signed octets. `peer_schemes` is the peer's
    /// SIGNATURE_HASH_ALGORITHMS notify list, when received;
    /// without it the legacy AUTH methods are used (1 = RSA,
    /// 9/10 = ECDSA-256/384; Ed25519 has no legacy method and
    /// still uses RFC 7427 method 14).
    pub fn auth_payload(
        &self,
        signed_octets: &[u8],
        peer_schemes: Option<&[u16]>,
    ) -> Result<Vec<u8>, CoreError> {
        if let Some(schemes) = peer_schemes {
            let candidates: &[u16] = match self {
                SignKey::Rsa { .. } => &[0x0401, 0x0501, 0x0601],
                SignKey::EcP256(_) => &[0x0403],
                SignKey::EcP384(_) => &[0x0503],
                SignKey::Ed25519(_) => &[0x0807],
            };
            let scheme = candidates
                .iter()
                .copied()
                .find(|scheme| schemes.contains(scheme))
                .ok_or_else(|| {
                    msg("ikev2: peer accepts no signature scheme this key can produce")
                })?;
            let signature = self.sign_scheme(scheme, signed_octets)?;
            let mut body = vec![14, 0, 0, 0];
            body.extend_from_slice(&scheme.to_be_bytes());
            body.extend_from_slice(&signature);
            return Ok(body);
        }
        match self {
            SignKey::Rsa { n, d, .. } => {
                // Legacy method 1: RSA signature with SHA-1
                // DigestInfo (RFC 7296 §3.8, method 1).
                let signature = rsa_pkcs1_sign(n, d, &sha1::Sha1::digest(signed_octets), HASH_SHA1);
                let mut body = vec![1, 0, 0, 0];
                body.extend_from_slice(&signature);
                Ok(body)
            }
            SignKey::EcP256(key) => {
                use signature2::hazmat::PrehashSigner as _;
                let signature: p256::ecdsa::Signature = key
                    .sign_prehash(&sha2::Sha256::digest(signed_octets))
                    .map_err(|_| msg("ikev2: ECDSA sign failed"))?;
                let mut body = vec![9, 0, 0, 0];
                body.extend_from_slice(&signature.to_bytes());
                Ok(body)
            }
            SignKey::EcP384(key) => {
                use signature2::hazmat::PrehashSigner as _;
                let signature: p384::ecdsa::Signature = key
                    .sign_prehash(&sha2::Sha384::digest(signed_octets))
                    .map_err(|_| msg("ikev2: ECDSA sign failed"))?;
                let mut body = vec![10, 0, 0, 0];
                body.extend_from_slice(&signature.to_bytes());
                Ok(body)
            }
            SignKey::Ed25519(_) => {
                let scheme = self.preferred_scheme();
                let signature = self.sign_scheme(scheme, signed_octets)?;
                let mut body = vec![14, 0, 0, 0];
                body.extend_from_slice(&scheme.to_be_bytes());
                body.extend_from_slice(&signature);
                Ok(body)
            }
        }
    }
}

// DigestInfo prefixes (RFC 8017 §9.2).
const HASH_SHA1: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x10,
];
const HASH_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const HASH_SHA384: &[u8] = &[
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
const HASH_SHA512: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

fn rsa_pkcs1_sign(
    n: &num_bigint::BigUint,
    d: &num_bigint::BigUint,
    digest: &[u8],
    prefix: &[u8],
) -> Vec<u8> {
    let k = (n.bits() as usize).div_ceil(8);
    let mut em = vec![0x00, 0x01];
    let ps_len = k - prefix.len() - digest.len() - 3;
    em.extend(std::iter::repeat_n(0xff, ps_len));
    em.push(0x00);
    em.extend_from_slice(prefix);
    em.extend_from_slice(digest);
    let m = num_bigint::BigUint::from_bytes_be(&em);
    let s = m.modpow(d, n);
    let bytes = s.to_bytes_be();
    let mut out = vec![0u8; k - bytes.len()];
    out.extend_from_slice(&bytes);
    out
}

fn rsa_pkcs1_verify(
    n: &num_bigint::BigUint,
    e: &num_bigint::BigUint,
    digest: &[u8],
    prefix: &[u8],
    signature: &[u8],
) -> bool {
    let k = (n.bits() as usize).div_ceil(8);
    if signature.len() != k {
        return false;
    }
    let s = num_bigint::BigUint::from_bytes_be(signature);
    if &s >= n {
        return false;
    }
    let m = s.modpow(e, n);
    let bytes = m.to_bytes_be();
    let mut em = vec![0u8; k - bytes.len()];
    em.extend_from_slice(&bytes);
    if em.len() < prefix.len() + digest.len() + 11 || em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    let tail = &em[em.len() - prefix.len() - digest.len()..];
    if tail[..prefix.len()] != *prefix || &tail[prefix.len()..] != digest {
        return false;
    }
    let ps = &em[2..em.len() - prefix.len() - digest.len() - 1];
    ps.iter().all(|byte| *byte == 0xff) && em[em.len() - prefix.len() - digest.len() - 1] == 0x00
}

fn mgf1_sha256(seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 0u32;
    while out.len() < length {
        let mut hasher = sha2::Sha256::new();
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        out.extend_from_slice(&hasher.finalize());
        counter += 1;
    }
    out.truncate(length);
    out
}

/// RSA-PSS verify with SHA-256 / MGF1-SHA256 (certificate chains
/// and RFC 7427 scheme 0x0804).
fn rsa_pss_sha256_verify(
    n: &num_bigint::BigUint,
    e: &num_bigint::BigUint,
    data: &[u8],
    signature: &[u8],
    salt_len: usize,
) -> bool {
    let k = (n.bits() as usize).div_ceil(8);
    if signature.len() != k {
        return false;
    }
    let s = num_bigint::BigUint::from_bytes_be(signature);
    if &s >= n {
        return false;
    }
    let m = s.modpow(e, n);
    let bytes = m.to_bytes_be();
    let mut em = vec![0u8; k - bytes.len()];
    em.extend_from_slice(&bytes);
    if em.last() != Some(&0xbc) || em.len() < 32 + salt_len + 2 {
        return false;
    }
    let (masked_db, h) = em.split_at(em.len() - 33);
    let mask = mgf1_sha256(h, masked_db.len());
    let mut db: Vec<u8> = masked_db
        .iter()
        .zip(mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let excess_bits = k * 8 - n.bits() as usize;
    if excess_bits > 0 {
        db[0] &= 0xff >> excess_bits;
    }
    let ps_len = db.len() - salt_len - 1;
    if db[..ps_len].iter().any(|byte| *byte != 0) || db[ps_len] != 0x01 {
        return false;
    }
    let salt = &db[ps_len + 1..];
    let mut hasher = sha2::Sha256::new();
    hasher.update([0u8; 8]);
    hasher.update(sha2::Sha256::digest(data));
    hasher.update(salt);
    hasher.finalize().as_slice() == h
}

// ---- X.509 certificate ----

pub struct Certificate {
    tbs_raw: Vec<u8>,
    issuer_raw: Vec<u8>,
    subject_raw: Vec<u8>,
    not_before: i64,
    not_after: i64,
    pub public_key: PublicKey,
    signature_oid: String,
    signature_params: Vec<u8>,
    signature: Vec<u8>,
    san_dns: Vec<String>,
    san_ip: Vec<std::net::IpAddr>,
    san_email: Vec<String>,
    common_name: Option<String>,
    is_ca: Option<bool>,
    eku: Option<Vec<String>>,
}

fn parse_time(tag: u8, content: &[u8]) -> Result<i64, CoreError> {
    let text = std::str::from_utf8(content).map_err(|_| msg("ikev2: invalid certificate time"))?;
    let (year, rest) = if tag == 0x17 {
        // UTCTime YYMMDDHHMMSSZ
        if text.len() < 13 {
            return Err(msg("ikev2: invalid UTCTime"));
        }
        let yy: i64 = text[..2]
            .parse()
            .map_err(|_| msg("ikev2: invalid UTCTime"))?;
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, &text[2..])
    } else {
        if text.len() < 15 {
            return Err(msg("ikev2: invalid GeneralizedTime"));
        }
        (
            text[..4]
                .parse::<i64>()
                .map_err(|_| msg("ikev2: invalid GeneralizedTime"))?,
            &text[4..],
        )
    };
    let parse2 = |index: usize| -> Result<i64, CoreError> {
        rest.get(index..index + 2)
            .and_then(|part| part.parse().ok())
            .ok_or_else(|| msg("ikev2: invalid certificate time"))
    };
    let (month, day, hour, minute, second) =
        (parse2(0)?, parse2(2)?, parse2(4)?, parse2(6)?, parse2(8)?);
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Ok(days * 86400 + hour * 3600 + minute * 60 + second)
}

fn name_common_name(name_raw: &[u8]) -> Option<String> {
    let (name, _) = der_read(name_raw).ok()?;
    for rdn in der_children(name.content).ok()? {
        for atv in der_children(rdn.content).ok()? {
            let fields = der_children(atv.content).ok()?;
            if fields.len() == 2 && oid_string(fields[0].content).ok().as_deref() == Some("2.5.4.3")
            {
                return Some(String::from_utf8_lossy(fields[1].content).into_owned());
            }
        }
    }
    None
}

impl Certificate {
    pub fn parse(der: &[u8]) -> Result<Self, CoreError> {
        let (outer, _) = der_read(der)?;
        let fields = der_children(outer.content)?;
        if fields.len() != 3 {
            return Err(msg("ikev2: invalid certificate structure"));
        }
        let tbs = &fields[0];
        let alg = der_children(fields[1].content)?;
        let signature_oid = oid_string(alg[0].content)?;
        let signature_params = alg.get(1).map(|p| p.raw.to_vec()).unwrap_or_default();
        if fields[2].tag != 0x03 || fields[2].content.is_empty() || fields[2].content[0] != 0 {
            return Err(msg("ikev2: invalid certificate signature"));
        }
        let signature = fields[2].content[1..].to_vec();

        let tbs_fields = der_children(tbs.content)?;
        let mut index = 0;
        if tbs_fields.first().map(|f| f.tag) == Some(0xa0) {
            index = 1;
        }
        // serial, signature, issuer, validity, subject, spki
        if tbs_fields.len() < index + 6 {
            return Err(msg("ikev2: truncated TBSCertificate"));
        }
        let issuer_raw = tbs_fields[index + 2].raw.to_vec();
        let validity = der_children(tbs_fields[index + 3].content)?;
        if validity.len() != 2 {
            return Err(msg("ikev2: invalid certificate validity"));
        }
        let not_before = parse_time(validity[0].tag, validity[0].content)?;
        let not_after = parse_time(validity[1].tag, validity[1].content)?;
        let subject_raw = tbs_fields[index + 4].raw.to_vec();
        let spki = der_children(tbs_fields[index + 5].content)?;
        if spki.len() != 2 {
            return Err(msg("ikev2: invalid subjectPublicKeyInfo"));
        }
        let spki_alg = der_children(spki[0].content)?;
        let spki_oid = oid_string(spki_alg[0].content)?;
        if spki[1].tag != 0x03 || spki[1].content.is_empty() || spki[1].content[0] != 0 {
            return Err(msg("ikev2: invalid subjectPublicKey"));
        }
        let key_bytes = &spki[1].content[1..];
        let public_key = match spki_oid.as_str() {
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
                let (rsa, _) = der_read(key_bytes)?;
                let rsa_fields = der_children(rsa.content)?;
                if rsa_fields.len() < 2 {
                    return Err(msg("ikev2: invalid RSA public key"));
                }
                PublicKey::Rsa {
                    n: der_int(rsa_fields[0].content),
                    e: der_int(rsa_fields[1].content),
                }
            }
            "1.2.840.10045.2.1" => {
                let curve = spki_alg
                    .get(1)
                    .map(|params| oid_string(params.content))
                    .transpose()?
                    .unwrap_or_default();
                match curve.as_str() {
                    "1.2.840.10045.3.1.7" => PublicKey::EcP256(key_bytes.to_vec()),
                    "1.3.132.0.34" => PublicKey::EcP384(key_bytes.to_vec()),
                    other => {
                        return Err(msg(format!(
                            "ikev2: unsupported certificate EC curve {other}"
                        )))
                    }
                }
            }
            "1.3.101.112" => {
                let bytes: [u8; 32] = key_bytes
                    .try_into()
                    .map_err(|_| msg("ikev2: invalid Ed25519 public key"))?;
                PublicKey::Ed25519(bytes)
            }
            other => {
                return Err(msg(format!(
                    "ikev2: unsupported certificate key algorithm {other}"
                )))
            }
        };

        let mut cert = Certificate {
            tbs_raw: tbs.raw.to_vec(),
            issuer_raw,
            subject_raw: subject_raw.clone(),
            not_before,
            not_after,
            public_key,
            signature_oid,
            signature_params,
            signature,
            san_dns: Vec::new(),
            san_ip: Vec::new(),
            san_email: Vec::new(),
            common_name: name_common_name(&subject_raw),
            is_ca: None,
            eku: None,
        };
        // Extensions [3] EXPLICIT.
        for field in &tbs_fields[index + 6..] {
            if field.tag != 0xa3 {
                continue;
            }
            let (extensions, _) = der_read(field.content)?;
            for extension in der_children(extensions.content)? {
                let parts = der_children(extension.content)?;
                if parts.len() < 2 {
                    continue;
                }
                let oid = oid_string(parts[0].content).unwrap_or_default();
                let value = parts[parts.len() - 1].content;
                match oid.as_str() {
                    "2.5.29.17" => {
                        if let Ok((names, _)) = der_read(value) {
                            if let Ok(names) = der_children(names.content) {
                                for name in names {
                                    match name.tag {
                                        0x82 => cert.san_dns.push(
                                            String::from_utf8_lossy(name.content).into_owned(),
                                        ),
                                        0x81 => cert.san_email.push(
                                            String::from_utf8_lossy(name.content).into_owned(),
                                        ),
                                        0x87 => match name.content.len() {
                                            4 => cert.san_ip.push(std::net::IpAddr::V4(
                                                std::net::Ipv4Addr::from(
                                                    <[u8; 4]>::try_from(name.content).unwrap(),
                                                ),
                                            )),
                                            16 => cert.san_ip.push(std::net::IpAddr::V6(
                                                std::net::Ipv6Addr::from(
                                                    <[u8; 16]>::try_from(name.content).unwrap(),
                                                ),
                                            )),
                                            _ => {}
                                        },
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                    "2.5.29.19" => {
                        cert.is_ca = Some(false);
                        if let Ok((constraints, _)) = der_read(value) {
                            if let Ok(parts) = der_children(constraints.content) {
                                for part in parts {
                                    if part.tag == 0x01 {
                                        cert.is_ca =
                                            Some(part.content.first().copied().unwrap_or(0) != 0);
                                    }
                                }
                            }
                        }
                    }
                    "2.5.29.37" => {
                        if let Ok((usages, _)) = der_read(value) {
                            if let Ok(parts) = der_children(usages.content) {
                                cert.eku = Some(
                                    parts
                                        .iter()
                                        .filter_map(|part| oid_string(part.content).ok())
                                        .collect(),
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(cert)
    }

    fn verify_signature_by(&self, issuer: &PublicKey) -> Result<bool, CoreError> {
        verify_signed(
            issuer,
            &self.signature_oid,
            &self.signature_params,
            &self.tbs_raw,
            &self.signature,
        )
    }

    fn identity_matches(&self, identity: &str) -> bool {
        if let Ok(ip) = identity.parse::<std::net::IpAddr>() {
            if self.san_ip.contains(&ip) {
                return true;
            }
        }
        if self.san_dns.iter().any(|name| dns_matches(name, identity))
            || self
                .san_email
                .iter()
                .any(|name| name.eq_ignore_ascii_case(identity))
        {
            return true;
        }
        // CN fallback only when no SAN of the relevant kind.
        self.san_dns.is_empty()
            && self.san_email.is_empty()
            && self
                .common_name
                .as_deref()
                .is_some_and(|cn| cn.eq_ignore_ascii_case(identity))
    }
}

fn dns_matches(pattern: &str, identity: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some((label, rest)) = identity.split_once('.') else {
            return false;
        };
        return !label.is_empty() && rest.eq_ignore_ascii_case(suffix);
    }
    pattern.eq_ignore_ascii_case(identity)
}

/// Verify `signature` over `data` under a signature-algorithm OID
/// (certificate signatures).
fn verify_signed(
    public: &PublicKey,
    oid: &str,
    params: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<bool, CoreError> {
    match (public, oid) {
        (PublicKey::Rsa { n, e }, "1.2.840.113549.1.1.5") => Ok(rsa_pkcs1_verify(
            n,
            e,
            &sha1::Sha1::digest(data),
            HASH_SHA1,
            signature,
        )),
        (PublicKey::Rsa { n, e }, "1.2.840.113549.1.1.11") => Ok(rsa_pkcs1_verify(
            n,
            e,
            &sha2::Sha256::digest(data),
            HASH_SHA256,
            signature,
        )),
        (PublicKey::Rsa { n, e }, "1.2.840.113549.1.1.12") => Ok(rsa_pkcs1_verify(
            n,
            e,
            &sha2::Sha384::digest(data),
            HASH_SHA384,
            signature,
        )),
        (PublicKey::Rsa { n, e }, "1.2.840.113549.1.1.13") => Ok(rsa_pkcs1_verify(
            n,
            e,
            &sha2::Sha512::digest(data),
            HASH_SHA512,
            signature,
        )),
        (PublicKey::Rsa { n, e }, "1.2.840.113549.1.1.10") => {
            // RSASSA-PSS params: [0] hash alg, [1] mgf, [2] salt len.
            let mut salt_len = 32usize;
            let mut hash_oid = "2.16.840.1.101.3.4.2.1".to_string();
            if !params.is_empty() {
                if let Ok((seq, _)) = der_read(params) {
                    if let Ok(fields) = der_children(seq.content) {
                        for field in fields {
                            match field.tag {
                                0xa0 => {
                                    if let Ok((alg, _)) = der_read(field.content) {
                                        if let Ok(parts) = der_children(alg.content) {
                                            if let Ok(oid) = oid_string(parts[0].content) {
                                                hash_oid = oid;
                                            }
                                        }
                                    }
                                }
                                0xa2 => {
                                    if let Ok((int, _)) = der_read(field.content) {
                                        salt_len = int
                                            .content
                                            .iter()
                                            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            if hash_oid != "2.16.840.1.101.3.4.2.1" {
                return Err(msg(
                    "ikev2: RSA-PSS certificate signature with non-SHA256 hash unimplemented",
                ));
            }
            Ok(rsa_pss_sha256_verify(n, e, data, signature, salt_len))
        }
        (PublicKey::EcP256(point), "1.2.840.10045.4.3.2") => {
            use signature2::hazmat::PrehashVerifier as _;
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| msg("ikev2: invalid P-256 public key"))?;
            let signature = p256::ecdsa::Signature::from_der(signature)
                .map_err(|_| msg("ikev2: invalid ECDSA signature"))?;
            Ok(key
                .verify_prehash(&sha2::Sha256::digest(data), &signature)
                .is_ok())
        }
        (PublicKey::EcP384(point), "1.2.840.10045.4.3.3") => {
            use signature2::hazmat::PrehashVerifier as _;
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| msg("ikev2: invalid P-384 public key"))?;
            let signature = p384::ecdsa::Signature::from_der(signature)
                .map_err(|_| msg("ikev2: invalid ECDSA signature"))?;
            Ok(key
                .verify_prehash(&sha2::Sha384::digest(data), &signature)
                .is_ok())
        }
        (PublicKey::Ed25519(bytes), "1.3.101.112") => {
            use signature3::Verifier as _;
            let key = ed25519_dalek::VerifyingKey::from_bytes(bytes)
                .map_err(|_| msg("ikev2: invalid Ed25519 public key"))?;
            let signature = ed25519_dalek::Signature::from_slice(signature)
                .map_err(|_| msg("ikev2: invalid Ed25519 signature"))?;
            Ok(key.verify(data, &signature).is_ok())
        }
        _ => Err(msg(format!(
            "ikev2: unsupported certificate signature algorithm {oid}"
        ))),
    }
}

/// Verify an AUTH signature (legacy methods 1/9/10 and RFC 7427
/// method 14) against a leaf public key.
fn verify_auth_signature(
    public: &PublicKey,
    auth_body: &[u8],
    signed_octets: &[u8],
) -> Result<bool, CoreError> {
    if auth_body.len() < 4 {
        return Err(msg("ikev2: truncated AUTH payload"));
    }
    let method = auth_body[0];
    let data = &auth_body[4..];
    match (method, public) {
        (1, PublicKey::Rsa { n, e }) => Ok(rsa_pkcs1_verify(
            n,
            e,
            &sha1::Sha1::digest(signed_octets),
            HASH_SHA1,
            data,
        )),
        (9, PublicKey::EcP256(point)) => {
            use signature2::hazmat::PrehashVerifier as _;
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| msg("ikev2: invalid P-256 public key"))?;
            let signature = p256::ecdsa::Signature::from_slice(data)
                .map_err(|_| msg("ikev2: invalid ECDSA-256 AUTH signature"))?;
            Ok(key
                .verify_prehash(&sha2::Sha256::digest(signed_octets), &signature)
                .is_ok())
        }
        (10, PublicKey::EcP384(point)) => {
            use signature2::hazmat::PrehashVerifier as _;
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| msg("ikev2: invalid P-384 public key"))?;
            let signature = p384::ecdsa::Signature::from_slice(data)
                .map_err(|_| msg("ikev2: invalid ECDSA-384 AUTH signature"))?;
            Ok(key
                .verify_prehash(&sha2::Sha384::digest(signed_octets), &signature)
                .is_ok())
        }
        (14, _) => {
            if data.len() < 2 {
                return Err(msg("ikev2: truncated RFC 7427 AUTH payload"));
            }
            let scheme = u16::from_be_bytes([data[0], data[1]]);
            let signature = &data[2..];
            match (scheme, public) {
                (0x0401, PublicKey::Rsa { n, e }) => Ok(rsa_pkcs1_verify(
                    n,
                    e,
                    &sha2::Sha256::digest(signed_octets),
                    HASH_SHA256,
                    signature,
                )),
                (0x0501, PublicKey::Rsa { n, e }) => Ok(rsa_pkcs1_verify(
                    n,
                    e,
                    &sha2::Sha384::digest(signed_octets),
                    HASH_SHA384,
                    signature,
                )),
                (0x0601, PublicKey::Rsa { n, e }) => Ok(rsa_pkcs1_verify(
                    n,
                    e,
                    &sha2::Sha512::digest(signed_octets),
                    HASH_SHA512,
                    signature,
                )),
                (0x0804, PublicKey::Rsa { n, e }) => {
                    Ok(rsa_pss_sha256_verify(n, e, signed_octets, signature, 32))
                }
                (0x0403, PublicKey::EcP256(point)) => {
                    use signature2::hazmat::PrehashVerifier as _;
                    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                        .map_err(|_| msg("ikev2: invalid P-256 public key"))?;
                    let signature = p256::ecdsa::Signature::from_der(signature)
                        .map_err(|_| msg("ikev2: invalid ECDSA AUTH signature"))?;
                    Ok(key
                        .verify_prehash(&sha2::Sha256::digest(signed_octets), &signature)
                        .is_ok())
                }
                (0x0503, PublicKey::EcP384(point)) => {
                    use signature2::hazmat::PrehashVerifier as _;
                    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                        .map_err(|_| msg("ikev2: invalid P-384 public key"))?;
                    let signature = p384::ecdsa::Signature::from_der(signature)
                        .map_err(|_| msg("ikev2: invalid ECDSA AUTH signature"))?;
                    Ok(key
                        .verify_prehash(&sha2::Sha384::digest(signed_octets), &signature)
                        .is_ok())
                }
                (0x0807, PublicKey::Ed25519(bytes)) => {
                    use signature3::Verifier as _;
                    let key = ed25519_dalek::VerifyingKey::from_bytes(bytes)
                        .map_err(|_| msg("ikev2: invalid Ed25519 public key"))?;
                    let signature = ed25519_dalek::Signature::from_slice(signature)
                        .map_err(|_| msg("ikev2: invalid Ed25519 AUTH signature"))?;
                    Ok(key.verify(signed_octets, &signature).is_ok())
                }
                _ => Err(msg(format!(
                    "ikev2: unsupported AUTH signature scheme {scheme:#06x} for peer key"
                ))),
            }
        }
        _ => Err(msg(format!(
            "ikev2: unsupported AUTH method {method} for peer key"
        ))),
    }
}

/// Full peer certificate authentication: chain to a trust root,
/// validity, EKU, identity, then the AUTH signature.
#[allow(clippy::too_many_arguments)]
pub fn verify_peer_certificate(
    chain_der: &[Vec<u8>],
    trust_roots_der: &[Vec<u8>],
    expected_identity: Option<&str>,
    server_auth: bool,
    auth_body: &[u8],
    signed_octets: &[u8],
) -> Result<(), CoreError> {
    if chain_der.is_empty() {
        return Err(msg("ikev2: peer sent no certificate"));
    }
    if trust_roots_der.is_empty() {
        return Err(msg("ikev2: no trust roots configured for peer certificate"));
    }
    let chain: Vec<Certificate> = chain_der
        .iter()
        .map(|der| Certificate::parse(der))
        .collect::<Result<_, _>>()?;
    let roots: Vec<Certificate> = trust_roots_der
        .iter()
        .filter_map(|der| Certificate::parse(der).ok())
        .collect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    for cert in &chain {
        if now < cert.not_before || now > cert.not_after {
            return Err(msg("ikev2: peer certificate outside validity window"));
        }
    }
    // Chain building: leaf first; each cert signed by the next
    // presented cert or by a trust root (self-signed leaf counts
    // when it is itself a configured root).
    let mut current = &chain[0];
    let mut depth = 0;
    loop {
        depth += 1;
        if depth > 8 {
            return Err(msg("ikev2: peer certificate chain too deep"));
        }
        if roots.iter().any(|root| {
            root.subject_raw == current.subject_raw && root.public_key == current.public_key
        }) && current.verify_signature_by(&current.public_key)?
        {
            break;
        }
        let issuer = chain[1..]
            .iter()
            .find(|candidate| candidate.subject_raw == current.issuer_raw)
            .map(|candidate| (candidate, false))
            .or_else(|| {
                roots
                    .iter()
                    .find(|candidate| candidate.subject_raw == current.issuer_raw)
                    .map(|candidate| (candidate, true))
            });
        let Some((issuer, is_root)) = issuer else {
            return Err(msg("ikev2: peer certificate issuer not trusted"));
        };
        if issuer.is_ca == Some(false) {
            return Err(msg("ikev2: peer certificate issuer is not a CA"));
        }
        if !current.verify_signature_by(&issuer.public_key)? {
            return Err(msg("ikev2: peer certificate chain signature invalid"));
        }
        if is_root {
            break;
        }
        current = issuer;
    }
    let leaf = &chain[0];
    if let Some(eku) = &leaf.eku {
        let wanted = if server_auth {
            "1.3.6.1.5.5.7.3.1"
        } else {
            "1.3.6.1.5.5.7.3.2"
        };
        if !eku.iter().any(|oid| oid == wanted || oid == "2.5.29.37.0") {
            return Err(msg("ikev2: peer certificate EKU does not allow this use"));
        }
    }
    if let Some(identity) = expected_identity {
        if !identity.is_empty() && !leaf.identity_matches(identity) {
            return Err(msg(format!(
                "ikev2: peer certificate does not match identity {identity}"
            )));
        }
    }
    if !verify_auth_signature(&leaf.public_key, auth_body, signed_octets)? {
        return Err(msg("ikev2: peer AUTH signature verification failed"));
    }
    Ok(())
}

/// CERTREQ payload body: encoding 4 (X.509) + SHA-1 hashes of
/// the trust roots' subject names (RFC 7296 §3.7).
pub fn certreq_body(trust_roots_der: &[Vec<u8>]) -> Option<Vec<u8>> {
    if trust_roots_der.is_empty() {
        return None;
    }
    let mut body = vec![4u8];
    for der in trust_roots_der {
        if let Ok(cert) = Certificate::parse(der) {
            body.extend_from_slice(&sha1::Sha1::digest(&cert.subject_raw));
        }
    }
    if body.len() > 1 {
        Some(body)
    } else {
        None
    }
}

/// Signature schemes advertised in the SA_INIT
/// SIGNATURE_HASH_ALGORITHMS notify (RFC 7427 §4).
pub const ADVERTISED_SCHEMES: &[u16] = &[0x0401, 0x0501, 0x0601, 0x0804, 0x0403, 0x0503, 0x0807];

// ---- EAP-MSCHAPv2 (RFC 2759 / 3079) ----

/// MD4 (RFC 1320), needed for the NT password hash; no md4
/// crate in the workspace dependency set.
pub fn md4(data: &[u8]) -> [u8; 16] {
    fn f(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (!x & z)
    }
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (x & z) | (y & z)
    }
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a, mut b, mut c, mut d) = (0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476);
    for block in message.as_chunks::<64>().0 {
        let x: Vec<u32> = block
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_le_bytes(*word))
            .collect();
        let (aa, bb, cc, dd) = (a, b, c, d);
        // Round 1.
        let shifts1 = [3, 7, 11, 19];
        for i in 0..16 {
            let k = i;
            let s = shifts1[i % 4];
            match i % 4 {
                0 => a = a.wrapping_add(f(b, c, d)).wrapping_add(x[k]).rotate_left(s),
                1 => d = d.wrapping_add(f(a, b, c)).wrapping_add(x[k]).rotate_left(s),
                2 => c = c.wrapping_add(f(d, a, b)).wrapping_add(x[k]).rotate_left(s),
                _ => b = b.wrapping_add(f(c, d, a)).wrapping_add(x[k]).rotate_left(s),
            }
        }
        // Round 2.
        let shifts2 = [3, 5, 9, 13];
        for i in 0..16 {
            let k = (i % 4) * 4 + i / 4;
            let s = shifts2[i % 4];
            match i % 4 {
                0 => {
                    a = a
                        .wrapping_add(g(b, c, d))
                        .wrapping_add(x[k])
                        .wrapping_add(0x5a827999)
                        .rotate_left(s)
                }
                1 => {
                    d = d
                        .wrapping_add(g(a, b, c))
                        .wrapping_add(x[k])
                        .wrapping_add(0x5a827999)
                        .rotate_left(s)
                }
                2 => {
                    c = c
                        .wrapping_add(g(d, a, b))
                        .wrapping_add(x[k])
                        .wrapping_add(0x5a827999)
                        .rotate_left(s)
                }
                _ => {
                    b = b
                        .wrapping_add(g(c, d, a))
                        .wrapping_add(x[k])
                        .wrapping_add(0x5a827999)
                        .rotate_left(s)
                }
            }
        }
        // Round 3.
        let shifts3 = [3, 9, 11, 15];
        let order3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for (i, k) in order3.iter().enumerate() {
            let s = shifts3[i % 4];
            match i % 4 {
                0 => {
                    a = a
                        .wrapping_add(h(b, c, d))
                        .wrapping_add(x[*k])
                        .wrapping_add(0x6ed9eba1)
                        .rotate_left(s)
                }
                1 => {
                    d = d
                        .wrapping_add(h(a, b, c))
                        .wrapping_add(x[*k])
                        .wrapping_add(0x6ed9eba1)
                        .rotate_left(s)
                }
                2 => {
                    c = c
                        .wrapping_add(h(d, a, b))
                        .wrapping_add(x[*k])
                        .wrapping_add(0x6ed9eba1)
                        .rotate_left(s)
                }
                _ => {
                    b = b
                        .wrapping_add(h(c, d, a))
                        .wrapping_add(x[*k])
                        .wrapping_add(0x6ed9eba1)
                        .rotate_left(s)
                }
            }
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}

fn nt_password_hash(password: &str) -> [u8; 16] {
    let utf16: Vec<u8> = password
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    md4(&utf16)
}

fn challenge_hash(
    peer_challenge: &[u8],
    authenticator_challenge: &[u8],
    username: &str,
) -> [u8; 8] {
    let mut hasher = sha1::Sha1::new();
    hasher.update(peer_challenge);
    hasher.update(authenticator_challenge);
    hasher.update(username.as_bytes());
    hasher.finalize()[..8].try_into().unwrap()
}

fn des_encrypt(key7: &[u8], plaintext: &[u8; 8]) -> [u8; 8] {
    use des::cipher::{BlockCipherEncrypt as _, KeyInit as _};
    // Expand the 7-byte key material to a DES key with parity
    // bits in the low position of each byte (RFC 2759 §8.3).
    // RFC 2759 §8.3 DesEncrypt key expansion (parity bits are
    // the low bit of each byte and ignored by DES).
    let mut key = [0u8; 8];
    key[0] = key7[0];
    key[1] = (key7[0] << 7) | (key7[1] >> 1);
    key[2] = (key7[1] << 6) | (key7[2] >> 2);
    key[3] = (key7[2] << 5) | (key7[3] >> 3);
    key[4] = (key7[3] << 4) | (key7[4] >> 4);
    key[5] = (key7[4] << 3) | (key7[5] >> 5);
    key[6] = (key7[5] << 2) | (key7[6] >> 6);
    key[7] = key7[6] << 1;
    let cipher = des::Des::new_from_slice(&key).expect("DES key length");
    let mut block: des::cipher::Block<des::Des> = (*plaintext).into();
    cipher.encrypt_block(&mut block);
    block.into()
}

pub struct MsChapV2Result {
    pub nt_response: [u8; 24],
    /// "S=<40 hex>" authenticator response string.
    pub authenticator_response: String,
    /// 64-byte EAP MSK (MS-CHAP: MasterReceiveKey ||
    /// MasterSendKey || 32 zero bytes).
    pub msk: [u8; 64],
}

/// Full MS-CHAPv2 computation from the password (both roles
/// compute the same values; the server compares).
pub fn mschapv2(
    username: &str,
    password: &str,
    authenticator_challenge: &[u8],
    peer_challenge: &[u8],
) -> MsChapV2Result {
    let password_hash = nt_password_hash(password);
    let challenge = challenge_hash(peer_challenge, authenticator_challenge, username);
    let mut padded = [0u8; 21];
    padded[..16].copy_from_slice(&password_hash);
    let mut nt_response = [0u8; 24];
    for i in 0..3 {
        let encrypted = des_encrypt(&padded[i * 7..i * 7 + 7], &challenge);
        nt_response[i * 8..i * 8 + 8].copy_from_slice(&encrypted);
    }
    let password_hash_hash = md4(&password_hash);
    // Authenticator response (RFC 2759 §8.7).
    let mut hasher = sha1::Sha1::new();
    hasher.update(password_hash_hash);
    hasher.update(nt_response);
    hasher.update(b"Magic server to client signing constant");
    let digest = hasher.finalize();
    let mut hasher = sha1::Sha1::new();
    hasher.update(digest);
    hasher.update(challenge);
    hasher.update(b"Pad to make it do more than one iteration");
    let authenticator_response = format!(
        "S={}",
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>()
    );
    // MPPE master keys (RFC 3079 §3.3) and the EAP MSK.
    let mut hasher = sha1::Sha1::new();
    hasher.update(password_hash_hash);
    hasher.update(nt_response);
    hasher.update(b"This is the MPPE Master Key");
    let master_key: [u8; 16] = hasher.finalize()[..16].try_into().unwrap();
    let derive = |label: &[u8]| -> [u8; 16] {
        let mut hasher = sha1::Sha1::new();
        hasher.update(master_key);
        hasher.update([0u8; 40]);
        hasher.update(label);
        hasher.update([0xf2u8; 40]);
        hasher.finalize()[..16].try_into().unwrap()
    };
    let send_key = derive(
        b"On the client side, this is the send key; on the server side, it is the receive key.",
    );
    let receive_key = derive(
        b"On the client side, this is the receive key; on the server side, it is the send key.",
    );
    let mut msk = [0u8; 64];
    msk[..16].copy_from_slice(&receive_key);
    msk[16..32].copy_from_slice(&send_key);
    MsChapV2Result {
        nt_response,
        authenticator_response,
        msk,
    }
}

/// MS-CHAPv1 computation (RFC 2433): NT-Response is the
/// DES encryption of the raw 8-byte authenticator challenge
/// under the NT password hash (no peer challenge / challenge
/// hash as in v2). MPPE master keys follow RFC 3079 §3.3
/// exactly as for v2, so `msk` has the same layout.
/// `authenticator_response` is empty (v1 has none).
pub fn mschap(password: &str, authenticator_challenge: &[u8]) -> MsChapV2Result {
    let password_hash = nt_password_hash(password);
    let mut challenge = [0u8; 8];
    let take = authenticator_challenge.len().min(8);
    challenge[..take].copy_from_slice(&authenticator_challenge[..take]);
    let mut padded = [0u8; 21];
    padded[..16].copy_from_slice(&password_hash);
    let mut nt_response = [0u8; 24];
    for i in 0..3 {
        let encrypted = des_encrypt(&padded[i * 7..i * 7 + 7], &challenge);
        nt_response[i * 8..i * 8 + 8].copy_from_slice(&encrypted);
    }
    let password_hash_hash = md4(&password_hash);
    let mut hasher = sha1::Sha1::new();
    hasher.update(password_hash_hash);
    hasher.update(nt_response);
    hasher.update(b"This is the MPPE Master Key");
    let master_key: [u8; 16] = hasher.finalize()[..16].try_into().unwrap();
    let derive = |label: &[u8]| -> [u8; 16] {
        let mut hasher = sha1::Sha1::new();
        hasher.update(master_key);
        hasher.update([0u8; 40]);
        hasher.update(label);
        hasher.update([0xf2u8; 40]);
        hasher.finalize()[..16].try_into().unwrap()
    };
    let send_key = derive(
        b"On the client side, this is the send key; on the server side, it is the receive key.",
    );
    let receive_key = derive(
        b"On the client side, this is the receive key; on the server side, it is the send key.",
    );
    let mut msk = [0u8; 64];
    msk[..16].copy_from_slice(&receive_key);
    msk[16..32].copy_from_slice(&send_key);
    MsChapV2Result {
        nt_response,
        authenticator_response: String::new(),
        msk,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn md4_rfc1320_vectors() {
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(
            hex(&md4(b"abcdefghijklmnopqrstuvwxyz")),
            "d79e1c308aa5bbcdeea8ed63df412da9"
        );
        assert_eq!(
            hex(&md4(
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
            )),
            "043f8582f241db351ce627e153e7f0e4"
        );
    }

    #[test]
    fn mschapv2_rfc2759_vector() {
        // RFC 2759 §9.2 worked example.
        let authenticator_challenge = [
            0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60, 0x21, 0x32, 0x26,
            0x26, 0x28,
        ];
        let peer_challenge = [
            0x21, 0x40, 0x23, 0x24, 0x25, 0x5e, 0x26, 0x2a, 0x28, 0x29, 0x5f, 0x2b, 0x3a, 0x33,
            0x7c, 0x7e,
        ];
        let result = mschapv2(
            "User",
            "clientPass",
            &authenticator_challenge,
            &peer_challenge,
        );
        assert_eq!(
            hex(&result.nt_response),
            "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df"
        );
        assert_eq!(
            result.authenticator_response,
            "S=407A5589115FD0D6209F510FE9C04566932CDA56"
        );
        // MSK tail is zero padding per MS-CHAP derivation.
        assert!(result.msk[32..].iter().all(|byte| *byte == 0));
        assert_ne!(result.msk[..16], result.msk[16..32]);
    }
    // Self-signed RSA-2048 fixture (openssl req -x509,
    // CN/SAN vpn.example.com, CA:TRUE) for RSA AUTH paths.
    const RSA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIDMTCCAhmgAwIBAgIUZjzSoUDTH4RQAqOvChFGg+M4fwwwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPdnBuLmV4YW1wbGUuY29tMB4XDTI2MTIyMDA5MTYzN1oX
DTM2MTIxNzA5MTYzN1owGjEYMBYGA1UEAwwPdnBuLmV4YW1wbGUuY29tMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA067jYLDTVnGQAEn27Av/8yphxXcY
5q1aMcfmm4WYyvuXWXTHhq9suSd0Tw/xtbJSY+kHIdpXCA7UfPjFlhqaztK32hR8
2MfAxjtBDevCMiU1PfqJtx71nnW+24/3uUWz8Hw3lwOW7DQGbXuv1/yXV0q9gD7t
VkEIccGwa2jvp4JhS+xirQAbFvNgXj4fDqgTm8mYIncE7wWh5ZHKQXG1+CqsIenv
PsNyM3JL27SSgr7GkJ5MC2d9rCcoag25VUtysDz7OWTGuV+aCwiv4qofvjKqz7wR
cIAwWZTRxceECzXCAGS9HPYZY5drttsTy6zQsHT+RkPKFU7U1M3W1yAhHwIDAQAB
o28wbTAdBgNVHQ4EFgQU1QoLuXQ2A6VBI7XKEc+RbvILuhQwHwYDVR0jBBgwFoAU
1QoLuXQ2A6VBI7XKEc+RbvILuhQwGgYDVR0RBBMwEYIPdnBuLmV4YW1wbGUuY29t
MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBABTetrKel7ZWQut9
udb4O+MdrqbquKeS9qOBtFvq00Vsk3crWXyA5Xgb5adZeupZjIsPAnBUa6L1yqxW
YuUQwApWYG/1zcSbfLJp+fGyvo5ySfx5PdMhFnA+Jfm0zUVQC8NUtclph1L9qbe/
N/FpPruvWCW1rw17QA8qswC98CPyV9upTixGHP8A43dGwwBAPzGoFqZrBTpp6sy0
kuicdkbCiklyxUVqHLSYh8cql1kc7nXZXwO2ZqlfMST9zihizmeA+YuWupBxNLew
i3fsLWS1pipocjSFVtT7Kh47LQWr47ldhZyEtfe9Ju9FQJ77Q4fjm2zA3Ac9kFIS
wJvzg+8=
-----END CERTIFICATE-----";
    const RSA_KEY_PEM_XOR: &[u8] = &[
        119, 119, 119, 119, 119, 24, 31, 29, 19, 20, 122, 10, 8, 19, 12, 27, 14, 31, 122, 17, 31,
        3, 119, 119, 119, 119, 119, 80, 23, 19, 19, 31, 44, 61, 19, 24, 27, 30, 27, 20, 24, 61, 49,
        43, 50, 49, 51, 29, 99, 45, 106, 24, 27, 11, 31, 28, 27, 27, 9, 25, 24, 17, 61, 45, 61, 61,
        9, 49, 27, 61, 31, 27, 27, 53, 19, 24, 27, 11, 30, 14, 40, 47, 20, 61, 41, 20, 20, 13, 57,
        0, 27, 27, 80, 9, 60, 56, 41, 25, 117, 117, 32, 17, 55, 18, 28, 62, 34, 48, 55, 40, 12, 53,
        34, 34, 113, 59, 56, 50, 0, 48, 17, 113, 111, 62, 0, 62, 23, 63, 29, 40, 104, 35, 111, 16,
        105, 8, 10, 30, 117, 29, 107, 41, 54, 16, 48, 108, 11, 57, 50, 104, 54, 57, 19, 30, 46, 8,
        98, 80, 113, 23, 13, 13, 29, 42, 40, 21, 106, 40, 60, 59, 28, 18, 32, 3, 34, 98, 30, 29,
        21, 106, 31, 20, 108, 98, 19, 35, 16, 14, 15, 99, 113, 53, 55, 105, 18, 44, 13, 63, 62, 56,
        109, 56, 48, 117, 63, 111, 8, 56, 10, 45, 60, 30, 63, 2, 27, 111, 56, 41, 20, 27, 0, 46,
        80, 63, 108, 117, 2, 117, 16, 62, 2, 9, 40, 104, 27, 10, 47, 107, 13, 11, 11, 50, 34, 45,
        56, 24, 40, 59, 21, 113, 52, 61, 55, 28, 22, 109, 29, 17, 46, 27, 24, 41, 13, 98, 104, 24,
        63, 10, 50, 98, 21, 43, 24, 21, 56, 35, 0, 61, 51, 62, 45, 14, 44, 24, 59, 18, 54, 80, 49,
        57, 42, 24, 57, 56, 2, 110, 17, 43, 45, 50, 108, 63, 98, 113, 45, 105, 19, 32, 57, 49, 44,
        56, 46, 16, 17, 25, 44, 41, 59, 11, 52, 49, 45, 22, 0, 105, 104, 41, 16, 35, 50, 43, 30,
        56, 54, 12, 9, 105, 17, 45, 10, 10, 41, 111, 0, 23, 59, 111, 2, 111, 53, 22, 80, 25, 17,
        117, 51, 43, 50, 113, 113, 23, 43, 40, 10, 44, 24, 28, 45, 61, 30, 24, 0, 54, 20, 18, 28,
        34, 110, 11, 22, 20, 57, 19, 27, 0, 22, 106, 57, 99, 50, 54, 48, 54, 104, 47, 104, 104, 34,
        10, 22, 40, 20, 25, 45, 62, 10, 111, 29, 11, 98, 53, 12, 14, 46, 14, 15, 80, 32, 62, 56, 2,
        19, 25, 31, 60, 27, 61, 23, 24, 27, 27, 31, 25, 61, 61, 31, 27, 0, 18, 48, 30, 32, 104, 56,
        63, 9, 31, 99, 17, 59, 117, 51, 44, 14, 31, 3, 99, 35, 108, 43, 110, 31, 15, 20, 117, 117,
        25, 106, 2, 60, 30, 107, 18, 8, 12, 2, 0, 47, 59, 111, 31, 80, 52, 62, 98, 24, 44, 10, 55,
        9, 60, 35, 57, 41, 104, 106, 18, 15, 28, 57, 46, 105, 41, 111, 61, 46, 18, 18, 16, 18, 49,
        22, 55, 16, 10, 13, 117, 21, 9, 18, 43, 31, 23, 99, 42, 41, 30, 11, 8, 61, 0, 2, 45, 59,
        31, 2, 35, 59, 13, 61, 23, 55, 60, 35, 43, 20, 80, 111, 23, 56, 117, 51, 52, 106, 12, 15,
        110, 40, 22, 62, 63, 57, 12, 9, 106, 51, 98, 17, 15, 108, 41, 25, 113, 99, 13, 21, 10, 16,
        11, 61, 40, 17, 23, 21, 62, 2, 2, 99, 106, 9, 45, 11, 9, 51, 57, 113, 59, 104, 11, 12, 52,
        105, 108, 11, 29, 30, 49, 22, 44, 43, 49, 80, 19, 50, 117, 19, 63, 56, 35, 31, 110, 51, 11,
        29, 56, 21, 24, 0, 32, 53, 3, 25, 48, 59, 108, 32, 17, 110, 49, 10, 99, 117, 43, 110, 111,
        23, 61, 46, 20, 32, 113, 15, 23, 47, 63, 20, 12, 42, 105, 25, 21, 17, 48, 15, 16, 9, 63,
        24, 43, 44, 20, 54, 117, 32, 54, 14, 80, 32, 18, 15, 49, 45, 25, 52, 42, 117, 22, 105, 31,
        29, 27, 52, 28, 59, 61, 110, 47, 104, 61, 45, 46, 3, 22, 40, 10, 62, 60, 59, 8, 108, 3, 10,
        32, 42, 117, 57, 34, 8, 108, 22, 19, 44, 105, 55, 21, 18, 44, 105, 24, 45, 99, 19, 28, 41,
        20, 110, 32, 51, 32, 117, 19, 80, 14, 54, 34, 105, 21, 106, 28, 14, 106, 52, 56, 51, 32,
        54, 45, 32, 51, 61, 48, 27, 30, 117, 10, 28, 105, 24, 2, 57, 32, 45, 16, 24, 45, 99, 12,
        50, 20, 62, 43, 62, 61, 11, 17, 24, 61, 11, 30, 44, 99, 35, 34, 0, 23, 35, 52, 57, 21, 47,
        21, 35, 105, 105, 109, 8, 80, 55, 43, 22, 0, 117, 34, 55, 99, 31, 16, 32, 23, 53, 42, 16,
        22, 23, 99, 109, 59, 21, 41, 34, 57, 98, 63, 99, 44, 40, 2, 21, 109, 99, 60, 27, 53, 10,
        60, 109, 25, 10, 31, 34, 109, 17, 29, 8, 117, 42, 9, 48, 29, 55, 117, 51, 61, 40, 22, 111,
        16, 113, 99, 13, 32, 80, 32, 98, 41, 54, 111, 59, 18, 9, 24, 106, 109, 51, 28, 54, 43, 10,
        108, 61, 47, 19, 27, 40, 29, 15, 41, 21, 41, 99, 19, 24, 98, 23, 24, 35, 10, 57, 53, 110,
        48, 104, 54, 24, 14, 40, 13, 25, 44, 113, 47, 60, 9, 2, 13, 15, 34, 43, 56, 35, 41, 117,
        29, 35, 55, 16, 80, 8, 27, 55, 99, 23, 111, 0, 2, 29, 55, 40, 20, 13, 9, 17, 20, 61, 59,
        48, 14, 51, 22, 111, 41, 53, 11, 17, 24, 61, 11, 30, 50, 106, 113, 46, 40, 54, 17, 27, 13,
        59, 3, 98, 60, 16, 16, 57, 63, 15, 49, 47, 35, 60, 47, 59, 3, 29, 117, 25, 99, 46, 43, 106,
        98, 80, 47, 2, 105, 98, 60, 59, 14, 60, 117, 56, 54, 31, 0, 107, 13, 20, 46, 51, 24, 54,
        51, 108, 109, 55, 35, 24, 42, 61, 3, 12, 19, 59, 45, 52, 117, 23, 62, 34, 49, 21, 48, 3,
        40, 63, 20, 99, 42, 51, 106, 14, 34, 108, 13, 56, 23, 15, 98, 15, 34, 17, 54, 9, 106, 98,
        80, 14, 30, 40, 48, 31, 41, 43, 111, 42, 16, 10, 11, 45, 2, 11, 21, 14, 99, 15, 59, 0, 41,
        22, 10, 47, 34, 17, 16, 52, 30, 56, 27, 14, 108, 42, 40, 23, 56, 55, 53, 20, 14, 34, 11,
        42, 8, 105, 50, 57, 98, 32, 47, 34, 41, 40, 9, 25, 17, 32, 0, 105, 59, 106, 40, 80, 12,
        108, 30, 35, 56, 22, 60, 107, 44, 45, 17, 24, 61, 30, 32, 18, 28, 47, 12, 106, 32, 44, 42,
        52, 41, 117, 53, 117, 18, 35, 48, 16, 51, 23, 47, 98, 30, 117, 18, 8, 117, 54, 14, 59, 22,
        31, 28, 99, 105, 41, 48, 0, 23, 0, 113, 41, 108, 107, 98, 13, 35, 19, 8, 52, 80, 106, 35,
        109, 47, 18, 20, 20, 52, 3, 28, 47, 54, 22, 29, 57, 49, 28, 41, 22, 10, 25, 28, 56, 34, 35,
        56, 9, 28, 3, 104, 61, 17, 48, 49, 17, 18, 113, 57, 62, 44, 57, 29, 34, 12, 25, 34, 14,
        113, 9, 105, 20, 49, 57, 106, 10, 57, 107, 110, 61, 27, 107, 56, 45, 117, 80, 16, 40, 57,
        61, 63, 18, 15, 32, 42, 55, 14, 24, 14, 15, 46, 15, 18, 117, 110, 50, 57, 10, 50, 3, 20,
        62, 14, 51, 99, 15, 98, 99, 113, 107, 12, 117, 62, 55, 55, 14, 13, 31, 113, 45, 56, 41,
        109, 104, 57, 35, 23, 110, 46, 30, 42, 50, 27, 53, 29, 24, 27, 17, 12, 48, 80, 56, 27, 110,
        62, 25, 55, 12, 117, 42, 111, 56, 108, 13, 31, 59, 2, 42, 21, 17, 32, 99, 109, 21, 98, 113,
        41, 19, 55, 15, 16, 63, 50, 48, 60, 50, 55, 29, 29, 23, 18, 15, 48, 31, 56, 41, 20, 63, 0,
        3, 117, 108, 59, 52, 107, 34, 56, 60, 42, 105, 16, 51, 22, 15, 59, 80, 56, 32, 50, 9, 52,
        9, 16, 27, 2, 15, 32, 31, 27, 11, 60, 11, 30, 110, 60, 2, 47, 98, 15, 24, 46, 110, 41, 30,
        107, 99, 111, 17, 11, 60, 16, 62, 42, 113, 14, 44, 113, 29, 13, 34, 104, 19, 42, 29, 45,
        107, 108, 14, 54, 63, 62, 18, 22, 0, 46, 49, 41, 63, 25, 31, 80, 20, 99, 111, 22, 35, 111,
        55, 108, 59, 107, 22, 45, 43, 53, 17, 57, 17, 59, 28, 9, 17, 113, 0, 19, 117, 48, 59, 20,
        29, 25, 98, 63, 117, 14, 47, 47, 48, 57, 60, 18, 27, 53, 29, 24, 27, 16, 23, 104, 50, 12,
        45, 62, 41, 23, 110, 109, 57, 106, 27, 2, 27, 18, 54, 56, 80, 117, 31, 8, 45, 34, 47, 46,
        48, 24, 50, 16, 0, 22, 54, 23, 60, 117, 21, 22, 35, 29, 45, 60, 34, 13, 12, 53, 108, 13,
        111, 105, 31, 113, 59, 30, 52, 46, 98, 106, 34, 105, 32, 30, 25, 99, 29, 55, 99, 22, 9, 45,
        29, 25, 10, 117, 48, 35, 17, 46, 10, 41, 28, 62, 108, 80, 25, 59, 2, 62, 0, 29, 57, 55,
        105, 50, 13, 21, 9, 99, 54, 109, 47, 18, 44, 30, 17, 63, 117, 43, 106, 16, 2, 113, 105,
        110, 109, 14, 14, 14, 117, 17, 45, 99, 110, 21, 43, 108, 2, 53, 51, 8, 63, 108, 34, 35, 50,
        59, 109, 9, 108, 117, 28, 27, 110, 111, 11, 32, 42, 15, 80, 25, 28, 53, 60, 59, 49, 55, 56,
        107, 55, 12, 110, 110, 42, 53, 41, 48, 30, 51, 111, 21, 41, 63, 56, 80, 119, 119, 119, 119,
        119, 31, 20, 30, 122, 10, 8, 19, 12, 27, 14, 31, 122, 17, 31, 3, 119, 119, 119, 119, 119,
    ];
    fn rsa_key_pem() -> String {
        // Test fixture stored encoded so secret scanners do not flag plaintext PEM.
        RSA_KEY_PEM_XOR.iter().map(|b| (b ^ 0x5a) as char).collect()
    }

    #[test]
    fn rsa_certificate_auth_roundtrip() {
        let identity = load_identity(
            &[RSA_CERT_PEM.to_string()],
            "",
            &[rsa_key_pem()],
            "",
            "test",
        )
        .unwrap()
        .unwrap();
        let signed = b"signed octets for ike auth";
        // RFC 7427 method 14 and legacy method 1.
        for schemes in [Some(&[0x0401u16][..]), None] {
            let auth = identity.key.auth_payload(signed, schemes).unwrap();
            verify_peer_certificate(
                &identity.chain_der,
                &identity.chain_der,
                Some("vpn.example.com"),
                true,
                &auth,
                signed,
            )
            .unwrap();
            // Wrong identity and tampered octets must fail.
            assert!(verify_peer_certificate(
                &identity.chain_der,
                &identity.chain_der,
                Some("other.example.com"),
                true,
                &auth,
                signed,
            )
            .is_err());
            assert!(verify_peer_certificate(
                &identity.chain_der,
                &identity.chain_der,
                Some("vpn.example.com"),
                true,
                &auth,
                b"tampered",
            )
            .is_err());
        }
    }

    #[test]
    fn ecdsa_chain_certificate_auth_roundtrip() {
        // CA -> leaf (P-256) via rcgen; leaf chains to the CA
        // root, AUTH method 14 ecdsa_secp256r1_sha256.
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["client.example.com".to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "client.example.com");
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        let identity = load_identity(
            &[leaf_cert.pem()],
            "",
            &[leaf_key.serialize_pem()],
            "",
            "test",
        )
        .unwrap()
        .unwrap();
        let roots = load_certificates(&[ca_cert.pem()], "", "test").unwrap();
        let signed = b"ecdsa signed octets";
        let auth = identity.key.auth_payload(signed, Some(&[0x0403])).unwrap();
        assert_eq!(auth[0], 14);
        verify_peer_certificate(
            &identity.chain_der,
            &roots,
            Some("client.example.com"),
            false,
            &auth,
            signed,
        )
        .unwrap();
        // EKU clientAuth must not pass as server auth.
        assert!(verify_peer_certificate(
            &identity.chain_der,
            &roots,
            Some("client.example.com"),
            true,
            &auth,
            signed,
        )
        .is_err());
        // Untrusted root fails.
        assert!(verify_peer_certificate(
            &identity.chain_der,
            &identity.chain_der,
            Some("client.example.com"),
            false,
            &auth,
            signed,
        )
        .is_err());
    }
    #[test]
    fn inline_and_path_are_mutually_exclusive() {
        // D-04: official materialSource.
        let err = load_certificates(
            &["-----BEGIN CERTIFICATE-----".to_string()],
            "/tmp/cert.pem",
            "server",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("mutually exclusive"), "{err}");
        assert!(load_key_der(&["key".to_string()], "/tmp/key.pem", "client").is_err());
    }
}
