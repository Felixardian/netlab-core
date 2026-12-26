//! Split from `cert_provider.rs` (layout batch 4, pure move).

use super::*;

// ----------------------------------------------------------------
// Signing keys (account + certificate), aws-lc-rs backend
// ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum KeyKind {
    Ed25519,
    P256,
    P384,
    Rsa2048,
    Rsa4096,
}

impl KeyKind {
    /// option/acme.go key_type; "" is the certmagic default
    /// (StandardKeyGenerator default ED25519).
    pub(super) fn from_key_type(key_type: &str) -> KeyKind {
        match key_type {
            "p256" => KeyKind::P256,
            "p384" => KeyKind::P384,
            "rsa2048" => KeyKind::Rsa2048,
            "rsa4096" => KeyKind::Rsa4096,
            _ => KeyKind::Ed25519,
        }
    }
}

#[doc(hidden)]
pub struct SigningKey {
    pub(super) kind: KeyKind,
    pub(super) pkcs8_der: Vec<u8>,
    /// Raw public key bytes: EC point / Ed25519 key / RSA
    /// RSAPublicKey DER.
    pub(super) public_raw: Vec<u8>,
}

impl SigningKey {
    #[doc(hidden)]
    pub fn generate(kind: KeyKind) -> Result<SigningKey, CoreError> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8_der = match kind {
            KeyKind::Ed25519 => aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng)
                .map(|d| d.as_ref().to_vec()),
            KeyKind::P256 => aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
                &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                &rng,
            )
            .map(|d| d.as_ref().to_vec()),
            KeyKind::P384 => aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
                &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                &rng,
            )
            .map(|d| d.as_ref().to_vec()),
            KeyKind::Rsa2048 | KeyKind::Rsa4096 => {
                let size = if kind == KeyKind::Rsa2048 {
                    aws_lc_rs::rsa::KeySize::Rsa2048
                } else {
                    aws_lc_rs::rsa::KeySize::Rsa4096
                };
                aws_lc_rs::rsa::KeyPair::generate(size).and_then(|key| {
                    use aws_lc_rs::encoding::AsDer as _;
                    key.as_der().map(|d| d.as_ref().to_vec())
                })
            }
        }
        .map_err(|_| msg("certificate provider: generate key failed"))?;
        SigningKey::from_pkcs8_der(pkcs8_der)
    }

    pub(super) fn from_pkcs8_der(pkcs8_der: Vec<u8>) -> Result<SigningKey, CoreError> {
        // PrivateKeyInfo ::= SEQUENCE { version, algorithm,
        // privateKey OCTET STRING, ... }
        let (_, content, _) =
            der_read(&pkcs8_der).ok_or_else(|| msg("certificate provider: invalid key"))?;
        let parts = der_children(content);
        if parts.len() < 3 {
            return Err(msg("certificate provider: invalid key"));
        }
        let alg_parts = der_children(parts[1].1);
        let oid = alg_parts.first().map(|p| p.1).unwrap_or(&[]);
        let (kind, public_raw) = match oid {
            // 1.3.101.112 Ed25519
            [0x2b, 0x65, 0x70] => {
                let key = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(&pkcs8_der)
                    .map_err(|_| msg("certificate provider: invalid Ed25519 key"))?;
                use aws_lc_rs::signature::KeyPair as _;
                (KeyKind::Ed25519, key.public_key().as_ref().to_vec())
            }
            // 1.2.840.10045.2.1 ecPublicKey, params = curve OID
            [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => {
                let curve = alg_parts.get(1).map(|p| p.1).unwrap_or(&[]);
                let (kind, alg) = match curve {
                    // 1.2.840.10045.3.1.7 P-256
                    [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => (
                        KeyKind::P256,
                        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    ),
                    // 1.3.132.0.34 P-384
                    [0x2b, 0x81, 0x04, 0x00, 0x22] => (
                        KeyKind::P384,
                        &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    ),
                    _ => return Err(msg("certificate provider: unsupported EC curve")),
                };
                let key = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(alg, &pkcs8_der)
                    .map_err(|_| msg("certificate provider: invalid EC key"))?;
                use aws_lc_rs::signature::KeyPair as _;
                (kind, key.public_key().as_ref().to_vec())
            }
            // 1.2.840.113549.1.1.1 rsaEncryption: public raw is
            // RSAPublicKey ::= SEQUENCE { n, e } from the
            // PKCS#1 private key inside the octet string.
            [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] => {
                let (_, inner, _) = der_read(parts[2].1)
                    .ok_or_else(|| msg("certificate provider: invalid RSA key"))?;
                let ints = der_children(inner);
                if ints.len() < 3 {
                    return Err(msg("certificate provider: invalid RSA key"));
                }
                let modulus = ints[1].2.to_vec();
                let exponent = ints[2].2.to_vec();
                let bits = ints[1].1.iter().skip_while(|b| **b == 0).count() * 8;
                let kind = if bits > 2048 {
                    KeyKind::Rsa4096
                } else {
                    KeyKind::Rsa2048
                };
                (kind, der_seq(&[modulus, exponent]))
            }
            _ => return Err(msg("certificate provider: unsupported key algorithm")),
        };
        Ok(SigningKey {
            kind,
            pkcs8_der,
            public_raw,
        })
    }

    /// Parse a PEM private key: PKCS#8, SEC1 EC, or PKCS#1 RSA
    /// (certmagic AccountKeyPEM / stored keys).
    pub(super) fn from_pem(pem: &str) -> Result<SigningKey, CoreError> {
        for (label, der) in [
            (
                concat!("PRIVATE ", "KEY"),
                pem_blocks(pem, concat!("PRIVATE ", "KEY")),
            ),
            (
                concat!("EC PRIVATE ", "KEY"),
                pem_blocks(pem, concat!("EC PRIVATE ", "KEY")),
            ),
            (
                concat!("RSA PRIVATE ", "KEY"),
                pem_blocks(pem, concat!("RSA PRIVATE ", "KEY")),
            ),
        ] {
            let Some(der) = der.into_iter().next() else {
                continue;
            };
            let pkcs8 = match label {
                concat!("PRIVATE ", "KEY") => der,
                concat!("EC PRIVATE ", "KEY") => {
                    // SEC1: SEQUENCE { 1, octet, [0] curve OID,
                    // [1] public BIT STRING }
                    let (_, content, _) = der_read(&der)
                        .ok_or_else(|| msg("certificate provider: invalid EC key"))?;
                    let parts = der_children(content);
                    let curve = parts
                        .iter()
                        .find(|p| p.0 == 0xa0)
                        .and_then(|p| der_read(p.1))
                        .map(|(_, _, full)| full.to_vec())
                        .ok_or_else(|| msg("certificate provider: EC key missing curve"))?;
                    der_seq(&[
                        der_tlv(0x02, &[0]),
                        der_seq(&[der_oid(&[1, 2, 840, 10045, 2, 1]), curve]),
                        der_tlv(0x04, &der),
                    ])
                }
                _ => der_seq(&[
                    der_tlv(0x02, &[0]),
                    der_seq(&[der_oid(&[1, 2, 840, 113549, 1, 1, 1]), vec![0x05, 0x00]]),
                    der_tlv(0x04, &der),
                ]),
            };
            return SigningKey::from_pkcs8_der(pkcs8);
        }
        Err(msg("certificate provider: no private key found in PEM"))
    }

    pub(super) fn to_pem(&self) -> String {
        pem_encode(concat!("PRIVATE ", "KEY"), &self.pkcs8_der)
    }

    pub(super) fn spki_der(&self) -> Vec<u8> {
        let alg = match self.kind {
            KeyKind::Ed25519 => der_seq(&[der_oid(&[1, 3, 101, 112])]),
            KeyKind::P256 => der_seq(&[
                der_oid(&[1, 2, 840, 10045, 2, 1]),
                der_oid(&[1, 2, 840, 10045, 3, 1, 7]),
            ]),
            KeyKind::P384 => der_seq(&[
                der_oid(&[1, 2, 840, 10045, 2, 1]),
                der_oid(&[1, 3, 132, 0, 34]),
            ]),
            KeyKind::Rsa2048 | KeyKind::Rsa4096 => {
                der_seq(&[der_oid(&[1, 2, 840, 113549, 1, 1, 1]), vec![0x05, 0x00]])
            }
        };
        let mut bit_string = vec![0u8];
        bit_string.extend_from_slice(&self.public_raw);
        der_seq(&[alg, der_tlv(0x03, &bit_string)])
    }

    pub(super) fn jwk(&self) -> Value {
        match self.kind {
            KeyKind::Ed25519 => json!({
                "kty": "OKP", "crv": "Ed25519", "x": b64url(&self.public_raw),
            }),
            KeyKind::P256 | KeyKind::P384 => {
                let half = (self.public_raw.len() - 1) / 2;
                json!({
                    "kty": "EC",
                    "crv": if self.kind == KeyKind::P256 { "P-256" } else { "P-384" },
                    "x": b64url(&self.public_raw[1..1 + half]),
                    "y": b64url(&self.public_raw[1 + half..]),
                })
            }
            KeyKind::Rsa2048 | KeyKind::Rsa4096 => {
                let (_, content, _) = der_read(&self.public_raw).unwrap();
                let ints = der_children(content);
                let strip = |b: &[u8]| {
                    let start = b.iter().position(|v| *v != 0).unwrap_or(b.len());
                    b[start..].to_vec()
                };
                json!({
                    "kty": "RSA",
                    "n": b64url(&strip(ints[0].1)),
                    "e": b64url(&strip(ints[1].1)),
                })
            }
        }
    }

    /// RFC 7638 JWK thumbprint (required members, lex order).
    pub(super) fn thumbprint(&self) -> String {
        let jwk = self.jwk();
        let canonical = match self.kind {
            KeyKind::Ed25519 => format!(
                "{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{}\"}}",
                jwk["x"].as_str().unwrap()
            ),
            KeyKind::P256 | KeyKind::P384 => format!(
                "{{\"crv\":\"{}\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
                jwk["crv"].as_str().unwrap(),
                jwk["x"].as_str().unwrap(),
                jwk["y"].as_str().unwrap()
            ),
            KeyKind::Rsa2048 | KeyKind::Rsa4096 => format!(
                "{{\"e\":\"{}\",\"kty\":\"RSA\",\"n\":\"{}\"}}",
                jwk["e"].as_str().unwrap(),
                jwk["n"].as_str().unwrap()
            ),
        };
        b64url(&sha256(canonical.as_bytes()))
    }

    pub(super) fn jws_alg(&self) -> &'static str {
        match self.kind {
            KeyKind::Ed25519 => "EdDSA",
            KeyKind::P256 => "ES256",
            KeyKind::P384 => "ES384",
            KeyKind::Rsa2048 | KeyKind::Rsa4096 => "RS256",
        }
    }

    /// JWS signature (fixed-width ECDSA, EdDSA, RS256).
    pub(super) fn sign_jws(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.sign(message, true)
    }

    /// X.509 signature + algorithm identifier DER.
    pub(super) fn sign_x509(&self, message: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
        let alg = match self.kind {
            KeyKind::Ed25519 => der_seq(&[der_oid(&[1, 3, 101, 112])]),
            KeyKind::P256 => der_seq(&[der_oid(&[1, 2, 840, 10045, 4, 3, 2])]),
            KeyKind::P384 => der_seq(&[der_oid(&[1, 2, 840, 10045, 4, 3, 3])]),
            KeyKind::Rsa2048 | KeyKind::Rsa4096 => {
                der_seq(&[der_oid(&[1, 2, 840, 113549, 1, 1, 11]), vec![0x05, 0x00]])
            }
        };
        Ok((alg, self.sign(message, false)?))
    }

    pub(super) fn sign(&self, message: &[u8], jws: bool) -> Result<Vec<u8>, CoreError> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let kind = self.kind;
        let err = move || msg(format!("certificate provider: signing failed ({kind:?})"));
        match self.kind {
            KeyKind::Ed25519 => {
                let key = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(&self.pkcs8_der)
                    .map_err(|_| err())?;
                Ok(key.sign(message).as_ref().to_vec())
            }
            KeyKind::P256 | KeyKind::P384 => {
                let alg = match (self.kind, jws) {
                    (KeyKind::P256, true) => &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    (KeyKind::P256, false) => &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                    (_, true) => &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    (_, false) => &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
                };
                let key = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(alg, &self.pkcs8_der)
                    .map_err(|_| err())?;
                key.sign(&rng, message)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| err())
            }
            KeyKind::Rsa2048 | KeyKind::Rsa4096 => {
                // aws-lc from_der wants PKCS#1; unwrap PKCS#8.
                let (_, content, _) = der_read(&self.pkcs8_der).ok_or_else(err)?;
                let parts = der_children(content);
                let pkcs1 = parts.get(2).map(|p| p.1).ok_or_else(err)?;
                let key = aws_lc_rs::rsa::KeyPair::from_der(pkcs1).map_err(|_| err())?;
                let mut signature = vec![0u8; key.public_modulus_len()];
                key.sign(
                    &aws_lc_rs::signature::RSA_PKCS1_SHA256,
                    &rng,
                    message,
                    &mut signature,
                )
                .map_err(|_| err())?;
                Ok(signature)
            }
        }
    }
}

/// PKCS#10 CSR with SAN extension (dns / IP identifiers),
/// subject CN = first domain (origin_ca requestCertificate;
/// certmagic builds the same shape for ACME finalize).
pub(super) fn build_csr(key: &SigningKey, domains: &[String]) -> Result<Vec<u8>, CoreError> {
    let mut sans: Vec<Vec<u8>> = Vec::new();
    for domain in domains {
        if let Ok(ip) = domain.parse::<std::net::IpAddr>() {
            let bytes = match ip {
                std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
                std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            sans.push(der_tlv(0x87, &bytes));
        } else {
            sans.push(der_tlv(0x82, domain.as_bytes()));
        }
    }
    let san_ext = der_seq(&[der_oid(&[2, 5, 29, 17]), der_tlv(0x04, &der_seq(&sans))]);
    let extensions = der_seq(&[
        der_oid(&[1, 2, 840, 113549, 1, 9, 14]),
        der_tlv(0x31, &der_seq(&[san_ext])),
    ]);
    let cn = domains.first().cloned().unwrap_or_default();
    let subject = if cn.is_empty() {
        der_seq(&[])
    } else {
        der_seq(&[der_tlv(
            0x31,
            &der_seq(&[der_oid(&[2, 5, 4, 3]), der_tlv(0x0c, cn.as_bytes())]),
        )])
    };
    let info = der_seq(&[
        der_tlv(0x02, &[0]),
        subject,
        key.spki_der(),
        der_tlv(0xa0, &extensions),
    ]);
    let (alg, signature) = key.sign_x509(&info)?;
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(&signature);
    Ok(der_seq(&[info, alg, der_tlv(0x03, &bit_string)]))
}

/// Parsed leaf facts for renewal / matching decisions.
#[doc(hidden)]
pub struct LeafInfo {
    pub(super) not_before: i64,
    pub(super) not_after: i64,
    pub(super) dns_names: Vec<String>,
    pub(super) ip_names: Vec<String>,
    pub(super) common_name: String,
    pub(super) public_key_oid: Vec<u8>,
    /// DER INTEGER content bytes of the serial (ARI certID).
    pub(super) serial_der: Vec<u8>,
}

pub(super) fn parse_leaf(cert_der: &[u8]) -> Option<LeafInfo> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    let dns_names = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    x509_parser::extensions::GeneralName::DNSName(dns) => Some(dns.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let ip_names = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    x509_parser::extensions::GeneralName::IPAddress(bytes) => match bytes.len() {
                        4 => Some(
                            std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])
                                .to_string(),
                        ),
                        16 => {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(bytes);
                            Some(std::net::Ipv6Addr::from(octets).to_string())
                        }
                        _ => None,
                    },
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap_or_default()
        .to_string();
    Some(LeafInfo {
        not_before: cert.validity.not_before.timestamp(),
        not_after: cert.validity.not_after.timestamp(),
        dns_names,
        ip_names,
        common_name,
        public_key_oid: cert.public_key().algorithm.algorithm.as_bytes().to_vec(),
        serial_der: serial_der_bytes(cert_der).unwrap_or_else(|| cert.serial.to_bytes_be()),
    })
}

pub(super) fn serial_der_bytes(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (_, cert, _) = der_read(cert_der)?;
    let parts = der_children(cert);
    let (_, tbs, _) = *parts.first()?;
    let fields = der_children(tbs);
    let serial = if fields.first().is_some_and(|f| f.0 == 0xa0) {
        fields.get(1)?
    } else {
        fields.first()?
    };
    Some(serial.1.to_vec())
}

pub(super) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// certmagic renewal window: renew when within
/// min(1/3 lifetime, 30 days) of expiry (maintain.go;
/// origin_ca effectiveRenewBefore mirrors it).
pub(super) fn renew_before(leaf: &LeafInfo) -> i64 {
    let lifetime = leaf.not_after - leaf.not_before;
    if lifetime <= 0 {
        return 0;
    }
    (lifetime / 3).min(30 * 24 * 3600)
}

pub(super) fn should_renew(leaf: &LeafInfo, now: i64) -> bool {
    now < leaf.not_before || now >= leaf.not_after - renew_before(leaf)
}
