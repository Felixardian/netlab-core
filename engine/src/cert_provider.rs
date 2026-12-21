//! Certificate provider runtimes: ACME and Cloudflare Origin
//! CA (`certificate_providers[]`, inline `tls.certificate_provider`,
//! legacy `tls.acme`).
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `adapter/certificate_provider.go` (provider interface,
//!   ACME next-protos), `adapter/certificate/manager.go`
//!   (shared tag resolve, inline create, duplicate tag),
//!   `box.go` (providers created before endpoints/inbounds).
//! - `service/acme/service.go`: directory selection
//!   (letsencrypt/zerossl/custom https), ZeroSSL email/EAB
//!   rules, key types, IP-domain shortlived profile, DNS-01
//!   solvers (alidns/cloudflare/acmedns), data directory,
//!   ManageAsync obtain + renewal, GetCertificate,
//!   acme-tls/1 next-proto when TLS-ALPN-01 is served inline.
//! - `common/tls/acme.go`: legacy inline ACME (ManageSync).
//! - `common/tls/std_server.go`: certificate_provider/acme
//!   mutual exclusion, insecure unused with provider, pure
//!   acme-tls/1 offer gets the challenge certificate.
//! - `service/origin_ca/service.go`: hostname normalization,
//!   token/key exclusivity, CSR + Cloudflare API request,
//!   cached-certificate load, renew-before min(1/3 lifetime,
//!   30d), retry backoff 1m..1h, storage layout.
//! - `option/acme.go`, `option/origin_ca.go`,
//!   `option/tls_acme.go`, `option/certificate_provider.go`.
//!
//! The ACME protocol client itself is written here against
//! RFC 8555 (directory, nonce, JWS account/order/authz,
//! http-01 / tls-alpn-01 / dns-01, finalize, download,
//! renewalInfo/ARI) instead of certmagic; observable config
//! semantics follow the files above. Deviations (explicit):
//! - Storage layout is this implementation's own files under
//!   data_directory (or the platform default below), not
//!   certmagic's; certificates obtained by Go sing-box are
//!   not read. Account/cert keys persist across restarts.
//! - Default storage when data_directory is empty:
//!   `$XDG_DATA_HOME/sing-box/certmagic` or
//!   `~/.local/share/sing-box/certmagic` (certmagic's
//!   platform default equivalent); on Android the host
//!   working directory `certmagic`.
//! - DNS-01 propagation check polls the configured resolvers
//!   (or system resolver) for the TXT record; certmagic's
//!   authoritative-server walk is not reproduced.
//! - tls-alpn-01 on an alternative port and http-01 are
//!   served by dedicated listeners; on the inbound port the
//!   challenge certificate is selected by pure acme-tls/1
//!   ALPN offer (std_server.go), as upstream.
//! - tailscale providers fetch pairs from the endpoint's
//!   tsnet node ahead of handshakes (official GetCertificate
//!   fetches per SNI; the synchronous resolve hook here
//!   cannot wait, so a handshake before the first fetch
//!   fails explicitly and new cert domains land on refresh).

use crate::http_client::HttpTransport;
use crate::Engine;
use common::{msg, CoreError};
use option::{CertificateProvider, CertificateProviderRef};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ----------------------------------------------------------------
// Encoding helpers
// ----------------------------------------------------------------

const B64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(crate) fn b64url(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(B64URL[(b[0] >> 2) as usize] as char);
        out.push(B64URL[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64URL[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL[(b[2] & 63) as usize] as char);
        }
    }
    out
}

fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in text.trim().trim_end_matches('=').chars() {
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '-' | '+' => 62,
            '_' | '/' => 63,
            '\n' | '\r' | ' ' | '\t' => continue,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if chunk.len() > 2 {
            out.push(((chunk[1] & 15) << 4) | (chunk[2] >> 2));
        }
        if chunk.len() > 3 {
            out.push(((chunk[2] & 3) << 6) | chunk[3]);
        }
    }
    Some(out)
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut body = String::new();
    for chunk in der.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        body.push(TABLE[(b[0] >> 2) as usize] as char);
        body.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        body.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        body.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pem_blocks(pem: &str, label: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in pem.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            let name = rest.trim_end_matches('-').trim();
            current = if label.is_empty() || name == label {
                Some(String::new())
            } else {
                None
            };
        } else if line.starts_with("-----END ") {
            if let Some(body) = current.take() {
                if let Some(der) = b64_decode(&body) {
                    out.push(der);
                }
            }
        } else if let Some(body) = &mut current {
            body.push_str(line);
        }
    }
    out
}

// Minimal DER writer/reader (CSR, SPKI, PKCS#8 wrapping).
fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap();
        out.push(0x80 | (bytes.len() - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &parts.concat())
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut content = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for arc in &arcs[2..] {
        let mut stack = vec![(*arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            stack.push(0x80 | (rest & 0x7f) as u8);
            rest >>= 7;
        }
        content.extend(stack.iter().rev());
    }
    der_tlv(0x06, &content)
}

/// Read one DER TLV: (tag, content, full).
fn der_read(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let (len, header) = if data[1] & 0x80 == 0 {
        (data[1] as usize, 2)
    } else {
        let n = (data[1] & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | data[2 + i] as usize;
        }
        (len, 2 + n)
    };
    if data.len() < header + len {
        return None;
    }
    Some((tag, &data[header..header + len], &data[..header + len]))
}

fn der_children(content: &[u8]) -> Vec<(u8, &[u8], &[u8])> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        match der_read(rest) {
            Some((tag, inner, full)) => {
                out.push((tag, inner, full));
                rest = &rest[full.len()..];
            }
            None => break,
        }
    }
    out
}

fn sha256(data: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data)
        .as_ref()
        .to_vec()
}

// ----------------------------------------------------------------
// Signing keys (account + certificate), aws-lc-rs backend
// ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Ed25519,
    P256,
    P384,
    Rsa2048,
    Rsa4096,
}

impl KeyKind {
    /// option/acme.go key_type; "" is the certmagic default
    /// (StandardKeyGenerator default ED25519).
    fn from_key_type(key_type: &str) -> KeyKind {
        match key_type {
            "p256" => KeyKind::P256,
            "p384" => KeyKind::P384,
            "rsa2048" => KeyKind::Rsa2048,
            "rsa4096" => KeyKind::Rsa4096,
            _ => KeyKind::Ed25519,
        }
    }
}

struct SigningKey {
    kind: KeyKind,
    pkcs8_der: Vec<u8>,
    /// Raw public key bytes: EC point / Ed25519 key / RSA
    /// RSAPublicKey DER.
    public_raw: Vec<u8>,
}

impl SigningKey {
    fn generate(kind: KeyKind) -> Result<SigningKey, CoreError> {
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

    fn from_pkcs8_der(pkcs8_der: Vec<u8>) -> Result<SigningKey, CoreError> {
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
    fn from_pem(pem: &str) -> Result<SigningKey, CoreError> {
        for (label, der) in [
            ("PRIVATE KEY", pem_blocks(pem, "PRIVATE KEY")),
            ("EC PRIVATE KEY", pem_blocks(pem, "EC PRIVATE KEY")),
            ("RSA PRIVATE KEY", pem_blocks(pem, "RSA PRIVATE KEY")),
        ] {
            let Some(der) = der.into_iter().next() else {
                continue;
            };
            let pkcs8 = match label {
                "PRIVATE KEY" => der,
                "EC PRIVATE KEY" => {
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

    fn to_pem(&self) -> String {
        pem_encode("PRIVATE KEY", &self.pkcs8_der)
    }

    fn spki_der(&self) -> Vec<u8> {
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

    fn jwk(&self) -> Value {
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
    fn thumbprint(&self) -> String {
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

    fn jws_alg(&self) -> &'static str {
        match self.kind {
            KeyKind::Ed25519 => "EdDSA",
            KeyKind::P256 => "ES256",
            KeyKind::P384 => "ES384",
            KeyKind::Rsa2048 | KeyKind::Rsa4096 => "RS256",
        }
    }

    /// JWS signature (fixed-width ECDSA, EdDSA, RS256).
    fn sign_jws(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.sign(message, true)
    }

    /// X.509 signature + algorithm identifier DER.
    fn sign_x509(&self, message: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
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

    fn sign(&self, message: &[u8], jws: bool) -> Result<Vec<u8>, CoreError> {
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
                let (_, content, _) = der_read(&self.pkcs8_der).ok_or_else(&err)?;
                let parts = der_children(content);
                let pkcs1 = parts.get(2).map(|p| p.1).ok_or_else(&err)?;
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
fn build_csr(key: &SigningKey, domains: &[String]) -> Result<Vec<u8>, CoreError> {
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
struct LeafInfo {
    not_before: i64,
    not_after: i64,
    dns_names: Vec<String>,
    ip_names: Vec<String>,
    common_name: String,
    public_key_oid: Vec<u8>,
    /// DER INTEGER content bytes of the serial (ARI certID).
    serial_der: Vec<u8>,
}

fn parse_leaf(cert_der: &[u8]) -> Option<LeafInfo> {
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

fn serial_der_bytes(cert_der: &[u8]) -> Option<Vec<u8>> {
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

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// certmagic renewal window: renew when within
/// min(1/3 lifetime, 30 days) of expiry (maintain.go;
/// origin_ca effectiveRenewBefore mirrors it).
fn renew_before(leaf: &LeafInfo) -> i64 {
    let lifetime = leaf.not_after - leaf.not_before;
    if lifetime <= 0 {
        return 0;
    }
    (lifetime / 3).min(30 * 24 * 3600)
}

fn should_renew(leaf: &LeafInfo, now: i64) -> bool {
    now >= leaf.not_after - renew_before(leaf)
}

// ----------------------------------------------------------------
// Storage (data_directory; own layout, see module docs)
// ----------------------------------------------------------------

fn default_data_directory() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("sing-box").join("certmagic");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() && !cfg!(target_os = "android") {
            return PathBuf::from(home).join(".local/share/sing-box/certmagic");
        }
    }
    PathBuf::from("certmagic")
}

fn expand_env(path: &str) -> String {
    // os.ExpandEnv equivalent for $VAR / ${VAR}.
    let mut out = String::new();
    let mut rest = path;
    while let Some(pos) = rest.find('$') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + 1..];
        if let Some(stripped) = tail.strip_prefix('{') {
            if let Some(end) = stripped.find('}') {
                out.push_str(&std::env::var(&stripped[..end]).unwrap_or_default());
                rest = &stripped[end + 1..];
                continue;
            }
        }
        let name_len = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .map(char::len_utf8)
            .sum::<usize>();
        if name_len == 0 {
            out.push('$');
            rest = tail;
        } else {
            out.push_str(&std::env::var(&tail[..name_len]).unwrap_or_default());
            rest = &tail[name_len..];
        }
    }
    out.push_str(rest);
    out
}

fn storage_safe(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        match c {
            '*' => out.push_str("wildcard_"),
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' => out.push(c),
            _ => out.push('_'),
        }
    }
    out
}

struct ProviderStorage {
    dir: PathBuf,
    names_key: String,
}

impl ProviderStorage {
    fn new(options: &CertificateProvider) -> ProviderStorage {
        let base = if options.data_directory.is_empty() {
            default_data_directory()
        } else {
            PathBuf::from(expand_env(&options.data_directory))
        };
        let issuer = match options.provider_type.as_str() {
            "cloudflare-origin-ca" => {
                format!("cloudflare-origin-ca-{}", options.request_type)
            }
            _ => format!("acme-{}", storage_safe(&acme_directory_url(options))),
        };
        let mut names = options.domain.clone();
        names.sort();
        ProviderStorage {
            dir: base.join(storage_safe(&issuer)),
            names_key: storage_safe(&names.join("_")),
        }
    }

    fn cert_path(&self) -> PathBuf {
        self.dir.join(format!("{}.crt", self.names_key))
    }
    fn key_path(&self) -> PathBuf {
        self.dir.join(format!("{}.key", self.names_key))
    }
    fn meta_path(&self) -> PathBuf {
        self.dir.join(format!("{}.json", self.names_key))
    }
    fn account_key_path(&self) -> PathBuf {
        self.dir.join("account.key")
    }
    fn account_meta_path(&self) -> PathBuf {
        self.dir.join("account.json")
    }

    fn ensure_dir(&self) -> Result<(), CoreError> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| msg(format!("create certificate provider data directory: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    fn store(&self, cert_pem: &str, key_pem: &str, meta: &Value) -> Result<(), CoreError> {
        self.ensure_dir()?;
        // origin_ca storeCertificateResource: key, cert, meta;
        // roll back earlier files on failure.
        let files = [
            (self.key_path(), key_pem.to_string()),
            (self.cert_path(), cert_pem.to_string()),
            (
                self.meta_path(),
                serde_json::to_string_pretty(meta).unwrap_or_default(),
            ),
        ];
        for (index, (path, content)) in files.iter().enumerate() {
            if let Err(error) = write_private(path, content) {
                for (previous, _) in &files[..index] {
                    let _ = std::fs::remove_file(previous);
                }
                return Err(msg(format!(
                    "store certificate provider certificate: {error}"
                )));
            }
        }
        Ok(())
    }

    fn load(&self) -> Option<(String, String)> {
        let cert = std::fs::read_to_string(self.cert_path()).ok()?;
        let key = std::fs::read_to_string(self.key_path()).ok()?;
        Some((cert, key))
    }
}

fn write_private(path: &Path, content: &str) -> std::io::Result<()> {
    std::fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// ACME directory URL for a provider (service/acme
/// NewCertificateProvider provider switch).
fn acme_directory_url(options: &CertificateProvider) -> String {
    match options.acme_provider.as_str() {
        "zerossl" => "https://acme.zerossl.com/v2/DV90".to_string(),
        url if url.starts_with("https://") => url.to_string(),
        _ => "https://acme-v02.api.letsencrypt.org/directory".to_string(),
    }
}

// ----------------------------------------------------------------
// Provider state + GetCertificate
// ----------------------------------------------------------------

struct ProviderState {
    options: CertificateProvider,
    storage: ProviderStorage,
    transport: HttpTransport,
    current: RwLock<Option<Arc<rustls::sign::CertifiedKey>>>,
    leaf: RwLock<Option<LeafInfo>>,
    /// tls-alpn-01 challenge certificates by domain.
    challenge_certs: RwLock<HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
    /// http-01 token -> key authorization.
    http_tokens: Arc<Mutex<HashMap<String, String>>>,
    listeners_started: Mutex<bool>,
    /// ARI suggested renewal time (unix), when known.
    ari_renew_at: Mutex<Option<i64>>,
}

fn certified_key(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<rustls::sign::CertifiedKey>, CoreError> {
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        pem_blocks(cert_pem, "CERTIFICATE")
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
    if chain.is_empty() {
        return Err(msg("certificate provider: certificate chain is empty"));
    }
    let key_der = pem_blocks(key_pem, "")
        .into_iter()
        .next()
        .ok_or_else(|| msg("certificate provider: missing private key"))?;
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
        .map_err(|e| msg(format!("certificate provider: parse key: {e}")))?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| msg(format!("certificate provider: key pair: {e}")))?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(
        chain,
        signing_key,
    )))
}

fn name_matches(pattern: &str, name: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        name.strip_suffix(suffix)
            .is_some_and(|head| head.ends_with('.') && !head[..head.len() - 1].contains('.'))
    } else {
        pattern == name
    }
}

impl ProviderState {
    fn set_current(&self, cert_pem: &str, key_pem: &str) -> Result<LeafInfo, CoreError> {
        let certified = certified_key(cert_pem, key_pem)?;
        let leaf_der = pem_blocks(cert_pem, "CERTIFICATE")
            .into_iter()
            .next()
            .ok_or_else(|| msg("certificate provider: certificate chain is empty"))?;
        let leaf = parse_leaf(&leaf_der)
            .ok_or_else(|| msg("certificate provider: parse leaf certificate"))?;
        *self.current.write().unwrap() = Some(certified);
        let summary = LeafInfo {
            not_before: leaf.not_before,
            not_after: leaf.not_after,
            dns_names: leaf.dns_names.clone(),
            ip_names: leaf.ip_names.clone(),
            common_name: leaf.common_name.clone(),
            public_key_oid: leaf.public_key_oid.clone(),
            serial_der: leaf.serial_der.clone(),
        };
        *self.leaf.write().unwrap() = Some(leaf);
        Ok(summary)
    }

    fn matches_domains(&self, leaf: &LeafInfo) -> bool {
        // origin_ca matchesCertificate: leaf SAN set equals the
        // requested set (normalized) and key algorithm matches
        // request_type. ACME: every requested domain covered.
        if self.options.provider_type == "cloudflare-origin-ca" {
            let mut leaf_names: Vec<String> =
                if leaf.dns_names.is_empty() && !leaf.common_name.is_empty() {
                    vec![leaf.common_name.clone()]
                } else {
                    leaf.dns_names.clone()
                };
            for name in &mut leaf_names {
                *name = name.trim().trim_end_matches('.').to_ascii_lowercase();
            }
            leaf_names.sort();
            leaf_names.dedup();
            if leaf_names != self.options.domain {
                return false;
            }
            // rsaEncryption 1.2.840.113549.1.1.1 / ecPublicKey
            // 1.2.840.10045.2.1 (x509-parser OID bytes).
            return match self.options.request_type.as_str() {
                "origin-ecc" => leaf.public_key_oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
                _ => leaf.public_key_oid == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            };
        }
        self.options.domain.iter().all(|domain| {
            if domain.parse::<std::net::IpAddr>().is_ok() {
                leaf.ip_names.iter().any(|ip| ip == domain)
            } else {
                leaf.dns_names
                    .iter()
                    .any(|san| name_matches(san, domain) || name_matches(domain, san))
            }
        })
    }

    /// Load cached certificate; returns true when a usable
    /// (unexpired, matching) certificate is now current.
    fn load_cached(&self) -> bool {
        let Some((cert_pem, key_pem)) = self.storage.load() else {
            return false;
        };
        match self.set_current(&cert_pem, &key_pem) {
            Ok(leaf) => {
                if unix_now() > leaf.not_after || !self.matches_domains(&leaf) {
                    *self.current.write().unwrap() = None;
                    *self.leaf.write().unwrap() = None;
                    return false;
                }
                true
            }
            Err(_) => false,
        }
    }

    fn needs_obtain(&self) -> bool {
        let leaf = self.leaf.read().unwrap();
        match leaf.as_ref() {
            None => true,
            Some(leaf) => {
                let now = unix_now();
                if should_renew(leaf, now) {
                    return true;
                }
                self.ari_renew_at
                    .lock()
                    .unwrap()
                    .is_some_and(|at| now >= at)
            }
        }
    }
}

impl transport::cert_provider::CertProvider for ProviderState {
    fn resolve(
        &self,
        server_name: Option<&str>,
        alpn: &[Vec<u8>],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        // Pure acme-tls/1 offer: challenge certificate
        // (std_server.go clone-config branch).
        if alpn.len() == 1 && alpn[0] == b"acme-tls/1" {
            let certs = self.challenge_certs.read().unwrap();
            if let Some(name) = server_name {
                if let Some(cert) = certs.get(&name.to_ascii_lowercase()) {
                    return Some(cert.clone());
                }
            }
            if certs.len() == 1 {
                return certs.values().next().cloned();
            }
            return None;
        }
        let current = self.current.read().unwrap().clone()?;
        if self.options.provider_type == "cloudflare-origin-ca" {
            // origin_ca GetCertificate ignores ClientHello.
            return Some(current);
        }
        // certmagic GetCertificate: SNI must be a managed name
        // (or fall back to default_server_name).
        match server_name {
            // No SNI: serve the managed certificate for the
            // configured name set (default_server_name
            // fallback in certmagic).
            None | Some("") => Some(current),
            Some(name) => {
                if self
                    .options
                    .domain
                    .iter()
                    .any(|domain| name_matches(domain, name))
                    || name.eq_ignore_ascii_case(&self.options.default_server_name)
                {
                    Some(current)
                } else if !self.options.default_server_name.is_empty() {
                    // DefaultServerName fallback.
                    Some(current)
                } else {
                    None
                }
            }
        }
    }

    fn acme_next_protos(&self) -> Vec<String> {
        // service/acme: nextProtos set when TLS-ALPN-01 is
        // enabled and no DNS-01 solver is configured.
        if self.options.provider_type == "acme"
            && !self.options.disable_tls_alpn_challenge
            && self.options.dns01.is_none()
        {
            vec!["acme-tls/1".to_string()]
        } else {
            Vec::new()
        }
    }
}

// ----------------------------------------------------------------
// Challenge listeners (http-01 / tls-alpn-01 alternative ports)
// ----------------------------------------------------------------

impl ProviderState {
    /// Start http-01 / alternative tls-alpn-01 listeners once
    /// (certmagic challenge servers). Bind failure is logged
    /// and issuance continues with remaining challenge types,
    /// as certmagic does when a challenge port is taken.
    fn ensure_challenge_listeners(self: &Arc<Self>, engine: &Arc<Engine>) {
        let mut started = self.listeners_started.lock().unwrap();
        if *started || self.options.provider_type != "acme" || self.options.dns01.is_some() {
            return;
        }
        *started = true;
        if !self.options.disable_http_challenge {
            let port = if self.options.alternative_http_port != 0 {
                self.options.alternative_http_port
            } else {
                80
            };
            let tokens = self.http_tokens.clone();
            let engine = engine.clone();
            let log_tag = common::instance_log_tag(
                "certificate-provider",
                &self.options.provider_type,
                &self.options.tag,
            );
            common::spawn_scoped(async move {
                let listener = match bind_dual_stack(port).await {
                    Ok(listener) => listener,
                    Err(error) => {
                        engine.log_tagged(
                            common::LogLevel::Warn,
                            &log_tag,
                            format!("acme: http-01 challenge listener on port {port}: {error}"),
                        );
                        return;
                    }
                };
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let tokens = tokens.clone();
                    common::spawn_scoped(async move {
                        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                        let mut buf = vec![0u8; 8192];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let request = String::from_utf8_lossy(&buf[..n]);
                        let path = request
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or_default()
                            .to_string();
                        let token = path
                            .strip_prefix("/.well-known/acme-challenge/")
                            .unwrap_or_default();
                        let body = tokens.lock().unwrap().get(token).cloned();
                        let response = match body {
                            Some(body) => format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            ),
                            None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        };
                        let _ = stream.write_all(response.as_bytes()).await;
                    });
                }
            });
        }
        if !self.options.disable_tls_alpn_challenge && self.options.alternative_tls_port != 0 {
            let port = self.options.alternative_tls_port;
            let state = self.clone();
            let engine = engine.clone();
            let log_tag = common::instance_log_tag(
                "certificate-provider",
                &self.options.provider_type,
                &self.options.tag,
            );
            common::spawn_scoped(async move {
                let listener = match bind_dual_stack(port).await {
                    Ok(listener) => listener,
                    Err(error) => {
                        engine.log_tagged(
                            common::LogLevel::Warn,
                            &log_tag,
                            format!("acme: tls-alpn-01 challenge listener on port {port}: {error}"),
                        );
                        return;
                    }
                };
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let state = state.clone();
                    common::spawn_scoped(async move {
                        let resolver = ChallengeResolver(state);
                        let mut config = rustls::ServerConfig::builder()
                            .with_no_client_auth()
                            .with_cert_resolver(Arc::new(resolver));
                        config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
                        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
                        let _ = acceptor.accept(stream).await;
                    });
                }
            });
        }
    }
}

async fn bind_dual_stack(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind(("::", port)).await {
        Ok(listener) => Ok(listener),
        Err(_) => tokio::net::TcpListener::bind(("0.0.0.0", port)).await,
    }
}

struct ChallengeResolver(Arc<ProviderState>);

impl std::fmt::Debug for ChallengeResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeResolver").finish()
    }
}

impl rustls::server::ResolvesServerCert for ChallengeResolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        use transport::cert_provider::CertProvider as _;
        let alpn: Vec<Vec<u8>> = hello
            .alpn()
            .map(|protos| protos.map(|p| p.to_vec()).collect())
            .unwrap_or_default();
        self.0.resolve(hello.server_name(), &alpn)
    }
}

/// Self-signed tls-alpn-01 challenge certificate: SAN = domain,
/// critical acmeIdentifier extension (1.3.6.1.5.5.7.1.31) =
/// OCTET STRING of SHA-256(key authorization) (RFC 8737).
fn tls_alpn_challenge_cert(
    domain: &str,
    key_authorization: &str,
) -> Result<Arc<rustls::sign::CertifiedKey>, CoreError> {
    let key = SigningKey::generate(KeyKind::P256)?;
    let digest = sha256(key_authorization.as_bytes());
    let now = unix_now();
    let validity = der_seq(&[
        der_tlv(0x17, format_utc_time(now - 3600).as_bytes()),
        der_tlv(0x17, format_utc_time(now + 24 * 3600).as_bytes()),
    ]);
    let san = if let Ok(ip) = domain.parse::<std::net::IpAddr>() {
        let bytes = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        der_tlv(0x87, &bytes)
    } else {
        der_tlv(0x82, domain.as_bytes())
    };
    let extensions = der_tlv(
        0xa3,
        &der_seq(&[
            der_seq(&[der_oid(&[2, 5, 29, 17]), der_tlv(0x04, &der_seq(&[san]))]),
            der_seq(&[
                der_oid(&[1, 3, 6, 1, 5, 5, 7, 1, 31]),
                der_tlv(0x01, &[0xff]),
                der_tlv(0x04, &der_tlv(0x04, &digest)),
            ]),
        ]),
    );
    let name = der_seq(&[der_tlv(
        0x31,
        &der_seq(&[der_oid(&[2, 5, 4, 3]), der_tlv(0x0c, domain.as_bytes())]),
    )]);
    let (alg, _) = key.sign_x509(b"")?;
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[1]),
        alg.clone(),
        name.clone(),
        validity,
        name,
        key.spki_der(),
        extensions,
    ]);
    let (_, signature) = key.sign_x509(&tbs)?;
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(&signature);
    let cert_der = der_seq(&[tbs, alg, der_tlv(0x03, &bit_string)]);
    certified_key(&pem_encode("CERTIFICATE", &cert_der), &key.to_pem())
}

fn format_utc_time(unix: i64) -> String {
    // UTCTime YYMMDDHHMMSSZ via civil-from-days.
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z",
        year.rem_euclid(100)
    )
}

// ----------------------------------------------------------------
// DNS-01 solvers (libdns alidns / cloudflare / acmedns shapes)
// ----------------------------------------------------------------

struct Dns01Record {
    cleanup: Option<Box<dyn FnOnce() + Send>>,
}

async fn dns01_present(
    engine: &Arc<Engine>,
    state: &Arc<ProviderState>,
    domain: &str,
    key_authorization: &str,
) -> Result<Dns01Record, CoreError> {
    let dns = state
        .options
        .dns01
        .as_ref()
        .ok_or_else(|| msg("acme: dns01 not configured"))?;
    let txt_value = b64url(&sha256(key_authorization.as_bytes()));
    let base_domain = domain.strip_prefix("*.").unwrap_or(domain);
    let challenge_name = if dns.override_domain.is_empty() {
        format!("_acme-challenge.{base_domain}")
    } else {
        dns.override_domain.trim_end_matches('.').to_string()
    };
    let ttl: u32 = dns
        .ttl
        .as_deref()
        .and_then(option::parse_duration)
        .map(|d| d.as_secs() as u32)
        .filter(|ttl| *ttl > 0)
        .unwrap_or(120);
    let cleanup = match dns.provider.as_str() {
        "acmedns" => {
            // service/acme acmeDNSProvider.AppendRecords.
            let body = serde_json::to_vec(&json!({
                "subdomain": dns.subdomain,
                "txt": txt_value,
            }))
            .unwrap();
            let response = engine
                .http_request_raw(
                    "POST",
                    &format!("{}/update", dns.server_url.trim_end_matches('/')),
                    &state.transport,
                    &[
                        ("X-Api-User".into(), dns.username.clone()),
                        ("X-Api-Key".into(), dns.password.0.clone()),
                        ("Content-Type".into(), "application/json".into()),
                    ],
                    Some(body),
                )
                .await
                .map_err(|e| msg(format!("update ACME-DNS record: {e}")))?;
            if response.status != 200 {
                return Err(msg(format!(
                    "update ACME-DNS record: HTTP {}",
                    response.status
                )));
            }
            None // DeleteRecords is a no-op upstream.
        }
        "cloudflare" => {
            Some(cloudflare_dns_present(engine, state, &challenge_name, &txt_value, ttl).await?)
        }
        "alidns" => Some(alidns_present(engine, state, &challenge_name, &txt_value, ttl).await?),
        other => {
            return Err(msg(format!(
                "unsupported ACME DNS01 provider type: {other}"
            )))
        }
    };
    // Propagation: delay, then poll TXT until visible or
    // timeout (certmagic DNSManager; -1s disables the check).
    if let Some(delay) = dns
        .propagation_delay
        .as_deref()
        .and_then(option::parse_duration)
    {
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
    let timeout = match dns.propagation_timeout.as_deref() {
        Some(raw) if raw.starts_with('-') => None,
        Some(raw) => option::parse_duration(raw),
        None => Some(Duration::from_secs(120)),
    };
    if let Some(timeout) = timeout {
        let resolvers = dns_resolvers(dns);
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if txt_visible(&challenge_name, &txt_value, &resolvers).await {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(msg(format!(
                    "acme: dns01 propagation timeout for {challenge_name}"
                )));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    Ok(Dns01Record { cleanup })
}

fn dns_resolvers(dns: &option::AcmeDns01Options) -> Vec<String> {
    if !dns.resolvers.is_empty() {
        return dns.resolvers.clone();
    }
    if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in resolv.lines() {
            if let Some(server) = line.trim().strip_prefix("nameserver") {
                let server = server.trim();
                if !server.is_empty() {
                    return vec![server.to_string()];
                }
            }
        }
    }
    vec!["8.8.8.8".to_string()]
}

/// Minimal DNS TXT query (UDP) for propagation checks.
async fn txt_visible(name: &str, expected: &str, resolvers: &[String]) -> bool {
    for resolver in resolvers {
        let addr = if resolver.contains(':') && !resolver.starts_with('[') {
            // host:port or bare IPv6
            if resolver.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{resolver}]:53")
            } else {
                resolver.to_string()
            }
        } else if resolver.starts_with('[') {
            if resolver.ends_with(']') {
                format!("{resolver}:53")
            } else {
                resolver.to_string()
            }
        } else {
            format!("{resolver}:53")
        };
        if txt_query(&addr, name).await.iter().any(|v| v == expected) {
            return true;
        }
    }
    false
}

async fn txt_query(server: &str, name: &str) -> Vec<String> {
    let bind = if server.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let Ok(socket) = tokio::net::UdpSocket::bind(bind).await else {
        return Vec::new();
    };
    if socket.connect(server).await.is_err() {
        return Vec::new();
    }
    let id = (unix_now() & 0xffff) as u16;
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0, 16, 0, 1]); // TXT IN
    if socket.send(&query).await.is_err() {
        return Vec::new();
    }
    let mut buf = vec![0u8; 4096];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buf)).await
    else {
        return Vec::new();
    };
    parse_txt_answers(&buf[..n])
}

fn parse_txt_answers(packet: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if packet.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;
    let skip_name = |packet: &[u8], mut pos: usize| -> Option<usize> {
        loop {
            let len = *packet.get(pos)? as usize;
            if len == 0 {
                return Some(pos + 1);
            }
            if len & 0xc0 == 0xc0 {
                return Some(pos + 2);
            }
            pos += 1 + len;
        }
    };
    for _ in 0..qd {
        let Some(next) = skip_name(packet, pos) else {
            return out;
        };
        pos = next + 4;
    }
    for _ in 0..an {
        let Some(next) = skip_name(packet, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            break;
        }
        if rtype == 16 {
            let mut value = String::new();
            let mut inner = pos;
            while inner < pos + rdlen {
                let len = packet[inner] as usize;
                inner += 1;
                if inner + len > pos + rdlen {
                    break;
                }
                value.push_str(&String::from_utf8_lossy(&packet[inner..inner + len]));
                inner += len;
            }
            out.push(value);
        }
        pos += rdlen;
    }
    out
}

/// Zone suffix candidates, longest first.
fn zone_candidates(name: &str) -> Vec<String> {
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    (0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .collect()
}

async fn cloudflare_dns_present(
    engine: &Arc<Engine>,
    state: &Arc<ProviderState>,
    challenge_name: &str,
    txt_value: &str,
    ttl: u32,
) -> Result<Box<dyn FnOnce() + Send>, CoreError> {
    let dns = state.options.dns01.as_ref().unwrap();
    let api = "https://api.cloudflare.com/client/v4";
    let mut last_error = String::new();
    for zone_name in zone_candidates(challenge_name) {
        let response = engine
            .http_request_raw(
                "GET",
                &format!("{api}/zones?name={zone_name}"),
                &state.transport,
                &[(
                    "Authorization".into(),
                    format!("Bearer {}", dns.api_token.0),
                )],
                None,
            )
            .await?;
        let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        let Some(zone_id) = body["result"]
            .as_array()
            .and_then(|zones| zones.first())
            .and_then(|zone| zone["id"].as_str())
            .map(str::to_string)
        else {
            last_error = format!("zone {zone_name} not found");
            continue;
        };
        let record_token = if dns.zone_token.is_empty() {
            dns.api_token.0.clone()
        } else {
            dns.zone_token.0.clone()
        };
        let create = engine
            .http_request_raw(
                "POST",
                &format!("{api}/zones/{zone_id}/dns_records"),
                &state.transport,
                &[
                    ("Authorization".into(), format!("Bearer {record_token}")),
                    ("Content-Type".into(), "application/json".into()),
                ],
                Some(
                    serde_json::to_vec(&json!({
                        "type": "TXT",
                        "name": challenge_name,
                        "content": txt_value,
                        "ttl": ttl.max(60),
                    }))
                    .unwrap(),
                ),
            )
            .await?;
        let body: Value = serde_json::from_slice(&create.body).unwrap_or(Value::Null);
        if create.status >= 300 || body["success"].as_bool() != Some(true) {
            return Err(msg(format!(
                "acme: cloudflare dns01 create record: HTTP {} {}",
                create.status, body["errors"]
            )));
        }
        let record_id = body["result"]["id"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let engine = engine.clone();
        let transport = state.transport.clone();
        return Ok(Box::new(move || {
            common::spawn_scoped(async move {
                let _ = engine
                    .http_request_raw(
                        "DELETE",
                        &format!("{api}/zones/{zone_id}/dns_records/{record_id}"),
                        &transport,
                        &[("Authorization".into(), format!("Bearer {record_token}"))],
                        None,
                    )
                    .await;
            });
        }));
    }
    Err(msg(format!("acme: cloudflare dns01: {last_error}")))
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    use sha1::Digest as _;
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..20].copy_from_slice(&sha1::Sha1::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = key_block
        .iter()
        .map(|b| b ^ 0x36)
        .chain(data.iter().copied())
        .collect();
    let outer: Vec<u8> = key_block
        .iter()
        .map(|b| b ^ 0x5c)
        .chain(sha1::Sha1::digest(&inner).iter().copied())
        .collect();
    sha1::Sha1::digest(&outer).to_vec()
}

fn b64_std(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut body = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        body.push(TABLE[(b[0] >> 2) as usize] as char);
        body.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        body.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        body.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    body
}

/// AliDNS RPC (libdns/alidns): signed GET requests.
async fn alidns_rpc(
    engine: &Arc<Engine>,
    state: &Arc<ProviderState>,
    action: &str,
    params: &[(&str, String)],
) -> Result<Value, CoreError> {
    let dns = state.options.dns01.as_ref().unwrap();
    let region = if dns.region_id.is_empty() {
        "cn-hangzhou".to_string()
    } else {
        dns.region_id.clone()
    };
    let mut all: Vec<(String, String)> = vec![
        ("Action".into(), action.into()),
        ("Version".into(), "2015-01-09".into()),
        ("Format".into(), "JSON".into()),
        ("AccessKeyId".into(), dns.access_key_id.clone()),
        ("SignatureMethod".into(), "HMAC-SHA1".into()),
        ("SignatureVersion".into(), "1.0".into()),
        (
            "SignatureNonce".into(),
            format!("{}-{}", unix_now(), std::process::id()),
        ),
        ("Timestamp".into(), format_rfc3339_utc(unix_now())),
        ("RegionId".into(), region),
    ];
    if !dns.security_token.is_empty() {
        all.push(("SecurityToken".into(), dns.security_token.0.clone()));
    }
    for (key, value) in params {
        all.push((key.to_string(), value.clone()));
    }
    all.sort();
    let canonical = all
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("GET&%2F&{}", percent_encode(&canonical));
    let signature = b64_std(&hmac_sha1(
        format!("{}&", dns.access_key_secret.0).as_bytes(),
        string_to_sign.as_bytes(),
    ));
    let url = format!(
        "https://alidns.aliyuncs.com/?{canonical}&Signature={}",
        percent_encode(&signature)
    );
    let response = engine
        .http_request_raw("GET", &url, &state.transport, &[], None)
        .await?;
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    if response.status >= 300 || body.get("Code").is_some() {
        return Err(msg(format!(
            "acme: alidns {action}: HTTP {} {}",
            response.status,
            body["Message"].as_str().unwrap_or_default()
        )));
    }
    Ok(body)
}

async fn alidns_present(
    engine: &Arc<Engine>,
    state: &Arc<ProviderState>,
    challenge_name: &str,
    txt_value: &str,
    ttl: u32,
) -> Result<Box<dyn FnOnce() + Send>, CoreError> {
    let mut last_error = String::new();
    for zone in zone_candidates(challenge_name) {
        let rr = challenge_name
            .strip_suffix(&zone)
            .map(|head| head.trim_end_matches('.').to_string())
            .unwrap_or_else(|| "@".to_string());
        let rr = if rr.is_empty() { "@".to_string() } else { rr };
        match alidns_rpc(
            engine,
            state,
            "AddDomainRecord",
            &[
                ("DomainName", zone.clone()),
                ("RR", rr),
                ("Type", "TXT".into()),
                ("Value", txt_value.to_string()),
                ("TTL", ttl.max(60).to_string()),
            ],
        )
        .await
        {
            Ok(body) => {
                let record_id = body["RecordId"].as_str().unwrap_or_default().to_string();
                let engine = engine.clone();
                let state = state.clone();
                return Ok(Box::new(move || {
                    common::spawn_scoped(async move {
                        let _ = alidns_rpc(
                            &engine,
                            &state,
                            "DeleteDomainRecord",
                            &[("RecordId", record_id)],
                        )
                        .await;
                    });
                }));
            }
            Err(error) => last_error = error.to_string(),
        }
    }
    Err(msg(format!("acme: alidns dns01: {last_error}")))
}

fn format_rfc3339_utc(unix: i64) -> String {
    let utc = format_utc_time(unix);
    // YYMMDDHHMMSSZ -> YYYY-MM-DDTHH:MM:SSZ (20xx window).
    format!(
        "20{}-{}-{}T{}:{}:{}Z",
        &utc[0..2],
        &utc[2..4],
        &utc[4..6],
        &utc[6..8],
        &utc[8..10],
        &utc[10..12]
    )
}

// ----------------------------------------------------------------
// ACME client (RFC 8555; certmagic/acmez observable behavior)
// ----------------------------------------------------------------

struct AcmeClient {
    engine: Arc<Engine>,
    state: Arc<ProviderState>,
    directory_url: String,
    directory: Value,
    nonce: Mutex<Option<String>>,
    account_key: SigningKey,
    account_url: Mutex<Option<String>>,
}

struct AcmeResponse {
    status: u16,
    location: Option<String>,
    retry_after: Option<Duration>,
    body: Vec<u8>,
    json: Value,
}

impl AcmeClient {
    async fn new(engine: Arc<Engine>, state: Arc<ProviderState>) -> Result<AcmeClient, CoreError> {
        let directory_url = acme_directory_url(&state.options);
        // Account key: configured account_key PEM wins; else
        // the stored account key; else generate P-256
        // (certmagic account keys) and persist.
        state.storage.ensure_dir()?;
        let account_key = if !state.options.account_key.is_empty() {
            SigningKey::from_pem(&state.options.account_key.0)?
        } else if let Ok(pem) = std::fs::read_to_string(state.storage.account_key_path()) {
            SigningKey::from_pem(&pem)?
        } else {
            let key = SigningKey::generate(KeyKind::P256)?;
            write_private(&state.storage.account_key_path(), &key.to_pem())
                .map_err(|e| msg(format!("store ACME account key: {e}")))?;
            key
        };
        let account_url = std::fs::read_to_string(state.storage.account_meta_path())
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|meta| {
                if meta["directory"].as_str() == Some(directory_url.as_str()) {
                    meta["account_url"].as_str().map(str::to_string)
                } else {
                    None
                }
            });
        let response = engine
            .http_request_raw(
                "GET",
                &directory_url,
                &state.transport,
                &[("Accept".into(), "application/json".into())],
                None,
            )
            .await
            .map_err(|e| msg(format!("acme: fetch directory: {e}")))?;
        if response.status != 200 {
            return Err(msg(format!(
                "acme: fetch directory: HTTP {}",
                response.status
            )));
        }
        let directory: Value = serde_json::from_slice(&response.body)
            .map_err(|e| msg(format!("acme: decode directory: {e}")))?;
        let nonce = response.header("replay-nonce").map(str::to_string);
        Ok(AcmeClient {
            engine,
            state,
            directory_url,
            directory,
            nonce: Mutex::new(nonce),
            account_key,
            account_url: Mutex::new(account_url),
        })
    }

    fn directory_field(&self, name: &str) -> Result<String, CoreError> {
        self.directory[name]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| msg(format!("acme: directory missing {name}")))
    }

    async fn fresh_nonce(&self) -> Result<String, CoreError> {
        if let Some(nonce) = self.nonce.lock().unwrap().take() {
            return Ok(nonce);
        }
        let url = self.directory_field("newNonce")?;
        let response = self
            .engine
            .http_request_raw("HEAD", &url, &self.state.transport, &[], None)
            .await
            .map_err(|e| msg(format!("acme: new nonce: {e}")))?;
        response
            .header("replay-nonce")
            .map(str::to_string)
            .ok_or_else(|| msg("acme: new nonce response missing Replay-Nonce"))
    }

    /// Signed POST (JWS flattened). `payload` None is POST-as-GET.
    async fn post(&self, url: &str, payload: Option<&Value>) -> Result<AcmeResponse, CoreError> {
        // One badNonce retry (RFC 8555 6.5).
        for attempt in 0..2 {
            let nonce = self.fresh_nonce().await?;
            let account_url = self.account_url.lock().unwrap().clone();
            let mut protected = json!({
                "alg": self.account_key.jws_alg(),
                "nonce": nonce,
                "url": url,
            });
            match &account_url {
                Some(kid) => protected["kid"] = json!(kid),
                None => protected["jwk"] = self.account_key.jwk(),
            }
            let protected_b64 = b64url(protected.to_string().as_bytes());
            let payload_b64 = match payload {
                Some(payload) => b64url(payload.to_string().as_bytes()),
                None => String::new(),
            };
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let signature = self.account_key.sign_jws(signing_input.as_bytes())?;
            let body = json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": b64url(&signature),
            });
            let response = self
                .engine
                .http_request_raw(
                    "POST",
                    url,
                    &self.state.transport,
                    &[
                        ("Content-Type".into(), "application/jose+json".into()),
                        (
                            "User-Agent".into(),
                            format!("sing-box/{} (ACME client)", env!("CARGO_PKG_VERSION")),
                        ),
                    ],
                    Some(body.to_string().into_bytes()),
                )
                .await
                .map_err(|e| msg(format!("acme: POST {url}: {e}")))?;
            if let Some(nonce) = response.header("replay-nonce") {
                *self.nonce.lock().unwrap() = Some(nonce.to_string());
            }
            let json_body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
            if attempt == 0
                && json_body["type"]
                    .as_str()
                    .is_some_and(|t| t.ends_with(":badNonce"))
            {
                *self.nonce.lock().unwrap() = None;
                continue;
            }
            let retry_after = response
                .header("retry-after")
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            return Ok(AcmeResponse {
                status: response.status,
                location: response.location.clone(),
                retry_after,
                body: response.body,
                json: json_body,
            });
        }
        unreachable!()
    }

    fn check(&self, response: &AcmeResponse, what: &str) -> Result<(), CoreError> {
        if (200..300).contains(&response.status) {
            return Ok(());
        }
        let detail = response.json["detail"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let problem_type = response.json["type"].as_str().unwrap_or_default();
        Err(msg(format!(
            "acme: {what}: HTTP {} {problem_type} {detail}",
            response.status
        )))
    }

    async fn ensure_account(&self) -> Result<String, CoreError> {
        let stored_account = self.account_url.lock().unwrap().clone();
        if let Some(url) = stored_account {
            // Verify the stored account still exists; a 4xx
            // falls through to re-registration.
            let response = self.post(&url, None).await?;
            if (200..300).contains(&response.status)
                && response.json["status"].as_str() == Some("valid")
            {
                return Ok(url);
            }
            *self.account_url.lock().unwrap() = None;
        }
        let options = &self.state.options;
        // ZeroSSL without external_account: fetch EAB
        // credentials by email (service/acme
        // createZeroSSLExternalAccountBinding).
        let mut external_account: Option<Value> = None;
        if !options.external_account_key_id.is_empty() {
            external_account = Some(self.eab_jws(
                &options.external_account_key_id,
                &options.external_account_mac_key.0,
            )?);
        } else if options.acme_provider == "zerossl" && options.account_key.is_empty() {
            let email = options.email.trim();
            if email.is_empty() {
                return Err(msg(
                    "email is required to use the ZeroSSL ACME endpoint without external_account",
                ));
            }
            let response = self
                .engine
                .http_request_raw(
                    "POST",
                    "https://api.zerossl.com/acme/eab-credentials-email",
                    &self.state.transport,
                    &[(
                        "Content-Type".into(),
                        "application/x-www-form-urlencoded".into(),
                    )],
                    Some(format!("email={}", percent_encode(email)).into_bytes()),
                )
                .await
                .map_err(|e| msg(format!("request ZeroSSL EAB: {e}")))?;
            let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
            if response.status != 200 {
                return Err(msg(format!(
                    "failed getting ZeroSSL EAB credentials: HTTP {}",
                    response.status
                )));
            }
            if body["error"]["code"].as_i64().unwrap_or(0) != 0 {
                return Err(msg(format!(
                    "failed getting ZeroSSL EAB credentials: {} (code {})",
                    body["error"]["type"].as_str().unwrap_or_default(),
                    body["error"]["code"]
                )));
            }
            let key_id = body["eab_kid"].as_str().unwrap_or_default().to_string();
            let mac_key = body["eab_hmac_key"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            external_account = Some(self.eab_jws(&key_id, &mac_key)?);
        }
        let mut payload = json!({
            "termsOfServiceAgreed": true,
        });
        if !options.email.trim().is_empty() {
            payload["contact"] = json!([format!("mailto:{}", options.email.trim())]);
        }
        if let Some(external) = external_account {
            payload["externalAccountBinding"] = external;
        }
        let url = self.directory_field("newAccount")?;
        let response = self.post(&url, Some(&payload)).await?;
        self.check(&response, "new account")?;
        let account_url = response
            .location
            .clone()
            .ok_or_else(|| msg("acme: new account response missing Location"))?;
        *self.account_url.lock().unwrap() = Some(account_url.clone());
        let meta = json!({
            "directory": self.directory_url,
            "account_url": account_url,
            "email": options.email,
        });
        let _ = write_private(
            &self.state.storage.account_meta_path(),
            &serde_json::to_string_pretty(&meta).unwrap_or_default(),
        );
        Ok(account_url)
    }

    /// External account binding JWS (RFC 8555 7.3.4): HS256
    /// over the account public JWK, protected carries kid+url.
    fn eab_jws(&self, key_id: &str, mac_key_b64: &str) -> Result<Value, CoreError> {
        let mac_key =
            b64_decode(mac_key_b64).ok_or_else(|| msg("acme: invalid external_account mac_key"))?;
        let new_account_url = self.directory_field("newAccount")?;
        let protected = json!({
            "alg": "HS256",
            "kid": key_id,
            "url": new_account_url,
        });
        let protected_b64 = b64url(protected.to_string().as_bytes());
        let payload_b64 = b64url(self.account_key.jwk().to_string().as_bytes());
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let signature = hmac_sha256(&mac_key, signing_input.as_bytes());
        Ok(json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": b64url(&signature),
        }))
    }

    /// Obtain a certificate for the configured domains.
    /// Returns (certificate PEM chain, private key PEM).
    async fn obtain(&self) -> Result<(String, String), CoreError> {
        self.ensure_account().await?;
        let options = &self.state.options;
        let identifiers: Vec<Value> = options
            .domain
            .iter()
            .map(|domain| {
                if domain.parse::<std::net::IpAddr>().is_ok() {
                    json!({"type": "ip", "value": domain})
                } else {
                    json!({"type": "dns", "value": domain})
                }
            })
            .collect();
        let mut order_payload = json!({ "identifiers": identifiers });
        if !options.profile.is_empty() {
            order_payload["profile"] = json!(options.profile);
        }
        let new_order = self.directory_field("newOrder")?;
        let response = self.post(&new_order, Some(&order_payload)).await?;
        self.check(&response, "new order")?;
        let order_url = response
            .location
            .clone()
            .ok_or_else(|| msg("acme: new order response missing Location"))?;
        let mut order = response.json;
        // Authorizations.
        let authz_urls: Vec<String> = order["authorizations"]
            .as_array()
            .map(|urls| {
                urls.iter()
                    .filter_map(|u| u.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let mut cleanups: Vec<Dns01Record> = Vec::new();
        let result = async {
            for authz_url in &authz_urls {
                self.solve_authorization(authz_url, &mut cleanups).await?;
            }
            // Poll order until ready.
            order = self
                .poll_order(&order_url, &["ready", "valid", "processing"])
                .await?;
            if order["status"].as_str() == Some("ready") {
                let cert_key = SigningKey::generate(KeyKind::from_key_type(&options.key_type))?;
                let csr = build_csr(&cert_key, &options.domain)?;
                let finalize_url = order["finalize"]
                    .as_str()
                    .ok_or_else(|| msg("acme: order missing finalize URL"))?
                    .to_string();
                let response = self
                    .post(&finalize_url, Some(&json!({ "csr": b64url(&csr) })))
                    .await?;
                self.check(&response, "finalize order")?;
                order = self.poll_order(&order_url, &["valid"]).await?;
                let cert_url = order["certificate"]
                    .as_str()
                    .ok_or_else(|| msg("acme: order missing certificate URL"))?
                    .to_string();
                let response = self.post(&cert_url, None).await?;
                self.check(&response, "download certificate")?;
                let cert_pem = String::from_utf8_lossy(&response.body).into_owned();
                if pem_blocks(&cert_pem, "CERTIFICATE").is_empty() {
                    return Err(msg("acme: downloaded certificate is not PEM"));
                }
                return Ok((cert_pem, cert_key.to_pem()));
            }
            Err(msg(format!(
                "acme: order not ready: {}",
                order["status"].as_str().unwrap_or_default()
            )))
        }
        .await;
        for record in cleanups {
            if let Some(cleanup) = record.cleanup {
                cleanup();
            }
        }
        // Challenge material is single-use.
        self.state.http_tokens.lock().unwrap().clear();
        self.state.challenge_certs.write().unwrap().clear();
        result
    }

    async fn poll_order(&self, order_url: &str, wanted: &[&str]) -> Result<Value, CoreError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        loop {
            let response = self.post(order_url, None).await?;
            self.check(&response, "poll order")?;
            let status = response.json["status"].as_str().unwrap_or_default();
            if wanted.contains(&status) {
                return Ok(response.json);
            }
            if status == "invalid" {
                return Err(msg(format!(
                    "acme: order invalid: {}",
                    response.json["error"]["detail"]
                        .as_str()
                        .unwrap_or_default()
                )));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(msg("acme: order polling timeout"));
            }
            tokio::time::sleep(
                response
                    .retry_after
                    .unwrap_or(Duration::from_secs(2))
                    .min(Duration::from_secs(10)),
            )
            .await;
        }
    }

    async fn solve_authorization(
        &self,
        authz_url: &str,
        cleanups: &mut Vec<Dns01Record>,
    ) -> Result<(), CoreError> {
        let response = self.post(authz_url, None).await?;
        self.check(&response, "fetch authorization")?;
        let authz = response.json;
        if authz["status"].as_str() == Some("valid") {
            return Ok(());
        }
        let domain = authz["identifier"]["value"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let wildcard = authz["wildcard"].as_bool().unwrap_or(false);
        let challenges = authz["challenges"].as_array().cloned().unwrap_or_default();
        let options = &self.state.options;
        // Challenge preference: dns-01 when configured (and
        // required for wildcard), else http-01, else
        // tls-alpn-01 (certmagic solver selection).
        let pick = |kind: &str| {
            challenges
                .iter()
                .find(|c| c["type"].as_str() == Some(kind))
                .cloned()
        };
        let (kind, challenge) = if options.dns01.is_some() || wildcard {
            match pick("dns-01") {
                Some(challenge) => ("dns-01", challenge),
                None if wildcard => {
                    return Err(msg(format!(
                        "acme: wildcard domain {domain} requires dns01_challenge"
                    )))
                }
                None => return Err(msg("acme: no dns-01 challenge offered")),
            }
        } else if !options.disable_http_challenge {
            match pick("http-01").or_else(|| pick("tls-alpn-01")) {
                Some(challenge) => (
                    if challenge["type"].as_str() == Some("http-01") {
                        "http-01"
                    } else {
                        "tls-alpn-01"
                    },
                    challenge,
                ),
                None => return Err(msg("acme: no usable challenge offered")),
            }
        } else if !options.disable_tls_alpn_challenge {
            match pick("tls-alpn-01") {
                Some(challenge) => ("tls-alpn-01", challenge),
                None => return Err(msg("acme: no tls-alpn-01 challenge offered")),
            }
        } else {
            return Err(msg(
                "acme: all challenge types disabled and no dns01_challenge configured",
            ));
        };
        let token = challenge["token"].as_str().unwrap_or_default().to_string();
        let challenge_url = challenge["url"].as_str().unwrap_or_default().to_string();
        let key_authorization = format!("{token}.{}", self.account_key.thumbprint());
        match kind {
            "http-01" => {
                self.state.ensure_challenge_listeners(&self.engine);
                self.state
                    .http_tokens
                    .lock()
                    .unwrap()
                    .insert(token.clone(), key_authorization);
            }
            "tls-alpn-01" => {
                self.state.ensure_challenge_listeners(&self.engine);
                let cert = tls_alpn_challenge_cert(&domain, &key_authorization)?;
                self.state
                    .challenge_certs
                    .write()
                    .unwrap()
                    .insert(domain.to_ascii_lowercase(), cert);
            }
            _ => {
                let dns_domain = if wildcard {
                    format!("*.{domain}")
                } else {
                    domain.clone()
                };
                let record =
                    dns01_present(&self.engine, &self.state, &dns_domain, &key_authorization)
                        .await?;
                cleanups.push(record);
            }
        }
        // Trigger validation, then poll the authorization.
        let response = self.post(&challenge_url, Some(&json!({}))).await?;
        self.check(&response, "trigger challenge")?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        loop {
            let response = self.post(authz_url, None).await?;
            self.check(&response, "poll authorization")?;
            match response.json["status"].as_str() {
                Some("valid") => return Ok(()),
                Some("invalid") => {
                    let detail = response.json["challenges"]
                        .as_array()
                        .and_then(|challenges| {
                            challenges
                                .iter()
                                .find_map(|c| c["error"]["detail"].as_str())
                        })
                        .unwrap_or_default()
                        .to_string();
                    return Err(msg(format!(
                        "acme: authorization invalid for {domain}: {detail}"
                    )));
                }
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(msg(format!(
                    "acme: authorization polling timeout for {domain}"
                )));
            }
            tokio::time::sleep(
                response
                    .retry_after
                    .unwrap_or(Duration::from_secs(2))
                    .min(Duration::from_secs(10)),
            )
            .await;
        }
    }

    /// ARI renewalInfo (RFC 9773): suggested window start as
    /// unix time, when the directory advertises it.
    async fn ari_renew_at(&self, leaf: &LeafInfo) -> Option<i64> {
        let base = self.directory["renewalInfo"].as_str()?;
        // certID = base64url(AKI keyIdentifier) + "." +
        // base64url(serial DER integer bytes). AKI is read
        // from the stored leaf when present.
        let cert_pem = self.state.storage.load()?.0;
        let leaf_der = pem_blocks(&cert_pem, "CERTIFICATE").into_iter().next()?;
        let (_, cert) = x509_parser::parse_x509_certificate(&leaf_der).ok()?;
        let aki = cert
            .extensions()
            .iter()
            .find(|ext| ext.oid.to_id_string() == "2.5.29.35")
            .and_then(|ext| {
                // AuthorityKeyIdentifier ::= SEQUENCE { [0]
                // keyIdentifier OCTET STRING, ... }
                let (_, content, _) = der_read(ext.value)?;
                der_children(content)
                    .into_iter()
                    .find(|part| part.0 == 0x80)
                    .map(|part| part.1.to_vec())
            })?;
        let cert_id = format!("{}.{}", b64url(&aki), b64url(&leaf.serial_der));
        let url = format!("{}/{cert_id}", base.trim_end_matches('/'));
        let response = self
            .engine
            .http_request_raw("GET", &url, &self.state.transport, &[], None)
            .await
            .ok()?;
        if response.status != 200 {
            return None;
        }
        let body: Value = serde_json::from_slice(&response.body).ok()?;
        let start = body["suggestedWindow"]["start"].as_str()?;
        parse_rfc3339(start)
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key);
    aws_lc_rs::hmac::sign(&key, data).as_ref().to_vec()
}

/// RFC 3339 timestamp to unix seconds (ARI windows, order
/// expiry); fractional seconds and offsets handled.
fn parse_rfc3339(text: &str) -> Option<i64> {
    let (date, rest) = text.split_once('T')?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    let (time, offset) = if let Some(stripped) = rest.strip_suffix('Z') {
        (stripped, 0i64)
    } else if let Some(pos) = rest.rfind(['+', '-']) {
        let (time, offset_text) = rest.split_at(pos);
        let mut parts = offset_text[1..].split(':');
        let hours: i64 = parts.next()?.parse().ok()?;
        let minutes: i64 = parts.next().unwrap_or("0").parse().ok()?;
        let sign = if offset_text.starts_with('-') { -1 } else { 1 };
        (time, sign * (hours * 3600 + minutes * 60))
    } else {
        (rest, 0)
    };
    let time = time.split('.').next()?;
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next().unwrap_or("0").parse().ok()?;
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second - offset)
}

// ----------------------------------------------------------------
// Cloudflare Origin CA (service/origin_ca/service.go)
// ----------------------------------------------------------------

const ORIGIN_CA_ENDPOINT: &str = "https://api.cloudflare.com/client/v4/certificates";

async fn origin_ca_obtain(
    engine: &Arc<Engine>,
    state: &Arc<ProviderState>,
) -> Result<(String, String), CoreError> {
    origin_ca_obtain_at(engine, state, ORIGIN_CA_ENDPOINT).await
}

async fn origin_ca_obtain_at(
    engine: &Arc<Engine>,
    state: &Arc<ProviderState>,
    endpoint: &str,
) -> Result<(String, String), CoreError> {
    let options = &state.options;
    let key_kind = if options.request_type == "origin-ecc" {
        KeyKind::P256
    } else {
        KeyKind::Rsa2048
    };
    let key = SigningKey::generate(key_kind)?;
    let csr_der = build_csr(&key, &options.domain)?;
    let body = json!({
        "csr": pem_encode("CERTIFICATE REQUEST", &csr_der),
        "hostnames": options.domain,
        "request_type": options.request_type,
        "requested_validity": options.requested_validity,
    });
    let mut headers = vec![
        ("Accept".to_string(), "application/json".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
        (
            "User-Agent".to_string(),
            format!("sing-box/{}", env!("CARGO_PKG_VERSION")),
        ),
    ];
    if !options.api_token.is_empty() {
        headers.push((
            "Authorization".to_string(),
            format!("Bearer {}", options.api_token.0),
        ));
    } else {
        headers.push((
            "X-Auth-User-Service-Key".to_string(),
            options.origin_ca_key.0.clone(),
        ));
    }
    let response = engine
        .http_request_raw(
            "POST",
            endpoint,
            &state.transport,
            &headers,
            Some(body.to_string().into_bytes()),
        )
        .await
        .map_err(|e| msg(format!("request certificate from Cloudflare: {e}")))?;
    let envelope: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let build_error = |status: u16| -> CoreError {
        let messages: Vec<String> = envelope["errors"]
            .as_array()
            .map(|errors| {
                errors
                    .iter()
                    .filter_map(|error| {
                        let message = error["message"].as_str()?;
                        if message.is_empty() {
                            return None;
                        }
                        match error["code"].as_i64() {
                            Some(code) if code != 0 => Some(format!("{message} (code {code})")),
                            _ => Some(message.to_string()),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !messages.is_empty() {
            return msg(format!(
                "Cloudflare Origin CA request failed: HTTP {status} {}",
                messages.join(", ")
            ));
        }
        let text = String::from_utf8_lossy(&response.body).trim().to_string();
        if text.is_empty() {
            msg(format!(
                "Cloudflare Origin CA request failed: HTTP {status}"
            ))
        } else {
            msg(format!(
                "Cloudflare Origin CA request failed: HTTP {status} {text}"
            ))
        }
    };
    if !(200..300).contains(&response.status) || envelope["success"].as_bool() != Some(true) {
        return Err(build_error(response.status));
    }
    let cert_pem = envelope["result"]["certificate"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if cert_pem.is_empty() {
        return Err(msg(
            "Cloudflare Origin CA response is missing certificate data",
        ));
    }
    let key_pem = key.to_pem();
    let leaf_der = pem_blocks(&cert_pem, "CERTIFICATE")
        .into_iter()
        .next()
        .ok_or_else(|| msg("parse issued certificate: empty chain"))?;
    let leaf =
        parse_leaf(&leaf_der).ok_or_else(|| msg("parse issued certificate: invalid leaf"))?;
    if !state.matches_domains(&leaf) {
        return Err(msg(
            "issued Cloudflare Origin CA certificate does not match requested hostnames or key type",
        ));
    }
    Ok((cert_pem, key_pem))
}

// ----------------------------------------------------------------
// Startup orchestration (box.go + manager Start stages)
// ----------------------------------------------------------------

/// Validation problems that fail startup listing all of them
/// (manager.Resolve / std_server.go construction errors;
/// tailscale endpoint reference checks from
/// protocol/tailscale/certificate_provider.go Start). Called
/// from Engine::unimplemented_services.
pub(crate) fn provider_problems(options: &option::Options) -> Vec<String> {
    let mut problems = Vec::new();
    let tags: Vec<&str> = options
        .certificate_providers
        .iter()
        .map(|p| p.tag.as_str())
        .collect();
    // C4: constructor validation (official
    // NewCertificateProvider) runs here at engine
    // construction/start, not at config parse.
    fn construction(provider: &CertificateProvider, legacy_acme: bool) -> Option<String> {
        let mut provider = provider.clone();
        provider
            .validate_construction(legacy_acme)
            .err()
            .map(|error| error.to_string())
    }
    fn tailscale_endpoint_problem(
        options: &option::Options,
        provider: &CertificateProvider,
    ) -> Option<String> {
        if provider.provider_type != "tailscale" || provider.endpoint.is_empty() {
            return None;
        }
        match options
            .endpoints
            .iter()
            .find(|endpoint| endpoint.tag == provider.endpoint)
        {
            None => Some(format!("endpoint not found: {}", provider.endpoint)),
            Some(endpoint) if !matches!(endpoint.kind, option::EndpointKind::Tailscale(_)) => {
                Some(format!("endpoint is not Tailscale: {}", provider.endpoint))
            }
            Some(_) => None,
        }
    }
    for provider in &options.certificate_providers {
        problems.extend(construction(provider, false));
        problems.extend(tailscale_endpoint_problem(options, provider));
    }
    for tls in options.all_inbound_tls() {
        if tls.certificate_provider.is_some() && tls.acme.is_some() {
            problems.push("certificate_provider and acme are mutually exclusive".to_string());
        }
        if tls.insecure && (tls.certificate_provider.is_some() || tls.acme.is_some()) {
            problems.push("tls: insecure is unused with certificate_provider".to_string());
        }
        match &tls.certificate_provider {
            Some(CertificateProviderRef::Tag(tag)) => {
                if !tags.contains(&tag.as_str()) {
                    problems.push(format!("certificate provider not found: {tag}"));
                }
            }
            Some(CertificateProviderRef::Inline(provider)) => {
                problems.extend(construction(provider, false));
                problems.extend(tailscale_endpoint_problem(options, provider));
            }
            _ => {}
        }
        if let Some(provider) = &tls.acme {
            problems.extend(construction(provider, true));
        }
    }
    problems
}

async fn obtain_and_store(
    engine: &Arc<Engine>,
    state: &Arc<ProviderState>,
) -> Result<(), CoreError> {
    // Another process/instance may have renewed into the same
    // storage meanwhile (origin_ca issueAndStoreCertificate
    // re-checks the cache under lock).
    if state.load_cached() && !state.needs_obtain() {
        return Ok(());
    }
    let (cert_pem, key_pem) = match state.options.provider_type.as_str() {
        "cloudflare-origin-ca" => origin_ca_obtain(engine, state).await?,
        _ => {
            let client = AcmeClient::new(engine.clone(), state.clone()).await?;
            client.obtain().await?
        }
    };
    let meta = json!({
        "type": state.options.provider_type,
        "domain": state.options.domain,
        "request_type": state.options.request_type,
        "requested_validity": state.options.requested_validity,
        "provider": state.options.acme_provider,
        "profile": state.options.profile,
    });
    state.storage.store(&cert_pem, &key_pem, &meta)?;
    let leaf = state.set_current(&cert_pem, &key_pem)?;
    engine.log_tagged(
        common::LogLevel::Info,
        &common::instance_log_tag(
            "certificate-provider",
            &state.options.provider_type,
            &state.options.tag,
        ),
        format!(
            "certificate-provider/{}[{}]: updated certificate for {}, expires at {}",
            state.options.provider_type,
            state.options.tag,
            state.options.domain.join(","),
            format_rfc3339_utc(leaf.not_after)
        ),
    );
    // ARI: record the suggested renewal window when offered.
    if state.options.provider_type == "acme" {
        if let Ok(client) = AcmeClient::new(engine.clone(), state.clone()).await {
            if let Some(at) = client.ari_renew_at(&leaf).await {
                *state.ari_renew_at.lock().unwrap() = Some(at);
            }
        }
    }
    Ok(())
}

/// Renewal loop (certmagic maintain / origin_ca refreshLoop):
/// sleep until the renewal window, retry failures with
/// 1m..1h backoff, re-check at least every 6h (ARI).
fn spawn_renewal(engine: Arc<Engine>, state: Arc<ProviderState>) {
    common::spawn_scoped(async move {
        let mut retry_delay: Option<Duration> = None;
        loop {
            let wait = match retry_delay {
                Some(delay) => delay,
                None => {
                    let leaf = state.leaf.read().unwrap();
                    match leaf.as_ref() {
                        None => Duration::from_secs(60),
                        Some(leaf) => {
                            let mut renew_at = leaf.not_after - renew_before(leaf);
                            if let Some(ari) = *state.ari_renew_at.lock().unwrap() {
                                renew_at = renew_at.min(ari);
                            }
                            let seconds = (renew_at - unix_now()).max(60);
                            Duration::from_secs(seconds as u64).min(Duration::from_secs(6 * 3600))
                        }
                    }
                }
            };
            tokio::time::sleep(wait).await;
            if !state.needs_obtain() && retry_delay.is_none() {
                // ARI re-check on the periodic wake.
                if state.options.provider_type == "acme" {
                    let leaf = state.leaf.read().unwrap().as_ref().map(|leaf| LeafInfo {
                        not_before: leaf.not_before,
                        not_after: leaf.not_after,
                        dns_names: leaf.dns_names.clone(),
                        ip_names: leaf.ip_names.clone(),
                        common_name: leaf.common_name.clone(),
                        public_key_oid: leaf.public_key_oid.clone(),
                        serial_der: leaf.serial_der.clone(),
                    });
                    if let Some(leaf) = leaf {
                        if let Ok(client) = AcmeClient::new(engine.clone(), state.clone()).await {
                            if let Some(at) = client.ari_renew_at(&leaf).await {
                                *state.ari_renew_at.lock().unwrap() = Some(at);
                            }
                        }
                    }
                }
                continue;
            }
            match obtain_and_store(&engine, &state).await {
                Ok(()) => retry_delay = None,
                Err(error) => {
                    engine.log_tagged(
                        common::LogLevel::Error,
                        &common::instance_log_tag(
                            "certificate-provider",
                            &state.options.provider_type,
                            &state.options.tag,
                        ),
                        format!(
                            "certificate-provider/{}[{}]: renew certificate: {error}",
                            state.options.provider_type, state.options.tag
                        ),
                    );
                    let remaining = state
                        .leaf
                        .read()
                        .unwrap()
                        .as_ref()
                        .map(|leaf| leaf.not_after - unix_now());
                    retry_delay = Some(match remaining {
                        Some(remaining) if remaining > 3600 => Duration::from_secs(3600),
                        Some(remaining) if remaining > 60 => {
                            Duration::from_secs((remaining / 2).max(60) as u64)
                        }
                        _ => Duration::from_secs(60),
                    });
                }
            }
        }
    });
}

/// Tailscale certificate provider runtime
/// (protocol/tailscale/certificate_provider.go): certificates
/// come from the endpoint's tsnet node (LocalClient CertPair
/// for the node's cert domains). Official GetCertificate
/// fetches on demand per SNI with a one-minute budget; the
/// transport resolve hook here is synchronous, so pairs are
/// fetched ahead for every cert domain and refreshed
/// periodically (deviation: a domain that appears after
/// start is picked up on the next refresh, and a handshake
/// before the first fetch fails explicitly instead of
/// waiting).
struct TailscaleCertProvider {
    endpoint_tag: String,
    certs: RwLock<HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
}

impl transport::cert_provider::CertProvider for TailscaleCertProvider {
    fn resolve(
        &self,
        server_name: Option<&str>,
        _alpn: &[Vec<u8>],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        // Official: missing SNI is an error.
        let name = server_name.filter(|name| !name.is_empty())?;
        let certs = self.certs.read().unwrap();
        if let Some(cert) = certs.get(&name.to_ascii_lowercase()) {
            return Some(cert.clone());
        }
        certs
            .iter()
            .find(|(domain, _)| name_matches(domain, name))
            .map(|(_, cert)| cert.clone())
    }
}

fn spawn_tailscale_cert_fetch(
    engine: &Arc<Engine>,
    provider: Arc<TailscaleCertProvider>,
    tag: String,
) {
    let weak = Arc::downgrade(engine);
    common::spawn_scoped(async move {
        loop {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            let fetched = async {
                let node = engine.tailscale_node(&provider.endpoint_tag).await?;
                let status = node.status().await?;
                if status.cert_domains.is_empty() {
                    return Err(msg(format!(
                        "tailscale endpoint {} has no cert domains yet (state: {})",
                        provider.endpoint_tag, status.state
                    )));
                }
                let mut count = 0;
                for domain in &status.cert_domains {
                    let (cert_pem, key_pem) = node.cert_pair(domain).await?;
                    let certified = certified_key(&cert_pem, &key_pem)?;
                    provider
                        .certs
                        .write()
                        .unwrap()
                        .insert(domain.to_ascii_lowercase(), certified);
                    count += 1;
                }
                Ok::<usize, CoreError>(count)
            }
            .await;
            match fetched {
                Ok(count) => {
                    engine.log_tagged(
                        common::LogLevel::Info,
                        &common::instance_log_tag("certificate-provider", "tailscale", &tag),
                        format!(
                            "certificate-provider/tailscale[{tag}]: updated {count} certificate(s) from endpoint {}",
                            provider.endpoint_tag
                        ),
                    );
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                }
                Err(error) => {
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("certificate-provider", "tailscale", &tag),
                        format!("certificate-provider/tailscale[{tag}]: {error} (retrying)"),
                    );
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            }
        }
    });
}

impl Engine {
    /// Create + start all certificate providers: top-level
    /// (box.go Create, manager Start), inline
    /// tls.certificate_provider (manager.Resolve) and legacy
    /// tls.acme (std_server.go startACME, ManageSync).
    /// Origin CA issuance blocks startup when no usable cache
    /// exists (service/origin_ca Start); ACME top-level/inline
    /// obtains asynchronously (ManageAsync), legacy ACME
    /// synchronously (ManageSync).
    pub(crate) async fn start_certificate_providers(self: &Arc<Self>) -> Result<(), CoreError> {
        struct Job {
            options: CertificateProvider,
            registry_key: String,
            legacy_acme: bool,
        }
        let mut jobs: Vec<Job> = Vec::new();
        for provider in &self.options.certificate_providers {
            jobs.push(Job {
                options: provider.clone(),
                registry_key: provider.tag.clone(),
                legacy_acme: false,
            });
        }
        for tls in self.options.all_inbound_tls() {
            if let Some(CertificateProviderRef::Inline(provider)) = &tls.certificate_provider {
                let key = transport::cert_provider::inline_key(provider);
                if !jobs.iter().any(|job| job.registry_key == key) {
                    jobs.push(Job {
                        options: (**provider).clone(),
                        registry_key: key,
                        legacy_acme: false,
                    });
                }
            }
            if let Some(provider) = &tls.acme {
                let key = transport::cert_provider::inline_key(provider);
                if !jobs.iter().any(|job| job.registry_key == key) {
                    jobs.push(Job {
                        options: (**provider).clone(),
                        registry_key: key,
                        legacy_acme: true,
                    });
                }
            }
        }
        for mut job in jobs {
            // C4: official constructor validation +
            // normalization at provider construction.
            job.options
                .validate_construction(job.legacy_acme)
                .map_err(|error| msg(error.to_string()))?;
            if job.options.provider_type == "tailscale" {
                // protocol/tailscale/certificate_provider.go:
                // no storage/http client; pairs are fetched
                // from the endpoint node in the background
                // (the endpoint itself starts lazily, and
                // authentication may still be pending).
                let provider = Arc::new(TailscaleCertProvider {
                    endpoint_tag: job.options.endpoint.clone(),
                    certs: RwLock::new(HashMap::new()),
                });
                transport::cert_provider::register(&job.registry_key, provider.clone());
                spawn_tailscale_cert_fetch(self, provider, job.options.tag.clone());
                continue;
            }
            // service/acme + origin_ca constructors resolve the
            // http_client at creation; empty means a fresh
            // direct transport (manager.ResolveTransport).
            let transport = self
                .resolve_http_client_direct(&job.options.http_client)
                .map_err(|e| {
                    msg(format!(
                        "create {} provider http client: {e}",
                        job.options.provider_type
                    ))
                })?;
            let state = Arc::new(ProviderState {
                storage: ProviderStorage::new(&job.options),
                options: job.options,
                transport,
                current: RwLock::new(None),
                leaf: RwLock::new(None),
                challenge_certs: RwLock::new(HashMap::new()),
                http_tokens: Arc::new(Mutex::new(HashMap::new())),
                listeners_started: Mutex::new(false),
                ari_renew_at: Mutex::new(None),
            });
            state.storage.ensure_dir().map_err(|e| {
                msg(format!(
                    "create {} data directory: {e}",
                    state.options.provider_type
                ))
            })?;
            transport::cert_provider::register(&job.registry_key, state.clone());
            let cached = state.load_cached();
            if state.options.provider_type == "cloudflare-origin-ca" {
                if !cached {
                    obtain_and_store(self, &state).await?;
                } else if state.needs_obtain() {
                    if let Err(error) = obtain_and_store(self, &state).await {
                        self.log_tagged(
                            common::LogLevel::Warn,
                            &common::instance_log_tag(
                                "certificate-provider",
                                &state.options.provider_type,
                                &state.options.tag,
                            ),
                            format!("renew cached Cloudflare Origin CA certificate: {error}"),
                        );
                    }
                }
            } else if job.legacy_acme {
                // common/tls/acme.go Start: ManageSync.
                if state.needs_obtain() {
                    obtain_and_store(self, &state).await?;
                }
            } else if state.needs_obtain() {
                // service/acme Start: ManageAsync.
                let engine = self.clone();
                let state = state.clone();
                common::spawn_scoped(async move {
                    if let Err(error) = obtain_and_store(&engine, &state).await {
                        engine.log_tagged(
                            common::LogLevel::Error,
                            &common::instance_log_tag(
                                "certificate-provider",
                                &state.options.provider_type,
                                &state.options.tag,
                            ),
                            format!(
                                "certificate-provider/acme[{}]: obtain certificate: {error}",
                                state.options.tag
                            ),
                        );
                    }
                });
            }
            spawn_renewal(self.clone(), state);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_jwk_thumbprint_and_pem_roundtrip() {
        for kind in [
            KeyKind::Ed25519,
            KeyKind::P256,
            KeyKind::P384,
            KeyKind::Rsa2048,
        ] {
            let key = SigningKey::generate(kind).unwrap();
            assert_eq!(key.kind, kind);
            let jwk = key.jwk();
            assert!(jwk["kty"].is_string());
            assert_eq!(key.thumbprint().len(), 43);
            let signature = key.sign_jws(b"hello").unwrap();
            match kind {
                KeyKind::Ed25519 => assert_eq!(signature.len(), 64),
                KeyKind::P256 => assert_eq!(signature.len(), 64),
                KeyKind::P384 => assert_eq!(signature.len(), 96),
                _ => assert_eq!(signature.len(), 256),
            }
            let restored = SigningKey::from_pem(&key.to_pem()).unwrap();
            assert_eq!(restored.thumbprint(), key.thumbprint());
            // CSR carries SANs and verifies through rcgen.
            let csr = build_csr(
                &key,
                &["example.test".to_string(), "203.0.113.7".to_string()],
            )
            .unwrap();
            let parsed = rcgen::CertificateSigningRequestParams::from_der(
                &rustls::pki_types::CertificateSigningRequestDer::from(csr),
            )
            .unwrap();
            assert_eq!(parsed.params.subject_alt_names.len(), 2);
        }
    }

    #[test]
    fn tls_alpn_challenge_certificate_shape() {
        let certified = tls_alpn_challenge_cert("example.test", "tok.thumbprint").unwrap();
        let leaf = parse_leaf(certified.cert[0].as_ref()).unwrap();
        assert_eq!(leaf.dns_names, ["example.test"]);
        let (_, cert) = x509_parser::parse_x509_certificate(certified.cert[0].as_ref()).unwrap();
        let ext = cert
            .extensions()
            .iter()
            .find(|ext| ext.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("acmeIdentifier extension");
        assert!(ext.critical);
        let (_, content, _) = der_read(ext.value).unwrap();
        assert_eq!(content, sha256(b"tok.thumbprint").as_slice());
    }

    #[test]
    fn renewal_window_and_rfc3339() {
        let leaf = LeafInfo {
            not_before: 0,
            not_after: 90 * 86400,
            dns_names: vec![],
            ip_names: vec![],
            common_name: String::new(),
            public_key_oid: vec![],
            serial_der: vec![],
        };
        assert_eq!(renew_before(&leaf), 30 * 86400);
        assert!(!should_renew(&leaf, 59 * 86400));
        assert!(should_renew(&leaf, 60 * 86400));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339("2026-12-20T17:00:00+08:00"),
            parse_rfc3339("2026-12-20T09:00:00Z")
        );
        assert!(name_matches("*.example.test", "a.example.test"));
        assert!(!name_matches("*.example.test", "a.b.example.test"));
        assert!(!name_matches("*.example.test", "example.test"));
    }

    /// Origin CA wire: CSR + Bearer auth + envelope parsing +
    /// issued-certificate matching (service/origin_ca).
    #[tokio::test]
    async fn origin_ca_obtain_against_mock() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let server_cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .self_signed(&server_key)
            .unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(
                server_cert.der().to_vec(),
            )],
            rustls::pki_types::PrivateKeyDer::try_from(server_key.serialize_der()).unwrap(),
        )
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_auth = Arc::new(Mutex::new(String::new()));
        {
            let seen_auth = seen_auth.clone();
            let ca_key_pem = ca_key.serialize_pem();
            common::spawn_scoped(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = stream.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                for line in head.lines() {
                    if line.to_ascii_lowercase().starts_with("authorization:") {
                        *seen_auth.lock().unwrap() = line.to_string();
                    }
                }
                let content_length: usize = head
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + content_length {
                    let n = stream.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                }
                let request: Value = serde_json::from_slice(&buf[head_end..]).unwrap();
                assert_eq!(request["hostnames"][0], "example.test");
                assert_eq!(request["request_type"], "origin-ecc");
                assert_eq!(request["requested_validity"], 90);
                let csr = rcgen::CertificateSigningRequestParams::from_pem(
                    request["csr"].as_str().unwrap(),
                )
                .unwrap();
                let ca_key = rcgen::KeyPair::from_pem(&ca_key_pem).unwrap();
                let ca = rcgen::CertificateParams::from_ca_cert_pem(&ca_pem)
                    .unwrap()
                    .self_signed(&ca_key)
                    .unwrap();
                let leaf = csr.signed_by(&ca, &ca_key).unwrap();
                let body = json!({
                    "success": true,
                    "errors": [],
                    "result": {"certificate": format!("{}{}", leaf.pem(), ca_pem)},
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            });
        }
        let options = option::parse(
            r#"{"log":{"disabled":true},
                "certificate_providers":[{
                  "type":"cloudflare-origin-ca","tag":"o",
                  "domain":["example.test"],"api_token":"test-token",
                  "request_type":"origin-ecc","requested_validity":90,
                  "http_client":{"version":1,"tls":{"insecure":true}}}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        let engine = Arc::new(Engine::new(options));
        let provider = engine.options.certificate_providers[0].clone();
        let transport = engine
            .resolve_http_client_direct(&provider.http_client)
            .unwrap();
        let state = Arc::new(ProviderState {
            storage: ProviderStorage::new(&provider),
            options: provider,
            transport,
            current: RwLock::new(None),
            leaf: RwLock::new(None),
            challenge_certs: RwLock::new(HashMap::new()),
            http_tokens: Arc::new(Mutex::new(HashMap::new())),
            listeners_started: Mutex::new(false),
            ari_renew_at: Mutex::new(None),
        });
        let (cert_pem, key_pem) = origin_ca_obtain_at(
            &engine,
            &state,
            &format!("https://{addr}/client/v4/certificates"),
        )
        .await
        .unwrap();
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(seen_auth.lock().unwrap().contains("Bearer test-token"));
    }
}
