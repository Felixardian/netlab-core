//! Hand-written TLS 1.3 client used for uTLS fingerprints and
//! REALITY (official: `common/tls/utls_client.go`,
//! `common/tls/reality_client.go`, which drive metacubex/utls).
//!
//! Why hand-written: rustls cannot shape the ClientHello (cipher /
//! extension order, GREASE, session ID), which both uTLS mimicry
//! and REALITY session-ID authentication require. This is the same
//! approach already used for ShadowTLS v3
//! (`crates/proto/src/outbound/shadowtls_v3.rs`), generalized here.
//!
//! Plain uTLS and REALITY fingerprint shapes are catalogue-driven
//! (utls_catalog parrots via hello::parrot_shape, batch 2):
//! cipher-suite list/order, supported groups, signature
//! algorithms, extension set/order, GREASE positions, ALPN
//! defaults, ALPS, compress_certificate and padding match
//! the parrot modulo the registered deviations in
//! utls_matrix. Only Vision without REALITY keeps legacy shapes.
//! Deviations from uTLS include the following.
//! - TLS 1.3 only; a TLS 1.2-only server is rejected (utls parrots
//!   also offer TLS 1.2). HelloRetryRequest (RFC 8446 4.1.4) is
//!   answered for every generatable group (x25519, X25519MLKEM768,
//!   secp256r1/384r1/521r1) and for cookie-only retries: the
//!   second ClientHello is derived from the first one's bytes
//!   (only key_share/cookie/padding change), so GREASE values,
//!   extension order and the GREASE ECH payload cannot drift
//!   between the two hellos (illegalClientHelloChange). Under
//!   REALITY the session-ID authentication is re-sealed over
//!   the second hello with the same auth key/plaintext and the
//!   x25519 share is retained next to a non-x25519 selected
//!   share, so a REALITY-aware server can still authenticate
//!   (official uTLS keeps the first hello's sealed session ID
//!   and fails verification after HRR; X2). A second
//!   HelloRetryRequest aborts, as RFC 8446 requires. Chrome shapes
//!   send a real X25519MLKEM768 key share (draft-ietf-tls-
//!   ecdhe-mlkem: ek||x25519pk, ct||x25519pk, ss=mlkem||x25519),
//!   before X25519. Profiles without this offer keep their own share list.
//! - No PSK/session resumption (chrome_psk* shapes omit the PSK
//!   extension). Verified TCP Chrome and Firefox support static ECH. Other shapes
//!   retain catalogue GREASE. No delegated credentials /
//!   record-size-limit handling beyond advertising, extension
//!   payloads for SCT/OCSP/status_request are the common forms.
//! - compress_certificate (27) follows the parrot catalogue
//!   on the uTLS and REALITY paths and zlib/brotli/zstd
//!   CompressedCertificate decompression is wired
//!   (client.rs), so no advertised algorithm can break the
//!   handshake. Vision alone retains the previous omission.
//! - `random` picks chrome/firefox/safari at process start like
//!   official; `randomized` generates a process-wide weighted template
//!   within this backend's version, cipher and signature policy.
//!
//! Profile tables, GREASE ECH and Chrome extension shuffle
//! follow meow-rs reality_hello.rs principles; the unified
//! X25519 key across standalone/hybrid shares and REALITY auth
//! follows the clash-rs rustls fork (oxi-proxy/rustls
//! client/reality.rs). Principles borrowed, code independent.
//!
//! REALITY follows reality_client.go for authentication, except
//! ClientVer: session ID plaintext [26,10,31,0,unix32,shortID8]
//! (current Xray client version, meow-rs principle; sing-box
//! writes 1.8.2 and minClientVer-enforcing servers divert it),
//! sealed with
//! AES-256-GCM under HKDF-SHA256(ECDH(client x25519, server
//! public_key), salt=clientRandom[:20], info="REALITY"), nonce
//! clientRandom[20:32], AAD = ClientHello with zeroed session ID.
//! Certificate verification: ed25519 leaf whose signature equals
//! HMAC-SHA512(authKey, publicKey) is REALITY-verified; otherwise
//! normal chain+name verification runs and the connection is
//! rejected as unverified (official additionally fires a fallback
//! HTTPS request before returning the error; omitted here).
//! REALITY requires the x25519 key share, so it is always sent.
//!
//! Diagnostics (honk A6, principle only): ServerHello parsing
//! classifies HelloRetryRequest apart from the final
//! ServerHello (`ServerHelloKind`), and REALITY mask/auth
//! failures are classified and counted (`RealityFailure`)
//! without changing wire behaviour — a failed client still
//! errors, a failed server auth still splices to the dest
//! (mask) exactly as before; only the internal error label
//! and counters say why.

use common::TlsOptions;
use common::{msg, BoxStream, CoreError};
use sha2::Digest as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
mod hello;
#[allow(unused_imports)]
pub use hello::*;
mod cert_verify;
#[allow(unused_imports)]
pub use cert_verify::*;
mod client;
#[allow(unused_imports)]
pub use client::*;
mod reality;
#[allow(unused_imports)]
pub use reality::*;

pub(crate) const HANDSHAKE: u8 = 22;
pub(crate) const APPLICATION_DATA: u8 = 23;
pub(crate) const ALERT: u8 = 21;
pub(crate) const CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const MAX_PLAINTEXT: usize = 16384;

pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Suite {
    Aes128Sha256,
    Aes256Sha384,
    ChaChaSha256,
}

impl Suite {
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128Sha256),
            0x1302 => Some(Self::Aes256Sha384),
            0x1303 => Some(Self::ChaChaSha256),
            _ => None,
        }
    }
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Aes128Sha256 => "TLS_AES_128_GCM_SHA256",
            Self::Aes256Sha384 => "TLS_AES_256_GCM_SHA384",
            Self::ChaChaSha256 => "TLS_CHACHA20_POLY1305_SHA256",
        }
    }
    pub fn hash_len(&self) -> usize {
        match self {
            Self::Aes256Sha384 => 48,
            _ => 32,
        }
    }
    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Sha256 => 16,
            _ => 32,
        }
    }
    pub fn hash(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256Sha384 => sha2::Sha384::digest(data).to_vec(),
            _ => sha2::Sha256::digest(data).to_vec(),
        }
    }
    pub(crate) fn hmac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256Sha384 => hmac::<sha2::Sha384>(key, data, 128),
            _ => hmac::<sha2::Sha256>(key, data, 64),
        }
    }
    pub fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        self.hmac(salt, ikm)
    }
    fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut t: Vec<u8> = Vec::new();
        let mut counter = 1u8;
        while out.len() < len {
            let mut data = t.clone();
            data.extend_from_slice(info);
            data.push(counter);
            t = self.hmac(prk, &data);
            out.extend_from_slice(&t);
            counter += 1;
        }
        out.truncate(len);
        out
    }
    pub fn expand_label(&self, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
        let full_label = format!("tls13 {label}");
        let mut info = Vec::new();
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push(full_label.len() as u8);
        info.extend_from_slice(full_label.as_bytes());
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        self.hkdf_expand(secret, &info, len)
    }
    pub(crate) fn derive_secret(&self, secret: &[u8], label: &str, transcript: &[u8]) -> Vec<u8> {
        self.expand_label(secret, label, &self.hash(transcript), self.hash_len())
    }
    pub(crate) fn aead(
        &self,
        key: &[u8],
        iv: &[u8],
        seq: u64,
        aad: &[u8],
        data: &[u8],
        encrypt: bool,
    ) -> Result<Vec<u8>, CoreError> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(iv);
        for (i, b) in seq.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        let payload = Payload { msg: data, aad };
        let result = match self {
            Self::Aes128Sha256 => {
                let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).unwrap();
                if encrypt {
                    cipher.encrypt((&nonce).into(), payload)
                } else {
                    cipher.decrypt((&nonce).into(), payload)
                }
            }
            Self::Aes256Sha384 => {
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).unwrap();
                if encrypt {
                    cipher.encrypt((&nonce).into(), payload)
                } else {
                    cipher.decrypt((&nonce).into(), payload)
                }
            }
            Self::ChaChaSha256 => {
                let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).unwrap();
                if encrypt {
                    cipher.encrypt((&nonce).into(), payload)
                } else {
                    cipher.decrypt((&nonce).into(), payload)
                }
            }
        };
        result.map_err(|_| msg("tls13: record decryption failed"))
    }
}

pub(crate) fn hmac<D: sha2::Digest>(key: &[u8], data: &[u8], block: usize) -> Vec<u8> {
    let mut kb = vec![0u8; block];
    if key.len() > block {
        let hashed = D::digest(key);
        kb[..hashed.len()].copy_from_slice(&hashed);
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut inner = D::new();
    inner.update(kb.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = D::new();
    outer.update(kb.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner_hash);
    outer.finalize().to_vec()
}

/// HKDF-SHA256 expand (REALITY auth key, RFC 5869).
fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let prk = hmac::<sha2::Sha256>(salt, ikm, 64);
    let mut out = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut data = t.clone();
        data.extend_from_slice(info);
        data.push(counter);
        t = hmac::<sha2::Sha256>(&prk, &data, 64);
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(len);
    out
}

pub(crate) struct Reader<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        let slice = self
            .data
            .get(self.pos..self.pos + n)
            .ok_or_else(|| msg("tls13: truncated handshake"))?;
        self.pos += n;
        Ok(slice)
    }
    pub fn u8(&mut self) -> Result<u8, CoreError> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, CoreError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn vec8(&mut self) -> Result<&'a [u8], CoreError> {
        let len = self.u8()? as usize;
        self.take(len)
    }
    pub fn vec16(&mut self) -> Result<&'a [u8], CoreError> {
        let len = self.u16()? as usize;
        self.take(len)
    }
    pub fn vec24(&mut self) -> Result<&'a [u8], CoreError> {
        let b = self.take(3)?;
        let len = u32::from_be_bytes([0, b[0], b[1], b[2]]) as usize;
        self.take(len)
    }
}

// ---- ClientHello shapes (utls parrot approximation) ----

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// ECHConfigList parsing (common/tls/ech_shared.go marshalECHConfig
/// inverse): validates structure and returns (config_id,
/// public_name, kem_id). Backend-specific selection follows this syntax check.
pub fn parse_ech_config_list(data: &[u8]) -> Result<Vec<(u8, String, u16)>, CoreError> {
    let mut reader = Reader::new(data);
    let list = reader.vec16()?.to_vec();
    let mut lr = Reader::new(&list);
    let mut out = Vec::new();
    while lr.pos < list.len() {
        let version = lr.u16()?;
        if version != 0xfe0d {
            return Err(msg(format!(
                "ech: unsupported config version {version:#06x}"
            )));
        }
        let contents = lr.vec16()?.to_vec();
        let mut cr = Reader::new(&contents);
        let config_id = cr.u8()?;
        let kem_id = cr.u16()?;
        let _public_key = cr.vec16()?;
        let cipher_suites = cr.vec16()?;
        if cipher_suites.len() % 4 != 0 || cipher_suites.is_empty() {
            return Err(msg("ech: invalid cipher suites"));
        }
        let _max_name_len = cr.u8()?;
        let public_name = cr.vec8()?;
        let public_name =
            String::from_utf8(public_name.to_vec()).map_err(|_| msg("ech: invalid public_name"))?;
        let _extensions = cr.vec16()?;
        out.push((config_id, public_name, kem_id));
    }
    if out.is_empty() {
        return Err(msg("ech: empty config list"));
    }
    Ok(out)
}

#[cfg(test)]
mod grease_tests {
    use super::*;

    fn ext_data(hello: &[u8], want: u16) -> Option<&[u8]> {
        // hello: type(1) len(3) version(2) random(32) sid(1+32)
        // ciphers(2+n) compression(1+n) extensions(2+n)
        let mut pos = 4 + 2 + 32;
        pos += 1 + hello[pos] as usize;
        let cipher_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
        pos += 2 + cipher_len;
        pos += 1 + hello[pos] as usize;
        let ext_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
        pos += 2;
        let end = pos + ext_len;
        while pos + 4 <= end {
            let ty = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
            let len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
            if ty == want {
                return Some(&hello[pos + 4..pos + 4 + len]);
            }
            pos += 4 + len;
        }
        None
    }

    #[test]
    fn grease_group_matches_supported_groups_and_key_share() {
        for fingerprint in ["chrome", "safari", "firefox", "ios", "edge"] {
            let shape = shape_for(fingerprint);
            if !shape.grease() {
                continue;
            }
            let shares: Vec<KeyShare> = shape
                .share_groups()
                .iter()
                .map(|g| gen_key_share(*g).unwrap())
                .collect();
            let tls = TlsOptions::default();
            for _ in 0..8 {
                let (hello, _) =
                    build_client_hello(&tls, "example.com", &shape, &shares, &[0u8; 32]);
                let groups = ext_data(&hello, 10).expect("supported_groups");
                let group_grease = u16::from_be_bytes([groups[2], groups[3]]);
                let key_share = ext_data(&hello, 51).expect("key_share");
                let share_grease = u16::from_be_bytes([key_share[2], key_share[3]]);
                assert_eq!(group_grease, share_grease, "fingerprint {fingerprint}");
                assert_eq!(group_grease & 0x0f0f, 0x0a0a);
            }
        }
    }

    #[test]
    fn secp521r1_key_share_agrees() {
        // Firefox/Safari shapes advertise group 25; a server
        // selecting it via HelloRetryRequest must get a real
        // share and a matching ECDH secret.
        for fingerprint in ["firefox", "safari"] {
            assert!(shape_for(fingerprint).groups.contains(&25));
        }
        let client = gen_key_share(25).unwrap();
        let server = gen_key_share(25).unwrap();
        assert_eq!(client.public.len(), 133);
        let client_public = client.public.clone();
        let server_public = server.public.clone();
        let client_secret = client.agree(&server_public).unwrap();
        let server_secret = server.agree(&client_public).unwrap();
        assert_eq!(client_secret.len(), 66);
        assert_eq!(client_secret, server_secret);
        assert!(gen_key_share(25).unwrap().agree(&[4u8; 133]).is_err());
    }

    #[test]
    fn chrome_hello_has_grease_ech_alps_and_unified_reality_key() {
        let shape = shape_for("chrome");
        let secret = [7u8; 32];
        let shares = vec![
            gen_key_share_with_x25519(4588, Some(secret)).unwrap(),
            gen_key_share_with_x25519(29, Some(secret)).unwrap(),
        ];
        // Same X25519 public key in hybrid half and standalone.
        assert_eq!(&shares[0].public[1184..], &shares[1].public[..]);
        let tls = TlsOptions::default();
        let (hello, _) = build_client_hello(&tls, "example.com", &shape, &shares, &[0u8; 32]);
        let ech = ext_data(&hello, 65037).expect("GREASE ECH extension");
        assert_eq!(ech[0], 0, "outer hello type");
        assert!(ech.len() > 42, "grease ech payload present");
        assert_eq!(
            ext_data(&hello, 17513).expect("ALPS"),
            &[0, 3, 2, b'h', b'2']
        );
        assert_eq!(ext_data(&hello, 11).expect("point formats"), &[1, 0]);
    }
    #[test]
    fn hello_retry_hello_preserves_grease_order_and_reseals_reality() {
        // CH1: chrome shape (GREASE + shuffle + GREASE ECH).
        let shape = shape_for("chrome");
        let secret = [9u8; 32];
        let shares = vec![
            gen_key_share_with_x25519(4588, Some(secret)).unwrap(),
            gen_key_share_with_x25519(29, Some(secret)).unwrap(),
        ];
        let tls = TlsOptions::default();
        let (mut hello1, random) =
            build_client_hello(&tls, "example.com", &shape, &shares, &[0u8; 32]);
        // Seal a REALITY session ID over CH1.
        let auth_key = [0xabu8; 32];
        let plain = [7u8; 16];
        let seal = |hello: &mut Vec<u8>| {
            hello[39..71].fill(0);
            use aes_gcm::aead::{Aead, KeyInit, Payload};
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&auth_key).unwrap();
            let sealed = cipher
                .encrypt(
                    (&random[20..32]).into(),
                    Payload {
                        msg: &plain,
                        aad: hello,
                    },
                )
                .unwrap();
            hello[39..71].copy_from_slice(&sealed);
        };
        seal(&mut hello1);
        // HRR selects secp256r1 + cookie; CH2 keeps the
        // x25519 share for REALITY auth.
        let p256 = gen_key_share(23).unwrap();
        let entries = vec![
            (23u16, p256.public.clone()),
            (29u16, shares[1].public.clone()),
        ];
        let mut hello2 = hello_retry_hello(&hello1, &entries, Some(b"cookie-value"), true).unwrap();
        seal(&mut hello2);
        // Random identical, extension order identical except
        // key_share replaced, padding dropped, cookie appended.
        assert_eq!(&hello1[6..38], &hello2[6..38]);
        let ext_types = |hello: &[u8]| -> Vec<u16> {
            let mut pos = 4 + 2 + 32;
            pos += 1 + hello[pos] as usize;
            let cipher_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
            pos += 2 + cipher_len;
            pos += 1 + hello[pos] as usize;
            let ext_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
            pos += 2;
            let end = pos + ext_len;
            let mut types = Vec::new();
            while pos + 4 <= end {
                types.push(u16::from_be_bytes([hello[pos], hello[pos + 1]]));
                let len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
                pos += 4 + len;
            }
            types
        };
        let types1: Vec<u16> = ext_types(&hello1)
            .into_iter()
            .filter(|t| *t != 21)
            .collect();
        let mut types2 = ext_types(&hello2);
        assert_eq!(types2.pop(), Some(44), "cookie appended");
        assert_eq!(types1, types2, "extension order/GREASE preserved");
        // GREASE ECH payload byte-identical.
        assert_eq!(
            ext_data(&hello1, 65037).unwrap(),
            ext_data(&hello2, 65037).unwrap()
        );
        // Key share: GREASE entry first, then selected, then x25519.
        let ks = ext_data(&hello2, 51).unwrap();
        let list_len = u16::from_be_bytes([ks[0], ks[1]]) as usize;
        let mut pos = 2;
        let mut groups = Vec::new();
        while pos < 2 + list_len {
            groups.push(u16::from_be_bytes([ks[pos], ks[pos + 1]]));
            let len = u16::from_be_bytes([ks[pos + 2], ks[pos + 3]]) as usize;
            pos += 4 + len;
        }
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0] & 0x0f0f, 0x0a0a, "GREASE share preserved");
        assert_eq!(&groups[1..], &[23, 29]);
        // Re-sealed session ID opens under the same auth key
        // with CH2 (zeroed) as AAD.
        let mut aad = hello2.clone();
        aad[39..71].fill(0);
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&auth_key).unwrap();
        let opened = cipher
            .decrypt(
                (&random[20..32]).into(),
                Payload {
                    msg: &hello2[39..71],
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(opened, plain);
    }

    #[test]
    fn cookie_only_hrr_parses_without_key_share() {
        // HRR ServerHello with only supported_versions + cookie.
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&HRR_RANDOM);
        body.push(32);
        body.extend_from_slice(&[5u8; 32]);
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(0);
        let mut exts = Vec::new();
        ext(&mut exts, 43, &[0x03, 0x04]);
        let mut cookie = (3u16).to_be_bytes().to_vec();
        cookie.extend_from_slice(b"abc");
        ext(&mut exts, 44, &cookie);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut message = vec![2u8];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        let (_, _, group, share, kind, cookie, _) = parse_server_hello(&message).unwrap();
        assert_eq!(kind, ServerHelloKind::HelloRetryRequest);
        assert_eq!(group, 0, "cookie-only HRR has no selected group");
        assert!(share.is_empty());
        assert_eq!(cookie.as_deref(), Some(b"abc".as_slice()));
    }

    #[test]
    fn server_hello_suite_classification_by_supported_versions() {
        // 0xC02B is a TLS 1.2 suite: classification depends
        // on supported_versions, parsed before the suite.
        fn hello(suite: u16, tls13: Option<bool>) -> Vec<u8> {
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(&[7u8; 32]);
            body.push(0); // session id
            body.extend_from_slice(&suite.to_be_bytes());
            body.push(0);
            if let Some(tls13) = tls13 {
                let mut exts = Vec::new();
                if tls13 {
                    ext(&mut exts, 43, &[0x03, 0x04]);
                    let mut ks = 29u16.to_be_bytes().to_vec();
                    ks.extend_from_slice(&32u16.to_be_bytes());
                    ks.extend_from_slice(&[1u8; 32]);
                    ext(&mut exts, 51, &ks);
                }
                body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                body.extend_from_slice(&exts);
            }
            let mut message = vec![2u8];
            message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            message.extend_from_slice(&body);
            message
        }
        // TLS 1.2 suite, no 1.3 declared (with and without
        // an extensions field): version mismatch, not an
        // unsupported suite.
        for tls13 in [Some(false), None] {
            let err = parse_server_hello(&hello(0xc02b, tls13)).unwrap_err();
            assert!(err.to_string().contains("negotiated TLS 1.2"), "{err}");
        }
        // Declares 1.3 but selects a 1.2 suite: inconsistency.
        let err = parse_server_hello(&hello(0xc02b, Some(true))).unwrap_err();
        assert!(err.to_string().contains("protocol inconsistency"), "{err}");
        // Unknown suite with 1.3 declared / without.
        let err = parse_server_hello(&hello(0x9999, Some(true))).unwrap_err();
        assert!(err.to_string().contains("unknown/unsupported"), "{err}");
        let err = parse_server_hello(&hello(0x9999, Some(false))).unwrap_err();
        assert!(err.to_string().contains("unknown cipher suite"), "{err}");
        // Valid 1.3 selection still parses.
        assert!(parse_server_hello(&hello(0x1301, Some(true))).is_ok());
    }

    #[tokio::test]
    async fn hrr_against_p256_only_server() {
        // Server accepts only secp256r1 shares; the chrome
        // hello sends X25519MLKEM768+x25519, so the server
        // must HelloRetryRequest for P-256 and the client
        // answers with a derived CH2.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server_tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            curve_preferences: vec!["P256".into()],
            ..Default::default()
        };
        let server_config = crate::tls::tls_server_config(&server_tls, &["h2"]).unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (mut stream, _) =
                crate::tls::tls_accept_alpn(Box::pin(server_io), server_config, None)
                    .await
                    .unwrap();
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
        });
        let client_tls = TlsOptions {
            enabled: true,
            insecure: true,
            utls: Some(common::UtlsOptions {
                enabled: true,
                fingerprint: "chrome".into(),
            }),
            ..Default::default()
        };
        let mut stream = crate::tls::tls_wrap(Box::pin(client_io), &client_tls, "localhost")
            .await
            .unwrap();
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        stream.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        server.await.unwrap();
    }

    fn b64(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in data.chunks(3) {
            let n = c.iter().fold(0u32, |a, b| (a << 8) | *b as u32) << (8 * (3 - c.len()));
            for i in 0..4 {
                out.push(if i <= c.len() {
                    T[(n >> (18 - 6 * i)) as usize & 63] as char
                } else {
                    '='
                });
            }
        }
        out
    }

    #[tokio::test]
    async fn insecure_plus_pin_still_verifies_certificate_verify() {
        // Correct pin + correct CV signature passes even with
        // insecure (chain trust waived, key possession not).
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pin = b64(&sha256_hex(cert.cert.der()));
        let server_tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ..Default::default()
        };
        let server_config = crate::tls::tls_server_config(&server_tls, &["h2"]).unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let _ = crate::tls::tls_accept_alpn(Box::pin(server_io), server_config, None).await;
        });
        let client_tls = TlsOptions {
            enabled: true,
            insecure: true,
            certificate_sha256: vec![pin],
            utls: Some(common::UtlsOptions {
                enabled: true,
                fingerprint: "chrome".into(),
            }),
            ..Default::default()
        };
        crate::tls::tls_wrap(Box::pin(client_io), &client_tls, "localhost")
            .await
            .unwrap();
        server.abort();
    }

    #[test]
    fn wrong_or_missing_cv_signature_rejected() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certs = vec![cert.cert.der().to_vec()];
        // Wrong signature and empty (missing) signature both
        // fail verify_cv_signature regardless of insecure/pin;
        // the dial path now always calls it (non-REALITY) and
        // errors on Finished without CertificateVerify.
        for sig in [&[0u8; 64][..], &[][..]] {
            assert!(verify_cv_signature(
                &certs,
                0x0403,
                sig,
                b"transcript",
                Suite::Aes128Sha256,
                false
            )
            .is_err());
        }
    }

    #[tokio::test]
    async fn second_hello_retry_request_aborts() {
        // Fake server: HRR (cookie) twice. The client must
        // abort on the second instead of looping.
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            for _ in 0..2 {
                // The uTLS client may split the ClientHello
                // across records (first record can be 1 byte);
                // accumulate records until the full handshake
                // message (4-byte header + body) has arrived.
                let mut payload = Vec::new();
                loop {
                    let mut header = [0u8; 5];
                    server_io.read_exact(&mut header).await.unwrap();
                    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                    let mut record = vec![0u8; len];
                    server_io.read_exact(&mut record).await.unwrap();
                    if header[0] != HANDSHAKE {
                        // ChangeCipherSpec etc.: not part of
                        // the ClientHello message.
                        continue;
                    }
                    payload.extend_from_slice(&record);
                    if payload.len() >= 4 {
                        let body_len =
                            u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
                        if payload.len() >= 4 + body_len {
                            break;
                        }
                    }
                }
                // Echo the session ID (offset 39 in message).
                let mut body = vec![0x03, 0x03];
                body.extend_from_slice(&HRR_RANDOM);
                body.push(32);
                body.extend_from_slice(&payload[39..71]);
                body.extend_from_slice(&0x1301u16.to_be_bytes());
                body.push(0);
                let mut exts = Vec::new();
                ext(&mut exts, 43, &[0x03, 0x04]);
                let mut cookie = (3u16).to_be_bytes().to_vec();
                cookie.extend_from_slice(b"abc");
                ext(&mut exts, 44, &cookie);
                body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                body.extend_from_slice(&exts);
                let mut message = vec![2u8];
                message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
                message.extend_from_slice(&body);
                let mut record = vec![HANDSHAKE, 0x03, 0x03];
                record.extend_from_slice(&(message.len() as u16).to_be_bytes());
                record.extend_from_slice(&message);
                server_io.write_all(&record).await.unwrap();
            }
        });
        let client_tls = TlsOptions {
            enabled: true,
            insecure: true,
            utls: Some(common::UtlsOptions {
                enabled: true,
                fingerprint: "chrome".into(),
            }),
            ..Default::default()
        };
        let err = match crate::tls::tls_wrap(Box::pin(client_io), &client_tls, "localhost").await {
            Ok(_) => panic!("second HRR must abort"),
            Err(e) => e.to_string(),
        };
        // Hand-written backend names it; BoringSSL aborts
        // with UNEXPECTED_MESSAGE. Either way it must abort,
        // not loop or time out.
        assert!(
            err.contains("second HelloRetryRequest") || err.contains("UNEXPECTED_MESSAGE"),
            "{err}"
        );
        server.await.unwrap();
    }

    #[test]
    fn compress_certificate_advertised_per_catalogue_and_decodable() {
        // Batch 2: plain uTLS shapes advertise the parrot's
        // compress_certificate algorithms and every one of
        // them decodes (zlib/brotli/zstd); the legacy
        // Vision-only shapes still omit the extension.
        for fingerprint in ["chrome", "edge", "firefox", "safari", "qq"] {
            let tls = TlsOptions {
                enabled: true,
                utls: Some(common::UtlsOptions {
                    enabled: true,
                    fingerprint: fingerprint.into(),
                }),
                ..Default::default()
            };
            let shape = select_shape(&tls, false);
            assert!(
                !shape.compress_certificate.is_empty(),
                "{fingerprint} catalogue shape advertises compress_certificate"
            );
            assert!(shape.has_ext(27), "{fingerprint} extension slot");
            let legacy = shape_for(fingerprint);
            assert!(
                legacy.compress_certificate.is_empty() && !legacy.has_ext(27),
                "{fingerprint} legacy shape omits compress_certificate"
            );
        }
        // Decompression round-trips per algorithm, and an
        // unadvertised algorithm errors explicitly.
        let cert_body = b"\x00\x00\x03abc".to_vec();
        let encode = |algorithm: u16, compressed: Vec<u8>| {
            let mut body = algorithm.to_be_bytes().to_vec();
            body.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
            body.extend_from_slice(&(compressed.len() as u32).to_be_bytes()[1..]);
            body.extend_from_slice(&compressed);
            body
        };
        use std::io::Write as _;
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(&cert_body).unwrap();
        let zlib = zlib.finish().unwrap();
        let mut brotli = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
        brotli.write_all(&cert_body).unwrap();
        let brotli = brotli.into_inner();
        let zstd = zstd::stream::encode_all(&cert_body[..], 3).unwrap();
        for (algorithm, compressed) in [(1u16, zlib), (2, brotli), (3, zstd)] {
            let body = encode(algorithm, compressed);
            assert_eq!(
                decompress_certificate(&body, &[1, 2, 3]).unwrap(),
                cert_body,
                "algorithm {algorithm}"
            );
            assert!(
                decompress_certificate(&body, &[2]).is_err() || algorithm == 2,
                "unadvertised algorithm {algorithm} must error"
            );
        }
    }

    #[test]
    fn empty_certificate_list_errors_not_panics() {
        assert!(verify_cv_signature(
            &[],
            0x0807,
            &[0u8; 64],
            b"transcript",
            Suite::Aes128Sha256,
            false
        )
        .is_err());
        assert!(verify_pinned(&[], &[], &[]).is_err());
        assert!(verify_chain(&TlsOptions::default(), "example.com", &[], &[]).is_err());
    }

    #[tokio::test]
    async fn fragment_plus_tls13_handshake_completes() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server_tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ..Default::default()
        };
        let server_config = crate::tls::tls_server_config(&server_tls, &["h2"]).unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (mut stream, _) =
                crate::tls::tls_accept_alpn(Box::pin(server_io), server_config, None)
                    .await
                    .unwrap();
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
        });
        let client_tls = TlsOptions {
            enabled: true,
            insecure: true,
            fragment: true,
            fragment_fallback_delay: "10ms".into(),
            utls: Some(common::UtlsOptions {
                enabled: true,
                fingerprint: "chrome".into(),
            }),
            ..Default::default()
        };
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            crate::tls::tls_wrap(Box::pin(client_io), &client_tls, "localhost"),
        )
        .await
        .expect("fragment+tls13 handshake must not deadlock")
        .unwrap();
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        stream.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        server.await.unwrap();
    }

    struct WriteTap {
        inner: tokio::io::DuplexStream,
        writes: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }
    impl tokio::io::AsyncRead for WriteTap {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl tokio::io::AsyncWrite for WriteTap {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            match std::pin::Pin::new(&mut self.inner).poll_write(cx, buf) {
                std::task::Poll::Ready(Ok(n)) => {
                    self.writes.lock().unwrap().push(buf[..n].to_vec());
                    std::task::Poll::Ready(Ok(n))
                }
                other => other,
            }
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn ccs_after_server_hello_and_finished_single_write() {
        if cfg!(feature = "boring-utls") {
            return;
        }
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server_tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ..Default::default()
        };
        let server_config = crate::tls::tls_server_config(&server_tls, &["h2"]).unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let _ = crate::tls::tls_accept_alpn(Box::pin(server_io), server_config, None).await;
        });
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let tap = WriteTap {
            inner: client_io,
            writes: writes.clone(),
        };
        let client_tls = TlsOptions {
            enabled: true,
            insecure: true,
            utls: Some(common::UtlsOptions {
                enabled: true,
                fingerprint: "firefox".into(),
            }),
            ..Default::default()
        };
        let _stream = crate::tls::tls_wrap(Box::pin(tap), &client_tls, "localhost")
            .await
            .unwrap();
        let writes = writes.lock().unwrap().clone();
        assert!(writes.len() >= 3, "writes: {:?}", writes.len());
        assert_eq!(writes[0][0], HANDSHAKE, "first write is ClientHello");
        // CCS is its own write, after the (possibly
        // HRR-repeated) ClientHello and before Finished —
        // not piggybacked on the Finished flight.
        let ccs = writes
            .iter()
            .position(|w| w == &vec![CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1])
            .expect("CCS single write after ServerHello");
        assert!(ccs >= 1 && writes[ccs - 1][0] == HANDSHAKE);
        let finished = &writes[ccs + 1];
        assert_eq!(finished[0], APPLICATION_DATA);
        let record_len = u16::from_be_bytes([finished[3], finished[4]]) as usize;
        assert_eq!(finished.len(), 5 + record_len, "Finished single write");
        server.abort();
    }

    #[tokio::test]
    async fn app_bridge_key_update_rotates_read_and_write_keys() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let suite = Suite::Aes128Sha256;
        let client_secret = vec![0x11u8; 32];
        let server_secret = vec![0x22u8; 32];
        let keys = |secret: &[u8]| {
            (
                suite.expand_label(secret, "key", &[], suite.key_len()),
                suite.expand_label(secret, "iv", &[], 12),
            )
        };
        let rotate = |secret: &[u8]| suite.expand_label(secret, "traffic upd", &[], 32);
        let record = |secret: &[u8], seq: u64, content: &[u8], inner_type: u8| {
            let (key, iv) = keys(secret);
            let mut inner = content.to_vec();
            inner.push(inner_type);
            let header = record_header(APPLICATION_DATA, inner.len() + 16);
            let cipher = suite.aead(&key, &iv, seq, &header, &inner, true).unwrap();
            let mut out = header.to_vec();
            out.extend_from_slice(&cipher);
            out
        };
        let (net_app, mut peer) = tokio::io::duplex(64 * 1024);
        let (client_key, client_iv) = keys(&client_secret);
        let (server_key, server_iv) = keys(&server_secret);
        let mut app = app_bridge_with_secrets(
            Box::pin(net_app),
            suite,
            (client_key, client_iv),
            (server_key, server_iv),
            Some(client_secret.clone()),
            Some(server_secret.clone()),
            Vec::new(),
        );
        peer.write_all(&record(&server_secret, 0, b"one", APPLICATION_DATA))
            .await
            .unwrap();
        peer.write_all(&record(&server_secret, 1, &[24, 0, 0, 1, 1], HANDSHAKE))
            .await
            .unwrap();
        let server_secret2 = rotate(&server_secret);
        peer.write_all(&record(&server_secret2, 0, b"two", APPLICATION_DATA))
            .await
            .unwrap();
        let mut buf = [0u8; 6];
        tokio::time::timeout(std::time::Duration::from_secs(5), app.read_exact(&mut buf))
            .await
            .expect("rotated read keys must decrypt")
            .unwrap();
        assert_eq!(&buf, b"onetwo");
        let mut header = [0u8; 5];
        peer.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut payload = vec![0u8; len];
        peer.read_exact(&mut payload).await.unwrap();
        let (key, iv) = keys(&client_secret);
        let plain = suite.aead(&key, &iv, 0, &header, &payload, false).unwrap();
        let (content, inner_type) = strip_inner(&plain).unwrap();
        assert_eq!(inner_type, HANDSHAKE);
        assert_eq!(content, &[24, 0, 0, 1, 0]);
        app.write_all(b"ping").await.unwrap();
        app.flush().await.unwrap();
        peer.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut payload = vec![0u8; len];
        peer.read_exact(&mut payload).await.unwrap();
        let client_secret2 = rotate(&client_secret);
        let (key, iv) = keys(&client_secret2);
        let plain = suite.aead(&key, &iv, 0, &header, &payload, false).unwrap();
        let (content, inner_type) = strip_inner(&plain).unwrap();
        assert_eq!(inner_type, APPLICATION_DATA);
        assert_eq!(content, b"ping");
    }
    #[test]
    fn server_hello_kind_distinguishes_hrr_key_share() {
        fn hello(random: &[u8; 32], key_share: &[u8]) -> Vec<u8> {
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(random);
            body.push(0);
            body.extend_from_slice(&0x1301u16.to_be_bytes());
            body.push(0);
            let mut exts = Vec::new();
            ext(&mut exts, 43, &[0x03, 0x04]);
            ext(&mut exts, 51, key_share);
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
            let mut message = vec![2u8];
            message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            message.extend_from_slice(&body);
            message
        }
        // Real ServerHello: key_share carries group + share.
        let mut ks = 29u16.to_be_bytes().to_vec();
        ks.extend_from_slice(&32u16.to_be_bytes());
        ks.extend_from_slice(&[1u8; 32]);
        let (_, _, group, share, kind, _, _) = parse_server_hello(&hello(&[7u8; 32], &ks)).unwrap();
        assert_eq!(kind, ServerHelloKind::ServerHello);
        assert_eq!(group, 29);
        assert_eq!(share.len(), 32);
        // HRR: same shape, magic random, key_share is only
        // the selected group — classified apart, no share.
        let (_, _, group, share, kind, _, _) =
            parse_server_hello(&hello(&HRR_RANDOM, &23u16.to_be_bytes())).unwrap();
        assert_eq!(kind, ServerHelloKind::HelloRetryRequest);
        assert_eq!(group, 23);
        assert!(share.is_empty());
    }

    #[test]
    fn reality_cert_classification_mask_vs_auth() {
        let auth_key = [6u8; 32];
        let ed_pub = [5u8; 32];
        let signature = hmac::<sha2::Sha512>(&auth_key, &ed_pub, 128);
        let cert = ed25519_cert_der(&ed_pub, &signature);
        assert_eq!(classify_reality_cert(&cert, &auth_key), (true, None));
        // Ed leaf, wrong HMAC: auth mismatch, not mask.
        let forged = ed25519_cert_der(&ed_pub, &[0u8; 64]);
        assert_eq!(
            classify_reality_cert(&forged, &auth_key),
            (false, Some(RealityFailure::AuthMismatch))
        );
        // Non-ed leaf (OID mutated): the mask/dest answered.
        let mut mask_cert = cert.clone();
        let mut i = 0;
        while i + 3 <= mask_cert.len() {
            if mask_cert[i..i + 3] == [0x2b, 0x65, 0x70] {
                mask_cert[i..i + 3].copy_from_slice(&[0x2a, 0x86, 0x48]);
                i += 3;
            } else {
                i += 1;
            }
        }
        assert_eq!(
            classify_reality_cert(&mask_cert, &auth_key),
            (false, Some(RealityFailure::MaskFallback))
        );
        assert_eq!(
            classify_reality_cert(&[1, 2, 3], &auth_key),
            (false, Some(RealityFailure::CertMalformed))
        );
    }

    #[test]
    fn reality_failure_counters_record_by_class() {
        let before = reality_failure_counts()
            .into_iter()
            .find(|(label, _)| *label == "dest-group-unsupported")
            .map(|(_, count)| count)
            .unwrap_or(0);
        record_reality_failure(RealityFailure::DestGroupUnsupported);
        let after = reality_failure_counts()
            .into_iter()
            .find(|(label, _)| *label == "dest-group-unsupported")
            .map(|(_, count)| count)
            .unwrap_or(0);
        assert_eq!(after, before + 1);
        assert_eq!(RealityFailure::MaskFallback.label(), "mask-fallback");
    }

    #[test]
    fn reality_server_auth_failure_classes() {
        let config = RealityServerConfig {
            server_name: "example.com".into(),
            alpn: Vec::new(),
            private_key: [7u8; 32],
            short_ids: vec![[1u8; 8]],
            max_time_difference: Some(std::time::Duration::from_secs(60)),
        };
        let client_secret = x25519_dalek::StaticSecret::from([9u8; 32]);
        let client_pub = x25519_dalek::PublicKey::from(&client_secret);
        let server_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([7u8; 32]));
        let random = [3u8; 32];
        let hello_message = vec![0u8; 100];
        let seal = |plain: &[u8; 16]| -> Vec<u8> {
            let shared = client_secret.diffie_hellman(&server_pub);
            let auth_key = hkdf_sha256(shared.as_bytes(), &random[..20], b"REALITY", 32);
            use aes_gcm::aead::{Aead, KeyInit, Payload};
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&auth_key).unwrap();
            cipher
                .encrypt(
                    (&random[20..32]).into(),
                    Payload {
                        msg: plain,
                        aad: &hello_message,
                    },
                )
                .unwrap()
        };
        let plain = |time: u32, short_id: [u8; 8]| -> [u8; 16] {
            let mut plain = [0u8; 16];
            plain[0] = 26;
            plain[4..8].copy_from_slice(&time.to_be_bytes());
            plain[8..16].copy_from_slice(&short_id);
            plain
        };
        let now = runtime::unix_now_secs() as u32;
        let info = |session_id: Vec<u8>, shares: Vec<(u16, Vec<u8>)>| ClientHelloInfo {
            random,
            session_id,
            server_name: "example.com".into(),
            alpn: Vec::new(),
            key_shares: shares,
        };
        let shares = vec![(29u16, client_pub.as_bytes().to_vec())];
        // Valid auth passes and yields the auth key.
        let good = info(seal(&plain(now, [1u8; 8])), shares.clone());
        assert_eq!(
            authenticate_reality_client(&good, &hello_message, &config)
                .unwrap()
                .len(),
            32
        );
        let class = |info: &ClientHelloInfo| {
            authenticate_reality_client(info, &hello_message, &config).unwrap_err()
        };
        assert_eq!(
            class(&info(seal(&plain(now, [1u8; 8])), Vec::new())),
            RealityFailure::NoAuthShare
        );
        assert_eq!(
            class(&info(
                seal(&plain(now, [1u8; 8])),
                vec![(29u16, vec![0u8; 32])]
            )),
            RealityFailure::ZeroSharedSecret
        );
        let mut wrong_sni = info(seal(&plain(now, [1u8; 8])), shares.clone());
        wrong_sni.server_name = "other.example".into();
        assert_eq!(class(&wrong_sni), RealityFailure::SniMismatch);
        assert_eq!(
            class(&info(vec![0u8; 16], shares.clone())),
            RealityFailure::SessionIdLength
        );
        let mut tampered = seal(&plain(now, [1u8; 8]));
        tampered[0] ^= 1;
        assert_eq!(
            class(&info(tampered, shares.clone())),
            RealityFailure::SessionIdDecrypt
        );
        assert_eq!(
            class(&info(seal(&plain(now - 3600, [1u8; 8])), shares.clone())),
            RealityFailure::TimeSkew
        );
        assert_eq!(
            class(&info(seal(&plain(now, [2u8; 8])), shares)),
            RealityFailure::ShortIdMismatch
        );
    }
}

#[cfg(test)]
mod batch111;
