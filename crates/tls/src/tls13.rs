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
//! Fingerprint shapes approximate the utls parrot ClientHellos:
//! cipher-suite list/order, supported groups, signature algorithms,
//! extension set/order, GREASE (chrome/edge), ALPN defaults and
//! padding. Deviations (explicit, not equivalent to utls):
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
//!   which current XTLS REALITY servers require before X25519.
//! - No PSK/session resumption (chrome_psk* shapes omit the PSK
//!   extension), GREASE ECH only (no real ECH), no delegated credentials /
//!   record-size-limit handling beyond advertising, extension
//!   payloads for SCT/OCSP/status_request are the common forms.
//! - compress_certificate (27) is not advertised: this backend
//!   cannot decode a CompressedCertificate (no brotli/zlib
//!   decoder in the default build), and advertising an
//!   algorithm we cannot decode breaks the handshake against
//!   servers that select it. Chrome/Safari parrots in utls do
//!   advertise it; omitting it is the stated deviation.
//! - `random` picks chrome/firefox/safari at process start like
//!   official; `randomized` shuffles extension order and cipher
//!   order per connection (utls uses weighted generation).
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

pub(crate) const HANDSHAKE: u8 = 22;
pub(crate) const APPLICATION_DATA: u8 = 23;
pub(crate) const ALERT: u8 = 21;
pub(crate) const CHANGE_CIPHER_SPEC: u8 = 20;
const MAX_PLAINTEXT: usize = 16384;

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

#[derive(Clone)]
struct Shape {
    ciphers: Vec<u16>,
    groups: Vec<u16>,
    sigalgs: Vec<u16>,
    /// Extension types in order; payloads built by build_extension.
    extensions: Vec<u16>,
    grease: bool,
    grease_last: bool,
    default_alpn: Vec<String>,
    /// Key-share groups actually sent (subset of groups we can do).
    key_shares: Vec<u16>,
    ec_point_formats: Vec<u8>,
    /// Chrome >= 106 shuffles extension order per hello
    /// (GREASE first/last stay pinned).
    shuffle_extensions: bool,
    /// supported_versions after GREASE.
    versions: Vec<u16>,
    /// GREASE ECH extension (0xfe0d) payload shape:
    /// (aead ids, payload lengths), meow-rs reality_hello
    /// profile tables.
    grease_ech: Option<(Vec<u16>, Vec<u16>)>,
}

fn chrome_shape(pq: bool) -> Shape {
    let _ = pq;
    // Modern Chrome (and current REALITY servers) require the
    // X25519MLKEM768 share first.
    let groups = vec![4588, 29, 23, 24];
    Shape {
        ciphers: vec![
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ],
        groups,
        sigalgs: vec![
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ],
        extensions: vec![
            0,     // server_name
            23,    // extended_master_secret
            65281, // renegotiation_info
            10,    // supported_groups
            11,    // ec_point_formats
            35,    // session_ticket
            16,    // alpn
            5,     // status_request
            13,    // signature_algorithms
            18,    // signed_certificate_timestamp
            51,    // key_share
            43,    // supported_versions
            45,    // psk_key_exchange_modes
            17513, // application_settings (ALPS)
            65037, // GREASE ECH (0xfe0d)
        ],
        grease: true,
        grease_last: true,
        default_alpn: vec!["h2".into(), "http/1.1".into()],
        key_shares: vec![4588, 29],
        ec_point_formats: vec![1, 0],
        shuffle_extensions: true,
        versions: vec![0x0304, 0x0303],
        grease_ech: Some((vec![0x0001], vec![144, 176, 208, 240])),
    }
}

fn firefox_shape() -> Shape {
    Shape {
        ciphers: vec![
            0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
            0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ],
        groups: vec![29, 23, 24, 25, 256, 257],
        sigalgs: vec![
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        ],
        extensions: vec![
            0, 23, 65281, 10, 11, 35, 16, 5, 34, // delegated_credentials
            13, 43, 51, 45, 28, 65037, // record_size_limit, GREASE ECH
        ],
        grease: false,
        grease_last: false,
        default_alpn: vec!["h2".into(), "http/1.1".into()],
        key_shares: vec![29, 23],
        ec_point_formats: vec![1, 0],
        shuffle_extensions: false,
        versions: vec![0x0304, 0x0303],
        grease_ech: Some((vec![0x0001, 0x0003], vec![239])),
    }
}

fn safari_shape(ios: bool) -> Shape {
    // Current Safari hello as sent by official sing-box uTLS
    // (GREASE, X25519MLKEM768 + X25519 shares,
    // application_settings_new; compress_certificate omitted,
    // see module docs). REALITY servers
    // validate hello consistency; the old Safari 16 shape with
    // an injected MLKEM share is rejected.
    let _ = ios;
    Shape {
        ciphers: vec![
            0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
            0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
        ],
        groups: vec![4588, 29, 23, 24, 25],
        sigalgs: vec![
            0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ],
        extensions: vec![0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43],
        grease: true,
        grease_last: true,
        default_alpn: vec!["h2".into(), "http/1.1".into()],
        key_shares: vec![4588, 29],
        ec_point_formats: vec![1, 0],
        shuffle_extensions: false,
        versions: vec![0x0304, 0x0303, 0x0302, 0x0301],
        grease_ech: None,
    }
}

/// Plain (non-fingerprint) hello for kernel_tx/kernel_rx
/// configs without uTLS/REALITY/Vision: this backend is
/// selected only to obtain the traffic secrets kTLS needs
/// (ktls.rs), so the hello stays close to a plain TLS 1.3
/// client (no GREASE, no GREASE ECH, no default ALPN —
/// ALPN comes from config exactly as on the rustls path).
fn plain_shape() -> Shape {
    Shape {
        ciphers: vec![0x1301, 0x1302, 0x1303],
        groups: vec![4588, 29, 23, 24],
        sigalgs: vec![
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ],
        extensions: vec![0, 10, 11, 13, 16, 45, 43, 51],
        grease: false,
        grease_last: false,
        default_alpn: Vec::new(),
        key_shares: vec![4588, 29],
        ec_point_formats: vec![1, 0],
        shuffle_extensions: false,
        versions: vec![0x0304],
        grease_ech: None,
    }
}

fn shape_for(fingerprint: &str) -> Shape {
    match fingerprint {
        "chrome_pq" | "chrome_pq_psk" => chrome_shape(true),
        "chrome" | "chrome_psk" | "chrome_psk_shuffle" | "chrome_padding_psk_shuffle" | "" => {
            chrome_shape(false)
        }
        "edge" => {
            // Edge parrot: Chrome base without extension
            // shuffle or GREASE ECH (meow-rs HelloEdge_85).
            let mut shape = chrome_shape(false);
            shape.shuffle_extensions = false;
            shape.grease_ech = None;
            shape.extensions.retain(|e| *e != 65037);
            shape
        }
        "firefox" => firefox_shape(),
        "safari" => safari_shape(false),
        "ios" => safari_shape(true),
        "android" => Shape {
            // HelloAndroid_11_OkHttp approximation.
            ciphers: vec![
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a,
            ],
            groups: vec![29, 23, 24],
            sigalgs: vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
            ],
            extensions: vec![0, 23, 65281, 10, 11, 35, 16, 5, 13, 43, 51, 45],
            grease: false,
            grease_last: false,
            default_alpn: vec!["h2".into(), "http/1.1".into()],
            key_shares: vec![29, 23],
            ec_point_formats: vec![3, 0, 1, 2],
            shuffle_extensions: false,
            versions: vec![0x0304, 0x0303],
            grease_ech: None,
        },
        "360" | "qq" => Shape {
            // Older Chromium-based parrots: TLS1.3 ciphers first,
            // fewer extensions, no GREASE.
            ciphers: vec![
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
            groups: vec![29, 23, 24],
            sigalgs: vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806],
            extensions: vec![0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 43, 51, 45],
            grease: false,
            grease_last: false,
            default_alpn: vec!["h2".into(), "http/1.1".into()],
            key_shares: vec![29, 23],
            ec_point_formats: vec![3, 0, 1, 2],
            shuffle_extensions: false,
            versions: vec![0x0304, 0x0303],
            grease_ech: None,
        },
        "random" => {
            // Official picks once at init among chrome/firefox/safari.
            use std::sync::OnceLock;
            static PICK: OnceLock<u8> = OnceLock::new();
            match PICK.get_or_init(|| rand_bytes(1)[0] % 3) {
                0 => chrome_shape(false),
                1 => firefox_shape(),
                _ => safari_shape(false),
            }
        }
        "randomized" => {
            let mut shape = chrome_shape(false);
            shuffle(&mut shape.extensions);
            shuffle(&mut shape.ciphers);
            shape
        }
        _ => chrome_shape(false),
    }
}

fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let j = (rand_bytes(1)[0] as usize) % (i + 1);
        v.swap(i, j);
    }
}

fn grease_value() -> u16 {
    let b = rand_bytes(1)[0] & 0xf0 | 0x0a;
    u16::from_be_bytes([b, b])
}

enum SharePrivate {
    // x25519-dalek StaticSecret: REALITY needs the same private key
    // for auth ECDH (server public_key) and TLS key schedule ECDH
    // (server key share); ring ephemeral keys are single-use.
    X25519(x25519_dalek::StaticSecret),
    P256(ring::agreement::EphemeralPrivateKey),
    P384(ring::agreement::EphemeralPrivateKey),
    // Firefox/Safari shapes advertise secp521r1 (25) in
    // supported_groups; the share must actually be
    // generatable (HelloRetryRequest may select it).
    P521(p521::SecretKey),
    X25519MlKem768 {
        dk: ml_kem::DecapsulationKey768,
        x25519: x25519_dalek::StaticSecret,
    },
}

struct KeyShare {
    group: u16,
    private: SharePrivate,
    public: Vec<u8>,
}

#[cfg(test)]
fn gen_key_share(group: u16) -> Result<KeyShare, CoreError> {
    gen_key_share_with_x25519(group, None)
}

/// `x25519_secret`: reuse one X25519 keypair for the standalone
/// share and the X25519MLKEM768 hybrid half (clash-rs rustls
/// fork RealityHybridKeyExchange principle): whichever share a
/// REALITY server authenticates on, it derives the same auth
/// key. meow-rs/uTLS keep the two apart and authenticate on the
/// standalone share; unifying is compatible with both server
/// behaviours.
fn gen_key_share_with_x25519(
    group: u16,
    x25519_secret: Option<[u8; 32]>,
) -> Result<KeyShare, CoreError> {
    match group {
        29 => {
            let mut secret = [0u8; 32];
            match x25519_secret {
                Some(bytes) => secret = bytes,
                None => secret.copy_from_slice(&rand_bytes(32)),
            }
            let private = x25519_dalek::StaticSecret::from(secret);
            let public = x25519_dalek::PublicKey::from(&private).as_bytes().to_vec();
            Ok(KeyShare {
                group,
                private: SharePrivate::X25519(private),
                public,
            })
        }
        23 => {
            let rng = ring::rand::SystemRandom::new();
            let private =
                ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)
                    .map_err(|_| msg("tls13: key generation failed"))?;
            let public = private
                .compute_public_key()
                .map_err(|_| msg("tls13: key generation failed"))?
                .as_ref()
                .to_vec();
            Ok(KeyShare {
                group,
                private: SharePrivate::P256(private),
                public,
            })
        }
        24 => {
            let rng = ring::rand::SystemRandom::new();
            let private =
                ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P384, &rng)
                    .map_err(|_| msg("tls13: key generation failed"))?;
            let public = private
                .compute_public_key()
                .map_err(|_| msg("tls13: key generation failed"))?
                .as_ref()
                .to_vec();
            Ok(KeyShare {
                group,
                private: SharePrivate::P384(private),
                public,
            })
        }
        25 => {
            use p521::elliptic_curve::sec1::ToEncodedPoint;
            let secret = crate::tls::p521_secret().map_err(|e| msg(format!("tls13: {e}")))?;
            let public = secret
                .public_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec();
            Ok(KeyShare {
                group,
                private: SharePrivate::P521(secret),
                public,
            })
        }
        4588 => {
            // draft-ietf-tls-ecdhe-mlkem X25519MLKEM768 client
            // share: ML-KEM-768 encapsulation key || X25519 pk.
            let mut seed = [0u8; 64];
            seed.copy_from_slice(&rand_bytes(64));
            let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(seed));
            use ml_kem::KeyExport as _;
            let mut public = dk.encapsulation_key().to_bytes().to_vec();
            let mut secret = [0u8; 32];
            match x25519_secret {
                Some(bytes) => secret = bytes,
                None => secret.copy_from_slice(&rand_bytes(32)),
            }
            let x25519 = x25519_dalek::StaticSecret::from(secret);
            public.extend_from_slice(x25519_dalek::PublicKey::from(&x25519).as_bytes());
            Ok(KeyShare {
                group,
                private: SharePrivate::X25519MlKem768 { dk, x25519 },
                public,
            })
        }
        other => Err(msg(format!("tls13: unsupported key share group {other}"))),
    }
}

impl KeyShare {
    fn agree(self, peer_public: &[u8]) -> Result<Vec<u8>, CoreError> {
        match self.private {
            SharePrivate::X25519(secret) => {
                let peer: [u8; 32] = peer_public
                    .try_into()
                    .map_err(|_| msg("tls13: bad x25519 key share"))?;
                let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
                if shared.as_bytes() == &[0u8; 32] {
                    return Err(msg("tls13: key agreement failed"));
                }
                Ok(shared.as_bytes().to_vec())
            }
            SharePrivate::P256(private) => ring::agreement::agree_ephemeral(
                private,
                &ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P256, peer_public),
                |secret| secret.to_vec(),
            )
            .map_err(|_| msg("tls13: key agreement failed")),
            SharePrivate::P384(private) => ring::agreement::agree_ephemeral(
                private,
                &ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P384, peer_public),
                |secret| secret.to_vec(),
            )
            .map_err(|_| msg("tls13: key agreement failed")),
            SharePrivate::P521(secret) => {
                let peer = p521::PublicKey::from_sec1_bytes(peer_public)
                    .map_err(|_| msg("tls13: bad secp521r1 key share"))?;
                let shared =
                    p521::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                Ok(shared.raw_secret_bytes().as_slice().to_vec())
            }
            SharePrivate::X25519MlKem768 { dk, x25519 } => {
                // Server share: ML-KEM ciphertext (1088) ||
                // X25519 pk (32); shared = mlkem ss || x25519 ss.
                use ml_kem::Decapsulate as _;
                if peer_public.len() != 1088 + 32 {
                    return Err(msg("tls13: bad X25519MLKEM768 key share"));
                }
                let ct = ml_kem::ml_kem_768::Ciphertext::try_from(&peer_public[..1088])
                    .map_err(|_| msg("tls13: bad ML-KEM ciphertext"))?;
                let mut shared = dk.decapsulate(&ct).to_vec();
                let peer: [u8; 32] = peer_public[1088..].try_into().unwrap();
                let x_shared = x25519.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
                if x_shared.as_bytes() == &[0u8; 32] {
                    return Err(msg("tls13: key agreement failed"));
                }
                shared.extend_from_slice(x_shared.as_bytes());
                Ok(shared)
            }
        }
    }
    fn x25519_secret(&self) -> Option<&x25519_dalek::StaticSecret> {
        match &self.private {
            SharePrivate::X25519(secret) => Some(secret),
            // Hybrid half: same key as the standalone share
            // under REALITY (gen_key_share_with_x25519).
            SharePrivate::X25519MlKem768 { x25519, .. } => Some(x25519),
            _ => None,
        }
    }
}

fn ext(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// One GREASE seed set per ClientHello (uTLS/BoringSSL
/// ssl_grease_* indexes; same model as meow-rs
/// crates/meow-transport/src/reality_hello.rs GreaseValues,
/// MIT, principle only): supported_groups and key_share MUST
/// carry the same group value, otherwise strict servers reject
/// the hello with illegal_parameter (RFC 8446 4.2.8: key_share
/// groups must appear in supported_groups, GREASE included).
#[derive(Clone, Copy)]
struct Grease {
    cipher: u16,
    group: u16,
    extension1: u16,
    extension2: u16,
    version: u16,
}

impl Grease {
    fn new() -> Self {
        let extension1 = grease_value();
        let mut extension2 = grease_value();
        while extension2 == extension1 {
            extension2 = grease_value();
        }
        Self {
            cipher: grease_value(),
            group: grease_value(),
            extension1,
            extension2,
            version: grease_value(),
        }
    }
}

struct HelloContext<'a> {
    server_name: Option<String>,
    alpn: Vec<String>,
    shape: &'a Shape,
    shares: &'a [KeyShare],
    grease: Grease,
}

fn build_extension(ext_type: u16, ctx: &HelloContext) -> Option<Vec<u8>> {
    let shape = ctx.shape;
    match ext_type {
        0 => {
            let name = ctx.server_name.as_ref()?;
            let mut entry = vec![0u8];
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name.as_bytes());
            let mut data = Vec::new();
            data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
            data.extend_from_slice(&entry);
            Some(data)
        }
        5 => Some(vec![1, 0, 0, 0, 0]), // status_request OCSP, empty lists
        10 => {
            let mut list = Vec::new();
            if shape.grease {
                list.extend_from_slice(&ctx.grease.group.to_be_bytes());
            }
            for g in &shape.groups {
                list.extend_from_slice(&g.to_be_bytes());
            }
            let mut data = Vec::new();
            data.extend_from_slice(&(list.len() as u16).to_be_bytes());
            data.extend_from_slice(&list);
            Some(data)
        }
        11 => Some(shape.ec_point_formats.clone()),
        13 => {
            let mut data = Vec::new();
            data.extend_from_slice(&((shape.sigalgs.len() * 2) as u16).to_be_bytes());
            for s in &shape.sigalgs {
                data.extend_from_slice(&s.to_be_bytes());
            }
            Some(data)
        }
        16 => {
            if ctx.alpn.is_empty() {
                return None;
            }
            let mut list = Vec::new();
            for proto in &ctx.alpn {
                list.push(proto.len() as u8);
                list.extend_from_slice(proto.as_bytes());
            }
            let mut data = Vec::new();
            data.extend_from_slice(&(list.len() as u16).to_be_bytes());
            data.extend_from_slice(&list);
            Some(data)
        }
        18 => Some(Vec::new()),                       // SCT
        23 => Some(Vec::new()),                       // extended_master_secret
        28 => Some(0x4001u16.to_be_bytes().to_vec()), // record_size_limit
        34 => {
            // delegated_credentials sigalgs
            let schemes: [u16; 4] = [0x0403, 0x0503, 0x0603, 0x0203];
            let mut data = Vec::new();
            data.extend_from_slice(&((schemes.len() * 2) as u16).to_be_bytes());
            for s in schemes {
                data.extend_from_slice(&s.to_be_bytes());
            }
            Some(data)
        }
        35 => Some(Vec::new()), // session_ticket
        43 => {
            let mut data = vec![0u8]; // length filled below
            if shape.grease {
                data.extend_from_slice(&ctx.grease.version.to_be_bytes());
            }
            for version in &shape.versions {
                data.extend_from_slice(&version.to_be_bytes());
            }
            data[0] = (data.len() - 1) as u8;
            Some(data)
        }
        65037 => {
            // GREASE ECH (draft-ietf-tls-esni): outer hello,
            // HKDF-SHA256, random aead/config_id/enc/payload
            // shaped like the browser profile (meow-rs
            // reality_hello grease_ech_data principle).
            let (aeads, payload_lens) = shape.grease_ech.as_ref()?;
            let pick = |n: usize| (rand_bytes(1)[0] as usize) % n;
            let aead = aeads[pick(aeads.len())];
            let payload_len = payload_lens[pick(payload_lens.len())] as usize;
            let mut data = vec![0u8]; // outer
            data.extend_from_slice(&0x0001u16.to_be_bytes());
            data.extend_from_slice(&aead.to_be_bytes());
            data.push(rand_bytes(1)[0]); // config_id
            data.extend_from_slice(&32u16.to_be_bytes());
            data.extend_from_slice(&rand_bytes(32));
            data.extend_from_slice(&(payload_len as u16).to_be_bytes());
            data.extend_from_slice(&rand_bytes(payload_len));
            Some(data)
        }
        45 => Some(vec![1, 1]), // psk_key_exchange_modes: psk_dhe_ke
        51 => {
            let mut list = Vec::new();
            if shape.grease {
                list.extend_from_slice(&ctx.grease.group.to_be_bytes());
                list.extend_from_slice(&1u16.to_be_bytes());
                list.push(0);
            }
            for share in ctx.shares {
                list.extend_from_slice(&share.group.to_be_bytes());
                list.extend_from_slice(&(share.public.len() as u16).to_be_bytes());
                list.extend_from_slice(&share.public);
            }
            let mut data = Vec::new();
            data.extend_from_slice(&(list.len() as u16).to_be_bytes());
            data.extend_from_slice(&list);
            Some(data)
        }
        17513 => {
            // application_settings (ALPS): Chrome advertises
            // only h2 here, whatever the ALPN list carries.
            Some(vec![0, 3, 2, b'h', b'2'])
        }
        65281 => Some(vec![0]), // renegotiation_info
        _ => None,
    }
}

/// Build ClientHello handshake message. Returns (message, random).
fn build_client_hello(
    tls: &TlsOptions,
    server: &str,
    shape: &Shape,
    shares: &[KeyShare],
    session_id: &[u8; 32],
) -> (Vec<u8>, [u8; 32]) {
    build_client_hello_hrr(tls, server, shape, shares, session_id, None, None)
}

fn build_client_hello_hrr(
    tls: &TlsOptions,
    server: &str,
    shape: &Shape,
    shares: &[KeyShare],
    session_id: &[u8; 32],
    fixed_random: Option<[u8; 32]>,
    cookie: Option<&[u8]>,
) -> (Vec<u8>, [u8; 32]) {
    let mut random = [0u8; 32];
    match fixed_random {
        Some(r) => random = r,
        None => random.copy_from_slice(&rand_bytes(32)),
    }
    let server_name = if tls.disable_sni {
        None
    } else {
        let name = tls
            .server_name
            .clone()
            .unwrap_or_else(|| server.to_string());
        if name.parse::<std::net::IpAddr>().is_ok() {
            None
        } else {
            Some(name)
        }
    };
    let alpn = if tls.alpn.is_empty() {
        shape.default_alpn.clone()
    } else {
        tls.alpn.clone()
    };
    let grease = Grease::new();
    let ctx = HelloContext {
        server_name,
        alpn,
        shape,
        shares,
        grease,
    };
    let mut extensions = Vec::new();
    // First/last GREASE extensions must differ: a duplicate
    // extension type is a fatal alert (uTLS picks distinct
    // values too).
    if shape.grease {
        ext(&mut extensions, grease.extension1, &[]);
    }
    let mut extension_order = shape.extensions.clone();
    if shape.shuffle_extensions {
        // Chrome shuffle pins GREASE (added outside) and the
        // padding extension last (meow-rs profile principle).
        let has_padding = extension_order.contains(&21);
        extension_order.retain(|e| *e != 21);
        shuffle(&mut extension_order);
        if has_padding {
            extension_order.push(21);
        }
    }
    for ext_type in &extension_order {
        if let Some(data) = build_extension(*ext_type, &ctx) {
            ext(&mut extensions, *ext_type, &data);
        }
    }
    if let Some(cookie) = cookie {
        // HRR cookie extension (44): cookie vec16.
        let mut data = (cookie.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(cookie);
        ext(&mut extensions, 44, &data);
    }
    // utls padding extension to 512 when hello would be 256..512.
    let approx = 4 + 2 + 32 + 1 + 32 + 2 + shape.ciphers.len() * 2 + 2 + 2 + extensions.len();
    if (256..512).contains(&approx) {
        let pad = 512 - approx - 4;
        ext(&mut extensions, 21, &vec![0u8; pad]);
    }
    if shape.grease && shape.grease_last {
        ext(&mut extensions, grease.extension2, &[0]);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(session_id);
    let mut ciphers = Vec::new();
    if shape.grease {
        ciphers.extend_from_slice(&grease.cipher.to_be_bytes());
    }
    for c in &shape.ciphers {
        ciphers.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(&ciphers);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut hello = vec![1u8];
    hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hello.extend_from_slice(&body);
    (hello, random)
}

/// Derive the second ClientHello from the first one's bytes
/// for HelloRetryRequest: identical random, session ID,
/// ciphers and extension order/values (GREASE included),
/// except the key_share extension is replaced with
/// `share_entries` (group, public; a GREASE entry present in
/// the first hello is preserved in front), any padding
/// extension is dropped (the length changed) and the HRR
/// cookie extension is appended when the server sent one.
/// Rebuilding from the shape instead would re-randomize
/// GREASE/shuffle/GREASE-ECH, which strict servers reject as
/// an illegal ClientHello change.
fn hello_retry_hello(
    first: &[u8],
    share_entries: &[(u16, Vec<u8>)],
    cookie: Option<&[u8]>,
) -> Result<Vec<u8>, CoreError> {
    let mut r = Reader::new(first);
    if r.u8()? != 1 {
        return Err(msg("tls13: first hello is not a ClientHello"));
    }
    let body = r.vec24()?.to_vec();
    let mut br = Reader::new(&body);
    let prefix_len = 2 + 32;
    br.take(prefix_len)?;
    let session_id = br.vec8()?.to_vec();
    let ciphers = br.vec16()?.to_vec();
    let compression = br.vec8()?.to_vec();
    let head_len = br.pos;
    let extensions = br.vec16()?.to_vec();
    let mut out_exts = Vec::new();
    let mut er = Reader::new(&extensions);
    let mut replaced_share = false;
    while er.pos < extensions.len() {
        let start = er.pos;
        let ext_type = er.u16()?;
        let data = er.vec16()?.to_vec();
        match ext_type {
            51 => {
                replaced_share = true;
                let mut list = Vec::new();
                // Preserve a GREASE key-share entry verbatim.
                let mut lr = Reader::new(&data);
                if let Ok(entries) = lr.vec16() {
                    let entries = entries.to_vec();
                    let mut er2 = Reader::new(&entries);
                    while er2.pos < entries.len() {
                        let Ok(group) = er2.u16() else { break };
                        let Ok(share) = er2.vec16() else { break };
                        if group & 0x0f0f == 0x0a0a {
                            list.extend_from_slice(&group.to_be_bytes());
                            list.extend_from_slice(&(share.len() as u16).to_be_bytes());
                            list.extend_from_slice(share);
                        }
                    }
                }
                for (group, public) in share_entries {
                    list.extend_from_slice(&group.to_be_bytes());
                    list.extend_from_slice(&(public.len() as u16).to_be_bytes());
                    list.extend_from_slice(public);
                }
                let mut ext_data = (list.len() as u16).to_be_bytes().to_vec();
                ext_data.extend_from_slice(&list);
                ext(&mut out_exts, 51, &ext_data);
            }
            // Padding (length changed) and any stale cookie
            // are dropped; the fresh cookie is appended.
            21 | 44 => {}
            _ => out_exts.extend_from_slice(&extensions[start..er.pos]),
        }
    }
    if !replaced_share {
        return Err(msg("tls13: first hello has no key_share extension"));
    }
    if let Some(cookie) = cookie {
        let mut data = (cookie.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(cookie);
        ext(&mut out_exts, 44, &data);
    }
    let mut new_body = body[..head_len].to_vec();
    // head_len already covers version/random/session/ciphers/
    // compression; keep it byte-identical.
    let _ = (session_id, ciphers, compression);
    new_body.extend_from_slice(&(out_exts.len() as u16).to_be_bytes());
    new_body.extend_from_slice(&out_exts);
    let mut hello = vec![1u8];
    hello.extend_from_slice(&(new_body.len() as u32).to_be_bytes()[1..]);
    hello.extend_from_slice(&new_body);
    Ok(hello)
}

// ---- certificate helpers (DER) ----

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

/// Trust anchors derived from a root pool, cached by
/// pool content (single-entry): the installed
/// certificate store hands the same pool to every
/// handshake, and re-parsing ~173 roots per handshake
/// was the C2 residual. A different pool (per-outbound
/// custom roots, hot-reloaded store) replaces the entry.
pub(crate) fn anchors_for_roots(
    roots_der: &[Vec<u8>],
) -> std::sync::Arc<Vec<rustls::pki_types::TrustAnchor<'static>>> {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    for der in roots_der {
        hasher.update((der.len() as u64).to_be_bytes());
        hasher.update(der);
    }
    let key: Vec<u8> = hasher.finalize().to_vec();
    type AnchorCache = std::sync::Mutex<
        Option<(
            Vec<u8>,
            std::sync::Arc<Vec<rustls::pki_types::TrustAnchor<'static>>>,
        )>,
    >;
    static CACHE: AnchorCache = std::sync::Mutex::new(None);
    let mut cache = CACHE.lock().unwrap();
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
        tls.server_name
            .clone()
            .unwrap_or_else(|| server.to_string())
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

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// ServerHello-shaped message classification (RFC 8446
/// §4.1.3): the magic random makes it a HelloRetryRequest,
/// anything else is the final ServerHello. Callers must
/// not treat an HRR as a completed negotiation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ServerHelloKind {
    ServerHello,
    HelloRetryRequest,
}

/// REALITY mask/auth failure classification (diagnostic
/// only). Client classes describe what answered instead of
/// a REALITY server; server classes describe why a
/// ClientHello was diverted to the dest (mask). The class
/// is recorded in a process-wide counter and appended to
/// the internal error as `[class=...]`; it is never sent
/// to the peer, so mask behaviour is unchanged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RealityFailure {
    /// Client: leaf is not an ed25519 REALITY cert at all —
    /// the dest/mask site (or a plain TLS server) answered,
    /// i.e. auth was rejected/diverted upstream.
    MaskFallback,
    /// Client: ed25519 leaf present but its signature is
    /// not HMAC-SHA512(authKey, publicKey) — a forged or
    /// mismatched REALITY cert (wrong short_id/time instead
    /// divert to the mask and surface as MaskFallback).
    AuthMismatch,
    /// Client: leaf certificate does not parse as DER
    /// certificate parts.
    CertMalformed,
    /// Client: REALITY verification failed and the normal
    /// chain+name verification failed too.
    ChainInvalid,
    /// Client: Finished arrived without CertificateVerify
    /// and without REALITY verification.
    MissingCertificateVerify,
    /// Client: empty certificate list under REALITY.
    EmptyCertificate,
    /// Server: no x25519 / X25519MLKEM768 share to derive
    /// the auth key from.
    NoAuthShare,
    /// Server: ECDH shared secret is all zero (small-order
    /// peer share).
    ZeroSharedSecret,
    /// Server: SNI does not match the configured server_name.
    SniMismatch,
    /// Server: session_id is not the 32-byte sealed form.
    SessionIdLength,
    /// Server: session_id AEAD open failed (probe, wrong
    /// key, or tampered hello).
    SessionIdDecrypt,
    /// Server: sealed timestamp outside max_time_difference.
    TimeSkew,
    /// Server: sealed short_id not in the configured list.
    ShortIdMismatch,
    /// Server: dest answered HelloRetryRequest instead of
    /// a final ServerHello to mirror.
    DestHelloRetryRequest,
    /// Server: dest ServerHello unreadable / not handshake /
    /// unparseable.
    DestServerHelloInvalid,
    /// Server: dest selected a group the client did not
    /// offer a share for (or the share is unusable).
    DestShareMissing,
    /// Server: dest selected a group this server cannot
    /// complete (not x25519 / X25519MLKEM768).
    DestGroupUnsupported,
}

impl RealityFailure {
    pub fn label(self) -> &'static str {
        match self {
            Self::MaskFallback => "mask-fallback",
            Self::AuthMismatch => "auth-mismatch",
            Self::CertMalformed => "cert-malformed",
            Self::ChainInvalid => "chain-invalid",
            Self::MissingCertificateVerify => "missing-certificate-verify",
            Self::EmptyCertificate => "empty-certificate",
            Self::NoAuthShare => "no-auth-share",
            Self::ZeroSharedSecret => "zero-shared-secret",
            Self::SniMismatch => "sni-mismatch",
            Self::SessionIdLength => "session-id-length",
            Self::SessionIdDecrypt => "session-id-decrypt",
            Self::TimeSkew => "time-skew",
            Self::ShortIdMismatch => "short-id-mismatch",
            Self::DestHelloRetryRequest => "dest-hello-retry-request",
            Self::DestServerHelloInvalid => "dest-server-hello-invalid",
            Self::DestShareMissing => "dest-share-missing",
            Self::DestGroupUnsupported => "dest-group-unsupported",
        }
    }

    const ALL: [Self; 17] = [
        Self::MaskFallback,
        Self::AuthMismatch,
        Self::CertMalformed,
        Self::ChainInvalid,
        Self::MissingCertificateVerify,
        Self::EmptyCertificate,
        Self::NoAuthShare,
        Self::ZeroSharedSecret,
        Self::SniMismatch,
        Self::SessionIdLength,
        Self::SessionIdDecrypt,
        Self::TimeSkew,
        Self::ShortIdMismatch,
        Self::DestHelloRetryRequest,
        Self::DestServerHelloInvalid,
        Self::DestShareMissing,
        Self::DestGroupUnsupported,
    ];

    fn index(self) -> usize {
        Self::ALL.iter().position(|c| *c == self).unwrap()
    }
}

static REALITY_FAILURE_COUNTS: [std::sync::atomic::AtomicU64; 17] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 17];

/// Count one classified REALITY failure (diagnostic only).
pub fn record_reality_failure(class: RealityFailure) {
    REALITY_FAILURE_COUNTS[class.index()].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Process-wide REALITY failure counts by class label,
/// nonzero classes only, in declaration order.
pub fn reality_failure_counts() -> Vec<(&'static str, u64)> {
    RealityFailure::ALL
        .iter()
        .filter_map(|class| {
            let count =
                REALITY_FAILURE_COUNTS[class.index()].load(std::sync::atomic::Ordering::Relaxed);
            (count > 0).then_some((class.label(), count))
        })
        .collect()
}

/// Classify a leaf certificate under REALITY auth:
/// `(verified, failure class when not verified)`.
fn classify_reality_cert(cert: &[u8], auth_key: &[u8]) -> (bool, Option<RealityFailure>) {
    match cert_parts(cert) {
        None => (false, Some(RealityFailure::CertMalformed)),
        Some((_, _, None)) => (false, Some(RealityFailure::MaskFallback)),
        Some((_, signature, Some(ed_pub))) => {
            if hmac::<sha2::Sha512>(auth_key, &ed_pub, 128) == signature {
                (true, None)
            } else {
                (false, Some(RealityFailure::AuthMismatch))
            }
        }
    }
}

pub(crate) async fn read_record(stream: &mut BoxStream) -> Result<(u8, Vec<u8>), CoreError> {
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| msg(format!("tls13 read: {e}")))?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_PLAINTEXT + 2048 {
        return Err(msg("tls13: record too large"));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| msg(format!("tls13 read: {e}")))?;
    Ok((header[0], payload))
}

pub(crate) fn record_header(content_type: u8, len: usize) -> [u8; 5] {
    let mut header = [content_type, 0x03, 0x03, 0, 0];
    header[3..5].copy_from_slice(&(len as u16).to_be_bytes());
    header
}

fn alert_error(stage: &str, payload: &[u8]) -> CoreError {
    if payload.len() >= 2 {
        msg(format!(
            "tls13: server alert {stage}: level={} description={}",
            payload[0], payload[1]
        ))
    } else {
        msg(format!("tls13: server alert {stage}"))
    }
}

/// uTLS / REALITY dial over an already-connected stream.
/// `roots_der`: custom roots from certificate/certificate_path.
/// `client_cert`: (chain DER, PKCS#8 key DER) if configured.
pub async fn dial_tls13(
    mut stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    roots_der: &[Vec<u8>],
    client_cert: Option<&(Vec<Vec<u8>>, Vec<u8>)>,
) -> Result<(BoxStream, crate::tls_dispatch::NegotiatedTls), CoreError> {
    let fingerprint = tls
        .utls
        .as_ref()
        .map(|u| u.fingerprint.as_str())
        .unwrap_or("");
    let utls_enabled = tls.utls.as_ref().is_some_and(|u| u.enabled);
    // kernel_tx/kernel_rx without uTLS/REALITY/Vision lands
    // here only for the traffic secrets (ktls.rs); use the
    // plain hello instead of a Chrome parrot. The bare-TCP
    // requirement is checked before any byte is written.
    if tls.kernel_tx || tls.kernel_rx {
        crate::ktls::require_bare_tcp(&stream)?;
        if common::current_vision_splice().is_some() {
            return Err(msg(
                "tls kernel_tx/kernel_rx (kTLS) cannot be combined with vision splice",
            ));
        }
    }
    let mut shape = if !utls_enabled
        && tls.reality.as_ref().is_none_or(|r| !r.enabled)
        && common::current_vision_splice().is_none()
    {
        plain_shape()
    } else {
        shape_for(fingerprint)
    };
    // Version bounds (tls_dispatch): this backend negotiates
    // TLS 1.3 only, so the hello must offer exactly that —
    // the parrot shapes list 1.2 (safari also 1.1/1.0), which
    // previously advertised versions min_version forbade and
    // hid that max_version 1.2 was being violated. Dispatch
    // has already rejected max_version < 1.3 pre-handshake.
    shape.versions = vec![0x0304];
    let reality = tls.reality.as_ref().filter(|r| r.enabled);
    if reality.is_some() && !shape.groups.contains(&4588) {
        shape.groups.insert(0, 4588);
    }
    let mut share_groups = shape.key_shares.clone();
    if reality.is_some() {
        // Current XTLS REALITY servers reject hellos without an
        // X25519MLKEM768 share before X25519 (XTLS/REALITY tls.go).
        if !share_groups.contains(&29) {
            share_groups.insert(0, 29);
        }
        if !share_groups.contains(&4588) {
            share_groups.insert(0, 4588);
        }
    }
    let mut shares: Vec<KeyShare> = Vec::new();
    // REALITY: one X25519 keypair across standalone + hybrid
    // shares and the auth ECDH (see gen_key_share_with_x25519).
    let reality_x25519 = reality.map(|_| {
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&rand_bytes(32));
        secret
    });
    for group in &share_groups {
        shares.push(gen_key_share_with_x25519(*group, reality_x25519)?);
    }

    let mut session_id_arr = [0u8; 32];
    session_id_arr.copy_from_slice(&rand_bytes(32));
    let (mut client_hello, random) =
        build_client_hello(tls, server, &shape, &shares, &session_id_arr);

    // REALITY session-ID authentication (reality_client.go).
    let mut reality_auth_key: Option<Vec<u8>> = None;
    let mut reality_plain: Option<[u8; 16]> = None;
    if let Some(reality) = reality {
        let public_key = crate::tls::base64_decode_url(reality.public_key.trim())
            .ok_or_else(|| msg("reality: decode public_key"))?;
        if public_key.len() != 32 {
            return Err(msg("reality: invalid public_key"));
        }
        let short_id =
            decode_hex(&reality.short_id).ok_or_else(|| msg("reality: decode short_id"))?;
        if short_id.len() > 8 {
            return Err(msg("reality: invalid short_id"));
        }
        // Session ID sits at offset 39 in the handshake message;
        // AAD is the hello with the session ID zeroed (official
        // copies the zeroed ID into hello.Raw before sealing).
        let sid_offset = 39;
        for b in &mut client_hello[sid_offset..sid_offset + 32] {
            *b = 0;
        }
        let mut plain = [0u8; 16];
        // ClientVer: Xray servers validate it against
        // minClientVer/maxClientVer when configured and divert
        // below-minimum clients to dest. sing-box writes
        // 1.8.2; servers raising the minimum past that reject
        // it, so send the version a current Xray client sends
        // (meow-rs REALITY_CLIENT_VERSION principle; deviation
        // from sing-box official, stated).
        plain[0] = 26;
        plain[1] = 10;
        plain[2] = 31;
        // REALITY auth timestamp: NTP-corrected clock
        // (reality_client.go tlsConfig.Time = TimeFunc).
        let now = runtime::unix_now_secs() as u32;
        plain[4..8].copy_from_slice(&now.to_be_bytes());
        plain[8..8 + short_id.len()].copy_from_slice(&short_id);
        // Standalone and hybrid shares carry the same X25519
        // key (above), so either server auth choice matches.
        let secret = shares
            .iter()
            .find(|s| s.group == 29)
            .and_then(|s| s.x25519_secret())
            .or_else(|| shares.iter().find_map(|s| s.x25519_secret()))
            .expect("x25519 share for reality");
        let peer: [u8; 32] = public_key.as_slice().try_into().unwrap();
        let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
        let auth_key = hkdf_sha256(shared.as_bytes(), &random[..20], b"REALITY", 32);
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&auth_key).unwrap();
        let sealed = cipher
            .encrypt(
                (&random[20..32]).into(),
                Payload {
                    msg: &plain,
                    aad: &client_hello,
                },
            )
            .map_err(|_| msg("reality: seal session id failed"))?;
        client_hello[sid_offset..sid_offset + 32].copy_from_slice(&sealed);
        reality_auth_key = Some(auth_key);
        reality_plain = Some(plain);
    }

    let mut record = vec![HANDSHAKE, 0x03, 0x01];
    record.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&client_hello);
    stream
        .write_all(&record)
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;
    // Flush before reading: under fragment/record_fragment
    // the hello may still be draining chunk by chunk behind
    // the fallback delay, and a buffered detour stream only
    // moves bytes on flush. Without this the peer waits for
    // the rest of the ClientHello while we wait for its
    // ServerHello (deadlock).
    stream
        .flush()
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;
    let mut transcript = client_hello.clone();

    // ServerHello, with one HelloRetryRequest round (RFC 8446
    // 4.1.4): transcript becomes message_hash(CH1) || HRR || CH2.
    // CH2 is derived from CH1's bytes (hello_retry_hello) so
    // GREASE values, extension order and GREASE ECH cannot
    // drift; under REALITY the session-ID authentication is
    // re-sealed over CH2 (same auth key, plaintext and nonce,
    // AAD = CH2 with zeroed session ID) and the x25519 share
    // is retained beside a non-x25519 selected share so the
    // server can still derive the auth key. A cookie-only
    // HRR (no key_share extension) keeps the original shares.
    let mut current_hello = client_hello.clone();
    let mut hrr_done = false;
    let (_server_hello, suite, server_share_group, server_share) = loop {
        let (content_type, payload) = read_record(&mut stream).await?;
        let parsed = match content_type {
            HANDSHAKE => parse_server_hello(&payload)?,
            ALERT => return Err(alert_error("before ServerHello", &payload)),
            CHANGE_CIPHER_SPEC => continue,
            _ => return Err(msg("tls13: unexpected record before ServerHello")),
        };
        let (message, suite, group, share, kind, cookie, session_id) = parsed;
        let is_hrr = kind == ServerHelloKind::HelloRetryRequest;
        // RFC 8446 4.1.3: ServerHello echoes the ClientHello
        // session_id (meow-rs checks this explicitly; a cover
        // site / MITM that does not echo is not our server).
        if session_id != current_hello[39..71] {
            return Err(msg("tls13: server did not echo ClientHello session_id"));
        }
        if !is_hrr {
            transcript.extend_from_slice(&message);
            break (message, suite, group, share);
        }
        if hrr_done {
            return Err(msg("tls13: second HelloRetryRequest (RFC 8446 allows one)"));
        }
        hrr_done = true;
        if group != 0 {
            if ![4588u16, 29, 23, 24, 25].contains(&group) {
                return Err(msg(format!(
                    "tls13: HelloRetryRequest selected unsupported group {group}"
                )));
            }
            if !shape.groups.contains(&group) {
                return Err(msg(format!(
                    "tls13: HelloRetryRequest selected group {group} not offered in supported_groups"
                )));
            }
            // RFC 8446 4.1.4: a group already present in
            // key_share must not be selected again (the
            // cookie/stateless case is the exception: the
            // server did not retain CH1).
            if cookie.is_none() && shares.iter().any(|s| s.group == group) {
                return Err(msg(format!(
                    "tls13: HelloRetryRequest re-selected key share group {group} already sent"
                )));
            }
        }
        if group != 0 {
            let new_share = gen_key_share_with_x25519(
                group,
                if matches!(group, 29 | 4588) {
                    reality_x25519
                } else {
                    None
                },
            )?;
            let mut next = vec![new_share];
            if reality_auth_key.is_some() && !matches!(group, 29 | 4588) {
                // Retain the x25519 share for REALITY auth;
                // the selected share comes first for the
                // TLS key schedule.
                if let Some(pos) = shares.iter().position(|s| s.group == 29) {
                    next.push(shares.into_iter().nth(pos).unwrap());
                }
            }
            shares = next;
        }
        let share_entries: Vec<(u16, Vec<u8>)> =
            shares.iter().map(|s| (s.group, s.public.clone())).collect();
        let mut hello2 = hello_retry_hello(&client_hello, &share_entries, cookie.as_deref())?;
        if let (Some(auth_key), Some(plain)) = (&reality_auth_key, &reality_plain) {
            let sid_offset = 39;
            for b in &mut hello2[sid_offset..sid_offset + 32] {
                *b = 0;
            }
            use aes_gcm::aead::{Aead, KeyInit, Payload};
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(auth_key).unwrap();
            let sealed = cipher
                .encrypt(
                    (&random[20..32]).into(),
                    Payload {
                        msg: plain,
                        aad: &hello2,
                    },
                )
                .map_err(|_| msg("reality: re-seal session id after HelloRetryRequest failed"))?;
            hello2[sid_offset..sid_offset + 32].copy_from_slice(&sealed);
        }
        let mut record = vec![HANDSHAKE, 0x03, 0x01];
        record.extend_from_slice(&(hello2.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello2);
        stream
            .write_all(&record)
            .await
            .map_err(|e| msg(format!("tls13 write: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| msg(format!("tls13 write: {e}")))?;
        let hash = suite.hash(&transcript);
        transcript.clear();
        transcript.push(254); // message_hash
        transcript.extend_from_slice(&(hash.len() as u32).to_be_bytes()[1..]);
        transcript.extend_from_slice(&hash);
        transcript.extend_from_slice(&message);
        transcript.extend_from_slice(&hello2);
        current_hello = hello2;
    };

    let share_index = shares
        .iter()
        .position(|s| s.group == server_share_group)
        .ok_or_else(|| {
            msg(format!(
                "tls13: server selected key share group {server_share_group} not offered"
            ))
        })?;
    let share = shares.into_iter().nth(share_index).unwrap();
    let shared = share.agree(&server_share)?;

    let zeros = vec![0u8; suite.hash_len()];
    let early = suite.hkdf_extract(&zeros, &zeros);
    let derived = suite.derive_secret(&early, "derived", &[]);
    let handshake_secret = suite.hkdf_extract(&derived, &shared);
    let client_hs = suite.derive_secret(&handshake_secret, "c hs traffic", &transcript);
    let server_hs = suite.derive_secret(&handshake_secret, "s hs traffic", &transcript);
    let server_key = suite.expand_label(&server_hs, "key", &[], suite.key_len());
    let server_iv = suite.expand_label(&server_hs, "iv", &[], 12);

    // Middlebox-compat dummy ChangeCipherSpec, sent as soon
    // as the (final) ServerHello is processed — one write,
    // flushed — instead of piggybacking it on the Finished
    // flight later. Servers/middleboxes that wait for CCS
    // before releasing their flight then cannot stall the
    // handshake, and the record is on the wire even if the
    // server flight takes a while to verify.
    stream
        .write_all(&[CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1])
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;

    // Server flight.
    let cert_pins = decode_pins(&tls.certificate_sha256)?;
    let spki_pins = decode_pins(&tls.certificate_public_key_sha256)?;
    // C-TLS-4: official reality_client.go overwrites
    // VerifyPeerCertificate with the REALITY verifier, so
    // certificate_sha256 / certificate_public_key_sha256
    // pins are ignored under REALITY, not enforced.
    let pinning = reality_auth_key.is_none() && (!cert_pins.is_empty() || !spki_pins.is_empty());
    let mut certs: Vec<Vec<u8>> = Vec::new();
    let mut negotiated_alpn: Option<String> = None;
    let mut cert_request: Option<(Vec<u8>, Vec<u16>)> = None;
    let mut pending: Vec<u8> = Vec::new();
    let mut seq: u64 = 0;
    let mut server_finished = false;
    let mut reality_verified = false;
    let mut reality_failure: Option<RealityFailure> = None;
    let mut cv_verified = false;
    while !server_finished {
        let (content_type, payload) = read_record(&mut stream).await?;
        match content_type {
            CHANGE_CIPHER_SPEC => continue,
            ALERT => return Err(alert_error("in server flight", &payload)),
            APPLICATION_DATA => {}
            _ => return Err(msg("tls13: unexpected record in server flight")),
        }
        let header = record_header(APPLICATION_DATA, payload.len());
        let plain = suite.aead(&server_key, &server_iv, seq, &header, &payload, false)?;
        seq += 1;
        let (content, inner_type) = strip_inner(&plain)?;
        if inner_type == ALERT {
            return Err(alert_error("in server flight (encrypted)", content));
        }
        if inner_type != HANDSHAKE {
            return Err(msg("tls13: unexpected inner content type"));
        }
        pending.extend_from_slice(content);
        // Pre-authentication bound (meow-rs issue #430
        // principle): until Finished verifies, cap the server
        // flight so a peer cannot stream handshake messages
        // forever and grow the transcript without bound.
        if pending.len() > 256 * 1024 || transcript.len() > 512 * 1024 {
            return Err(msg("tls13: server flight too large"));
        }
        while pending.len() >= 4 {
            let msg_len = u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
            if pending.len() < 4 + msg_len {
                break;
            }
            let message: Vec<u8> = pending.drain(..4 + msg_len).collect();
            let msg_type = message[0];
            let body = &message[4..];
            match msg_type {
                8 => {
                    // EncryptedExtensions: extensions vec16;
                    // ALPN (16) carries the negotiated protocol
                    // as a one-entry ProtocolNameList.
                    let mut r = Reader::new(body);
                    let extensions = r.vec16()?.to_vec();
                    let mut er = Reader::new(&extensions);
                    while er.pos < extensions.len() {
                        let ext_type = er.u16()?;
                        let data = er.vec16()?.to_vec();
                        if ext_type == 16 {
                            let mut sr = Reader::new(&data);
                            let list = sr.vec16()?.to_vec();
                            let mut lr = Reader::new(&list);
                            negotiated_alpn =
                                Some(String::from_utf8_lossy(lr.vec8()?).into_owned());
                        }
                    }
                }
                13 => {
                    // CertificateRequest: context vec8, extensions vec16
                    let mut r = Reader::new(body);
                    // F-T5: context must be echoed in the
                    // client Certificate (RFC 8446 4.4.2).
                    let context = r.vec8()?.to_vec();
                    let extensions = r.vec16()?.to_vec();
                    let mut er = Reader::new(&extensions);
                    let mut schemes = Vec::new();
                    while er.pos < extensions.len() {
                        let ext_type = er.u16()?;
                        let data = er.vec16()?.to_vec();
                        if ext_type == 13 {
                            let mut sr = Reader::new(&data);
                            let list = sr.vec16()?.to_vec();
                            let mut lr = Reader::new(&list);
                            while lr.pos < list.len() {
                                schemes.push(lr.u16()?);
                            }
                        }
                    }
                    cert_request = Some((context, schemes));
                }
                11 => {
                    let mut r = Reader::new(body);
                    r.vec8()?;
                    let list = r.vec24()?.to_vec();
                    let mut lr = Reader::new(&list);
                    while lr.pos < list.len() {
                        certs.push(lr.vec24()?.to_vec());
                        lr.vec16()?;
                    }
                    if certs.is_empty() {
                        // Empty certificate list: error, never
                        // index certs[0] (REALITY verification
                        // below panicked on this).
                        if reality_auth_key.is_some() {
                            record_reality_failure(RealityFailure::EmptyCertificate);
                            return Err(msg(
                                "reality: verification failed [class=empty-certificate]",
                            ));
                        }
                        return Err(msg("tls13: empty certificate list"));
                    }
                    if pinning {
                        verify_pinned(&cert_pins, &spki_pins, &certs)?;
                    }
                    if !tls.certificate_pin_sha256.is_empty() {
                        verify_certificate_pin(tls, server, &certs)?;
                    }
                    if let Some(auth_key) = &reality_auth_key {
                        // realityVerifier.VerifyPeerCertificate,
                        // with the failure classified for
                        // diagnostics (mask vs auth vs malformed).
                        let (verified, class) = classify_reality_cert(&certs[0], auth_key);
                        reality_verified = verified;
                        reality_failure = class;
                        if !reality_verified && !tls.insecure {
                            if let Err(err) = verify_chain(tls, server, &certs, roots_der) {
                                record_reality_failure(RealityFailure::ChainInvalid);
                                return Err(msg(format!(
                                    "reality: verification failed [class=chain-invalid]: {err}"
                                )));
                            }
                        }
                    } else if !tls.insecure && !pinning && tls.certificate_pin_sha256.is_empty() {
                        verify_chain(tls, server, &certs, roots_der)?;
                    }
                }
                15 => {
                    if certs.is_empty() {
                        return Err(msg("tls13: CertificateVerify without Certificate"));
                    }
                    // CertificateVerify proves private-key
                    // possession; `insecure` only waives chain/
                    // name trust, never this signature (pin or
                    // not). REALITY's auth-key cert is the sole
                    // exception, handled by reality_verified.
                    if !reality_verified {
                        let mut r = Reader::new(body);
                        let scheme = r.u16()?;
                        let signature = r.vec16()?.to_vec();
                        verify_cv_signature(&certs, scheme, &signature, &transcript, suite, false)?;
                        cv_verified = true;
                    }
                }
                20 => {
                    let finished_key =
                        suite.expand_label(&server_hs, "finished", &[], suite.hash_len());
                    let expected = suite.hmac(&finished_key, &suite.hash(&transcript));
                    if body != expected.as_slice() {
                        return Err(msg("tls13: server Finished verification failed"));
                    }
                    server_finished = true;
                }
                4 => {} // NewSessionTicket
                25 => {
                    // CompressedCertificate: never advertised
                    // (see module docs), so a server sending
                    // one is out of spec; error explicitly
                    // instead of misparsing it as Certificate.
                    return Err(msg(
                        "tls13: CompressedCertificate received but compress_certificate was not advertised",
                    ));
                }
                other => return Err(msg(format!("tls13: unexpected handshake message {other}"))),
            }
            transcript.extend_from_slice(&message);
            if server_finished {
                break;
            }
        }
    }
    if !reality_verified && !cv_verified {
        if reality_auth_key.is_some() {
            record_reality_failure(RealityFailure::MissingCertificateVerify);
            return Err(msg(
                "reality: verification failed [class=missing-certificate-verify]",
            ));
        }
        return Err(msg("tls13: server Finished without CertificateVerify"));
    }
    if reality_auth_key.is_some() && !reality_verified {
        // Official fires a fallback HTTPS request, then errors.
        let class = reality_failure.unwrap_or(RealityFailure::AuthMismatch);
        record_reality_failure(class);
        return Err(msg(format!(
            "reality: verification failed [class={}]",
            class.label()
        )));
    }

    // Client flight: [Certificate, CertificateVerify,] Finished.
    let derived = suite.derive_secret(&handshake_secret, "derived", &[]);
    let master = suite.hkdf_extract(&derived, &zeros);
    let client_app = suite.derive_secret(&master, "c ap traffic", &transcript);
    let server_app = suite.derive_secret(&master, "s ap traffic", &transcript);

    let mut client_flight: Vec<u8> = Vec::new();
    if let Some((context, schemes)) = &cert_request {
        match client_cert {
            Some((chain, key_der)) => {
                let mut cert_body = vec![context.len() as u8];
                cert_body.extend_from_slice(context);
                let mut list = Vec::new();
                for cert in chain {
                    list.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
                    list.extend_from_slice(cert);
                    list.extend_from_slice(&0u16.to_be_bytes());
                }
                cert_body.extend_from_slice(&(list.len() as u32).to_be_bytes()[1..]);
                cert_body.extend_from_slice(&list);
                let mut cert_msg = vec![11u8];
                cert_msg.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
                cert_msg.extend_from_slice(&cert_body);
                client_flight.extend_from_slice(&cert_msg);
                transcript.extend_from_slice(&cert_msg);

                let (scheme, signature) = sign_client_verify(key_der, schemes, &transcript, suite)?;
                let mut cv_body = Vec::new();
                cv_body.extend_from_slice(&scheme.to_be_bytes());
                cv_body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
                cv_body.extend_from_slice(&signature);
                let mut cv_msg = vec![15u8];
                cv_msg.extend_from_slice(&(cv_body.len() as u32).to_be_bytes()[1..]);
                cv_msg.extend_from_slice(&cv_body);
                client_flight.extend_from_slice(&cv_msg);
                transcript.extend_from_slice(&cv_msg);
            }
            None => {
                // Empty certificate list (no client cert
                // configured), context still echoed.
                let mut cert_body = vec![context.len() as u8];
                cert_body.extend_from_slice(context);
                cert_body.extend_from_slice(&[0, 0, 0]);
                let mut cert_msg = vec![11u8];
                cert_msg.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
                cert_msg.extend_from_slice(&cert_body);
                client_flight.extend_from_slice(&cert_msg);
                transcript.extend_from_slice(&cert_msg);
            }
        }
    }
    let finished_key = suite.expand_label(&client_hs, "finished", &[], suite.hash_len());
    let verify_data = suite.hmac(&finished_key, &suite.hash(&transcript));
    client_flight.push(20);
    client_flight.extend_from_slice(&(verify_data.len() as u32).to_be_bytes()[1..]);
    client_flight.extend_from_slice(&verify_data);

    let client_key = suite.expand_label(&client_hs, "key", &[], suite.key_len());
    let client_iv = suite.expand_label(&client_hs, "iv", &[], 12);
    let mut inner = client_flight;
    inner.push(HANDSHAKE);
    let header = record_header(APPLICATION_DATA, inner.len() + 16);
    let cipher = suite.aead(&client_key, &client_iv, 0, &header, &inner, true)?;
    // Header+ciphertext as one write, flushed: the Finished
    // record must reach the peer whole and immediately
    // (CCS already went out after the ServerHello). Split
    // writes let a buffering detour stream hold the header
    // while the peer waits for the rest of the record.
    let mut record = Vec::with_capacity(header.len() + cipher.len());
    record.extend_from_slice(&header);
    record.extend_from_slice(&cipher);
    stream
        .write_all(&record)
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;

    let app_client_key = suite.expand_label(&client_app, "key", &[], suite.key_len());
    let app_client_iv = suite.expand_label(&client_app, "iv", &[], 12);
    let app_server_key = suite.expand_label(&server_app, "key", &[], suite.key_len());
    let app_server_iv = suite.expand_label(&server_app, "iv", &[], 12);
    let negotiated = crate::tls_dispatch::NegotiatedTls {
        version: crate::tls_dispatch::TlsVersion::V13,
        cipher: Some(suite.name().to_string()),
        alpn: negotiated_alpn,
        verification: if reality_verified {
            crate::tls_dispatch::VerificationOutcome::RealityVerified
        } else if tls.insecure && !pinning && tls.certificate_pin_sha256.is_empty() {
            crate::tls_dispatch::VerificationOutcome::InsecureSkipped
        } else {
            crate::tls_dispatch::VerificationOutcome::Verified
        },
    };
    if tls.kernel_tx || tls.kernel_rx {
        // Hand the traffic secrets to the kernel (ktls.rs).
        // `pending` holds only decrypted handshake leftovers
        // (e.g. NewSessionTicket bytes already consumed under
        // the handshake keys); application records are still
        // in the socket for the kernel/userspace reader.
        let _ = pending;
        return Ok((
            crate::ktls::wrap(
                stream,
                suite,
                client_app,
                server_app,
                tls.kernel_tx,
                tls.kernel_rx,
            )?,
            negotiated,
        ));
    }
    Ok((
        app_bridge_with_secrets(
            stream,
            suite,
            (app_client_key, app_client_iv),
            (app_server_key, app_server_iv),
            Some(client_app),
            Some(server_app),
            pending,
        ),
        negotiated,
    ))
}

pub(crate) fn strip_inner(plain: &[u8]) -> Result<(&[u8], u8), CoreError> {
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err(msg("tls13: empty inner plaintext"));
    }
    Ok((&plain[..end - 1], plain[end - 1]))
}

/// Known TLS <= 1.2 cipher suites (IANA registry; the
/// ECDHE/RSA/DHE/PSK families a TLS 1.2 server can select
/// from the ClientHello lists this client sends, plus the
/// common static-RSA ones). Used only to classify a
/// ServerHello selection, never to negotiate TLS 1.2.
fn is_tls12_suite(id: u16) -> bool {
    matches!(
        id,
        0x002f | 0x0033 | 0x0035 | 0x0039 | 0x003c | 0x003d | 0x0067 | 0x006b | 0x009c | 0x009d
            | 0x009e | 0x009f | 0x00a2 | 0x00a3 | 0xc008..=0xc014 | 0xc023 | 0xc027
            | 0xc02b..=0xc030 | 0xcca8 | 0xcca9 | 0xccaa
    )
}

#[allow(clippy::type_complexity)]
fn parse_server_hello(
    payload: &[u8],
) -> Result<
    (
        Vec<u8>,
        Suite,
        u16,
        Vec<u8>,
        ServerHelloKind,
        Option<Vec<u8>>,
        Vec<u8>,
    ),
    CoreError,
> {
    let mut reader = Reader::new(payload);
    if reader.u8()? != 2 {
        return Err(msg("tls13: expected ServerHello"));
    }
    let body = reader.vec24()?.to_vec();
    let message_len = 4 + body.len();
    let mut sh = Reader::new(&body);
    sh.take(2)?;
    let random = sh.take(32)?.to_vec();
    let kind = if random == HRR_RANDOM {
        ServerHelloKind::HelloRetryRequest
    } else {
        ServerHelloKind::ServerHello
    };
    let is_hrr = kind == ServerHelloKind::HelloRetryRequest;
    let session_id = sh.vec8()?.to_vec();
    let suite_id = sh.u16()?;
    sh.u8()?;
    // Extensions before suite classification: 0xC02B etc.
    // are TLS 1.2 suites, and whether the server also
    // declared TLS 1.3 in supported_versions decides what
    // the selection means. Checking the suite table first
    // reported every TLS 1.2 negotiation as an "unsupported
    // cipher suite", hiding plain version mismatch (this
    // path is TLS 1.3 only by design; TLS 1.2 support is
    // not implied). A TLS 1.2 ServerHello may also omit the
    // extensions field entirely.
    let extensions = if sh.pos < body.len() {
        sh.vec16()?.to_vec()
    } else {
        Vec::new()
    };
    let mut server_share: Option<(u16, Vec<u8>)> = None;
    let mut cookie: Option<Vec<u8>> = None;
    let mut is_tls13 = false;
    let mut er = Reader::new(&extensions);
    while er.pos < extensions.len() {
        let ext_type = er.u16()?;
        let data = er.vec16()?.to_vec();
        match ext_type {
            43 => is_tls13 = data == [0x03, 0x04],
            51 => {
                let mut ks = Reader::new(&data);
                let group = ks.u16()?;
                if is_hrr {
                    // HRR key_share carries only the selected group.
                    server_share = Some((group, Vec::new()));
                } else {
                    server_share = Some((group, ks.vec16()?.to_vec()));
                }
            }
            44 => {
                let mut cr = Reader::new(&data);
                cookie = Some(cr.vec16()?.to_vec());
            }
            _ => {}
        }
    }
    let suite = match (is_tls13, Suite::from_id(suite_id)) {
        (true, Some(suite)) => suite,
        (true, None) if is_tls12_suite(suite_id) => {
            return Err(msg(format!(
                "tls13: protocol inconsistency: supported_versions declares TLS 1.3 but server selected TLS 1.2 cipher suite {suite_id:#06x}"
            )));
        }
        (true, None) => {
            return Err(msg(format!(
                "tls13: server selected unknown/unsupported cipher suite {suite_id:#06x} for TLS 1.3"
            )));
        }
        (false, _) if is_tls12_suite(suite_id) => {
            return Err(msg(format!(
                "tls13: server negotiated TLS 1.2 (cipher suite {suite_id:#06x}); utls/reality path is TLS 1.3 only"
            )));
        }
        (false, Some(_)) => {
            return Err(msg(format!(
                "tls13: protocol inconsistency: TLS 1.3 cipher suite {suite_id:#06x} selected without supported_versions TLS 1.3"
            )));
        }
        (false, None) => {
            return Err(msg(format!(
                "tls13: server selected unknown cipher suite {suite_id:#06x} without negotiating TLS 1.3"
            )));
        }
    };
    // Cookie-only HelloRetryRequest carries no key_share
    // extension (group 0); a real ServerHello must carry one.
    let (group, share) = match server_share {
        Some(pair) => pair,
        None if is_hrr => (0, Vec::new()),
        None => return Err(msg("tls13: missing key_share")),
    };
    Ok((
        payload[..message_len].to_vec(),
        suite,
        group,
        share,
        kind,
        cookie,
        session_id,
    ))
}

fn sign_client_verify(
    key_der: &[u8],
    schemes: &[u16],
    transcript: &[u8],
    suite: Suite,
) -> Result<(u16, Vec<u8>), CoreError> {
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, client CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&suite.hash(transcript));
    let rng = ring::rand::SystemRandom::new();
    // Try key types in scheme-preference order.
    if schemes.contains(&0x0807) {
        if let Ok(key) = ring::signature::Ed25519KeyPair::from_pkcs8(key_der) {
            return Ok((0x0807, key.sign(&signed).as_ref().to_vec()));
        }
    }
    for (scheme, alg) in [
        (0x0403u16, &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING),
        (0x0503, &ring::signature::ECDSA_P384_SHA384_FIXED_SIGNING),
    ] {
        if schemes.contains(&scheme) {
            if let Ok(key) = ring::signature::EcdsaKeyPair::from_pkcs8(alg, key_der, &rng) {
                let sig = key
                    .sign(&rng, &signed)
                    .map_err(|_| msg("tls13: client certificate signing failed"))?;
                // ring gives raw r||s; TLS wants DER sequence.
                return Ok((scheme, ecdsa_raw_to_der(sig.as_ref())));
            }
        }
    }
    for scheme in [0x0804u16, 0x0805, 0x0806] {
        if schemes.contains(&scheme) {
            if let Ok(key) = ring::signature::RsaKeyPair::from_pkcs8(key_der) {
                let padding: &'static dyn ring::signature::RsaEncoding = match scheme {
                    0x0804 => &ring::signature::RSA_PSS_SHA256,
                    0x0805 => &ring::signature::RSA_PSS_SHA384,
                    _ => &ring::signature::RSA_PSS_SHA512,
                };
                let mut sig = vec![0u8; key.public().modulus_len()];
                if key.sign(padding, &rng, &signed, &mut sig).is_ok() {
                    return Ok((scheme, sig));
                }
            }
        }
    }
    Err(msg(
        "tls13: client key type does not match server signature schemes",
    ))
}

fn ecdsa_raw_to_der(raw: &[u8]) -> Vec<u8> {
    let half = raw.len() / 2;
    let encode_int = |bytes: &[u8]| -> Vec<u8> {
        let mut b = bytes;
        while b.len() > 1 && b[0] == 0 {
            b = &b[1..];
        }
        let mut out = vec![0x02];
        if b[0] & 0x80 != 0 {
            out.push((b.len() + 1) as u8);
            out.push(0);
        } else {
            out.push(b.len() as u8);
        }
        out.extend_from_slice(b);
        out
    };
    let mut body = encode_int(&raw[..half]);
    body.extend_from_slice(&encode_int(&raw[half..]));
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

/// Write-side record state shared between the app write
/// task and the read task (which must answer a peer
/// KeyUpdate(update_requested) with its own KeyUpdate and
/// rotate the write keys, in wire order vs app records).
struct BridgeWriteState {
    /// Current write traffic secret; `None` when the caller
    /// only handed over key/iv (ech_server path), in which
    /// case keys cannot rotate.
    secret: Option<Vec<u8>>,
    key: Vec<u8>,
    iv: Vec<u8>,
    seq: u64,
}

impl BridgeWriteState {
    /// RFC 8446 7.2: next secret is HKDF-Expand-Label(old,
    /// "traffic upd", "", Hash.length); key/iv re-derive and
    /// the record sequence restarts at 0.
    fn rotate(&mut self, suite: Suite) -> bool {
        let Some(secret) = &self.secret else {
            return false;
        };
        let next = suite.expand_label(secret, "traffic upd", &[], suite.hash_len());
        self.key = suite.expand_label(&next, "key", &[], suite.key_len());
        self.iv = suite.expand_label(&next, "iv", &[], 12);
        self.secret = Some(next);
        self.seq = 0;
        true
    }
}

/// Parse complete post-handshake messages from `pending`
/// (NewSessionTicket ignored, KeyUpdate rotates the read
/// keys for the next record). Returns one flag per KeyUpdate
/// received: whether the peer requested our own KeyUpdate
/// in response. Unknown message types, malformed KeyUpdate
/// bodies, and KeyUpdate without a read traffic secret to
/// rotate from are errors (the caller closes the bridge
/// rather than desynchronizing silently).
fn apply_post_handshake(
    suite: Suite,
    pending: &mut Vec<u8>,
    read_secret: &mut Option<Vec<u8>>,
    read_key: &mut Vec<u8>,
    read_iv: &mut Vec<u8>,
    read_seq: &mut u64,
) -> Result<Vec<bool>, ()> {
    if pending.len() > 64 * 1024 {
        return Err(());
    }
    let mut responses = Vec::new();
    while pending.len() >= 4 {
        let msg_len = u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
        if pending.len() < 4 + msg_len {
            break;
        }
        let message: Vec<u8> = pending.drain(..4 + msg_len).collect();
        match message[0] {
            4 => {} // NewSessionTicket: no resumption, ignore.
            24 => {
                if message.len() != 5 || message[4] > 1 {
                    return Err(());
                }
                let mut state = BridgeWriteState {
                    secret: read_secret.take(),
                    key: std::mem::take(read_key),
                    iv: std::mem::take(read_iv),
                    seq: *read_seq,
                };
                if !state.rotate(suite) {
                    return Err(());
                }
                *read_secret = state.secret;
                *read_key = state.key;
                *read_iv = state.iv;
                *read_seq = state.seq;
                responses.push(message[4] == 1);
            }
            _ => return Err(()),
        }
    }
    Ok(responses)
}

/// Application-data record layer over a duplex bridge.
/// `client`/`server` are (key, iv) for the write/read
/// direction from the client's perspective (server callers
/// swap). Without traffic secrets the keys cannot rotate:
/// an inbound KeyUpdate then closes the bridge instead of
/// desynchronizing. Prefer app_bridge_with_secrets.
pub(crate) fn app_bridge(
    stream: BoxStream,
    suite: Suite,
    client: (Vec<u8>, Vec<u8>),
    server: (Vec<u8>, Vec<u8>),
    leftover_handshake: Vec<u8>,
) -> BoxStream {
    app_bridge_with_secrets(
        stream,
        suite,
        client,
        server,
        None,
        None,
        leftover_handshake,
    )
}

/// app_bridge with both traffic secrets, so inbound
/// KeyUpdate rotates the read keys (and
/// update_requested is answered with our own KeyUpdate +
/// write-key rotation), per RFC 8446 4.6.3/7.2.
pub(crate) fn app_bridge_with_secrets(
    stream: BoxStream,
    suite: Suite,
    client: (Vec<u8>, Vec<u8>),
    server: (Vec<u8>, Vec<u8>),
    write_secret: Option<Vec<u8>>,
    read_secret: Option<Vec<u8>>,
    leftover_handshake: Vec<u8>,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, wr) = tokio::io::split(stream);
    let wr = std::sync::Arc::new(tokio::sync::Mutex::new(wr));
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let wr_write = wr.clone();
    let (client_key, client_iv) = client;
    let write_state = std::sync::Arc::new(tokio::sync::Mutex::new(BridgeWriteState {
        secret: write_secret,
        key: client_key,
        iv: client_iv,
        seq: 0,
    }));
    let write_state_write = write_state.clone();
    // Vision splice (common::VisionSplice): when armed, hand
    // plaintext over record by record and wait for the Vision
    // layer to consume it before reading the next record, so a
    // padding-direct switch to raw inner records is seen before
    // those raw bytes are mistaken for outer TLS records. The
    // uplink mirrors it: Vision's own direct block is acked
    // once encrypted and flushed, after which uplink bytes are
    // raw inner records copied through untouched (official
    // transport/vless/vision.go Write directWrite).
    let splice = common::current_vision_splice();
    if let Some(splice) = &splice {
        splice.set_bridge_armed();
    }
    let splice_write = splice.clone();
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; MAX_PLAINTEXT];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if splice_write.as_ref().is_some_and(|s| s.raw_write()) {
                        let mut guard = wr_write.lock().await;
                        if guard.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let mut inner = buf[..n].to_vec();
                    inner.push(APPLICATION_DATA);
                    let header = record_header(APPLICATION_DATA, inner.len() + 16);
                    // Hold the write state across encrypt +
                    // write + flush so a KeyUpdate response
                    // from the read task cannot interleave
                    // or jump the key rotation ahead of it.
                    let mut state = write_state_write.lock().await;
                    let Ok(cipher) =
                        suite.aead(&state.key, &state.iv, state.seq, &header, &inner, true)
                    else {
                        break;
                    };
                    state.seq += 1;
                    let mut record = Vec::with_capacity(header.len() + cipher.len());
                    record.extend_from_slice(&header);
                    record.extend_from_slice(&cipher);
                    let mut guard = wr_write.lock().await;
                    if guard.write_all(&record).await.is_err() {
                        break;
                    }
                    // Explicit flush before ack: the stream
                    // under the bridge is not always a bare
                    // socket — a detour HTTP/2 CONNECT (or
                    // ws/grpc transport) returns a duplex
                    // bridge whose write_all only copies into
                    // a buffer a task drains later. The ack
                    // promises the direct block reached the
                    // socket before raw bytes may follow, so
                    // flush whatever buffering exists.
                    if guard.flush().await.is_err() {
                        break;
                    }
                    drop(guard);
                    drop(state);
                    if let Some(splice) = &splice_write {
                        splice.ack_write(n as u64);
                    }
                }
            }
        }
        if splice_write.as_ref().is_some_and(|s| s.raw_write()) {
            let mut guard = wr_write.lock().await;
            let _ = guard.shutdown().await;
            return;
        }
        // close_notify alert (level warning, description 0).
        let inner = [1u8, 0, ALERT];
        let header = record_header(APPLICATION_DATA, inner.len() + 16);
        let state = write_state_write.lock().await;
        if let Ok(cipher) = suite.aead(&state.key, &state.iv, state.seq, &header, &inner, true) {
            let mut record = Vec::with_capacity(header.len() + cipher.len());
            record.extend_from_slice(&header);
            record.extend_from_slice(&cipher);
            let mut guard = wr_write.lock().await;
            let _ = guard.write_all(&record).await;
            let _ = guard.shutdown().await;
        }
    });
    let (mut server_key, mut server_iv) = server;
    let mut read_secret = read_secret;
    runtime::spawn_scoped(async move {
        let mut seq: u64 = 0;
        // Leftover bytes are post-handshake messages (e.g. a
        // NewSessionTicket or KeyUpdate sharing the Finished
        // record) already decrypted under the handshake keys;
        // a KeyUpdate there rotates the read keys before the
        // first application record.
        let mut pending = leftover_handshake;
        let mut handed_over: u64 = 0;
        'read: while let Ok(responses) = apply_post_handshake(
            suite,
            &mut pending,
            &mut read_secret,
            &mut server_key,
            &mut server_iv,
            &mut seq,
        ) {
            {
                for requested in responses {
                    if !requested {
                        continue;
                    }
                    if splice.as_ref().is_some_and(|s| s.raw_write()) {
                        break 'read;
                    }
                    let mut state = write_state.lock().await;
                    if state.secret.is_none() {
                        break 'read;
                    }
                    // KeyUpdate(update_not_requested).
                    let inner = [24u8, 0, 0, 1, 0, HANDSHAKE];
                    let header = record_header(APPLICATION_DATA, inner.len() + 16);
                    let Ok(cipher) =
                        suite.aead(&state.key, &state.iv, state.seq, &header, &inner, true)
                    else {
                        break 'read;
                    };
                    let mut record = Vec::with_capacity(header.len() + cipher.len());
                    record.extend_from_slice(&header);
                    record.extend_from_slice(&cipher);
                    let mut guard = wr.lock().await;
                    if guard.write_all(&record).await.is_err() || guard.flush().await.is_err() {
                        break 'read;
                    }
                    // Rotate only after the KeyUpdate is
                    // on the wire; records after it use
                    // the new keys from seq 0.
                    state.rotate(suite);
                }
            }
            if splice.as_ref().is_some_and(|s| s.raw_read()) {
                let mut raw = [0u8; 8192];
                loop {
                    match rd.read(&mut raw).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if app_wr.write_all(&raw[..n]).await.is_err() {
                                break;
                            }
                            handed_over += n as u64;
                            if let Some(splice) = &splice {
                                splice.diag_handed(handed_over);
                            }
                        }
                    }
                }
                break;
            }
            let mut header = [0u8; 5];
            if rd.read_exact(&mut header).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if len > MAX_PLAINTEXT + 2048 {
                break;
            }
            let mut payload = vec![0u8; len];
            if rd.read_exact(&mut payload).await.is_err() {
                break;
            }
            match header[0] {
                CHANGE_CIPHER_SPEC => continue,
                ALERT => break,
                APPLICATION_DATA => {
                    let Ok(plain) =
                        suite.aead(&server_key, &server_iv, seq, &header, &payload, false)
                    else {
                        break;
                    };
                    seq += 1;
                    let Ok((content, inner_type)) = strip_inner(&plain) else {
                        break;
                    };
                    match inner_type {
                        APPLICATION_DATA => {
                            if app_wr.write_all(content).await.is_err() {
                                break;
                            }
                            if let Some(splice) = &splice {
                                handed_over += content.len() as u64;
                                splice.diag_handed(handed_over);
                                splice.wait_acked(handed_over).await;
                            }
                        }
                        ALERT => break,
                        HANDSHAKE => {
                            // Post-handshake messages (NST /
                            // KeyUpdate, possibly fragmented or
                            // coalesced): buffer and parse at
                            // the top of the loop, where read
                            // keys rotate for the next record.
                            pending.extend_from_slice(content);
                        }
                        _ => break,
                    }
                }
                _ => break,
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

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
/// public_name, kem_id). The ECH handshake itself is not ported;
/// callers error explicitly after parsing.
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

// ---- REALITY server (metacubex/utls reality.go RealityServer,
// official common/tls/reality_server.go) ----
//
// Mirror design: the ClientHello is forwarded verbatim to the
// handshake destination; its ServerHello determines suite/group
// and record shape. If the session-ID authentication decrypts
// (ECDH server private_key x client x25519 share, HKDF-SHA256
// salt=random[:20] info="REALITY", AES-256-GCM nonce=random[20:],
// AAD=hello with zeroed session ID) and short_id/time checks
// pass, we complete TLS 1.3 ourselves: ServerHello copied from
// the destination with our key share substituted (X25519 or
// X25519MLKEM768 encapsulation), EncryptedExtensions, a
// self-signed ed25519 certificate whose signature bytes are
// HMAC-SHA512(authKey, ed25519 public key), CertificateVerify,
// Finished. Otherwise the connection is spliced to the
// destination (fallback), exactly like upstream.
// Deviations: record-length mimicry of the destination flight
// (handshakeLen/useless records) is not reproduced; the
// destination connection is closed after its ServerHello on
// authenticated connections; handshake dialer options are not
// modeled (system resolution in the caller).

pub struct RealityServerConfig {
    pub server_name: String,
    pub alpn: Vec<String>,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub max_time_difference: Option<std::time::Duration>,
}

struct ClientHelloInfo {
    random: [u8; 32],
    session_id: Vec<u8>,
    server_name: String,
    alpn: Vec<String>,
    key_shares: Vec<(u16, Vec<u8>)>,
}

fn parse_client_hello(message: &[u8]) -> Result<ClientHelloInfo, CoreError> {
    let mut r = Reader::new(message);
    if r.u8()? != 1 {
        return Err(msg("reality: expected ClientHello"));
    }
    let body = r.vec24()?.to_vec();
    let mut r = Reader::new(&body);
    r.take(2)?;
    let random: [u8; 32] = r.take(32)?.try_into().unwrap();
    let session_id = r.vec8()?.to_vec();
    r.vec16()?; // cipher suites
    r.vec8()?; // compression
    let extensions = r.vec16()?.to_vec();
    let mut info = ClientHelloInfo {
        random,
        session_id,
        server_name: String::new(),
        alpn: Vec::new(),
        key_shares: Vec::new(),
    };
    let mut er = Reader::new(&extensions);
    while er.pos < extensions.len() {
        let ext_type = er.u16()?;
        let data = er.vec16()?.to_vec();
        match ext_type {
            0 => {
                let mut sr = Reader::new(&data);
                let list = sr.vec16()?.to_vec();
                let mut lr = Reader::new(&list);
                while lr.pos < list.len() {
                    let name_type = lr.u8()?;
                    let name = lr.vec16()?.to_vec();
                    if name_type == 0 {
                        info.server_name = String::from_utf8_lossy(&name).into_owned();
                    }
                }
            }
            16 => {
                let mut ar = Reader::new(&data);
                let list = ar.vec16()?.to_vec();
                let mut lr = Reader::new(&list);
                while lr.pos < list.len() {
                    info.alpn
                        .push(String::from_utf8_lossy(lr.vec8()?).into_owned());
                }
            }
            51 => {
                let mut kr = Reader::new(&data);
                let list = kr.vec16()?.to_vec();
                let mut lr = Reader::new(&list);
                while lr.pos < list.len() {
                    let group = lr.u16()?;
                    let share = lr.vec16()?.to_vec();
                    info.key_shares.push((group, share));
                }
            }
            _ => {}
        }
    }
    Ok(info)
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

/// Minimal self-signed ed25519 certificate (Go x509
/// CreateCertificate with empty template, realityServerCert);
/// signature bytes replaced by the caller with the REALITY HMAC.
fn ed25519_cert_der(public_key: &[u8], signature: &[u8]) -> Vec<u8> {
    // AlgorithmIdentifier id-Ed25519 (1.3.101.112).
    let alg = der_wrap(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let mut tbs = Vec::new();
    // version [0] explicit v3 (2)
    tbs.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x02, &[2])));
    tbs.extend_from_slice(&der_wrap(0x02, &[0])); // serial 0
    tbs.extend_from_slice(&alg);
    tbs.extend_from_slice(&der_wrap(0x30, &[])); // issuer (empty)
                                                 // validity 2024-01-01 .. 2049-01-01 UTC
    let mut validity = der_wrap(0x17, b"240101000000Z");
    validity.extend_from_slice(&der_wrap(0x17, b"490101000000Z"));
    tbs.extend_from_slice(&der_wrap(0x30, &validity));
    tbs.extend_from_slice(&der_wrap(0x30, &[])); // subject (empty)
    let mut spki = alg.clone();
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(public_key);
    spki.extend_from_slice(&der_wrap(0x03, &bit_string));
    tbs.extend_from_slice(&der_wrap(0x30, &spki));
    let mut cert = der_wrap(0x30, &tbs);
    cert.extend_from_slice(&alg);
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(signature);
    cert.extend_from_slice(&der_wrap(0x03, &sig_bits));
    der_wrap(0x30, &cert)
}

async fn splice(
    mut a: BoxStream,
    mut b: BoxStream,
    class: RealityFailure,
) -> Result<BoxStream, CoreError> {
    // Fallback: bidirectional copy until either side closes;
    // the returned stream is already consumed, so signal error
    // after splicing (upstream returns "processed invalid
    // connection" to the inbound handler). The failure class
    // is counted before splicing (a mask connection may live
    // long) and only labels the internal error — the peer
    // sees the dest exactly as before.
    record_reality_failure(class);
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    Err(msg(format!(
        "reality: processed invalid connection [class={}]",
        class.label()
    )))
}

/// Server-side REALITY session-ID authentication with
/// classified failures (see `RealityFailure`): ECDH server
/// private_key x client x25519 share (standalone or the
/// x25519 half of X25519MLKEM768), HKDF-SHA256
/// salt=random[:20] info="REALITY", AES-256-GCM
/// nonce=random[20:], AAD=hello with zeroed session ID,
/// then SNI / time / short_id checks in the original order.
fn authenticate_reality_client(
    info: &ClientHelloInfo,
    hello_message: &[u8],
    config: &RealityServerConfig,
) -> Result<Vec<u8>, RealityFailure> {
    let peer_pub = info
        .key_shares
        .iter()
        .find(|(g, d)| *g == 29 && d.len() == 32)
        .map(|(_, d)| d.clone())
        .or_else(|| {
            info.key_shares
                .iter()
                .find(|(g, d)| *g == 4588 && d.len() == 1184 + 32)
                .map(|(_, d)| d[1184..].to_vec())
        })
        .ok_or(RealityFailure::NoAuthShare)?;
    let secret = x25519_dalek::StaticSecret::from(config.private_key);
    let peer_arr: [u8; 32] = peer_pub
        .as_slice()
        .try_into()
        .map_err(|_| RealityFailure::NoAuthShare)?;
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer_arr));
    if shared.as_bytes() == &[0u8; 32] {
        return Err(RealityFailure::ZeroSharedSecret);
    }
    let auth_key = hkdf_sha256(shared.as_bytes(), &info.random[..20], b"REALITY", 32);
    if info.server_name != config.server_name {
        return Err(RealityFailure::SniMismatch);
    }
    if info.session_id.len() != 32 {
        return Err(RealityFailure::SessionIdLength);
    }
    let mut aad = hello_message.to_vec();
    // Session ID offset in handshake message: 4 + 2 + 32 + 1.
    if aad.len() < 71 {
        return Err(RealityFailure::SessionIdDecrypt);
    }
    aad[39..71].fill(0);
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&auth_key)
        .map_err(|_| RealityFailure::SessionIdDecrypt)?;
    let plain = cipher
        .decrypt(
            (&info.random[20..32]).into(),
            Payload {
                msg: &info.session_id,
                aad: &aad,
            },
        )
        .map_err(|_| RealityFailure::SessionIdDecrypt)?;
    if plain.len() != 16 {
        return Err(RealityFailure::SessionIdDecrypt);
    }
    let client_time = u32::from_be_bytes(plain[4..8].try_into().unwrap()) as i64;
    if let Some(max_diff) = config.max_time_difference {
        let now = runtime::unix_now_secs() as i64;
        if (now - client_time).abs() > max_diff.as_secs() as i64 {
            return Err(RealityFailure::TimeSkew);
        }
    }
    let short_id: [u8; 8] = plain[8..16].try_into().unwrap();
    if !config.short_ids.contains(&short_id) {
        return Err(RealityFailure::ShortIdMismatch);
    }
    Ok(auth_key)
}

pub async fn reality_accept(
    mut stream: BoxStream,
    config: &RealityServerConfig,
    mut dest: BoxStream,
) -> Result<BoxStream, CoreError> {
    // Read ClientHello record (may be fragmented across records
    // in theory; clients send one).
    let (content_type, hello_payload) = read_record(&mut stream).await?;
    if content_type != HANDSHAKE {
        return Err(msg("reality: expected handshake record"));
    }
    let hello_message = hello_payload.clone();
    let info = parse_client_hello(&hello_message)?;
    // Mirror to destination regardless; fallback splices.
    let mut record = vec![HANDSHAKE, 0x03, 0x01];
    record.extend_from_slice(&(hello_payload.len() as u16).to_be_bytes());
    record.extend_from_slice(&hello_payload);
    if dest.write_all(&record).await.is_err() {
        return Err(msg("reality: failed to write to dest"));
    }
    // Authenticate session ID, classifying every failure
    // for diagnostics; any failure still splices to dest.
    let auth_key = authenticate_reality_client(&info, &hello_message, config);
    let auth_key = match auth_key {
        Ok(auth_key) => auth_key,
        Err(class) => return splice(stream, dest, class).await,
    };
    // Destination ServerHello determines suite + group.
    let (dest_type, dest_hello) = match read_record(&mut dest).await {
        Ok(v) => v,
        Err(_) => {
            return splice(stream, dest, RealityFailure::DestServerHelloInvalid).await;
        }
    };
    if dest_type != HANDSHAKE {
        return splice(stream, dest, RealityFailure::DestServerHelloInvalid).await;
    }
    let (sh_message, suite, group, dest_share) = match parse_server_hello(&dest_hello) {
        Ok((message, suite, group, share, ServerHelloKind::ServerHello, _, _)) => {
            (message, suite, group, share)
        }
        // Dest asked for a retry: there is no final
        // ServerHello to mirror, so this authenticated
        // connection still falls back to the dest.
        Ok((.., ServerHelloKind::HelloRetryRequest, _, _)) => {
            return splice(stream, dest, RealityFailure::DestHelloRetryRequest).await;
        }
        Err(_) => {
            return splice(stream, dest, RealityFailure::DestServerHelloInvalid).await;
        }
    };
    // Our key share + shared secret for the selected group.
    let client_share = info
        .key_shares
        .iter()
        .find(|(g, _)| *g == group)
        .map(|(_, d)| d.clone());
    let Some(client_share) = client_share else {
        return splice(stream, dest, RealityFailure::DestShareMissing).await;
    };
    let (server_share, shared) = match group {
        29 => {
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&rand_bytes(32));
            let private = x25519_dalek::StaticSecret::from(secret);
            let public = x25519_dalek::PublicKey::from(&private).as_bytes().to_vec();
            let peer: [u8; 32] = match client_share.as_slice().try_into() {
                Ok(p) => p,
                Err(_) => {
                    return splice(stream, dest, RealityFailure::DestShareMissing).await;
                }
            };
            let shared = private
                .diffie_hellman(&x25519_dalek::PublicKey::from(peer))
                .as_bytes()
                .to_vec();
            (public, shared)
        }
        4588 => {
            if client_share.len() != 1184 + 32 {
                return splice(stream, dest, RealityFailure::DestShareMissing).await;
            }
            let ek_array = match ml_kem::array::Array::try_from(&client_share[..1184]) {
                Ok(a) => a,
                Err(_) => {
                    return splice(stream, dest, RealityFailure::DestShareMissing).await;
                }
            };
            let ek = match ml_kem::EncapsulationKey768::new(&ek_array) {
                Ok(ek) => ek,
                Err(_) => {
                    return splice(stream, dest, RealityFailure::DestShareMissing).await;
                }
            };
            let mut m = [0u8; 32];
            m.copy_from_slice(&rand_bytes(32));
            let (ct, mlkem_shared) = ek.encapsulate_deterministic(&ml_kem::B32::from(m));
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&rand_bytes(32));
            let private = x25519_dalek::StaticSecret::from(secret);
            let peer: [u8; 32] = client_share[1184..].try_into().unwrap();
            let x_shared = private.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
            let mut share = ct.to_vec();
            share.extend_from_slice(x25519_dalek::PublicKey::from(&private).as_bytes());
            let mut shared = mlkem_shared.to_vec();
            shared.extend_from_slice(x_shared.as_bytes());
            (share, shared)
        }
        _ => return splice(stream, dest, RealityFailure::DestGroupUnsupported).await,
    };
    if server_share.len() != dest_share.len() {
        return splice(stream, dest, RealityFailure::DestShareMissing).await;
    }
    drop(dest);
    // ServerHello: destination's, key share substituted in place.
    let mut server_hello = sh_message.clone();
    if let Some(pos) = server_hello
        .windows(dest_share.len())
        .position(|w| w == dest_share.as_slice())
    {
        server_hello[pos..pos + dest_share.len()].copy_from_slice(&server_share);
    } else {
        return Err(msg("reality: dest key share not found in ServerHello"));
    }
    let mut transcript = hello_message.clone();
    transcript.extend_from_slice(&server_hello);
    let zeros = vec![0u8; suite.hash_len()];
    let early = suite.hkdf_extract(&zeros, &zeros);
    let derived = suite.derive_secret(&early, "derived", &[]);
    let handshake_secret = suite.hkdf_extract(&derived, &shared);
    let client_hs = suite.derive_secret(&handshake_secret, "c hs traffic", &transcript);
    let server_hs = suite.derive_secret(&handshake_secret, "s hs traffic", &transcript);

    // EncryptedExtensions (ALPN selection).
    let mut ee_exts = Vec::new();
    let selected_alpn = config
        .alpn
        .iter()
        .find(|a| info.alpn.contains(a))
        .cloned()
        .or_else(|| {
            if config.alpn.is_empty() {
                info.alpn.first().cloned()
            } else {
                None
            }
        });
    if let Some(alpn) = &selected_alpn {
        let mut list = vec![alpn.len() as u8];
        list.extend_from_slice(alpn.as_bytes());
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        ee_exts.extend_from_slice(&16u16.to_be_bytes());
        ee_exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ee_exts.extend_from_slice(&data);
    }
    let mut ee_body = (ee_exts.len() as u16).to_be_bytes().to_vec();
    ee_body.extend_from_slice(&ee_exts);
    let mut flight = Vec::new();
    flight.push(8u8);
    flight.extend_from_slice(&(ee_body.len() as u32).to_be_bytes()[1..]);
    flight.extend_from_slice(&ee_body);
    transcript.extend_from_slice(&flight);

    // Certificate: ed25519 self-signed, signature = HMAC.
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| msg("reality: ed25519 key generation failed"))?;
    let key_pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| msg("reality: ed25519 key parse failed"))?;
    use ring::signature::KeyPair as _;
    let ed_pub = key_pair.public_key().as_ref().to_vec();
    let signature = hmac::<sha2::Sha512>(&auth_key, &ed_pub, 128);
    let cert_der = ed25519_cert_der(&ed_pub, &signature);
    let mut cert_list = Vec::new();
    cert_list.extend_from_slice(&(cert_der.len() as u32).to_be_bytes()[1..]);
    cert_list.extend_from_slice(&cert_der);
    cert_list.extend_from_slice(&0u16.to_be_bytes());
    let mut cert_body = vec![0u8];
    cert_body.extend_from_slice(&(cert_list.len() as u32).to_be_bytes()[1..]);
    cert_body.extend_from_slice(&cert_list);
    let mut cert_msg = vec![11u8];
    cert_msg.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
    cert_msg.extend_from_slice(&cert_body);
    flight.extend_from_slice(&cert_msg);
    transcript.extend_from_slice(&cert_msg);

    // CertificateVerify (ed25519, 0x0807).
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&suite.hash(&transcript));
    let cv_signature = key_pair.sign(&signed);
    let mut cv_body = 0x0807u16.to_be_bytes().to_vec();
    cv_body.extend_from_slice(&(cv_signature.as_ref().len() as u16).to_be_bytes());
    cv_body.extend_from_slice(cv_signature.as_ref());
    let mut cv_msg = vec![15u8];
    cv_msg.extend_from_slice(&(cv_body.len() as u32).to_be_bytes()[1..]);
    cv_msg.extend_from_slice(&cv_body);
    flight.extend_from_slice(&cv_msg);
    transcript.extend_from_slice(&cv_msg);

    // Finished.
    let finished_key = suite.expand_label(&server_hs, "finished", &[], suite.hash_len());
    let verify_data = suite.hmac(&finished_key, &suite.hash(&transcript));
    let mut fin_msg = vec![20u8];
    fin_msg.extend_from_slice(&(verify_data.len() as u32).to_be_bytes()[1..]);
    fin_msg.extend_from_slice(&verify_data);
    flight.extend_from_slice(&fin_msg);
    transcript.extend_from_slice(&fin_msg);

    // Send SH + CCS + encrypted flight.
    let mut out = vec![HANDSHAKE, 0x03, 0x03];
    out.extend_from_slice(&(server_hello.len() as u16).to_be_bytes());
    out.extend_from_slice(&server_hello);
    out.extend_from_slice(&[CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1]);
    let server_key = suite.expand_label(&server_hs, "key", &[], suite.key_len());
    let server_iv = suite.expand_label(&server_hs, "iv", &[], 12);
    let mut inner = flight;
    inner.push(HANDSHAKE);
    let header = record_header(APPLICATION_DATA, inner.len() + 16);
    let cipher = suite.aead(&server_key, &server_iv, 0, &header, &inner, true)?;
    out.extend_from_slice(&header);
    out.extend_from_slice(&cipher);
    stream.write_all(&out).await?;

    // Client Finished (skip CCS).
    let client_key = suite.expand_label(&client_hs, "key", &[], suite.key_len());
    let client_iv = suite.expand_label(&client_hs, "iv", &[], 12);
    let client_seq = 0u64;
    loop {
        let (content_type, payload) = read_record(&mut stream).await?;
        match content_type {
            CHANGE_CIPHER_SPEC => continue,
            APPLICATION_DATA => {
                let header = record_header(APPLICATION_DATA, payload.len());
                let plain = suite.aead(
                    &client_key,
                    &client_iv,
                    client_seq,
                    &header,
                    &payload,
                    false,
                )?;
                let _ = client_seq;
                let (content, inner_type) = strip_inner(&plain)?;
                if inner_type != HANDSHAKE || content.first() != Some(&20) {
                    return Err(msg("reality: expected client Finished"));
                }
                let finished_key =
                    suite.expand_label(&client_hs, "finished", &[], suite.hash_len());
                // Transcript through server Finished.
                let expected = suite.hmac(&finished_key, &suite.hash(&transcript));
                if content.len() != 4 + expected.len() || content[4..] != expected[..] {
                    return Err(msg("reality: client Finished verification failed"));
                }
                break;
            }
            _ => return Err(msg("reality: unexpected record before client Finished")),
        }
    }
    let derived = suite.derive_secret(&handshake_secret, "derived", &[]);
    let master = suite.hkdf_extract(&derived, &zeros);
    let client_app = suite.derive_secret(&master, "c ap traffic", &transcript);
    let server_app = suite.derive_secret(&master, "s ap traffic", &transcript);
    let app_client_key = suite.expand_label(&client_app, "key", &[], suite.key_len());
    let app_client_iv = suite.expand_label(&client_app, "iv", &[], 12);
    let app_server_key = suite.expand_label(&server_app, "key", &[], suite.key_len());
    let app_server_iv = suite.expand_label(&server_app, "iv", &[], 12);
    // app_bridge expects (write=client keys, read=server keys)
    // from the client's perspective; swap for the server.
    Ok(app_bridge_with_secrets(
        stream,
        suite,
        (app_server_key, app_server_iv),
        (app_client_key, app_client_iv),
        Some(server_app),
        Some(client_app),
        Vec::new(),
    ))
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
            if !shape.grease {
                continue;
            }
            let shares: Vec<KeyShare> = shape
                .key_shares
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
        let mut hello2 = hello_retry_hello(&hello1, &entries, Some(b"cookie-value")).unwrap();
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
    fn compress_certificate_not_advertised() {
        for fingerprint in [
            "chrome", "edge", "firefox", "safari", "ios", "android", "360",
        ] {
            let shape = shape_for(fingerprint);
            assert!(
                !shape.extensions.contains(&27),
                "{fingerprint} advertises compress_certificate"
            );
            let shares: Vec<KeyShare> = shape
                .key_shares
                .iter()
                .map(|g| gen_key_share(*g).unwrap())
                .collect();
            let (hello, _) = build_client_hello(
                &TlsOptions::default(),
                "example.com",
                &shape,
                &shares,
                &[0u8; 32],
            );
            assert!(
                ext_data(&hello, 27).is_none(),
                "{fingerprint} hello carries compress_certificate"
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
