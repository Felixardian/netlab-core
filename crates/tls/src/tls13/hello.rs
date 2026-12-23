//! Split from `tls13.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

#[derive(Clone)]
pub(crate) struct Shape {
    pub(crate) ciphers: Vec<u16>,
    pub(crate) groups: Vec<u16>,
    pub(crate) sigalgs: Vec<u16>,
    /// Extension types in order; payloads built by build_extension.
    pub(crate) extensions: Vec<u16>,
    pub(crate) grease: bool,
    pub(crate) grease_last: bool,
    pub(crate) default_alpn: Vec<String>,
    /// Key-share groups actually sent (subset of groups we can do).
    pub(crate) key_shares: Vec<u16>,
    pub(crate) ec_point_formats: Vec<u8>,
    /// Chrome >= 106 shuffles extension order per hello
    /// (GREASE first/last stay pinned).
    pub(crate) shuffle_extensions: bool,
    /// supported_versions after GREASE.
    pub(crate) versions: Vec<u16>,
    /// GREASE ECH extension (0xfe0d) payload shape:
    /// (aead ids, payload lengths), meow-rs reality_hello
    /// profile tables.
    pub(crate) grease_ech: Option<(Vec<u16>, Vec<u16>)>,
}

pub(crate) fn chrome_shape(pq: bool) -> Shape {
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

pub(crate) fn firefox_shape() -> Shape {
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

pub(crate) fn safari_shape(ios: bool) -> Shape {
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
pub(crate) fn plain_shape() -> Shape {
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

pub(crate) fn shape_for(fingerprint: &str) -> Shape {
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

pub(crate) fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let j = (rand_bytes(1)[0] as usize) % (i + 1);
        v.swap(i, j);
    }
}

pub(crate) fn grease_value() -> u16 {
    let b = rand_bytes(1)[0] & 0xf0 | 0x0a;
    u16::from_be_bytes([b, b])
}

pub(crate) enum SharePrivate {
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

pub(crate) struct KeyShare {
    pub(crate) group: u16,
    pub(crate) private: SharePrivate,
    pub(crate) public: Vec<u8>,
}

#[cfg(test)]
pub(crate) fn gen_key_share(group: u16) -> Result<KeyShare, CoreError> {
    gen_key_share_with_x25519(group, None)
}

/// `x25519_secret`: reuse one X25519 keypair for the standalone
/// share and the X25519MLKEM768 hybrid half (clash-rs rustls
/// fork RealityHybridKeyExchange principle): whichever share a
/// REALITY server authenticates on, it derives the same auth
/// key. meow-rs/uTLS keep the two apart and authenticate on the
/// standalone share; unifying is compatible with both server
/// behaviours.
pub(crate) fn gen_key_share_with_x25519(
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
    pub(crate) fn agree(self, peer_public: &[u8]) -> Result<Vec<u8>, CoreError> {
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
    pub(crate) fn x25519_secret(&self) -> Option<&x25519_dalek::StaticSecret> {
        match &self.private {
            SharePrivate::X25519(secret) => Some(secret),
            // Hybrid half: same key as the standalone share
            // under REALITY (gen_key_share_with_x25519).
            SharePrivate::X25519MlKem768 { x25519, .. } => Some(x25519),
            _ => None,
        }
    }
}

pub(crate) fn ext(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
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
pub(crate) struct Grease {
    pub(crate) cipher: u16,
    pub(crate) group: u16,
    pub(crate) extension1: u16,
    pub(crate) extension2: u16,
    pub(crate) version: u16,
}

impl Grease {
    pub(crate) fn new() -> Self {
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

pub(crate) struct HelloContext<'a> {
    pub(crate) server_name: Option<String>,
    pub(crate) alpn: Vec<String>,
    pub(crate) shape: &'a Shape,
    pub(crate) shares: &'a [KeyShare],
    pub(crate) grease: Grease,
}

pub(crate) fn build_extension(ext_type: u16, ctx: &HelloContext) -> Option<Vec<u8>> {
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
pub(crate) fn build_client_hello(
    tls: &TlsOptions,
    server: &str,
    shape: &Shape,
    shares: &[KeyShare],
    session_id: &[u8; 32],
) -> (Vec<u8>, [u8; 32]) {
    build_client_hello_hrr(tls, server, shape, shares, session_id, None, None)
}

pub(crate) fn build_client_hello_hrr(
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
pub(crate) fn hello_retry_hello(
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
