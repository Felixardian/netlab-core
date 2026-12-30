//! Split from `tls13.rs` (layout batch6b, pure move).
//!
//! Batch 2 (uTLS wiring): the hand-written hello builder is
//! catalogue-driven. `parrot_shape` transcribes a
//! `common::utls_catalog::Parrot` into a `Shape` verbatim
//! (cipher/extension order, groups, sigalgs, ALPN, versions,
//! key shares, GREASE placeholder positions, ALPS codepoint,
//! compress_certificate algorithms, GREASE ECH suites);
//! GREASE placeholders (0x0a0a) in the lists are substituted
//! with per-hello GREASE values at build time. REALITY and plain uTLS
//! share catalogue profiles. Vision alone retains the legacy shapes.

#[allow(unused_imports)]
use super::*;
use common::utls_catalog::{
    Extension as CatalogExtension, OfficialTarget, Parrot, GREASE_PLACEHOLDER,
};

/// One extension slot in wire order. `Grease` is a GREASE
/// extension (per-hello GREASE type; first one empty body,
/// second one zero byte, per upstream `applyPreset`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExtSpec {
    Grease,
    Type(u16),
}

impl ExtSpec {
    pub(crate) fn type_id(self) -> Option<u16> {
        match self {
            ExtSpec::Grease => None,
            ExtSpec::Type(type_id) => Some(type_id),
        }
    }
}

/// GREASE ECH (0xfe0d) payload shape: candidate HPKE
/// (kdf_id, aead_id) suites and wire payload lengths.
#[derive(Clone)]
pub(crate) struct GreaseEchSpec {
    pub(crate) suites: Vec<(u16, u16)>,
    pub(crate) payload_lens: Vec<u16>,
}

#[derive(Clone, Default)]
pub(crate) struct Shape {
    /// Cipher suites in wire order; may contain
    /// `GREASE_PLACEHOLDER`.
    pub(crate) ciphers: Vec<u16>,
    /// supported_groups in wire order; may contain the
    /// GREASE placeholder.
    pub(crate) groups: Vec<u16>,
    /// signature_algorithms in wire order; may contain the
    /// GREASE placeholder (chrome_155).
    pub(crate) sigalgs: Vec<u16>,
    /// Extension slots in wire order (pre-shuffle base order
    /// for shuffle parrots).
    pub(crate) extensions: Vec<ExtSpec>,
    pub(crate) default_alpn: Vec<String>,
    /// Key-share groups in wire order; may contain the
    /// GREASE placeholder (a 1-byte GREASE share entry).
    pub(crate) key_shares: Vec<u16>,
    /// ec_point_formats values (wire adds the length byte).
    pub(crate) ec_point_formats: Vec<u8>,
    /// Chrome >= 106 shuffles extension order per hello
    /// (GREASE/padding/pre_shared_key slots stay pinned).
    pub(crate) shuffle_extensions: bool,
    /// supported_versions in wire order; may contain the
    /// GREASE placeholder. Empty = no extension (TLS 1.2
    /// parrot).
    pub(crate) versions: Vec<u16>,
    pub(crate) grease_ech: Option<GreaseEchSpec>,
    /// compress_certificate algorithms (1=zlib, 2=brotli,
    /// 3=zstd); empty = extension absent. Advertised only
    /// when the client can decompress (client.rs).
    pub(crate) compress_certificate: Vec<u16>,
    /// application_settings (ALPS): (codepoint, protocols).
    pub(crate) alps: Option<(u16, Vec<String>)>,
    pub(crate) psk_modes: Vec<u8>,
    pub(crate) delegated_credentials: Vec<u16>,
    pub(crate) record_size_limit: Option<u16>,
    pub(crate) trust_anchors: Vec<Vec<u8>>,
    /// Session ID = SHA-256(client random) (chrome 58/62).
    pub(crate) session_id_sha256: bool,
    /// Hybrid and classical shares share one X25519 key
    /// (firefox_148 upstream flag).
    pub(crate) reuse_hybrid_classical: bool,
}

impl Shape {
    pub(crate) fn extension_order(&self) -> Vec<ExtSpec> {
        // Extension order: shuffle parrots shuffle every slot
        // except GREASE / padding / pre_shared_key, which stay
        // pinned at their catalogue positions (upstream
        // ShuffleChromeTLSExtensions).
        let mut extension_order = self.extensions.clone();
        if self.shuffle_extensions {
            let pinned = |ext: &ExtSpec| {
                *ext == ExtSpec::Grease || matches!(ext.type_id(), Some(21) | Some(41))
            };
            let mut slots: Vec<ExtSpec> = extension_order
                .iter()
                .copied()
                .filter(|ext| !pinned(ext))
                .collect();
            shuffle(&mut slots);
            let mut slots = slots.into_iter();
            for ext in &mut extension_order {
                if !pinned(ext) {
                    *ext = slots.next().unwrap();
                }
            }
        }
        extension_order
    }

    /// Fixed REALITY presets bypass the ordinary utlsALPNWrapper. Generated
    /// profiles take NextProtos when the generator selected an ALPN slot.
    pub(crate) fn effective_alpn<'a>(&'a self, tls: &'a TlsOptions) -> &'a [String] {
        let generated = tls
            .utls
            .as_ref()
            .is_some_and(|u| u.enabled && u.fingerprint == "randomized");
        if !self.has_ext(16) || (generated && self.default_alpn.is_empty()) {
            return &[];
        }
        let reality = tls.reality.as_ref().is_some_and(|r| r.enabled);
        if tls.alpn.is_empty() || (reality && !generated) {
            &self.default_alpn
        } else {
            &tls.alpn
        }
    }

    // Only the ordinary wrapper filters the preset's ALPS protocols,
    // and only when NextProtos is nonempty. REALITY keeps both codepoints.
    pub(crate) fn effective_alps(&self, tls: &TlsOptions) -> Vec<String> {
        let Some((_, protocols)) = &self.alps else {
            return Vec::new();
        };
        let filter = !tls.alpn.is_empty() && !tls.reality.as_ref().is_some_and(|r| r.enabled);
        protocols
            .iter()
            .filter(|p| !filter || tls.alpn.contains(p))
            .cloned()
            .collect()
    }

    pub(crate) fn has_ext(&self, type_id: u16) -> bool {
        self.extensions
            .iter()
            .any(|ext| ext.type_id() == Some(type_id))
    }
    /// Any GREASE element (placeholder in a list or a GREASE
    /// extension slot).
    #[cfg(test)]
    pub(crate) fn grease(&self) -> bool {
        self.ciphers.contains(&GREASE_PLACEHOLDER)
            || self.groups.contains(&GREASE_PLACEHOLDER)
            || self.extensions.contains(&ExtSpec::Grease)
    }
    /// Real key-share groups to generate (placeholder out).
    pub(crate) fn share_groups(&self) -> Vec<u16> {
        self.key_shares
            .iter()
            .copied()
            .filter(|group| *group != GREASE_PLACEHOLDER)
            .collect()
    }
}

fn exts(types: &[u16]) -> Vec<ExtSpec> {
    types
        .iter()
        .map(|type_id| ExtSpec::Type(*type_id))
        .collect()
}

/// Legacy Vision and randomized Chrome base.
pub(crate) fn chrome_shape(pq: bool) -> Shape {
    let _ = pq;
    // Modern Chrome (and current REALITY servers) require the
    // X25519MLKEM768 share first.
    Shape {
        ciphers: vec![
            GREASE_PLACEHOLDER,
            0x1301,
            0x1302,
            0x1303,
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xcca9,
            0xcca8,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
            0x002f,
            0x0035,
        ],
        groups: vec![GREASE_PLACEHOLDER, 4588, 29, 23, 24],
        sigalgs: vec![
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ],
        extensions: [
            vec![ExtSpec::Grease],
            exts(&[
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
                21,    // padding (emitted only in the 256..512 window)
            ]),
            vec![ExtSpec::Grease],
        ]
        .concat(),
        default_alpn: vec!["h2".into(), "http/1.1".into()],
        key_shares: vec![GREASE_PLACEHOLDER, 4588, 29],
        ec_point_formats: vec![0],
        shuffle_extensions: true,
        versions: vec![GREASE_PLACEHOLDER, 0x0304, 0x0303],
        grease_ech: Some(GreaseEchSpec {
            suites: vec![(0x0001, 0x0001)],
            payload_lens: vec![144, 176, 208, 240],
        }),
        alps: Some((17513, vec!["h2".into()])),
        psk_modes: vec![1],
        ..Default::default()
    }
}

/// Legacy Firefox shape (Vision only; the plain
/// firefox fingerprint uses the firefox_148 parrot).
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
        extensions: exts(&[
            0, 23, 65281, 10, 11, 35, 16, 5, 34, // delegated_credentials
            13, 43, 51, 45, 28, 65037, 21, // record_size_limit, GREASE ECH, padding
        ]),
        default_alpn: vec!["h2".into(), "http/1.1".into()],
        key_shares: vec![29, 23],
        ec_point_formats: vec![0],
        shuffle_extensions: false,
        versions: vec![0x0304, 0x0303],
        grease_ech: Some(GreaseEchSpec {
            suites: vec![(0x0001, 0x0001), (0x0001, 0x0003)],
            payload_lens: vec![239],
        }),
        psk_modes: vec![1],
        delegated_credentials: vec![0x0403, 0x0503, 0x0603, 0x0203],
        record_size_limit: Some(0x4001),
        ..Default::default()
    }
}

/// Legacy Safari/iOS shape (Vision only; the plain
/// safari/ios fingerprints use the safari_26_3 / ios_14
/// parrots). Current Safari hello as sent by official
/// sing-box uTLS (GREASE, X25519MLKEM768 + X25519 shares,
/// application_settings_new; compress_certificate omitted,
/// see module docs). REALITY servers validate hello
/// consistency; the old Safari 16 shape with an injected
/// MLKEM share is rejected.
pub(crate) fn safari_shape(ios: bool) -> Shape {
    let _ = ios;
    Shape {
        ciphers: vec![
            GREASE_PLACEHOLDER,
            0x1301,
            0x1302,
            0x1303,
            0xc02c,
            0xc02b,
            0xcca9,
            0xc030,
            0xc02f,
            0xcca8,
            0xc00a,
            0xc009,
            0xc014,
            0xc013,
            0x009d,
            0x009c,
            0x0035,
            0x002f,
            0xc008,
            0xc012,
            0x000a,
        ],
        groups: vec![GREASE_PLACEHOLDER, 4588, 29, 23, 24, 25],
        sigalgs: vec![
            0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ],
        extensions: [
            vec![ExtSpec::Grease],
            exts(&[0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43, 21]),
            vec![ExtSpec::Grease],
        ]
        .concat(),
        default_alpn: vec!["h2".into(), "http/1.1".into()],
        key_shares: vec![GREASE_PLACEHOLDER, 4588, 29],
        ec_point_formats: vec![0],
        shuffle_extensions: false,
        versions: vec![GREASE_PLACEHOLDER, 0x0304, 0x0303, 0x0302, 0x0301],
        psk_modes: vec![1],
        ..Default::default()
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
        extensions: exts(&[0, 10, 11, 13, 16, 45, 43, 51]),
        default_alpn: Vec::new(),
        key_shares: vec![4588, 29],
        ec_point_formats: vec![0],
        shuffle_extensions: false,
        versions: vec![0x0304],
        psk_modes: vec![1],
        ..Default::default()
    }
}

/// Vision without REALITY keeps its legacy handling.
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
            shape.extensions.retain(|ext| ext.type_id() != Some(65037));
            shape
        }
        "firefox" => firefox_shape(),
        "safari" => safari_shape(false),
        "ios" => safari_shape(true),
        "android" => Shape {
            // HelloAndroid_11_OkHttp approximation (legacy
            // Vision only; plain android is an
            // explicit dispatch error, batch 2).
            ciphers: vec![
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a,
            ],
            groups: vec![29, 23, 24],
            sigalgs: vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
            ],
            extensions: exts(&[0, 23, 65281, 10, 11, 35, 16, 5, 13, 43, 51, 45, 21]),
            default_alpn: vec!["h2".into(), "http/1.1".into()],
            key_shares: vec![29, 23],
            ec_point_formats: vec![0, 1, 2],
            shuffle_extensions: false,
            versions: vec![0x0304, 0x0303],
            psk_modes: vec![1],
            ..Default::default()
        },
        "360" | "qq" => Shape {
            // Older Chromium-based parrots: TLS1.3 ciphers first,
            // fewer extensions, no GREASE (legacy Vision
            // only; plain qq uses the qq_11_1 parrot, plain 360
            // is an explicit dispatch error, batch 2).
            ciphers: vec![
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
            groups: vec![29, 23, 24],
            sigalgs: vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806],
            extensions: exts(&[0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 43, 51, 45, 21]),
            default_alpn: vec!["h2".into(), "http/1.1".into()],
            key_shares: vec![29, 23],
            ec_point_formats: vec![0, 1, 2],
            shuffle_extensions: false,
            versions: vec![0x0304, 0x0303],
            psk_modes: vec![1],
            ..Default::default()
        },
        "random" => {
            // Official picks once at init among chrome/firefox/safari.
            match random_modern_pick().name {
                "firefox_148" => firefox_shape(),
                "safari_26_3" => safari_shape(false),
                _ => chrome_shape(false),
            }
        }
        "randomized" => vision_randomized_shape(),
        _ => chrome_shape(false),
    }
}

/// Legacy Vision-only template. Ordinary uTLS and REALITY use the
/// process-wide generated profile below.
fn vision_randomized_shape() -> Shape {
    let mut shape = chrome_shape(false);
    // Shuffle non-GREASE extension slots in place and the
    // non-GREASE ciphers (GREASE cipher stays first, as
    // before).
    let mut slots: Vec<ExtSpec> = shape
        .extensions
        .iter()
        .copied()
        .filter(|ext| *ext != ExtSpec::Grease)
        .collect();
    shuffle(&mut slots);
    let mut slots = slots.into_iter();
    for ext in &mut shape.extensions {
        if *ext != ExtSpec::Grease {
            *ext = slots.next().unwrap();
        }
    }
    shuffle(&mut shape.ciphers[1..]);
    shape
}

/// BoringPaddingStyle accounts for the four-byte extension header
/// and requires a nonempty body even at lengths 508 through 511.
pub(crate) fn hello_padding(len: usize) -> Option<usize> {
    (256..512)
        .contains(&len)
        .then(|| 508usize.saturating_sub(len).max(1))
}

/// common/tls/utls_client.go fixes the generator seed per process.
/// Store only the public template. Randoms, key shares and session IDs
/// are generated separately for each connection.
pub(crate) fn randomized_shape() -> &'static Shape {
    static PROFILE: std::sync::OnceLock<Shape> = std::sync::OnceLock::new();
    PROFILE.get_or_init(|| {
        // u_parrots.go generateRandomizedSpec, with this backend's
        // existing cipher/signature set and TLS 1.2 minimum.
        let pick = |pct: usize| (rand_bytes(1)[0] as usize) * 100 < pct * 256;
        let mut shape = Shape {
            groups: vec![4588, 29, 23, 24],
            key_shares: vec![4588, 29, 23],
            versions: vec![0x0304, 0x0303],
            sigalgs: vec![0x0403, 0x0401, 0x0503, 0x0501, 0x0601, 0x0804],
            ec_point_formats: vec![0],
            psk_modes: vec![1],
            // The encoder suppresses this slot on a no-ALPN draw.
            extensions: exts(&[0, 35, 13, 11, 10, 16, 21, 51, 45, 43]),
            ..Default::default()
        };
        if pick(46) {
            shape.groups.push(25);
        }
        if pick(59) {
            shape.sigalgs.push(0x0603);
        }
        if pick(90) {
            shape.sigalgs.extend([0x0805, 0x0806]);
        }
        shuffle(&mut shape.sigalgs);
        if pick(70) {
            shape.default_alpn = vec!["h2".into(), "http/1.1".into()];
            if pick(33) {
                shape.alps = Some((17513, vec!["h2".into()]));
                shape.extensions.push(ExtSpec::Type(17513));
            }
        }
        for (kind, pct) in [(5, 74), (18, 46), (65281, 75), (23, 77)] {
            if pick(pct) {
                shape.extensions.push(ExtSpec::Type(kind));
            }
        }
        shuffle(&mut shape.extensions);
        let mut ciphers = chrome_shape(false).ciphers;
        ciphers.remove(0); // generated profiles do not use GREASE
        shuffle(&mut ciphers[..3]);
        shuffle(&mut ciphers[3..]);
        let total = ciphers.len();
        for cipher in ciphers {
            // removeRandomCiphers always retains the leading TLS 1.3 suite.
            if !pick(40 * shape.ciphers.len() / total) {
                shape.ciphers.push(cipher);
            }
        }
        shape
    })
}

/// `random` official target: picked once per process among
/// HelloChrome_Auto / HelloFirefox_Auto / HelloSafari_Auto
/// (official picks once at init), shared by dispatch,
/// boring and the hand-written builder so one config always
/// lands on one parrot.
pub(crate) fn random_modern_pick() -> &'static Parrot {
    use std::sync::OnceLock;
    static PICK: OnceLock<&'static Parrot> = OnceLock::new();
    PICK.get_or_init(|| {
        let name = match rand_bytes(1)[0] % 3 {
            0 => "chrome_133",
            1 => "firefox_148",
            _ => "safari_26_3",
        };
        common::utls_catalog::parrot(name).expect("catalogue parrot")
    })
}

/// The catalogue parrot an official fingerprint name
/// resolves to (`random` = the process pick); `None` for
/// `randomized` (generated, no fixed spec) and unknown
/// names (dispatch errors on those before any dial).
pub(crate) fn official_parrot(fingerprint: &str) -> Option<&'static Parrot> {
    match common::utls_catalog::resolve_official(fingerprint)? {
        OfficialTarget::Parrot(name) => common::utls_catalog::parrot(name),
        OfficialTarget::RandomModern => Some(random_modern_pick()),
        OfficialTarget::Randomized => None,
    }
}

/// Catalogue-driven shape: transcribe the parrot verbatim.
/// Deviations applied here (registered in utls_matrix):
/// supported_versions entries below TLS 1.2 are dropped
/// (TLS 1.0/1.1 removed); pre_shared_key is omitted at
/// build time without a session ticket (as upstream).
/// Everything else — including ALPS codepoint, trust
/// anchors, channel_id/NPN fake extensions and
/// compress_certificate algorithms — is emitted as
/// catalogued.
pub(crate) fn parrot_shape(parrot: &Parrot) -> Shape {
    let mut shape = Shape {
        ciphers: parrot.cipher_suites.to_vec(),
        shuffle_extensions: parrot.shuffle_extensions,
        session_id_sha256: parrot.session_id_sha256,
        ..Default::default()
    };
    for extension in parrot.extensions {
        match extension {
            CatalogExtension::Grease => shape.extensions.push(ExtSpec::Grease),
            CatalogExtension::SupportedGroups(groups) => {
                shape.groups = groups.to_vec();
                shape.extensions.push(ExtSpec::Type(10));
            }
            CatalogExtension::EcPointFormats(formats) => {
                shape.ec_point_formats = formats.to_vec();
                shape.extensions.push(ExtSpec::Type(11));
            }
            CatalogExtension::SignatureAlgorithms(sigalgs) => {
                shape.sigalgs = sigalgs.to_vec();
                shape.extensions.push(ExtSpec::Type(13));
            }
            CatalogExtension::Alpn(protocols) => {
                shape.default_alpn = protocols.iter().map(|p| p.to_string()).collect();
                shape.extensions.push(ExtSpec::Type(16));
            }
            CatalogExtension::KeyShare {
                groups,
                reuse_hybrid_classical,
            } => {
                shape.key_shares = groups.to_vec();
                shape.reuse_hybrid_classical = *reuse_hybrid_classical;
                shape.extensions.push(ExtSpec::Type(51));
            }
            CatalogExtension::PskKeyExchangeModes(modes) => {
                shape.psk_modes = modes.to_vec();
                shape.extensions.push(ExtSpec::Type(45));
            }
            CatalogExtension::SupportedVersions(versions) => {
                shape.versions = versions
                    .iter()
                    .copied()
                    .filter(|version| *version == GREASE_PLACEHOLDER || *version >= 0x0303)
                    .collect();
                shape.extensions.push(ExtSpec::Type(43));
            }
            CatalogExtension::CompressCertificate(algorithms) => {
                shape.compress_certificate = algorithms.to_vec();
                shape.extensions.push(ExtSpec::Type(27));
            }
            CatalogExtension::ApplicationSettings {
                new_codepoint,
                protocols,
            } => {
                let codepoint = if *new_codepoint { 17613 } else { 17513 };
                shape.alps = Some((codepoint, protocols.iter().map(|p| p.to_string()).collect()));
                shape.extensions.push(ExtSpec::Type(codepoint));
            }
            CatalogExtension::GreaseEch {
                suites,
                payload_lens,
            } => {
                shape.grease_ech = Some(GreaseEchSpec {
                    suites: suites.to_vec(),
                    // Catalogue lengths are pre-encryption;
                    // wire payload is 16 bytes longer.
                    payload_lens: payload_lens.iter().map(|len| len + 16).collect(),
                });
                shape.extensions.push(ExtSpec::Type(65037));
            }
            CatalogExtension::DelegatedCredentials(sigalgs) => {
                shape.delegated_credentials = sigalgs.to_vec();
                shape.extensions.push(ExtSpec::Type(34));
            }
            CatalogExtension::RecordSizeLimit(limit) => {
                shape.record_size_limit = Some(*limit);
                shape.extensions.push(ExtSpec::Type(28));
            }
            CatalogExtension::TrustAnchors(ids) => {
                shape.trust_anchors = ids.iter().map(|id| id.to_vec()).collect();
                shape.extensions.push(ExtSpec::Type(0xca34));
            }
            other => {
                if let Some(type_id) = other.type_id() {
                    shape.extensions.push(ExtSpec::Type(type_id));
                }
            }
        }
    }
    shape
}

/// The outer REALITY handshake uses the requested uTLS profile even
/// with Vision. The splice belongs to a different (inner) TLS stream.
pub(crate) fn select_shape(tls: &TlsOptions, vision: bool) -> Shape {
    let utls_enabled = tls.utls.as_ref().is_some_and(|u| u.enabled);
    let reality = tls.reality.as_ref().is_some_and(|r| r.enabled);
    if !utls_enabled && !reality && !vision {
        return plain_shape();
    }
    let fingerprint = tls
        .utls
        .as_ref()
        .map(|u| u.fingerprint.as_str())
        .unwrap_or("");
    if vision && !reality {
        return shape_for(fingerprint);
    }
    match official_parrot(fingerprint) {
        Some(parrot) => parrot_shape(parrot),
        None if fingerprint == "randomized" => randomized_shape().clone(),
        // Unknown names error in dispatch before any dial;
        // direct callers keep the legacy fallback.
        None => shape_for(fingerprint),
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

/// Supply classical material only for an explicit template reuse marker
/// or to preserve the same share on a cookie retry.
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
            use p521::elliptic_curve::sec1::ToSec1Point;
            let secret = crate::tls::p521_secret().map_err(|e| msg(format!("tls13: {e}")))?;
            let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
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

pub(crate) fn agree_x25519(
    secret: &x25519_dalek::StaticSecret,
    peer_public: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let peer: [u8; 32] = peer_public
        .try_into()
        .map_err(|_| msg("tls13: bad x25519 key share"))?;
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
    if shared.as_bytes() == &[0u8; 32] {
        return Err(msg("tls13: key agreement failed"));
    }
    Ok(shared.as_bytes().to_vec())
}

impl KeyShare {
    pub(crate) fn agree(self, peer_public: &[u8]) -> Result<Vec<u8>, CoreError> {
        match self.private {
            SharePrivate::X25519(secret) => agree_x25519(&secret, peer_public),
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
    pub(crate) sigalg: u16,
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
            sigalg: grease_value(),
        }
    }
}

pub(crate) struct HelloContext<'a> {
    pub(crate) server_name: Option<String>,
    pub(crate) alpn: &'a [String],
    pub(crate) alps: Vec<String>,
    pub(crate) shape: &'a Shape,
    pub(crate) shares: &'a [KeyShare],
    pub(crate) grease: Grease,
}

fn u16_list(values: &[u16], grease: u16) -> Vec<u8> {
    let mut list = Vec::new();
    for value in values {
        let value = if *value == GREASE_PLACEHOLDER {
            grease
        } else {
            *value
        };
        list.extend_from_slice(&value.to_be_bytes());
    }
    let mut data = Vec::new();
    data.extend_from_slice(&(list.len() as u16).to_be_bytes());
    data.extend_from_slice(&list);
    data
}

fn protocol_list(protocols: &[String]) -> Vec<u8> {
    let mut list = Vec::new();
    for proto in protocols {
        list.push(proto.len() as u8);
        list.extend_from_slice(proto.as_bytes());
    }
    let mut data = Vec::new();
    data.extend_from_slice(&(list.len() as u16).to_be_bytes());
    data.extend_from_slice(&list);
    data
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
        10 => Some(u16_list(&shape.groups, ctx.grease.group)),
        11 => {
            let mut data = vec![shape.ec_point_formats.len() as u8];
            data.extend_from_slice(&shape.ec_point_formats);
            Some(data)
        }
        13 => Some(u16_list(&shape.sigalgs, ctx.grease.sigalg)),
        16 => {
            if ctx.alpn.is_empty() {
                return None;
            }
            Some(protocol_list(ctx.alpn))
        }
        18 => Some(Vec::new()), // SCT
        23 => Some(Vec::new()), // extended_master_secret
        27 => {
            // compress_certificate: algorithm list, vec8 of
            // u16 (RFC 8879).
            if shape.compress_certificate.is_empty() {
                return None;
            }
            let mut data = vec![(shape.compress_certificate.len() * 2) as u8];
            for algorithm in &shape.compress_certificate {
                data.extend_from_slice(&algorithm.to_be_bytes());
            }
            Some(data)
        }
        28 => Some(shape.record_size_limit?.to_be_bytes().to_vec()),
        34 => Some(u16_list(&shape.delegated_credentials, ctx.grease.sigalg)),
        35 => Some(Vec::new()), // session_ticket
        // pre_shared_key: omitted without a session ticket,
        // as upstream (no resumption wired).
        41 => None,
        43 => {
            if shape.versions.is_empty() {
                return None;
            }
            let mut data = vec![0u8]; // length filled below
            for version in &shape.versions {
                let version = if *version == GREASE_PLACEHOLDER {
                    ctx.grease.version
                } else {
                    *version
                };
                data.extend_from_slice(&version.to_be_bytes());
            }
            data[0] = (data.len() - 1) as u8;
            Some(data)
        }
        45 => {
            if shape.psk_modes.is_empty() {
                return None;
            }
            let mut data = vec![shape.psk_modes.len() as u8];
            data.extend_from_slice(&shape.psk_modes);
            Some(data)
        }
        51 => {
            let mut list = Vec::new();
            let mut shares = ctx.shares.iter();
            for group in &shape.key_shares {
                if *group == GREASE_PLACEHOLDER {
                    list.extend_from_slice(&ctx.grease.group.to_be_bytes());
                    list.extend_from_slice(&1u16.to_be_bytes());
                    list.push(0);
                } else if let Some(share) = shares.next() {
                    list.extend_from_slice(&share.group.to_be_bytes());
                    list.extend_from_slice(&(share.public.len() as u16).to_be_bytes());
                    list.extend_from_slice(&share.public);
                }
            }
            // Shares generated beyond the shape list (REALITY
            // HRR retention builds its own entries; this is
            // only a safety net for direct callers).
            for share in shares {
                list.extend_from_slice(&share.group.to_be_bytes());
                list.extend_from_slice(&(share.public.len() as u16).to_be_bytes());
                list.extend_from_slice(&share.public);
            }
            let mut data = Vec::new();
            data.extend_from_slice(&(list.len() as u16).to_be_bytes());
            data.extend_from_slice(&list);
            Some(data)
        }
        13172 => Some(Vec::new()), // next_protocol_negotiation (fake, as upstream)
        17513 | 17613 => (!ctx.alps.is_empty()).then(|| protocol_list(&ctx.alps)),
        30031 | 30032 => Some(Vec::new()), // channel_id (fake, as upstream)
        65037 => {
            // GREASE ECH (draft-ietf-tls-esni): outer hello,
            // candidate HPKE suite, random config_id/enc/
            // payload shaped like the parrot profile.
            let spec = shape.grease_ech.as_ref()?;
            let pick = |n: usize| (rand_bytes(1)[0] as usize) % n;
            let (kdf, aead) = spec.suites[pick(spec.suites.len())];
            let payload_len = spec.payload_lens[pick(spec.payload_lens.len())] as usize;
            let mut data = vec![0u8]; // outer
            data.extend_from_slice(&kdf.to_be_bytes());
            data.extend_from_slice(&aead.to_be_bytes());
            data.push(rand_bytes(1)[0]); // config_id
            data.extend_from_slice(&32u16.to_be_bytes());
            data.extend_from_slice(&rand_bytes(32));
            data.extend_from_slice(&(payload_len as u16).to_be_bytes());
            data.extend_from_slice(&rand_bytes(payload_len));
            Some(data)
        }
        0xca34 => {
            // trust_anchors: vec16 of vec8 trust anchor IDs.
            if shape.trust_anchors.is_empty() {
                return None;
            }
            let mut list = Vec::new();
            for id in &shape.trust_anchors {
                list.push(id.len() as u8);
                list.extend_from_slice(id);
            }
            let mut data = Vec::new();
            data.extend_from_slice(&(list.len() as u16).to_be_bytes());
            data.extend_from_slice(&list);
            Some(data)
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
    let server_name = crate::tls_dispatch::client_sni(tls, server);
    let grease = Grease::new();
    let ctx = HelloContext {
        server_name,
        alpn: shape.effective_alpn(tls),
        alps: shape.effective_alps(tls),
        shape,
        shares,
        grease,
    };
    let extension_order = shape.extension_order();
    // Build every extension except padding first; padding
    // (BoringSSL style) is emitted at its slot only when
    // the hello would otherwise be 256..512 bytes, padding
    // it to exactly 512.
    let mut built: Vec<Option<Vec<u8>>> = Vec::new();
    let mut grease_seen = 0usize;
    for ext_spec in &extension_order {
        match ext_spec {
            ExtSpec::Grease => {
                // First GREASE extension empty, second one
                // zero byte; values distinct (a duplicate
                // extension type is a fatal alert).
                let (type_id, body) = if grease_seen == 0 {
                    (grease.extension1, Vec::new())
                } else {
                    (grease.extension2, vec![0u8])
                };
                grease_seen += 1;
                let mut entry = Vec::new();
                ext(&mut entry, type_id, &body);
                built.push(Some(entry));
            }
            ExtSpec::Type(21) => built.push(None), // padding slot
            // The real ECH offer replaces this slot before any write.
            ExtSpec::Type(65037) if shape.grease_ech.is_none() => {
                built.push(Some(vec![0xfe, 0x0d, 0, 0]));
            }
            ExtSpec::Type(type_id) => {
                built.push(build_extension(*type_id, &ctx).map(|data| {
                    let mut entry = Vec::new();
                    ext(&mut entry, *type_id, &data);
                    entry
                }));
            }
        }
    }
    if let Some(cookie) = cookie {
        // HRR cookie extension (44): cookie vec16.
        let mut data = (cookie.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(cookie);
        let mut entry = Vec::new();
        ext(&mut entry, 44, &data);
        built.push(Some(entry));
    }
    let extensions_len: usize = built.iter().flatten().map(|entry| entry.len()).sum();
    // Handshake message length without padding: header(4) +
    // version(2) + random(32) + session_id(1+32) +
    // ciphers(2+2n) + compression(2) + extensions(2+n).
    let approx = 4 + 2 + 32 + 1 + 32 + 2 + shape.ciphers.len() * 2 + 2 + 2 + extensions_len;
    let padding = hello_padding(approx);
    let mut extensions = Vec::new();
    for (ext_spec, entry) in extension_order.iter().zip(built.iter()) {
        if *ext_spec == ExtSpec::Type(21) {
            if let Some(pad) = padding {
                ext(&mut extensions, 21, &vec![0u8; pad]);
            }
        } else if let Some(entry) = entry {
            extensions.extend_from_slice(entry);
        }
    }
    // Cookie entry (appended after the shape slots above).
    if cookie.is_some() {
        if let Some(Some(entry)) = built.last() {
            extensions.extend_from_slice(entry);
        }
    }

    let session_id = if shape.session_id_sha256 {
        sha2::Sha256::digest(random).into()
    } else {
        *session_id
    };
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session_id);
    let mut ciphers = Vec::new();
    for cipher in &shape.ciphers {
        let cipher = if *cipher == GREASE_PLACEHOLDER {
            grease.cipher
        } else {
            *cipher
        };
        ciphers.extend_from_slice(&cipher.to_be_bytes());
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
/// the first hello is kept for cookie-only retries and REALITY), a
/// padding slot is resized for the new length and the HRR
/// cookie extension is appended when the server sent one.
/// Rebuilding from the shape instead would re-randomize
/// GREASE/shuffle/GREASE-ECH, which strict servers reject as
/// an illegal ClientHello change.
pub(crate) fn hello_retry_hello(
    first: &[u8],
    share_entries: &[(u16, Vec<u8>)],
    cookie: Option<&[u8]>,
    retain_grease: bool,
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
    let mut padding_slot = None;
    while er.pos < extensions.len() {
        let start = er.pos;
        let ext_type = er.u16()?;
        let data = er.vec16()?.to_vec();
        match ext_type {
            51 => {
                replaced_share = true;
                let mut list = Vec::new();
                // For a selected group the ECH inner must carry exactly
                // that share. Preserve the original shape on other paths.
                let mut lr = Reader::new(&data);
                if let Ok(entries) = lr.vec16() {
                    let entries = entries.to_vec();
                    let mut er2 = Reader::new(&entries);
                    while er2.pos < entries.len() {
                        let Ok(group) = er2.u16() else { break };
                        let Ok(share) = er2.vec16() else { break };
                        if retain_grease && group & 0x0f0f == 0x0a0a {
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
            21 => padding_slot = Some(out_exts.len()),
            44 => {}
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
    if let Some(pos) = padding_slot {
        if let Some(n) = hello_padding(4 + head_len + 2 + out_exts.len()) {
            let mut padding = Vec::new();
            ext(&mut padding, 21, &vec![0; n]);
            out_exts.splice(pos..pos, padding);
        }
    }
    if out_exts.len() > u16::MAX as usize {
        return Err(msg("tls13: oversized retry extensions"));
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

/// A static, usable ECHConfig. Keep the original encoding for HPKE info.
/// This is private handshake state, never exposed by the diagnostic API.
pub(crate) struct ChromeEchConfig {
    pub_name: String,
    max_name: usize,
    config_id: u8,
    suite: &'static dyn rustls::crypto::hpke::Hpke,
    info: Vec<u8>,
    key: rustls::crypto::hpke::HpkePublicKey,
}

pub(crate) fn chrome_ech_config(tls: &TlsOptions) -> Result<ChromeEchConfig, CoreError> {
    use rustls::internal::msgs::{codec::Codec, handshake::EchConfigPayload};
    let list =
        crate::ech_query::ech_config_list(tls)?.ok_or_else(|| msg("tls ech: missing config"))?;
    let configs = Vec::<EchConfigPayload>::read_bytes(&list)
        .map_err(|_| msg("tls ech: invalid ECHConfigList"))?;
    if configs.get_encoding() != list {
        return Err(msg("tls ech: malformed ECHConfigList"));
    }
    for config in configs {
        let EchConfigPayload::V18(c) = &config else {
            continue;
        };
        let name: &str = c.public_name.as_ref();
        let mut seen = std::collections::HashSet::new();
        if name.parse::<std::net::IpAddr>().is_ok()
            || name.ends_with('.')
            || name.contains('_')
            || c.extensions.iter().any(|x| {
                let b = x.get_encoding();
                b[0] & 0x80 != 0 || !seen.insert([b[0], b[1]])
            })
        {
            continue;
        }
        for sym in &c.key_config.symmetric_cipher_suites {
            if let Some(&suite) = crate::hpke::ALL_SUITES.iter().find(|h| {
                let s = h.suite();
                s.kem == c.key_config.kem_id && &s.sym == sym
            }) {
                let mut info = b"tls ech\0".to_vec();
                config.encode(&mut info);
                let encoded = c.key_config.public_key.get_encoding();
                return Ok(ChromeEchConfig {
                    pub_name: name.to_owned(),
                    max_name: c.maximum_name_length.into(),
                    config_id: c.key_config.config_id,
                    suite,
                    info,
                    key: rustls::crypto::hpke::HpkePublicKey(encoded[2..].to_vec()),
                });
            }
        }
    }
    Err(msg("tls ech: UNUSABLE_ECH_CONFIG_LIST"))
}

/// RFC 9849 sections 5-6. The inner transcript is reconstructed with the
/// same codec as the server. Only the public template ever reaches the wire.
pub(crate) struct ChromeEch {
    pub(crate) public_name: String,
    max_name: usize,
    prefix: Vec<u8>,
    enc: Vec<u8>,
    sealer: Box<dyn rustls::crypto::hpke::HpkeSealer>,
    inner_random: Vec<u8>,
    inner_log: Vec<u8>,
    hrr_suite: Option<Suite>,
}

impl ChromeEch {
    pub(crate) fn new(c: ChromeEchConfig) -> Result<Self, CoreError> {
        let (enc, sealer) = c
            .suite
            .setup_sealer(&c.info, &c.key)
            .map_err(|_| msg("tls ech: invalid HPKE public key"))?;
        let mut prefix = vec![0];
        let sym = c.suite.suite().sym;
        prefix.extend(u16::from(sym.kdf_id).to_be_bytes());
        prefix.extend(u16::from(sym.aead_id).to_be_bytes());
        prefix.push(c.config_id);
        Ok(Self {
            public_name: c.pub_name,
            max_name: c.max_name,
            prefix,
            enc: enc.0,
            sealer,
            inner_random: rand_bytes(32),
            inner_log: Vec::new(),
            hrr_suite: None,
        })
    }

    pub(crate) fn seal(
        &mut self,
        hello: &mut Vec<u8>,
        name: &str,
        alpn: &[String],
    ) -> Result<(), CoreError> {
        const ECH: u16 = 0xfe0d;
        let outer = crate::ech_server::parse_hello_body(&hello[4..])?;
        let mut inner_exts = Vec::new();
        let mut sni = ((name.len() + 3) as u16).to_be_bytes().to_vec();
        sni.push(0);
        sni.extend((name.len() as u16).to_be_bytes());
        sni.extend(name.as_bytes());
        ext(&mut inner_exts, 0, &sni);
        ext(&mut inner_exts, 18, &[]);
        ext(&mut inner_exts, ECH, &[1]);
        if !alpn.is_empty() {
            ext(&mut inner_exts, 16, &protocol_list(alpn));
        }
        ext(&mut inner_exts, 43, &[2, 3, 4]);
        let mut refs = vec![0];
        for e in &outer.extensions {
            if matches!(e.ext_type, 5 | 10 | 13 | 51 | 44) {
                refs.extend(e.ext_type.to_be_bytes());
            }
        }
        refs[0] = (refs.len() - 1) as u8;
        ext(&mut inner_exts, 0xfd00, &refs);
        let mut inner = vec![3, 3];
        inner.extend(&self.inner_random);
        // Empty legacy session ID, TLS 1.3 ciphers only, null compression.
        inner.extend([0, 0, 6, 0x13, 1, 0x13, 2, 0x13, 3, 1, 0]);
        inner.extend((inner_exts.len() as u16).to_be_bytes());
        inner.extend(inner_exts);
        let padded = (inner.len() + self.max_name.saturating_sub(name.len())).next_multiple_of(32);
        inner.resize(padded, 0);
        let (full, _) = crate::ech_server::reconstruct_inner(&inner, &outer)?;
        self.inner_log.extend(full);

        let mut extension = self.prefix.clone();
        extension.extend((self.enc.len() as u16).to_be_bytes());
        extension.append(&mut self.enc); // CH2 uses the same context and empty enc
        let payload_size = inner.len() + 16;
        extension.extend((payload_size as u16).to_be_bytes());
        let mut head = Reader::new(hello);
        head.take(4 + 2 + 32)?;
        head.vec8()?;
        head.vec16()?;
        head.vec8()?;
        let start = head.pos;
        let mut extensions = Vec::new();
        let mut slot = None;
        for e in &outer.extensions {
            if e.ext_type == ECH {
                slot = Some(start + 2 + extensions.len() + 4 + extension.len());
                extension.resize(extension.len() + payload_size, 0);
                ext(&mut extensions, ECH, &extension);
            } else {
                extensions.extend(&e.raw);
            }
        }
        let slot = slot.ok_or_else(|| msg("tls ech: no ECH slot in profile"))?;
        if start + 2 + extensions.len() > MAX_PLAINTEXT {
            return Err(msg("tls ech: oversized ClientHello"));
        }
        hello.truncate(start);
        hello.extend((extensions.len() as u16).to_be_bytes());
        hello.extend(extensions);
        let len = (hello.len() - 4) as u32;
        hello[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        let payload = self
            .sealer
            .seal(&hello[4..], &inner)
            .map_err(|_| msg("tls ech: HPKE sealing failed"))?;
        if payload.len() != payload_size {
            return Err(msg("tls ech: invalid HPKE payload length"));
        }
        hello[slot..slot + payload_size].copy_from_slice(&payload);
        Ok(())
    }

    /// Check confirmation over the actual ServerHello, with just the signal
    /// zeroed. A rejected HRR cannot safely be answered with the inner hello.
    pub(crate) fn confirm(
        &mut self,
        sh: &[u8],
        suite: Suite,
        hrr: bool,
        transcript: &mut Vec<u8>,
    ) -> Result<bool, CoreError> {
        let mut r = Reader::new(sh);
        r.take(4 + 2 + 32)?;
        r.vec8()?;
        r.take(3)?;
        let start = r.pos + 2;
        let mut exts = Reader::new(r.vec16()?);
        let mut signal = None;
        while exts.pos < exts.data.len() {
            let id = exts.u16()?;
            let bytes = exts.vec16()?;
            if id == 0xfe0d {
                if !hrr || bytes.len() != 8 || signal.is_some() {
                    return Err(msg("tls ech: unexpected ServerHello extension"));
                }
                signal = Some(start + exts.pos - 8);
            }
        }
        let (label, offset) = if hrr {
            let hash = suite.hash(&self.inner_log);
            self.inner_log = vec![254, 0, 0, hash.len() as u8];
            self.inner_log.extend(hash);
            self.hrr_suite = Some(suite);
            (
                "hrr ech accept confirmation",
                signal.ok_or_else(|| msg("tls ech: HRR did not accept ECH"))?,
            )
        } else {
            if self.hrr_suite.is_some_and(|s| s != suite) {
                return Err(msg("tls ech: cipher changed after HRR"));
            }
            ("ech accept confirmation", 4 + 2 + 24)
        };
        let mut log = self.inner_log.clone();
        log.extend(sh);
        let pos = self.inner_log.len() + offset;
        log[pos..pos + 8].fill(0);
        let secret = suite.hkdf_extract(&vec![0; suite.hash_len()], &self.inner_random);
        let expected = suite.expand_label(&secret, label, &suite.hash(&log), 8);
        if ring::constant_time::verify_slices_are_equal(&sh[offset..offset + 8], &expected).is_err()
        {
            if hrr || self.hrr_suite.is_some() {
                return Err(msg("tls ech: invalid HRR confirmation"));
            }
            return Ok(false);
        }
        if hrr {
            self.inner_log.extend(sh);
        } else {
            *transcript = std::mem::take(&mut self.inner_log);
        }
        Ok(true)
    }
}
