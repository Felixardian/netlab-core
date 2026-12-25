//! uTLS fingerprint capability matrix. Batch 1 is
//! catalogue + matrix + name validation; ClientHello
//! structure tests are batch 2, backend wiring batch 3.
//!
//! For every catalogue parrot (`common::utls_catalog`)
//! this records, per backend, which ClientHello elements
//! the backend cannot express. Two severities:
//!
//! - `Fatal`: the backend cannot produce/complete this
//!   fingerprint; selecting it must error explicitly
//!   (never silently downgrade or swap backend, per
//!   docs/tls-dispatch.md).
//! - `Deviation`: the element is dropped or approximated
//!   under a registered deviation (the existing dispatch
//!   rule), stated here per element instead of silently.
//!
//! Conclusion rule (batch 3 wiring order): BoringSSL
//! first when it has no fatal blocker, else the
//! hand-written TLS 1.3 backend (which covers ALPS and
//! other elements BoringSSL's safe wrapper cannot
//! express), else no backend fully expresses the parrot.
//! rustls never expresses a fingerprint (fixed hello
//! shape); it remains the plain-TLS/ECH backend.
//!
//! This module is assessment only: it does not change
//! runtime dispatch. Today's wiring stays chrome/edge ->
//! boring when eligible, everything else -> hand-written
//! (docs/tls-parity.md), including official names whose
//! parrot no backend fully expresses (`360`, `android`):
//! those keep today's approximate hand-written shape
//! until batch 3 decides their explicit-error/deviation
//! handling. REALITY/Vision paths are untouched: they
//! stay on the hand-written backend regardless of this
//! matrix (boring cannot do REALITY, see boring_utls.rs).
//!
//! Capability facts are stated against the pinned
//! `boring` 5.6.1 safe wrapper (no own unsafe FFI, per
//! boring_utls.rs) and the current hand-written tls13
//! hello builder (`tls13/hello.rs`); elements BoringSSL
//! the library supports but the wrapper does not expose
//! (ALPS, trust anchors, channel ID, client key shares)
//! are marked as such.

use common::utls_catalog::{Extension, GeneratedFingerprint, Parrot, GREASE_PLACEHOLDER};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Boring,
    HandwrittenTls13,
    Rustls,
}

impl Backend {
    pub fn name(self) -> &'static str {
        match self {
            Backend::Boring => "boring",
            Backend::HandwrittenTls13 => "handwritten-tls13",
            Backend::Rustls => "rustls",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Backend cannot express the element at all.
    Fatal,
    /// Element dropped/approximated under a registered
    /// deviation.
    Deviation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocker {
    pub severity: Severity,
    pub element: String,
}

impl Blocker {
    fn fatal(element: impl Into<String>) -> Self {
        Self {
            severity: Severity::Fatal,
            element: element.into(),
        }
    }
    fn deviation(element: impl Into<String>) -> Self {
        Self {
            severity: Severity::Deviation,
            element: element.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendAssessment {
    pub backend: Backend,
    pub blockers: Vec<Blocker>,
}

impl BackendAssessment {
    pub fn has_fatal(&self) -> bool {
        self.blockers
            .iter()
            .any(|blocker| blocker.severity == Severity::Fatal)
    }
    pub fn deviations(&self) -> impl Iterator<Item = &Blocker> {
        self.blockers
            .iter()
            .filter(|blocker| blocker.severity == Severity::Deviation)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conclusion {
    Boring,
    HandwrittenTls13,
    /// No backend fully expresses this parrot; batch 3
    /// must error explicitly or register deviations
    /// before it can be selected.
    NoneFullyExpressible,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixRow {
    pub parrot: &'static Parrot,
    pub boring: BackendAssessment,
    pub handwritten: BackendAssessment,
    pub rustls: BackendAssessment,
    pub conclusion: Conclusion,
}

/// Cipher suites BoringSSL cannot offer (removed legacy:
/// RC4, 3DES, DHE, CBC-SHA256 families).
fn boring_cipher_blocked(cipher: u16) -> bool {
    matches!(
        cipher,
        0x0004 | 0x0005 | 0xc007 | 0xc011 // RC4
        | 0x000a | 0xc008 | 0xc012 // 3DES
        | 0x0032 | 0x0033 | 0x0039 | 0x0067 | 0x006b | 0x009e | 0x009f // DHE (fake)
        | 0x003c | 0x003d | 0xc023 | 0xc024 | 0xc027 | 0xc028 // CBC-SHA256
    )
}

/// Groups the hand-written backend can generate key
/// shares for (tls13/hello.rs `gen_key_share`).
fn handwritten_share_group(group: u16) -> bool {
    matches!(group, 29 | 23 | 24 | 25 | 4588)
}

fn assess_boring(parrot: &Parrot) -> BackendAssessment {
    let mut blockers = Vec::new();
    for cipher in parrot.cipher_suites {
        if *cipher != GREASE_PLACEHOLDER && boring_cipher_blocked(*cipher) {
            blockers.push(Blocker::fatal(format!(
                "cipher suite 0x{cipher:04x} not offerable by BoringSSL"
            )));
        }
    }
    // BoringSSL emits its own (Chromium) extension order,
    // optionally permuted; it cannot reproduce other
    // families' fixed orders.
    if !matches!(parrot.client, "chrome" | "edge" | "qq") {
        blockers.push(Blocker::fatal(format!(
            "extension order: BoringSSL emits Chromium order, not {} order",
            parrot.client
        )));
    }
    if let Some(versions) = parrot.offered_versions() {
        for version in versions {
            if version < 0x0303 {
                blockers.push(Blocker::deviation(format!(
                    "supported_versions 0x{version:04x} below TLS 1.2 floor, dropped \
                     (TLS 1.0/1.1 removed)"
                )));
            }
        }
    }
    for extension in parrot.extensions {
        match extension {
            Extension::SupportedGroups(groups) => {
                for group in *groups {
                    match *group {
                        GREASE_PLACEHOLDER | 29 | 23 | 24 | 4588 => {}
                        25 => blockers.push(Blocker::deviation(
                            "supported group secp521r1 (25) unverified in boring curves list",
                        )),
                        0x0100 | 0x0101 => blockers.push(Blocker::fatal(format!(
                            "supported group 0x{group:04x} (FFDHE) not offerable by BoringSSL"
                        ))),
                        other => blockers.push(Blocker::fatal(format!(
                            "supported group 0x{other:04x} not offerable by BoringSSL"
                        ))),
                    }
                }
            }
            Extension::KeyShare { groups, .. } => {
                let classical = groups
                    .iter()
                    .filter(|group| **group != GREASE_PLACEHOLDER && **group != 4588)
                    .count();
                if classical > 1 {
                    blockers.push(Blocker::fatal(
                        "multiple classical key shares: boring wrapper has no \
                         SSL_set1_client_key_shares",
                    ));
                }
                for group in *groups {
                    if *group == 0x6399 {
                        blockers.push(Blocker::fatal(
                            "key share X25519Kyber768Draft00 (0x6399) not in current BoringSSL",
                        ));
                    }
                }
            }
            Extension::SignatureAlgorithms(sigalgs) => {
                for sigalg in *sigalgs {
                    if matches!(sigalg, 0x0202 | 0x0402 | 0x0301 | 0x0303) {
                        blockers.push(Blocker::fatal(format!(
                            "signature algorithm 0x{sigalg:04x} (DSA/SHA224 fake) \
                             not offerable by BoringSSL"
                        )));
                    }
                }
            }
            Extension::ApplicationSettings { .. } => {
                blockers.push(Blocker::deviation(
                    "ALPS application_settings: BoringSSL has SSL_add_application_settings \
                     but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs)",
                ));
            }
            Extension::TrustAnchors(_) => {
                blockers.push(Blocker::deviation(
                    "trust_anchors: BoringSSL has SSL_set1_requested_trust_anchors \
                     but boring 5.6.1 has no safe wrapper",
                ));
            }
            Extension::ChannelId { .. } => {
                blockers.push(Blocker::fatal(
                    "channel_id: boring wrapper has no channel-ID API \
                     (BoringSSL library still has SSL_set_tls_channel_id_enabled)",
                ));
            }
            Extension::NextProtoNeg => {
                blockers.push(Blocker::fatal(
                    "next_protocol_negotiation: removed from BoringSSL",
                ));
            }
            Extension::DelegatedCredentials(_) => {
                blockers.push(Blocker::fatal(
                    "delegated_credentials: no client API in BoringSSL/boring wrapper",
                ));
            }
            Extension::RecordSizeLimit(_) => {
                blockers.push(Blocker::fatal(
                    "record_size_limit: no API in BoringSSL/boring wrapper",
                ));
            }
            Extension::CompressCertificate(algorithms) => {
                for algorithm in *algorithms {
                    if *algorithm != 2 {
                        blockers.push(Blocker::deviation(format!(
                            "compress_certificate algorithm {algorithm} (zlib/zstd): \
                             boring compressor trait can implement it, not wired \
                             (only brotli is)"
                        )));
                    }
                }
            }
            Extension::GreaseEch {
                suites,
                payload_lens,
            } => {
                if *suites != [(0x0001, 0x0001)] || *payload_lens != [128, 160, 192, 224] {
                    blockers.push(Blocker::deviation(
                        "GREASE ECH candidate suites/payload lengths differ from \
                         BoringSSL's fixed GREASE ECH shape",
                    ));
                }
            }
            Extension::PreSharedKey => {
                blockers.push(Blocker::deviation(
                    "pre_shared_key: no session resumption wired (fresh connector \
                     per dial); extension omitted without a ticket, as upstream",
                ));
            }
            _ => {}
        }
    }
    BackendAssessment {
        backend: Backend::Boring,
        blockers,
    }
}

fn assess_handwritten(parrot: &Parrot) -> BackendAssessment {
    let mut blockers = Vec::new();
    if parrot.max_negotiable_version() < 0x0304 {
        blockers.push(Blocker::fatal(
            "TLS 1.2-only parrot: hand-written backend is TLS 1.3 only",
        ));
    }
    if let Some(versions) = parrot.offered_versions() {
        for version in versions {
            if version < 0x0303 {
                blockers.push(Blocker::deviation(format!(
                    "supported_versions 0x{version:04x} below TLS 1.2 floor, dropped \
                     (TLS 1.0/1.1 removed)"
                )));
            } else if version == 0x0303 {
                blockers.push(Blocker::deviation(
                    "supported_versions offers TLS 1.2 but hand-written backend \
                     cannot complete a TLS 1.2 handshake (no fallback)",
                ));
            }
        }
    }
    let tls12_ciphers = parrot
        .cipher_suites
        .iter()
        .filter(|cipher| **cipher != GREASE_PLACEHOLDER && **cipher < 0x1301)
        .count();
    if tls12_ciphers > 0 && parrot.max_negotiable_version() >= 0x0304 {
        blockers.push(Blocker::deviation(format!(
            "{tls12_ciphers} TLS 1.2 cipher suites advertised but not negotiable \
             on the TLS 1.3-only backend"
        )));
    }
    for extension in parrot.extensions {
        match extension {
            Extension::SupportedGroups(groups) => {
                for group in *groups {
                    if *group != GREASE_PLACEHOLDER && !handwritten_share_group(*group) {
                        blockers.push(Blocker::deviation(format!(
                            "supported group 0x{group:04x} advertised but no key share \
                             can be generated for it (HelloRetryRequest selecting it fails)"
                        )));
                    }
                }
            }
            Extension::KeyShare { groups, .. } => {
                for group in *groups {
                    if *group != GREASE_PLACEHOLDER && !handwritten_share_group(*group) {
                        blockers.push(Blocker::fatal(format!(
                            "key share group 0x{group:04x} cannot be generated \
                             (no X25519Kyber768Draft00 implementation)"
                        )));
                    }
                }
            }
            Extension::SignatureAlgorithms(sigalgs) => {
                for sigalg in *sigalgs {
                    if matches!(sigalg, 0x0904..=0x0906) {
                        blockers.push(Blocker::deviation(format!(
                            "signature algorithm 0x{sigalg:04x} (ML-DSA) advertised \
                             but ML-DSA certificate verification is not implemented"
                        )));
                    }
                }
            }
            Extension::CompressCertificate(_) => {
                blockers.push(Blocker::deviation(
                    "compress_certificate advertised but certificate decompression \
                     is not wired on the hand-written backend (batch 3)",
                ));
            }
            Extension::ApplicationSettings {
                new_codepoint: true,
                ..
            } => {
                blockers.push(Blocker::deviation(
                    "ALPS new codepoint 17613 not yet emitted by hello builder \
                     (17513 is); batch 3",
                ));
            }
            Extension::DelegatedCredentials(_) => {
                blockers.push(Blocker::deviation(
                    "delegated_credentials advertised but delegated-credential \
                     verification is not implemented",
                ));
            }
            Extension::ChannelId { .. } => {
                blockers.push(Blocker::deviation(
                    "channel_id is a fake (empty) extension; a server echoing it \
                     breaks the handshake, as upstream",
                ));
            }
            Extension::NextProtoNeg => {
                blockers.push(Blocker::deviation(
                    "next_protocol_negotiation advertised empty; NPN negotiation \
                     not implemented",
                ));
            }
            Extension::TrustAnchors(_) => {
                blockers.push(Blocker::deviation(
                    "trust_anchors advertised but trust-anchor selection/verification \
                     semantics are not implemented",
                ));
            }
            Extension::RecordSizeLimit(_) => {
                blockers.push(Blocker::deviation(
                    "record_size_limit advertised; record layer does not enforce \
                     the advertised limit yet",
                ));
            }
            Extension::PreSharedKey => {
                blockers.push(Blocker::deviation(
                    "pre_shared_key: no session resumption on the hand-written \
                     backend; extension omitted without a ticket, as upstream",
                ));
            }
            _ => {}
        }
    }
    BackendAssessment {
        backend: Backend::HandwrittenTls13,
        blockers,
    }
}

fn assess_rustls(parrot: &Parrot) -> BackendAssessment {
    let mut blockers = vec![Blocker::fatal(
        "rustls emits a fixed ClientHello shape (extension set/order, cipher \
         suites, groups, signature algorithms); it cannot reproduce a parrot",
    )];
    for extension in parrot.extensions {
        let element = match extension {
            Extension::Grease => Some("GREASE extensions"),
            Extension::ApplicationSettings { .. } => Some("ALPS application_settings"),
            Extension::CompressCertificate(_) => Some("compress_certificate"),
            Extension::ChannelId { .. } => Some("channel_id"),
            Extension::NextProtoNeg => Some("next_protocol_negotiation"),
            Extension::DelegatedCredentials(_) => Some("delegated_credentials"),
            Extension::RecordSizeLimit(_) => Some("record_size_limit"),
            Extension::TrustAnchors(_) => Some("trust_anchors"),
            Extension::GreaseEch { .. } => Some("GREASE ECH"),
            Extension::SignedCertificateTimestamp => Some("signed_certificate_timestamp"),
            _ => None,
        };
        if let Some(element) = element {
            blockers.push(Blocker::fatal(format!("{element}: not emitted by rustls")));
        }
    }
    BackendAssessment {
        backend: Backend::Rustls,
        blockers,
    }
}

pub fn assess(parrot: &'static Parrot) -> MatrixRow {
    let boring = assess_boring(parrot);
    let handwritten = assess_handwritten(parrot);
    let rustls = assess_rustls(parrot);
    let conclusion = if !boring.has_fatal() {
        Conclusion::Boring
    } else if !handwritten.has_fatal() {
        Conclusion::HandwrittenTls13
    } else {
        Conclusion::NoneFullyExpressible
    };
    MatrixRow {
        parrot,
        boring,
        handwritten,
        rustls,
        conclusion,
    }
}

/// The full matrix: one row per catalogue parrot.
pub fn matrix() -> Vec<MatrixRow> {
    common::utls_catalog::PARROTS.iter().map(assess).collect()
}

/// Assessment for the generated (randomized) IDs, which
/// have no fixed spec to transcribe: upstream randomizes
/// extensions/ciphers/groups per seed under weights.
pub fn assess_generated(generated: &'static GeneratedFingerprint) -> (Conclusion, Vec<Blocker>) {
    let _ = generated;
    (
        Conclusion::HandwrittenTls13,
        vec![
            Blocker::fatal(
                "boring: extension permutation only; cannot randomize cipher \
                 suites/groups/versions under uTLS weights",
            ),
            Blocker::fatal("rustls: fixed ClientHello shape"),
            Blocker::deviation(
                "handwritten: randomized-spec weights (cipher removal, version \
                 weights, random groups/shares) not implemented; today \
                 `randomized` shuffles the chrome shape only",
            ),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::utls_catalog::{parrot, resolve_official, OfficialTarget};

    #[test]
    fn every_parrot_has_a_conclusion() {
        let rows = matrix();
        assert_eq!(rows.len(), common::utls_catalog::PARROTS.len());
        assert_eq!(rows.len(), 41);
        for row in &rows {
            // Conclusion must agree with fatal blockers.
            match row.conclusion {
                Conclusion::Boring => assert!(!row.boring.has_fatal(), "{}", row.parrot.name),
                Conclusion::HandwrittenTls13 => {
                    assert!(row.boring.has_fatal(), "{}", row.parrot.name);
                    assert!(!row.handwritten.has_fatal(), "{}", row.parrot.name);
                }
                Conclusion::NoneFullyExpressible => {
                    assert!(row.boring.has_fatal(), "{}", row.parrot.name);
                    assert!(row.handwritten.has_fatal(), "{}", row.parrot.name);
                }
            }
            // rustls never expresses a fingerprint.
            assert!(row.rustls.has_fatal(), "{}", row.parrot.name);
        }
    }

    #[test]
    fn conclusion_distribution() {
        let rows = matrix();
        let count = |conclusion: Conclusion| {
            rows.iter()
                .filter(|row| row.conclusion == conclusion)
                .count()
        };
        // Pinned distribution at batch 1; batch 3 wiring
        // (ALPS FFI, Kyber shares, decompression) is what
        // may move rows between buckets.
        assert_eq!(count(Conclusion::Boring), 16);
        assert_eq!(count(Conclusion::HandwrittenTls13), 14);
        assert_eq!(count(Conclusion::NoneFullyExpressible), 11);
        let none: Vec<&str> = rows
            .iter()
            .filter(|row| row.conclusion == Conclusion::NoneFullyExpressible)
            .map(|row| row.parrot.name)
            .collect();
        assert_eq!(
            none,
            [
                "chrome_58",
                "chrome_62",
                "chrome_115_pq",
                "chrome_120_pq",
                "firefox_55",
                "firefox_56",
                "ios_11_1",
                "ios_12_1",
                "android_11_ok_http",
                "360_7_5",
                "chrome_115_pq_psk",
            ]
        );
    }

    #[test]
    fn official_targets_have_matrix_conclusions() {
        let expected = [
            ("chrome", Conclusion::Boring),
            ("firefox", Conclusion::HandwrittenTls13),
            ("edge", Conclusion::Boring),
            ("safari", Conclusion::HandwrittenTls13),
            ("360", Conclusion::NoneFullyExpressible),
            ("qq", Conclusion::Boring),
            ("ios", Conclusion::HandwrittenTls13),
            ("android", Conclusion::NoneFullyExpressible),
        ];
        for (name, conclusion) in expected {
            let Some(OfficialTarget::Parrot(target)) = resolve_official(name) else {
                panic!("{name} must resolve to a parrot");
            };
            let row = assess(parrot(target).expect(target));
            assert_eq!(row.conclusion, conclusion, "{name} -> {target}");
        }
    }

    #[test]
    fn tls12_parrots_assessed_not_dropped() {
        // TLS 1.2-only parrots: handwritten is fatal
        // (1.3-only), boring is assessed on its elements
        // (1.2 handshake itself is expressible there);
        // the TLS 1.2 floor does not delete them.
        for name in ["chrome_58", "firefox_55", "android_11_ok_http", "360_7_5"] {
            let row = assess(parrot(name).expect(name));
            assert!(row.handwritten.has_fatal(), "{name}");
            assert!(
                row.handwritten
                    .blockers
                    .iter()
                    .any(|blocker| blocker.element.contains("TLS 1.2-only")),
                "{name}"
            );
        }
    }

    #[test]
    fn generated_fingerprints_have_conclusions() {
        for generated in common::utls_catalog::GENERATED_FINGERPRINTS {
            let (conclusion, blockers) = assess_generated(generated);
            assert_eq!(conclusion, Conclusion::HandwrittenTls13);
            assert!(!blockers.is_empty());
        }
    }
}
