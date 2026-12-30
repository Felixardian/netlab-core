//! uTLS fingerprint capability matrix. Batch 1 was
//! catalogue + matrix + name validation; batch 2 wires
//! the backends per this matrix (boring first, hand-written
//! catalogue shapes, explicit errors for none-rows) and
//! adds per-parrot ClientHello structure tests
//! (utls_structure.rs).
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
//! Conclusion rule (batch 2 wiring order): BoringSSL
//! first when it has no fatal blocker, else the
//! hand-written TLS 1.3 backend (which covers ALPS and
//! other elements BoringSSL's safe wrapper cannot
//! express), else no backend fully expresses the parrot.
//! The Rustls column measures the unconfigured plain-TLS/ECH path.
//! Opt-in rustls hooks are an engine within the CustomTls13 policy,
//! selected per profile by ResolvedTlsConfig::fork_profile. They do
//! not relax the three legacy capability columns or their assertions.
//!
//! Dispatch (tls_dispatch::resolve) consumes this matrix:
//! a boring-conclusion parrot goes to BoringSSL when the
//! feature is compiled in and the config is eligible,
//! otherwise to the hand-written catalogue shape (which
//! expresses every boring-conclusion parrot too, ALPS
//! included). A hand-written conclusion selects the CustomTls13
//! policy. A none-conclusion parrot is
//! an explicit pre-handshake error listing the missing
//! elements (`missing_elements`) — no approximate shape,
//! no silent downgrade. That makes the official `360`
//! and `android` names explicit errors (their parrots are
//! TLS 1.2-era hellos no backend completes). Only Vision without
//! REALITY keeps legacy shapes. REALITY requires a TLS 1.3 profile
//! with a usable X25519 share on either CustomTls13 engine.
//!
//! Capability facts are stated against the pinned
//! `boring` 5.6.1 safe wrapper plus the batch 3 boring-sys
//! FFI seam in boring_utls.rs (ALPS and trust anchors,
//! which the wrapper does not expose, are wired there)
//! and the current hand-written tls13 hello builder
//! (`tls13/hello.rs`). Elements BoringSSL the library
//! supports but neither wrapper nor seam exposes (channel
//! ID, client key shares) stay marked fatal where they
//! occur: wiring them changes no conclusion (batch 3
//! residual decisions, docs/tls-parity.md).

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
    /// No backend fully expresses this parrot; selecting
    /// it errors explicitly listing the missing elements
    /// (batch 2), never an approximate shape.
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
    } else if !parrot.shuffle_extensions {
        // BoringSSL emits its current Chromium extension
        // order; it cannot reproduce an older parrot's
        // fixed order (the extension set matches modulo
        // the PSK deviation below).
        // Shuffle parrots permute, as catalogued.
        blockers.push(Blocker::deviation(
            "extension order: BoringSSL emits its current Chromium order, \
             not the parrot's fixed order (set matches modulo PSK)",
        ));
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
            Extension::ApplicationSettings { .. } | Extension::TrustAnchors(_) => {
                // Wired through the boring-sys FFI seam
                // (batch 3, boring_utls.rs
                // apply_ffi_parrot_extensions); structure
                // tests assert both extensions on the
                // captured BoringSSL hello. ALPS is skipped
                // only when a config ALPN override excludes
                // the catalogue ALPS protocol (registered
                // in docs/tls-parity.md, not a parrot-level
                // deviation).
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
                // zlib/brotli decompressors are wired
                // through the boring compressor trait
                // (batch 2); boring 5.6.1 exposes no zstd
                // CertificateCompressionAlgorithm constant.
                for algorithm in *algorithms {
                    if *algorithm == 3 {
                        blockers.push(Blocker::deviation(
                            "compress_certificate algorithm 3 (zstd): no \
                             CertificateCompressionAlgorithm constant in boring 5.6.1",
                        ));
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
                // Advertised per catalogue and decodable:
                // zlib/brotli/zstd decompression is wired
                // in tls13/client.rs (batch 2).
            }
            Extension::ApplicationSettings { .. } => {
                // Both ALPS codepoints (17513/17613) are
                // emitted by the catalogue hello builder
                // (batch 2).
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

/// Fatal missing elements for a none-conclusion parrot:
/// every element neither backend can express, deduplicated
/// in catalogue order. Dispatch lists these in the
/// explicit pre-handshake error.
pub fn missing_elements(parrot: &'static Parrot) -> Vec<String> {
    let row = assess(parrot);
    let mut elements: Vec<String> = Vec::new();
    for assessment in [&row.boring, &row.handwritten] {
        for blocker in &assessment.blockers {
            if blocker.severity == Severity::Fatal && !elements.contains(&blocker.element) {
                elements.push(blocker.element.clone());
            }
        }
    }
    elements
}

/// Explicit error text for selecting a parrot no backend
/// fully expresses. `fingerprint` is the config name when
/// known (official `360`/`android`), else the parrot name.
pub fn none_error(parrot: &'static Parrot, fingerprint: &str) -> String {
    format!(
        "utls fingerprint {fingerprint} (parrot {} / {}) cannot be fully expressed \
         by any backend; missing elements: {}",
        parrot.name,
        parrot.utls_id,
        missing_elements(parrot).join("; ")
    )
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
                "handwritten: process-wide weighted profile with a restricted cipher and \
                 signature set, TLS 1.2 floor and explicit ALPN precedence",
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
            // Plain rustls without a wire profile retains the fixed shape.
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
        // Pinned distribution: batch 2 wiring (catalogue
        // shapes, ALPS, certificate decompression, boring
        // per-parrot settings) did not move any row; the
        // none-rows were re-checked element by element
        // (docs/tls-parity.md) and stay none.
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
    fn none_rows_list_missing_elements() {
        for row in matrix() {
            if row.conclusion == Conclusion::NoneFullyExpressible {
                let missing = missing_elements(row.parrot);
                assert!(!missing.is_empty(), "{}", row.parrot.name);
                let error = none_error(row.parrot, row.parrot.name);
                for element in &missing {
                    assert!(error.contains(element), "{}: {error}", row.parrot.name);
                }
            }
        }
        // The two official names that error at runtime.
        for name in ["360", "android"] {
            let Some(OfficialTarget::Parrot(target)) = resolve_official(name) else {
                panic!("{name} must resolve to a parrot");
            };
            let error = none_error(parrot(target).expect(target), name);
            assert!(error.contains("cannot be fully expressed"), "{error}");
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
