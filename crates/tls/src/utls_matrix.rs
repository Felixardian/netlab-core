//! Per-ID capability inventory. The fork column is the normal TCP TLS 1.3
//! engine. Handwritten covers the independent reference and special transports.
//! Plain rustls (without hooks) is assessed separately. Never substitute
//! another ID or retry a handshake when a plan is unsupported.

use common::utls_catalog::{Extension, GeneratedFingerprint, Parrot, GREASE_PLACEHOLDER};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Fork,
    HandwrittenTls13,
    Rustls,
}

impl Backend {
    pub fn name(self) -> &'static str {
        match self {
            Backend::Fork => "rustls-netlab-hooks",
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
    Fork,
    HandwrittenTls13,
    /// No backend fully expresses this parrot; selecting
    /// it errors explicitly listing the missing elements
    /// (batch 2), never an approximate shape.
    NoneFullyExpressible,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixRow {
    pub parrot: &'static Parrot,
    pub fork: BackendAssessment,
    pub handwritten: BackendAssessment,
    pub rustls: BackendAssessment,
    pub conclusion: Conclusion,
}

/// Groups the hand-written backend can generate key
/// shares for (tls13/hello.rs `gen_key_share`).
fn handwritten_share_group(group: u16) -> bool {
    matches!(group, 29 | 23 | 24 | 25 | 4588)
}

fn assess_profile(parrot: &Parrot, backend: Backend) -> BackendAssessment {
    let mut blockers = Vec::new();
    if let Some(reason) = parrot.unsupported_reason() {
        blockers.push(Blocker::fatal(reason));
    } else if backend == Backend::Fork && crate::utls_fork::selected(parrot.name).is_none() {
        blockers.push(Blocker::fatal(
            "no enabled WireProfile for this catalogue ID",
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
                    "supported_versions offers TLS 1.2 but profile engine \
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
            Extension::ChannelId { old_id: true } if backend == Backend::Fork => {
                blockers.push(Blocker::fatal(
                    "channel_id 30031 is not a supported profile field",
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
                    "pre_shared_key: no session resumption on the fresh TLS 1.3 \
                     backend; extension omitted without a ticket, as upstream",
                ));
            }
            _ => {}
        }
    }
    BackendAssessment { backend, blockers }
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
    let fork = assess_profile(parrot, Backend::Fork);
    let handwritten = assess_profile(parrot, Backend::HandwrittenTls13);
    let rustls = assess_rustls(parrot);
    let conclusion = if !fork.has_fatal() {
        Conclusion::Fork
    } else if !handwritten.has_fatal() {
        Conclusion::HandwrittenTls13
    } else {
        Conclusion::NoneFullyExpressible
    };
    MatrixRow {
        parrot,
        fork,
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
    for assessment in [&row.fork, &row.handwritten] {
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
    if generated.name == "randomized" {
        (
            Conclusion::Fork,
            vec![Blocker::deviation(
                "process-wide weighted template with restricted TLS 1.3 suites and signatures",
            )],
        )
    } else {
        (
            Conclusion::NoneFullyExpressible,
            vec![Blocker::fatal(
                "no official configuration name or generator for this variant",
            )],
        )
    }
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
                Conclusion::Fork => assert!(!row.fork.has_fatal(), "{}", row.parrot.name),
                Conclusion::HandwrittenTls13 => {
                    assert!(row.fork.has_fatal(), "{}", row.parrot.name);
                    assert!(!row.handwritten.has_fatal(), "{}", row.parrot.name);
                }
                Conclusion::NoneFullyExpressible => {
                    assert!(row.fork.has_fatal(), "{}", row.parrot.name);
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
        // Preserve the previous 16 + 14 expressible entries and all eleven negatives.
        assert_eq!(count(Conclusion::Fork), 30);
        assert_eq!(count(Conclusion::HandwrittenTls13), 0);
        assert_eq!(
            rows.iter()
                .filter(|row| !row.handwritten.has_fatal())
                .count(),
            30
        );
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
            ("chrome", Conclusion::Fork),
            ("firefox", Conclusion::Fork),
            ("edge", Conclusion::Fork),
            ("safari", Conclusion::Fork),
            ("360", Conclusion::NoneFullyExpressible),
            ("qq", Conclusion::Fork),
            ("ios", Conclusion::Fork),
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
        for name in [
            "chrome_58",
            "chrome_62",
            "firefox_55",
            "firefox_56",
            "ios_11_1",
            "ios_12_1",
            "android_11_ok_http",
            "360_7_5",
        ] {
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
        // Preserve the upstream comparison even where configuration remaps the name.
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
            assert_eq!(
                conclusion,
                if generated.name == "randomized" {
                    Conclusion::Fork
                } else {
                    Conclusion::NoneFullyExpressible
                }
            );
            assert_eq!(
                blockers.iter().any(|b| b.severity == Severity::Fatal),
                generated.name != "randomized"
            );
            assert!(!blockers.is_empty());
        }
    }
}
