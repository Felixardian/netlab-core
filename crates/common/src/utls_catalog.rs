//! Declarative uTLS fingerprint catalogue (batch 1: data +
//! name validation; ClientHello structure tests are batch 2,
//! backend wiring batch 3 — see `crates/tls/src/utls_matrix.rs`
//! and docs/tls-parity.md).
//!
//! The fixed parrot table lives in `utls_catalog_data.rs`
//! (transcribed from refraction-networking/utls
//! `u_parrots.go`, BSD-3-Clause; provenance in that file's
//! header). This module adds the name layer:
//!
//! - Official sing-box v1.15.0-beta.4 config names
//!   (`option/tls.go` `OutboundUTLSOptions.Fingerprint`
//!   enum, mapped in `common/tls/utls_client.go`
//!   `uTLSClientHelloID`). Only these names (plus `""`,
//!   which official maps to HelloChrome_Auto) are accepted
//!   in config; every other name — including catalogue
//!   parrot names like `chrome_133` — is an explicit
//!   "unknown uTLS fingerprint" error, matching official.
//! - uTLS `Hello*_Auto` aliases (upstream targets, with
//!   the official fork's differing Chrome target recorded).
//! - The three generated (randomized) uTLS IDs, which have
//!   no fixed ClientHello spec upstream
//!   (`generateRandomizedSpec` in `u_parrots.go`).

#[path = "utls_catalog_data.rs"]
mod data;

pub use data::PARROTS;

/// Placeholder upstream writes where a per-hello GREASE
/// value (0x?a?a pattern) is substituted at hello build
/// time (uTLS `GREASE_PLACEHOLDER`, `u_common.go`).
pub const GREASE_PLACEHOLDER: u16 = 0x0a0a;

/// One ClientHello extension element of a parrot spec, in
/// wire order. Payloads are the upstream spec values;
/// per-connection values (SNI name, key-share public keys,
/// GREASE values, PSK identities) are filled by the
/// backend, not stored here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extension {
    /// GREASE extension (first: empty body; second: one
    /// zero byte, per upstream `applyPreset`).
    Grease,
    ServerName,
    ExtendedMasterSecret,
    RenegotiationInfo {
        once_as_client: bool,
    },
    SessionTicket,
    StatusRequest,
    SignedCertificateTimestamp,
    /// next_protocol_negotiation (13172).
    NextProtoNeg,
    /// channel_id (30032, or old 30031 when `old_id`).
    ChannelId {
        old_id: bool,
    },
    EcPointFormats(&'static [u8]),
    SupportedGroups(&'static [u16]),
    SignatureAlgorithms(&'static [u16]),
    Alpn(&'static [&'static str]),
    KeyShare {
        groups: &'static [u16],
        /// Upstream `ReuseHybridAndClassicalKeyShares`:
        /// the hybrid and classical shares share one
        /// classical private key.
        reuse_hybrid_classical: bool,
    },
    PskKeyExchangeModes(&'static [u8]),
    SupportedVersions(&'static [u16]),
    /// compress_certificate algorithms (1=zlib, 2=brotli,
    /// 3=zstd).
    CompressCertificate(&'static [u16]),
    /// application_settings (ALPS): 17513, or 17613 when
    /// `new_codepoint`.
    ApplicationSettings {
        new_codepoint: bool,
        protocols: &'static [&'static str],
    },
    /// GREASE ECH (0xfe0d): candidate HPKE
    /// (kdf_id, aead_id) suites and pre-encryption
    /// payload lengths (wire payload is 16 bytes longer).
    GreaseEch {
        suites: &'static [(u16, u16)],
        payload_lens: &'static [u16],
    },
    /// padding (BoringSSL style: pad 256..512 up to 512).
    Padding,
    /// pre_shared_key (41); upstream omits it on the wire
    /// when no session ticket is available.
    PreSharedKey,
    DelegatedCredentials(&'static [u16]),
    RecordSizeLimit(u16),
    /// trust_anchors (0xca34) ID list.
    TrustAnchors(&'static [&'static [u8]]),
}

impl Extension {
    /// Wire extension type, or `None` for GREASE (whose
    /// type is a per-hello GREASE value).
    pub fn type_id(&self) -> Option<u16> {
        Some(match self {
            Extension::Grease => return None,
            Extension::ServerName => 0,
            Extension::StatusRequest => 5,
            Extension::SupportedGroups(_) => 10,
            Extension::EcPointFormats(_) => 11,
            Extension::SignatureAlgorithms(_) => 13,
            Extension::Alpn(_) => 16,
            Extension::SignedCertificateTimestamp => 18,
            Extension::Padding => 21,
            Extension::ExtendedMasterSecret => 23,
            Extension::CompressCertificate(_) => 27,
            Extension::RecordSizeLimit(_) => 28,
            Extension::DelegatedCredentials(_) => 34,
            Extension::SessionTicket => 35,
            Extension::PreSharedKey => 41,
            Extension::SupportedVersions(_) => 43,
            Extension::PskKeyExchangeModes(_) => 45,
            Extension::KeyShare { .. } => 51,
            Extension::NextProtoNeg => 13172,
            Extension::ApplicationSettings { new_codepoint, .. } => {
                if *new_codepoint {
                    17613
                } else {
                    17513
                }
            }
            Extension::ChannelId { old_id } => {
                if *old_id {
                    30031
                } else {
                    30032
                }
            }
            Extension::TrustAnchors(_) => 0xca34,
            Extension::GreaseEch { .. } => 0xfe0d,
            Extension::RenegotiationInfo { .. } => 65281,
        })
    }
}

/// One fixed uTLS parrot spec (`ClientHelloSpec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parrot {
    /// Catalogue name (snake_case of the uTLS ID without
    /// the `Hello` prefix, e.g. `chrome_133`). Not a
    /// config fingerprint name; official rejects it.
    pub name: &'static str,
    /// Upstream ID, e.g. `HelloChrome_133`.
    pub utls_id: &'static str,
    pub client: &'static str,
    /// Upstream version string, e.g. `133`, `115_PQ`.
    pub version: &'static str,
    /// `TLSVersMin`/`TLSVersMax` when the spec sets them
    /// (wire values, e.g. 0x0303); `None` = upstream
    /// leaves the bound to config/defaults. The offered
    /// versions on the wire are the `SupportedVersions`
    /// extension when present.
    pub tls_vers_min: Option<u16>,
    pub tls_vers_max: Option<u16>,
    pub cipher_suites: &'static [u16],
    pub compression_methods: &'static [u8],
    /// Extensions in spec order. When
    /// `shuffle_extensions` is set, upstream shuffles all
    /// but GREASE/padding/pre_shared_key per hello
    /// (`ShuffleChromeTLSExtensions`), so this order is
    /// the pre-shuffle base order.
    pub extensions: &'static [Extension],
    pub shuffle_extensions: bool,
    /// Upstream `GetSessionID: sha256.Sum256` (session ID
    /// derived from the client random).
    pub session_id_sha256: bool,
}

impl Parrot {
    pub fn extension(&self, pred: impl Fn(&Extension) -> bool) -> Option<&Extension> {
        self.extensions.iter().find(|ext| pred(ext))
    }

    /// Supported versions offered on the wire (excluding
    /// the GREASE placeholder), or `None` when the spec
    /// has no supported_versions extension (a TLS 1.2-era
    /// hello: no TLS 1.3 negotiation).
    pub fn offered_versions(&self) -> Option<Vec<u16>> {
        match self.extension(|ext| matches!(ext, Extension::SupportedVersions(_))) {
            Some(Extension::SupportedVersions(versions)) => Some(
                versions
                    .iter()
                    .copied()
                    .filter(|version| *version != GREASE_PLACEHOLDER)
                    .collect(),
            ),
            _ => None,
        }
    }

    /// Shared hard limits of both catalogue engines. A legacy suite or version
    /// on a TLS 1.3 offer is a wire field, not permission to negotiate it.
    pub fn unsupported_reason(&self) -> Option<&'static str> {
        if self.max_negotiable_version() < 0x0304 {
            Some("TLS 1.2-only parrot: profile negotiation requires TLS 1.3")
        } else if self.extensions.iter().any(|e| {
            matches!(e,
                Extension::KeyShare { groups, .. } if groups.contains(&0x6399)
            )
        }) {
            Some("X25519Kyber768Draft00 (0x6399) is unsupported")
        } else {
            None
        }
    }

    /// Highest TLS version this parrot can negotiate:
    /// `tls_vers_max` when set, else the highest offered
    /// version, else TLS 1.2 (no supported_versions).
    pub fn max_negotiable_version(&self) -> u16 {
        if let Some(max) = self.tls_vers_max {
            return max;
        }
        match self.offered_versions() {
            Some(versions) => versions.into_iter().max().unwrap_or(0x0303),
            None => 0x0303,
        }
    }
}

pub fn parrot(name: &str) -> Option<&'static Parrot> {
    PARROTS.iter().find(|parrot| parrot.name == name)
}

/// What an official config fingerprint name resolves to
/// (`common/tls/utls_client.go` `uTLSClientHelloID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfficialTarget {
    /// A fixed catalogue parrot (by catalogue name).
    Parrot(&'static str),
    /// `random`: official picks once at init among
    /// HelloChrome_Auto/HelloFirefox_Auto/HelloSafari_Auto.
    RandomModern,
    /// `randomized`: HelloRandomized with official's
    /// adjusted weights (TLSVersMax forced 1.3, no P-256
    /// first share, X25519 always appended, random extra
    /// key shares).
    Randomized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfficialFingerprint {
    pub name: &'static str,
    pub target: OfficialTarget,
}

/// Official enum (`option/tls.go`, v1.15.0-beta.4), in
/// enum order. Note the `chrome_*` variants all resolve
/// to HelloChrome_Auto in official's switch (fallthrough),
/// not to their namesake parrots; HelloChrome_Auto in
/// official's metacubex/utls fork is HelloChrome_133.
/// `""` is not in the enum but official's switch maps it
/// to HelloChrome_Auto as well.
pub static OFFICIAL_FINGERPRINTS: &[OfficialFingerprint] = &[
    OfficialFingerprint {
        name: "chrome_psk",
        target: OfficialTarget::Parrot("chrome_133"),
    },
    OfficialFingerprint {
        name: "chrome_psk_shuffle",
        target: OfficialTarget::Parrot("chrome_133"),
    },
    OfficialFingerprint {
        name: "chrome_padding_psk_shuffle",
        target: OfficialTarget::Parrot("chrome_133"),
    },
    OfficialFingerprint {
        name: "chrome_pq",
        target: OfficialTarget::Parrot("chrome_133"),
    },
    OfficialFingerprint {
        name: "chrome_pq_psk",
        target: OfficialTarget::Parrot("chrome_133"),
    },
    OfficialFingerprint {
        name: "chrome",
        target: OfficialTarget::Parrot("chrome_133"),
    },
    OfficialFingerprint {
        name: "firefox",
        target: OfficialTarget::Parrot("firefox_148"),
    },
    OfficialFingerprint {
        name: "edge",
        target: OfficialTarget::Parrot("edge_85"),
    },
    OfficialFingerprint {
        name: "safari",
        target: OfficialTarget::Parrot("safari_26_3"),
    },
    OfficialFingerprint {
        name: "360",
        target: OfficialTarget::Parrot("360_7_5"),
    },
    OfficialFingerprint {
        name: "qq",
        target: OfficialTarget::Parrot("qq_11_1"),
    },
    OfficialFingerprint {
        name: "ios",
        target: OfficialTarget::Parrot("ios_14"),
    },
    OfficialFingerprint {
        name: "android",
        target: OfficialTarget::Parrot("android_11_ok_http"),
    },
    OfficialFingerprint {
        name: "random",
        target: OfficialTarget::RandomModern,
    },
    OfficialFingerprint {
        name: "randomized",
        target: OfficialTarget::Randomized,
    },
];

/// Resolve a config fingerprint name the way official
/// does; `None` = unknown name (explicit error upstream:
/// `unknown uTLS fingerprint: <name>`).
pub fn resolve_official(name: &str) -> Option<OfficialTarget> {
    if name.is_empty() {
        return Some(OfficialTarget::Parrot("chrome_133"));
    }
    OFFICIAL_FINGERPRINTS
        .iter()
        .find(|fingerprint| fingerprint.name == name)
        .map(|fingerprint| fingerprint.target)
}

/// Effective configuration policy, separate from the upstream catalogue.
/// Only the two TLS 1.2-only aliases move. A catalogue ID is never a
/// configuration name, and a failed handshake never changes this choice.
pub fn resolve_config(name: &str) -> Option<OfficialTarget> {
    use OfficialTarget::Parrot;
    let official = resolve_official(name)?;
    Some(match (name, official) {
        ("360", Parrot("360_7_5")) => Parrot("360_11_0"),
        // The only Android entry is the old OkHttp profile. Use the same
        // verified TLS 1.3 profile as the default Chrome configuration.
        ("android", Parrot("android_11_ok_http")) => Parrot("chrome_133"),
        _ => official,
    })
}

/// Config-name validation shared by the option layer and
/// the TLS dispatch resolver (single source; previously
/// three hand-copied lists).
pub fn is_official_fingerprint_name(name: &str) -> bool {
    resolve_official(name).is_some()
}

/// Validate an active config name without exposing catalogue IDs as aliases.
/// Known but unsupported IDs retain an explicit diagnostic even when typed
/// directly. Unknown names continue to follow the official parser.
pub fn fingerprint_error(name: &str, enabled: bool) -> Option<String> {
    let target = resolve_config(name);
    let id = match target {
        Some(OfficialTarget::Parrot(id)) if enabled => id,
        Some(_) => return None,
        None => name,
    };
    if let Some(reason) = parrot(id).and_then(Parrot::unsupported_reason) {
        return Some(format!(
            "unsupported uTLS fingerprint: {name} (parrot {id}): {reason}"
        ));
    }
    target
        .is_none()
        .then(|| format!("unknown uTLS fingerprint: {name}"))
}

/// uTLS `Hello*_Auto` aliases (`u_common.go`).
/// `official_fork_target` is set only where official's
/// metacubex/utls fork (v1.9.0-alpha.1) points elsewhere
/// than upstream refraction-networking/utls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoAlias {
    pub name: &'static str,
    pub utls_id: &'static str,
    pub upstream_target: &'static str,
    pub official_fork_target: Option<&'static str>,
}

pub static AUTO_ALIASES: &[AutoAlias] = &[
    AutoAlias {
        name: "chrome_auto",
        utls_id: "HelloChrome_Auto",
        upstream_target: "chrome_155",
        official_fork_target: Some("chrome_133"),
    },
    AutoAlias {
        name: "firefox_auto",
        utls_id: "HelloFirefox_Auto",
        upstream_target: "firefox_148",
        official_fork_target: None,
    },
    AutoAlias {
        name: "ios_auto",
        utls_id: "HelloIOS_Auto",
        upstream_target: "ios_14",
        official_fork_target: None,
    },
    AutoAlias {
        name: "edge_auto",
        utls_id: "HelloEdge_Auto",
        upstream_target: "edge_85",
        official_fork_target: None,
    },
    AutoAlias {
        name: "safari_auto",
        utls_id: "HelloSafari_Auto",
        upstream_target: "safari_26_3",
        official_fork_target: None,
    },
    AutoAlias {
        name: "360_auto",
        utls_id: "Hello360_Auto",
        upstream_target: "360_7_5",
        official_fork_target: None,
    },
    AutoAlias {
        name: "qq_auto",
        utls_id: "HelloQQ_Auto",
        upstream_target: "qq_11_1",
        official_fork_target: None,
    },
];

/// Generated uTLS IDs with no fixed spec
/// (`generateRandomizedSpec`, `u_parrots.go`): extensions,
/// ciphers and groups are randomized per seed under
/// `DefaultWeights`. Only `randomized` is reachable from
/// official config names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeneratedFingerprint {
    pub name: &'static str,
    pub utls_id: &'static str,
    /// ALPN behaviour: `config` (from TLS config),
    /// `always` (h2,http/1.1), or `never`.
    pub alpn: &'static str,
}

pub static GENERATED_FINGERPRINTS: &[GeneratedFingerprint] = &[
    GeneratedFingerprint {
        name: "randomized",
        utls_id: "HelloRandomized",
        alpn: "config",
    },
    GeneratedFingerprint {
        name: "randomized_alpn",
        utls_id: "HelloRandomizedALPN",
        alpn: "always",
    },
    GeneratedFingerprint {
        name: "randomized_no_alpn",
        utls_id: "HelloRandomizedNoALPN",
        alpn: "never",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalogue_is_complete_and_unique() {
        // 41 fixed parrots in utlsIdToSpec at the pinned
        // upstream commit (see utls_catalog_data.rs).
        assert_eq!(PARROTS.len(), 41);
        let names: HashSet<&str> = PARROTS.iter().map(|parrot| parrot.name).collect();
        assert_eq!(names.len(), PARROTS.len(), "parrot names must be unique");
        let ids: HashSet<&str> = PARROTS.iter().map(|parrot| parrot.utls_id).collect();
        assert_eq!(ids.len(), PARROTS.len(), "utls ids must be unique");
        for parrot in PARROTS {
            assert!(!parrot.cipher_suites.is_empty(), "{}", parrot.name);
            assert!(!parrot.extensions.is_empty(), "{}", parrot.name);
            assert_eq!(parrot.compression_methods, &[0], "{}", parrot.name);
            // No duplicate non-GREASE extension types.
            let mut seen = HashSet::new();
            for extension in parrot.extensions {
                if let Some(type_id) = extension.type_id() {
                    assert!(
                        seen.insert(type_id),
                        "{}: duplicate ext {type_id}",
                        parrot.name
                    );
                }
            }
        }
    }

    #[test]
    fn official_enum_fully_covered() {
        // option/tls.go enum at v1.15.0-beta.4, verbatim.
        let expected = [
            "chrome_psk",
            "chrome_psk_shuffle",
            "chrome_padding_psk_shuffle",
            "chrome_pq",
            "chrome_pq_psk",
            "chrome",
            "firefox",
            "edge",
            "safari",
            "360",
            "qq",
            "ios",
            "android",
            "random",
            "randomized",
        ];
        let names: Vec<&str> = OFFICIAL_FINGERPRINTS.iter().map(|f| f.name).collect();
        assert_eq!(names, expected);
        for fingerprint in OFFICIAL_FINGERPRINTS {
            assert!(is_official_fingerprint_name(fingerprint.name));
            if let OfficialTarget::Parrot(target) = fingerprint.target {
                assert!(parrot(target).is_some(), "{} -> {target}", fingerprint.name);
            }
        }
        // "" maps to HelloChrome_Auto in official's switch.
        assert_eq!(
            resolve_official(""),
            Some(OfficialTarget::Parrot("chrome_133"))
        );
        // Names outside the official enum are rejected,
        // including catalogue parrot names and Auto aliases
        // (common/tls/utls_client.go default branch).
        for unknown in [
            "chrome_133",
            "chrome_auto",
            "firefox_148",
            "bogus",
            "Chrome",
        ] {
            assert!(!is_official_fingerprint_name(unknown), "{unknown}");
            assert_eq!(resolve_official(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn only_two_config_names_move_to_supported_profiles() {
        use OfficialTarget::Parrot;
        for fp in OFFICIAL_FINGERPRINTS {
            let expected = match fp.name {
                "360" => Parrot("360_11_0"),
                "android" => Parrot("chrome_133"),
                _ => fp.target,
            };
            assert_eq!(resolve_config(fp.name), Some(expected), "{}", fp.name);
        }
        assert_eq!(resolve_config(""), resolve_official(""));
        for (name, old) in [("360", "360_7_5"), ("android", "android_11_ok_http")] {
            assert_eq!(resolve_official(name), Some(Parrot(old)));
            assert!(parrot(old)
                .unwrap()
                .unsupported_reason()
                .unwrap()
                .contains("TLS 1.2-only"));
            assert_eq!(fingerprint_error(name, true), None);
            let Some(Parrot(actual)) = resolve_config(name) else {
                panic!("{name}")
            };
            assert_eq!(parrot(actual).unwrap().unsupported_reason(), None);
        }
        assert_eq!(resolve_config("android"), resolve_config("chrome"));
        assert!(PARROTS
            .iter()
            .filter(|p| p.client == "android")
            .all(|p| p.unsupported_reason().is_some()));
        for p in PARROTS {
            assert_eq!(resolve_config(p.name), None);
            assert!(fingerprint_error(p.name, true).is_some());
        }
    }

    #[test]
    fn auto_aliases_resolve() {
        assert_eq!(AUTO_ALIASES.len(), 7);
        for alias in AUTO_ALIASES {
            assert!(parrot(alias.upstream_target).is_some(), "{}", alias.name);
            if let Some(target) = alias.official_fork_target {
                assert!(parrot(target).is_some(), "{}", alias.name);
            }
        }
        // The one upstream/official-fork divergence.
        let chrome = &AUTO_ALIASES[0];
        assert_eq!(chrome.upstream_target, "chrome_155");
        assert_eq!(chrome.official_fork_target, Some("chrome_133"));
    }

    #[test]
    fn generated_fingerprints_recorded() {
        assert_eq!(GENERATED_FINGERPRINTS.len(), 3);
        assert_eq!(GENERATED_FINGERPRINTS[0].name, "randomized");
    }

    #[test]
    fn tls12_era_parrots_are_kept() {
        // TLS 1.2-only parrots stay in the catalogue (only
        // TLS 1.0/1.1 support was removed); their max
        // negotiable version is 1.2, never below.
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
            let parrot = parrot(name).expect(name);
            assert_eq!(parrot.max_negotiable_version(), 0x0303, "{name}");
        }
        for parrot in PARROTS {
            assert!(parrot.max_negotiable_version() >= 0x0303, "{}", parrot.name);
        }
    }
}
