//! TLS contract tests: the independent gate body for
//! `.github/workflows/tls-contract.yaml`.
//!
//! Contract (docs/tls-dispatch.md): config parses != backend
//! has the capability != handshake succeeds != behavior is
//! compatible. These tests pin the capability-resolver and
//! handshake-validator layers through the public API only:
//! every entry resolves to exactly one backend whose offered
//! versions honor min/max, unsupported combinations error
//! before any handshake byte, and a negotiated result outside
//! the resolved bounds (or with verification skipped under a
//! non-insecure policy) is rejected with no downgrade/fallback.
//!
//! Official basis: sing-box option/tls.go (min/max_version,
//! utls, reality, ech fields) and common/tls client/server
//! behavior; extension fields against reF1nd-testing. Live
//! handshake rows live in tls.rs loopback tests; official-
//! binary interop is the Interop workflow's layer, not this
//! file's.

use option::{EchOptions, RealityOptions, TlsOptions, UtlsOptions};
use tls::tls_dispatch::{
    resolve, resolve_reality_server_versions, resolve_server_versions, NegotiatedTls,
    ResolveContext, ResolvedTlsConfig, TlsBackend, TlsVersion, VerificationOutcome, VerifyPolicy,
};

fn tls(min: &str, max: &str) -> TlsOptions {
    TlsOptions {
        enabled: true,
        min_version: min.into(),
        max_version: max.into(),
        ..Default::default()
    }
}

fn utls(fingerprint: &str) -> TlsOptions {
    TlsOptions {
        enabled: true,
        utls: Some(UtlsOptions {
            enabled: true,
            fingerprint: fingerprint.into(),
        }),
        ..Default::default()
    }
}

fn tcp(options: &TlsOptions) -> Result<ResolvedTlsConfig, common::CoreError> {
    resolve(options, "example.com", &ResolveContext::tcp(false))
}

fn negotiated(version: TlsVersion) -> NegotiatedTls {
    NegotiatedTls {
        version,
        cipher: Some("TLS_AES_128_GCM_SHA256".into()),
        alpn: None,
        verification: VerificationOutcome::Verified,
    }
}

/// Six-case version matrix, both the plain entry and the
/// hand-written TLS 1.3 (uTLS) entry. min is a floor, max is
/// a ceiling: max=1.2 must never negotiate 1.3, min>max is a
/// config-stage error, and an explicit 1.0/1.1 bound in
/// either position errors explicitly on both entries (TLS
/// 1.0/1.1 support removed, minimum TLS 1.2, no feature hint,
/// no silent raise of the bound). Empty bounds keep the
/// TLS 1.2 default minimum and a failed handshake never
/// downgrades.
#[test]
fn version_matrix_six_cases() {
    // (min, max, plain backend+offered or None=error, tls13 ok?)
    type Case = (
        &'static str,
        &'static str,
        Option<(TlsBackend, &'static [TlsVersion])>,
        bool,
    );
    let cases: [Case; 6] = [
        (
            "1.2",
            "1.3",
            Some((TlsBackend::Rustls, &[TlsVersion::V13, TlsVersion::V12])),
            true,
        ),
        (
            "1.3",
            "1.3",
            Some((TlsBackend::Rustls, &[TlsVersion::V13])),
            true,
        ),
        (
            "1.2",
            "1.2",
            Some((TlsBackend::Rustls, &[TlsVersion::V12])),
            false,
        ),
        ("1.0", "1.2", None, false),
        ("1.3", "1.2", None, false),
        ("1.0", "1.3", None, false),
    ];
    for (min, max, plain, tls13_ok) in cases {
        match plain {
            Some((backend, offered)) => {
                let resolved =
                    tcp(&tls(min, max)).unwrap_or_else(|e| panic!("plain {min}/{max}: {e}"));
                assert_eq!(resolved.backend, backend, "{min}/{max}");
                // Offered set never escapes the configured bounds.
                for version in &resolved.offered_versions {
                    assert!(resolved.versions.contains(*version), "{min}/{max}");
                }
                assert_eq!(resolved.offered_versions, offered, "{min}/{max}");
            }
            None => {
                let err = tcp(&tls(min, max)).unwrap_err().to_string();
                if min == "1.0" {
                    assert!(
                        err.contains("TLS 1.0/1.1 support was removed"),
                        "{min}/{max}: {err}"
                    );
                    assert!(err.contains("minimum TLS version is 1.2"), "{err}");
                    assert!(!err.contains("legacy-tls"), "{err}");
                }
            }
        }
        let mut fingerprinted = utls("firefox");
        fingerprinted.min_version = min.into();
        fingerprinted.max_version = max.into();
        let result = tcp(&fingerprinted);
        if (min, max) == ("1.2", "1.2") {
            assert_eq!(result.unwrap().offered_versions, [TlsVersion::V12]);
            let mut unsupported = utls("chrome");
            unsupported.max_version = "1.2".into();
            assert!(tcp(&unsupported).is_err());
            continue;
        }
        assert_eq!(result.is_ok(), tls13_ok, "tls13 {min}/{max}: {result:?}");
        if let Ok(resolved) = result {
            assert_eq!(resolved.backend, TlsBackend::CustomTls13);
            assert_eq!(resolved.offered_versions, plain.unwrap().1);
        }
    }
}

/// Seven entry kinds resolve through the same contract:
/// plain TCP, chrome uTLS, other-fingerprint uTLS, REALITY,
/// Vision splice, ECH, and the synchronous rustls-config
/// (QUIC) entry; server entries share the bounds check.
#[test]
fn seven_entries_one_contract() {
    // 1. Plain TCP -> rustls.
    assert_eq!(tcp(&tls("", "")).unwrap().backend, TlsBackend::Rustls);
    // 2. Chrome uses the fixed TLS 1.3 wire profile.
    let chrome = tcp(&utls("chrome")).unwrap();
    assert_eq!(chrome.backend, TlsBackend::CustomTls13);
    assert_eq!(chrome.fork_profile().unwrap().name, "chrome_133");
    assert!(chrome.offered_versions.contains(&TlsVersion::V13));
    // 3. Firefox offers both versions without explicit ALPN.
    let firefox = tcp(&utls("firefox")).unwrap();
    assert_eq!(firefox.backend, TlsBackend::CustomTls13);
    assert_eq!(firefox.offered_versions, [TlsVersion::V13, TlsVersion::V12]);
    // 4. REALITY -> custom TLS 1.3 + reality-auth policy;
    //    max=1.2 errors pre-handshake.
    let mut reality = utls("chrome");
    reality.reality = Some(RealityOptions {
        enabled: true,
        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        short_id: "abcd".into(),
    });
    let resolved = tcp(&reality).unwrap();
    assert_eq!(resolved.backend, TlsBackend::CustomTls13);
    assert_eq!(resolved.verify_policy, VerifyPolicy::RealityAuth);
    reality.max_version = "1.2".into();
    assert!(tcp(&reality).is_err());
    // 5. Vision splice forces the custom path even without
    //    uTLS; Vision+ECH errors instead of dropping Vision.
    let vision = resolve(&tls("", ""), "example.com", &ResolveContext::tcp(true)).unwrap();
    assert_eq!(vision.backend, TlsBackend::CustomTls13);
    let mut vision_ech = tls("", "");
    vision_ech.ech = Some(EchOptions {
        enabled: true,
        config: vec!["AAAA".into()],
        ..Default::default()
    });
    assert!(resolve(&vision_ech, "example.com", &ResolveContext::tcp(true)).is_err());
    // 6. ECH -> rustls offering only 1.3; ECH+uTLS and
    //    ECH+max=1.2 error instead of silently dropping fields.
    let ech = tcp(&vision_ech).unwrap();
    assert_eq!(ech.backend, TlsBackend::Rustls);
    assert_eq!(ech.offered_versions, [TlsVersion::V13]);
    let mut ech_utls = utls("chrome");
    ech_utls.ech = vision_ech.ech.clone();
    assert!(tcp(&ech_utls).is_err());
    let mut ech_max12 = vision_ech.clone();
    ech_max12.max_version = "1.2".into();
    assert!(tcp(&ech_max12).is_err());
    // 7. QUIC/rustls-config entry: transport-mandated 1.3
    //    intersects bounds (max=1.2 errors, never overrides);
    //    fingerprint errors instead of being ignored.
    let quic = ResolveContext::rustls_config(Some(vec![TlsVersion::V13]));
    assert!(resolve(&tls("", ""), "example.com", &quic).is_ok());
    assert!(resolve(&tls("", "1.2"), "example.com", &quic).is_err());
    assert!(resolve(&utls("chrome"), "example.com", &quic).is_err());
    // Server entries: same bounds contract, including the
    // explicit below-1.2 error and normal 1.2/1.3 bounds.
    assert!(resolve_server_versions("1.3", "1.2").is_err());
    assert_eq!(
        resolve_server_versions("", "").unwrap(),
        [TlsVersion::V13, TlsVersion::V12]
    );
    assert_eq!(
        resolve_server_versions("1.2", "1.3").unwrap(),
        [TlsVersion::V13, TlsVersion::V12]
    );
    for (min, max) in [("1.0", ""), ("", "1.1"), ("1.0", "1.3")] {
        let err = resolve_server_versions(min, max).unwrap_err().to_string();
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        assert!(resolve_reality_server_versions(min, max).is_err());
    }
    assert!(resolve_reality_server_versions("", "1.2").is_err());
    assert!(resolve_reality_server_versions("", "").is_ok());
}

/// Handshake validator: negotiated results outside the
/// resolved bounds, unoffered ALPN, and skipped verification
/// under a non-insecure policy are all rejected; explicit
/// insecure is the only no-verification policy and pins are
/// never bypassed by it.
#[test]
fn handshake_validator_contract() {
    let min13 = tcp(&tls("1.3", "")).unwrap();
    assert!(min13
        .validate_handshake_result(&negotiated(TlsVersion::V12))
        .is_err());
    assert!(min13
        .validate_handshake_result(&negotiated(TlsVersion::V13))
        .is_ok());
    let max12 = tcp(&tls("", "1.2")).unwrap();
    assert!(max12
        .validate_handshake_result(&negotiated(TlsVersion::V13))
        .is_err());
    assert!(max12
        .validate_handshake_result(&negotiated(TlsVersion::V12))
        .is_ok());

    let mut alpn = tls("", "");
    alpn.alpn = vec!["h2".into()];
    let resolved = tcp(&alpn).unwrap();
    let mut wrong_alpn = negotiated(TlsVersion::V13);
    wrong_alpn.alpn = Some("http/1.1".into());
    assert!(resolved.validate_handshake_result(&wrong_alpn).is_err());

    let roots = tcp(&tls("", "")).unwrap();
    let mut skipped = negotiated(TlsVersion::V13);
    skipped.verification = VerificationOutcome::InsecureSkipped;
    assert!(roots.validate_handshake_result(&skipped).is_err());

    let mut insecure = tls("", "");
    insecure.insecure = true;
    let resolved = tcp(&insecure).unwrap();
    assert_eq!(resolved.verify_policy, VerifyPolicy::Insecure);
    assert!(resolved.validate_handshake_result(&skipped).is_ok());

    insecure.certificate_sha256 = vec!["AAAA".into()];
    let resolved = tcp(&insecure).unwrap();
    assert_eq!(resolved.verify_policy, VerifyPolicy::Pins);
    assert!(resolved.validate_handshake_result(&skipped).is_err());
}

/// Capability errors are explicit, never silent ignores:
/// an explicit 1.0/1.1 bound errors stating TLS 1.0/1.1
/// support was removed (minimum TLS 1.2, no feature hint),
/// unknown versions and ignored-field combinations error,
/// disable_sni keeps the verification name.
#[test]
fn capability_errors_are_explicit() {
    for (min, max, field) in [
        ("", "1.1", "max_version 1.1"),
        ("1.0", "", "min_version 1.0"),
        ("1.1", "1.3", "min_version 1.1"),
    ] {
        let err = tcp(&tls(min, max)).unwrap_err().to_string();
        assert!(err.contains(field), "{err}");
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        assert!(err.contains("minimum TLS version is 1.2"), "{err}");
        assert!(!err.contains("legacy-tls"), "{err}");
    }
    // 1.2/1.3 bounds resolve normally.
    assert_eq!(
        tcp(&tls("1.2", "1.3")).unwrap().offered_versions,
        [TlsVersion::V13, TlsVersion::V12]
    );
    // Below-1.2 never combines with a fingerprint either.
    let mut below_utls = utls("chrome");
    below_utls.min_version = "1.0".into();
    let err = tcp(&below_utls).unwrap_err().to_string();
    assert!(err.contains("utls cannot be combined"), "{err}");
    assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
    assert!(tcp(&tls("9.9", "")).is_err());
    assert!(tcp(&tls("", "1.4")).is_err());

    let mut ignored = utls("firefox");
    ignored.cipher_suites = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()];
    ignored.curve_preferences = vec!["P256".into()];
    let err = tcp(&ignored).unwrap_err().to_string();
    assert!(err.contains("cipher_suites"), "{err}");
    assert!(err.contains("curve_preferences"), "{err}");

    let mut no_sni = tls("", "");
    no_sni.server_name = Some("sni.example".into());
    no_sni.certificate_server_name = "verify.example".into();
    no_sni.disable_sni = true;
    let resolved = tcp(&no_sni).unwrap();
    assert_eq!(resolved.sni, None);
    assert_eq!(resolved.verify_name, "verify.example");
}
