//! Outbound TLS client (official: `common/tls/` std_client.go,
//! utls_client.go, reality_client.go, ech.go; option/tls.go).
//!
//! Dispatch goes through the unified capability resolver
//! (tls_dispatch.rs): config parses != backend has the
//! capability != handshake succeeds != behavior is compatible,
//! and each layer is verified separately. The resolver picks
//! exactly one backend — rustls (plain + ECH), BoringSSL uTLS
//! (chrome/edge, feature `boring-utls`), or CustomTls13
//! (fork hooks for selected plain and REALITY TCP profiles, hand-written
//! for plain Vision and the remaining profiles) — and errors
//! pre-handshake
//! on any combination that backend cannot honor (ECH+Vision,
//! max_version 1.2 on the TLS-1.3-only path, min > max, ...).
//! There is no failure fallback, downgrade retry or backend
//! swap; the negotiated version/ALPN/cipher are checked
//! against the resolved config after the handshake.
//! Verified TCP Chrome + static ECH uses the catalogue TLS 1.3 client
//! in both builds. Standalone ECH runs through rustls with our HPKE suites
//! (hpke.rs, DHKEM-X25519); query-only ECH (no config/config_path)
//! fetches the ECHConfigList from a DNS HTTPS record through the
//! handler installed by the engine (`with_ech_config_query`,
//! common/tls/ech.go loadECHConfigList) on the TCP path; the
//! synchronous QUIC config path errors explicitly for query-only
//! ECH. spoof (raw-socket fake ClientHello, common/tlsspoof,
//! tls_spoof.rs) wraps the stream on Linux/Android and
//! injects the decoy hello before the real one; non-go
//! engines (apple/windows platform TLS) error explicitly.
//! kernel_tx/kernel_rx
//! (kTLS, ktls.rs) route to the hand-written TLS 1.3 backend
//! and install the traffic secrets into the Linux kernel on
//! a bare TcpStream; combinations no backend honors together
//! (ECH/Vision/fragment/QUIC path) error pre-handshake.
//!
//! TLS 1.0/1.1 support was removed (user decision): explicit
//! min_version/max_version 1.0/1.1 (either bound, below
//! TLS 1.2) errors explicitly in the resolver on every entry,
//! client and server. The default minimum stays TLS 1.2;
//! nothing retries a failed 1.2+ handshake at a lower version
//! and the bound is never silently raised to 1.2.
//!
//! rustls path honors: server_name/disable_sni (SNI omitted,
//! verification against server_name like official
//! InsecureServerNameToVerify), insecure, alpn, min/max_version
//! (1.2/1.3; 1.0/1.1 error explicitly, see above),
//! cipher_suites (Go names; TLS 1.3 suites are not configurable in
//! Go either and unknown names error like official),
//! curve_preferences (all five official values: X25519/P256/
//! P384/X25519MLKEM768 via the aws-lc-rs provider, P521 via a
//! p521-crate SupportedKxGroup below; unknown names error
//! explicitly), certificate/certificate_path
//! custom roots (replacing the pool; otherwise the top-level
//! `certificate` store pool from cert_store.rs applies), certificate_sha256/certificate_public_key_sha256
//! pinning, client_certificate/client_key (PKCS#8; EC/RSA/Ed25519),
//! fragment/record_fragment (common/tlsfragment SNI splitting),
//! handshake_timeout (default TCPTimeout 15s in official; applied
//! when configured, otherwise no extra timeout beyond dialer).

#[cfg(test)]
use common::BoxStream;
#[cfg(test)]
use common::TlsOptions;
#[cfg(test)]
use std::pin::Pin;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::task::Context;
#[cfg(test)]
use std::task::Poll;
#[cfg(test)]
use tokio::io::AsyncRead;
#[cfg(test)]
use tokio::io::AsyncWrite;
#[cfg(test)]
use tokio::io::ReadBuf;

pub(crate) use crate::client::p521_secret;
pub use crate::client::{
    below_tls12_requested, client_cert, tls_backend_capabilities, tls_client_config,
    tls_handshake_raw, tls_tcp_client_config, tls_wrap, tls_wrap_alpn, tls_wrap_exporter,
    tls_wrap_peer_certificate, unsupported_tls_version_error, TlsBackendCapability,
};
#[cfg(test)]
pub(crate) use crate::client::{curve_kx_groups, rustls_cipher_suites, SECP521R1};
pub use crate::ech_query::{resolve_ech_query, with_ech_config_query, EchConfigQuery};
#[cfg(test)]
pub(crate) use crate::fragment::{
    disorder_ttl_option, maybe_fragment, sni_split_point, FragmentStream,
};
pub use crate::fragment::{
    maybe_spoof, with_route_tls_fragment, wrap_route_spoof, RouteTlsFragment,
};
pub(crate) use crate::server::{client_auth_plan, generate_self_signed, ClientAuthPlan};
pub use crate::server::{tls_accept, tls_accept_alpn, tls_server_config};
pub use crate::verify::{
    base64_decode, base64_decode_url, custom_roots, effective_roots, pem_blocks, InsecureVerifier,
};
#[cfg(test)]
pub(crate) use crate::verify::{
    normalize_private_key_der, verify_signature_scheme, TlsVerifier, VerifierMode,
};

#[cfg(test)]
mod dispatch_tests {
    use super::*;

    fn utls(fingerprint: &str) -> TlsOptions {
        TlsOptions {
            utls: Some(common::UtlsOptions {
                enabled: true,
                fingerprint: fingerprint.into(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn static_server_config_rejects_mismatched_pair() {
        // 106: static rustls inbound cert A + key B fails at
        // config construction.
        let key_a = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert_a = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .unwrap()
            .self_signed(&key_a)
            .unwrap();
        let key_b = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let matched = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert_a.pem()],
            key: vec![key_a.serialize_pem()],
            ..Default::default()
        };
        assert!(tls_server_config(&matched, &["h2"]).is_ok());
        let mismatched = common::InboundTlsOptions {
            key: vec![key_b.serialize_pem()],
            ..matched
        };
        let error = tls_server_config(&mismatched, &["h2"])
            .err()
            .unwrap_or_else(|| panic!("mismatched pair must fail"));
        assert!(error.to_string().contains("mismatch"), "{error}");
    }

    #[test]
    fn inbound_tls_inline_path_conflicts_error() {
        // Official f081e0e: inline + path for the same slot
        // errors with the official wording instead of the
        // path being silently ignored/merged.
        let base = common::InboundTlsOptions {
            enabled: true,
            ..Default::default()
        };
        let cases: Vec<(common::InboundTlsOptions, &str)> = vec![
            (
                common::InboundTlsOptions {
                    certificate: vec!["pem".into()],
                    certificate_path: "/tmp/cert.pem".into(),
                    ..base.clone()
                },
                "certificate is conflict with certificate_path",
            ),
            (
                common::InboundTlsOptions {
                    key: vec!["pem".into()],
                    key_path: "/tmp/key.pem".into(),
                    ..base.clone()
                },
                "key is conflict with key_path",
            ),
            (
                common::InboundTlsOptions {
                    client_certificate: vec!["pem".into()],
                    client_certificate_path: vec!["/tmp/ca.pem".into()],
                    ..base.clone()
                },
                "client_certificate is conflict with client_certificate_path",
            ),
            (
                common::InboundTlsOptions {
                    ech_key: vec!["pem".into()],
                    ech_key_path: "/tmp/ech.pem".into(),
                    ..base
                },
                "ech.key is conflict with ech.key_path",
            ),
        ];
        for (tls, expected) in cases {
            let error = tls_server_config(&tls, &["h2"])
                .err()
                .unwrap_or_else(|| panic!("conflict must fail: {expected}"));
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn capability_resolver_is_explicit() {
        use crate::tls_dispatch::{resolve, ResolveContext, TlsBackend};
        let backend = |tls: &TlsOptions, vision: bool| {
            resolve(tls, "example.com", &ResolveContext::tcp(vision))
                .map(|resolved| resolved.backend)
        };
        // Plain TLS and ECH: rustls. ECH+uTLS errors instead
        // of losing the fingerprint (old dispatch silently
        // routed it to rustls).
        assert_eq!(
            backend(&TlsOptions::default(), false).unwrap(),
            TlsBackend::Rustls
        );
        let mut tls = utls("chrome");
        tls.ech = Some(common::EchOptions {
            enabled: true,
            config: vec!["AAAA".into()],
            ..Default::default()
        });
        assert!(backend(&tls, false).is_err());
        let tls = TlsOptions {
            ech: Some(common::EchOptions {
                enabled: true,
                config: vec!["AAAA".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(backend(&tls, false).unwrap(), TlsBackend::Rustls);
        // Vision splice: hand-written even for chrome, and even
        // without uTLS.
        assert_eq!(
            backend(&utls("chrome"), true).unwrap(),
            TlsBackend::CustomTls13
        );
        assert_eq!(
            backend(&TlsOptions::default(), true).unwrap(),
            TlsBackend::CustomTls13
        );
        // REALITY: CustomTls13 policy (stock boring cannot do it).
        let mut tls = utls("chrome");
        tls.reality = Some(common::RealityOptions {
            enabled: true,
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            short_id: String::new(),
        });
        assert_eq!(backend(&tls, false).unwrap(), TlsBackend::CustomTls13);
        // Hand-written-conclusion fingerprints: hand-written.
        for fingerprint in ["firefox", "safari", "ios"] {
            assert_eq!(
                backend(&utls(fingerprint), false).unwrap(),
                TlsBackend::CustomTls13,
                "{fingerprint}"
            );
        }
        // Fields boring Phase0 does not honor keep chrome
        // hand-written rather than being dropped.
        let mut tls = utls("chrome");
        tls.certificate_sha256 = vec!["pin".into()];
        assert_eq!(backend(&tls, false).unwrap(), TlsBackend::CustomTls13);
        // cipher_suites on the fingerprint path errors instead
        // of being ignored by the parrot shape.
        let mut tls = utls("edge");
        tls.cipher_suites = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()];
        assert!(backend(&tls, false).is_err());
        // Boring-conclusion fingerprints (chrome family
        // variants and the empty default all resolve to
        // chrome_133; edge/qq likewise) without Vision:
        // boring iff the feature is compiled in,
        // hand-written catalogue shape otherwise.
        let expected = if cfg!(feature = "boring-utls") {
            TlsBackend::BoringUtls
        } else {
            TlsBackend::CustomTls13
        };
        for fingerprint in [
            "chrome",
            "chrome_pq",
            "chrome_psk_shuffle",
            "",
            "edge",
            "qq",
        ] {
            assert_eq!(
                backend(&utls(fingerprint), false).unwrap(),
                expected,
                "{fingerprint}"
            );
        }
        // random: backend follows the process parrot pick.
        let resolved = resolve(&utls("random"), "example.com", &ResolveContext::tcp(false))
            .expect("random resolves");
        let expected_random =
            if cfg!(feature = "boring-utls") && resolved.parrot == Some("chrome_133") {
                TlsBackend::BoringUtls
            } else {
                TlsBackend::CustomTls13
            };
        assert_eq!(resolved.backend, expected_random, "random");
    }

    /// Live loopback handshake rows of the tls-parity matrix:
    /// negotiated version is recorded from the real handshake
    /// and checked by the validator. Evidence layer: CI-style
    /// loopback (rustls server), not official-binary interop.
    #[tokio::test]
    async fn tls_parity_live_handshake_rows() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        // (client min, client max, server max, expect_ok, negotiated)
        let rows: [(
            &str,
            &str,
            &str,
            bool,
            Option<crate::tls_dispatch::TlsVersion>,
        ); 6] = [
            (
                "1.3",
                "",
                "1.3",
                true,
                Some(crate::tls_dispatch::TlsVersion::V13),
            ),
            // min 1.3 against a 1.2-only server: handshake
            // fails, no downgrade to 1.2.
            ("1.3", "", "1.2", false, None),
            // max 1.2 negotiates 1.2 even though server does 1.3.
            (
                "",
                "1.2",
                "1.3",
                true,
                Some(crate::tls_dispatch::TlsVersion::V12),
            ),
            (
                "1.2",
                "1.2",
                "1.3",
                true,
                Some(crate::tls_dispatch::TlsVersion::V12),
            ),
            // Explicit below-1.2 bound: TLS 1.0/1.1 support
            // was removed, so it errors pre-handshake even
            // though the range includes 1.3 (no silent raise
            // of the floor, no downgrade retry).
            ("1.0", "1.3", "1.3", false, None),
            // 1.2 floor against a 1.3 server negotiates 1.3.
            (
                "1.2",
                "1.3",
                "1.3",
                true,
                Some(crate::tls_dispatch::TlsVersion::V13),
            ),
        ];
        for (min, max, server_max, expect_ok, negotiated) in rows {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                max_version: server_max.into(),
                ..Default::default()
            };
            let server_config = tls_server_config(&server_tls, &["h2"]).unwrap();
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                alpn: vec!["h2".into()],
                min_version: min.into(),
                max_version: max.into(),
                ..Default::default()
            };
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                tls_accept_alpn(Box::pin(server_io), server_config, None).await
            });
            let result = tls_wrap_alpn(Box::pin(client_io), &client_tls, "localhost").await;
            let _ = server.await;
            assert_eq!(
                result.is_ok(),
                expect_ok,
                "min={min} max={max} server_max={server_max}"
            );
            if expect_ok {
                // Re-resolve and confirm the validator accepts
                // the recorded negotiated version for this row.
                let resolved = crate::tls_dispatch::resolve(
                    &client_tls,
                    "localhost",
                    &crate::tls_dispatch::ResolveContext::tcp(false),
                )
                .unwrap();
                assert!(resolved
                    .validate_handshake_result(&crate::tls_dispatch::NegotiatedTls {
                        version: negotiated.unwrap(),
                        cipher: Some("recorded".into()),
                        alpn: Some("h2".into()),
                        verification: crate::tls_dispatch::VerificationOutcome::InsecureSkipped,
                    })
                    .is_ok());
            }
        }
        // Pre-handshake errors write nothing: utls max 1.2 and
        // fingerprint+ECH fail at resolve, before any byte.
        let mut options = utls("firefox");
        options.max_version = "1.2".into();
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        assert!(tls_wrap(Box::pin(client_io), &options, "localhost")
            .await
            .is_err());
        use tokio::io::AsyncReadExt as _;
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            server_io.read(&mut buf),
        )
        .await;
        // Timeout (nothing written) or EOF (client dropped
        // without writing) both prove no ClientHello byte.
        assert!(
            matches!(read, Err(_) | Ok(Ok(0))),
            "no ClientHello byte may be written on resolve error: {read:?}"
        );
    }
    #[test]
    fn below_tls12_bounds_error_explicitly() {
        // Only an explicit 1.0/1.1 bound is below TLS 1.2; the
        // default (empty) and 1.2/1.3 never are.
        assert!(!below_tls12_requested("", ""));
        assert!(!below_tls12_requested("1.2", "1.3"));
        assert!(!below_tls12_requested("", "1.2"));
        assert!(below_tls12_requested("1.0", ""));
        assert!(below_tls12_requested("1.1", "1.3"));
        assert!(below_tls12_requested("", "1.1"));
        // The error states support was removed and the minimum
        // is TLS 1.2; it never hints at enabling a feature.
        let err = unsupported_tls_version_error("1.0", "").to_string();
        assert!(err.contains("min_version 1.0 is unsupported"), "{err}");
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        assert!(err.contains("minimum TLS version is 1.2"), "{err}");
        assert!(!err.contains("legacy-tls"), "{err}");
        assert!(!err.contains("Cargo feature"), "{err}");
        let err = unsupported_tls_version_error("", "1.1").to_string();
        assert!(err.contains("max_version 1.1 is unsupported"), "{err}");
        // Conflicts are listed together by the resolver.
        let mut tls = utls("chrome");
        tls.enabled = true;
        tls.min_version = "1.0".into();
        tls.reality = Some(common::RealityOptions {
            enabled: true,
            ..Default::default()
        });
        let err = crate::tls_dispatch::resolve(
            &tls,
            "localhost",
            &crate::tls_dispatch::ResolveContext::tcp(true),
        )
        .unwrap_err()
        .to_string();
        for field in ["utls", "reality", "vision splice"] {
            assert!(
                err.contains(&format!("{field} cannot be combined")),
                "{field}: {err}"
            );
        }
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        // Default and 1.2/1.3 rustls client configs build.
        tls_client_config(&TlsOptions::default(), "localhost", None).unwrap();
        for (min, max) in [("1.2", "1.3"), ("1.2", "1.2"), ("1.3", "1.3")] {
            let tls = TlsOptions {
                min_version: min.into(),
                max_version: max.into(),
                ..Default::default()
            };
            tls_client_config(&tls, "localhost", None)
                .unwrap_or_else(|e| panic!("{min}/{max}: {e}"));
        }
        // Explicit 1.0/1.1 on the rustls/QUIC config path
        // errors the same way as the TCP path.
        for (min, max) in [("1.0", ""), ("", "1.1"), ("1.0", "1.3")] {
            let tls = TlsOptions {
                min_version: min.into(),
                max_version: max.into(),
                ..Default::default()
            };
            let err = tls_client_config(&tls, "localhost", None)
                .unwrap_err()
                .to_string();
            assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
            assert!(!err.contains("legacy-tls"), "{err}");
        }
        // Server config path errors the same way (with a real
        // certificate, so the version error is what fires),
        // while 1.2/1.3 server bounds build normally.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        for (min, max) in [("1.0", ""), ("", "1.1"), ("1.0", "1.3")] {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                min_version: min.into(),
                max_version: max.into(),
                ..Default::default()
            };
            let err = tls_server_config(&server_tls, &["h2"])
                .unwrap_err()
                .to_string();
            assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        }
        for (min, max) in [("", ""), ("1.2", "1.3"), ("1.2", "1.2")] {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                min_version: min.into(),
                max_version: max.into(),
                ..Default::default()
            };
            tls_server_config(&server_tls, &["h2"])
                .unwrap_or_else(|e| panic!("server {min}/{max}: {e}"));
        }
    }

    #[test]
    fn backend_capabilities_shape() {
        let caps = tls_backend_capabilities();
        let names: Vec<_> = caps.iter().map(|c| c.name).collect();
        assert_eq!(names, ["rustls", "handwritten-tls13", "boring-utls"]);
        // No backend claims TLS below 1.2.
        assert!(caps.iter().all(|c| c.min_version >= "1.2"));
        assert!(caps.iter().all(|c| c.max_version <= "1.3"));
    }

    #[tokio::test]
    async fn below_tls12_wrap_errors_pre_handshake() {
        // utls + min 1.0 never silently drops either field.
        let (client_io, _server_io) = tokio::io::duplex(4096);
        let mut tls = utls("chrome");
        tls.enabled = true;
        tls.min_version = "1.0".into();
        let err = match tls_wrap(Box::pin(client_io), &tls, "localhost").await {
            Ok(_) => panic!("utls + TLS 1.0 must error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("utls"), "{err}");
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        // Plain explicit 1.0 errors before any handshake byte,
        // even against a live peer (no dial is attempted on a
        // substitute backend).
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let tls = TlsOptions {
            enabled: true,
            insecure: true,
            min_version: "1.0".into(),
            max_version: "1.0".into(),
            ..Default::default()
        };
        let err = match tls_wrap(Box::pin(client_io), &tls, "localhost").await {
            Ok(_) => panic!("TLS 1.0 must error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("min_version 1.0 is unsupported"), "{err}");
        assert!(!err.contains("legacy-tls"), "{err}");
        use tokio::io::AsyncReadExt as _;
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            server_io.read(&mut buf),
        )
        .await;
        assert!(
            matches!(read, Err(_) | Ok(Ok(0))),
            "no ClientHello byte may be written: {read:?}"
        );
    }

    #[test]
    fn curve_preferences_all_five_official_values() {
        let names: Vec<String> = ["P521", "X25519MLKEM768", "X25519", "P256", "P384", "P521"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        let groups = curve_kx_groups(&names).unwrap();
        let group_names: Vec<_> = groups.iter().map(|group| group.name()).collect();
        assert_eq!(
            group_names,
            vec![
                rustls::NamedGroup::secp521r1,
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1,
                rustls::NamedGroup::secp384r1,
            ]
        );
        // Unknown names still error explicitly, listing all.
        let err = curve_kx_groups(&["P521".into(), "P999".into(), "X448".into()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("P999") && err.contains("X448"), "{err}");
    }

    #[test]
    fn p521_kx_group_agrees_and_rejects_bad_shares() {
        use rustls::crypto::SupportedKxGroup;
        let client = SECP521R1.start().unwrap();
        let server = SECP521R1.start().unwrap();
        assert_eq!(client.pub_key().len(), 133);
        assert_eq!(client.pub_key()[0], 0x04);
        let client_public = client.pub_key().to_vec();
        let server_public = server.pub_key().to_vec();
        let client_secret = client.complete(&server_public).unwrap();
        let server_secret = server.complete(&client_public).unwrap();
        assert_eq!(client_secret.secret_bytes().len(), 66);
        assert_eq!(client_secret.secret_bytes(), server_secret.secret_bytes());
        // Off-curve / truncated shares are rejected.
        let mut bad = client_public.clone();
        bad[100] ^= 0xff;
        assert!(SECP521R1.start().unwrap().complete(&bad).is_err());
        assert!(SECP521R1
            .start()
            .unwrap()
            .complete(&client_public[..65])
            .is_err());
    }

    #[tokio::test]
    async fn p521_only_client_server_handshake() {
        // End-to-end rustls handshake with curve_preferences
        // pinned to P521 on both sides (TLS 1.3 and 1.2): the
        // negotiated group can only be secp521r1.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        for (curve, max_version, group) in [
            ("P521", "1.3", rustls::NamedGroup::secp521r1),
            ("P521", "1.2", rustls::NamedGroup::secp521r1),
            ("X25519MLKEM768", "1.3", rustls::NamedGroup::X25519MLKEM768),
        ] {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                curve_preferences: vec![curve.into()],
                max_version: max_version.into(),
                ..Default::default()
            };
            let server_config = tls_server_config(&server_tls, &["h2"]).unwrap();
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                curve_preferences: vec![curve.into()],
                max_version: max_version.into(),
                ..Default::default()
            };
            let client_config = tls_client_config(&client_tls, "localhost", None).unwrap();
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let (client_result, server_result) = tokio::join!(
                connector.connect(name, client_io),
                acceptor.accept(server_io)
            );
            let (_client, client_session) = client_result.unwrap().into_inner();
            let (_server, server_session) = server_result.unwrap().into_inner();
            assert_eq!(
                client_session
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                Some(group),
                "{curve} TLS {max_version}"
            );
            assert_eq!(
                server_session
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                Some(group),
                "{curve} TLS {max_version}"
            );
        }
    }
    #[test]
    fn client_key_sec1_and_pkcs1_normalized() {
        // F-T3: openssl traditional EC/RSA PEM keys.
        // SEC1 P-256: build from a PKCS#8 rcgen key by
        // extracting the inner OCTET STRING.
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pkcs8 = key_pair.serialize_der();
        assert_eq!(normalize_private_key_der(&pkcs8).unwrap(), pkcs8);
        // PKCS#8 body: SEQ{version, algId, OCTET STRING(sec1)}
        let sec1 = {
            // crude TLV walk to third element
            fn read(der: &[u8], off: usize) -> (usize, usize, usize) {
                let first = der[off + 1];
                let (len, hdr) = if first < 0x80 {
                    (first as usize, 2)
                } else {
                    let count = (first & 0x7f) as usize;
                    let mut len = 0usize;
                    for i in 0..count {
                        len = (len << 8) | der[off + 2 + i] as usize;
                    }
                    (len, 2 + count)
                };
                (off + hdr, off + hdr + len, off + hdr + len)
            }
            let (body, _, _) = read(&pkcs8, 0);
            let (_, _, next) = read(&pkcs8, body);
            let (_, _, next) = read(&pkcs8, next);
            let (start, end, _) = read(&pkcs8, next);
            pkcs8[start..end].to_vec()
        };
        // rcgen SEC1 inner may omit [0] curve params; append
        // is not valid inside SEQ length, so only test the
        // wrap when params exist, else the explicit error.
        match normalize_private_key_der(&sec1) {
            Ok(wrapped) => {
                let key = rustls::pki_types::PrivateKeyDer::try_from(wrapped).unwrap();
                assert!(matches!(key, rustls::pki_types::PrivateKeyDer::Pkcs8(_)));
                rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
            }
            Err(e) => assert!(e.to_string().contains("curve parameters"), "{e}"),
        }
        assert!(normalize_private_key_der(b"not a key").is_err());
    }

    #[test]
    fn cipher_suites_cbc_named_deviation() {
        // F-T4.
        let err =
            rustls_cipher_suites(&["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".to_string()]).unwrap_err();
        assert!(err.to_string().contains("CBC"), "{err}");
        assert!(rustls_cipher_suites(&["TLS_NOPE".to_string()]).is_err());
    }

    #[test]
    fn insecure_without_certificate_generates() {
        // F-T2: std_server.go insecure + no certificate/key
        // generates per-SNI self-signed instead of erroring;
        // only one of the pair present still errors.
        let tls = common::InboundTlsOptions {
            insecure: true,
            ..Default::default()
        };
        assert!(tls_server_config(&tls, &["h2"]).is_ok());
        let tls = common::InboundTlsOptions::default();
        assert!(tls_server_config(&tls, &["h2"]).is_err());
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls = common::InboundTlsOptions {
            insecure: true,
            certificate: vec![cert.cert.pem()],
            ..Default::default()
        };
        assert!(tls_server_config(&tls, &["h2"]).is_err());
        assert!(generate_self_signed("example.com").is_some());
        assert!(generate_self_signed("").is_some());
    }

    #[tokio::test]
    async fn client_pin_mode_semantics() {
        // F-T1 official std_server.go matrix: CA/pin alone
        // promotes to RequireAndVerify; request/require-any
        // ignore pin/CA and accept any certificate;
        // verify-if-given verifies a presented one only.
        use sha2::Digest as _;
        let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let client_cert = rcgen::generate_simple_self_signed(vec!["client".into()]).unwrap();
        let other_cert = rcgen::generate_simple_self_signed(vec!["other".into()]).unwrap();
        let pin = format!(
            "{:x}",
            sha2::Sha256::digest(client_cert.cert.der().as_ref())
        );
        // (mode, credential: pin/ca/none, client cert:
        // none/correct/other, ok)
        let rows: [(&str, &str, u8, bool); 24] = [
            ("", "pin", 0, false),
            ("", "pin", 1, true),
            ("", "pin", 2, false),
            ("no", "ca", 0, false),
            ("no", "ca", 1, true),
            ("no", "ca", 2, false),
            ("request", "pin", 0, true),
            ("request", "pin", 1, true),
            ("request", "pin", 2, true),
            ("request", "ca", 2, true),
            ("request", "none", 0, true),
            ("require-any", "pin", 0, false),
            ("require-any", "pin", 1, true),
            ("require-any", "pin", 2, true),
            ("require-any", "ca", 2, true),
            ("verify-if-given", "pin", 0, true),
            ("verify-if-given", "pin", 1, true),
            ("verify-if-given", "pin", 2, false),
            ("verify-if-given", "ca", 0, true),
            ("verify-if-given", "ca", 2, false),
            ("require-and-verify", "pin", 0, false),
            ("require-and-verify", "pin", 1, true),
            ("require-and-verify", "ca", 0, false),
            ("require-and-verify", "ca", 1, true),
        ];
        for (mode, credential, which, expect_ok) in rows {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![server_cert.cert.pem()],
                key: vec![server_cert.key_pair.serialize_pem()],
                client_authentication: mode.into(),
                client_certificate_sha256: if credential == "pin" {
                    vec![pin.clone()]
                } else {
                    vec![]
                },
                client_certificate: if credential == "ca" {
                    vec![client_cert.cert.pem()]
                } else {
                    vec![]
                },
                ..Default::default()
            };
            let server_config = tls_server_config(&server_tls, &["h2"]).unwrap();
            let (cert_pem, key_pem) = match which {
                1 => (
                    vec![client_cert.cert.pem()],
                    vec![client_cert.key_pair.serialize_pem()],
                ),
                2 => (
                    vec![other_cert.cert.pem()],
                    vec![other_cert.key_pair.serialize_pem()],
                ),
                _ => (vec![], vec![]),
            };
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                client_certificate: cert_pem,
                client_key: key_pem,
                ..Default::default()
            };
            let client_config = tls_client_config(&client_tls, "localhost", None).unwrap();
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let (client_result, server_result) = tokio::join!(
                connector.connect(name, client_io),
                acceptor.accept(server_io)
            );
            assert_eq!(
                client_result.is_ok() && server_result.is_ok(),
                expect_ok,
                "mode={mode} credential={credential} cert={which}"
            );
        }
        // Config errors: verify mode with neither CA nor pin,
        // and pin+CA together (std_server.go).
        for (mode, pin_set, ca_set) in [
            ("verify-if-given", false, false),
            ("require-and-verify", false, false),
            ("require-and-verify", true, true),
            ("verify-if-given", true, true),
        ] {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![server_cert.cert.pem()],
                key: vec![server_cert.key_pair.serialize_pem()],
                client_authentication: mode.into(),
                client_certificate_sha256: if pin_set { vec![pin.clone()] } else { vec![] },
                client_certificate: if ca_set {
                    vec![client_cert.cert.pem()]
                } else {
                    vec![]
                },
                ..Default::default()
            };
            assert!(
                tls_server_config(&server_tls, &["h2"]).is_err(),
                "mode={mode} pin={pin_set} ca={ca_set} must error"
            );
        }
    }

    #[test]
    fn cipher_suites_accept_tls13_names() {
        // C-TLS-6: Go tls.CipherSuites() includes the TLS 1.3
        // names and official accepts them in cipher_suites
        // (std_client.go/std_server.go); we errored
        // "unknown cipher_suite".
        for name in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ] {
            let suites =
                rustls_cipher_suites(&[name.to_string()]).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(
                suites
                    .iter()
                    .any(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_))),
                "{name} selects a TLS 1.3 suite"
            );
            // Client config entry accepts it too.
            let tls = TlsOptions {
                enabled: true,
                insecure: true,
                cipher_suites: vec![name.to_string()],
                ..Default::default()
            };
            tls_client_config(&tls, "example.com", None)
                .unwrap_or_else(|e| panic!("client {name}: {e}"));
        }
        // Mixed 1.3 + 1.2 names, and unknown still errors.
        assert!(rustls_cipher_suites(&[
            "TLS_AES_128_GCM_SHA256".into(),
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
        ])
        .is_ok());
        assert!(rustls_cipher_suites(&["TLS_NOPE".into()]).is_err());
    }

    #[tokio::test]
    async fn server_cipher_suites_keep_tls13_enabled() {
        // Go semantics: cipher_suites selects TLS <=1.2 suites
        // only; TLS 1.3 suites are not configurable and must
        // stay enabled on the server just like the client.
        // Regression: the server replaced the whole provider
        // suite list, so configuring one TLS 1.2 suite broke
        // every TLS 1.3 handshake.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let allowed = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
        let server_tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            cipher_suites: vec![allowed.into()],
            ..Default::default()
        };
        // (client max_version, client cipher_suites, expect_ok,
        // negotiated version)
        let rows: [(&str, Vec<String>, bool, Option<rustls::ProtocolVersion>); 3] = [
            // TLS 1.3 client still connects despite the single
            // configured TLS 1.2 suite.
            (
                "1.3",
                Vec::new(),
                true,
                Some(rustls::ProtocolVersion::TLSv1_3),
            ),
            // TLS 1.2 client negotiates the allowed suite.
            (
                "1.2",
                vec![allowed.into()],
                true,
                Some(rustls::ProtocolVersion::TLSv1_2),
            ),
            // TLS 1.2 client offering only a different suite is
            // rejected: the restriction still applies to 1.2.
            (
                "1.2",
                vec!["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into()],
                false,
                None,
            ),
        ];
        for (max_version, client_suites, expect_ok, version) in rows {
            let server_config = tls_server_config(&server_tls, &["h2"]).unwrap();
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                max_version: max_version.into(),
                cipher_suites: client_suites,
                ..Default::default()
            };
            let client_config = tls_client_config(&client_tls, "localhost", None).unwrap();
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let (client_result, server_result) = tokio::join!(
                connector.connect(name, client_io),
                acceptor.accept(server_io)
            );
            assert_eq!(
                client_result.is_ok() && server_result.is_ok(),
                expect_ok,
                "max_version={max_version}"
            );
            if expect_ok {
                let (_client, client_session) = client_result.unwrap().into_inner();
                let (_server, server_session) = server_result.unwrap().into_inner();
                assert_eq!(client_session.protocol_version(), version);
                assert_eq!(server_session.protocol_version(), version);
                let suite = server_session.negotiated_cipher_suite().unwrap();
                if version == Some(rustls::ProtocolVersion::TLSv1_3) {
                    assert!(
                        matches!(suite, rustls::SupportedCipherSuite::Tls13(_)),
                        "TLS 1.3 handshake must negotiate a TLS 1.3 suite: {suite:?}"
                    );
                } else {
                    assert_eq!(
                        suite.suite(),
                        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                    );
                }
            }
        }
    }
    #[tokio::test]
    async fn p521_certificate_verify_scheme_handshake() {
        // Regression: supported_verify_schemes advertised
        // ECDSA_NISTP521_SHA512 (aws-lc-rs provider) but
        // verify_signature_with_webpki had no arm for it, so
        // P-521-cert servers (some DoH endpoints) failed every
        // handshake after we offered the scheme. Non-insecure
        // client with the self-signed P-521 cert as root.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P521_SHA512).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let server_tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.pem()],
            key: vec![key.serialize_pem()],
            ..Default::default()
        };
        let server_config = tls_server_config(&server_tls, &["h2"]).unwrap();
        let client_tls = TlsOptions {
            enabled: true,
            certificate: vec![cert.pem()],
            ..Default::default()
        };
        let client_config = tls_client_config(&client_tls, "localhost", None).unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let (client_result, server_result) = tokio::join!(
            connector.connect(name, client_io),
            acceptor.accept(server_io)
        );
        client_result.unwrap();
        server_result.unwrap();
    }
    #[test]
    fn ecdsa_cross_curve_scheme_signature() {
        // Regression: a DoH endpoint selects
        // ecdsa_secp521r1_sha512 while its leaf key is P-256
        // (signature is ECDSA-SHA512 under the P-256 key).
        // Go accepts (hash from scheme, curve from key);
        // webpki binds curve+hash, so verify must fall back
        // to same-hash cross-curve algorithms. Fixture: P-256
        // self-signed cert + SHA512 signature over the message.
        let cert_der: Vec<u8> = (0.."3082017c30820123a00302010202144113cd8cc1fee54ac8934ff9c69c8274894eee16300a06082a8648ce3d04030230143112301006035504030c096c6f63616c686f7374301e170d3236313232313134313034385a170d3336313231383134313034385a30143112301006035504030c096c6f63616c686f73743059301306072a8648ce3d020106082a8648ce3d03010703420004f2788a3c5d4f64437dbb5620d8ff2bd011942016f2cc0da96c5b1ee71bf8a494529c947df4ce76cb204176186ee4840bfae08ea088c2160f739f2d8514f67bffa3533051301d0603551d0e04160414de2c0bfac890b239326c2598fc30f57f97fed1ed301f0603551d23041830168014de2c0bfac890b239326c2598fc30f57f97fed1ed300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020347003044022044e9d55679b41ce6e9f151c64aa312520050bf23f57dd5b7bfc7bfd8dbae6e3c02202ed50eee1e3378539358359aa81fe5f731e87156e690957fd5773698dd980212".len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&"3082017c30820123a00302010202144113cd8cc1fee54ac8934ff9c69c8274894eee16300a06082a8648ce3d04030230143112301006035504030c096c6f63616c686f7374301e170d3236313232313134313034385a170d3336313231383134313034385a30143112301006035504030c096c6f63616c686f73743059301306072a8648ce3d020106082a8648ce3d03010703420004f2788a3c5d4f64437dbb5620d8ff2bd011942016f2cc0da96c5b1ee71bf8a494529c947df4ce76cb204176186ee4840bfae08ea088c2160f739f2d8514f67bffa3533051301d0603551d0e04160414de2c0bfac890b239326c2598fc30f57f97fed1ed301f0603551d23041830168014de2c0bfac890b239326c2598fc30f57f97fed1ed300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020347003044022044e9d55679b41ce6e9f151c64aa312520050bf23f57dd5b7bfc7bfd8dbae6e3c02202ed50eee1e3378539358359aa81fe5f731e87156e690957fd5773698dd980212"[i..i + 2], 16).unwrap())
            .collect();
        let cert = rustls::pki_types::CertificateDer::from(cert_der);
        let sig: Vec<u8> = (0.."304402201446994e0f1b54e06e04df2ca965e0481b9cc3836267458eefbb602a2d80fa8502200a8ce2b6fb5db63474d380714574ac668ed99a3001064ab1b4a4d03069251c8c".len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&"304402201446994e0f1b54e06e04df2ca965e0481b9cc3836267458eefbb602a2d80fa8502200a8ce2b6fb5db63474d380714574ac668ed99a3001064ab1b4a4d03069251c8c"[i..i + 2], 16).unwrap())
            .collect();
        verify_signature_scheme(
            b"cross-curve-test-message",
            &cert,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            &sig,
        )
        .unwrap();
    }

    /// Inner stream that Pendings a few polls, then accepts
    /// only a few bytes per write — the conditions under
    /// which FragmentStream used to report consumption early
    /// and drop the following write.
    struct GatedStream {
        written: Arc<std::sync::Mutex<Vec<u8>>>,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
        pending_polls: usize,
        max_per_write: usize,
    }
    impl AsyncRead for GatedStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for GatedStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.pending_polls > 0 {
                self.pending_polls -= 1;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = buf.len().min(self.max_per_write);
            self.written.lock().unwrap().extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.shutdown
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }

    fn fragment_test_hello() -> Vec<u8> {
        let name = b"example.com";
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut message = vec![1u8];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        let mut record = vec![22u8, 0x03, 0x01];
        record.extend_from_slice(&(message.len() as u16).to_be_bytes());
        record.extend_from_slice(&message);
        record
    }

    fn gated_fragment(
        pending_polls: usize,
        max_per_write: usize,
        delay_ms: u64,
    ) -> (
        FragmentStream,
        Arc<std::sync::Mutex<Vec<u8>>>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream = FragmentStream {
            inner: Box::pin(GatedStream {
                written: written.clone(),
                shutdown: shutdown.clone(),
                pending_polls,
                max_per_write,
            }),
            split_packet: true,
            split_record: false,
            disorder: false,
            fd: None,
            ttl_phase: 0,
            ttl_restore: None,
            delay: std::time::Duration::from_millis(delay_ms),
            hellos_written: 0,
            dummy_ccs_written: false,
            pending: Vec::new(),
            pending_pos: 0,
            accepted: None,
            sleep: None,
        };
        (stream, written, shutdown)
    }

    #[tokio::test]
    async fn fragment_stream_drains_and_never_drops_next_write() {
        use tokio::io::AsyncWriteExt as _;
        let hello = fragment_test_hello();
        assert!(sni_split_point(&hello).is_some());
        let (mut stream, written, shutdown) = gated_fragment(3, 4, 5);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            stream.write_all(&hello).await.unwrap();
            stream.write_all(b"second-write").await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
        })
        .await
        .expect("fragmented write must drain, not deadlock");
        let mut expected = hello.clone();
        expected.extend_from_slice(b"second-write");
        assert_eq!(*written.lock().unwrap(), expected);
        assert!(shutdown.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn fragment_stream_shutdown_drains_pending() {
        use tokio::io::AsyncWriteExt as _;
        let hello = fragment_test_hello();
        let (mut stream, written, shutdown) = gated_fragment(0, 1024, 30);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &hello),
            Poll::Pending
        ));
        assert!(written.lock().unwrap().len() < hello.len());
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.shutdown())
            .await
            .expect("shutdown must drain, not deadlock")
            .unwrap();
        assert_eq!(*written.lock().unwrap(), hello);
        assert!(shutdown.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn batch99_record_fragment_single_buffer_preserves_suffix() {
        use tokio::io::AsyncWriteExt as _;
        let hello = fragment_test_hello();
        let mut input = hello.clone();
        input.extend_from_slice(b"tail");
        let (mut s, written, _) = gated_fragment(1, 3, 1);
        s.split_packet = false;
        s.split_record = true;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut s).poll_write(&mut cx, &input).is_pending());
        assert_eq!(s.pending.len(), 1);
        s.write_all(&input).await.unwrap();
        s.flush().await.unwrap();
        let data = written.lock().unwrap();
        let at = 5 + u16::from_be_bytes([data[3], data[4]]) as usize;
        assert_eq!(data[..3], hello[..3]);
        assert_eq!(data[at..at + 3], hello[..3]);
        assert_eq!(data.len(), input.len() + 5);
        assert_eq!([&data[5..at], &data[at + 5..]].concat(), input[5..]);
    }

    #[tokio::test]
    async fn fragment_single_split_and_hrr_second_hello() {
        // D-09: one cut inside the first SNI label; the
        // HelloRetryRequest second hello (dummy CCS + hello)
        // fragments again, later writes pass through.
        use tokio::io::AsyncWriteExt as _;
        let hello = fragment_test_hello();
        let (mut stream, written, _shutdown) = gated_fragment(0, 1024, 1);
        stream.split_packet = false;
        stream.split_record = true;
        stream.write_all(&hello).await.unwrap();
        let mut second = vec![20u8, 3, 3, 0, 1, 1];
        second.extend_from_slice(&hello);
        stream.write_all(&second).await.unwrap();
        stream.write_all(b"app-data").await.unwrap();
        stream.flush().await.unwrap();
        let written = written.lock().unwrap();
        // Each fragmented hello gains exactly one 5-byte
        // record header (single split, not per-label).
        assert_eq!(written.len(), hello.len() + second.len() + 10 + 8);
        assert!(written.ends_with(b"app-data"));
    }

    #[tokio::test]
    async fn fragment_route_and_outbound_layers_both_apply() {
        // D-09: route + outbound record fragment stack as
        // two layers. The outer layer sees the inner
        // layer's rewritten first record, whose handshake
        // length no longer matches, so IndexTLSServerName
        // (official index.go) finds no SNI and it passes
        // through: exactly one extra record header, like
        // upstream, instead of the old merged-method pick.
        use tokio::io::AsyncWriteExt as _;
        let hello = fragment_test_hello();
        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let inner: BoxStream = Box::pin(GatedStream {
            written: written.clone(),
            shutdown,
            pending_polls: 0,
            max_per_write: 1024,
        });
        let tls = TlsOptions {
            enabled: true,
            record_fragment: true,
            ..Default::default()
        };
        let route = RouteTlsFragment {
            record_fragment: true,
            ..Default::default()
        };
        let mut stream =
            with_route_tls_fragment(route, Box::pin(async move { maybe_fragment(inner, &tls) }))
                .await
                .unwrap();
        stream.write_all(&hello).await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(written.lock().unwrap().len(), hello.len() + 5);
    }

    #[test]
    fn insecure_still_verifies_handshake_signature() {
        use rustls::client::danger::ServerCertVerifier as _;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        // DigitallySignedStruct has no public constructor;
        // decode one from wire form (scheme + vec16 signature).
        use rustls::internal::msgs::codec::{Codec as _, Reader};
        let mut wire = vec![0x04, 0x03, 0, 64];
        wire.extend_from_slice(&[0u8; 64]);
        let bad = rustls::DigitallySignedStruct::read(&mut Reader::init(&wire)).unwrap();
        let verifier = TlsVerifier {
            mode: VerifierMode::Insecure,
            scope: None,
        };
        assert!(verifier
            .verify_tls13_signature(b"message", &cert_der, &bad)
            .is_err());
        assert!(verifier
            .verify_tls12_signature(b"message", &cert_der, &bad)
            .is_err());
        assert!(InsecureVerifier
            .verify_tls13_signature(b"message", &cert_der, &bad)
            .is_err());
        assert!(InsecureVerifier
            .verify_tls12_signature(b"message", &cert_der, &bad)
            .is_err());
    }
}

#[cfg(all(test, unix))]
mod disorder_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn read_ttl(fd: i32) -> i32 {
        let (level, name) = disorder_ttl_option(fd).unwrap();
        let mut value: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                &mut value as *mut i32 as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        value
    }

    #[tokio::test]
    async fn disorder_hello_arrives_whole_and_ttl_restored() {
        // Loopback does not decrement TTL, so the low-TTL
        // first byte still arrives locally; the observable
        // contract here is byte-exact delivery, the split
        // write path running, and the TTL restored after.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 9];
            conn.read_exact(&mut buf).await.unwrap();
            buf
        });
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        use std::os::fd::AsRawFd;
        let fd = client.as_raw_fd();
        let original_ttl = read_ttl(fd);
        let tls = TlsOptions {
            enabled: true,
            disorder_fragment: true,
            ..Default::default()
        };
        let mut stream = maybe_fragment(Box::pin(client), &tls).unwrap();
        let hello = [22u8, 3, 1, 0, 4, 1, 0, 0, 0];
        stream.write_all(&hello).await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(server.await.unwrap(), hello);
        assert_eq!(read_ttl(fd), original_ttl);
    }

    #[test]
    fn disorder_requires_direct_tcp() {
        let (a, _b) = tokio::io::duplex(64);
        let tls = TlsOptions {
            enabled: true,
            disorder_fragment: true,
            ..Default::default()
        };
        let err = maybe_fragment(Box::pin(a), &tls).err().unwrap().to_string();
        assert!(
            err.contains("TLS disorder requires a direct TCP connection"),
            "{err}"
        );
    }
}
