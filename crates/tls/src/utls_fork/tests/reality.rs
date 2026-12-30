//! Generated material only. No network, external roots, or captured wire dumps.
use super::*;
use crate::tls13::{
    authenticate_reality_client, parse_client_hello, reality_accept, RealityFailure,
    RealityServerConfig,
};
use crate::tls_dispatch::{VerificationOutcome, VerifyPolicy};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, DuplexStream};
use x25519_dalek::{PublicKey, StaticSecret};

fn pair(fp: &str) -> (TlsOptions, RealityServerConfig) {
    let mut private_key = [0; 32];
    getrandom::fill(&mut private_key).unwrap();
    let public = PublicKey::from(&StaticSecret::from(private_key));
    let mut tls = options(fp);
    tls.insecure = false;
    tls.reality = Some(common::RealityOptions {
        enabled: true,
        public_key: common::base64_encode(public.as_bytes())
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_"),
        short_id: "0102ab".into(),
    });
    let server = RealityServerConfig {
        server_name: "example.com".into(),
        alpn: vec!["h2".into()],
        private_key,
        short_ids: vec![[1, 2, 171, 0, 0, 0, 0, 0]],
        max_time_difference: Some(Duration::from_secs(60)),
    };
    (tls, server)
}

fn flight(tls: &TlsOptions, shape: &Shape) -> Vec<u8> {
    let config = config(tls, "example.com", &resolved(tls), shape).unwrap();
    let binding = config
        .hello_hooks
        .as_ref()
        .unwrap()
        .binding
        .as_ref()
        .unwrap();
    assert_eq!(format!("{binding:?}"), "RealityBinding(<redacted>)");
    let name = ServerName::try_from("example.com").unwrap();
    let cfg = Arc::new(config);
    let mut conn = rustls::ClientConnection::new(cfg.clone(), name.clone()).unwrap();
    // A second connection cannot reuse this binding.
    assert!(rustls::ClientConnection::new(cfg, name).is_err());
    let mut wire = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut wire).unwrap();
    }
    assert_eq!(&wire[..3], &[22, 3, 1]);
    assert_eq!(
        wire.len(),
        5 + u16::from_be_bytes([wire[3], wire[4]]) as usize
    );
    wire.split_off(5)
}

#[test]
fn all_bound_profiles_match_handwritten_fields_and_authenticate() {
    let (mut tls, server) = pair("chrome");
    tls.alpn = vec!["custom".into()];
    for name in ENABLED {
        let p = selected(name).unwrap();
        let mut shape = tls13::parrot_shape(p);
        shape.extensions = shape.extension_order();
        shape.shuffle_extensions = false;
        if let Some(ech) = shape.grease_ech.as_mut() {
            ech.suites.truncate(1);
            ech.payload_lens.truncate(1);
        }
        pin_signature_grease(&mut shape);
        let a = old(&tls, &shape);
        let b = flight(&tls, &shape);
        compare(&a, &b, &shape);
        let info = parse_client_hello(&b).unwrap();
        assert!(
            authenticate_reality_client(&info, &b, &server).is_ok(),
            "{name}"
        );
        let c = flight(&tls, &shape);
        let next = parse_client_hello(&c).unwrap();
        assert!(info.key_shares != next.key_shares && info.session_id != next.session_id);
        assert!(authenticate_reality_client(&next, &c, &server).is_ok());
        eprintln!(
            "D3-WIRE|{name}|{:?}|{:?}|ok",
            shape.share_groups(),
            relation(&parse_hello(&b))
        );
    }
}

#[test]
fn dispatch_uses_bound_profiles_including_vision_and_keeps_guards() {
    for fp in [
        "",
        "chrome",
        "chrome_psk",
        "chrome_psk_shuffle",
        "chrome_padding_psk_shuffle",
        "chrome_pq",
        "chrome_pq_psk",
        "safari",
        "firefox",
        "edge",
        "ios",
        "qq",
        "random",
        "randomized",
        "360",
        "android",
        "360_7_5",
        "android_11_ok_http",
    ] {
        let (mut tls, _) = pair(fp);
        for vision in [false, true] {
            let r = resolve(&tls, "example.com", &ResolveContext::tcp(vision));
            if matches!(fp, "360_7_5" | "android_11_ok_http") {
                assert!(r.is_err());
                continue;
            }
            let r = r.unwrap();
            match fp {
                "360" => assert_eq!(r.parrot, Some("360_11_0")),
                "android" => assert_eq!(r.parrot, Some("chrome_133")),
                _ => {}
            }
            assert_eq!(r.verify_policy, VerifyPolicy::RealityAuth);
            assert_eq!(r.fork_profile().is_some(), fp != "randomized");
            assert_eq!(
                r.client_hello_features()
                    .iter()
                    .any(|s| s == "engine=rustls-netlab-hooks"),
                fp != "randomized"
            );
            assert_eq!(
                r.client_hello_features()
                    .iter()
                    .any(|f| f == "engine=rustls-netlab-hooks-generated"),
                fp == "randomized"
            );
            assert!(r.fork_shape().is_some());
            let mut kernel = r.clone();
            kernel.kernel_tx = true;
            assert!(kernel.fork_profile().is_none());
            assert!(kernel.fork_shape().is_none());
        }
        tls.reality.as_mut().unwrap().short_id = "010203040506070809".into();
        assert!(resolve(&tls, "example.com", &ResolveContext::tcp(false))
            .unwrap_err()
            .to_string()
            .contains("short_id"));
    }
}

async fn record(io: &mut DuplexStream) -> Vec<u8> {
    let mut header = [0; 5];
    io.read_exact(&mut header).await.unwrap();
    let mut wire = header.to_vec();
    wire.resize(5 + u16::from_be_bytes([header[3], header[4]]) as usize, 0);
    io.read_exact(&mut wire[5..]).await.unwrap();
    wire
}

fn destination(curve: &str) -> Arc<rustls::ServerConfig> {
    let cert = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    crate::tls::tls_server_config(
        &common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            curve_preferences: vec![curve.to_owned()],
            min_version: "1.3".into(),
            ..Default::default()
        },
        &["h2"],
    )
    .unwrap()
}

async fn success(fp: &str, curve: &str, fork: bool) {
    // The catalogue-only checks use internal IDs without extending JSON.
    let profile = selected(fp);
    let (tls, server) = pair(if profile.is_some() { "chrome" } else { fp });
    let mut r = resolved(&tls);
    if let Some(p) = profile {
        r.parrot = Some(p.name);
        r.alpn = tls13::parrot_shape(p).effective_alpn(&tls).to_vec();
    }
    let (client, inbound) = tokio::io::duplex(65536);
    let (dest, mut peer) = tokio::io::duplex(65536);
    let mirror = async {
        let request = record(&mut peer).await;
        let mut dest = rustls::ServerConnection::new(destination(curve)).unwrap();
        dest.read_tls(&mut request.as_slice()).unwrap();
        dest.process_new_packets().unwrap();
        let mut answer = Vec::new();
        while dest.wants_write() {
            dest.write_tls(&mut answer).unwrap();
        }
        let len = u16::from_be_bytes([answer[3], answer[4]]) as usize;
        let (_, suite, group, _, kind, _, _) =
            tls13::parse_server_hello(&answer[5..5 + len]).unwrap();
        assert_eq!(kind, tls13::ServerHelloKind::ServerHello);
        assert_eq!(group, if curve == "X25519" { 29 } else { 4588 });
        peer.write_all(&answer[..5 + len]).await.unwrap();
        suite.name()
    };
    let accept = async {
        let mut app = reality_accept(Box::pin(inbound), &server, Box::pin(dest))
            .await
            .unwrap();
        let mut data = [0; 4];
        app.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"ping");
        app.write_all(b"pong").await.unwrap();
        app.flush().await.unwrap();
    };
    let dial = async {
        let (mut app, n) = if fork {
            connect(
                Box::pin(client),
                &tls,
                "example.com",
                &r,
                &r.fork_shape().unwrap(),
            )
            .await
        } else {
            tls13::dial_tls13(Box::pin(client), &tls, "example.com", &[], None).await
        }
        .unwrap_or_else(|e| panic!("{fp}/{curve}/{fork}: {e}"));
        r.validate_handshake_result(&n).unwrap();
        assert_eq!(n.verification, VerificationOutcome::RealityVerified);
        assert_eq!(n.version, TlsVersion::V13);
        assert_eq!(n.alpn.as_deref(), Some("h2"));
        assert!(n.cipher.is_some());
        app.write_all(b"ping").await.unwrap();
        app.flush().await.unwrap();
        let mut data = [0; 4];
        app.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"pong");
        let suite = n.cipher.unwrap();
        eprintln!("D3-ACCEPT|{fp}|{curve}|{fork}|{suite}|h2|ok");
        suite
    };
    let progress = common::dialer::DialProgress::default();
    tokio::time::timeout(Duration::from_secs(5), async {
        let (reported, (), actual) = tokio::join!(progress.scope(dial), accept, mirror);
        assert_eq!(reported, actual);
    })
    .await
    .unwrap();
    assert_eq!(progress.label(), "reality-handshake");
    let summary = progress.reality_summary();
    assert!(summary.contains("hello_size="));
    for field in ["hello_flush_ms=-", "peer_first_ms=-", "outer_hello_ms=-"] {
        assert!(!summary.contains(field), "{summary}");
    }
}

#[tokio::test]
async fn both_engines_complete_reality_accept_and_exchange_application_data() {
    for fp in [
        "chrome", "firefox", "safari", "edge", "ios", "qq", "360", "android",
    ] {
        for fork in [false, true] {
            success(fp, "X25519", fork).await;
            if matches!(fp, "chrome" | "firefox" | "safari" | "android") {
                success(fp, "X25519MLKEM768", fork).await;
            }
        }
    }
}

async fn capture(tls: &TlsOptions, fork: bool) -> Vec<u8> {
    let (client, mut peer) = tokio::io::duplex(65536);
    let capture = async move {
        let wire = record(&mut peer).await;
        drop(peer);
        wire
    };
    let dial = async {
        if fork {
            assert!(
                crate::client::tls_wrap_alpn(Box::pin(client), tls, "example.com")
                    .await
                    .is_err()
            );
        } else {
            assert!(
                tls13::dial_tls13(Box::pin(client), tls, "example.com", &[], None)
                    .await
                    .is_err()
            );
        }
    };
    tokio::join!(capture, dial).0
}

#[tokio::test]
async fn invalid_payload_time_and_short_id_splice_both_directions() {
    for fork in [false, true] {
        for (case, expected, skew) in [
            ("tamper", RealityFailure::SessionIdDecrypt, 0),
            ("past", RealityFailure::TimeSkew, -3600),
            ("future", RealityFailure::TimeSkew, 3600),
            ("short", RealityFailure::ShortIdMismatch, 0),
        ] {
            let (mut tls, server) = pair("firefox");
            if case == "short" {
                tls.reality.as_mut().unwrap().short_id = "0102ac".into();
            }
            let clock = runtime::EngineScope::new();
            clock.set_time_offset_nanos(Some(skew * 1_000_000_000));
            let mut wire = runtime::with_engine_scope(clock, Box::pin(capture(&tls, fork))).await;
            if case == "tamper" {
                wire[5 + 39] ^= 1;
            }
            let (mut client, inbound) = tokio::io::duplex(65536);
            let (dest, mut peer) = tokio::io::duplex(65536);
            let accept = reality_accept(Box::pin(inbound), &server, Box::pin(dest));
            let exercise = async {
                client.write_all(&wire).await.unwrap();
                assert!(record(&mut peer).await == wire);
                // The hello is mirrored on success too. Prove a live splice
                // with additional application bytes in *both* directions.
                peer.write_all(b"dest").await.unwrap();
                let mut buf = [0; 4];
                client.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"dest");
                client.write_all(b"back").await.unwrap();
                peer.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"back");
                client.shutdown().await.unwrap();
                peer.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(accept, exercise)
            })
            .await
            .unwrap();
            let error = result
                .err()
                .expect("invalid connection returned an application stream");
            assert_eq!(
                error.to_string(),
                format!(
                    "reality: processed invalid connection [class={}]",
                    expected.label()
                )
            );
            eprintln!("D3-REJECT|{case}|{fork}|{}|bidirectional", expected.label());
        }
    }
}

#[tokio::test]
async fn mask_certificate_never_authenticates_even_if_trusted_or_insecure() {
    let cert = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    let peer = crate::tls::tls_server_config(
        &common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ..Default::default()
        },
        &["h2"],
    )
    .unwrap();
    for mode in ["untrusted", "trusted", "insecure"] {
        let (mut tls, _) = pair("chrome");
        if mode == "trusted" {
            tls.certificate = vec![cert.cert.pem()];
        }
        tls.insecure = mode == "insecure";
        let (client, server) = tokio::io::duplex(65536);
        let (result, _) = tokio::join!(
            crate::client::tls_wrap_alpn(Box::pin(client), &tls, "example.com"),
            tokio_rustls::TlsAcceptor::from(peer.clone()).accept(server)
        );
        let error = result.err().expect("mask certificate accepted").to_string();
        assert!(
            error.contains(if mode == "untrusted" {
                "class=chain-invalid"
            } else {
                "class=mask-fallback"
            }),
            "{error}"
        );
    }
}

#[tokio::test]
async fn every_catalogue_entry_enabled_for_reality_completes_with_its_offered_groups() {
    for name in ENABLED {
        success(name, "X25519", true).await;
        if tls13::parrot_shape(selected(name).unwrap())
            .key_shares
            .contains(&4588)
        {
            success(name, "X25519MLKEM768", true).await;
        }
    }
}

#[tokio::test]
async fn vision_delivers_the_last_outer_record_before_coalesced_raw_bytes() {
    // Use an ordinary ephemeral TLS pair to control the exact byte at which
    // the peer switches, independently of the REALITY server implementation.
    use crate::record_io::RecordIo;
    let tls = options("firefox");
    let r = resolved(&tls);
    let cfg = config(&tls, "example.com", &r, &tls13::select_shape(&tls, false)).unwrap();
    let (client, server) = tokio::io::duplex(65536);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let server_cfg = tokio_rustls::TlsAcceptor::from(destination("X25519"));
    let (outer, peer) = tokio::join!(
        connector.connect(
            ServerName::try_from("example.com").unwrap(),
            RecordIo::reality(Box::pin(client) as BoxStream)
        ),
        server_cfg.accept(server)
    );
    let mut peer = peer.unwrap();
    let splice = common::VisionSplice::new();
    let mut io = super::super::vision::bridge(outer.unwrap(), splice.clone());
    assert!(splice.bridge_armed());
    tokio::time::timeout(Duration::from_secs(3), async {
        io.write_all(b"last").await.unwrap();
        splice.wait_write_acked(4).await;
        let mut buf = [0; 4];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"last");
        splice.set_raw_write();
        io.write_all(b"next").await.unwrap();
        peer.get_mut().0.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"next");
        // Encrypt the last outer block and queue inner bytes in ONE write.
        let (mut socket, mut session) = peer.into_inner();
        std::io::Write::write_all(&mut session.writer(), b"done").unwrap();
        let mut wire = Vec::new();
        while session.wants_write() {
            session.write_tls(&mut wire).unwrap();
        }
        wire.extend_from_slice(b"raw-tail");
        socket.write_all(&wire).await.unwrap();
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"done");
        splice.set_raw_read();
        splice.ack(4);
        let mut tail = [0; 8];
        io.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"raw-tail");
    })
    .await
    .unwrap();
}

#[test]
fn certificate_errors_are_classified_by_type_only() {
    use rustls::{Error, HandshakeType};
    let classify = |err: Error| {
        super::super::reality::handshake_error(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            err,
        ))
        .to_string()
    };
    assert!(classify(Error::NoCertificatesPresented).contains("[class=empty-certificate]"));
    assert!(classify(Error::InappropriateHandshakeMessage {
        expect_types: vec![HandshakeType::CertificateVerify],
        got_type: HandshakeType::Finished,
    })
    .contains("[class=missing-certificate-verify]"));
    assert!(!classify(Error::General("NoCertificatesPresented".into())).contains("[class="));
}

#[test]
fn generated_reality_binds_fresh_hellos_with_or_without_alpn() {
    let (mut tls, server) = pair("randomized");
    tls.alpn = vec!["h2".into()];
    let r = resolved(&tls);
    assert!(r.fork_profile().is_none());
    let mut shape = r.fork_shape().unwrap();
    for alpn in [vec![], vec!["h2".to_owned()]] {
        shape.default_alpn = alpn;
        let a = old(&tls, &shape);
        let b = flight(&tls, &shape);
        compare(&a, &b, &shape);
        let parsed = parse_client_hello(&b).unwrap();
        assert!(authenticate_reality_client(&parsed, &b, &server).is_ok());
        assert_eq!(
            parse_hello(&b).ext(16).is_some(),
            !shape.default_alpn.is_empty()
        );
    }
}
