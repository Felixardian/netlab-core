//! Only synthetic, in-memory peers. Do not print wire bytes.
use super::*;
use crate::tls_dispatch::{resolve, ResolveContext, TlsBackend, TlsVersion};
use crate::utls_structure::{
    assert_hello_matches_parrot, is_grease, key_share_entries, normalize, parse_hello, u16_list,
    version_list, ParsedHello,
};
use common::utls_catalog::PARROTS;
use tokio::io::AsyncReadExt;

fn options(fp: &str) -> TlsOptions {
    TlsOptions {
        enabled: true,
        insecure: true,
        utls: Some(common::UtlsOptions {
            enabled: true,
            fingerprint: fp.into(),
        }),
        ..Default::default()
    }
}

fn resolved(tls: &TlsOptions) -> ResolvedTlsConfig {
    resolve(tls, "example.com", &ResolveContext::tcp(false)).unwrap()
}

fn old(tls: &TlsOptions, shape: &Shape) -> Vec<u8> {
    let shared = shape.reuse_hybrid_classical.then(|| {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).unwrap();
        bytes
    });
    let shares = shape
        .share_groups()
        .into_iter()
        .map(|id| tls13::gen_key_share_with_x25519(id, shared).unwrap())
        .collect::<Vec<_>>();
    tls13::build_client_hello(tls, "example.com", shape, &shares, &[7; 32]).0
}

fn new(tls: &TlsOptions, shape: &Shape) -> Vec<u8> {
    let c = config(tls, "example.com", &resolved(tls), shape).unwrap();
    assert!(c.hello_hooks.as_ref().unwrap().binding.is_none());
    let mut client =
        rustls::ClientConnection::new(c.into(), ServerName::try_from("example.com").unwrap())
            .unwrap();
    let mut bytes = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut bytes).unwrap();
    }
    assert_eq!(&bytes[..3], &[22, 3, 1]);
    assert_eq!(
        u16::from_be_bytes([bytes[3], bytes[4]]) as usize + 5,
        bytes.len()
    );
    bytes.split_off(5)
}

fn relation(p: &ParsedHello) -> Option<bool> {
    let data = p.ext(51).unwrap();
    let mut x = None;
    let mut hybrid = None;
    let mut i = 2;
    while i < data.len() {
        let id = u16::from_be_bytes([data[i], data[i + 1]]);
        let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        i += 4;
        let key = &data[i..i + len];
        match id {
            29 => x = Some(key),
            4588 => hybrid = Some(&key[1184..]),
            g if is_grease(g) => {
                assert_eq!(key, [0]);
                assert_eq!(p.ext(10).unwrap()[2..4], g.to_be_bytes());
            }
            _ => {}
        }
        i += len;
    }
    assert_eq!(i, data.len());
    x.zip(hybrid).map(|(x, h)| x == h)
}

fn pin_signature_grease(shape: &mut Shape) {
    for scheme in &mut shape.sigalgs {
        if *scheme == G {
            *scheme = 0x2a2a;
        }
    }
}

fn compare(a: &[u8], b: &[u8], shape: &Shape) {
    assert_eq!(a.len(), b.len());
    let (a, b) = (parse_hello(a), parse_hello(b));
    assert_eq!(a.compression, b.compression);
    assert_eq!(a.session_id.len(), b.session_id.len());
    let ciphers = |h: &ParsedHello| h.ciphers.iter().copied().map(normalize).collect::<Vec<_>>();
    assert_eq!(ciphers(&a), ciphers(&b));
    // Distinguish actual SNI (0) from a GREASE slot. Never sort the order.
    let types = |h: &ParsedHello| {
        h.extensions
            .iter()
            .map(|(t, _)| normalize(*t))
            .collect::<Vec<_>>()
    };
    assert_eq!(types(&a), types(&b));
    assert_eq!(relation(&a), relation(&b));
    assert_eq!(
        relation(&b),
        shape
            .key_shares
            .contains(&4588)
            .then_some(shape.reuse_hybrid_classical)
    );
    for ((id, x), (_, y)) in a.extensions.iter().zip(&b.extensions) {
        assert_eq!(x.len(), y.len(), "extension {id}");
        match *id {
            10 => assert_eq!(u16_list(x), u16_list(y)),
            43 => assert_eq!(version_list(x), version_list(y)),
            51 => assert_eq!(key_share_entries(x), key_share_entries(y)),
            65037 => {
                // config_id, encapsulation and encrypted random bytes vary.
                assert_eq!(&x[..5], &y[..5]);
                assert_eq!(&x[6..8], &y[6..8]);
                assert_eq!(&x[40..42], &y[40..42]);
            }
            _ => assert!(x == y, "body mismatch for extension {id}"),
        }
    }
}

#[test]
fn every_enabled_profile_matches_the_old_wire_fields() {
    let tls = options("firefox");
    assert_eq!(PARROTS.len(), 41);
    let added = ["chrome_70", "chrome_155", "360_11_0"];
    assert!(added.iter().all(|name| selected(name).is_some()));
    assert_eq!(
        ENABLED.iter().filter(|name| !added.contains(name)).count(),
        27
    );
    assert_eq!(ENABLED.len(), 30);
    assert_eq!(
        PARROTS
            .iter()
            .filter(|p| selected(p.name).is_some())
            .count(),
        ENABLED.len()
    );
    for name in ENABLED {
        let p = selected(name).unwrap();
        let mut shape = tls13::parrot_shape(p);
        let fresh = new(&tls, &shape);
        let parsed = parse_hello(&fresh);
        assert_hello_matches_parrot(p, &fresh, &parsed);
        let second = new(&tls, &shape);
        assert!(fresh[6..38] != second[6..38]);
        let next = parse_hello(&second);
        assert!(parsed.session_id != next.session_id);
        assert!(parsed.ext(51) != next.ext(51));
        // Give the two encoders the same legal permutation and ECH choice.
        // Test every declared suite/length pair, in addition to the live samples.
        let mut cases = vec![None];
        if let Some(ech) = &shape.grease_ech {
            cases = ech
                .suites
                .iter()
                .flat_map(|s| ech.payload_lens.iter().map(move |l| Some((*s, *l))))
                .collect();
        }
        let count = cases.len();
        // Fix only the random signature slot for byte-exact comparisons.
        // The fresh connection above checks the live GREASE slot separately.
        pin_signature_grease(&mut shape);
        for choice in cases {
            shape.extensions = tls13::parrot_shape(p).extension_order();
            shape.shuffle_extensions = false;
            if let Some((suite, len)) = choice {
                let ech = shape.grease_ech.as_mut().unwrap();
                ech.suites = vec![suite];
                ech.payload_lens = vec![len];
            }
            let a = old(&tls, &shape);
            let b = new(&tls, &shape);
            assert_hello_matches_parrot(p, &a, &parse_hello(&a));
            assert_hello_matches_parrot(p, &b, &parse_hello(&b));
            compare(&a, &b, &shape);
        }
        eprintln!(
            "D2ID|{name}|{count}|{:?}|{:?}|{:?}|{:?}|{}",
            parsed
                .extensions
                .iter()
                .map(|(id, _)| normalize(*id))
                .collect::<Vec<_>>(),
            key_share_entries(parsed.ext(51).unwrap()),
            relation(&parsed),
            parsed.ext(21).map(<[u8]>::len),
            fresh.len()
        );
    }
}

#[test]
fn edge_padding_and_optional_slots_match_at_the_boundary() {
    let shape = tls13::parrot_shape(selected("edge_85").unwrap());
    let mut tls = options("edge");
    let mut sizes = Vec::new();
    for n in 190..=255 {
        tls.alpn = vec!["a".repeat(n)];
        let a = old(&tls, &shape);
        let b = new(&tls, &shape);
        compare(&a, &b, &shape);
        let parsed = parse_hello(&b);
        let unpadded = b.len() - parsed.ext(21).map_or(0, |x| x.len() + 4);
        assert_eq!(
            parsed.ext(21).map(<[u8]>::len),
            tls13::hello_padding(unpadded)
        );
        sizes.push(unpadded);
    }
    assert!((506..=513).all(|n| sizes.contains(&n)));
    tls.disable_sni = true;
    tls.alpn = vec!["http/1.1".into()];
    let shape = tls13::parrot_shape(selected("qq_11_1").unwrap());
    let b = new(&tls, &shape);
    compare(&old(&tls, &shape), &b, &shape);
    let parsed = parse_hello(&b);
    assert!(parsed.ext(0).is_none() && parsed.ext(17513).is_none());
}

#[test]
fn rollout_is_by_resolved_profile_and_excludes_special_transports() {
    for fp in [
        "chrome",
        "chrome_psk",
        "chrome_pq",
        "chrome_pq_psk",
        "chrome_psk_shuffle",
        "chrome_padding_psk_shuffle",
        "",
        "ios",
        "edge",
        "firefox",
        "safari",
        "qq",
        "random",
        "360",
        "android",
    ] {
        let tls = options(fp);
        let r = resolved(&tls);
        assert_eq!(r.backend, TlsBackend::CustomTls13);
        assert_eq!(
            r.fork_profile().is_some(),
            !matches!(fp, "firefox" | "safari")
        );
        if let Some(p) = r.fork_profile() {
            assert_eq!(Some(p.name), r.parrot);
        }
        assert!(resolve(&tls, "example.com", &ResolveContext::tcp(true))
            .unwrap()
            .fork_profile()
            .is_none());
        assert!(resolve(&tls, "example.com", &ResolveContext::rustls_config(None)).is_err());
    }
    for fp in ["safari", "firefox"] {
        let mut tls = options(fp);
        tls.alpn = vec!["http/1.1".into()];
        assert!(resolved(&tls).fork_profile().is_none());
        tls.min_version = "1.3".into();
        assert!(resolved(&tls).fork_profile().is_some());
    }
    for fp in ["360_7_5", "android_11_ok_http", "360_11_0", "chrome_133"] {
        assert!(resolve(&options(fp), "example.com", &ResolveContext::tcp(false)).is_err());
    }
    assert!(resolved(&options("randomized")).fork_profile().is_none());
    let mut only13 = options("firefox");
    only13.min_version = "1.3".into();
    let mut r = resolved(&only13);
    assert!(r.fork_profile().is_some());
    for i in 0..5 {
        let mut gated = r.clone();
        match i {
            0 => gated.ech = true,
            1 => gated.reality = true,
            2 => gated.kernel_tx = true,
            3 => gated.kernel_rx = true,
            _ => gated.vision_splice = true,
        }
        assert!(gated.fork_profile().is_none());
    }
    r.offered_versions = vec![TlsVersion::V12];
    assert!(r.fork_profile().is_none());
}

#[tokio::test]
async fn remap_warning_is_scoped_to_the_actual_dial() {
    let logger = std::sync::Arc::new(common::Logger::capture(common::LogLevel::Warn));
    let scope = runtime::EngineScope::with_logger(Some(logger.clone()));
    runtime::with_engine_scope(
        scope,
        Box::pin(async {
            for name in [
                "360",
                "android",
                "chrome",
                "chrome_psk",
                "random",
                "randomized",
            ] {
                let _ = resolved(&options(name));
            }
            assert!(logger.entries().is_empty());
            for (name, enabled) in [
                ("360", true),
                ("android", true),
                ("chrome", true),
                ("chrome_psk", true),
                ("random", true),
                ("randomized", true),
                ("360", false),
                ("android", false),
            ] {
                let mut tls = options(name);
                tls.utls.as_mut().unwrap().enabled = enabled;
                let (client, mut peer) = tokio::io::duplex(65536);
                let dial = crate::client::tls_wrap_alpn(Box::pin(client), &tls, "example.test");
                tokio::select! {
                    r = dial => panic!("dial ended before first record: {:?}", r.err()),
                    byte = peer.read_u8() => assert_eq!(byte.unwrap(), 22),
                }
            }
            let mut rejected = options("360");
            rejected.max_version = "1.2".into();
            let (client, _peer) = tokio::io::duplex(1024);
            assert!(
                crate::client::tls_wrap_alpn(Box::pin(client), &rejected, "example.test")
                    .await
                    .is_err()
            );
        }),
    )
    .await;
    let entries = logger.entries();
    assert_eq!(entries.len(), 2);
    for (entry, name, old, actual) in [
        (&entries[0], "360", "360_7_5", "360_11_0"),
        (&entries[1], "android", "android_11_ok_http", "chrome_133"),
    ] {
        assert_eq!(entry.level, common::LogLevel::Warn);
        assert_eq!(entry.tag, "tls");
        assert_eq!(
            entry.message,
            format!("uTLS fingerprint {name} ({old}) is TLS 1.2-only, using {actual}")
        );
    }
}

#[tokio::test]
async fn dispatcher_emits_the_planned_offer() {
    for fp in [
        "firefox", "safari", "ios", "chrome", "qq", "edge", "360", "android",
    ] {
        let mut tls = options(fp);
        tls.min_version = "1.3".into();
        let p = resolved(&tls).fork_profile().expect("fixed profile");
        let (client, mut server) = tokio::io::duplex(65536);
        let read = async {
            let mut head = [0; 5];
            server.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..3], &[22, 3, 1]);
            let mut data = vec![0; u16::from_be_bytes([head[3], head[4]]) as usize];
            server.read_exact(&mut data).await.unwrap();
            data
        };
        let data = tokio::select! {
            r=crate::client::tls_wrap_alpn(Box::pin(client),&tls,"example.com")=>panic!("early result: {:?}", r.err()),
            bytes=read=>bytes,
        };
        let parsed = parse_hello(&data);
        let shape = tls13::parrot_shape(p);
        assert_eq!(
            key_share_entries(parsed.ext(51).unwrap())
                .iter()
                .map(|x| x.0)
                .collect::<Vec<_>>(),
            shape.key_shares
        );
        assert_eq!(
            relation(&parsed),
            shape
                .key_shares
                .contains(&4588)
                .then_some(shape.reuse_hybrid_classical)
        );
        assert_eq!(
            version_list(parsed.ext(43).unwrap())
                .into_iter()
                .filter(|x| *x != G)
                .collect::<Vec<_>>(),
            [0x0304]
        );
    }
}

#[tokio::test]
async fn every_profile_completes_verified_tls13_and_p384_retry() {
    use tokio::io::AsyncWriteExt;
    let cert = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    let mut tls = options("firefox");
    tls.insecure = false;
    tls.certificate = vec![cert.cert.pem()];
    let r = resolved(&tls);
    for curve in ["X25519", "P384"] {
        let peer = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            curve_preferences: vec![curve.to_owned()],
            min_version: "1.3".into(),
            ..Default::default()
        };
        let server = crate::tls::tls_server_config(&peer, &["h2"]).unwrap();
        for name in ENABLED {
            let p = selected(name).unwrap();
            let shape = tls13::parrot_shape(p);
            assert!(shape.groups.contains(&24));
            assert!(!shape.key_shares.contains(&24));
            assert!(shape.key_shares.contains(&29));
            let (client, socket) = tokio::io::duplex(65536);
            let accept = async {
                let mut s = tokio_rustls::TlsAcceptor::from(server.clone())
                    .accept(socket)
                    .await
                    .unwrap();
                let state = s.get_ref().1;
                assert_eq!(
                    state.handshake_kind(),
                    Some(if curve == "P384" {
                        rustls::HandshakeKind::FullWithHelloRetryRequest
                    } else {
                        rustls::HandshakeKind::Full
                    })
                );
                assert_eq!(state.alpn_protocol(), Some(&b"h2"[..]));
                s.write_all(b"ok").await.unwrap();
                s.flush().await.unwrap();
            };
            let dial = async {
                let (mut io, result) = connect(Box::pin(client), &tls, "example.com", &r, &shape)
                    .await
                    .unwrap();
                r.validate_handshake_result(&result).unwrap();
                assert_eq!(result.version, TlsVersion::V13);
                assert_eq!(
                    result.verification,
                    crate::tls_dispatch::VerificationOutcome::Verified
                );
                assert_eq!(result.alpn.as_deref(), Some("h2"));
                assert!(result.cipher.is_some());
                let mut data = [0; 2];
                io.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"ok");
            };
            tokio::join!(dial, accept);
        }
    }
}

#[tokio::test]
async fn fork_keeps_verification_even_without_sni_and_rejects_wrong_pins() {
    let cert = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    let server = crate::tls::tls_server_config(
        &common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ..Default::default()
        },
        &["h2"],
    )
    .unwrap();
    for mode in ["valid", "wrong-name", "wrong-pin"] {
        let mut tls = options("firefox");
        tls.min_version = "1.3".into();
        tls.disable_sni = true;
        tls.insecure = mode == "wrong-pin";
        if tls.insecure {
            tls.certificate_sha256 = vec![common::base64_encode(&[0; 32])];
        } else {
            tls.certificate = vec![cert.cert.pem()];
        }
        let name = if mode == "wrong-name" {
            "other.test"
        } else {
            "example.com"
        };
        let r = resolve(&tls, name, &ResolveContext::tcp(false)).unwrap();
        assert!(r.sni.is_none() && r.fork_profile().is_some());
        let (client, socket) = tokio::io::duplex(65536);
        let (result, _) = tokio::join!(
            crate::client::tls_wrap_alpn(Box::pin(client), &tls, name),
            tokio_rustls::TlsAcceptor::from(server.clone()).accept(socket)
        );
        assert_eq!(result.is_ok(), mode == "valid", "{mode}");
    }
}

#[test]
fn profile_decoders_check_exact_length_and_the_advertised_set() {
    use std::io::Write;
    let plain = b"synthetic data";
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(plain).unwrap();
    let mut br = Vec::new();
    {
        let mut b = brotli::CompressorWriter::new(&mut br, 4096, 4, 20);
        b.write_all(plain).unwrap();
    }
    let zs = zstd::stream::encode_all(&plain[..], 1).unwrap();
    for (id, body) in [(1, z.finish().unwrap()), (2, br), (3, zs)] {
        let d = decoder(id).unwrap();
        assert_eq!(u16::from(d.algorithm()), id);
        let mut data = vec![0; plain.len()];
        d.decompress(&body, &mut data).unwrap();
        assert_eq!(data, plain);
        for size in [plain.len() - 1, plain.len() + 1] {
            assert!(d.decompress(&body, &mut vec![0; size]).is_err());
        }
        assert!(d.decompress(&[], &mut data).is_err());
    }
    assert!(decoder(4).is_err());
}

#[test]
fn catalogue_and_default_backend_inventory() {
    for row in crate::utls_matrix::matrix() {
        eprintln!(
            "D2ROW|{}|{:?}|{}",
            row.parrot.name,
            row.conclusion,
            selected(row.parrot.name).is_some()
        );
    }
}

mod reality;

#[test]
fn generated_shapes_cover_optional_slots_and_each_nonempty_suite_subset() {
    let mut tls = options("randomized");
    let r = resolved(&tls);
    assert!(r.fork_profile().is_none());
    let template = r.fork_shape().unwrap();
    assert_eq!(template.ciphers, tls13::randomized_shape().ciphers);
    assert!(r
        .client_hello_features()
        .iter()
        .any(|f| f == "engine=rustls-netlab-hooks-generated"));
    assert!(resolve(&tls, "example.com", &ResolveContext::tcp(true))
        .unwrap()
        .fork_shape()
        .is_none());
    compare(&old(&tls, &template), &new(&tls, &template), &template);
    for mask in 1..=7 {
        for present in [true, false] {
            let mut shape = template.clone();
            shape
                .ciphers
                .retain(|c| !matches!(*c, 0x1301..=0x1303) || mask & (1 << (*c - 0x1301)) != 0);
            for i in 0..3 {
                let id = 0x1301 + i;
                if mask & (1 << i) != 0 && !shape.ciphers.contains(&id) {
                    shape.ciphers.insert(0, id);
                }
            }
            for code in [5, 18, 23, 65281, 17513] {
                shape
                    .extensions
                    .retain(|e| !matches!(e, ExtSpec::Type(id) if *id == code));
                if present {
                    shape.extensions.push(ExtSpec::Type(code));
                }
            }
            shape.default_alpn = if present { vec!["h2".into()] } else { vec![] };
            shape.alps = present.then(|| (17513, vec!["h2".into()]));
            tls.alpn = vec!["h2".into()];
            let (provider, _) = plan(&tls, r.sni.clone(), &shape).unwrap();
            assert_eq!(
                provider.cipher_suites.len(),
                (mask as u32).count_ones() as usize
            );
            compare(&old(&tls, &shape), &new(&tls, &shape), &shape);
        }
    }
    let mut invalid = template;
    invalid.ciphers = vec![0xc02b];
    assert!(plan(&tls, r.sni, &invalid).is_err());
}

#[tokio::test]
async fn unsupported_catalogue_ids_never_write_a_client_hello() {
    let mut rejected = 0;
    for profile in PARROTS {
        let Some(reason) = profile.unsupported_reason() else {
            continue;
        };
        assert!(selected(profile.name).is_none());
        for vision in [false, true] {
            let tls = options(profile.name);
            let err = resolve(&tls, "example.com", &ResolveContext::tcp(vision)).unwrap_err();
            assert!(err.to_string().contains(reason), "{}: {err}", profile.name);
        }
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let result =
            crate::tls::tls_wrap(Box::pin(client), &options(profile.name), "example.com").await;
        assert!(result.is_err());
        let mut first = [0; 1];
        assert_eq!(peer.read(&mut first).await.unwrap(), 0);
        rejected += 1;
    }
    assert_eq!(rejected, 11);
}
