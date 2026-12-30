//! Per-parrot ClientHello structure tests (uTLS batch 2).
//!
//! For every expressible catalogue parrot the actual
//! ClientHello bytes are constructed (hand-written backend)
//! or captured (BoringSSL backend, feature `boring-utls`)
//! and parsed; cipher order, extension set/order, groups,
//! signature algorithms, ALPN, supported versions, key-share
//! groups and GREASE positions are asserted against the
//! catalogue (`common::utls_catalog`), modulo the registered
//! deviations in `utls_matrix` (versions below TLS 1.2
//! dropped, pre_shared_key omitted without a ticket, padding
//! only in the 256..512 window; on BoringSSL also Chromium
//! extension order). ALPS and trust_anchors are asserted
//! on the captured BoringSSL hello too (batch 3 FFI seam).
//! None-conclusion parrots assert the explicit-error
//! contract instead. REALITY profiles and Vision-only legacy shapes are
//! pinned by regression tests here.
//!
//! Structure consistency is not real-browser equivalence
//! and not real-server acceptance: real-device behaviour
//! remains UNVERIFIED (docs/tls-parity.md).

use common::utls_catalog::{Extension as CatalogExtension, Parrot, GREASE_PLACEHOLDER};
use common::TlsOptions;

use crate::tls13::{build_client_hello, gen_key_share, parrot_shape, select_shape, shape_for};

pub(crate) struct ParsedHello {
    pub(crate) session_id: Vec<u8>,
    pub(crate) ciphers: Vec<u16>,
    pub(crate) compression: Vec<u8>,
    /// (type, body) in wire order; GREASE types kept raw.
    pub(crate) extensions: Vec<(u16, Vec<u8>)>,
}

pub(crate) fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a
}

pub(crate) fn normalize(value: u16) -> u16 {
    if is_grease(value) {
        GREASE_PLACEHOLDER
    } else {
        value
    }
}

pub(crate) fn parse_hello(hello: &[u8]) -> ParsedHello {
    assert_eq!(hello[0], 1, "ClientHello handshake type");
    let body_len = u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize;
    assert_eq!(body_len + 4, hello.len(), "handshake length");
    let mut pos = 4;
    assert_eq!(&hello[pos..pos + 2], &[0x03, 0x03], "legacy version");
    pos += 2;
    pos += 32; // client random
    let session_id_len = hello[pos] as usize;
    pos += 1;
    let session_id = hello[pos..pos + session_id_len].to_vec();
    pos += session_id_len;
    let cipher_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2;
    let ciphers = hello[pos..pos + cipher_len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect();
    pos += cipher_len;
    let compression_len = hello[pos] as usize;
    pos += 1;
    let compression = hello[pos..pos + compression_len].to_vec();
    pos += compression_len;
    let extensions_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2;
    let end = pos + extensions_len;
    assert_eq!(end, hello.len(), "extensions length");
    let mut extensions = Vec::new();
    while pos < end {
        let type_id = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
        let len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
        pos += 4;
        extensions.push((type_id, hello[pos..pos + len].to_vec()));
        pos += len;
    }
    ParsedHello {
        session_id,
        ciphers,
        compression,
        extensions,
    }
}

impl ParsedHello {
    pub(crate) fn ext(&self, type_id: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(ty, _)| *ty == type_id)
            .map(|(_, body)| body.as_slice())
    }
    /// Extension types with GREASE normalized to 0.
    pub(crate) fn ext_types(&self) -> Vec<u16> {
        self.extensions
            .iter()
            .map(|(ty, _)| if is_grease(*ty) { 0 } else { *ty })
            .collect()
    }
    pub(crate) fn grease_ext_bodies(&self) -> Vec<&[u8]> {
        self.extensions
            .iter()
            .filter(|(ty, _)| is_grease(*ty))
            .map(|(_, body)| body.as_slice())
            .collect()
    }
}

/// vec16 of u16 payload (supported_groups, sigalgs, ...),
/// GREASE-normalized.
pub(crate) fn u16_list(body: &[u8]) -> Vec<u16> {
    let len = u16::from_be_bytes([body[0], body[1]]) as usize;
    assert_eq!(len + 2, body.len(), "u16 list length");
    body[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| normalize(u16::from_be_bytes([pair[0], pair[1]])))
        .collect()
}

/// ALPN/ALPS protocol list payload.
pub(crate) fn protocol_list(body: &[u8]) -> Vec<String> {
    let len = u16::from_be_bytes([body[0], body[1]]) as usize;
    assert_eq!(len + 2, body.len(), "protocol list length");
    let mut pos = 2;
    let mut protocols = Vec::new();
    while pos < body.len() {
        let proto_len = body[pos] as usize;
        pos += 1;
        protocols.push(String::from_utf8(body[pos..pos + proto_len].to_vec()).unwrap());
        pos += proto_len;
    }
    protocols
}

/// supported_versions payload (vec8 of u16), normalized.
pub(crate) fn version_list(body: &[u8]) -> Vec<u16> {
    assert_eq!(body[0] as usize + 1, body.len(), "versions length");
    body[1..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| normalize(u16::from_be_bytes([pair[0], pair[1]])))
        .collect()
}

/// key_share entries: (group normalized, public length).
pub(crate) fn key_share_entries(body: &[u8]) -> Vec<(u16, usize)> {
    let len = u16::from_be_bytes([body[0], body[1]]) as usize;
    assert_eq!(len + 2, body.len(), "key_share length");
    let mut pos = 2;
    let mut entries = Vec::new();
    while pos < body.len() {
        let group = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let share_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        entries.push((normalize(group), share_len));
        pos += 4 + share_len;
    }
    entries
}

fn catalogue_ext(
    parrot: &Parrot,
    pred: impl Fn(&CatalogExtension) -> bool,
) -> Option<&CatalogExtension> {
    parrot.extensions.iter().find(|ext| pred(ext))
}

/// Shared element assertions for one parsed hello against
/// its parrot. `boring` relaxes exactly the registered
/// BoringSSL deviations (extension order, GREASE sigalg
/// insertion).
pub(crate) fn assert_hello_matches_parrot(
    parrot: &Parrot,
    hello_bytes: &[u8],
    parsed: &ParsedHello,
    boring: bool,
) {
    let name = parrot.name;
    // Ciphers: exact order, GREASE normalized.
    let ciphers: Vec<u16> = parsed.ciphers.iter().map(|c| normalize(*c)).collect();
    assert_eq!(ciphers, parrot.cipher_suites, "{name}: cipher order");
    assert_eq!(parsed.compression, [0], "{name}: compression");
    assert_eq!(parsed.session_id.len(), 32, "{name}: session id length");

    // Extension set/order. Expected slots from the
    // catalogue (GREASE = 0), minus pre_shared_key (omitted
    // without a ticket) and padding (window-dependent,
    // checked separately). ALPS/trust_anchors are expected
    // on both backends (boring via the batch 3 FFI seam).
    let mut expected: Vec<u16> = Vec::new();
    for extension in parrot.extensions {
        match extension {
            CatalogExtension::Grease => expected.push(0),
            CatalogExtension::PreSharedKey | CatalogExtension::Padding => {}
            other => expected.push(other.type_id().expect("non-GREASE type")),
        }
    }
    let actual: Vec<u16> = parsed
        .ext_types()
        .into_iter()
        .filter(|ty| *ty != 21)
        .collect();
    if parrot.shuffle_extensions || boring {
        // Shuffle parrots permute; BoringSSL emits its own
        // Chromium order (registered deviation). Set must
        // match exactly either way.
        let mut expected_sorted = expected.clone();
        let mut actual_sorted = actual.clone();
        expected_sorted.sort_unstable();
        actual_sorted.sort_unstable();
        assert_eq!(
            actual_sorted, expected_sorted,
            "{name}: extension set (actual order {actual:?})"
        );
    } else {
        assert_eq!(actual, expected, "{name}: extension order");
    }
    // Padding: present only in the 256..512 window, and
    // then the hello is exactly 512 bytes.
    if parsed.ext(21).is_some() {
        assert_eq!(hello_bytes.len(), 512, "{name}: padded hello length");
    }
    // GREASE extensions: count and bodies (first empty,
    // second one zero byte).
    let catalogue_grease = parrot
        .extensions
        .iter()
        .filter(|ext| matches!(ext, CatalogExtension::Grease))
        .count();
    let grease_bodies = parsed.grease_ext_bodies();
    assert_eq!(
        grease_bodies.len(),
        catalogue_grease,
        "{name}: GREASE ext count"
    );
    if catalogue_grease >= 1 {
        assert!(grease_bodies[0].is_empty(), "{name}: first GREASE ext body");
    }
    if catalogue_grease >= 2 {
        assert_eq!(grease_bodies[1], [0], "{name}: second GREASE ext body");
    }
    if !parrot.shuffle_extensions && catalogue_grease >= 1 {
        // Fixed-order parrots pin GREASE at its catalogue
        // slots (first slot for every catalogued parrot).
        assert_eq!(actual.first(), Some(&0), "{name}: GREASE ext first");
    }

    // Element payloads.
    if let Some(CatalogExtension::SupportedGroups(groups)) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::SupportedGroups(_))
    }) {
        assert_eq!(
            u16_list(parsed.ext(10).expect("supported_groups")),
            *groups,
            "{name}: supported_groups"
        );
    }
    if let Some(CatalogExtension::SignatureAlgorithms(sigalgs)) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::SignatureAlgorithms(_))
    }) {
        let actual = u16_list(parsed.ext(13).expect("signature_algorithms"));
        if boring {
            // BoringSSL may insert its own GREASE sigalg;
            // the real algorithms must match in order.
            let actual: Vec<u16> = actual
                .into_iter()
                .filter(|sigalg| *sigalg != GREASE_PLACEHOLDER)
                .collect();
            let expected: Vec<u16> = sigalgs
                .iter()
                .copied()
                .filter(|sigalg| *sigalg != GREASE_PLACEHOLDER)
                .collect();
            assert_eq!(actual, expected, "{name}: signature_algorithms");
        } else {
            assert_eq!(actual, *sigalgs, "{name}: signature_algorithms");
        }
    }
    if let Some(CatalogExtension::Alpn(protocols)) =
        catalogue_ext(parrot, |ext| matches!(ext, CatalogExtension::Alpn(_)))
    {
        assert_eq!(
            protocol_list(parsed.ext(16).expect("alpn")),
            *protocols,
            "{name}: alpn"
        );
    }
    if let Some(CatalogExtension::SupportedVersions(versions)) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::SupportedVersions(_))
    }) {
        // Versions below TLS 1.2 are dropped (registered
        // deviation: TLS 1.0/1.1 removed).
        let expected: Vec<u16> = versions
            .iter()
            .copied()
            .filter(|version| *version == GREASE_PLACEHOLDER || *version >= 0x0303)
            .collect();
        assert_eq!(
            version_list(parsed.ext(43).expect("supported_versions")),
            expected,
            "{name}: supported_versions"
        );
    }
    if let Some(CatalogExtension::KeyShare { groups, .. }) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::KeyShare { .. })
    }) {
        let entries = key_share_entries(parsed.ext(51).expect("key_share"));
        let actual_groups: Vec<u16> = entries.iter().map(|(group, _)| *group).collect();
        assert_eq!(actual_groups, *groups, "{name}: key_share groups");
        for (group, share_len) in &entries {
            let expected_len = match group {
                29 => 32,
                23 => 65,
                24 => 97,
                25 => 133,
                4588 => 1216,
                _ if *group == GREASE_PLACEHOLDER => 1,
                other => panic!("{name}: unexpected key share group {other}"),
            };
            assert_eq!(
                *share_len, expected_len,
                "{name}: share length group {group}"
            );
        }
    }
    if let Some(CatalogExtension::EcPointFormats(formats)) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::EcPointFormats(_))
    }) {
        let mut expected = vec![formats.len() as u8];
        expected.extend_from_slice(formats);
        assert_eq!(
            parsed.ext(11).expect("ec_point_formats"),
            expected.as_slice(),
            "{name}: ec_point_formats"
        );
    }
    if let Some(CatalogExtension::CompressCertificate(algorithms)) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::CompressCertificate(_))
    }) {
        let body = parsed.ext(27).expect("compress_certificate");
        assert_eq!(
            body[0] as usize,
            algorithms.len() * 2,
            "{name}: compress len"
        );
        let actual: Vec<u16> = body[1..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        assert_eq!(actual, *algorithms, "{name}: compress_certificate");
    }
    if let Some(CatalogExtension::ApplicationSettings {
        new_codepoint,
        protocols,
    }) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::ApplicationSettings { .. })
    }) {
        let codepoint = if *new_codepoint { 17613 } else { 17513 };
        assert_eq!(
            protocol_list(parsed.ext(codepoint).expect("ALPS")),
            *protocols,
            "{name}: ALPS protocols"
        );
    }
    if let Some(CatalogExtension::PskKeyExchangeModes(modes)) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::PskKeyExchangeModes(_))
    }) {
        let mut expected = vec![modes.len() as u8];
        expected.extend_from_slice(modes);
        assert_eq!(
            parsed.ext(45).expect("psk_key_exchange_modes"),
            expected.as_slice(),
            "{name}: psk modes"
        );
    }
    if let Some(CatalogExtension::DelegatedCredentials(sigalgs)) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::DelegatedCredentials(_))
    }) {
        assert_eq!(
            u16_list(parsed.ext(34).expect("delegated_credentials")),
            *sigalgs,
            "{name}: delegated_credentials"
        );
    }
    if let Some(CatalogExtension::RecordSizeLimit(limit)) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::RecordSizeLimit(_))
    }) {
        assert_eq!(
            parsed.ext(28).expect("record_size_limit"),
            limit.to_be_bytes().as_slice(),
            "{name}: record_size_limit"
        );
    }
    if let Some(CatalogExtension::TrustAnchors(ids)) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::TrustAnchors(_))
    }) {
        let body = parsed.ext(0xca34).expect("trust_anchors");
        let mut pos = 2;
        let mut actual: Vec<&[u8]> = Vec::new();
        while pos < body.len() {
            let len = body[pos] as usize;
            pos += 1;
            actual.push(&body[pos..pos + len]);
            pos += len;
        }
        assert_eq!(actual, *ids, "{name}: trust_anchors");
    }
    if let Some(CatalogExtension::GreaseEch {
        suites,
        payload_lens,
    }) = catalogue_ext(parrot, |ext| {
        matches!(ext, CatalogExtension::GreaseEch { .. })
    }) {
        let body = parsed.ext(65037).expect("GREASE ECH");
        assert_eq!(body[0], 0, "{name}: GREASE ECH outer type");
        let kdf = u16::from_be_bytes([body[1], body[2]]);
        let aead = u16::from_be_bytes([body[3], body[4]]);
        if boring {
            // BoringSSL's fixed GREASE ECH shape.
            assert_eq!((kdf, aead), (0x0001, 0x0001), "{name}: GREASE ECH suite");
        } else {
            assert!(
                suites.contains(&(kdf, aead)),
                "{name}: GREASE ECH suite ({kdf:#x},{aead:#x}) not in catalogue {suites:?}"
            );
        }
        let enc_len = u16::from_be_bytes([body[6], body[7]]) as usize;
        let payload_at = 8 + enc_len;
        let payload_len = u16::from_be_bytes([body[payload_at], body[payload_at + 1]]) as usize;
        assert_eq!(
            body.len(),
            payload_at + 2 + payload_len,
            "{name}: GREASE ECH length"
        );
        // Catalogue lengths are pre-encryption; wire is +16.
        let wire_lens: Vec<usize> = payload_lens.iter().map(|len| *len as usize + 16).collect();
        assert!(
            wire_lens.contains(&payload_len),
            "{name}: GREASE ECH payload len {payload_len} not in {wire_lens:?}"
        );
    }
    // Fake/empty extensions.
    for extension in parrot.extensions {
        match extension {
            CatalogExtension::ChannelId { old_id } => {
                let type_id = if *old_id { 30031 } else { 30032 };
                assert_eq!(
                    parsed.ext(type_id),
                    Some(&[][..]),
                    "{name}: channel_id empty"
                );
            }
            CatalogExtension::NextProtoNeg => {
                assert_eq!(parsed.ext(13172), Some(&[][..]), "{name}: NPN empty");
            }
            CatalogExtension::RenegotiationInfo { .. } => {
                assert_eq!(
                    parsed.ext(65281),
                    Some(&[0][..]),
                    "{name}: renegotiation_info"
                );
            }
            CatalogExtension::StatusRequest => {
                assert_eq!(
                    parsed.ext(5),
                    Some(&[1, 0, 0, 0, 0][..]),
                    "{name}: status_request"
                );
            }
            CatalogExtension::SignedCertificateTimestamp => {
                assert_eq!(parsed.ext(18), Some(&[][..]), "{name}: SCT empty");
            }
            CatalogExtension::ExtendedMasterSecret => {
                assert_eq!(parsed.ext(23), Some(&[][..]), "{name}: EMS empty");
            }
            CatalogExtension::SessionTicket => {
                assert_eq!(
                    parsed.ext(35),
                    Some(&[][..]),
                    "{name}: session_ticket empty"
                );
            }
            _ => {}
        }
    }
    // SNI present for the test server name.
    let sni = parsed.ext(0).expect("server_name");
    assert!(
        sni.windows(b"example.com".len())
            .any(|w| w == b"example.com"),
        "{name}: SNI carries example.com"
    );
    // GREASE group in supported_groups equals the GREASE
    // key-share group (RFC 8446 4.2.8 consistency).
    if let (Some(groups_body), Some(share_body)) = (parsed.ext(10), parsed.ext(51)) {
        let groups_raw: Vec<u16> = groups_body[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        if let Some(grease_group) = groups_raw.iter().find(|group| is_grease(**group)) {
            let share_groups_raw: Vec<u16> = {
                let mut pos = 2;
                let mut groups = Vec::new();
                while pos < share_body.len() {
                    groups.push(u16::from_be_bytes([share_body[pos], share_body[pos + 1]]));
                    let len =
                        u16::from_be_bytes([share_body[pos + 2], share_body[pos + 3]]) as usize;
                    pos += 4 + len;
                }
                groups
            };
            assert!(
                share_groups_raw.contains(grease_group),
                "{name}: GREASE group {grease_group:#x} in supported_groups but not key_share"
            );
        }
    }
}

fn handwritten_hello(parrot: &Parrot) -> Vec<u8> {
    let shape = parrot_shape(parrot);
    let shares: Vec<_> = shape
        .share_groups()
        .iter()
        .map(|group| gen_key_share(*group).expect("share group"))
        .collect();
    let (hello, _) = build_client_hello(
        &TlsOptions::default(),
        "example.com",
        &shape,
        &shares,
        &[7u8; 32],
    );
    hello
}

#[test]
fn handwritten_hello_structure_per_parrot() {
    // Every expressible parrot (boring-conclusion ones are
    // also hand-written-expressible, which is the fallback
    // when BoringSSL is off/ineligible): exact catalogue
    // structure modulo registered deviations.
    let mut count = 0;
    for row in crate::utls_matrix::matrix() {
        if row.conclusion == crate::utls_matrix::Conclusion::NoneFullyExpressible {
            continue;
        }
        let hello = handwritten_hello(row.parrot);
        let parsed = parse_hello(&hello);
        assert_hello_matches_parrot(row.parrot, &hello, &parsed, false);
        count += 1;
    }
    assert_eq!(count, 30, "16 boring + 14 hand-written parrots");
}

#[test]
fn none_parrots_assert_explicit_error_contract() {
    let mut count = 0;
    for row in crate::utls_matrix::matrix() {
        if row.conclusion != crate::utls_matrix::Conclusion::NoneFullyExpressible {
            continue;
        }
        count += 1;
        // Both backends have fatal blockers; the error
        // lists every missing element.
        assert!(row.boring.has_fatal(), "{}", row.parrot.name);
        assert!(row.handwritten.has_fatal(), "{}", row.parrot.name);
        let missing = crate::utls_matrix::missing_elements(row.parrot);
        assert!(!missing.is_empty(), "{}", row.parrot.name);
        let error = crate::utls_matrix::none_error(row.parrot, row.parrot.name);
        assert!(error.contains("cannot be fully expressed"), "{error}");
        for element in &missing {
            assert!(error.contains(element.as_str()), "{error}");
        }
    }
    assert_eq!(count, 11);
}

#[cfg(feature = "boring-utls")]
#[tokio::test]
async fn boring_hello_structure_per_parrot() {
    // Captured BoringSSL ClientHello per boring-conclusion
    // parrot, asserted against the catalogue modulo the
    // registered BoringSSL deviations.
    let mut count = 0;
    for row in crate::utls_matrix::matrix() {
        if row.conclusion != crate::utls_matrix::Conclusion::Boring {
            continue;
        }
        let hello = crate::boring_utls::capture_client_hello(row.parrot).await;
        let parsed = parse_hello(&hello);
        assert_hello_matches_parrot(row.parrot, &hello, &parsed, true);
        count += 1;
    }
    assert_eq!(count, 16);
}

fn tls_with_fingerprint(fingerprint: &str, reality: bool) -> TlsOptions {
    TlsOptions {
        enabled: true,
        insecure: true,
        utls: Some(common::UtlsOptions {
            enabled: true,
            fingerprint: fingerprint.into(),
        }),
        reality: reality.then(|| common::RealityOptions {
            enabled: true,
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn batch111_catalogue_classical_reuse() {
    let mut dual = Vec::new();
    for parrot in common::utls_catalog::PARROTS {
        let shape = parrot_shape(parrot);
        let both = shape.key_shares.contains(&4588) && shape.key_shares.contains(&29);
        if both {
            dual.push(parrot.name);
        }
        assert_eq!(
            shape.reuse_hybrid_classical,
            parrot.name == "firefox_148",
            "{}",
            parrot.name
        );
    }
    assert_eq!(
        dual,
        [
            "chrome_131",
            "chrome_133",
            "chrome_155",
            "firefox_148",
            "safari_26_3"
        ]
    );
}

#[tokio::test]
async fn batch111_dual_shares_follow_profile() {
    use crate::tls13::{dial_tls13, parse_client_hello, read_record, HANDSHAKE};
    let mut mismatches = Vec::new();
    for (profile, reuse) in [("safari", false), ("chrome", false), ("firefox", true)] {
        for reality in [false, true] {
            let mut tls = tls_with_fingerprint(profile, reality);
            if let Some(options) = &mut tls.reality {
                options.public_key = common::base64_encode(&[7; 32])
                    .trim_end_matches('=')
                    .to_owned();
            }
            let shape = select_shape(&tls, false);
            assert_eq!(shape.reuse_hybrid_classical, reuse, "{profile} catalogue");
            for _ in 0..2 {
                let (client, server) = tokio::io::duplex(65536);
                let mut server: common::BoxStream = Box::pin(server);
                let dial = dial_tls13(Box::pin(client), &tls, "cover.test", &[], None);
                tokio::pin!(dial);
                let (kind, hello) = tokio::select! {
                    result=read_record(&mut server)=>result.unwrap(),
                    _=&mut dial=>panic!("client ended before the first flight"),
                };
                assert_eq!(kind, HANDSHAKE);
                let info = parse_client_hello(&hello).unwrap();
                let find = |g| &info.key_shares.iter().find(|(id, _)| *id == g).unwrap().1;
                let (x, h) = (find(29), find(4588));
                assert_eq!((x.len(), h.len()), (32, 1216));
                let same = x[..] == h[1184..];
                eprintln!("{profile} reality={reality} H/X reuse={same} expected={reuse}");
                if same != reuse {
                    mismatches.push((profile, reality, same));
                }
            }
        }
    }
    assert!(mismatches.is_empty(), "H/X reuse mismatch: {mismatches:?}");
}

#[test]
fn vision_without_reality_keeps_legacy_shapes() {
    for fingerprint in [
        "chrome",
        "chrome_psk",
        "edge",
        "firefox",
        "safari",
        "ios",
        "qq",
        "360",
        "android",
        "randomized",
    ] {
        let legacy = shape_for(fingerprint);
        let selected = select_shape(&tls_with_fingerprint(fingerprint, false), true);
        if fingerprint == "randomized" {
            // Generated shape shuffles per call; the
            // cipher/extension sets are the legacy ones.
            let mut selected_ciphers = selected.ciphers.clone();
            let mut legacy_ciphers = legacy.ciphers.clone();
            selected_ciphers.sort_unstable();
            legacy_ciphers.sort_unstable();
            assert_eq!(selected_ciphers, legacy_ciphers, "randomized cipher set");
        } else {
            assert_eq!(selected.ciphers, legacy.ciphers, "{fingerprint} ciphers");
        }
        assert_eq!(selected.groups, legacy.groups, "{fingerprint} groups");
        assert_eq!(selected.sigalgs, legacy.sigalgs, "{fingerprint} sigalgs");
        if fingerprint != "randomized" {
            assert_eq!(
                selected.extensions, legacy.extensions,
                "{fingerprint} extensions"
            );
        }
        assert_eq!(
            selected.key_shares, legacy.key_shares,
            "{fingerprint} key shares"
        );
        assert_eq!(selected.versions, legacy.versions, "{fingerprint} versions");
        assert_eq!(
            selected.compress_certificate, legacy.compress_certificate,
            "{fingerprint} compress"
        );
        assert_eq!(selected.alps, legacy.alps, "{fingerprint} alps");
    }
    // Legacy chrome markers on the wire: ALPS old
    // codepoint, no compress_certificate, GREASE ECH.
    let shape = select_shape(&tls_with_fingerprint("chrome", false), true);
    let shares: Vec<_> = shape
        .share_groups()
        .iter()
        .map(|group| gen_key_share(*group).unwrap())
        .collect();
    let (hello, _) = build_client_hello(
        &TlsOptions::default(),
        "example.com",
        &shape,
        &shares,
        &[0u8; 32],
    );
    let parsed = parse_hello(&hello);
    assert!(parsed.ext(17513).is_some(), "legacy ALPS 17513");
    assert!(parsed.ext(17613).is_none(), "no ALPS 17613 on Vision alone");
    assert!(
        parsed.ext(27).is_none(),
        "no compress_certificate on Vision alone"
    );
    assert!(parsed.ext(65037).is_some(), "GREASE ECH on REALITY path");
}

#[test]
fn batch99_reality_profiles_match_catalogue_even_with_vision() {
    for fp in [
        "",
        "chrome",
        "chrome_psk",
        "chrome_psk_shuffle",
        "chrome_padding_psk_shuffle",
        "chrome_pq",
        "chrome_pq_psk",
        "firefox",
        "safari",
        "ios",
        "qq",
        "edge",
        "random",
    ] {
        let parrot = crate::tls13::official_parrot(fp).unwrap();
        let tls = tls_with_fingerprint(fp, true);
        for vision in [false, true] {
            let shape = select_shape(&tls, vision);
            let shares: Vec<_> = shape
                .share_groups()
                .into_iter()
                .map(|g| gen_key_share(g).unwrap())
                .collect();
            let (hello, _) = build_client_hello(&tls, "example.com", &shape, &shares, &[0; 32]);
            let parsed = parse_hello(&hello);
            assert_hello_matches_parrot(parrot, &hello, &parsed, false);
            if matches!(fp, "edge" | "ios" | "qq") {
                assert_eq!(shape.share_groups(), [29]);
                assert_eq!(hello.len(), 512);
            }
        }
    }
}

#[test]
fn batch99_reality_sni_matches_wire_and_detour_server() {
    let mut tls = tls_with_fingerprint("chrome", true);
    let shape = select_shape(&tls, true);
    for (explicit, expected) in [
        ("", Some("exit.test")),
        ("cover.test.", Some("cover.test")),
        ("127.0.0.1", None),
        ("[::1]", None),
        ("fe80::1%lo0", None),
    ] {
        tls.server_name = Some(explicit.into());
        let (hello, _) = build_client_hello(&tls, "exit.test", &shape, &[], &[0; 32]);
        let parsed = parse_hello(&hello);
        assert_eq!(
            parsed.ext(0).map(|sni| &sni[5..]),
            expected.map(str::as_bytes)
        );
    }
}

#[test]
fn plain_utls_uses_catalogue_shape() {
    let shape = select_shape(&tls_with_fingerprint("chrome", false), false);
    assert_eq!(
        shape.alps.as_ref().map(|(codepoint, _)| *codepoint),
        Some(17613)
    );
    assert_eq!(shape.compress_certificate, [2]);
    let shape = select_shape(&tls_with_fingerprint("firefox", false), false);
    assert_eq!(shape.compress_certificate, [1, 2, 3]);
    assert!(shape.reuse_hybrid_classical);
}

#[test]
fn randomized_hello_is_structurally_valid() {
    // The generated profile is stable per process. Connection randoms
    // and shares are created only when encoding the hello.
    let shape = select_shape(&tls_with_fingerprint("randomized", false), false);
    let shares: Vec<_> = shape
        .share_groups()
        .iter()
        .map(|group| gen_key_share(*group).unwrap())
        .collect();
    let (hello, _) = build_client_hello(
        &TlsOptions::default(),
        "example.com",
        &shape,
        &shares,
        &[0u8; 32],
    );
    let parsed = parse_hello(&hello);
    assert!(parsed.grease_ext_bodies().is_empty());
    assert_eq!(shape.key_shares, [4588, 29, 23]);
    assert!(matches!(parsed.ciphers[0], 0x1301..=0x1303));
    assert_eq!(parsed.ext(16).is_some(), !shape.default_alpn.is_empty());
    let other = select_shape(&tls_with_fingerprint("randomized", true), true);
    assert_eq!(shape.extensions, other.extensions);
    assert_eq!(shape.ciphers, other.ciphers);
    assert_eq!(shape.default_alpn, other.default_alpn);
    assert_eq!(shape.sigalgs, other.sigalgs);
    let chrome = common::utls_catalog::parrot("chrome_133").unwrap();
    for cipher in &parsed.ciphers {
        assert!(
            chrome.cipher_suites.contains(&normalize(*cipher)),
            "cipher {cipher:#x} from chrome set"
        );
    }
}

#[test]
fn batch100_alps_follows_user_alpn_on_both_codepoints() {
    for (name, code) in [("chrome", 17613), ("chrome_psk", 17613), ("qq", 17513)] {
        for reality in [false, true] {
            let mut tls = tls_with_fingerprint(name, reality);
            let shape = select_shape(&tls, reality);
            let shares: Vec<_> = shape
                .share_groups()
                .into_iter()
                .map(|g| gen_key_share(g).unwrap())
                .collect();
            for proto in ["http/1.1", "h2"] {
                tls.alpn = vec![proto.into()];
                let (hello, _) =
                    build_client_hello(&tls, "inside.test", &shape, &shares, &Default::default());
                let parsed = parse_hello(&hello);
                if reality {
                    // REALITY builds a UConn directly, bypassing utlsALPNWrapper.
                    assert_eq!(protocol_list(parsed.ext(16).unwrap()), ["h2", "http/1.1"]);
                    assert_eq!(protocol_list(parsed.ext(code).unwrap()), ["h2"]);
                } else {
                    assert_eq!(protocol_list(parsed.ext(16).unwrap()), [proto]);
                    assert_eq!(
                        parsed.ext(code).map(protocol_list),
                        (proto == "h2").then(|| vec![proto.to_owned()])
                    );
                }
                let other = if code == 17513 { 17613 } else { 17513 };
                assert!(parsed.ext(other).is_none());
            }
        }
    }
}

#[test]
fn batch100_padding_and_selected_group_retry() {
    use crate::tls13::{hello_padding, hello_retry_hello};
    for (size, pad) in [
        (255, None),
        (256, Some(252)),
        (506, Some(2)),
        (507, Some(1)),
        (508, Some(1)),
        (511, Some(1)),
        (512, None),
    ] {
        assert_eq!(hello_padding(size), pad);
    }
    for name in ["edge", "qq", "ios", "chrome", "safari"] {
        let tls = tls_with_fingerprint(name, false);
        let shape = select_shape(&tls, false);
        let shares: Vec<_> = shape
            .share_groups()
            .into_iter()
            .map(|g| gen_key_share(g).unwrap())
            .collect();
        let (first, _) =
            build_client_hello(&tls, "inside.test", &shape, &shares, &Default::default());
        let share = gen_key_share(23).unwrap();
        let retry = hello_retry_hello(&first, &[(23, share.public)], None, false).unwrap();
        let parsed = parse_hello(&retry);
        assert_eq!(key_share_entries(parsed.ext(51).unwrap()), [(23, 65)]);
        assert_eq!(parse_hello(&first).ext(0), parsed.ext(0));
        if shape.has_ext(21) && parse_hello(&first).ext(21).is_some() {
            assert_eq!(retry.len(), 512);
            assert!(!parsed.ext(21).unwrap().is_empty());
        }
    }
}

#[test]
fn batch111_protocols_match_wire_and_validation() {
    use crate::tls_dispatch::{resolve, ResolveContext};
    for (name, code) in [
        ("chrome", Some(17613)),
        ("qq", Some(17513)),
        ("safari", None),
        ("firefox", None),
    ] {
        for reality in [false, true] {
            for configured in [
                &[][..],
                &["http/1.1"],
                &["h2"],
                &["lab", "http/1.1"],
                &["http/1.1", "h2"],
            ] {
                let mut tls = tls_with_fingerprint(name, reality);
                if let Some(options) = &mut tls.reality {
                    options.public_key = common::base64_encode(&[7; 32])
                        .trim_end_matches('=')
                        .to_owned();
                }
                tls.alpn = configured.iter().map(|p| p.to_string()).collect();
                let expected = if reality || configured.is_empty() {
                    &["h2", "http/1.1"][..]
                } else {
                    configured
                };
                let shape = select_shape(&tls, false);
                let shares: Vec<_> = shape
                    .share_groups()
                    .into_iter()
                    .map(|g| gen_key_share(g).unwrap())
                    .collect();
                let (hello, _) = build_client_hello(&tls, "cover.test", &shape, &shares, &[0; 32]);
                let wire = parse_hello(&hello);
                assert_eq!(
                    protocol_list(wire.ext(16).unwrap()),
                    expected,
                    "{name} reality={reality} config={configured:?}"
                );
                for ext in [17513, 17613] {
                    let has_h2 = Some(ext) == code && expected.contains(&"h2");
                    assert_eq!(
                        wire.ext(ext).map(protocol_list),
                        has_h2.then(|| vec!["h2".to_owned()])
                    );
                }
                for vision in [false, true] {
                    if vision && !reality {
                        continue;
                    }
                    let resolved =
                        resolve(&tls, "cover.test", &ResolveContext::tcp(vision)).unwrap();
                    assert_eq!(
                        resolved.alpn, expected,
                        "resolver {name} reality={reality} vision={vision}"
                    );
                    use crate::tls_dispatch::{NegotiatedTls, TlsVersion, VerificationOutcome};
                    for protocol in ["h2", "http/1.1", "lab", "not-offered"] {
                        let negotiated = NegotiatedTls {
                            version: TlsVersion::V13,
                            cipher: Some("TLS_AES_128_GCM_SHA256".into()),
                            alpn: Some(protocol.into()),
                            verification: if reality {
                                VerificationOutcome::RealityVerified
                            } else {
                                VerificationOutcome::Verified
                            },
                        };
                        assert_eq!(
                            resolved.validate_handshake_result(&negotiated).is_ok(),
                            expected.contains(&protocol)
                        );
                    }
                }
                eprintln!(
                    "{name} reality={reality} config={configured:?} offer={expected:?} ALPS={:?}",
                    code.filter(|_| expected.contains(&"h2"))
                );
            }
        }
    }
}

#[test]
fn batch111_protocol_slots_and_generated_profiles() {
    for reality in [false, true] {
        let mut tls = tls_with_fingerprint("randomized", reality);
        tls.alpn = vec!["http/1.1".into()];
        let mut shape = select_shape(&tls_with_fingerprint("chrome", false), false);
        assert_eq!(shape.effective_alpn(&tls), ["http/1.1"]);
        let (hello, _) = build_client_hello(&tls, "cover.test", &shape, &[], &[0; 32]);
        let wire = parse_hello(&hello);
        assert_eq!(wire.ext(17613).is_some(), reality);
        shape.default_alpn.clear();
        shape.alps = None;
        assert!(shape.effective_alpn(&tls).is_empty());
        tls.utls.as_mut().unwrap().fingerprint = "chrome".into();
        shape.extensions.retain(|e| e.type_id() != Some(16));
        assert!(shape.effective_alpn(&tls).is_empty());
    }
}
