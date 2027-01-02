//! Split from `tls13.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

pub(crate) const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// ServerHello-shaped message classification (RFC 8446
/// §4.1.3): the magic random makes it a HelloRetryRequest,
/// anything else is the final ServerHello. Callers must
/// not treat an HRR as a completed negotiation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ServerHelloKind {
    ServerHello,
    HelloRetryRequest,
}

pub(crate) async fn read_record(stream: &mut BoxStream) -> Result<(u8, Vec<u8>), CoreError> {
    read_record_inner(stream, false).await
}

// Only track the outer REALITY server flight. A first partial header
// must be visible even when the caller cancels inside read_exact.
async fn read_record_inner(
    stream: &mut BoxStream,
    track_hello: bool,
) -> Result<(u8, Vec<u8>), CoreError> {
    use common::dialer::DialStage;
    let mut header = [0u8; 5];
    let read_error = |e| msg(format!("tls13 read: {e}"));
    let mut filled = 0;
    if track_hello {
        filled = stream.read(&mut header).await.map_err(read_error)?;
        if filled == 0 {
            return Err(msg("tls13 read: early eof"));
        }
        DialStage::RealityHeader.mark();
    }
    stream
        .read_exact(&mut header[filled..])
        .await
        .map_err(read_error)?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if track_hello {
        // Do not wait for the declared body of a non-TLS proxy response.
        if header[1] != 3
            || !matches!(header[0], HANDSHAKE | CHANGE_CIPHER_SPEC | ALERT)
            || len == 0
            || len > MAX_PLAINTEXT
        {
            return Err(msg("tls13: invalid record before ServerHello"));
        }
        DialStage::RealityBody.mark();
    }
    if len > MAX_PLAINTEXT + 2048 {
        return Err(msg("tls13: record too large"));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| msg(format!("tls13 read: {e}")))?;
    Ok((header[0], payload))
}

/// TLS record boundaries need not match handshake boundaries (uTLS
/// conn.go readHandshake). A ServerHello must end at a record boundary
/// before changing keys. Never concatenate alerts, CCS or ciphertext.
async fn read_server_hello(
    stream: &mut BoxStream,
    reality: bool,
) -> Result<(u8, Vec<u8>), CoreError> {
    const MAX_HELLO: usize = 65536; // uTLS maxHandshake, excluding the header
    let mut message = Vec::new();
    loop {
        let (ty, payload) = read_record_inner(stream, reality).await?;
        if ty == ALERT || (ty != HANDSHAKE && message.is_empty()) {
            return Ok((ty, payload));
        }
        if ty != HANDSHAKE || payload.is_empty() || payload.len() > MAX_PLAINTEXT {
            return Err(msg("tls13: invalid ServerHello fragment"));
        }
        if message.is_empty() {
            message = payload;
        } else {
            message.extend_from_slice(&payload);
        }
        if message[0] != 2 {
            return Err(msg("tls13: expected ServerHello"));
        }
        if message.len() >= 4 {
            let n = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
            if n > MAX_HELLO {
                return Err(msg("tls13: ServerHello too large"));
            }
            if message.len() > 4 + n {
                return Err(msg("tls13: trailing bytes after ServerHello"));
            }
            if message.len() == 4 + n {
                return Ok((HANDSHAKE, message));
            }
        }
        if reality {
            common::dialer::DialStage::RealityFragment.mark();
        }
    }
}

pub(crate) fn record_header(content_type: u8, len: usize) -> [u8; 5] {
    let mut header = [content_type, 0x03, 0x03, 0, 0];
    header[3..5].copy_from_slice(&(len as u16).to_be_bytes());
    header
}

pub(crate) fn alert_error(stage: &str, payload: &[u8]) -> CoreError {
    if payload.len() >= 2 {
        msg(format!(
            "tls13: server alert {stage}: level={} description={}",
            payload[0], payload[1]
        ))
    } else {
        msg(format!("tls13: server alert {stage}"))
    }
}

/// uTLS / REALITY dial over an already-connected stream.
/// `roots_der`: custom roots from certificate/certificate_path.
/// `client_cert`: (chain DER, PKCS#8 key DER) if configured.
pub async fn dial_tls13(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    roots_der: &[Vec<u8>],
    client_cert: Option<&(Vec<Vec<u8>>, Vec<u8>)>,
) -> Result<(BoxStream, crate::tls_dispatch::NegotiatedTls), CoreError> {
    let use_ech = tls.ech.as_ref().is_some_and(|e| e.enabled);
    let chrome_ech = if use_ech
        || tls.reality.as_ref().is_some_and(|r| r.enabled)
        || tls.utls.as_ref().is_some_and(|u| u.enabled)
    {
        let (resolved, prepared) = crate::tls_dispatch::resolve_for_handshake(
            tls,
            server,
            &crate::tls_dispatch::ResolveContext::tcp(common::current_vision_splice().is_some()),
        )?;
        if use_ech && prepared.is_none() {
            return Err(msg("tls ech: wrong backend"));
        }
        resolved.warn_if_remapped();
        prepared
    } else {
        None
    };
    dial_tls13_inner(
        stream,
        tls,
        server,
        roots_der,
        client_cert,
        chrome_ech,
        None,
    )
    .await
}

/// The handwritten transport emits one plaintext record per flight,
/// before optional record fragmentation. Never encode an oversized record.
fn hello_record(hello: &[u8], minor: u8) -> Result<Vec<u8>, CoreError> {
    if hello.len() > MAX_PLAINTEXT {
        return Err(msg("tls13: oversized ClientHello record"));
    }
    let mut record = Vec::with_capacity(5 + hello.len());
    record.extend_from_slice(&[HANDSHAKE, 3, minor]);
    record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
    record.extend_from_slice(hello);
    Ok(record)
}

pub(crate) async fn dial_tls13_inner(
    mut stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    roots_der: &[Vec<u8>],
    client_cert: Option<&(Vec<Vec<u8>>, Vec<u8>)>,
    chrome_ech: Option<ChromeEchConfig>,
    retry: Option<&mut Option<Vec<u8>>>,
) -> Result<(BoxStream, crate::tls_dispatch::NegotiatedTls), CoreError> {
    let utls_enabled = tls.utls.as_ref().is_some_and(|u| u.enabled);
    // kernel_tx/kernel_rx without uTLS/REALITY/Vision lands
    // here only for the traffic secrets (ktls.rs); use the
    // plain hello instead of a Chrome parrot. The bare-TCP
    // requirement is checked before any byte is written.
    if tls.kernel_tx || tls.kernel_rx {
        crate::ktls::require_bare_tcp(&stream)?;
        if common::current_vision_splice().is_some() {
            return Err(msg(
                "tls kernel_tx/kernel_rx (kTLS) cannot be combined with vision splice",
            ));
        }
    }
    let vision = common::current_vision_splice().is_some();
    let reality = tls.reality.as_ref().filter(|r| r.enabled);
    let mut shape = select_shape(tls, vision);
    // Preserve the catalogue offer within configured bounds. Only a
    // verified subset of plain uTLS can complete a TLS 1.2 selection.
    // REALITY still rejects any selection other than TLS 1.3.
    let allow12 = crate::tls_dispatch::handwritten_tls12(tls, vision);
    if (vision && reality.is_none()) || !utls_enabled {
        shape.versions = if shape
            .versions
            .contains(&common::utls_catalog::GREASE_PLACEHOLDER)
        {
            vec![common::utls_catalog::GREASE_PLACEHOLDER, 0x0304]
        } else {
            vec![0x0304]
        };
    } else {
        let min_wire = match tls.min_version.as_str() {
            "1.3" => 0x0304,
            _ => 0x0303,
        };
        let max_wire = match tls.max_version.as_str() {
            "1.2" => 0x0303,
            _ => 0x0304,
        };
        shape.versions.retain(|version| {
            *version == common::utls_catalog::GREASE_PLACEHOLDER
                || (*version >= min_wire && *version <= max_wire)
        });
        if allow12 && tls.max_version == "1.2" {
            // A 1.2-only offer must not advertise 1.3 or unsupported suites.
            shape
                .ciphers
                .retain(|id| matches!(*id, 0xc02b | 0xc02c | 0xc02f | 0xc030));
            if shape.ciphers.is_empty() || !shape.versions.contains(&0x0303) {
                return Err(msg("tls12: fingerprint has no compatible offer"));
            }
        } else if !shape.versions.contains(&0x0304) {
            return Err(msg(
                "tls13: fingerprint hello offers no TLS 1.3 within the configured version bounds",
            ));
        }
    }
    // Preserve the profile's key_share list. In particular, iOS, QQ and
    // Edge offer X25519 on its own. Injecting a hybrid share adds more
    // than a kilobyte and changes both the offer and the first flight.
    let share_groups = shape.share_groups();
    if reality.is_some() && !share_groups.iter().any(|g| matches!(g, 29 | 4588)) {
        return Err(msg("reality: fingerprint has no X25519 key share"));
    }
    let mut shares: Vec<KeyShare> = Vec::new();
    // uTLS ApplyPreset reuses the classical component only when the
    // template requests it (Firefox 148). REALITY does not override it.
    let shared_x25519 = if shape.reuse_hybrid_classical {
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&rand_bytes(32));
        Some(secret)
    } else {
        None
    };
    for group in &share_groups {
        shares.push(gen_key_share_with_x25519(*group, shared_x25519)?);
    }

    let mut session_id_arr = [0u8; 32];
    session_id_arr.copy_from_slice(&rand_bytes(32));
    let mut ech = if let Some(config) = chrome_ech {
        // 360_11_0 has no GREASE ECH. Keep its final GREASE/padding
        // pair in place and let seal() fill the new slot before any write.
        if tls
            .utls
            .as_ref()
            .is_some_and(|u| u.enabled && u.fingerprint == "360")
        {
            let pos = shape
                .extensions
                .iter()
                .rposition(|e| *e == ExtSpec::Grease)
                .ok_or_else(|| msg("tls ech: missing 360 extension anchor"))?;
            shape.extensions.insert(pos, ExtSpec::Type(0xfe0d));
        }
        shape.grease_ech = None;
        Some(ChromeEch::new(config)?)
    } else {
        None
    };
    let inner_name = crate::tls_dispatch::client_name(tls, server).trim_end_matches('.');
    let (mut client_hello, random) = if let Some(state) = &mut ech {
        let public = TlsOptions {
            server_name: Some(state.public_name.clone()),
            alpn: tls.alpn.clone(),
            ..Default::default()
        };
        let (mut hello, random) =
            build_client_hello(&public, server, &shape, &shares, &session_id_arr);
        state.seal(&mut hello, inner_name, &tls.alpn)?;
        (hello, random)
    } else {
        build_client_hello(tls, server, &shape, &shares, &session_id_arr)
    };
    let mut rejected = false;
    let mut retry_configs = None;

    // REALITY session-ID authentication (reality_client.go).
    let mut reality_auth_key: Option<Vec<u8>> = None;
    let mut reality_plain: Option<[u8; 16]> = None;
    if let Some(reality) = reality {
        let auth = RealityAuth::new(reality)?;
        let plain = auth.payload();
        client_hello[39..71].fill(0);
        // reF1nd uses KeyShareKeys.Ecdhe, the standalone X25519 share.
        // Use the hybrid component only for a profile with no standalone X.
        let secret = shares
            .iter()
            .find(|s| s.group == 29)
            .and_then(|s| s.x25519_secret())
            .or_else(|| shares.iter().find_map(|s| s.x25519_secret()))
            .ok_or_else(|| msg("reality: missing X25519 key share"))?;
        let (sealed, auth_key) = seal_reality_id(&auth.shared(secret), &client_hello, &plain)?;
        client_hello[39..71].copy_from_slice(&sealed);
        reality_auth_key = Some(auth_key);
        reality_plain = Some(plain);
    }

    let record = hello_record(&client_hello, 1)?;
    if reality.is_some() {
        common::dialer::DialProgress::reality_write(record.len());
    }
    stream
        .write_all(&record)
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;
    // Flush before reading: under fragment/record_fragment
    // the hello may still be draining chunk by chunk behind
    // the fallback delay, and a buffered detour stream only
    // moves bytes on flush. Without this the peer waits for
    // the rest of the ClientHello while we wait for its
    // ServerHello (deadlock).
    stream
        .flush()
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;
    if reality.is_some() {
        // Only after flushing the outer hello. Vision's server_hello
        // flag describes the *inner* connection and cannot tell us this.
        common::dialer::DialStage::RealityHello.mark();
    }
    let mut transcript = client_hello.clone();

    // ServerHello, with one HelloRetryRequest round (RFC 8446
    // 4.1.4): transcript becomes message_hash(CH1) || HRR || CH2.
    // CH2 is derived from CH1's bytes (hello_retry_hello) so
    // GREASE values, extension order and GREASE ECH cannot
    // drift; under REALITY the session-ID authentication is
    // re-sealed over CH2 (same auth key, plaintext and nonce,
    // AAD = CH2 with zeroed session ID) and the x25519 share
    // is retained beside a non-x25519 selected share so the
    // server can still derive the auth key. A cookie-only
    // HRR (no key_share extension) keeps the original shares.
    let mut current_hello = client_hello.clone();
    let mut hrr_done = false;
    let mut early_ccs = false;
    let (_server_hello, suite, server_share_group, server_share) = loop {
        let (content_type, payload) = if allow12 && !hrr_done {
            let (ty, mut bytes) = read12(&mut stream, false).await?;
            if ty == HANDSHAKE {
                let first = message12(&mut stream, &mut bytes).await?;
                let mut r = Reader::new(&first[4..]);
                r.take(34)?;
                r.vec8()?;
                let id = r.u16()?;
                if first[0] == 2 && matches!(id, 0xc02b | 0xc02c | 0xc02f | 0xc030) {
                    if early_ccs {
                        return Err(msg("tls12: premature ChangeCipherSpec"));
                    }
                    return finish12(
                        stream,
                        tls,
                        server,
                        roots_der,
                        client_cert,
                        &shape,
                        transcript,
                        first,
                        bytes,
                    )
                    .await;
                }
                if tls.max_version == "1.2" {
                    return Err(msg("tls12: server selected an unoffered suite or version"));
                }
                if !bytes.is_empty() {
                    return Err(msg("tls13: trailing bytes after ServerHello"));
                }
                (ty, first)
            } else {
                (ty, bytes)
            }
        } else {
            read_server_hello(&mut stream, reality.is_some()).await?
        };
        let parsed = match content_type {
            HANDSHAKE => parse_server_hello(&payload)?,
            ALERT => return Err(alert_error("before ServerHello", &payload)),
            CHANGE_CIPHER_SPEC => {
                if early_ccs || payload != [1] {
                    return Err(msg("tls13: invalid ChangeCipherSpec before ServerHello"));
                }
                early_ccs = true;
                continue;
            }
            _ => return Err(msg("tls13: unexpected record before ServerHello")),
        };
        let (message, suite, group, share, kind, cookie, session_id) = parsed;
        let is_hrr = kind == ServerHelloKind::HelloRetryRequest;
        // RFC 8446 4.1.3: ServerHello echoes the ClientHello
        // session_id (meow-rs checks this explicitly; a cover
        // site / MITM that does not echo is not our server).
        if session_id != current_hello[39..71] {
            return Err(msg("tls13: server did not echo ClientHello session_id"));
        }
        if let Some(state) = ech.as_mut() {
            if message.len() != payload.len() {
                return Err(msg("tls ech: trailing ServerHello data"));
            }
            rejected = !state.confirm(&message, suite, is_hrr, &mut transcript)?;
        }
        if !is_hrr {
            transcript.extend_from_slice(&message);
            break (message, suite, group, share);
        }
        if hrr_done {
            return Err(msg("tls13: second HelloRetryRequest (RFC 8446 allows one)"));
        }
        hrr_done = true;
        if reality.is_some() {
            common::dialer::DialStage::RealityRetry.mark();
        }
        if group != 0 {
            if ![4588u16, 29, 23, 24, 25].contains(&group) {
                return Err(msg(format!(
                    "tls13: HelloRetryRequest selected unsupported group {group}"
                )));
            }
            if !shape.groups.contains(&group) {
                return Err(msg(format!(
                    "tls13: HelloRetryRequest selected group {group} not offered in supported_groups"
                )));
            }
            // RFC 8446 4.1.4: a group already present in
            // key_share must not be selected again (the
            // cookie/stateless case is the exception: the
            // server did not retain CH1).
            if cookie.is_none() && shares.iter().any(|s| s.group == group) {
                return Err(msg(format!(
                    "tls13: HelloRetryRequest re-selected key share group {group} already sent"
                )));
            }
        }
        if group != 0 {
            // A cookie retry can reselect the original auth share. Preserve
            // that share's classical component without coupling X and H.
            let retry_x25519 = if reality_auth_key.is_some() && matches!(group, 29 | 4588) {
                shares
                    .iter()
                    .find(|s| s.group == group)
                    .and_then(KeyShare::x25519_secret)
                    .map(|key| key.to_bytes())
                    .or(shared_x25519)
            } else {
                shared_x25519
            };
            let new_share = gen_key_share_with_x25519(group, retry_x25519)?;
            let mut next = vec![new_share];
            if reality_auth_key.is_some() && !matches!(group, 29 | 4588) {
                // Retain the x25519 share for REALITY auth;
                // the selected share comes first for the
                // TLS key schedule.
                if let Some(pos) = shares.iter().position(|s| s.group == 29) {
                    next.push(shares.into_iter().nth(pos).unwrap());
                }
            }
            shares = next;
        }
        let share_entries: Vec<(u16, Vec<u8>)> =
            shares.iter().map(|s| (s.group, s.public.clone())).collect();
        let mut hello2 = hello_retry_hello(
            &client_hello,
            &share_entries,
            cookie.as_deref(),
            // A group-selecting HRR requires a single replacement share.
            // Preserve the separate existing REALITY authentication path.
            reality.is_some() || group == 0,
        )?;
        if let Some(state) = ech.as_mut() {
            state.seal(&mut hello2, inner_name, &tls.alpn)?;
        }
        if let (Some(auth_key), Some(plain)) = (&reality_auth_key, &reality_plain) {
            let sid_offset = 39;
            for b in &mut hello2[sid_offset..sid_offset + 32] {
                *b = 0;
            }
            use aes_gcm::aead::{Aead, KeyInit, Payload};
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(auth_key).unwrap();
            let sealed = cipher
                .encrypt(
                    (&random[20..32]).into(),
                    Payload {
                        msg: plain,
                        aad: &hello2,
                    },
                )
                .map_err(|_| msg("reality: re-seal session id after HelloRetryRequest failed"))?;
            hello2[sid_offset..sid_offset + 32].copy_from_slice(&sealed);
        }
        // Only the initial ClientHello may use record version 0x0301.
        let record = hello_record(&hello2, 3)?;
        stream
            .write_all(&record)
            .await
            .map_err(|e| msg(format!("tls13 write: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| msg(format!("tls13 write: {e}")))?;
        let hash = suite.hash(&transcript);
        transcript.clear();
        transcript.push(254); // message_hash
        transcript.extend_from_slice(&(hash.len() as u32).to_be_bytes()[1..]);
        transcript.extend_from_slice(&hash);
        transcript.extend_from_slice(&message);
        transcript.extend_from_slice(&hello2);
        current_hello = hello2;
    };

    if reality.is_some() {
        common::dialer::DialStage::RealityHandshake.mark();
    }
    let share_index = shares
        .iter()
        .position(|s| s.group == server_share_group)
        .ok_or_else(|| {
            msg(format!(
                "tls13: server selected key share group {server_share_group} not offered"
            ))
        })?;
    let share = shares.into_iter().nth(share_index).unwrap();
    let shared = share.agree(&server_share)?;

    let zeros = vec![0u8; suite.hash_len()];
    let early = suite.hkdf_extract(&zeros, &zeros);
    let derived = suite.derive_secret(&early, "derived", &[]);
    let handshake_secret = suite.hkdf_extract(&derived, &shared);
    let client_hs = suite.derive_secret(&handshake_secret, "c hs traffic", &transcript);
    let server_hs = suite.derive_secret(&handshake_secret, "s hs traffic", &transcript);
    let server_key = suite.expand_label(&server_hs, "key", &[], suite.key_len());
    let server_iv = suite.expand_label(&server_hs, "iv", &[], 12);

    // Middlebox-compat dummy ChangeCipherSpec, sent as soon
    // as the (final) ServerHello is processed — one write,
    // flushed — instead of piggybacking it on the Finished
    // flight later. Servers/middleboxes that wait for CCS
    // before releasing their flight then cannot stall the
    // handshake, and the record is on the wire even if the
    // server flight takes a while to verify.
    stream
        .write_all(&[CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1])
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;

    // Server flight.
    let cert_pins = decode_pins(&tls.certificate_sha256)?;
    let spki_pins = decode_pins(&tls.certificate_public_key_sha256)?;
    // C-TLS-4: official reality_client.go overwrites
    // VerifyPeerCertificate with the REALITY verifier, so
    // certificate_sha256 / certificate_public_key_sha256
    // pins are ignored under REALITY, not enforced.
    let pinning = reality_auth_key.is_none() && (!cert_pins.is_empty() || !spki_pins.is_empty());
    let mut certs: Vec<Vec<u8>> = Vec::new();
    let mut negotiated_alpn: Option<String> = None;
    let mut saw_extensions = false;
    let mut saw_request = false;
    let mut cert_request: Option<(Vec<u8>, Vec<u16>)> = None;
    let mut pending: Vec<u8> = Vec::new();
    let mut seq: u64 = 0;
    let mut server_finished = false;
    let mut reality_verified = false;
    let mut reality_failure: Option<RealityFailure> = None;
    let mut cv_verified = false;
    while !server_finished {
        let (content_type, payload) = read_record(&mut stream).await?;
        match content_type {
            CHANGE_CIPHER_SPEC => continue,
            ALERT => return Err(alert_error("in server flight", &payload)),
            APPLICATION_DATA => {}
            _ => return Err(msg("tls13: unexpected record in server flight")),
        }
        let header = record_header(APPLICATION_DATA, payload.len());
        let plain = suite.aead(&server_key, &server_iv, seq, &header, &payload, false)?;
        seq += 1;
        let (content, inner_type) = strip_inner(&plain)?;
        if inner_type == ALERT {
            return Err(alert_error("in server flight (encrypted)", content));
        }
        if inner_type != HANDSHAKE {
            return Err(msg("tls13: unexpected inner content type"));
        }
        pending.extend_from_slice(content);
        // Pre-authentication bound (meow-rs issue #430
        // principle): until Finished verifies, cap the server
        // flight so a peer cannot stream handshake messages
        // forever and grow the transcript without bound.
        if pending.len() > 256 * 1024 || transcript.len() > 512 * 1024 {
            return Err(msg("tls13: server flight too large"));
        }
        while pending.len() >= 4 {
            let msg_len = u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
            if pending.len() < 4 + msg_len {
                break;
            }
            let message: Vec<u8> = pending.drain(..4 + msg_len).collect();
            let msg_type = message[0];
            // CompressedCertificate (RFC 8879): decompress
            // to the Certificate body and process it as
            // Certificate; the transcript keeps the original
            // compressed message (appended below).
            let decompressed;
            let (msg_type, body) = if msg_type == 25 {
                decompressed = decompress_certificate(&message[4..], &shape.compress_certificate)?;
                (11, decompressed.as_slice())
            } else {
                (msg_type, &message[4..])
            };
            if ech.is_some() {
                let allowed = match msg_type {
                    8 => !saw_extensions,
                    13 => saw_extensions && certs.is_empty() && !saw_request,
                    11 => saw_extensions && certs.is_empty() && (message[0] != 25 || rejected),
                    15 => !certs.is_empty() && !cv_verified,
                    20 => cv_verified,
                    _ => false,
                };
                if !allowed {
                    return Err(msg("tls ech: unexpected server handshake sequence"));
                }
            }
            match msg_type {
                8 => {
                    saw_extensions = true;
                    // EncryptedExtensions: extensions vec16;
                    // ALPN (16) carries the negotiated protocol
                    // as a one-entry ProtocolNameList.
                    let mut r = Reader::new(body);
                    let extensions = r.vec16()?.to_vec();
                    if ech.is_some() && r.pos != body.len() {
                        return Err(msg("tls ech: trailing EncryptedExtensions data"));
                    }
                    let mut er = Reader::new(&extensions);
                    while er.pos < extensions.len() {
                        let ext_type = er.u16()?;
                        let data = er.vec16()?.to_vec();
                        if ext_type == 0xfe0d && ech.is_some() {
                            if !rejected || retry_configs.is_some() {
                                return Err(msg("tls ech: unexpected retry configs"));
                            }
                            retry_configs = Some(data);
                        } else if ext_type == 16 {
                            let mut sr = Reader::new(&data);
                            let list = sr.vec16()?.to_vec();
                            let mut lr = Reader::new(&list);
                            let proto = lr.vec8()?;
                            if ech.is_some()
                                && (negotiated_alpn.is_some()
                                    || lr.pos != list.len()
                                    || sr.pos != data.len()
                                    || !(if rejected && tls.alpn.is_empty() {
                                        &shape.default_alpn
                                    } else {
                                        &tls.alpn
                                    })
                                    .iter()
                                    .any(|s| s.as_bytes() == proto))
                            {
                                return Err(msg("tls ech: invalid negotiated ALPN"));
                            }
                            negotiated_alpn = Some(String::from_utf8_lossy(proto).into_owned());
                        }
                    }
                }
                13 => {
                    saw_request = true;
                    // CertificateRequest: context vec8, extensions vec16
                    let mut r = Reader::new(body);
                    // F-T5: context must be echoed in the
                    // client Certificate (RFC 8446 4.4.2).
                    let context = r.vec8()?.to_vec();
                    let extensions = r.vec16()?.to_vec();
                    let mut er = Reader::new(&extensions);
                    let mut schemes = Vec::new();
                    while er.pos < extensions.len() {
                        let ext_type = er.u16()?;
                        let data = er.vec16()?.to_vec();
                        if ext_type == 13 {
                            let mut sr = Reader::new(&data);
                            let list = sr.vec16()?.to_vec();
                            let mut lr = Reader::new(&list);
                            while lr.pos < list.len() {
                                schemes.push(lr.u16()?);
                            }
                        }
                    }
                    cert_request = Some((context, schemes));
                }
                11 => {
                    let mut r = Reader::new(body);
                    r.vec8()?;
                    let list = r.vec24()?.to_vec();
                    let mut lr = Reader::new(&list);
                    while lr.pos < list.len() {
                        certs.push(lr.vec24()?.to_vec());
                        lr.vec16()?;
                    }
                    if certs.is_empty() {
                        // Empty certificate list: error, never
                        // index certs[0] (REALITY verification
                        // below panicked on this).
                        if reality_auth_key.is_some() {
                            record_reality_failure(RealityFailure::EmptyCertificate);
                            return Err(msg(
                                "reality: verification failed [class=empty-certificate]",
                            ));
                        }
                        return Err(msg("tls13: empty certificate list"));
                    }
                    if pinning {
                        verify_pinned(&cert_pins, &spki_pins, &certs)?;
                    }
                    if !tls.certificate_pin_sha256.is_empty() {
                        verify_certificate_pin(tls, server, &certs)?;
                    }
                    if let Some(auth_key) = &reality_auth_key {
                        // realityVerifier.VerifyPeerCertificate,
                        // with the failure classified for
                        // diagnostics (mask vs auth vs malformed).
                        let (verified, class) = classify_reality_cert(&certs[0], auth_key);
                        reality_verified = verified;
                        reality_failure = class;
                        if !reality_verified && !tls.insecure {
                            if let Err(err) = verify_chain(tls, server, &certs, roots_der) {
                                record_reality_failure(RealityFailure::ChainInvalid);
                                return Err(msg(format!(
                                    "reality: verification failed [class=chain-invalid]: {err}"
                                )));
                            }
                        }
                    } else if let Some(state) = &ech {
                        // Outer authentication authorizes retry_configs only.
                        let name = if rejected {
                            &state.public_name
                        } else {
                            inner_name
                        };
                        verify_chain(&TlsOptions::default(), name, &certs, roots_der)
                            .map_err(|e| msg(format!("tls ech: CERTIFICATE_VERIFY_FAILED: {e}")))?;
                    } else if !tls.insecure && !pinning && tls.certificate_pin_sha256.is_empty() {
                        verify_chain(tls, server, &certs, roots_der)?;
                    }
                }
                15 => {
                    if certs.is_empty() {
                        return Err(msg("tls13: CertificateVerify without Certificate"));
                    }
                    // CertificateVerify proves private-key
                    // possession; `insecure` only waives chain/
                    // name trust, never this signature (pin or
                    // not). REALITY's auth-key cert is the sole
                    // exception, handled by reality_verified.
                    if !reality_verified {
                        let mut r = Reader::new(body);
                        let scheme = r.u16()?;
                        let signature = r.vec16()?.to_vec();
                        verify_cv_signature(&certs, scheme, &signature, &transcript, suite, false)?;
                        cv_verified = true;
                    }
                }
                20 => {
                    let finished_key =
                        suite.expand_label(&server_hs, "finished", &[], suite.hash_len());
                    let expected = suite.hmac(&finished_key, &suite.hash(&transcript));
                    if body != expected.as_slice() {
                        return Err(msg("tls13: server Finished verification failed"));
                    }
                    server_finished = true;
                }
                4 => {} // NewSessionTicket
                other => return Err(msg(format!("tls13: unexpected handshake message {other}"))),
            }
            transcript.extend_from_slice(&message);
            if server_finished {
                break;
            }
        }
    }
    if !reality_verified && !cv_verified {
        if reality_auth_key.is_some() {
            record_reality_failure(RealityFailure::MissingCertificateVerify);
            return Err(msg(
                "reality: verification failed [class=missing-certificate-verify]",
            ));
        }
        return Err(msg("tls13: server Finished without CertificateVerify"));
    }
    if reality_auth_key.is_some() && !reality_verified {
        // Official fires a fallback HTTPS request, then errors.
        let class = reality_failure.unwrap_or(RealityFailure::AuthMismatch);
        record_reality_failure(class);
        return Err(msg(format!(
            "reality: verification failed [class={}]",
            class.label()
        )));
    }

    if rejected {
        // No application stream on rejection. Publish only after the public
        // certificate, CertificateVerify and server Finished all succeeded.
        // Fatal ech_required (121), protected with the client handshake
        // keys. As with rustls, failure to deliver the alert cannot undo
        // authentication. Do not publish a retry while a write is pending.
        let key = suite.expand_label(&client_hs, "key", &[], suite.key_len());
        let iv = suite.expand_label(&client_hs, "iv", &[], 12);
        let header = record_header(APPLICATION_DATA, 3 + 16);
        let mut alert = header.to_vec();
        alert.extend(suite.aead(&key, &iv, 0, &header, &[2, 121, ALERT], true)?);
        if stream.write_all(&alert).await.is_ok() {
            let _ = stream.flush().await;
        }
        let list = retry_configs.unwrap_or_default();
        let len = list.len();
        if let Some(slot) = retry {
            if slot.is_none() && len > 2 {
                *slot = Some(list);
            }
        }
        return Err(msg(format!(
            "tls ech: ECH_REJECTED retry_config_bytes={len}"
        )));
    }
    // Client flight: [Certificate, CertificateVerify,] Finished.
    let derived = suite.derive_secret(&handshake_secret, "derived", &[]);
    let master = suite.hkdf_extract(&derived, &zeros);
    let client_app = suite.derive_secret(&master, "c ap traffic", &transcript);
    let server_app = suite.derive_secret(&master, "s ap traffic", &transcript);

    let mut client_flight: Vec<u8> = Vec::new();
    if let Some((context, schemes)) = &cert_request {
        match client_cert {
            Some((chain, key_der)) => {
                let mut cert_body = vec![context.len() as u8];
                cert_body.extend_from_slice(context);
                let mut list = Vec::new();
                for cert in chain {
                    list.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
                    list.extend_from_slice(cert);
                    list.extend_from_slice(&0u16.to_be_bytes());
                }
                cert_body.extend_from_slice(&(list.len() as u32).to_be_bytes()[1..]);
                cert_body.extend_from_slice(&list);
                let mut cert_msg = vec![11u8];
                cert_msg.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
                cert_msg.extend_from_slice(&cert_body);
                client_flight.extend_from_slice(&cert_msg);
                transcript.extend_from_slice(&cert_msg);

                let (scheme, signature) = sign_client_verify(key_der, schemes, &transcript, suite)?;
                let mut cv_body = Vec::new();
                cv_body.extend_from_slice(&scheme.to_be_bytes());
                cv_body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
                cv_body.extend_from_slice(&signature);
                let mut cv_msg = vec![15u8];
                cv_msg.extend_from_slice(&(cv_body.len() as u32).to_be_bytes()[1..]);
                cv_msg.extend_from_slice(&cv_body);
                client_flight.extend_from_slice(&cv_msg);
                transcript.extend_from_slice(&cv_msg);
            }
            None => {
                // Empty certificate list (no client cert
                // configured), context still echoed.
                let mut cert_body = vec![context.len() as u8];
                cert_body.extend_from_slice(context);
                cert_body.extend_from_slice(&[0, 0, 0]);
                let mut cert_msg = vec![11u8];
                cert_msg.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
                cert_msg.extend_from_slice(&cert_body);
                client_flight.extend_from_slice(&cert_msg);
                transcript.extend_from_slice(&cert_msg);
            }
        }
    }
    let finished_key = suite.expand_label(&client_hs, "finished", &[], suite.hash_len());
    let verify_data = suite.hmac(&finished_key, &suite.hash(&transcript));
    client_flight.push(20);
    client_flight.extend_from_slice(&(verify_data.len() as u32).to_be_bytes()[1..]);
    client_flight.extend_from_slice(&verify_data);

    let client_key = suite.expand_label(&client_hs, "key", &[], suite.key_len());
    let client_iv = suite.expand_label(&client_hs, "iv", &[], 12);
    let mut inner = client_flight;
    inner.push(HANDSHAKE);
    let header = record_header(APPLICATION_DATA, inner.len() + 16);
    let cipher = suite.aead(&client_key, &client_iv, 0, &header, &inner, true)?;
    // Header+ciphertext as one write, flushed: the Finished
    // record must reach the peer whole and immediately
    // (CCS already went out after the ServerHello). Split
    // writes let a buffering detour stream hold the header
    // while the peer waits for the rest of the record.
    let mut record = Vec::with_capacity(header.len() + cipher.len());
    record.extend_from_slice(&header);
    record.extend_from_slice(&cipher);
    stream
        .write_all(&record)
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| msg(format!("tls13 write: {e}")))?;

    let app_client_key = suite.expand_label(&client_app, "key", &[], suite.key_len());
    let app_client_iv = suite.expand_label(&client_app, "iv", &[], 12);
    let app_server_key = suite.expand_label(&server_app, "key", &[], suite.key_len());
    let app_server_iv = suite.expand_label(&server_app, "iv", &[], 12);
    let negotiated = crate::tls_dispatch::NegotiatedTls {
        version: crate::tls_dispatch::TlsVersion::V13,
        cipher: Some(suite.name().to_string()),
        alpn: negotiated_alpn,
        verification: if reality_verified {
            crate::tls_dispatch::VerificationOutcome::RealityVerified
        } else if tls.insecure && !pinning && tls.certificate_pin_sha256.is_empty() {
            crate::tls_dispatch::VerificationOutcome::InsecureSkipped
        } else {
            crate::tls_dispatch::VerificationOutcome::Verified
        },
    };
    if tls.kernel_tx || tls.kernel_rx {
        // Hand the traffic secrets to the kernel (ktls.rs).
        // `pending` holds only decrypted handshake leftovers
        // (e.g. NewSessionTicket bytes already consumed under
        // the handshake keys); application records are still
        // in the socket for the kernel/userspace reader.
        let _ = pending;
        return Ok((
            crate::ktls::wrap(
                stream,
                suite,
                client_app,
                server_app,
                tls.kernel_tx,
                tls.kernel_rx,
            )?,
            negotiated,
        ));
    }
    Ok((
        app_bridge_with_secrets(
            stream,
            suite,
            (app_client_key, app_client_iv),
            (app_server_key, app_server_iv),
            Some(client_app),
            Some(server_app),
            pending,
        ),
        negotiated,
    ))
}

pub(crate) fn strip_inner(plain: &[u8]) -> Result<(&[u8], u8), CoreError> {
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err(msg("tls13: empty inner plaintext"));
    }
    Ok((&plain[..end - 1], plain[end - 1]))
}

/// Known TLS <= 1.2 cipher suites (IANA registry; the
/// ECDHE/RSA/DHE/PSK families a TLS 1.2 server can select
/// from the ClientHello lists this client sends, plus the
/// common static-RSA ones). Used only to classify a
/// ServerHello selection, never to negotiate TLS 1.2.
pub(crate) fn is_tls12_suite(id: u16) -> bool {
    matches!(
        id,
        0x002f | 0x0033 | 0x0035 | 0x0039 | 0x003c | 0x003d | 0x0067 | 0x006b | 0x009c | 0x009d
            | 0x009e | 0x009f | 0x00a2 | 0x00a3 | 0xc008..=0xc014 | 0xc023 | 0xc027
            | 0xc02b..=0xc030 | 0xcca8 | 0xcca9 | 0xccaa
    )
}

#[allow(clippy::type_complexity)]
pub(crate) fn parse_server_hello(
    payload: &[u8],
) -> Result<
    (
        Vec<u8>,
        Suite,
        u16,
        Vec<u8>,
        ServerHelloKind,
        Option<Vec<u8>>,
        Vec<u8>,
    ),
    CoreError,
> {
    let mut reader = Reader::new(payload);
    if reader.u8()? != 2 {
        return Err(msg("tls13: expected ServerHello"));
    }
    let body = reader.vec24()?.to_vec();
    let message_len = 4 + body.len();
    let mut sh = Reader::new(&body);
    sh.take(2)?;
    let random = sh.take(32)?.to_vec();
    let kind = if random == HRR_RANDOM {
        ServerHelloKind::HelloRetryRequest
    } else {
        ServerHelloKind::ServerHello
    };
    let is_hrr = kind == ServerHelloKind::HelloRetryRequest;
    let session_id = sh.vec8()?.to_vec();
    let suite_id = sh.u16()?;
    sh.u8()?;
    // Extensions before suite classification: 0xC02B etc.
    // are TLS 1.2 suites, and whether the server also
    // declared TLS 1.3 in supported_versions decides what
    // the selection means. Checking the suite table first
    // reported every TLS 1.2 negotiation as an "unsupported
    // cipher suite", hiding plain version mismatch (this
    // parser is TLS 1.3 only; TLS 1.2 support is
    // not implied). A TLS 1.2 ServerHello may also omit the
    // extensions field entirely.
    let extensions = if sh.pos < body.len() {
        sh.vec16()?.to_vec()
    } else {
        Vec::new()
    };
    let mut server_share: Option<(u16, Vec<u8>)> = None;
    let mut cookie: Option<Vec<u8>> = None;
    let mut is_tls13 = false;
    let mut er = Reader::new(&extensions);
    while er.pos < extensions.len() {
        let ext_type = er.u16()?;
        let data = er.vec16()?.to_vec();
        match ext_type {
            43 => is_tls13 = data == [0x03, 0x04],
            51 => {
                let mut ks = Reader::new(&data);
                let group = ks.u16()?;
                if is_hrr {
                    // HRR key_share carries only the selected group.
                    server_share = Some((group, Vec::new()));
                } else {
                    server_share = Some((group, ks.vec16()?.to_vec()));
                }
            }
            44 => {
                let mut cr = Reader::new(&data);
                cookie = Some(cr.vec16()?.to_vec());
            }
            _ => {}
        }
    }
    let suite = match (is_tls13, Suite::from_id(suite_id)) {
        (true, Some(suite)) => suite,
        (true, None) if is_tls12_suite(suite_id) => {
            return Err(msg(format!(
                "tls13: protocol inconsistency: supported_versions declares TLS 1.3 but server selected TLS 1.2 cipher suite {suite_id:#06x}"
            )));
        }
        (true, None) => {
            return Err(msg(format!(
                "tls13: server selected unknown/unsupported cipher suite {suite_id:#06x} for TLS 1.3"
            )));
        }
        (false, _) if is_tls12_suite(suite_id) => {
            return Err(msg(format!(
                "tls13: server negotiated TLS 1.2 (cipher suite {suite_id:#06x}); utls/reality path is TLS 1.3 only"
            )));
        }
        (false, Some(_)) => {
            return Err(msg(format!(
                "tls13: protocol inconsistency: TLS 1.3 cipher suite {suite_id:#06x} selected without supported_versions TLS 1.3"
            )));
        }
        (false, None) => {
            return Err(msg(format!(
                "tls13: server selected unknown cipher suite {suite_id:#06x} without negotiating TLS 1.3"
            )));
        }
    };
    // Cookie-only HelloRetryRequest carries no key_share
    // extension (group 0); a real ServerHello must carry one.
    let (group, share) = match server_share {
        Some(pair) => pair,
        None if is_hrr => (0, Vec::new()),
        None => return Err(msg("tls13: missing key_share")),
    };
    Ok((
        payload[..message_len].to_vec(),
        suite,
        group,
        share,
        kind,
        cookie,
        session_id,
    ))
}

pub(crate) fn sign_client_verify(
    key_der: &[u8],
    schemes: &[u16],
    transcript: &[u8],
    suite: Suite,
) -> Result<(u16, Vec<u8>), CoreError> {
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, client CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&suite.hash(transcript));
    let rng = ring::rand::SystemRandom::new();
    // Try key types in scheme-preference order.
    if schemes.contains(&0x0807) {
        if let Ok(key) = ring::signature::Ed25519KeyPair::from_pkcs8(key_der) {
            return Ok((0x0807, key.sign(&signed).as_ref().to_vec()));
        }
    }
    for (scheme, alg) in [
        (0x0403u16, &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING),
        (0x0503, &ring::signature::ECDSA_P384_SHA384_FIXED_SIGNING),
    ] {
        if schemes.contains(&scheme) {
            if let Ok(key) = ring::signature::EcdsaKeyPair::from_pkcs8(alg, key_der, &rng) {
                let sig = key
                    .sign(&rng, &signed)
                    .map_err(|_| msg("tls13: client certificate signing failed"))?;
                // ring gives raw r||s; TLS wants DER sequence.
                return Ok((scheme, ecdsa_raw_to_der(sig.as_ref())));
            }
        }
    }
    for scheme in [0x0804u16, 0x0805, 0x0806] {
        if schemes.contains(&scheme) {
            if let Ok(key) = ring::signature::RsaKeyPair::from_pkcs8(key_der) {
                let padding: &'static dyn ring::signature::RsaEncoding = match scheme {
                    0x0804 => &ring::signature::RSA_PSS_SHA256,
                    0x0805 => &ring::signature::RSA_PSS_SHA384,
                    _ => &ring::signature::RSA_PSS_SHA512,
                };
                let mut sig = vec![0u8; key.public().modulus_len()];
                if key.sign(padding, &rng, &signed, &mut sig).is_ok() {
                    return Ok((scheme, sig));
                }
            }
        }
    }
    Err(msg(
        "tls13: client key type does not match server signature schemes",
    ))
}

pub(crate) fn ecdsa_raw_to_der(raw: &[u8]) -> Vec<u8> {
    let half = raw.len() / 2;
    let encode_int = |bytes: &[u8]| -> Vec<u8> {
        let mut b = bytes;
        while b.len() > 1 && b[0] == 0 {
            b = &b[1..];
        }
        let mut out = vec![0x02];
        if b[0] & 0x80 != 0 {
            out.push((b.len() + 1) as u8);
            out.push(0);
        } else {
            out.push(b.len() as u8);
        }
        out.extend_from_slice(b);
        out
    };
    let mut body = encode_int(&raw[..half]);
    body.extend_from_slice(&encode_int(&raw[half..]));
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

/// Write-side record state shared between the app write
/// task and the read task (which must answer a peer
/// KeyUpdate(update_requested) with its own KeyUpdate and
/// rotate the write keys, in wire order vs app records).
pub(crate) struct BridgeWriteState {
    /// Current write traffic secret; `None` when the caller
    /// only handed over key/iv (ech_server path), in which
    /// case keys cannot rotate.
    pub(crate) secret: Option<Vec<u8>>,
    pub(crate) key: Vec<u8>,
    pub(crate) iv: Vec<u8>,
    pub(crate) seq: u64,
}

impl BridgeWriteState {
    /// RFC 8446 7.2: next secret is HKDF-Expand-Label(old,
    /// "traffic upd", "", Hash.length); key/iv re-derive and
    /// the record sequence restarts at 0.
    pub(crate) fn rotate(&mut self, suite: Suite) -> bool {
        let Some(secret) = &self.secret else {
            return false;
        };
        let next = suite.expand_label(secret, "traffic upd", &[], suite.hash_len());
        self.key = suite.expand_label(&next, "key", &[], suite.key_len());
        self.iv = suite.expand_label(&next, "iv", &[], 12);
        self.secret = Some(next);
        self.seq = 0;
        true
    }
}

/// Parse complete post-handshake messages from `pending`
/// (NewSessionTicket ignored, KeyUpdate rotates the read
/// keys for the next record). Returns one flag per KeyUpdate
/// received: whether the peer requested our own KeyUpdate
/// in response. Unknown message types, malformed KeyUpdate
/// bodies, and KeyUpdate without a read traffic secret to
/// rotate from are errors (the caller closes the bridge
/// rather than desynchronizing silently).
pub(crate) fn apply_post_handshake(
    suite: Suite,
    pending: &mut Vec<u8>,
    read_secret: &mut Option<Vec<u8>>,
    read_key: &mut Vec<u8>,
    read_iv: &mut Vec<u8>,
    read_seq: &mut u64,
) -> Result<Vec<bool>, ()> {
    if pending.len() > 64 * 1024 {
        return Err(());
    }
    let mut responses = Vec::new();
    while pending.len() >= 4 {
        let msg_len = u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
        if pending.len() < 4 + msg_len {
            break;
        }
        let message: Vec<u8> = pending.drain(..4 + msg_len).collect();
        match message[0] {
            4 => {} // NewSessionTicket: no resumption, ignore.
            24 => {
                if message.len() != 5 || message[4] > 1 {
                    return Err(());
                }
                let mut state = BridgeWriteState {
                    secret: read_secret.take(),
                    key: std::mem::take(read_key),
                    iv: std::mem::take(read_iv),
                    seq: *read_seq,
                };
                if !state.rotate(suite) {
                    return Err(());
                }
                *read_secret = state.secret;
                *read_key = state.key;
                *read_iv = state.iv;
                *read_seq = state.seq;
                responses.push(message[4] == 1);
            }
            _ => return Err(()),
        }
    }
    Ok(responses)
}

/// Application-data record layer over a duplex bridge.
/// `client`/`server` are (key, iv) for the write/read
/// direction from the client's perspective (server callers
/// swap). Without traffic secrets the keys cannot rotate:
/// an inbound KeyUpdate then closes the bridge instead of
/// desynchronizing. Prefer app_bridge_with_secrets.
pub(crate) fn app_bridge(
    stream: BoxStream,
    suite: Suite,
    client: (Vec<u8>, Vec<u8>),
    server: (Vec<u8>, Vec<u8>),
    leftover_handshake: Vec<u8>,
) -> BoxStream {
    app_bridge_with_secrets(
        stream,
        suite,
        client,
        server,
        None,
        None,
        leftover_handshake,
    )
}

/// app_bridge with both traffic secrets, so inbound
/// KeyUpdate rotates the read keys (and
/// update_requested is answered with our own KeyUpdate +
/// write-key rotation), per RFC 8446 4.6.3/7.2.
pub(crate) fn app_bridge_with_secrets(
    stream: BoxStream,
    suite: Suite,
    client: (Vec<u8>, Vec<u8>),
    server: (Vec<u8>, Vec<u8>),
    write_secret: Option<Vec<u8>>,
    read_secret: Option<Vec<u8>>,
    leftover_handshake: Vec<u8>,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, wr) = tokio::io::split(stream);
    let wr = std::sync::Arc::new(tokio::sync::Mutex::new(wr));
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let wr_write = wr.clone();
    let (client_key, client_iv) = client;
    let write_state = std::sync::Arc::new(tokio::sync::Mutex::new(BridgeWriteState {
        secret: write_secret,
        key: client_key,
        iv: client_iv,
        seq: 0,
    }));
    let write_state_write = write_state.clone();
    // Vision splice (common::VisionSplice): when armed, hand
    // plaintext over record by record and wait for the Vision
    // layer to consume it before reading the next record, so a
    // padding-direct switch to raw inner records is seen before
    // those raw bytes are mistaken for outer TLS records. The
    // uplink mirrors it: Vision's own direct block is acked
    // once encrypted and flushed, after which uplink bytes are
    // raw inner records copied through untouched (official
    // transport/vless/vision.go Write directWrite).
    let splice = common::current_vision_splice();
    if let Some(splice) = &splice {
        splice.set_bridge_armed();
    }
    let splice_write = splice.clone();
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; MAX_PLAINTEXT];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if splice_write.as_ref().is_some_and(|s| s.raw_write()) {
                        let mut guard = wr_write.lock().await;
                        if guard.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let mut inner = buf[..n].to_vec();
                    inner.push(APPLICATION_DATA);
                    let header = record_header(APPLICATION_DATA, inner.len() + 16);
                    // Hold the write state across encrypt +
                    // write + flush so a KeyUpdate response
                    // from the read task cannot interleave
                    // or jump the key rotation ahead of it.
                    let mut state = write_state_write.lock().await;
                    let Ok(cipher) =
                        suite.aead(&state.key, &state.iv, state.seq, &header, &inner, true)
                    else {
                        break;
                    };
                    state.seq += 1;
                    let mut record = Vec::with_capacity(header.len() + cipher.len());
                    record.extend_from_slice(&header);
                    record.extend_from_slice(&cipher);
                    let mut guard = wr_write.lock().await;
                    if guard.write_all(&record).await.is_err() {
                        break;
                    }
                    // Explicit flush before ack: the stream
                    // under the bridge is not always a bare
                    // socket — a detour HTTP/2 CONNECT (or
                    // ws/grpc transport) returns a duplex
                    // bridge whose write_all only copies into
                    // a buffer a task drains later. The ack
                    // promises the direct block reached the
                    // socket before raw bytes may follow, so
                    // flush whatever buffering exists.
                    if guard.flush().await.is_err() {
                        break;
                    }
                    drop(guard);
                    drop(state);
                    if let Some(splice) = &splice_write {
                        splice.ack_write(n as u64);
                    }
                }
            }
        }
        if splice_write.as_ref().is_some_and(|s| s.raw_write()) {
            let mut guard = wr_write.lock().await;
            let _ = guard.shutdown().await;
            return;
        }
        // close_notify alert (level warning, description 0).
        let inner = [1u8, 0, ALERT];
        let header = record_header(APPLICATION_DATA, inner.len() + 16);
        let state = write_state_write.lock().await;
        if let Ok(cipher) = suite.aead(&state.key, &state.iv, state.seq, &header, &inner, true) {
            let mut record = Vec::with_capacity(header.len() + cipher.len());
            record.extend_from_slice(&header);
            record.extend_from_slice(&cipher);
            let mut guard = wr_write.lock().await;
            let _ = guard.write_all(&record).await;
            let _ = guard.shutdown().await;
        }
    });
    let (mut server_key, mut server_iv) = server;
    let mut read_secret = read_secret;
    runtime::spawn_scoped(async move {
        let mut seq: u64 = 0;
        // Leftover bytes are post-handshake messages (e.g. a
        // NewSessionTicket or KeyUpdate sharing the Finished
        // record) already decrypted under the handshake keys;
        // a KeyUpdate there rotates the read keys before the
        // first application record.
        let mut pending = leftover_handshake;
        let mut handed_over: u64 = 0;
        'read: while let Ok(responses) = apply_post_handshake(
            suite,
            &mut pending,
            &mut read_secret,
            &mut server_key,
            &mut server_iv,
            &mut seq,
        ) {
            {
                for requested in responses {
                    if !requested {
                        continue;
                    }
                    if splice.as_ref().is_some_and(|s| s.raw_write()) {
                        break 'read;
                    }
                    let mut state = write_state.lock().await;
                    if state.secret.is_none() {
                        break 'read;
                    }
                    // KeyUpdate(update_not_requested).
                    let inner = [24u8, 0, 0, 1, 0, HANDSHAKE];
                    let header = record_header(APPLICATION_DATA, inner.len() + 16);
                    let Ok(cipher) =
                        suite.aead(&state.key, &state.iv, state.seq, &header, &inner, true)
                    else {
                        break 'read;
                    };
                    let mut record = Vec::with_capacity(header.len() + cipher.len());
                    record.extend_from_slice(&header);
                    record.extend_from_slice(&cipher);
                    let mut guard = wr.lock().await;
                    if guard.write_all(&record).await.is_err() || guard.flush().await.is_err() {
                        break 'read;
                    }
                    // Rotate only after the KeyUpdate is
                    // on the wire; records after it use
                    // the new keys from seq 0.
                    state.rotate(suite);
                }
            }
            if splice.as_ref().is_some_and(|s| s.raw_read()) {
                let mut raw = [0u8; 8192];
                loop {
                    match rd.read(&mut raw).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if app_wr.write_all(&raw[..n]).await.is_err() {
                                break;
                            }
                            handed_over += n as u64;
                            if let Some(splice) = &splice {
                                splice.diag_handed(handed_over);
                            }
                        }
                    }
                }
                break;
            }
            let mut header = [0u8; 5];
            if rd.read_exact(&mut header).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if len > MAX_PLAINTEXT + 2048 {
                break;
            }
            let mut payload = vec![0u8; len];
            if rd.read_exact(&mut payload).await.is_err() {
                break;
            }
            match header[0] {
                CHANGE_CIPHER_SPEC => continue,
                ALERT => break,
                APPLICATION_DATA => {
                    let Ok(plain) =
                        suite.aead(&server_key, &server_iv, seq, &header, &payload, false)
                    else {
                        break;
                    };
                    seq += 1;
                    let Ok((content, inner_type)) = strip_inner(&plain) else {
                        break;
                    };
                    match inner_type {
                        APPLICATION_DATA => {
                            if app_wr.write_all(content).await.is_err() {
                                break;
                            }
                            if let Some(splice) = &splice {
                                handed_over += content.len() as u64;
                                splice.diag_handed(handed_over);
                                splice.wait_acked(handed_over).await;
                            }
                        }
                        ALERT => break,
                        HANDSHAKE => {
                            // Post-handshake messages (NST /
                            // KeyUpdate, possibly fragmented or
                            // coalesced): buffer and parse at
                            // the top of the loop, where read
                            // keys rotate for the next record.
                            pending.extend_from_slice(content);
                        }
                        _ => break,
                    }
                }
                _ => break,
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

/// Decompress a CompressedCertificate body (RFC 8879):
/// algorithm u16, uncompressed_length u24, compressed
/// vec24. Only algorithms the hello advertised are
/// accepted; the decompressed Certificate body is capped
/// and its length must match exactly. Advertising follows
/// the parrot catalogue (batch 2): zlib (1), brotli (2)
/// and zstd (3) are all decodable here, so no advertised
/// algorithm can break the handshake.
pub(crate) fn decompress_certificate(
    body: &[u8],
    advertised: &[u16],
) -> Result<Vec<u8>, CoreError> {
    let mut r = Reader::new(body);
    let algorithm = r.u16()?;
    if !advertised.contains(&algorithm) {
        return Err(msg(format!(
            "tls13: CompressedCertificate algorithm {algorithm} was not advertised              (advertised: {advertised:?})"
        )));
    }
    let uncompressed_len = {
        let bytes = r.take(3)?;
        u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize
    };
    // Pre-authentication bound, in line with the server
    // flight cap above.
    if uncompressed_len > 512 * 1024 {
        return Err(msg(
            "tls13: CompressedCertificate uncompressed length too large",
        ));
    }
    let compressed = r.vec24()?;
    decompress_body(algorithm, compressed, uncompressed_len)
}

pub(crate) fn decompress_body(
    algorithm: u16,
    compressed: &[u8],
    uncompressed_len: usize,
) -> Result<Vec<u8>, CoreError> {
    use std::io::Read as _;
    let mut out = Vec::with_capacity(uncompressed_len);
    let read_result = match algorithm {
        1 => flate2::read::ZlibDecoder::new(compressed)
            .take(uncompressed_len as u64 + 1)
            .read_to_end(&mut out),
        2 => brotli::Decompressor::new(compressed, 4096)
            .take(uncompressed_len as u64 + 1)
            .read_to_end(&mut out),
        3 => match zstd::stream::read::Decoder::new(compressed) {
            Ok(decoder) => decoder
                .take(uncompressed_len as u64 + 1)
                .read_to_end(&mut out),
            Err(err) => Err(err),
        },
        other => {
            return Err(msg(format!(
                "tls13: CompressedCertificate algorithm {other} unsupported"
            )))
        }
    };
    read_result.map_err(|err| {
        msg(format!(
            "tls13: CompressedCertificate decompression failed (algorithm {algorithm}): {err}"
        ))
    })?;
    if out.len() != uncompressed_len {
        return Err(msg(format!(
            "tls13: CompressedCertificate length mismatch ({} != {uncompressed_len})",
            out.len()
        )));
    }
    Ok(out)
}

// TLS 1.2 full handshake, RFC 5246, 7627 and 8422. Keep our ClientHello,
// transcript, negotiation and record state. Only the PRF and AEAD use
// library primitives. No retry, resumption, ticket or renegotiation.
const LIMIT12: usize = 1 << 20;

async fn read12(stream: &mut BoxStream, encrypted: bool) -> Result<(u8, Vec<u8>), CoreError> {
    let mut h = [0; 5];
    stream
        .read_exact(&mut h)
        .await
        .map_err(|e| msg(format!("tls12 header: {e}")))?;
    let n = u16::from_be_bytes([h[3], h[4]]) as usize;
    if h[1..3] != [3, 3] || n == 0 || n > MAX_PLAINTEXT + if encrypted { 24 } else { 0 } {
        return Err(msg("tls12: invalid record version or length"));
    }
    let mut bytes = vec![0; n];
    stream
        .read_exact(&mut bytes)
        .await
        .map_err(|e| msg(format!("tls12 read: {e}")))?;
    Ok((h[0], bytes))
}

// Records may contain several handshake messages or a partial one.
async fn message12(stream: &mut BoxStream, pending: &mut Vec<u8>) -> Result<Vec<u8>, CoreError> {
    loop {
        if pending.len() >= 4 {
            let n = u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize + 4;
            if n > LIMIT12 {
                return Err(msg("tls12: handshake too large"));
            }
            if pending.len() >= n {
                return Ok(pending.drain(..n).collect());
            }
        }
        let (ty, p) = read12(stream, false).await?;
        match ty {
            HANDSHAKE => pending.extend_from_slice(&p),
            ALERT => return Err(alert_error("tls12 handshake", &p)),
            _ => return Err(msg("tls12: expected handshake")),
        }
    }
}

fn exhausted12(r: &Reader<'_>) -> Result<(), CoreError> {
    if r.pos != r.data.len() {
        return Err(msg("tls12: trailing handshake data"));
    }
    Ok(())
}

fn hello12<'a>(
    body: &'a [u8],
    shape: &Shape,
    client: &[u8],
) -> Result<(&'a [u8], &'static rustls::Tls12CipherSuite, Option<String>), CoreError> {
    use rustls::crypto::aws_lc_rs::cipher_suite::*;
    let mut r = Reader::new(body);
    if r.u16()? != 0x0303 {
        return Err(msg("tls12: invalid server version"));
    }
    let random = r.take(32)?;
    // RFC 8446 §4.1.3: a 1.3-capable server sets the 1.2 marker even
    // when we intentionally capped the ClientHello at 1.2.
    if random == HRR_RANDOM
        || (shape.versions.contains(&0x0304)
            && matches!(&random[24..], b"DOWNGRD\x01" | b"DOWNGRD\x00"))
    {
        return Err(msg("tls12: prohibited downgrade marker or HRR"));
    }
    let sid = r.vec8()?;
    if sid.len() > 32 || sid == &client[39..71] {
        return Err(msg("tls12: invalid or resumed session"));
    }
    let id = r.u16()?;
    if !shape.ciphers.contains(&id) || !shape.versions.contains(&0x0303) || r.u8()? != 0 {
        return Err(msg("tls12: unoffered suite, version or compression"));
    }
    let rustls::SupportedCipherSuite::Tls12(suite) = (match id {
        0xc02c => TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        0xc02b => TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        0xc02f => TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        0xc030 => TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        _ => return Err(msg("tls12: unsupported cipher suite")),
    }) else {
        return Err(msg("tls12: invalid suite provider"));
    };
    let mut offer = Reader::new(&client[38..]);
    offer.vec8()?;
    offer.vec16()?;
    offer.vec8()?;
    let mut extensions = Reader::new(offer.vec16()?);
    let mut offered = Vec::new();
    let mut protocols = Vec::new();
    while extensions.pos < extensions.data.len() {
        let id = extensions.u16()?;
        offered.push(id);
        let ext = extensions.vec16()?;
        if id == 16 {
            let mut list = Reader::new(ext);
            let mut names = Reader::new(list.vec16()?);
            exhausted12(&list)?;
            while names.pos < names.data.len() {
                protocols.push(names.vec8()?);
            }
        }
    }
    let mut ex = Reader::new(r.vec16()?);
    exhausted12(&r)?;
    let mut seen = Vec::new();
    let mut alpn = None;
    while ex.pos < ex.data.len() {
        let tag = ex.u16()?;
        let data = ex.vec16()?;
        if seen.contains(&tag) || !offered.contains(&tag) {
            return Err(msg("tls12: duplicate or unsolicited extension"));
        }
        seen.push(tag);
        match tag {
            0 | 23 if data.is_empty() => (),
            0xff01 if data == [0] => (),
            11 if !data.is_empty()
                && data[0] as usize + 1 == data.len()
                && data[1..].contains(&0) => {}
            16 => {
                let mut ext = Reader::new(data);
                let mut names = Reader::new(ext.vec16()?);
                let protocol = names.vec8()?;
                exhausted12(&names)?;
                exhausted12(&ext)?;
                if protocol.is_empty() || !protocols.contains(&protocol) {
                    return Err(msg("tls12: unoffered ALPN"));
                }
                alpn = Some(
                    std::str::from_utf8(protocol)
                        .map_err(|_| msg("tls12: invalid ALPN"))?
                        .to_owned(),
                );
            }
            _ => {
                return Err(msg(format!(
                    "tls12: unsupported or invalid ServerHello extension {tag}"
                )))
            }
        }
    }
    if !seen.contains(&23) || !seen.contains(&0xff01) {
        return Err(msg(
            "tls12: require EMS and secure renegotiation indication",
        ));
    }
    Ok((random, suite, alpn))
}

fn append12(dst: &mut Vec<u8>, typ: u8, body: &[u8]) -> Result<(), CoreError> {
    if body.len() > LIMIT12 {
        return Err(msg("tls12: outbound handshake too large"));
    }
    dst.push(typ);
    dst.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    dst.extend_from_slice(body);
    Ok(())
}

/// Select the configured identity only when the peer accepts its issuer.
/// A valid request with no matching CA gets an empty Certificate (RFC 5246 §7.4.6).
fn check_request12(body: &[u8], chain: Option<&[Vec<u8>]>) -> Result<bool, CoreError> {
    let mut r = Reader::new(body);
    let types = r.vec8()?;
    let algs = r.vec16()?;
    let issuers = r.vec16()?;
    exhausted12(&r)?;
    if types.is_empty() || algs.is_empty() || algs.len() % 2 != 0 {
        return Err(msg("tls12: malformed CertificateRequest"));
    }
    // Go SupportsCertificate compares RawIssuer on every certificate
    // in the chain. webpki omits the outer SEQUENCE. Keep only local
    // names and parse the entire peer vector, even after a match.
    let mut local = Vec::new();
    if let Some(chain) = chain {
        if !types.contains(&64) || !algs.as_chunks::<2>().0.contains(&[4, 3]) {
            return Err(msg("tls12: unsupported client certificate constraints"));
        }
        if issuers.is_empty() {
            return Ok(true);
        }
        for cert in chain {
            let der = rustls::pki_types::CertificateDer::from(cert.as_slice());
            let parsed = webpki::EndEntityCert::try_from(&der)
                .map_err(|_| msg("tls12: malformed client certificate"))?;
            local.push(rustls::DistinguishedName::in_sequence(parsed.issuer()));
        }
    }
    let mut ca = Reader::new(issuers);
    let mut matched = false;
    while ca.pos < ca.data.len() {
        let name = ca.vec16()?;
        if name.is_empty() {
            return Err(msg("tls12: empty CA name"));
        }
        matched = matched || local.iter().any(|issuer| issuer.as_ref() == name);
    }
    Ok(matched)
}

fn verify12(
    tls: &TlsOptions,
    server: &str,
    roots: &[Vec<u8>],
    body: &[u8],
) -> Result<(Vec<u8>, crate::tls_dispatch::VerificationOutcome), CoreError> {
    use crate::tls_dispatch::VerificationOutcome;
    let mut r = Reader::new(body);
    let mut chain = Reader::new(r.vec24()?);
    exhausted12(&r)?;
    let mut certs = Vec::new();
    while chain.pos < chain.data.len() {
        let cert = chain.vec24()?;
        if cert.is_empty() || certs.len() >= 64 {
            return Err(msg("tls12: invalid certificate list"));
        }
        certs.push(cert.to_vec());
    }
    if certs.is_empty() {
        return Err(msg("tls12: missing server certificate"));
    }
    let pins = decode_pins(&tls.certificate_sha256)?;
    let spki = decode_pins(&tls.certificate_public_key_sha256)?;
    let mut outcome = VerificationOutcome::Verified;
    if !pins.is_empty() || !spki.is_empty() {
        verify_pinned(&pins, &spki, &certs)?;
    } else if !tls.certificate_pin_sha256.is_empty() {
        verify_certificate_pin(tls, server, &certs)?;
    } else if tls.insecure {
        outcome = VerificationOutcome::InsecureSkipped;
    } else {
        verify_chain(tls, server, &certs, roots)?;
    }
    Ok((certs.remove(0), outcome))
}

fn exchange12(
    body: &[u8],
    suite: &rustls::Tls12CipherSuite,
    leaf: &[u8],
    shape: &Shape,
    cr: &[u8],
    sr: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let mut r = Reader::new(body);
    if r.u8()? != 3 {
        return Err(msg("tls12: expected named curve"));
    }
    let group = r.u16()?;
    let point = r.vec8()?;
    let params = &body[..r.pos];
    let scheme = r.u16()?;
    let sig = r.vec16()?;
    exhausted12(&r)?;
    if !shape.groups.contains(&group)
        || !matches!(group, 29 | 23 | 24)
        || (group == 23 && (point.len() != 65 || point[0] != 4))
        || (group == 24 && (point.len() != 97 || point[0] != 4))
        || !shape.sigalgs.contains(&scheme)
        || !suite.sign.contains(&rustls::SignatureScheme::from(scheme))
        || !matches!(
            scheme,
            0x0403 | 0x0503 | 0x0804 | 0x0805 | 0x0806 | 0x0401 | 0x0501 | 0x0601
        )
    {
        return Err(msg("tls12: unsupported group or server signature scheme"));
    }
    // Proof of possession is mandatory even under explicit insecure or pins.
    let der = rustls::pki_types::CertificateDer::from(leaf);
    let ee = webpki::EndEntityCert::try_from(&der).map_err(|_| msg("tls12: malformed leaf"))?;
    let signed = [cr, sr, params].concat();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let valid = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(id, _)| *id == rustls::SignatureScheme::from(scheme))
        .is_some_and(|(_, algs)| {
            algs.iter()
                .any(|alg| ee.verify_signature(*alg, &signed, sig).is_ok())
        });
    if !valid {
        return Err(msg("tls12: invalid ServerKeyExchange signature"));
    }
    let share = gen_key_share_with_x25519(group, None)?;
    let mut ckx = vec![share.public.len() as u8];
    ckx.extend_from_slice(&share.public);
    Ok((ckx, share.agree(point)?))
}

// RFC 5288. Each direction has its own 4-byte salt and sequence number.
// Check the provider's confidentiality limit before consuming a nonce.
struct Records12 {
    key: ring::aead::LessSafeKey,
    salt: [u8; 4],
    seq: u64,
    limit: u64,
}
impl Records12 {
    fn new(key: &[u8], salt: &[u8], limit: u64) -> Result<Self, CoreError> {
        use ring::aead::*;
        let alg = if key.len() == 32 {
            &AES_256_GCM
        } else {
            &AES_128_GCM
        };
        let key = UnboundKey::new(alg, key).map_err(|_| msg("tls12: invalid AEAD key"))?;
        Ok(Self {
            key: LessSafeKey::new(key),
            salt: salt.try_into().map_err(|_| msg("tls12: bad salt"))?,
            seq: 0,
            limit,
        })
    }
    fn params(
        &mut self,
        ty: u8,
        n: usize,
        explicit: &[u8],
    ) -> std::io::Result<(ring::aead::Nonce, ring::aead::Aad<[u8; 13]>)> {
        if self.seq >= self.limit || n > MAX_PLAINTEXT {
            return Err(invalid12());
        }
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.salt);
        nonce[4..].copy_from_slice(explicit);
        let mut aad = [0; 13];
        aad[..8].copy_from_slice(&self.seq.to_be_bytes());
        aad[8..].copy_from_slice(&record_header(ty, n));
        self.seq += 1;
        Ok((
            ring::aead::Nonce::assume_unique_for_key(nonce),
            ring::aead::Aad::from(aad),
        ))
    }
    fn seal(&mut self, ty: u8, body: &[u8]) -> std::io::Result<Vec<u8>> {
        let explicit = self.seq.to_be_bytes();
        let (nonce, aad) = self.params(ty, body.len(), &explicit)?;
        let mut out = record_header(ty, body.len() + 24).to_vec();
        out.extend_from_slice(&explicit);
        out.extend_from_slice(body);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, aad, &mut out[13..])
            .map_err(|_| invalid12())?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }
    fn open(&mut self, ty: u8, mut payload: Vec<u8>) -> std::io::Result<Vec<u8>> {
        if payload.len() < 24 {
            return Err(invalid12());
        }
        let (nonce, aad) = self.params(ty, payload.len() - 24, &payload[..8])?;
        let plaintext = self
            .key
            .open_in_place(nonce, aad, &mut payload[8..])
            .map_err(|_| invalid12())?;
        Ok(plaintext.to_vec())
    }
}
fn invalid12() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "tls12: invalid or unauthenticated record",
    )
}

#[allow(clippy::too_many_arguments)]
async fn finish12(
    mut stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    roots: &[Vec<u8>],
    client: Option<&(Vec<Vec<u8>>, Vec<u8>)>,
    shape: &Shape,
    mut log: Vec<u8>,
    first: Vec<u8>,
    mut pending: Vec<u8>,
) -> Result<(BoxStream, crate::tls_dispatch::NegotiatedTls), CoreError> {
    let (sr, suite, alpn) = hello12(&first[4..], shape, &log)?;
    let cr = log[6..38].to_vec();
    log.extend_from_slice(&first);
    let cert = message12(&mut stream, &mut pending).await?;
    if cert[0] != 11 {
        return Err(msg("tls12: expected Certificate"));
    }
    let (leaf, verification) = verify12(tls, server, roots, &cert[4..])?;
    log.extend_from_slice(&cert);
    let ske = message12(&mut stream, &mut pending).await?;
    if ske[0] != 12 {
        return Err(msg("tls12: expected ServerKeyExchange"));
    }
    let (ckx, shared) = exchange12(&ske[4..], suite, &leaf, shape, &cr, sr)?;
    log.extend_from_slice(&ske);
    let mut done = message12(&mut stream, &mut pending).await?;
    let requested = done[0] == 13;
    let mut identity = None;
    if requested {
        if check_request12(&done[4..], client.map(|(certs, _)| certs.as_slice()))? {
            identity = client;
        }
        log.extend_from_slice(&done);
        done = message12(&mut stream, &mut pending).await?;
    }
    if done != [14, 0, 0, 0] || !pending.is_empty() {
        return Err(msg("tls12: expected ServerHelloDone"));
    }
    log.extend_from_slice(&done);
    let start = log.len();
    if requested {
        let mut chain = vec![0; 3];
        if let Some((certs, _)) = identity {
            for c in certs {
                if c.is_empty() || chain.len() + 3 + c.len() > LIMIT12 {
                    return Err(msg("tls12: invalid client certificate length"));
                }
                chain.extend_from_slice(&(c.len() as u32).to_be_bytes()[1..]);
                chain.extend_from_slice(c);
            }
        }
        let n = (chain.len() - 3) as u32;
        chain[..3].copy_from_slice(&n.to_be_bytes()[1..]);
        append12(&mut log, 11, &chain)?;
    }
    append12(&mut log, 16, &ckx)?;
    let hash = |data: &[u8]| suite.common.hash_provider.hash(data);
    let prf = suite.prf_provider;
    let mut master = [0; 48];
    prf.for_secret(
        &mut master,
        &shared,
        b"extended master secret",
        hash(&log).as_ref(),
    );
    if let Some((certs, key)) = identity {
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.clone());
        let cert = rustls::sign::CertifiedKey::from_der(
            certs.iter().cloned().map(Into::into).collect(),
            key.into(),
            &rustls::crypto::aws_lc_rs::default_provider(),
        )
        .map_err(|_| msg("tls12: invalid or mismatched client key"))?;
        let signer = cert
            .key
            .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or_else(|| msg("tls12: unsupported client key"))?;
        let sig = signer
            .sign(&log)
            .map_err(|_| msg("tls12: client signing failed"))?;
        let mut cv = vec![4, 3];
        cv.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        cv.extend_from_slice(&sig);
        append12(&mut log, 15, &cv)?;
    }
    let k = suite.aead_alg.key_block_shape().enc_key_len;
    let mut keys = vec![0; 2 * k + 8];
    prf.for_secret(&mut keys, &master, b"key expansion", &[sr, &cr].concat());
    let limit = suite.common.confidentiality_limit;
    let mut tx = Records12::new(&keys[..k], &keys[2 * k..2 * k + 4], limit)?;
    let mut rx = Records12::new(&keys[k..2 * k], &keys[2 * k + 4..], limit)?;
    let mut flight = Vec::new();
    for chunk in log[start..].chunks(MAX_PLAINTEXT) {
        flight.extend_from_slice(&record_header(HANDSHAKE, chunk.len()));
        flight.extend_from_slice(chunk);
    }
    flight.extend_from_slice(&[CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]);
    let mut verify = [0; 12];
    prf.for_secret(
        &mut verify,
        &master,
        b"client finished",
        hash(&log).as_ref(),
    );
    let pos = log.len();
    append12(&mut log, 20, &verify)?;
    flight.extend_from_slice(
        &tx.seal(HANDSHAKE, &log[pos..])
            .map_err(|e| msg(e.to_string()))?,
    );
    stream
        .write_all(&flight)
        .await
        .map_err(|e| msg(format!("tls12 write: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| msg(format!("tls12 flush: {e}")))?;
    let (ty, ccs) = read12(&mut stream, false).await?;
    if ty == ALERT {
        return Err(alert_error("tls12 before CCS", &ccs));
    }
    if ty != CHANGE_CIPHER_SPEC || ccs != [1] {
        return Err(msg("tls12: expected ChangeCipherSpec"));
    }
    let mut finished = Vec::new();
    while finished.len() < 16 {
        let (ty, bytes) = read12(&mut stream, true).await?;
        let part = rx.open(ty, bytes).map_err(|e| msg(e.to_string()))?;
        if ty != HANDSHAKE || part.is_empty() {
            return Err(msg("tls12: expected encrypted Finished"));
        }
        finished.extend_from_slice(&part);
    }
    prf.for_secret(
        &mut verify,
        &master,
        b"server finished",
        hash(&log).as_ref(),
    );
    if finished.len() != 16 || finished[..4] != [20, 0, 0, 12] || finished[4..] != verify {
        return Err(msg("tls12: server Finished verification failed"));
    }
    let result = crate::tls_dispatch::NegotiatedTls {
        version: crate::tls_dispatch::TlsVersion::V12,
        alpn,
        verification,
        cipher: Some(format!("{:?}", suite.common.suite)),
    };
    Ok((Box::pin(Stream12::new(stream, tx, rx)), result))
}

// Direct, bounded record I/O. Authentication failures and truncated EOF
// propagate to the caller instead of appearing as a clean end of stream.
use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct Stream12 {
    inner: BoxStream,
    tx: Records12,
    rx: Records12,
    wire: Vec<u8>,
    have: usize,
    plain: Vec<u8>,
    pos: usize,
    out: Vec<u8>,
    sent: usize,
    eof: bool,
    closing: bool,
    failed: bool,
}
impl Stream12 {
    fn new(inner: BoxStream, tx: Records12, rx: Records12) -> Self {
        Self {
            inner,
            tx,
            rx,
            wire: vec![0; 5],
            have: 0,
            plain: Vec::new(),
            pos: 0,
            out: Vec::new(),
            sent: 0,
            eof: false,
            closing: false,
            failed: false,
        }
    }
    fn drain_wire(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.out.len() {
            let n = ready!(self.inner.as_mut().poll_write(cx, &self.out[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.sent = 0;
        self.out.clear();
        Poll::Ready(Ok(()))
    }
    fn receive(&mut self, cx: &mut Context<'_>, dst: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 || self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.pos < self.plain.len() {
                let n = dst.remaining().min(self.plain.len() - self.pos);
                dst.put_slice(&self.plain[self.pos..self.pos + n]);
                self.pos += n;
                return Poll::Ready(Ok(()));
            }
            while self.have < self.wire.len() {
                let mut buf = ReadBuf::new(&mut self.wire[self.have..]);
                ready!(self.inner.as_mut().poll_read(cx, &mut buf))?;
                let n = buf.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                self.have += n;
            }
            if self.have == 5 {
                let n = u16::from_be_bytes([self.wire[3], self.wire[4]]) as usize;
                if self.wire[1..3] != [3, 3] || !(24..=MAX_PLAINTEXT + 24).contains(&n) {
                    return Poll::Ready(Err(invalid12()));
                }
                self.wire.resize(n + 5, 0);
                continue;
            }
            let ty = self.wire[0];
            self.plain = self.rx.open(ty, self.wire.split_off(5))?;
            self.have = 0;
            self.pos = 0;
            match ty {
                APPLICATION_DATA => (),
                ALERT if self.plain == [1, 0] => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                _ => return Poll::Ready(Err(invalid12())),
            }
        }
    }
}
impl AsyncRead for Stream12 {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.failed {
            return Poll::Ready(Err(invalid12()));
        }
        // A caller may read immediately after write_all without flushing.
        if !s.out.is_empty() {
            ready!(s.drain_wire(cx))?;
        }
        let res = s.receive(cx, dst);
        if matches!(res, Poll::Ready(Err(_))) {
            s.failed = true;
        }
        res
    }
}
impl AsyncWrite for Stream12 {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.failed || s.closing || s.eof {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(s.drain_wire(cx))?;
        let n = buf.len().min(MAX_PLAINTEXT);
        if n > 0 {
            s.out = s.tx.seal(APPLICATION_DATA, &buf[..n])?;
            if let Poll::Ready(Err(e)) = s.drain_wire(cx) {
                s.failed = true;
                return Poll::Ready(Err(e));
            }
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.failed {
            return Poll::Ready(Err(invalid12()));
        }
        ready!(s.drain_wire(cx))?;
        s.inner.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if !s.failed {
            ready!(s.drain_wire(cx))?;
            if !s.closing {
                s.closing = true;
                s.out = s.tx.seal(ALERT, &[1, 0])?;
                ready!(s.drain_wire(cx))?;
            }
        }
        s.inner.as_mut().poll_shutdown(cx)
    }
}

#[cfg(test)]
mod server_hello_tests {
    use super::*;

    async fn receive(records: &[(u8, &[u8])]) -> Result<(u8, Vec<u8>), CoreError> {
        let (mut wire, peer) = tokio::io::duplex(256);
        let mut stream: BoxStream = Box::pin(peer);
        for (ty, body) in records {
            wire.write_all(&record_header(*ty, body.len()))
                .await
                .unwrap();
            wire.write_all(body).await.unwrap();
        }
        drop(wire);
        read_server_hello(&mut stream, true).await
    }

    #[tokio::test]
    async fn batch99_fragmented_server_hello_envelope() {
        // Exercise only the framing layer. Parsing and authentication
        // remain mandatory in the caller.
        let hello = [2, 0, 0, 3, 1, 2, 3];
        for cut in 1..hello.len() {
            let (_, body) = receive(&[(HANDSHAKE, &hello[..cut]), (HANDSHAKE, &hello[cut..])])
                .await
                .unwrap();
            assert_eq!(body, hello);
        }
        assert_eq!(
            receive(&[(HANDSHAKE, &hello[..2]), (ALERT, &[2, 40])])
                .await
                .unwrap()
                .0,
            ALERT
        );
        for bad in [
            &[][..],
            &[2, 1, 0, 1],
            &[2, 0, 0, 0, 1],
            &[2, 0],
            &[1, 0, 0, 0],
        ] {
            assert!(receive(&[(HANDSHAKE, bad)]).await.is_err());
        }
        for other in [CHANGE_CIPHER_SPEC, APPLICATION_DATA] {
            assert!(receive(&[(HANDSHAKE, &hello[..3]), (other, &[1])])
                .await
                .is_err());
        }
    }
}

#[cfg(test)]
mod u3_tests {
    use super::*;

    // Drive the public entry point from a parsed outbound. Only ephemeral
    // trust material is filled in after parsing. No network or key files.
    async fn check_profile(
        profile: &str,
        fields: &str,
        server_max: &str,
        alpn: &str,
        mtls: Option<bool>,
    ) {
        let cfg = option::parse(&format!(r#"{{"outbounds":[{{"type":"trojan","server":"localhost","server_port":443,
            "tls":{{"enabled":true,"utls":{{"enabled":true,"fingerprint":"{profile}"}}{fields}}}}}]}}"#)).unwrap();
        let option::OutboundKind::Trojan {
            tls: Some(mut tls), ..
        } = cfg.outbounds.into_iter().next().unwrap().kind
        else {
            panic!("missing TLS")
        };
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut server = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            min_version: "1.2".into(),
            max_version: server_max.into(),
            ..Default::default()
        };
        tls.certificate = server.certificate.clone();
        if let Some(matching) = mtls {
            let (root, root_key) = test_ca("root");
            let key = rcgen::KeyPair::generate().unwrap();
            let client = rcgen::CertificateParams::new(vec![])
                .unwrap()
                .signed_by(&key, &root, &root_key)
                .unwrap();
            tls.client_certificate = vec![client.pem()];
            tls.client_key = vec![key.serialize_pem()];
            server.client_authentication = if matching {
                "require-and-verify"
            } else {
                "verify-if-given"
            }
            .into();
            server.client_certificate = if matching {
                vec![server.certificate[0].clone(), root.pem()]
            } else {
                server.certificate.clone()
            };
        }
        let config = crate::tls::tls_server_config(&server, &[alpn]).unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let (result, peer) = tokio::join!(
            crate::tls::tls_wrap_alpn(Box::pin(a), &tls, "localhost"),
            tokio_rustls::TlsAcceptor::from(config).accept(b)
        );
        let (mut socket, negotiated) = result.unwrap();
        let mut peer = peer.unwrap();
        let session = peer.get_ref().1;
        let expected = if tls.max_version == "1.2" || server_max == "1.2" {
            rustls::ProtocolVersion::TLSv1_2
        } else {
            rustls::ProtocolVersion::TLSv1_3
        };
        assert_eq!(session.protocol_version(), Some(expected));
        assert!(session.negotiated_cipher_suite().is_some());
        assert_eq!(session.alpn_protocol(), Some(alpn.as_bytes()));
        assert_eq!(negotiated.as_deref(), Some(alpn));
        assert_eq!(
            session.peer_certificates().is_some_and(|c| !c.is_empty()),
            mtls == Some(true)
        );
        socket.write_all(b"ok").await.unwrap();
        socket.flush().await.unwrap();
        let mut reply = [0; 2];
        peer.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
    }

    #[tokio::test]
    async fn p1_t01_capped_client_with_dual_server() {
        check_profile(
            "firefox",
            r#","max_version":"1.2","alpn":["h2"]"#,
            "1.3",
            "h2",
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn p1_t02_implicit_and_custom_alpn() {
        for profile in ["firefox", "safari"] {
            check_profile(profile, "", "1.2", "h2", None).await;
            check_profile(profile, "", "1.3", "h2", None).await;
            check_profile(profile, r#","alpn":["test/1"]"#, "1.3", "test/1", None).await;
            check_profile(profile, r#","alpn":["test/1"]"#, "1.2", "test/1", None).await;
            check_profile(
                profile,
                r#","max_version":"1.2","alpn":["test/1"]"#,
                "1.2",
                "test/1",
                None,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn p1_t03_client_identity_matches_issuer_hints() {
        for matching in [true, false] {
            check_profile(
                "safari",
                r#","max_version":"1.2","alpn":["h2"]"#,
                "1.2",
                "h2",
                Some(matching),
            )
            .await;
        }
    }

    #[tokio::test]
    async fn batch135_tls12_verified_http() {
        for (name, alpn, max) in [
            ("firefox", "h2", "1.2"),
            ("safari", "http/1.1", "1.2"),
            ("firefox", "h2", "1.3"),
            ("safari", "h2", "1.2"),
        ] {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let server = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                min_version: "1.2".into(),
                max_version: "1.2".into(),
                ..Default::default()
            };
            let options = TlsOptions {
                enabled: true,
                server_name: Some("localhost".into()),
                certificate: server.certificate.clone(),
                alpn: vec!["h2".into(), "http/1.1".into()],
                max_version: max.into(),
                utls: Some(common::UtlsOptions {
                    enabled: true,
                    fingerprint: name.into(),
                }),
                ..Default::default()
            };
            let config = crate::tls::tls_server_config(&server, &[alpn]).unwrap();
            let (a, b) = tokio::io::duplex(65536);
            let peer = tokio::spawn(async move {
                let mut socket = tokio_rustls::TlsAcceptor::from(config)
                    .accept(b)
                    .await
                    .unwrap();
                let tls = socket.get_ref().1;
                assert_eq!(
                    tls.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_2)
                );
                assert!(matches!(
                    u16::from(tls.negotiated_cipher_suite().unwrap().suite()),
                    0xc02b | 0xc02c
                ));
                assert_eq!(tls.alpn_protocol(), Some(alpn.as_bytes()));
                let mut data = [0; 4];
                socket.read_exact(&mut data).await.unwrap();
                socket.write_all(&data).await.unwrap();
                socket.flush().await.unwrap();
            });
            let (mut socket, negotiated) =
                crate::tls::tls_wrap_alpn(Box::pin(a), &options, "localhost")
                    .await
                    .unwrap();
            assert_eq!(negotiated.as_deref(), Some(alpn));
            socket.write_all(b"test").await.unwrap();
            socket.flush().await.unwrap();
            let mut reply = [0; 4];
            socket.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"test");
            peer.await.unwrap();
        }
    }

    #[test]
    fn eligibility_and_version_guards() {
        let mut t = TlsOptions {
            enabled: true,
            alpn: vec!["http/1.1".into()],
            utls: Some(common::UtlsOptions {
                enabled: true,
                fingerprint: "firefox".into(),
            }),
            ..Default::default()
        };
        let resolve = |t: &TlsOptions| {
            crate::tls_dispatch::resolve(
                t,
                "example.test",
                &crate::tls_dispatch::ResolveContext::tcp(false),
            )
        };
        use crate::tls_dispatch::TlsVersion::*;
        assert_eq!(resolve(&t).unwrap().offered_versions, [V13, V12]);
        assert!(!crate::tls_dispatch::handwritten_tls12(&t, true));
        t.min_version = "1.3".into();
        assert_eq!(resolve(&t).unwrap().offered_versions, [V13]);
        t.min_version.clear();
        t.max_version = "1.2".into();
        assert_eq!(resolve(&t).unwrap().offered_versions, [V12]);
        t.max_version.clear();
        t.alpn.clear();
        assert_eq!(resolve(&t).unwrap().offered_versions, [V13, V12]);
        t.alpn.push("http/1.1".into());
        for name in ["ios", "android", "360", "random", "randomized"] {
            t.utls.as_mut().unwrap().fingerprint = name.into();
            assert!(!crate::tls_dispatch::handwritten_tls12(&t, false));
        }
    }

    fn test_ca(name: &str) -> (rcgen::Certificate, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        (params.self_signed(&key).unwrap(), key)
    }

    #[test]
    fn p1_t03_request_checks_the_whole_list_and_chain() {
        let (root, key) = test_ca("root");
        let inter_key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "intermediate");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let inter = params.signed_by(&inter_key, &root, &key).unwrap();
        let leaf = rcgen::CertificateParams::new(vec![])
            .unwrap()
            .signed_by(&rcgen::KeyPair::generate().unwrap(), &inter, &inter_key)
            .unwrap();
        let chain = [leaf.der().to_vec(), inter.der().to_vec()];
        let mut pool = rustls::RootCertStore::empty();
        pool.add(root.der().clone()).unwrap();
        let mut names = Vec::new();
        for dn in pool.subjects() {
            names.extend_from_slice(&(dn.as_ref().len() as u16).to_be_bytes());
            names.extend_from_slice(dn.as_ref());
        }
        let request = |names: &[u8]| {
            let mut req = vec![1, 64, 0, 2, 4, 3];
            req.extend_from_slice(&(names.len() as u16).to_be_bytes());
            req.extend_from_slice(names);
            req
        };
        assert!(check_request12(&request(&names), Some(&chain)).unwrap());
        assert!(!check_request12(&request(&names), Some(&chain[..1])).unwrap());
        assert!(!check_request12(&request(&names), None).unwrap());
        for tail in [&[0, 0][..], &[0, 2, 1], &[0]] {
            let mut bad = names.clone();
            bad.extend_from_slice(tail);
            assert!(check_request12(&request(&bad), Some(&chain)).is_err());
            assert!(check_request12(&request(&bad), None).is_err());
        }
    }

    #[test]
    fn batch100_first_and_retry_record_lengths() {
        for minor in [1, 3] {
            let mut bytes = vec![0; MAX_PLAINTEXT];
            let record = hello_record(&bytes, minor).unwrap();
            assert_eq!(&record[..5], &[HANDSHAKE, 3, minor, 64, 0]);
            bytes.push(0);
            assert!(hello_record(&bytes, minor).is_err());
        }
    }

    #[test]
    fn server_hello_and_request_guards() {
        let mut options = TlsOptions {
            enabled: true,
            alpn: vec!["http/1.1".into()],
            ..Default::default()
        };
        options.utls = Some(common::UtlsOptions {
            enabled: true,
            fingerprint: "safari".into(),
        });
        let shape = select_shape(&options, false);
        let (hello, _) = build_client_hello(&options, "example.test", &shape, &[], &[9; 32]);
        let check = |extra: &[u8], marker: Option<&[u8]>| {
            let mut b = vec![3, 3];
            b.extend_from_slice(&[0; 32]);
            if let Some(m) = marker {
                b[26..34].copy_from_slice(m);
            }
            b.extend_from_slice(&[0, 0xc0, 0x2c, 0]);
            b.extend_from_slice(&((9 + extra.len()) as u16).to_be_bytes());
            b.extend_from_slice(&[0, 23, 0, 0, 255, 1, 0, 1, 0]);
            b.extend_from_slice(extra);
            hello12(&b, &shape, &hello).is_ok()
        };
        assert!(check(&[], None));
        assert!(!check(&[], Some(b"DOWNGRD\x01")));
        assert!(!check(&[], Some(b"DOWNGRD\x00")));
        assert!(!check(&[0, 43, 0, 2, 3, 4], None));
        assert!(!check(&[0, 23, 0, 0], None));
        assert!(!check(&[0, 16, 0, 5, 0, 3, 2, b'h', b'2'], None));
        assert!(check_request12(&[1, 64, 0, 2, 4, 3, 0, 0], Some(&[])).unwrap());
        assert!(check_request12(&[1, 1, 0, 2, 4, 1, 0, 0], Some(&[])).is_err());
        assert!(check_request12(&[1, 64, 0, 2, 4, 3, 0, 0, 0], None).is_err());
    }

    fn records() -> Records12 {
        Records12::new(&[0; 32], &[0; 4], 2).unwrap()
    }
    #[test]
    fn authenticated_record_bounds() {
        let mut tx = records();
        let mut rx = records();
        let packet = tx.seal(APPLICATION_DATA, b"sample").unwrap();
        assert_eq!(
            rx.open(APPLICATION_DATA, packet[5..].to_vec()).unwrap(),
            b"sample"
        );
        assert!(rx.open(APPLICATION_DATA, packet[5..].to_vec()).is_err());
        assert!(records().open(ALERT, packet[5..].to_vec()).is_err());
        let mut broken = packet[5..].to_vec();
        broken[8] ^= 1;
        assert!(records().open(APPLICATION_DATA, broken).is_err());
        assert!(tx.seal(APPLICATION_DATA, &[0; MAX_PLAINTEXT]).is_ok());
        assert!(tx.seal(APPLICATION_DATA, &[]).is_err());
        assert!(records().open(APPLICATION_DATA, vec![0; 23]).is_err());
    }

    #[tokio::test]
    async fn fragmented_messages_and_authenticated_eof() {
        let (mut wire, peer) = tokio::io::duplex(256);
        let mut stream: BoxStream = Box::pin(peer);
        wire.write_all(&[22, 3, 3, 0, 2, 11, 0, 22, 3, 3, 0, 7, 0, 1, 7, 14, 0, 0, 0])
            .await
            .unwrap();
        let mut pending = Vec::new();
        assert_eq!(
            message12(&mut stream, &mut pending).await.unwrap(),
            [11, 0, 0, 1, 7]
        );
        assert_eq!(
            message12(&mut stream, &mut pending).await.unwrap(),
            [14, 0, 0, 0]
        );
        let mut peer = Stream12::new(stream, records(), records());
        let mut remote = records();
        wire.write_all(&remote.seal(APPLICATION_DATA, b"ok").unwrap())
            .await
            .unwrap();
        wire.write_all(&remote.seal(ALERT, &[1, 0]).unwrap())
            .await
            .unwrap();
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"ok");
        let (wire, peer) = tokio::io::duplex(32);
        drop(wire);
        let mut peer = Stream12::new(Box::pin(peer), records(), records());
        assert_eq!(
            peer.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
