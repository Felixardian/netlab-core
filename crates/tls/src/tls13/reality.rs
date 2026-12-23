//! Split from `tls13.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

/// REALITY mask/auth failure classification (diagnostic
/// only). Client classes describe what answered instead of
/// a REALITY server; server classes describe why a
/// ClientHello was diverted to the dest (mask). The class
/// is recorded in a process-wide counter and appended to
/// the internal error as `[class=...]`; it is never sent
/// to the peer, so mask behaviour is unchanged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RealityFailure {
    /// Client: leaf is not an ed25519 REALITY cert at all —
    /// the dest/mask site (or a plain TLS server) answered,
    /// i.e. auth was rejected/diverted upstream.
    MaskFallback,
    /// Client: ed25519 leaf present but its signature is
    /// not HMAC-SHA512(authKey, publicKey) — a forged or
    /// mismatched REALITY cert (wrong short_id/time instead
    /// divert to the mask and surface as MaskFallback).
    AuthMismatch,
    /// Client: leaf certificate does not parse as DER
    /// certificate parts.
    CertMalformed,
    /// Client: REALITY verification failed and the normal
    /// chain+name verification failed too.
    ChainInvalid,
    /// Client: Finished arrived without CertificateVerify
    /// and without REALITY verification.
    MissingCertificateVerify,
    /// Client: empty certificate list under REALITY.
    EmptyCertificate,
    /// Server: no x25519 / X25519MLKEM768 share to derive
    /// the auth key from.
    NoAuthShare,
    /// Server: ECDH shared secret is all zero (small-order
    /// peer share).
    ZeroSharedSecret,
    /// Server: SNI does not match the configured server_name.
    SniMismatch,
    /// Server: session_id is not the 32-byte sealed form.
    SessionIdLength,
    /// Server: session_id AEAD open failed (probe, wrong
    /// key, or tampered hello).
    SessionIdDecrypt,
    /// Server: sealed timestamp outside max_time_difference.
    TimeSkew,
    /// Server: sealed short_id not in the configured list.
    ShortIdMismatch,
    /// Server: dest answered HelloRetryRequest instead of
    /// a final ServerHello to mirror.
    DestHelloRetryRequest,
    /// Server: dest ServerHello unreadable / not handshake /
    /// unparseable.
    DestServerHelloInvalid,
    /// Server: dest selected a group the client did not
    /// offer a share for (or the share is unusable).
    DestShareMissing,
    /// Server: dest selected a group this server cannot
    /// complete (not x25519 / X25519MLKEM768).
    DestGroupUnsupported,
}

impl RealityFailure {
    pub fn label(self) -> &'static str {
        match self {
            Self::MaskFallback => "mask-fallback",
            Self::AuthMismatch => "auth-mismatch",
            Self::CertMalformed => "cert-malformed",
            Self::ChainInvalid => "chain-invalid",
            Self::MissingCertificateVerify => "missing-certificate-verify",
            Self::EmptyCertificate => "empty-certificate",
            Self::NoAuthShare => "no-auth-share",
            Self::ZeroSharedSecret => "zero-shared-secret",
            Self::SniMismatch => "sni-mismatch",
            Self::SessionIdLength => "session-id-length",
            Self::SessionIdDecrypt => "session-id-decrypt",
            Self::TimeSkew => "time-skew",
            Self::ShortIdMismatch => "short-id-mismatch",
            Self::DestHelloRetryRequest => "dest-hello-retry-request",
            Self::DestServerHelloInvalid => "dest-server-hello-invalid",
            Self::DestShareMissing => "dest-share-missing",
            Self::DestGroupUnsupported => "dest-group-unsupported",
        }
    }

    const ALL: [Self; 17] = [
        Self::MaskFallback,
        Self::AuthMismatch,
        Self::CertMalformed,
        Self::ChainInvalid,
        Self::MissingCertificateVerify,
        Self::EmptyCertificate,
        Self::NoAuthShare,
        Self::ZeroSharedSecret,
        Self::SniMismatch,
        Self::SessionIdLength,
        Self::SessionIdDecrypt,
        Self::TimeSkew,
        Self::ShortIdMismatch,
        Self::DestHelloRetryRequest,
        Self::DestServerHelloInvalid,
        Self::DestShareMissing,
        Self::DestGroupUnsupported,
    ];

    pub(crate) fn index(self) -> usize {
        Self::ALL.iter().position(|c| *c == self).unwrap()
    }
}

pub(crate) static REALITY_FAILURE_COUNTS: [std::sync::atomic::AtomicU64; 17] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 17];

/// Count one classified REALITY failure (diagnostic only).
pub fn record_reality_failure(class: RealityFailure) {
    REALITY_FAILURE_COUNTS[class.index()].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Process-wide REALITY failure counts by class label,
/// nonzero classes only, in declaration order.
pub fn reality_failure_counts() -> Vec<(&'static str, u64)> {
    RealityFailure::ALL
        .iter()
        .filter_map(|class| {
            let count =
                REALITY_FAILURE_COUNTS[class.index()].load(std::sync::atomic::Ordering::Relaxed);
            (count > 0).then_some((class.label(), count))
        })
        .collect()
}

/// Classify a leaf certificate under REALITY auth:
/// `(verified, failure class when not verified)`.
pub(crate) fn classify_reality_cert(
    cert: &[u8],
    auth_key: &[u8],
) -> (bool, Option<RealityFailure>) {
    match cert_parts(cert) {
        None => (false, Some(RealityFailure::CertMalformed)),
        Some((_, _, None)) => (false, Some(RealityFailure::MaskFallback)),
        Some((_, signature, Some(ed_pub))) => {
            if hmac::<sha2::Sha512>(auth_key, &ed_pub, 128) == signature {
                (true, None)
            } else {
                (false, Some(RealityFailure::AuthMismatch))
            }
        }
    }
}

// ---- REALITY server (metacubex/utls reality.go RealityServer,
// official common/tls/reality_server.go) ----
//
// Mirror design: the ClientHello is forwarded verbatim to the
// handshake destination; its ServerHello determines suite/group
// and record shape. If the session-ID authentication decrypts
// (ECDH server private_key x client x25519 share, HKDF-SHA256
// salt=random[:20] info="REALITY", AES-256-GCM nonce=random[20:],
// AAD=hello with zeroed session ID) and short_id/time checks
// pass, we complete TLS 1.3 ourselves: ServerHello copied from
// the destination with our key share substituted (X25519 or
// X25519MLKEM768 encapsulation), EncryptedExtensions, a
// self-signed ed25519 certificate whose signature bytes are
// HMAC-SHA512(authKey, ed25519 public key), CertificateVerify,
// Finished. Otherwise the connection is spliced to the
// destination (fallback), exactly like upstream.
// Deviations: record-length mimicry of the destination flight
// (handshakeLen/useless records) is not reproduced; the
// destination connection is closed after its ServerHello on
// authenticated connections; handshake dialer options are not
// modeled (system resolution in the caller).

pub struct RealityServerConfig {
    pub server_name: String,
    pub alpn: Vec<String>,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub max_time_difference: Option<std::time::Duration>,
}

pub(crate) struct ClientHelloInfo {
    pub(crate) random: [u8; 32],
    pub(crate) session_id: Vec<u8>,
    pub(crate) server_name: String,
    pub(crate) alpn: Vec<String>,
    pub(crate) key_shares: Vec<(u16, Vec<u8>)>,
}

pub(crate) fn parse_client_hello(message: &[u8]) -> Result<ClientHelloInfo, CoreError> {
    let mut r = Reader::new(message);
    if r.u8()? != 1 {
        return Err(msg("reality: expected ClientHello"));
    }
    let body = r.vec24()?.to_vec();
    let mut r = Reader::new(&body);
    r.take(2)?;
    let random: [u8; 32] = r.take(32)?.try_into().unwrap();
    let session_id = r.vec8()?.to_vec();
    r.vec16()?; // cipher suites
    r.vec8()?; // compression
    let extensions = r.vec16()?.to_vec();
    let mut info = ClientHelloInfo {
        random,
        session_id,
        server_name: String::new(),
        alpn: Vec::new(),
        key_shares: Vec::new(),
    };
    let mut er = Reader::new(&extensions);
    while er.pos < extensions.len() {
        let ext_type = er.u16()?;
        let data = er.vec16()?.to_vec();
        match ext_type {
            0 => {
                let mut sr = Reader::new(&data);
                let list = sr.vec16()?.to_vec();
                let mut lr = Reader::new(&list);
                while lr.pos < list.len() {
                    let name_type = lr.u8()?;
                    let name = lr.vec16()?.to_vec();
                    if name_type == 0 {
                        info.server_name = String::from_utf8_lossy(&name).into_owned();
                    }
                }
            }
            16 => {
                let mut ar = Reader::new(&data);
                let list = ar.vec16()?.to_vec();
                let mut lr = Reader::new(&list);
                while lr.pos < list.len() {
                    info.alpn
                        .push(String::from_utf8_lossy(lr.vec8()?).into_owned());
                }
            }
            51 => {
                let mut kr = Reader::new(&data);
                let list = kr.vec16()?.to_vec();
                let mut lr = Reader::new(&list);
                while lr.pos < list.len() {
                    let group = lr.u16()?;
                    let share = lr.vec16()?.to_vec();
                    info.key_shares.push((group, share));
                }
            }
            _ => {}
        }
    }
    Ok(info)
}

pub(crate) fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

pub(crate) fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

/// Minimal self-signed ed25519 certificate (Go x509
/// CreateCertificate with empty template, realityServerCert);
/// signature bytes replaced by the caller with the REALITY HMAC.
pub(crate) fn ed25519_cert_der(public_key: &[u8], signature: &[u8]) -> Vec<u8> {
    // AlgorithmIdentifier id-Ed25519 (1.3.101.112).
    let alg = der_wrap(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let mut tbs = Vec::new();
    // version [0] explicit v3 (2)
    tbs.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x02, &[2])));
    tbs.extend_from_slice(&der_wrap(0x02, &[0])); // serial 0
    tbs.extend_from_slice(&alg);
    tbs.extend_from_slice(&der_wrap(0x30, &[])); // issuer (empty)
                                                 // validity 2024-01-01 .. 2049-01-01 UTC
    let mut validity = der_wrap(0x17, b"240101000000Z");
    validity.extend_from_slice(&der_wrap(0x17, b"490101000000Z"));
    tbs.extend_from_slice(&der_wrap(0x30, &validity));
    tbs.extend_from_slice(&der_wrap(0x30, &[])); // subject (empty)
    let mut spki = alg.clone();
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(public_key);
    spki.extend_from_slice(&der_wrap(0x03, &bit_string));
    tbs.extend_from_slice(&der_wrap(0x30, &spki));
    let mut cert = der_wrap(0x30, &tbs);
    cert.extend_from_slice(&alg);
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(signature);
    cert.extend_from_slice(&der_wrap(0x03, &sig_bits));
    der_wrap(0x30, &cert)
}

pub(crate) async fn splice(
    mut a: BoxStream,
    mut b: BoxStream,
    class: RealityFailure,
) -> Result<BoxStream, CoreError> {
    // Fallback: bidirectional copy until either side closes;
    // the returned stream is already consumed, so signal error
    // after splicing (upstream returns "processed invalid
    // connection" to the inbound handler). The failure class
    // is counted before splicing (a mask connection may live
    // long) and only labels the internal error — the peer
    // sees the dest exactly as before.
    record_reality_failure(class);
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    Err(msg(format!(
        "reality: processed invalid connection [class={}]",
        class.label()
    )))
}

/// Server-side REALITY session-ID authentication with
/// classified failures (see `RealityFailure`): ECDH server
/// private_key x client x25519 share (standalone or the
/// x25519 half of X25519MLKEM768), HKDF-SHA256
/// salt=random[:20] info="REALITY", AES-256-GCM
/// nonce=random[20:], AAD=hello with zeroed session ID,
/// then SNI / time / short_id checks in the original order.
pub(crate) fn authenticate_reality_client(
    info: &ClientHelloInfo,
    hello_message: &[u8],
    config: &RealityServerConfig,
) -> Result<Vec<u8>, RealityFailure> {
    let peer_pub = info
        .key_shares
        .iter()
        .find(|(g, d)| *g == 29 && d.len() == 32)
        .map(|(_, d)| d.clone())
        .or_else(|| {
            info.key_shares
                .iter()
                .find(|(g, d)| *g == 4588 && d.len() == 1184 + 32)
                .map(|(_, d)| d[1184..].to_vec())
        })
        .ok_or(RealityFailure::NoAuthShare)?;
    let secret = x25519_dalek::StaticSecret::from(config.private_key);
    let peer_arr: [u8; 32] = peer_pub
        .as_slice()
        .try_into()
        .map_err(|_| RealityFailure::NoAuthShare)?;
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer_arr));
    if shared.as_bytes() == &[0u8; 32] {
        return Err(RealityFailure::ZeroSharedSecret);
    }
    let auth_key = hkdf_sha256(shared.as_bytes(), &info.random[..20], b"REALITY", 32);
    if info.server_name != config.server_name {
        return Err(RealityFailure::SniMismatch);
    }
    if info.session_id.len() != 32 {
        return Err(RealityFailure::SessionIdLength);
    }
    let mut aad = hello_message.to_vec();
    // Session ID offset in handshake message: 4 + 2 + 32 + 1.
    if aad.len() < 71 {
        return Err(RealityFailure::SessionIdDecrypt);
    }
    aad[39..71].fill(0);
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&auth_key)
        .map_err(|_| RealityFailure::SessionIdDecrypt)?;
    let plain = cipher
        .decrypt(
            (&info.random[20..32]).into(),
            Payload {
                msg: &info.session_id,
                aad: &aad,
            },
        )
        .map_err(|_| RealityFailure::SessionIdDecrypt)?;
    if plain.len() != 16 {
        return Err(RealityFailure::SessionIdDecrypt);
    }
    let client_time = u32::from_be_bytes(plain[4..8].try_into().unwrap()) as i64;
    if let Some(max_diff) = config.max_time_difference {
        let now = runtime::unix_now_secs() as i64;
        if (now - client_time).abs() > max_diff.as_secs() as i64 {
            return Err(RealityFailure::TimeSkew);
        }
    }
    let short_id: [u8; 8] = plain[8..16].try_into().unwrap();
    if !config.short_ids.contains(&short_id) {
        return Err(RealityFailure::ShortIdMismatch);
    }
    Ok(auth_key)
}

pub async fn reality_accept(
    mut stream: BoxStream,
    config: &RealityServerConfig,
    mut dest: BoxStream,
) -> Result<BoxStream, CoreError> {
    // Read ClientHello record (may be fragmented across records
    // in theory; clients send one).
    let (content_type, hello_payload) = read_record(&mut stream).await?;
    if content_type != HANDSHAKE {
        return Err(msg("reality: expected handshake record"));
    }
    let hello_message = hello_payload.clone();
    let info = parse_client_hello(&hello_message)?;
    // Mirror to destination regardless; fallback splices.
    let mut record = vec![HANDSHAKE, 0x03, 0x01];
    record.extend_from_slice(&(hello_payload.len() as u16).to_be_bytes());
    record.extend_from_slice(&hello_payload);
    if dest.write_all(&record).await.is_err() {
        return Err(msg("reality: failed to write to dest"));
    }
    // Authenticate session ID, classifying every failure
    // for diagnostics; any failure still splices to dest.
    let auth_key = authenticate_reality_client(&info, &hello_message, config);
    let auth_key = match auth_key {
        Ok(auth_key) => auth_key,
        Err(class) => return splice(stream, dest, class).await,
    };
    // Destination ServerHello determines suite + group.
    let (dest_type, dest_hello) = match read_record(&mut dest).await {
        Ok(v) => v,
        Err(_) => {
            return splice(stream, dest, RealityFailure::DestServerHelloInvalid).await;
        }
    };
    if dest_type != HANDSHAKE {
        return splice(stream, dest, RealityFailure::DestServerHelloInvalid).await;
    }
    let (sh_message, suite, group, dest_share) = match parse_server_hello(&dest_hello) {
        Ok((message, suite, group, share, ServerHelloKind::ServerHello, _, _)) => {
            (message, suite, group, share)
        }
        // Dest asked for a retry: there is no final
        // ServerHello to mirror, so this authenticated
        // connection still falls back to the dest.
        Ok((.., ServerHelloKind::HelloRetryRequest, _, _)) => {
            return splice(stream, dest, RealityFailure::DestHelloRetryRequest).await;
        }
        Err(_) => {
            return splice(stream, dest, RealityFailure::DestServerHelloInvalid).await;
        }
    };
    // Our key share + shared secret for the selected group.
    let client_share = info
        .key_shares
        .iter()
        .find(|(g, _)| *g == group)
        .map(|(_, d)| d.clone());
    let Some(client_share) = client_share else {
        return splice(stream, dest, RealityFailure::DestShareMissing).await;
    };
    let (server_share, shared) = match group {
        29 => {
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&rand_bytes(32));
            let private = x25519_dalek::StaticSecret::from(secret);
            let public = x25519_dalek::PublicKey::from(&private).as_bytes().to_vec();
            let peer: [u8; 32] = match client_share.as_slice().try_into() {
                Ok(p) => p,
                Err(_) => {
                    return splice(stream, dest, RealityFailure::DestShareMissing).await;
                }
            };
            let shared = private
                .diffie_hellman(&x25519_dalek::PublicKey::from(peer))
                .as_bytes()
                .to_vec();
            (public, shared)
        }
        4588 => {
            if client_share.len() != 1184 + 32 {
                return splice(stream, dest, RealityFailure::DestShareMissing).await;
            }
            let ek_array = match ml_kem::array::Array::try_from(&client_share[..1184]) {
                Ok(a) => a,
                Err(_) => {
                    return splice(stream, dest, RealityFailure::DestShareMissing).await;
                }
            };
            let ek = match ml_kem::EncapsulationKey768::new(&ek_array) {
                Ok(ek) => ek,
                Err(_) => {
                    return splice(stream, dest, RealityFailure::DestShareMissing).await;
                }
            };
            let mut m = [0u8; 32];
            m.copy_from_slice(&rand_bytes(32));
            let (ct, mlkem_shared) = ek.encapsulate_deterministic(&ml_kem::B32::from(m));
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&rand_bytes(32));
            let private = x25519_dalek::StaticSecret::from(secret);
            let peer: [u8; 32] = client_share[1184..].try_into().unwrap();
            let x_shared = private.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
            let mut share = ct.to_vec();
            share.extend_from_slice(x25519_dalek::PublicKey::from(&private).as_bytes());
            let mut shared = mlkem_shared.to_vec();
            shared.extend_from_slice(x_shared.as_bytes());
            (share, shared)
        }
        _ => return splice(stream, dest, RealityFailure::DestGroupUnsupported).await,
    };
    if server_share.len() != dest_share.len() {
        return splice(stream, dest, RealityFailure::DestShareMissing).await;
    }
    drop(dest);
    // ServerHello: destination's, key share substituted in place.
    let mut server_hello = sh_message.clone();
    if let Some(pos) = server_hello
        .windows(dest_share.len())
        .position(|w| w == dest_share.as_slice())
    {
        server_hello[pos..pos + dest_share.len()].copy_from_slice(&server_share);
    } else {
        return Err(msg("reality: dest key share not found in ServerHello"));
    }
    let mut transcript = hello_message.clone();
    transcript.extend_from_slice(&server_hello);
    let zeros = vec![0u8; suite.hash_len()];
    let early = suite.hkdf_extract(&zeros, &zeros);
    let derived = suite.derive_secret(&early, "derived", &[]);
    let handshake_secret = suite.hkdf_extract(&derived, &shared);
    let client_hs = suite.derive_secret(&handshake_secret, "c hs traffic", &transcript);
    let server_hs = suite.derive_secret(&handshake_secret, "s hs traffic", &transcript);

    // EncryptedExtensions (ALPN selection).
    let mut ee_exts = Vec::new();
    let selected_alpn = config
        .alpn
        .iter()
        .find(|a| info.alpn.contains(a))
        .cloned()
        .or_else(|| {
            if config.alpn.is_empty() {
                info.alpn.first().cloned()
            } else {
                None
            }
        });
    if let Some(alpn) = &selected_alpn {
        let mut list = vec![alpn.len() as u8];
        list.extend_from_slice(alpn.as_bytes());
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        ee_exts.extend_from_slice(&16u16.to_be_bytes());
        ee_exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ee_exts.extend_from_slice(&data);
    }
    let mut ee_body = (ee_exts.len() as u16).to_be_bytes().to_vec();
    ee_body.extend_from_slice(&ee_exts);
    let mut flight = Vec::new();
    flight.push(8u8);
    flight.extend_from_slice(&(ee_body.len() as u32).to_be_bytes()[1..]);
    flight.extend_from_slice(&ee_body);
    transcript.extend_from_slice(&flight);

    // Certificate: ed25519 self-signed, signature = HMAC.
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| msg("reality: ed25519 key generation failed"))?;
    let key_pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| msg("reality: ed25519 key parse failed"))?;
    use ring::signature::KeyPair as _;
    let ed_pub = key_pair.public_key().as_ref().to_vec();
    let signature = hmac::<sha2::Sha512>(&auth_key, &ed_pub, 128);
    let cert_der = ed25519_cert_der(&ed_pub, &signature);
    let mut cert_list = Vec::new();
    cert_list.extend_from_slice(&(cert_der.len() as u32).to_be_bytes()[1..]);
    cert_list.extend_from_slice(&cert_der);
    cert_list.extend_from_slice(&0u16.to_be_bytes());
    let mut cert_body = vec![0u8];
    cert_body.extend_from_slice(&(cert_list.len() as u32).to_be_bytes()[1..]);
    cert_body.extend_from_slice(&cert_list);
    let mut cert_msg = vec![11u8];
    cert_msg.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
    cert_msg.extend_from_slice(&cert_body);
    flight.extend_from_slice(&cert_msg);
    transcript.extend_from_slice(&cert_msg);

    // CertificateVerify (ed25519, 0x0807).
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&suite.hash(&transcript));
    let cv_signature = key_pair.sign(&signed);
    let mut cv_body = 0x0807u16.to_be_bytes().to_vec();
    cv_body.extend_from_slice(&(cv_signature.as_ref().len() as u16).to_be_bytes());
    cv_body.extend_from_slice(cv_signature.as_ref());
    let mut cv_msg = vec![15u8];
    cv_msg.extend_from_slice(&(cv_body.len() as u32).to_be_bytes()[1..]);
    cv_msg.extend_from_slice(&cv_body);
    flight.extend_from_slice(&cv_msg);
    transcript.extend_from_slice(&cv_msg);

    // Finished.
    let finished_key = suite.expand_label(&server_hs, "finished", &[], suite.hash_len());
    let verify_data = suite.hmac(&finished_key, &suite.hash(&transcript));
    let mut fin_msg = vec![20u8];
    fin_msg.extend_from_slice(&(verify_data.len() as u32).to_be_bytes()[1..]);
    fin_msg.extend_from_slice(&verify_data);
    flight.extend_from_slice(&fin_msg);
    transcript.extend_from_slice(&fin_msg);

    // Send SH + CCS + encrypted flight.
    let mut out = vec![HANDSHAKE, 0x03, 0x03];
    out.extend_from_slice(&(server_hello.len() as u16).to_be_bytes());
    out.extend_from_slice(&server_hello);
    out.extend_from_slice(&[CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1]);
    let server_key = suite.expand_label(&server_hs, "key", &[], suite.key_len());
    let server_iv = suite.expand_label(&server_hs, "iv", &[], 12);
    let mut inner = flight;
    inner.push(HANDSHAKE);
    let header = record_header(APPLICATION_DATA, inner.len() + 16);
    let cipher = suite.aead(&server_key, &server_iv, 0, &header, &inner, true)?;
    out.extend_from_slice(&header);
    out.extend_from_slice(&cipher);
    stream.write_all(&out).await?;

    // Client Finished (skip CCS).
    let client_key = suite.expand_label(&client_hs, "key", &[], suite.key_len());
    let client_iv = suite.expand_label(&client_hs, "iv", &[], 12);
    let client_seq = 0u64;
    loop {
        let (content_type, payload) = read_record(&mut stream).await?;
        match content_type {
            CHANGE_CIPHER_SPEC => continue,
            APPLICATION_DATA => {
                let header = record_header(APPLICATION_DATA, payload.len());
                let plain = suite.aead(
                    &client_key,
                    &client_iv,
                    client_seq,
                    &header,
                    &payload,
                    false,
                )?;
                let _ = client_seq;
                let (content, inner_type) = strip_inner(&plain)?;
                if inner_type != HANDSHAKE || content.first() != Some(&20) {
                    return Err(msg("reality: expected client Finished"));
                }
                let finished_key =
                    suite.expand_label(&client_hs, "finished", &[], suite.hash_len());
                // Transcript through server Finished.
                let expected = suite.hmac(&finished_key, &suite.hash(&transcript));
                if content.len() != 4 + expected.len() || content[4..] != expected[..] {
                    return Err(msg("reality: client Finished verification failed"));
                }
                break;
            }
            _ => return Err(msg("reality: unexpected record before client Finished")),
        }
    }
    let derived = suite.derive_secret(&handshake_secret, "derived", &[]);
    let master = suite.hkdf_extract(&derived, &zeros);
    let client_app = suite.derive_secret(&master, "c ap traffic", &transcript);
    let server_app = suite.derive_secret(&master, "s ap traffic", &transcript);
    let app_client_key = suite.expand_label(&client_app, "key", &[], suite.key_len());
    let app_client_iv = suite.expand_label(&client_app, "iv", &[], 12);
    let app_server_key = suite.expand_label(&server_app, "key", &[], suite.key_len());
    let app_server_iv = suite.expand_label(&server_app, "iv", &[], 12);
    // app_bridge expects (write=client keys, read=server keys)
    // from the client's perspective; swap for the server.
    Ok(app_bridge_with_secrets(
        stream,
        suite,
        (app_server_key, app_server_iv),
        (app_client_key, app_client_iv),
        Some(server_app),
        Some(client_app),
        Vec::new(),
    ))
}
