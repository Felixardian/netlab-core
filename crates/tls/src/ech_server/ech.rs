//! Split from `ech_server.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

pub struct Extension {
    pub ext_type: u16,
    pub data: Vec<u8>,
    /// Raw type+length+data encoding.
    pub(crate) raw: Vec<u8>,
}

pub struct HelloParts {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<Extension>,
}

pub fn parse_hello_body(body: &[u8]) -> Result<HelloParts, CoreError> {
    let mut r = Reader::new(body);
    r.take(2)?;
    let random: [u8; 32] = r.take(32)?.try_into().unwrap();
    let session_id = r.vec8()?.to_vec();
    let ciphers = r.vec16()?.to_vec();
    let cipher_suites = ciphers
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    r.vec8()?; // compression methods
    let extensions_raw = r.vec16()?.to_vec();
    // 113: no trailing bytes after the hello body, and no
    // duplicate extension types (RFC 8446 4.2: clients MUST
    // NOT offer multiple extensions of the same type).
    if r.pos != body.len() {
        return Err(msg("tls: trailing bytes in ClientHello"));
    }
    let mut extensions = Vec::new();
    let mut er = Reader::new(&extensions_raw);
    while er.pos < extensions_raw.len() {
        let start = er.pos;
        let ext_type = er.u16()?;
        let data = er.vec16()?.to_vec();
        if extensions
            .iter()
            .any(|e: &Extension| e.ext_type == ext_type)
        {
            return Err(msg(format!(
                "tls: duplicate ClientHello extension {ext_type:#06x}"
            )));
        }
        extensions.push(Extension {
            ext_type,
            data,
            raw: extensions_raw[start..er.pos].to_vec(),
        });
    }
    Ok(HelloParts {
        random,
        session_id,
        cipher_suites,
        extensions,
    })
}

pub fn ext_data(hello: &HelloParts, ext_type: u16) -> Option<&[u8]> {
    hello
        .extensions
        .iter()
        .find(|e| e.ext_type == ext_type)
        .map(|e| e.data.as_slice())
}

/// Reconstruct the ClientHelloInner handshake message from the
/// decrypted EncodedClientHelloInner (§5.1/§7.1): expand
/// ech_outer_extensions from the outer hello, take the session
/// ID from the outer hello, strip zero padding.
pub(crate) fn reconstruct_inner(
    encoded: &[u8],
    outer: &HelloParts,
) -> Result<(Vec<u8>, HelloParts), CoreError> {
    // EncodedClientHelloInner is the hello body (no handshake
    // header) with an empty session ID, plus zero padding.
    let mut r = Reader::new(encoded);
    let version = r.take(2)?.to_vec();
    let random = r.take(32)?.to_vec();
    let inner_session = r.vec8()?.to_vec();
    if !inner_session.is_empty() {
        return Err(msg("tls ech: inner session_id not empty"));
    }
    let ciphers = r.vec16()?.to_vec();
    let compression = r.vec8()?.to_vec();
    if version != [3, 3]
        || compression != [0]
        || ciphers.is_empty()
        || ciphers.len() % 2 != 0
        || outer.session_id.len() > 32
    {
        return Err(msg("tls ech: malformed inner legacy fields"));
    }
    let extensions_raw = r.vec16()?.to_vec();
    let body_len = r.pos;
    if encoded[body_len..].iter().any(|b| *b != 0) {
        return Err(msg("tls ech: inner padding not zero"));
    }
    let mut extensions = Vec::new();
    let mut er = Reader::new(&extensions_raw);
    let mut saw_inner_ech = false;
    let mut saw_outer_extensions = false;
    while er.pos < extensions_raw.len() {
        let start = er.pos;
        let ext_type = er.u16()?;
        let data = er.vec16()?.to_vec();
        // 113: duplicates in the encoded inner hello,
        // including a second ech_outer_extensions (which
        // expansion would otherwise erase).
        if ext_type == EXT_ECH_OUTER_EXTENSIONS {
            if saw_outer_extensions {
                return Err(msg("tls ech: duplicate outer_extensions extension"));
            }
            saw_outer_extensions = true;
        } else if extensions
            .iter()
            .any(|e: &Extension| e.ext_type == ext_type)
        {
            return Err(msg(format!(
                "tls ech: duplicate inner extension {ext_type:#06x}"
            )));
        }
        if ext_type == EXT_ECH_OUTER_EXTENSIONS {
            // ExtensionType OuterExtensions<2..254>: a u8-length
            // prefixed list of extension types copied from the
            // outer hello, in the listed order (§5.1).
            let mut lr = Reader::new(&data);
            let list = lr.vec8()?.to_vec();
            if lr.pos != data.len() || list.is_empty() || list.len() % 2 != 0 {
                return Err(msg("tls ech: outer_extensions malformed"));
            }
            let mut lr = Reader::new(&list);
            let mut available = outer.extensions.iter();
            while lr.pos < list.len() {
                let copied_type = lr.u16()?;
                if matches!(copied_type, EXT_ECH | EXT_ECH_OUTER_EXTENSIONS) {
                    return Err(msg("tls ech: invalid copied extension"));
                }
                let copied = available
                    .by_ref()
                    .find(|e| e.ext_type == copied_type)
                    .ok_or_else(|| msg("tls ech: outer_extensions references missing extension"))?;
                // 113: expansion must not create a duplicate
                // (listed twice, or also present in inner).
                if extensions
                    .iter()
                    .any(|e: &Extension| e.ext_type == copied_type)
                {
                    return Err(msg(format!(
                        "tls ech: duplicate expanded extension {copied_type:#06x}"
                    )));
                }
                extensions.push(Extension {
                    ext_type: copied.ext_type,
                    data: copied.data.clone(),
                    raw: copied.raw.clone(),
                });
            }
            continue;
        }
        if ext_type == EXT_ECH {
            // Inner variant: type byte 1, empty payload.
            if data != [1] {
                return Err(msg("tls ech: inner ech extension malformed"));
            }
            saw_inner_ech = true;
        }
        extensions.push(Extension {
            ext_type,
            data,
            raw: extensions_raw[start..er.pos].to_vec(),
        });
    }
    if !saw_inner_ech {
        return Err(msg("tls ech: inner hello missing ech extension"));
    }
    let mut ext_bytes = Vec::new();
    for ext in &extensions {
        ext_bytes.extend_from_slice(&ext.raw);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&version);
    body.extend_from_slice(&random);
    body.push(outer.session_id.len() as u8);
    body.extend_from_slice(&outer.session_id);
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(&ciphers);
    body.push(compression.len() as u8);
    body.extend_from_slice(&compression);
    body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext_bytes);
    let mut message = vec![1u8];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    let parts = parse_hello_body(&body)?;
    Ok((message, parts))
}

/// Try to decrypt the ECH offer in the outer hello. Ok(None)
/// means ECH rejected (no offer, GREASE, unknown config, or
/// decrypt failure): the caller continues with the outer
/// hello + retry_configs. Err means the payload decrypted
/// but the inner hello is malformed (e.g. duplicate
/// extensions, 113): hard reject, not an ECH rejection.
pub fn decrypt_ech(
    outer_message: &[u8],
    outer: &HelloParts,
    keys: &[EchKey],
) -> Result<Option<(Vec<u8>, HelloParts)>, FlightError> {
    decrypt_with_context(outer_message, outer, keys, None, &mut None)
}

pub(crate) struct EchContext {
    suite: (u16, u16, u8),
    opener: Box<dyn rustls::crypto::hpke::HpkeOpener>,
}

pub(crate) fn decrypt_with_context(
    outer_message: &[u8],
    outer: &HelloParts,
    keys: &[EchKey],
    retry: Option<&mut EchContext>,
    save: &mut Option<EchContext>,
) -> Result<Option<(Vec<u8>, HelloParts)>, FlightError> {
    let Some(ech) = outer.extensions.iter().find(|e| e.ext_type == EXT_ECH) else {
        return Ok(None);
    };
    let mut r = Reader::new(&ech.data);
    // 119: only the outer variant (0) may appear in the
    // clear; inner (1) or unknown types are
    // illegal_parameter, not an ECH rejection.
    match r.u8().ok() {
        Some(0) => {}
        Some(other) => {
            return Err(FlightError::new(
                47,
                format!("tls ech: invalid ech type {other} in outer hello"),
            ));
        }
        None => return Ok(None),
    }
    let Some(kdf_id) = r.u16().ok() else {
        return Ok(None);
    };
    let Some(aead_id) = r.u16().ok() else {
        return Ok(None);
    };
    let Some(config_id) = r.u8().ok() else {
        return Ok(None);
    };
    let Some(enc) = r.vec16().ok().map(|v| v.to_vec()) else {
        return Ok(None);
    };
    let payload_offset_in_ext = r.pos + 2; // skip payload length
    let Some(payload) = r.vec16().ok().map(|v| v.to_vec()) else {
        return Ok(None);
    };
    if r.pos != ech.data.len() {
        return Err(FlightError::new(
            50,
            "tls ech: trailing bytes in ech extension",
        ));
    }
    // 120: duplicate config_id (rotation overlap): try
    // every candidate key, not just the first.
    // Offsets are derived from the parsed extension vector, not a byte
    // search (the same sequence could occur inside an unrelated extension).
    let tail: usize = outer
        .extensions
        .iter()
        .rev()
        .take_while(|e| e.ext_type != EXT_ECH)
        .map(|e| e.raw.len())
        .sum();
    let mut aad = outer_message
        .get(4..)
        .ok_or_else(|| decode_err("ech"))?
        .to_vec();
    let start = aad
        .len()
        .checked_sub(tail + ech.raw.len())
        .ok_or_else(|| decode_err("ech"))?;
    if aad.get(start..start + ech.raw.len()) != Some(ech.raw.as_slice()) {
        return Err(decode_err("ech"));
    }
    let at = start + 4 + payload_offset_in_ext;
    aad[at..at + payload.len()].fill(0);
    let suite = (kdf_id, aead_id, config_id);
    if let Some(ctx) = retry {
        if ctx.suite != suite || !enc.is_empty() {
            return Err(FlightError::new(47, "tls ech: changed retry parameters"));
        }
        let encoded = ctx
            .opener
            .open(&aad, &payload)
            .map_err(|_| FlightError::new(51, "tls ech: retry authentication failed"))?;
        return reconstruct_inner(&encoded, outer)
            .map(Some)
            .map_err(FlightError::plain);
    }
    let candidates = keys
        .iter()
        .filter(|k| k.config_id == config_id && k.suites.contains(&(kdf_id, aead_id)));
    for key in candidates {
        // HPKE info: "tls ech" || 0x00 || ECHConfig (§6.1).
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&key.config);
        let Ok(mut opener) =
            crate::hpke::hpke_opener(key.kem_id, kdf_id, aead_id, &enc, &info, &key.private_key)
        else {
            continue;
        };
        let Ok(encoded) = opener.open(&aad, &payload) else {
            continue;
        };
        *save = Some(EchContext { suite, opener });
        return reconstruct_inner(&encoded, outer)
            .map(Some)
            .map_err(FlightError::plain);
    }
    Ok(None)
}

// 114: extension parsers are strict and return
// decode_error (50) on malformed input instead of
// degrading to empty values: a present-but-malformed
// SNI/ALPN/u16-list/key_share must reject the hello,
// never silently change routing/negotiation. Absent
// extension stays Ok(empty). Every parser fully
// consumes its extension body.
pub(crate) fn decode_err(what: &str) -> FlightError {
    FlightError::new(50, format!("tls: malformed {what} extension"))
}

pub fn hello_sni(hello: &HelloParts) -> Result<String, FlightError> {
    let Some(data) = ext_data(hello, 0) else {
        return Ok(String::new());
    };
    let mut r = Reader::new(data);
    let list = r.vec16().map_err(|_| decode_err("server_name"))?.to_vec();
    if r.pos != data.len() || list.is_empty() {
        return Err(decode_err("server_name"));
    }
    let mut lr = Reader::new(&list);
    let mut found: Option<String> = None;
    while lr.pos < list.len() {
        let name_type = lr.u8().map_err(|_| decode_err("server_name"))?;
        let name = lr.vec16().map_err(|_| decode_err("server_name"))?;
        if name_type == 0 {
            if found.is_some() || name.is_empty() {
                return Err(decode_err("server_name"));
            }
            found = Some(
                std::str::from_utf8(name)
                    .map_err(|_| decode_err("server_name"))?
                    .to_string(),
            );
        }
    }
    Ok(found.unwrap_or_default())
}

pub(crate) fn hello_alpn(hello: &HelloParts) -> Result<Vec<String>, FlightError> {
    let Some(data) = ext_data(hello, 16) else {
        return Ok(Vec::new());
    };
    let mut r = Reader::new(data);
    let list = r.vec16().map_err(|_| decode_err("alpn"))?.to_vec();
    if r.pos != data.len() || list.is_empty() {
        return Err(decode_err("alpn"));
    }
    let mut lr = Reader::new(&list);
    let mut out = Vec::new();
    while lr.pos < list.len() {
        let name = lr.vec8().map_err(|_| decode_err("alpn"))?;
        if name.is_empty() {
            return Err(decode_err("alpn"));
        }
        out.push(
            std::str::from_utf8(name)
                .map_err(|_| decode_err("alpn"))?
                .to_string(),
        );
    }
    Ok(out)
}

pub(crate) fn hello_u16_list(hello: &HelloParts, ext_type: u16) -> Result<Vec<u16>, FlightError> {
    // supported_versions (43, u8-length list), supported_groups
    // (10) and signature_algorithms (13) use u16-length lists.
    let Some(data) = ext_data(hello, ext_type) else {
        return Ok(Vec::new());
    };
    let mut r = Reader::new(data);
    let list = if ext_type == 43 {
        r.vec8().map(|v| v.to_vec())
    } else {
        r.vec16().map(|v| v.to_vec())
    }
    .map_err(|_| decode_err("u16 list"))?;
    if r.pos != data.len() || list.is_empty() || list.len() % 2 != 0 {
        return Err(decode_err("u16 list"));
    }
    Ok(list
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

pub(crate) fn hello_key_shares(hello: &HelloParts) -> Result<Vec<(u16, Vec<u8>)>, FlightError> {
    let Some(data) = ext_data(hello, 51) else {
        return Ok(Vec::new());
    };
    let mut r = Reader::new(data);
    let list = r.vec16().map_err(|_| decode_err("key_share"))?.to_vec();
    if r.pos != data.len() || list.is_empty() {
        return Err(decode_err("key_share"));
    }
    let mut lr = Reader::new(&list);
    let mut out: Vec<(u16, Vec<u8>)> = Vec::new();
    while lr.pos < list.len() {
        let group = lr.u16().map_err(|_| decode_err("key_share"))?;
        let share = lr.vec16().map_err(|_| decode_err("key_share"))?;
        if share.is_empty() || out.iter().any(|(g, _)| *g == group) {
            return Err(decode_err("key_share"));
        }
        out.push((group, share.to_vec()));
    }
    Ok(out)
}

/// Server key share + shared secret for the selected group
/// (x25519, X25519MLKEM768, secp256r1, secp384r1, secp521r1).
pub(crate) fn server_key_share(
    group: u16,
    client_share: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    match group {
        29 => {
            let peer: [u8; 32] = client_share
                .try_into()
                .map_err(|_| msg("tls ech: bad x25519 share"))?;
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&rand_bytes(32));
            let private = x25519_dalek::StaticSecret::from(secret);
            let shared = private.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
            if shared.as_bytes() == &[0u8; 32] {
                return Err(msg("tls ech: x25519 shared secret is zero"));
            }
            Ok((
                x25519_dalek::PublicKey::from(&private).as_bytes().to_vec(),
                shared.as_bytes().to_vec(),
            ))
        }
        4588 => {
            if client_share.len() != 1184 + 32 {
                return Err(msg("tls ech: bad X25519MLKEM768 share"));
            }
            let ek_array = ml_kem::array::Array::try_from(&client_share[..1184])
                .map_err(|_| msg("tls ech: bad ML-KEM encapsulation key"))?;
            let ek = ml_kem::EncapsulationKey768::new(&ek_array)
                .map_err(|_| msg("tls ech: bad ML-KEM encapsulation key"))?;
            let mut m = [0u8; 32];
            m.copy_from_slice(&rand_bytes(32));
            let (ct, mlkem_shared) = ek.encapsulate_deterministic(&ml_kem::B32::from(m));
            let peer: [u8; 32] = client_share[1184..].try_into().unwrap();
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&rand_bytes(32));
            let private = x25519_dalek::StaticSecret::from(secret);
            let x_shared = private.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
            let mut share = ct.to_vec();
            share.extend_from_slice(x25519_dalek::PublicKey::from(&private).as_bytes());
            let mut shared = mlkem_shared.to_vec();
            shared.extend_from_slice(x_shared.as_bytes());
            Ok((share, shared))
        }
        23 => {
            let peer = p256::PublicKey::from_sec1_bytes(client_share)
                .map_err(|_| msg("tls ech: bad secp256r1 share"))?;
            let secret = p256::SecretKey::from_slice(&rand_bytes(32))
                .map_err(|_| msg("tls ech: secp256r1 key generation"))?;
            use p256::elliptic_curve::sec1::ToSec1Point;
            let public = secret.public_key().to_sec1_point(false);
            let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
            Ok((
                public.as_bytes().to_vec(),
                shared.raw_secret_bytes().as_slice().to_vec(),
            ))
        }
        24 => {
            let peer = p384::PublicKey::from_sec1_bytes(client_share)
                .map_err(|_| msg("tls ech: bad secp384r1 share"))?;
            let secret = p384::SecretKey::from_slice(&rand_bytes(48))
                .map_err(|_| msg("tls ech: secp384r1 key generation"))?;
            use p384::elliptic_curve::sec1::ToSec1Point;
            let public = secret.public_key().to_sec1_point(false);
            let shared = p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
            Ok((
                public.as_bytes().to_vec(),
                shared.raw_secret_bytes().as_slice().to_vec(),
            ))
        }
        25 => {
            let peer = p521::PublicKey::from_sec1_bytes(client_share)
                .map_err(|_| msg("tls ech: bad secp521r1 share"))?;
            // 66-byte scalar masked to 521 bits; rejection of
            // zero / >= order is negligible-probability but
            // retried rather than failing the handshake.
            let mut secret = None;
            for _ in 0..64 {
                let mut bytes = rand_bytes(66);
                bytes[0] &= 0x01;
                if let Ok(candidate) = p521::SecretKey::from_slice(&bytes) {
                    secret = Some(candidate);
                    break;
                }
            }
            let secret = secret.ok_or_else(|| msg("tls ech: secp521r1 key generation"))?;
            use p521::elliptic_curve::sec1::ToSec1Point;
            let public = secret.public_key().to_sec1_point(false);
            let shared = p521::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
            Ok((
                public.as_bytes().to_vec(),
                shared.raw_secret_bytes().as_slice().to_vec(),
            ))
        }
        other => Err(msg(format!("tls ech: unsupported group {other}"))),
    }
}
