//! Server-side ECH (Encrypted Client Hello) for inbound TLS,
//! official: `common/tls/ech.go` parseECHServerConfig +
//! `common/tls/std_server.go` (Go crypto/tls
//! EncryptedClientHelloKeys), wire format
//! draft-ietf-tls-esni-18 (RFC 9849) §7.
//!
//! rustls has no server ECH, so when `tls.ech.enabled` is set
//! the first ClientHello is inspected here: the
//! encrypted_client_hello extension is HPKE-opened with the
//! configured "ECH KEYS" (ech.go UnmarshalECHKeys format:
//! repeated u16-length-prefixed private key + ECHConfig), the
//! ClientHelloInner is reconstructed (outer_extensions
//! expansion, session ID from the outer hello), and the TLS 1.3
//! handshake completes on the inner hello with the
//! accept-confirmation signal in the ServerHello random
//! (§7.2). Connections without ECH, with GREASE ECH, or with
//! an undecryptable/unknown-config offer are replayed verbatim
//! into the rustls server (ECH rejected, outer hello
//! authenticated for the public name).
//!
//! Deviations (explicit): rejected ECH does not send
//! retry_configs in EncryptedExtensions (rustls cannot emit
//! them; clients still complete the outer handshake when the
//! certificate covers the public name, they just do not learn
//! fresh configs); no HelloRetryRequest (a key share for
//! x25519 / X25519MLKEM768 / secp256r1 / secp384r1 must be
//! present in the inner hello, as Go/rustls clients send);
//! client authentication combined with ECH errors explicitly;
//! ECH over QUIC inbounds errors explicitly at the QUIC server
//! (quinn/rustls has no server ECH); no session tickets are
//! issued on the ECH path (no resumption/0-RTT acceptance,
//! early data records are skipped).

use common::{msg, BoxStream, CoreError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::tls13::{
    app_bridge, rand_bytes, read_record, record_header, strip_inner, Reader, Suite,
    APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE,
};

const EXT_ECH: u16 = 0xfe0d;
const EXT_ECH_OUTER_EXTENSIONS: u16 = 0xfd00;

/// One ECH key + config (tls.EncryptedClientHelloKey).
struct EchKey {
    private_key: Vec<u8>,
    /// Full ECHConfig encoding (version + length + contents),
    /// as it appears in the config list; part of the HPKE info.
    config: Vec<u8>,
    config_id: u8,
    kem_id: u16,
    suites: Vec<(u16, u16)>,
}

fn read_pem_source(inline: &[String], path: &str, what: &str) -> Result<Option<String>, CoreError> {
    if !inline.is_empty() {
        return Ok(Some(inline.join("\n")));
    }
    if !path.is_empty() {
        return std::fs::read_to_string(path)
            .map(Some)
            .map_err(|e| msg(format!("tls: read {what}: {e}")));
    }
    Ok(None)
}

/// common/tls/ech.go parseECHKeys + UnmarshalECHKeys, with the
/// ECHConfig contents parsed (ech_shared.go marshalECHConfig
/// inverse).
fn parse_ech_keys(tls: &option::InboundTlsOptions) -> Result<Vec<EchKey>, CoreError> {
    let pem = read_pem_source(&tls.ech_key, &tls.ech_key_path, "ech keys")?
        .ok_or_else(|| msg("tls ech: missing ECH keys"))?;
    let block = crate::tls::pem_blocks(&pem, "ECH KEYS")
        .into_iter()
        .next()
        .ok_or_else(|| msg("tls ech: invalid ECH keys pem"))?;
    let mut reader = Reader::new(&block);
    let mut keys = Vec::new();
    while reader.pos < block.len() {
        let private_key = reader
            .vec16()
            .map_err(|_| msg("tls ech: error parsing private key"))?
            .to_vec();
        let config = reader
            .vec16()
            .map_err(|_| msg("tls ech: error parsing config"))?
            .to_vec();
        let mut cr = Reader::new(&config);
        let version = cr.u16().map_err(|_| msg("tls ech: parse config"))?;
        if version != EXT_ECH {
            return Err(msg(format!(
                "tls ech: unsupported config version {version:#06x}"
            )));
        }
        let contents = cr
            .vec16()
            .map_err(|_| msg("tls ech: parse config"))?
            .to_vec();
        let mut cr = Reader::new(&contents);
        let config_id = cr.u8().map_err(|_| msg("tls ech: parse config"))?;
        let kem_id = cr.u16().map_err(|_| msg("tls ech: parse config"))?;
        let _public_key = cr.vec16().map_err(|_| msg("tls ech: parse config"))?;
        let cipher_suites = cr
            .vec16()
            .map_err(|_| msg("tls ech: parse config"))?
            .to_vec();
        if cipher_suites.len() % 4 != 0 || cipher_suites.is_empty() {
            return Err(msg("tls ech: invalid cipher suites"));
        }
        let suites = cipher_suites
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| {
                (
                    u16::from_be_bytes([c[0], c[1]]),
                    u16::from_be_bytes([c[2], c[3]]),
                )
            })
            .collect();
        keys.push(EchKey {
            private_key,
            config,
            config_id,
            kem_id,
            suites,
        });
    }
    if keys.is_empty() {
        return Err(msg("tls ech: empty ECH keys"));
    }
    Ok(keys)
}

/// Stream that replays already-read bytes before the inner
/// stream (rejected/no ECH: rustls sees the untouched hello).
struct PrependStream {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: BoxStream,
}

impl tokio::io::AsyncRead for PrependStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if (self.prefix.position() as usize) < self.prefix.get_ref().len() {
            let data = self.prefix.get_ref().clone();
            let pos = self.prefix.position() as usize;
            let take = (data.len() - pos).min(buf.remaining());
            buf.put_slice(&data[pos..pos + take]);
            self.prefix.set_position((pos + take) as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrependStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Extension {
    ext_type: u16,
    data: Vec<u8>,
    /// Raw type+length+data encoding.
    raw: Vec<u8>,
}

struct HelloParts {
    random: [u8; 32],
    session_id: Vec<u8>,
    cipher_suites: Vec<u16>,
    extensions: Vec<Extension>,
}

fn parse_hello_body(body: &[u8]) -> Result<HelloParts, CoreError> {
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
    let mut extensions = Vec::new();
    let mut er = Reader::new(&extensions_raw);
    while er.pos < extensions_raw.len() {
        let start = er.pos;
        let ext_type = er.u16()?;
        let data = er.vec16()?.to_vec();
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

fn ext_data(hello: &HelloParts, ext_type: u16) -> Option<&[u8]> {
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
fn reconstruct_inner(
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
    let extensions_raw = r.vec16()?.to_vec();
    let body_len = r.pos;
    if encoded[body_len..].iter().any(|b| *b != 0) {
        return Err(msg("tls ech: inner padding not zero"));
    }
    let mut extensions = Vec::new();
    let mut er = Reader::new(&extensions_raw);
    let mut saw_inner_ech = false;
    while er.pos < extensions_raw.len() {
        let start = er.pos;
        let ext_type = er.u16()?;
        let data = er.vec16()?.to_vec();
        if ext_type == EXT_ECH_OUTER_EXTENSIONS {
            // ExtensionType OuterExtensions<2..254>: a u8-length
            // prefixed list of extension types copied from the
            // outer hello, in the listed order (§5.1).
            let mut lr = Reader::new(&data);
            let list = lr.vec8()?.to_vec();
            if lr.pos != data.len() || list.len() % 2 != 0 {
                return Err(msg("tls ech: outer_extensions malformed"));
            }
            let mut lr = Reader::new(&list);
            while lr.pos < list.len() {
                let copied_type = lr.u16()?;
                let copied = outer
                    .extensions
                    .iter()
                    .find(|e| e.ext_type == copied_type)
                    .ok_or_else(|| msg("tls ech: outer_extensions references missing extension"))?;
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
/// means reject (no offer, GREASE, unknown config, or decrypt
/// failure): the caller replays the outer hello into rustls.
fn decrypt_ech(
    outer_message: &[u8],
    outer: &HelloParts,
    keys: &[EchKey],
) -> Option<(Vec<u8>, HelloParts)> {
    let ech = outer.extensions.iter().find(|e| e.ext_type == EXT_ECH)?;
    let mut r = Reader::new(&ech.data);
    if r.u8().ok()? != 0 {
        return None; // inner variant sent in the clear: reject
    }
    let kdf_id = r.u16().ok()?;
    let aead_id = r.u16().ok()?;
    let config_id = r.u8().ok()?;
    let enc = r.vec16().ok()?.to_vec();
    let payload_offset_in_ext = r.pos + 2; // skip payload length
    let payload = r.vec16().ok()?.to_vec();
    let key = keys
        .iter()
        .find(|k| k.config_id == config_id && k.suites.contains(&(kdf_id, aead_id)))?;
    // AAD: ClientHelloOuterAAD (§5.2): the serialized
    // ClientHello structure with the payload zeroed, WITHOUT
    // the four-byte Handshake header (Go crypto/tls ech.go
    // decryptECHPayload: hello[4:]).
    // Locate the payload inside the handshake message: the
    // extension raw bytes appear verbatim in the message.
    let ext_pos = outer_message
        .windows(ech.raw.len())
        .position(|w| w == ech.raw.as_slice())?;
    let payload_pos = ext_pos + 4 + payload_offset_in_ext;
    let mut aad = outer_message[4..].to_vec();
    aad[payload_pos - 4..payload_pos - 4 + payload.len()].fill(0);
    // HPKE info: "tls ech" || 0x00 || ECHConfig (§6.1).
    let mut info = b"tls ech\0".to_vec();
    info.extend_from_slice(&key.config);
    let encoded = crate::hpke::hpke_open(
        key.kem_id,
        kdf_id,
        aead_id,
        &enc,
        &info,
        &aad,
        &payload,
        &key.private_key,
    )
    .ok()?;
    reconstruct_inner(&encoded, outer).ok()
}

fn hello_sni(hello: &HelloParts) -> String {
    let Some(data) = ext_data(hello, 0) else {
        return String::new();
    };
    let mut r = Reader::new(data);
    let Ok(list) = r.vec16() else {
        return String::new();
    };
    let mut lr = Reader::new(list);
    while lr.pos < list.len() {
        let Ok(name_type) = lr.u8() else { break };
        let Ok(name) = lr.vec16() else { break };
        if name_type == 0 {
            return String::from_utf8_lossy(name).into_owned();
        }
    }
    String::new()
}

fn hello_alpn(hello: &HelloParts) -> Vec<String> {
    let Some(data) = ext_data(hello, 16) else {
        return Vec::new();
    };
    let mut r = Reader::new(data);
    let Ok(list) = r.vec16() else {
        return Vec::new();
    };
    let mut lr = Reader::new(list);
    let mut out = Vec::new();
    while lr.pos < list.len() {
        match lr.vec8() {
            Ok(name) => out.push(String::from_utf8_lossy(name).into_owned()),
            Err(_) => break,
        }
    }
    out
}

fn hello_u16_list(hello: &HelloParts, ext_type: u16) -> Vec<u16> {
    // supported_versions (43, u8-length list), supported_groups
    // (10) and signature_algorithms (13) use u16-length lists.
    let Some(data) = ext_data(hello, ext_type) else {
        return Vec::new();
    };
    let mut r = Reader::new(data);
    let list = if ext_type == 43 {
        r.vec8().map(|v| v.to_vec())
    } else {
        r.vec16().map(|v| v.to_vec())
    };
    let Ok(list) = list else {
        return Vec::new();
    };
    list.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

fn hello_key_shares(hello: &HelloParts) -> Vec<(u16, Vec<u8>)> {
    let Some(data) = ext_data(hello, 51) else {
        return Vec::new();
    };
    let mut r = Reader::new(data);
    let Ok(list) = r.vec16() else {
        return Vec::new();
    };
    let list = list.to_vec();
    let mut lr = Reader::new(&list);
    let mut out = Vec::new();
    while lr.pos < list.len() {
        let Ok(group) = lr.u16() else { break };
        let Ok(share) = lr.vec16() else { break };
        out.push((group, share.to_vec()));
    }
    out
}

/// Server key share + shared secret for the selected group
/// (x25519, X25519MLKEM768, secp256r1, secp384r1, secp521r1).
fn server_key_share(group: u16, client_share: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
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
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            let public = secret.public_key().to_encoded_point(false);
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
            use p384::elliptic_curve::sec1::ToEncodedPoint;
            let public = secret.public_key().to_encoded_point(false);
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
            use p521::elliptic_curve::sec1::ToEncodedPoint;
            let public = secret.public_key().to_encoded_point(false);
            let shared = p521::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
            Ok((
                public.as_bytes().to_vec(),
                shared.raw_secret_bytes().as_slice().to_vec(),
            ))
        }
        other => Err(msg(format!("tls ech: unsupported group {other}"))),
    }
}

async fn send_alert(stream: &mut BoxStream, description: u8) {
    let record = [21u8, 0x03, 0x03, 0, 2, 2, description];
    let _ = stream.write_all(&record).await;
}

/// TLS 1.3 server handshake on the decrypted inner hello.
#[allow(clippy::too_many_arguments)]
async fn ech_accept(
    mut stream: BoxStream,
    tls: &option::InboundTlsOptions,
    default_alpn: &[&str],
    inner_message: Vec<u8>,
    inner: HelloParts,
    outer_session_id: Vec<u8>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    // supported_versions must offer TLS 1.3 (ECH requires it).
    if !hello_u16_list(&inner, 43).contains(&0x0304) {
        send_alert(&mut stream, 70).await; // protocol_version
        return Err(msg("tls ech: inner hello does not offer TLS 1.3"));
    }
    // SNI policy on the inner name (std_server.go).
    let sni = hello_sni(&inner);
    if tls.reject_unknown_sni {
        let mut names = tls.server_names.clone();
        if let Some(name) = &tls.server_name {
            names.push(name.clone());
        }
        if !names.is_empty() && !names.iter().any(|n| n.eq_ignore_ascii_case(&sni)) {
            send_alert(&mut stream, 112).await; // unrecognized_name
            return Err(msg(format!("tls ech: unknown server name {sni}")));
        }
    }
    // Cipher suite: server preference, honoring cipher_suites
    // name filter like tls_server_config.
    let suite = [0x1301u16, 0x1303, 0x1302]
        .into_iter()
        .filter(|id| inner.cipher_suites.contains(id))
        .find(|id| {
            tls.cipher_suites.is_empty()
                || tls.cipher_suites.iter().any(|name| {
                    let name = name.to_ascii_uppercase();
                    match id {
                        0x1301 => name.contains("AES_128_GCM"),
                        0x1302 => name.contains("AES_256_GCM"),
                        _ => name.contains("CHACHA20"),
                    }
                })
        })
        .and_then(Suite::from_id);
    let Some(suite) = suite else {
        send_alert(&mut stream, 40).await; // handshake_failure
        return Err(msg("tls ech: no common TLS 1.3 cipher suite"));
    };
    let suite_id = match suite {
        Suite::Aes128Sha256 => 0x1301u16,
        Suite::Aes256Sha384 => 0x1302,
        Suite::ChaChaSha256 => 0x1303,
    };
    // Key share: prefer x25519, then X25519MLKEM768, P-256,
    // P-384, P-521, honoring curve_preferences names.
    let shares = hello_key_shares(&inner);
    let curve_allowed = |group: u16| {
        tls.curve_preferences.is_empty()
            || tls.curve_preferences.iter().any(|name| {
                let name = name.to_ascii_uppercase();
                match group {
                    29 => name.contains("X25519") && !name.contains("MLKEM"),
                    4588 => name.contains("MLKEM"),
                    23 => name.contains("P256") || name.contains("SECP256"),
                    24 => name.contains("P384") || name.contains("SECP384"),
                    25 => name.contains("P521") || name.contains("SECP521"),
                    _ => false,
                }
            })
    };
    let selected = [29u16, 4588, 23, 24, 25]
        .into_iter()
        .filter(|group| curve_allowed(*group))
        .find_map(|group| {
            shares
                .iter()
                .find(|(g, _)| *g == group)
                .map(|(_, share)| (group, share.clone()))
        });
    let Some((group, client_share)) = selected else {
        send_alert(&mut stream, 40).await;
        return Err(msg(
            "tls ech: no supported key share in inner hello (HelloRetryRequest unimplemented)",
        ));
    };
    let (server_share, shared) = server_key_share(group, &client_share)?;
    // ALPN: configured list wins, else caller default; empty
    // means no ALPN selection (rustls server behavior).
    let server_alpn: Vec<String> = if tls.alpn.is_empty() {
        default_alpn.iter().map(|s| s.to_string()).collect()
    } else {
        tls.alpn.clone()
    };
    let client_alpn = hello_alpn(&inner);
    let selected_alpn = if server_alpn.is_empty() {
        None
    } else {
        match server_alpn
            .iter()
            .find(|a| client_alpn.contains(a))
            .cloned()
        {
            Some(alpn) => Some(alpn),
            None if client_alpn.is_empty() => None,
            None => {
                send_alert(&mut stream, 120).await; // no_application_protocol
                return Err(msg("tls ech: no common ALPN protocol"));
            }
        }
    };
    // Certificate + signer (same sources as tls_server_config).
    let cert_pem = read_pem_source(&tls.certificate, &tls.certificate_path, "certificate")?
        .ok_or_else(|| msg("tls: missing certificate"))?;
    let key_pem =
        read_pem_source(&tls.key, &tls.key_path, "key")?.ok_or_else(|| msg("tls: missing key"))?;
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        crate::tls::pem_blocks(&cert_pem, "CERTIFICATE")
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
    if chain.is_empty() {
        return Err(msg("tls: failed to parse certificate"));
    }
    let key_der = crate::tls::pem_blocks(&key_pem, "")
        .into_iter()
        .next()
        .ok_or_else(|| msg("tls: failed to parse key"))?;
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
        .map_err(|e| msg(format!("tls: parse key: {e}")))?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| msg(format!("tls: key pair: {e}")))?;
    let offered_schemes: Vec<rustls::SignatureScheme> = hello_u16_list(&inner, 13)
        .into_iter()
        .map(rustls::SignatureScheme::from)
        .collect();
    let signer = signing_key
        .choose_scheme(&offered_schemes)
        .ok_or_else(|| msg("tls ech: no common signature scheme for server key"))?;

    // ServerHello with ECH accept confirmation (§7.2):
    // confirmation = HKDF-Expand-Label(HKDF-Extract(0,
    // ClientHelloInner.random), "ech accept confirmation",
    // transcript_ech_conf, 8), transcript over inner hello +
    // ServerHello with the last 8 random bytes zeroed.
    let mut sh_body = vec![0x03, 0x03];
    let mut server_random = rand_bytes(32);
    sh_body.extend_from_slice(&server_random);
    sh_body.push(outer_session_id.len() as u8);
    sh_body.extend_from_slice(&outer_session_id);
    sh_body.extend_from_slice(&suite_id.to_be_bytes());
    sh_body.push(0); // compression
    let mut sh_exts = Vec::new();
    sh_exts.extend_from_slice(&43u16.to_be_bytes());
    sh_exts.extend_from_slice(&2u16.to_be_bytes());
    sh_exts.extend_from_slice(&0x0304u16.to_be_bytes());
    let mut key_share_data = group.to_be_bytes().to_vec();
    key_share_data.extend_from_slice(&(server_share.len() as u16).to_be_bytes());
    key_share_data.extend_from_slice(&server_share);
    sh_exts.extend_from_slice(&51u16.to_be_bytes());
    sh_exts.extend_from_slice(&(key_share_data.len() as u16).to_be_bytes());
    sh_exts.extend_from_slice(&key_share_data);
    sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&sh_exts);
    let mut server_hello = vec![2u8];
    server_hello.extend_from_slice(&(sh_body.len() as u32).to_be_bytes()[1..]);
    server_hello.extend_from_slice(&sh_body);
    {
        let mut conf_hello = server_hello.clone();
        // Random is at message offset 4 + 2; zero its last 8.
        conf_hello[4 + 2 + 24..4 + 2 + 32].fill(0);
        let mut conf_transcript = inner_message.clone();
        conf_transcript.extend_from_slice(&conf_hello);
        let zeros = vec![0u8; suite.hash_len()];
        let secret = suite.hkdf_extract(&zeros, &inner.random);
        let confirmation = suite.expand_label(
            &secret,
            "ech accept confirmation",
            &suite.hash(&conf_transcript),
            8,
        );
        server_random[24..].copy_from_slice(&confirmation);
        server_hello[4 + 2 + 24..4 + 2 + 32].copy_from_slice(&confirmation);
    }
    let mut transcript = inner_message;
    transcript.extend_from_slice(&server_hello);
    let zeros = vec![0u8; suite.hash_len()];
    let early = suite.hkdf_extract(&zeros, &zeros);
    let derived = suite.derive_secret(&early, "derived", &[]);
    let handshake_secret = suite.hkdf_extract(&derived, &shared);
    let client_hs = suite.derive_secret(&handshake_secret, "c hs traffic", &transcript);
    let server_hs = suite.derive_secret(&handshake_secret, "s hs traffic", &transcript);

    // EncryptedExtensions: ALPN + server_name acknowledgement.
    let mut ee_exts = Vec::new();
    if !sni.is_empty() {
        ee_exts.extend_from_slice(&0u16.to_be_bytes());
        ee_exts.extend_from_slice(&0u16.to_be_bytes());
    }
    if let Some(alpn) = &selected_alpn {
        let mut list = vec![alpn.len() as u8];
        list.extend_from_slice(alpn.as_bytes());
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        ee_exts.extend_from_slice(&16u16.to_be_bytes());
        ee_exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ee_exts.extend_from_slice(&data);
    }
    let mut flight = Vec::new();
    let push_msg = |flight: &mut Vec<u8>, msg_type: u8, body: &[u8]| {
        flight.push(msg_type);
        flight.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        flight.extend_from_slice(body);
    };
    let mut ee_body = (ee_exts.len() as u16).to_be_bytes().to_vec();
    ee_body.extend_from_slice(&ee_exts);
    push_msg(&mut flight, 8, &ee_body);
    transcript.extend_from_slice(&flight);

    // Certificate.
    let mut cert_list = Vec::new();
    for cert in &chain {
        cert_list.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
        cert_list.extend_from_slice(cert);
        cert_list.extend_from_slice(&0u16.to_be_bytes());
    }
    let mut cert_body = vec![0u8];
    cert_body.extend_from_slice(&(cert_list.len() as u32).to_be_bytes()[1..]);
    cert_body.extend_from_slice(&cert_list);
    let cert_start = flight.len();
    push_msg(&mut flight, 11, &cert_body);
    transcript.extend_from_slice(&flight[cert_start..]);

    // CertificateVerify.
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&suite.hash(&transcript));
    let signature = signer
        .sign(&signed)
        .map_err(|e| msg(format!("tls ech: sign CertificateVerify: {e}")))?;
    let mut cv_body = u16::from(signer.scheme()).to_be_bytes().to_vec();
    cv_body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    cv_body.extend_from_slice(&signature);
    let cv_start = flight.len();
    push_msg(&mut flight, 15, &cv_body);
    transcript.extend_from_slice(&flight[cv_start..]);

    // Finished.
    let finished_key = suite.expand_label(&server_hs, "finished", &[], suite.hash_len());
    let verify_data = suite.hmac(&finished_key, &suite.hash(&transcript));
    let fin_start = flight.len();
    push_msg(&mut flight, 20, &verify_data);
    transcript.extend_from_slice(&flight[fin_start..]);

    // Send ServerHello + CCS + encrypted flight (record-split).
    let mut out = vec![HANDSHAKE, 0x03, 0x03];
    out.extend_from_slice(&(server_hello.len() as u16).to_be_bytes());
    out.extend_from_slice(&server_hello);
    out.extend_from_slice(&[CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1]);
    let server_key = suite.expand_label(&server_hs, "key", &[], suite.key_len());
    let server_iv = suite.expand_label(&server_hs, "iv", &[], 12);
    for (server_seq, chunk) in flight.chunks(16 * 1024 - 64).enumerate() {
        let mut inner_plain = chunk.to_vec();
        inner_plain.push(HANDSHAKE);
        let header = record_header(APPLICATION_DATA, inner_plain.len() + 16);
        let cipher = suite.aead(
            &server_key,
            &server_iv,
            server_seq as u64,
            &header,
            &inner_plain,
            true,
        )?;
        out.extend_from_slice(&header);
        out.extend_from_slice(&cipher);
    }
    stream.write_all(&out).await?;

    // Client Finished; skip CCS and any 0-RTT early-data
    // records (encrypted under early keys, undecryptable here).
    let client_key = suite.expand_label(&client_hs, "key", &[], suite.key_len());
    let client_iv = suite.expand_label(&client_hs, "iv", &[], 12);
    let mut skipped_early = 0usize;
    loop {
        let (content_type, payload) = read_record(&mut stream).await?;
        match content_type {
            CHANGE_CIPHER_SPEC => continue,
            APPLICATION_DATA => {
                let header = record_header(APPLICATION_DATA, payload.len());
                let plain = match suite.aead(&client_key, &client_iv, 0, &header, &payload, false) {
                    Ok(plain) => plain,
                    Err(_) => {
                        skipped_early += 1;
                        if skipped_early > 1024 {
                            return Err(msg("tls ech: too many early-data records"));
                        }
                        continue;
                    }
                };
                let (content, inner_type) = strip_inner(&plain)?;
                if inner_type != HANDSHAKE {
                    return Err(msg("tls ech: expected client Finished"));
                }
                // Finished may share the record with nothing
                // else in practice; verify the first message.
                let mut r = Reader::new(content);
                if r.u8()? != 20 {
                    return Err(msg("tls ech: expected client Finished"));
                }
                let verify = r.vec24()?.to_vec();
                let finished_key =
                    suite.expand_label(&client_hs, "finished", &[], suite.hash_len());
                let expected = suite.hmac(&finished_key, &suite.hash(&transcript));
                if verify != expected {
                    return Err(msg("tls ech: client Finished verification failed"));
                }
                break;
            }
            _ => return Err(msg("tls ech: unexpected record before client Finished")),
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
    // app_bridge writes with its `client` keys and reads with
    // its `server` keys (client perspective); swap.
    Ok((
        app_bridge(
            stream,
            suite,
            (app_server_key, app_server_iv),
            (app_client_key, app_client_iv),
            Vec::new(),
        ),
        selected_alpn,
    ))
}

/// Accept one inbound TLS connection honoring server ECH.
/// Without ECH this is tls_server_config + tls_accept_alpn.
/// Explicit min_version/max_version 1.0/1.1 dispatches to the
/// optional legacy backend (feature `legacy-tls`, default
/// off) before either; the default minimum stays TLS 1.2.
pub async fn tls_accept_options(
    stream: BoxStream,
    tls: &option::InboundTlsOptions,
    default_alpn: &[&str],
    handshake_timeout: Option<std::time::Duration>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    // Unified inbound version resolution before reading any
    // ClientHello byte: an explicit TLS 1.0/1.1 bound routes
    // to the OpenSSL legacy backend (conflicts and the
    // feature gate error explicitly, no downgrade); every
    // other range goes through resolve_server_versions
    // (min > max errors instead of one bound winning).
    if crate::tls::legacy_version_requested(&tls.min_version, &tls.max_version) {
        crate::tls::check_legacy_version_pair(&tls.min_version, &tls.max_version)?;
        let mut conflicts = Vec::new();
        if tls.ech_enabled {
            conflicts.push("ech");
        }
        if tls.reality.as_ref().is_some_and(|r| r.enabled) {
            conflicts.push("reality");
        }
        if !conflicts.is_empty() {
            return Err(msg(format!(
                "tls: min_version/max_version {} cannot be combined with {} (legacy TLS backend)",
                if tls.min_version.is_empty() {
                    tls.max_version.as_str()
                } else {
                    tls.min_version.as_str()
                },
                conflicts.join(", ")
            )));
        }
        #[cfg(not(feature = "legacy-tls"))]
        return Err(crate::tls::legacy_tls_unavailable_error(
            &tls.min_version,
            &tls.max_version,
        ));
        #[cfg(feature = "legacy-tls")]
        {
            let accept = crate::legacy_tls::accept_legacy(stream, tls, default_alpn);
            return match handshake_timeout {
                Some(timeout) if !timeout.is_zero() => tokio::time::timeout(timeout, accept)
                    .await
                    .map_err(|_| msg("tls: handshake timeout"))?,
                _ => accept.await,
            };
        }
    }
    crate::tls_dispatch::resolve_server_versions(&tls.min_version, &tls.max_version)?;
    if !tls.ech_enabled {
        let config = crate::tls::tls_server_config(tls, default_alpn)?;
        return crate::tls::tls_accept_alpn(stream, config, handshake_timeout).await;
    }
    let accept = ech_accept_outer(stream, tls, default_alpn);
    match handshake_timeout {
        Some(timeout) if !timeout.is_zero() => tokio::time::timeout(timeout, accept)
            .await
            .map_err(|_| msg("tls: handshake timeout"))?,
        _ => accept.await,
    }
}

async fn ech_accept_outer(
    mut stream: BoxStream,
    tls: &option::InboundTlsOptions,
    default_alpn: &[&str],
) -> Result<(BoxStream, Option<String>), CoreError> {
    // Combinations this path cannot honor, listed together.
    let mut problems = Vec::new();
    if tls.reality.as_ref().is_some_and(|r| r.enabled) {
        problems.push("reality with ech");
    }
    if tls.certificate_provider.is_some() || tls.acme.is_some() {
        problems.push("certificate_provider/acme with ech");
    }
    if !matches!(tls.client_authentication.as_str(), "" | "no")
        || !tls.client_certificate_sha256.is_empty()
        || !tls.client_certificate_public_key_sha256.is_empty()
    {
        problems.push("client_authentication with ech");
    }
    if tls.max_version == "1.2" || tls.min_version == "1.0" || tls.min_version == "1.1" {
        problems.push("tls version below 1.3 with ech");
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "tls ech: unimplemented combinations: {}",
            problems.join(", ")
        )));
    }
    let keys = parse_ech_keys(tls)?;
    // Read the first handshake message (ClientHello), keeping
    // the raw records for verbatim replay on ECH rejection.
    let mut raw_records = Vec::new();
    let mut message = Vec::new();
    loop {
        let mut header = [0u8; 5];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| msg(format!("tls ech: read ClientHello: {e}")))?;
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > 64 * 1024 {
            return Err(msg("tls ech: ClientHello record too large"));
        }
        let mut payload = vec![0u8; len];
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| msg(format!("tls ech: read ClientHello: {e}")))?;
        raw_records.extend_from_slice(&header);
        raw_records.extend_from_slice(&payload);
        if header[0] != HANDSHAKE {
            break;
        }
        message.extend_from_slice(&payload);
        if message.len() >= 4 {
            let body_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
            if message.len() >= 4 + body_len {
                message.truncate(4 + body_len);
                break;
            }
        }
        if message.len() > 256 * 1024 {
            return Err(msg("tls ech: ClientHello too large"));
        }
    }
    let replay = |stream: BoxStream, raw_records: Vec<u8>| PrependStream {
        prefix: std::io::Cursor::new(raw_records),
        inner: stream,
    };
    let outer = if message.len() > 4 && message[0] == 1 {
        parse_hello_body(&message[4..]).ok()
    } else {
        None
    };
    let Some(outer) = outer else {
        let config = crate::tls::tls_server_config(tls, default_alpn)?;
        return crate::tls::tls_accept_alpn(Box::pin(replay(stream, raw_records)), config, None)
            .await;
    };
    match decrypt_ech(&message, &outer, &keys) {
        Some((inner_message, inner)) => {
            ech_accept(
                stream,
                tls,
                default_alpn,
                inner_message,
                inner,
                outer.session_id.clone(),
            )
            .await
        }
        None => {
            // ECH rejected / GREASE / no offer: outer hello
            // through rustls (no retry_configs, see module doc).
            let config = crate::tls::tls_server_config(tls, default_alpn)?;
            crate::tls::tls_accept_alpn(Box::pin(replay(stream, raw_records)), config, None).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_key_share_secp521r1_agrees() {
        use p521::elliptic_curve::sec1::ToEncodedPoint;
        let mut bytes = [7u8; 66];
        bytes[0] = 0;
        let client_secret = p521::SecretKey::from_slice(&bytes).unwrap();
        let client_share = client_secret
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let (server_share, shared) = server_key_share(25, &client_share).unwrap();
        assert_eq!(server_share.len(), 133);
        assert_eq!(shared.len(), 66);
        let peer = p521::PublicKey::from_sec1_bytes(&server_share).unwrap();
        let expected =
            p521::ecdh::diffie_hellman(client_secret.to_nonzero_scalar(), peer.as_affine());
        assert_eq!(shared, expected.raw_secret_bytes().as_slice());
        assert!(server_key_share(25, &client_share[..65]).is_err());
    }
}
