//! Server-side ECH (Encrypted Client Hello) and the
//! hand-written TLS 1.3 server flight for inbound TLS,
//! official: `common/tls/ech.go` parseECHServerConfig +
//! `common/tls/std_server.go` (Go crypto/tls
//! EncryptedClientHelloKeys), wire format RFC 9849 §7.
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
//! (§7.2). An ECH offer that cannot be accepted (GREASE,
//! unknown config, undecryptable) completes on the outer
//! hello for the public name with `retry_configs` (the
//! current ECHConfigList) in EncryptedExtensions (§7.1).
//! Connections without an ECH offer replay verbatim into
//! the rustls server (TLS 1.2 clients keep working), unless
//! kernel_tx/kernel_rx is set: then the same hand-written
//! flight runs plain and the traffic secrets are installed
//! into the Linux kernel (ktls.rs).
//!
//! Client authentication (request / require-any /
//! verify-if-given / require-and-verify, certificate pins)
//! and certificate_provider/acme resolution run on this
//! flight too, including under ECH. The flight builder and
//! client-flight verifier are shared with the QUIC ECH
//! crypto session (ech_quic.rs).
//!
//! Deviations (explicit): no HelloRetryRequest is generated
//! (a key share for x25519 / X25519MLKEM768 / secp256r1 /
//! secp384r1 / secp521r1 must be present, as Go/rustls
//! clients send); no session tickets are issued on this
//! path (no resumption/0-RTT acceptance, early data records
//! are skipped); kernel TLS is TLS 1.3-only here.

use common::{msg, BoxStream, CoreError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::tls13::{
    app_bridge, rand_bytes, read_record, record_header, strip_inner, Reader, Suite,
    APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE,
};

const EXT_ECH: u16 = 0xfe0d;
const EXT_ECH_OUTER_EXTENSIONS: u16 = 0xfd00;

/// One ECH key + config (tls.EncryptedClientHelloKey).
pub struct EchKey {
    pub private_key: Vec<u8>,
    /// Full ECHConfig encoding (version + length + contents),
    /// as it appears in the config list; part of the HPKE info.
    pub config: Vec<u8>,
    pub config_id: u8,
    pub kem_id: u16,
    pub suites: Vec<(u16, u16)>,
}

pub(crate) fn read_pem_source(
    inline: &[String],
    path: &str,
    what: &str,
) -> Result<Option<String>, CoreError> {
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

fn validate_public_name(name: &[u8]) -> Result<(), CoreError> {
    // RFC 9849 4.2: public_name is a DNS name; reject
    // empty/oversized/non-ASCII and malformed labels.
    let Ok(name) = std::str::from_utf8(name) else {
        return Err(msg("tls ech: public_name not utf-8"));
    };
    if name.is_empty() || name.len() > 253 {
        return Err(msg("tls ech: invalid public_name length"));
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(msg(format!("tls ech: invalid public_name {name}")));
        }
    }
    Ok(())
}

/// common/tls/ech.go parseECHKeys + UnmarshalECHKeys, with the
/// ECHConfig contents parsed (ech_shared.go marshalECHConfig
/// inverse).
pub fn parse_ech_keys(tls: &common::InboundTlsOptions) -> Result<Vec<EchKey>, CoreError> {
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
        if cr.pos != config.len() {
            return Err(msg("tls ech: trailing bytes in ECHConfig"));
        }
        let mut cr = Reader::new(&contents);
        let config_id = cr.u8().map_err(|_| msg("tls ech: parse config"))?;
        let kem_id = cr.u16().map_err(|_| msg("tls ech: parse config"))?;
        let public_key = cr
            .vec16()
            .map_err(|_| msg("tls ech: parse config"))?
            .to_vec();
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
        // 118: full ECHConfigContents structure:
        // maximum_name_length, public_name, extensions,
        // completely consumed; duplicate extensions and
        // unknown mandatory extensions (type high bit set,
        // RFC 9849 4.2) reject at load.
        let _maximum_name_length = cr.u8().map_err(|_| msg("tls ech: parse config"))?;
        let public_name = cr
            .vec8()
            .map_err(|_| msg("tls ech: parse config"))?
            .to_vec();
        validate_public_name(&public_name)?;
        let extensions = cr
            .vec16()
            .map_err(|_| msg("tls ech: parse config"))?
            .to_vec();
        if cr.pos != contents.len() {
            return Err(msg("tls ech: trailing bytes in ECHConfigContents"));
        }
        let mut er = Reader::new(&extensions);
        let mut seen_ext: Vec<u16> = Vec::new();
        while er.pos < extensions.len() {
            let ext_type = er
                .u16()
                .map_err(|_| msg("tls ech: parse config extensions"))?;
            let _data = er
                .vec16()
                .map_err(|_| msg("tls ech: parse config extensions"))?;
            if seen_ext.contains(&ext_type) {
                return Err(msg(format!(
                    "tls ech: duplicate ECHConfig extension {ext_type:#06x}"
                )));
            }
            seen_ext.push(ext_type);
            if ext_type & 0x8000 != 0 {
                return Err(msg(format!(
                    "tls ech: unknown mandatory ECHConfig extension {ext_type:#06x}"
                )));
            }
        }
        // 115/116: unknown KEM errors at load, and the
        // config public key must match the private key;
        // a mismatch otherwise only surfaces as every
        // ECH offer silently failing to decrypt.
        let derived = crate::hpke::public_from_secret(kem_id, &private_key).map_err(|e| {
            msg(format!(
                "tls ech: unsupported kem {kem_id:#06x} or bad private key: {e}"
            ))
        })?;
        if derived != public_key {
            return Err(msg("tls ech: config public key does not match private key"));
        }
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
    // 118/120: duplicate config_id is legal (key rotation
    // overlap) and decrypt tries every candidate, but it
    // is worth a diagnostic: offers become ambiguous.
    for (i, key) in keys.iter().enumerate() {
        if keys[..i].iter().any(|k| k.config_id == key.config_id) {
            eprintln!(
                "tls ech: duplicate config_id {} ({} candidate keys will be tried)",
                key.config_id,
                keys.iter().filter(|k| k.config_id == key.config_id).count()
            );
        }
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

pub struct Extension {
    pub ext_type: u16,
    pub data: Vec<u8>,
    /// Raw type+length+data encoding.
    raw: Vec<u8>,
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
    let candidates: Vec<&EchKey> = keys
        .iter()
        .filter(|k| k.config_id == config_id && k.suites.contains(&(kdf_id, aead_id)))
        .collect();
    if candidates.is_empty() {
        return Ok(None);
    }
    // AAD: ClientHelloOuterAAD (§5.2): the serialized
    // ClientHello structure with the payload zeroed, WITHOUT
    // the four-byte Handshake header (Go crypto/tls ech.go
    // decryptECHPayload: hello[4:]).
    // Locate the payload inside the handshake message: the
    // extension raw bytes appear verbatim in the message.
    let Some(ext_pos) = outer_message
        .windows(ech.raw.len())
        .position(|w| w == ech.raw.as_slice())
    else {
        return Ok(None);
    };
    let payload_pos = ext_pos + 4 + payload_offset_in_ext;
    let mut aad = outer_message[4..].to_vec();
    aad[payload_pos - 4..payload_pos - 4 + payload.len()].fill(0);
    for key in candidates {
        // HPKE info: "tls ech" || 0x00 || ECHConfig (§6.1).
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&key.config);
        let Ok(encoded) = crate::hpke::hpke_open(
            key.kem_id,
            kdf_id,
            aead_id,
            &enc,
            &info,
            &aad,
            &payload,
            &key.private_key,
        ) else {
            continue;
        };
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
fn decode_err(what: &str) -> FlightError {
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

/// How the ClientHello was classified (RFC 9849 §7):
/// plain (no ECH offer / kernel-TLS plain inbound), ECH
/// accepted (inner hello, accept confirmation), or ECH
/// rejected (outer hello authenticated for the public name,
/// `retry_configs` carried in EncryptedExtensions so the
/// client learns the current ECHConfigList).
pub enum ServerMode {
    Plain,
    EchAccepted,
    EchRejected { retry_configs: Vec<u8> },
}

/// Handshake failure with the TLS alert to send first
/// (TCP path; QUIC maps it to a CRYPTO_ERROR instead).
#[derive(Debug)]
pub struct FlightError {
    pub alert: Option<u8>,
    pub error: CoreError,
}

impl FlightError {
    fn new(alert: u8, message: impl Into<String>) -> Self {
        Self {
            alert: Some(alert),
            error: msg(message.into()),
        }
    }
    fn plain(error: CoreError) -> Self {
        Self { alert: None, error }
    }
}

impl From<CoreError> for FlightError {
    fn from(error: CoreError) -> Self {
        Self::plain(error)
    }
}

/// ECHConfigList encoding of the configured keys
/// (retry_configs payload, RFC 9849 §7.1).
pub fn ech_config_list(keys: &[EchKey]) -> Vec<u8> {
    let mut list = Vec::new();
    for key in keys {
        list.extend_from_slice(&key.config);
    }
    let mut out = (list.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&list);
    out
}

fn client_auth_requested(tls: &common::InboundTlsOptions) -> bool {
    // std_server.go promotion included: CA/pin alone (mode
    // unset) requests and requires a certificate (F-T1).
    !matches!(
        crate::tls::client_auth_plan(tls),
        Ok(crate::tls::ClientAuthPlan::None)
    )
}

fn client_roots_der(tls: &common::InboundTlsOptions) -> Result<Vec<Vec<u8>>, CoreError> {
    let mut pems: Vec<String> = tls.client_certificate.clone();
    for path in &tls.client_certificate_path {
        pems.push(
            std::fs::read_to_string(path)
                .map_err(|e| msg(format!("tls: read client certificate: {e}")))?,
        );
    }
    let mut roots = Vec::new();
    for pem in &pems {
        roots.extend(crate::tls::pem_blocks(pem, "CERTIFICATE"));
    }
    Ok(roots)
}

/// Subject DN (raw DER) of a certificate, for the
/// CertificateRequest certificate_authorities extension.
fn cert_subject_dn(cert: &[u8]) -> Option<Vec<u8>> {
    use crate::tls13::{der_children, der_content};
    let outer = der_children(der_content(cert));
    if outer.len() != 3 {
        return None;
    }
    let tbs = der_children(der_content(outer[0]));
    let subject_index = if !tbs.is_empty() && tbs[0][0] == 0xa0 {
        5
    } else {
        4
    };
    tbs.get(subject_index).map(|dn| dn.to_vec())
}

const CLIENT_SIGALGS: [u16; 7] = [0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806];

fn certificate_request_body(tls: &common::InboundTlsOptions) -> Vec<u8> {
    let mut exts = Vec::new();
    let mut sigalgs = Vec::new();
    for scheme in CLIENT_SIGALGS {
        sigalgs.extend_from_slice(&scheme.to_be_bytes());
    }
    let mut data = (sigalgs.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(&sigalgs);
    exts.extend_from_slice(&13u16.to_be_bytes());
    exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
    exts.extend_from_slice(&data);
    // certificate_authorities (47): CA names from the
    // configured client roots, like Go's ClientCAs subjects.
    if let Ok(roots) = client_roots_der(tls) {
        let mut list = Vec::new();
        for root in &roots {
            if let Some(dn) = cert_subject_dn(root) {
                list.extend_from_slice(&(dn.len() as u16).to_be_bytes());
                list.extend_from_slice(&dn);
            }
        }
        if !list.is_empty() {
            let mut data = (list.len() as u16).to_be_bytes().to_vec();
            data.extend_from_slice(&list);
            exts.extend_from_slice(&47u16.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&data);
        }
    }
    let mut body = vec![0u8]; // empty request context
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    body
}

type ServerSigner = (Vec<Vec<u8>>, Box<dyn rustls::sign::Signer>);

/// Certificate chain + signer for the hello: static
/// certificate/key, or the certificate_provider / legacy
/// acme provider resolved by SNI+ALPN (std_server.go
/// GetCertificate; a provider miss fails the handshake,
/// never falls back to a static certificate).
fn load_server_signer(
    tls: &common::InboundTlsOptions,
    sni: &str,
    client_alpn: &[String],
    offered_schemes: &[rustls::SignatureScheme],
) -> Result<ServerSigner, FlightError> {
    if let Some(key) = crate::cert_provider::tls_provider_key(tls) {
        if tls.certificate_provider_key.is_some() && tls.acme_provider_key.is_some() {
            return Err(msg("certificate_provider and acme are mutually exclusive").into());
        }
        if tls.insecure {
            return Err(msg("tls: insecure is unused with certificate_provider").into());
        }
        let provider = crate::cert_provider::lookup(&key).ok_or_else(|| {
            FlightError::plain(msg(format!(
                "certificate provider not found: {}",
                key.trim_start_matches('\u{1}')
            )))
        })?;
        let alpn: Vec<Vec<u8>> = client_alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        let certified = provider
            .resolve((!sni.is_empty()).then_some(sni), &alpn)
            .ok_or_else(|| {
                FlightError::new(112, format!("tls: no certificate for server name {sni}"))
            })?;
        let chain: Vec<Vec<u8>> = certified
            .cert
            .iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect();
        let signer = certified
            .key
            .choose_scheme(offered_schemes)
            .ok_or_else(|| msg("tls: no common signature scheme for server key"))?;
        return Ok((chain, signer));
    }
    // F-T2: insecure with neither certificate nor key
    // generates per-SNI self-signed (std_server.go), ECH
    // flight included.
    if tls.insecure
        && tls.certificate.is_empty()
        && tls.certificate_path.is_empty()
        && tls.key.is_empty()
        && tls.key_path.is_empty()
    {
        let certified = crate::tls::generate_self_signed(sni)
            .ok_or_else(|| msg("tls: generate self-signed certificate"))?;
        let chain: Vec<Vec<u8>> = certified
            .cert
            .iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect();
        let signer = certified
            .key
            .choose_scheme(offered_schemes)
            .ok_or_else(|| msg("tls: no common signature scheme for server key"))?;
        return Ok((chain, signer));
    }
    let cert_pem = read_pem_source(&tls.certificate, &tls.certificate_path, "certificate")?
        .ok_or_else(|| msg("tls: missing certificate"))?;
    let key_pem =
        read_pem_source(&tls.key, &tls.key_path, "key")?.ok_or_else(|| msg("tls: missing key"))?;
    let chain = crate::tls::pem_blocks(&cert_pem, "CERTIFICATE");
    if chain.is_empty() {
        return Err(msg("tls: failed to parse certificate").into());
    }
    let key_der = crate::tls::pem_blocks(&key_pem, "")
        .into_iter()
        .next()
        .ok_or_else(|| msg("tls: failed to parse key"))?;
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
        .map_err(|e| msg(format!("tls: parse key: {e}")))?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| msg(format!("tls: key pair: {e}")))?;
    rustls::sign::CertifiedKey::new(
        chain
            .iter()
            .cloned()
            .map(rustls::pki_types::CertificateDer::from)
            .collect(),
        signing_key.clone(),
    )
    .keys_match()
    .map_err(|e| msg(format!("tls: certificate/key mismatch: {e}")))?;
    let signer = signing_key
        .choose_scheme(offered_schemes)
        .ok_or_else(|| msg("tls: no common signature scheme for server key"))?;
    Ok((chain, signer))
}

/// Everything a server handshake produces before the client
/// flight is read: shared by the TCP record layer here and
/// the QUIC crypto session (ech_quic.rs).
pub struct ServerFlight {
    pub server_hello: Vec<u8>,
    /// EncryptedExtensions..Finished handshake messages.
    pub flight: Vec<u8>,
    pub suite: Suite,
    pub client_hs: Vec<u8>,
    pub server_hs: Vec<u8>,
    pub client_app: Vec<u8>,
    pub server_app: Vec<u8>,
    pub selected_alpn: Option<String>,
    /// Transcript through the server Finished.
    pub transcript: Vec<u8>,
    /// Exporter master secret (RFC 8446 7.5).
    pub exporter_secret: Vec<u8>,
}

/// Build the TLS 1.3 server flight for a classified
/// ClientHello. `extra_ee` carries transport-specific
/// EncryptedExtensions (QUIC transport parameters, 0x39).
/// No HelloRetryRequest is generated: a key share for
/// x25519 / X25519MLKEM768 / secp256r1 / secp384r1 /
/// secp521r1 must be present, as Go/rustls clients send.
#[allow(clippy::too_many_arguments)]
pub fn build_server_flight(
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    hello_message: &[u8],
    hello: &HelloParts,
    mode: &ServerMode,
    extra_ee: &[(u16, Vec<u8>)],
    alpn_required: bool,
) -> Result<ServerFlight, FlightError> {
    if !hello_u16_list(hello, 43)?.contains(&0x0304) {
        return Err(FlightError::new(
            70, // protocol_version
            "tls: client hello does not offer TLS 1.3",
        ));
    }
    // SNI policy on the (inner, when ECH accepted) name.
    let sni = hello_sni(hello)?;
    if tls.reject_unknown_sni {
        let mut names = tls.server_names.clone();
        if let Some(name) = &tls.server_name {
            names.push(name.clone());
        }
        if !names.is_empty() && !names.iter().any(|n| n.eq_ignore_ascii_case(&sni)) {
            return Err(FlightError::new(
                112, // unrecognized_name
                format!("tls: unknown server name {sni}"),
            ));
        }
    }
    // Cipher suite: server preference, honoring the
    // cipher_suites name filter like tls_server_config.
    let suite = [0x1301u16, 0x1303, 0x1302]
        .into_iter()
        .filter(|id| hello.cipher_suites.contains(id))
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
        return Err(FlightError::new(
            40, // handshake_failure
            "tls: no common TLS 1.3 cipher suite",
        ));
    };
    let suite_id = match suite {
        Suite::Aes128Sha256 => 0x1301u16,
        Suite::Aes256Sha384 => 0x1302,
        Suite::ChaChaSha256 => 0x1303,
    };
    // Key share: prefer x25519, then X25519MLKEM768, P-256,
    // P-384, P-521, honoring curve_preferences names.
    let shares = hello_key_shares(hello)?;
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
        return Err(FlightError::new(
            40,
            "tls: no supported key share in client hello (HelloRetryRequest unimplemented)",
        ));
    };
    let (server_share, shared) = server_key_share(group, &client_share)?;
    // ALPN: configured list wins, else caller default. A
    // pure acme-tls/1 offer to a provider inbound selects
    // the challenge protocol (std_server.go).
    let client_alpn = hello_alpn(hello)?;
    let acme_offer = client_alpn == ["acme-tls/1"]
        && crate::cert_provider::tls_provider_key(tls)
            .and_then(|key| crate::cert_provider::lookup(&key))
            .is_some_and(|provider| {
                provider
                    .acme_next_protos()
                    .iter()
                    .any(|proto| proto == "acme-tls/1")
            });
    let server_alpn: Vec<String> = if tls.alpn.is_empty() {
        default_alpn.iter().map(|s| s.to_string()).collect()
    } else {
        tls.alpn.clone()
    };
    let selected_alpn = if acme_offer {
        Some("acme-tls/1".to_string())
    } else if server_alpn.is_empty() {
        None
    } else {
        match server_alpn
            .iter()
            .find(|a| client_alpn.contains(a))
            .cloned()
        {
            Some(alpn) => Some(alpn),
            None if client_alpn.is_empty() && !alpn_required => None,
            None => {
                return Err(FlightError::new(
                    120, // no_application_protocol
                    "tls: no common ALPN protocol",
                ));
            }
        }
    };
    let offered_schemes: Vec<rustls::SignatureScheme> = hello_u16_list(hello, 13)?
        .into_iter()
        .map(rustls::SignatureScheme::from)
        .collect();
    let (chain, signer) = load_server_signer(tls, &sni, &client_alpn, &offered_schemes)?;
    // Config errors (pin+CA conflict, verify mode without
    // CA/pin, CA PEM with no certificate) fail before the
    // flight, like std_server.go construction.
    match crate::tls::client_auth_plan(tls)? {
        crate::tls::ClientAuthPlan::VerifyCa { .. } if client_roots_der(tls)?.is_empty() => {
            return Err(msg("tls: invalid client certificate strings").into());
        }
        _ => {}
    }

    // ServerHello; ECH accept confirmation (§7.2) when the
    // inner hello was accepted: confirmation =
    // HKDF-Expand-Label(HKDF-Extract(0, inner.random),
    // "ech accept confirmation", transcript_ech_conf, 8),
    // transcript over inner hello + ServerHello with the
    // last 8 random bytes zeroed.
    let mut sh_body = vec![0x03, 0x03];
    let mut server_random = rand_bytes(32);
    sh_body.extend_from_slice(&server_random);
    sh_body.push(hello.session_id.len() as u8);
    sh_body.extend_from_slice(&hello.session_id);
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
    if matches!(mode, ServerMode::EchAccepted) {
        let mut conf_hello = server_hello.clone();
        conf_hello[4 + 2 + 24..4 + 2 + 32].fill(0);
        let mut conf_transcript = hello_message.to_vec();
        conf_transcript.extend_from_slice(&conf_hello);
        let zeros = vec![0u8; suite.hash_len()];
        let secret = suite.hkdf_extract(&zeros, &hello.random);
        let confirmation = suite.expand_label(
            &secret,
            "ech accept confirmation",
            &suite.hash(&conf_transcript),
            8,
        );
        server_random[24..].copy_from_slice(&confirmation);
        server_hello[4 + 2 + 24..4 + 2 + 32].copy_from_slice(&confirmation);
    }
    let mut transcript = hello_message.to_vec();
    transcript.extend_from_slice(&server_hello);
    let zeros = vec![0u8; suite.hash_len()];
    let early = suite.hkdf_extract(&zeros, &zeros);
    let derived = suite.derive_secret(&early, "derived", &[]);
    let handshake_secret = suite.hkdf_extract(&derived, &shared);
    let client_hs = suite.derive_secret(&handshake_secret, "c hs traffic", &transcript);
    let server_hs = suite.derive_secret(&handshake_secret, "s hs traffic", &transcript);

    // EncryptedExtensions: server_name acknowledgement,
    // ALPN, ECH retry_configs on rejection, transport extras.
    let mut ee_exts = Vec::new();
    let push_ext = |ee_exts: &mut Vec<u8>, ext_type: u16, data: &[u8]| {
        ee_exts.extend_from_slice(&ext_type.to_be_bytes());
        ee_exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ee_exts.extend_from_slice(data);
    };
    if !sni.is_empty() {
        push_ext(&mut ee_exts, 0, &[]);
    }
    if let Some(alpn) = &selected_alpn {
        let mut list = vec![alpn.len() as u8];
        list.extend_from_slice(alpn.as_bytes());
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        push_ext(&mut ee_exts, 16, &data);
    }
    if let ServerMode::EchRejected { retry_configs } = mode {
        push_ext(&mut ee_exts, EXT_ECH, retry_configs);
    }
    for (ext_type, data) in extra_ee {
        push_ext(&mut ee_exts, *ext_type, data);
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

    // CertificateRequest when client authentication is
    // configured (also under ECH: the request travels in
    // the encrypted flight, the inner SNI stays hidden).
    if client_auth_requested(tls) {
        let start = flight.len();
        push_msg(&mut flight, 13, &certificate_request_body(tls));
        transcript.extend_from_slice(&flight[start..]);
    }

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
        .map_err(|e| msg(format!("tls: sign CertificateVerify: {e}")))?;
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

    let derived = suite.derive_secret(&handshake_secret, "derived", &[]);
    let master = suite.hkdf_extract(&derived, &zeros);
    let client_app = suite.derive_secret(&master, "c ap traffic", &transcript);
    let server_app = suite.derive_secret(&master, "s ap traffic", &transcript);
    let exporter_secret = suite.derive_secret(&master, "exp master", &transcript);
    Ok(ServerFlight {
        server_hello,
        flight,
        suite,
        client_hs,
        server_hs,
        client_app,
        server_app,
        selected_alpn,
        transcript,
        exporter_secret,
    })
}

/// Verify the client flight ([Certificate,
/// CertificateVerify,] Finished) against the configured
/// client authentication (std_server.go ClientAuth mapping,
/// same modes as tls_server_config; pins replace chain
/// verification like ClientPinVerifier there). Returns the
/// verified client certificate chain (empty when the client
/// presented none and the mode allows that); callers must
/// use this chain as the peer identity instead of
/// re-parsing Certificate messages themselves.
///
/// Official semantics (sing-box std_server.go over Go
/// crypto/tls, pinned_certificate_test.go, F-T1): CA/pin
/// alone promotes NoClientCert to RequireAndVerify; pin/CA
/// apply only in verify-if-given/require-and-verify, while
/// request/require-any ignore both and accept any
/// certificate (proof of possession only).
pub fn verify_client_flight(
    tls: &common::InboundTlsOptions,
    suite: Suite,
    transcript_through_server_finished: &[u8],
    client_hs: &[u8],
    messages: &[(u8, Vec<u8>)],
) -> Result<Vec<Vec<u8>>, FlightError> {
    let mut transcript = transcript_through_server_finished.to_vec();
    let mut client_certs: Vec<Vec<u8>> = Vec::new();
    let mut saw_certificate = false;
    let mut saw_verify = false;
    let mut saw_finished = false;
    for (msg_type, body) in messages {
        // Finished terminates the client flight: anything
        // after it (a second Certificate above all) is a
        // protocol violation, never a new identity.
        if saw_finished {
            return Err(FlightError::new(
                10, // unexpected_message
                format!("tls: client handshake message {msg_type} after Finished"),
            ));
        }
        let mut raw = vec![*msg_type];
        raw.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        raw.extend_from_slice(body);
        match msg_type {
            11 => {
                if saw_certificate {
                    return Err(FlightError::new(
                        10,
                        "tls: duplicate client Certificate message",
                    ));
                }
                if saw_verify {
                    return Err(FlightError::new(
                        10,
                        "tls: client Certificate after CertificateVerify",
                    ));
                }
                if !client_auth_requested(tls) {
                    return Err(FlightError::new(
                        10,
                        "tls: unsolicited client Certificate message",
                    ));
                }
                saw_certificate = true;
                let mut r = Reader::new(body);
                // RFC 8446 4.4.2: the context must echo the
                // CertificateRequest context; ours is empty
                // (certificate_request_body), so a non-empty
                // context is illegal_parameter.
                if !r.vec8()?.is_empty() {
                    return Err(FlightError::new(
                        47, // illegal_parameter
                        "tls: client Certificate request context mismatch",
                    ));
                }
                let list = r.vec24()?.to_vec();
                if r.pos != body.len() {
                    return Err(FlightError::new(
                        50, // decode_error
                        "tls: trailing bytes in client Certificate",
                    ));
                }
                let mut lr = Reader::new(&list);
                while lr.pos < list.len() {
                    client_certs.push(lr.vec24()?.to_vec());
                    lr.vec16()?;
                }
                transcript.extend_from_slice(&raw);
            }
            15 => {
                if saw_verify {
                    return Err(FlightError::new(
                        10,
                        "tls: duplicate client CertificateVerify message",
                    ));
                }
                saw_verify = true;
                if client_certs.is_empty() {
                    return Err(FlightError::new(
                        40,
                        "tls: client CertificateVerify without certificate",
                    ));
                }
                let mut r = Reader::new(body);
                let scheme = r.u16()?;
                if !CLIENT_SIGALGS.contains(&scheme) {
                    return Err(FlightError::new(
                        40,
                        format!("tls: client CertificateVerify scheme {scheme:#06x} not offered"),
                    ));
                }
                let signature = r.vec16()?.to_vec();
                if r.pos != body.len() {
                    return Err(FlightError::new(
                        50,
                        "tls: trailing bytes in client CertificateVerify",
                    ));
                }
                crate::tls13::verify_cv_signature(
                    &client_certs,
                    scheme,
                    &signature,
                    &transcript,
                    suite,
                    true,
                )
                .map_err(|e| FlightError {
                    alert: Some(51), // decrypt_error
                    error: e,
                })?;
                transcript.extend_from_slice(&raw);
            }
            20 => {
                let finished_key = suite.expand_label(client_hs, "finished", &[], suite.hash_len());
                let expected = suite.hmac(&finished_key, &suite.hash(&transcript));
                if body != &expected {
                    return Err(FlightError::new(
                        51,
                        "tls: client Finished verification failed",
                    ));
                }
                saw_finished = true;
                transcript.extend_from_slice(&raw);
            }
            other => {
                return Err(FlightError::new(
                    10, // unexpected_message
                    format!("tls: unexpected client handshake message {other}"),
                ));
            }
        }
    }
    if !saw_finished {
        return Err(msg("tls: client flight missing Finished").into());
    }
    let plan = crate::tls::client_auth_plan(tls)?;
    if plan == crate::tls::ClientAuthPlan::None {
        return Ok(client_certs);
    }
    let cert_required = matches!(
        plan,
        crate::tls::ClientAuthPlan::Any { mandatory: true }
            | crate::tls::ClientAuthPlan::VerifyCa { mandatory: true }
            | crate::tls::ClientAuthPlan::VerifyPin { mandatory: true }
    );
    if cert_required && client_certs.is_empty() {
        return Err(FlightError::new(
            116, // certificate_required
            "tls: client certificate required",
        ));
    }
    if !client_certs.is_empty() && !saw_verify {
        return Err(FlightError::new(
            40,
            "tls: client certificate without CertificateVerify",
        ));
    }
    if client_certs.is_empty() {
        return Ok(client_certs);
    }
    if matches!(plan, crate::tls::ClientAuthPlan::VerifyPin { .. }) {
        let cert_pins = crate::tls13::decode_pins(&tls.client_certificate_sha256)?;
        let spki_pins = crate::tls13::decode_pins(&tls.client_certificate_public_key_sha256)?;
        crate::tls13::verify_pinned(&cert_pins, &spki_pins, &client_certs).map_err(|e| {
            FlightError {
                alert: Some(48), // unknown_ca
                error: e,
            }
        })?;
        return Ok(client_certs);
    }
    if matches!(plan, crate::tls::ClientAuthPlan::VerifyCa { .. }) {
        let roots = client_roots_der(tls)?;
        let anchors = crate::tls13::anchors_for_roots(&roots);
        let ee_der = rustls::pki_types::CertificateDer::from(client_certs[0].clone());
        let ee = webpki::EndEntityCert::try_from(&ee_der)
            .map_err(|e| msg(format!("tls: client certificate: {e}")))?;
        let intermediates: Vec<rustls::pki_types::CertificateDer> = client_certs[1..]
            .iter()
            .map(|c| rustls::pki_types::CertificateDer::from(c.clone()))
            .collect();
        let anchor_refs: &[rustls::pki_types::TrustAnchor<'_>] = &anchors;
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            anchor_refs,
            &intermediates,
            rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_nanos(
                runtime::unix_now_nanos() as u64,
            )),
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|e| FlightError {
            alert: Some(48),
            error: msg(format!("tls: client certificate verify: {e}")),
        })?;
    }
    // request / require-any: CertificateVerify (checked
    // above) is the only proof, matching Go
    // RequestClientCert / RequireAnyClientCert.
    Ok(client_certs)
}

/// TLS 1.3 server handshake over TCP for a classified
/// ClientHello (plain / ECH accepted / ECH rejected),
/// honoring client authentication and kernel_tx/kernel_rx.
async fn tls13_server_accept(
    mut stream: BoxStream,
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    hello_message: Vec<u8>,
    hello: HelloParts,
    mode: ServerMode,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let flight =
        match build_server_flight(tls, default_alpn, &hello_message, &hello, &mode, &[], false) {
            Ok(flight) => flight,
            Err(e) => {
                if let Some(alert) = e.alert {
                    send_alert(&mut stream, alert).await;
                }
                return Err(e.error);
            }
        };
    let suite = flight.suite;
    // Send ServerHello + CCS + encrypted flight (record-split).
    let mut out = vec![HANDSHAKE, 0x03, 0x03];
    out.extend_from_slice(&(flight.server_hello.len() as u16).to_be_bytes());
    out.extend_from_slice(&flight.server_hello);
    out.extend_from_slice(&[CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1]);
    let server_key = suite.expand_label(&flight.server_hs, "key", &[], suite.key_len());
    let server_iv = suite.expand_label(&flight.server_hs, "iv", &[], 12);
    for (server_seq, chunk) in flight.flight.chunks(16 * 1024 - 64).enumerate() {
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

    // Client flight; skip CCS and any 0-RTT early-data
    // records (encrypted under early keys, undecryptable
    // here) before the first handshake record decrypts.
    let client_key = suite.expand_label(&flight.client_hs, "key", &[], suite.key_len());
    let client_iv = suite.expand_label(&flight.client_hs, "iv", &[], 12);
    let mut messages: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut seq: u64 = 0;
    let mut skipped_early = 0usize;
    'read: loop {
        let (content_type, payload) = read_record(&mut stream).await?;
        match content_type {
            CHANGE_CIPHER_SPEC => continue,
            APPLICATION_DATA => {
                let header = record_header(APPLICATION_DATA, payload.len());
                let plain = match suite.aead(&client_key, &client_iv, seq, &header, &payload, false)
                {
                    Ok(plain) => plain,
                    Err(_) if seq == 0 => {
                        skipped_early += 1;
                        if skipped_early > 1024 {
                            return Err(msg("tls: too many early-data records"));
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                seq += 1;
                let (content, inner_type) = strip_inner(&plain)?;
                if inner_type != HANDSHAKE {
                    return Err(msg("tls: expected client handshake flight"));
                }
                pending.extend_from_slice(content);
                if pending.len() > 256 * 1024 {
                    return Err(msg("tls: client flight too large"));
                }
                while pending.len() >= 4 {
                    let msg_len =
                        u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
                    if pending.len() < 4 + msg_len {
                        break;
                    }
                    let message: Vec<u8> = pending.drain(..4 + msg_len).collect();
                    let done = message[0] == 20;
                    messages.push((message[0], message[4..].to_vec()));
                    if done {
                        break 'read;
                    }
                }
            }
            _ => return Err(msg("tls: unexpected record before client Finished")),
        }
    }
    // The verified chain is the peer identity; the TCP
    // path does not surface it, but verification (incl.
    // message order/context) is identical to QUIC.
    if let Err(e) =
        verify_client_flight(tls, suite, &flight.transcript, &flight.client_hs, &messages)
    {
        if let Some(alert) = e.alert {
            send_alert(&mut stream, alert).await;
        }
        return Err(e.error);
    }
    if tls.kernel_tx || tls.kernel_rx {
        return Ok((
            crate::ktls::wrap(
                stream,
                suite,
                flight.server_app,
                flight.client_app,
                tls.kernel_tx,
                tls.kernel_rx,
            )?,
            flight.selected_alpn,
        ));
    }
    let app_client_key = suite.expand_label(&flight.client_app, "key", &[], suite.key_len());
    let app_client_iv = suite.expand_label(&flight.client_app, "iv", &[], 12);
    let app_server_key = suite.expand_label(&flight.server_app, "key", &[], suite.key_len());
    let app_server_iv = suite.expand_label(&flight.server_app, "iv", &[], 12);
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
        flight.selected_alpn,
    ))
}

/// Accept one inbound TLS connection honoring server ECH
/// and kernel_tx/kernel_rx. Without either this is
/// tls_server_config + tls_accept_alpn. Explicit
/// min_version/max_version 1.0/1.1 errors explicitly before
/// either (TLS 1.0/1.1 support removed); the default
/// minimum stays TLS 1.2.
pub async fn tls_accept_options(
    stream: BoxStream,
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    handshake_timeout: Option<std::time::Duration>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    // None/zero -> official default 15s (C-TLS-1); every
    // branch below (rustls, ECH/kTLS outer) is bounded by
    // the same resolved value.
    let handshake_timeout = common::normalize_tls_handshake_timeout(handshake_timeout);
    // Unified inbound version resolution before reading any
    // ClientHello byte: an explicit TLS 1.0/1.1 bound errors
    // explicitly (support removed, minimum TLS 1.2, no
    // downgrade), and min > max errors instead of one bound
    // winning.
    crate::tls_dispatch::resolve_server_versions(&tls.min_version, &tls.max_version)?;
    let kernel = tls.kernel_tx || tls.kernel_rx;
    if kernel && tls.max_version == "1.2" {
        return Err(msg(
            "tls kernel_tx/kernel_rx (kTLS) requires TLS 1.3 (max_version is 1.2)",
        ));
    }
    if kernel && tls.reality.as_ref().is_some_and(|r| r.enabled) {
        return Err(msg(
            "tls kernel_tx/kernel_rx (kTLS) cannot be combined with reality",
        ));
    }
    if !tls.ech_enabled && !kernel {
        let config = crate::tls::tls_server_config(tls, default_alpn)?;
        return crate::tls::tls_accept_alpn(stream, config, Some(handshake_timeout)).await;
    }
    // The outer timeout bounds the whole ECH/kTLS accept;
    // replay into rustls inherits the remaining budget via
    // the same deadline instead of a fresh default.
    let accept = tls13_accept_outer(stream, tls, default_alpn, handshake_timeout);
    tokio::time::timeout(handshake_timeout, accept)
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
}

/// Read and classify the first ClientHello, then complete
/// the hand-written TLS 1.3 handshake (ECH accepted /
/// rejected with retry_configs / plain kernel-TLS), or
/// replay verbatim into rustls when the connection needs
/// none of that (no ECH offer and no kTLS: TLS 1.2 clients
/// keep working on an ECH inbound, as upstream).
async fn tls13_accept_outer(
    mut stream: BoxStream,
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    handshake_timeout: std::time::Duration,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let kernel = tls.kernel_tx || tls.kernel_rx;
    // Combinations this path cannot honor, listed together.
    let mut problems = Vec::new();
    if tls.ech_enabled && tls.reality.as_ref().is_some_and(|r| r.enabled) {
        problems.push("reality with ech");
    }
    if tls.ech_enabled && tls.max_version == "1.2" {
        problems.push("tls version below 1.3 with ech");
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "tls ech: unimplemented combinations: {}",
            problems.join(", ")
        )));
    }
    if kernel {
        crate::ktls::require_bare_tcp(&stream)?;
    }
    let keys = if tls.ech_enabled {
        parse_ech_keys(tls)?
    } else {
        Vec::new()
    };
    // Read the first handshake message (ClientHello), keeping
    // the raw records for verbatim replay into rustls.
    let mut raw_records = Vec::new();
    let mut message = Vec::new();
    loop {
        let mut header = [0u8; 5];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| msg(format!("tls: read ClientHello: {e}")))?;
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > 64 * 1024 {
            return Err(msg("tls: ClientHello record too large"));
        }
        let mut payload = vec![0u8; len];
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| msg(format!("tls: read ClientHello: {e}")))?;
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
            return Err(msg("tls: ClientHello too large"));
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
        if kernel {
            return Err(msg("tls kernel_tx/kernel_rx (kTLS): malformed ClientHello"));
        }
        let config = crate::tls::tls_server_config(tls, default_alpn)?;
        return crate::tls::tls_accept_alpn(
            Box::pin(replay(stream, raw_records)),
            config,
            Some(handshake_timeout),
        )
        .await;
    };
    if tls.ech_enabled {
        if let Some((inner_message, inner)) =
            decrypt_ech(&message, &outer, &keys).map_err(|e| e.error)?
        {
            return tls13_server_accept(
                stream,
                tls,
                default_alpn,
                inner_message,
                inner,
                ServerMode::EchAccepted,
            )
            .await;
        }
        let offered_ech = outer.extensions.iter().any(|e| e.ext_type == EXT_ECH);
        if offered_ech
            && hello_u16_list(&outer, 43)
                .map_err(|e| e.error)?
                .contains(&0x0304)
        {
            // ECH rejected (GREASE, unknown config, or
            // undecryptable): outer hello authenticated for
            // the public name, retry_configs in
            // EncryptedExtensions (RFC 9849 §7.1, Go
            // crypto/tls echRetryConfigs).
            return tls13_server_accept(
                stream,
                tls,
                default_alpn,
                message,
                outer,
                ServerMode::EchRejected {
                    retry_configs: ech_config_list(&keys),
                },
            )
            .await;
        }
    }
    if kernel {
        return tls13_server_accept(stream, tls, default_alpn, message, outer, ServerMode::Plain)
            .await;
    }
    // No ECH offer (or a pre-1.3 hello): rustls, verbatim.
    let config = crate::tls::tls_server_config(tls, default_alpn)?;
    crate::tls::tls_accept_alpn(
        Box::pin(replay(stream, raw_records)),
        config,
        Some(handshake_timeout),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_server_signer_rejects_mismatched_pair() {
        // 106: cert A + key B must fail in the ECH/static
        // signer path, not at CertificateVerify time.
        let key_a = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert_a = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .unwrap()
            .self_signed(&key_a)
            .unwrap();
        let key_b = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let schemes = [rustls::SignatureScheme::ECDSA_NISTP256_SHA256];
        let matched = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert_a.pem()],
            key: vec![key_a.serialize_pem()],
            ..Default::default()
        };
        assert!(load_server_signer(&matched, "example.com", &[], &schemes).is_ok());
        let mismatched = common::InboundTlsOptions {
            key: vec![key_b.serialize_pem()],
            ..matched
        };
        let error = load_server_signer(&mismatched, "example.com", &[], &schemes)
            .err()
            .unwrap_or_else(|| panic!("mismatched pair must fail"));
        assert!(
            error.error.to_string().contains("mismatch"),
            "{}",
            error.error
        );
    }

    #[tokio::test(start_paused = true)]
    async fn server_accept_unset_timeout_defaults_15s_not_unbounded() {
        // C-TLS-1: official std_server.go defaults
        // handshake_timeout to C.TCPTimeout (15s); a silent
        // peer with no configured timeout must be cut at the
        // default, not held forever. Paused clock: the only
        // pending timer is the handshake bound itself.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.pem()],
            key: vec![key.serialize_pem()],
            ..Default::default()
        };
        let (_client, server_io) = tokio::io::duplex(64 * 1024);
        let started = tokio::time::Instant::now();
        let err = match tls_accept_options(Box::pin(server_io), &tls, &["h2"], None).await {
            Ok(_) => panic!("silent peer unexpectedly accepted"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("handshake timeout"), "{err}");
        assert_eq!(
            started.elapsed(),
            std::time::Duration::from_secs(15),
            "unset handshake_timeout must resolve to the official 15s default"
        );
    }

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
    fn b64_encode(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = ((chunk[0] as u32) << 16)
                | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
                | (*chunk.get(2).unwrap_or(&0) as u32);
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                T[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    /// (ECH KEYS pem, ECH CONFIGS pem, config list bytes)
    /// for a fresh X25519 ECH key, public_name example.com.
    fn ech_key_material() -> (String, String, Vec<u8>) {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).unwrap();
        let private = x25519_dalek::StaticSecret::from(secret);
        let public = x25519_dalek::PublicKey::from(&private);
        let mut contents = vec![0u8];
        contents.extend_from_slice(&0x0020u16.to_be_bytes());
        contents.extend_from_slice(&32u16.to_be_bytes());
        contents.extend_from_slice(public.as_bytes());
        contents.extend_from_slice(&12u16.to_be_bytes());
        for aead in [1u16, 2, 3] {
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.extend_from_slice(&aead.to_be_bytes());
        }
        contents.push(0);
        contents.push(11);
        contents.extend_from_slice(b"example.com");
        contents.extend_from_slice(&0u16.to_be_bytes());
        let mut config = vec![0xfe, 0x0d];
        config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        config.extend_from_slice(&contents);
        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&config);
        let mut key_bytes = 32u16.to_be_bytes().to_vec();
        key_bytes.extend_from_slice(&secret);
        key_bytes.extend_from_slice(&(config.len() as u16).to_be_bytes());
        key_bytes.extend_from_slice(&config);
        (
            format!(
                "-----BEGIN ECH KEYS-----\n{}\n-----END ECH KEYS-----",
                b64_encode(&key_bytes)
            ),
            format!(
                "-----BEGIN ECH CONFIGS-----\n{}\n-----END ECH CONFIGS-----",
                b64_encode(&list)
            ),
            list,
        )
    }

    fn ech_server_tls(key_pem: String) -> common::InboundTlsOptions {
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "example.com".into()])
                .unwrap();
        common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ech_enabled: true,
            ech_key: vec![key_pem],
            ..Default::default()
        }
    }

    fn ech_client_tls(config_pem: String) -> common::TlsOptions {
        common::TlsOptions {
            enabled: true,
            insecure: true,
            server_name: Some("localhost".into()),
            ech: Some(common::EchOptions {
                enabled: true,
                config: vec![config_pem],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    async fn echo_round_trip(
        server_tls: common::InboundTlsOptions,
        client_tls: common::TlsOptions,
    ) -> Result<(), String> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (mut stream, _) =
                tls_accept_options(Box::pin(server_io), &server_tls, &["h2"], None)
                    .await
                    .map_err(|e| e.to_string())?;
            let mut buf = [0u8; 5];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| e.to_string())?;
            stream.write_all(&buf).await.map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        });
        let mut stream = crate::tls::tls_wrap(Box::pin(client_io), &client_tls, "localhost")
            .await
            .map_err(|e| e.to_string())?;
        stream
            .write_all(b"hello")
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 5];
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(&buf, b"hello");
        server.await.unwrap()
    }

    #[tokio::test]
    async fn ech_rejected_sends_retry_configs() {
        // Client offers ECH for a different key than the
        // server holds: the server rejects with
        // retry_configs in EncryptedExtensions (asserted at
        // flight level below) and rustls surfaces the
        // rejection carrying the server's current config,
        // exactly like Go's ECHRejectionError: the client
        // retries with the fresh config instead of completing
        // the outer handshake.
        let (server_key, server_config, _) = ech_key_material();
        let (_, client_config, _) = ech_key_material();
        let server_tls = ech_server_tls(server_key);
        let result = echo_round_trip(server_tls.clone(), ech_client_tls(client_config)).await;
        let err = result.expect_err("rejected ECH must surface to the client");
        assert!(err.contains("ServerRejectedEncryptedClientHello"), "{err}");
        // Retrying with the retry_configs (the server's
        // current config) succeeds.
        echo_round_trip(server_tls, ech_client_tls(server_config))
            .await
            .unwrap();
    }

    #[test]
    fn ech_rejected_flight_carries_retry_configs() {
        let (key_pem, _, list) = ech_key_material();
        let server_tls = ech_server_tls(key_pem.clone());
        // Minimal outer ClientHello: TLS 1.3, x25519 share,
        // SNI example.com, ALPN h2.
        let mut exts = Vec::new();
        let mut push = |ext_type: u16, data: &[u8]| {
            exts.extend_from_slice(&ext_type.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(data);
        };
        let mut sni = vec![0u8];
        sni.extend_from_slice(&11u16.to_be_bytes());
        sni.extend_from_slice(b"example.com");
        let mut sni_data = (sni.len() as u16).to_be_bytes().to_vec();
        sni_data.extend_from_slice(&sni);
        push(0, &sni_data);
        push(43, &[2, 0x03, 0x04]);
        let share = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([3u8; 32]));
        let mut ks_list = 29u16.to_be_bytes().to_vec();
        ks_list.extend_from_slice(&32u16.to_be_bytes());
        ks_list.extend_from_slice(share.as_bytes());
        let mut ks_data = (ks_list.len() as u16).to_be_bytes().to_vec();
        ks_data.extend_from_slice(&ks_list);
        push(51, &ks_data);
        push(13, &[0, 2, 0x04, 0x03]);
        push(16, &[0, 3, 2, b'h', b'2']);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[1u8; 32]);
        body.push(32);
        body.extend_from_slice(&[2u8; 32]);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut message = vec![1u8];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        let hello = parse_hello_body(&body).unwrap();
        let keys = parse_ech_keys(&server_tls).unwrap();
        let retry = ech_config_list(&keys);
        assert_eq!(retry, list);
        let flight = build_server_flight(
            &server_tls,
            &["h2"],
            &message,
            &hello,
            &ServerMode::EchRejected {
                retry_configs: retry.clone(),
            },
            &[],
            false,
        )
        .unwrap_or_else(|e| panic!("{}", e.error));
        // First flight message is EncryptedExtensions; its
        // ech extension must carry the retry config list.
        assert_eq!(flight.flight[0], 8);
        let ee_len =
            u32::from_be_bytes([0, flight.flight[1], flight.flight[2], flight.flight[3]]) as usize;
        let ee_body = &flight.flight[4..4 + ee_len];
        let mut r = Reader::new(ee_body);
        let ee_exts = r.vec16().unwrap().to_vec();
        let mut er = Reader::new(&ee_exts);
        let mut found = None;
        while er.pos < ee_exts.len() {
            let ext_type = er.u16().unwrap();
            let data = er.vec16().unwrap().to_vec();
            if ext_type == EXT_ECH {
                found = Some(data);
            }
        }
        assert_eq!(found.as_deref(), Some(retry.as_slice()));
    }

    #[tokio::test]
    async fn ech_accepted_with_client_authentication() {
        let (key_pem, config_pem, _) = ech_key_material();
        // Client CA + leaf with clientAuth EKU.
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let mut leaf_params = rcgen::CertificateParams::new(vec!["client".to_string()]).unwrap();
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let mut server_tls = ech_server_tls(key_pem);
        server_tls.client_authentication = "require-and-verify".into();
        server_tls.client_certificate = vec![ca_cert.pem()];
        let mut client_tls = ech_client_tls(config_pem.clone());
        client_tls.client_certificate = vec![leaf_cert.pem()];
        client_tls.client_key = vec![leaf_key.serialize_pem()];
        echo_round_trip(server_tls.clone(), client_tls)
            .await
            .unwrap();

        // Without a client certificate the same inbound
        // rejects the handshake (certificate_required).
        let result = echo_round_trip(server_tls, ech_client_tls(config_pem)).await;
        assert!(result.is_err(), "missing client cert must fail: {result:?}");
    }

    // 107/108/109: client flight state machine + pin/mode
    // semantics, exercised directly on verify_client_flight
    // (shared by TCP and QUIC, so both inherit it).
    #[test]
    fn client_flight_pin_mode_and_ordering() {
        use sha2::Digest as _;
        let suite = Suite::Aes128Sha256;
        let transcript0: &[u8] = b"server-flight";
        let client_hs = [7u8; 32];
        let cert = rcgen::generate_simple_self_signed(vec!["client".into()]).unwrap();
        let cert_der = cert.cert.der().to_vec();
        let pin = b64_encode(&sha2::Sha256::digest(&cert_der));
        let wrong_pin = b64_encode(&sha2::Sha256::digest(b"other"));

        let raw = |t: u8, body: &[u8]| {
            let mut m = vec![t];
            m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            m.extend_from_slice(body);
            m
        };
        let cert_msg = |context: &[u8], der: Option<&[u8]>| {
            let mut list = Vec::new();
            if let Some(der) = der {
                list.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
                list.extend_from_slice(der);
                list.extend_from_slice(&0u16.to_be_bytes());
            }
            let mut body = vec![context.len() as u8];
            body.extend_from_slice(context);
            body.extend_from_slice(&(list.len() as u32).to_be_bytes()[1..]);
            body.extend_from_slice(&list);
            (11u8, body)
        };
        let cv_msg = |transcript: &[u8]| {
            let key_der = cert.key_pair.serialize_der();
            let key = rustls::pki_types::PrivateKeyDer::try_from(key_der).unwrap();
            let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
            let signer = signing
                .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                .unwrap();
            let mut signed = vec![0x20u8; 64];
            signed.extend_from_slice(b"TLS 1.3, client CertificateVerify");
            signed.push(0);
            signed.extend_from_slice(&suite.hash(transcript));
            let signature = signer.sign(&signed).unwrap();
            let mut body = 0x0403u16.to_be_bytes().to_vec();
            body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
            body.extend_from_slice(&signature);
            (15u8, body)
        };
        let fin_msg = |transcript: &[u8]| {
            let key = suite.expand_label(&client_hs, "finished", &[], suite.hash_len());
            (20u8, suite.hmac(&key, &suite.hash(transcript)))
        };
        // Flight with a real certificate + verify + finished.
        let good_flight = |context: &[u8]| {
            let c = cert_msg(context, Some(&cert_der));
            let mut t = transcript0.to_vec();
            t.extend_from_slice(&raw(c.0, &c.1));
            let cv = cv_msg(&t);
            t.extend_from_slice(&raw(cv.0, &cv.1));
            let f = fin_msg(&t);
            vec![c, cv, f]
        };
        let empty_flight = || {
            let c = cert_msg(&[], None);
            let mut t = transcript0.to_vec();
            t.extend_from_slice(&raw(c.0, &c.1));
            vec![c, fin_msg(&t)]
        };
        let tls_for = |mode: &str, pin: Option<&str>| common::InboundTlsOptions {
            client_authentication: mode.into(),
            client_certificate_sha256: pin.map(|p| vec![p.to_string()]).unwrap_or_default(),
            ..Default::default()
        };
        let run = |tls: &common::InboundTlsOptions, msgs: &[(u8, Vec<u8>)]| {
            verify_client_flight(tls, suite, transcript0, &client_hs, msgs)
        };

        // F-T1 official matrix (std_server.go): pin alone
        // (mode ""/no) promotes to RequireAndVerify;
        // request/require-any ignore the pin (any cert,
        // mandatory only for require-any); verify-if-given
        // optional but presented cert must match;
        // require-and-verify mandatory match. Verify modes
        // without pin/CA are config errors.
        for mode in ["", "no"] {
            assert!(
                run(&tls_for(mode, Some(&pin)), &empty_flight()).is_err(),
                "{mode} pin alone must be mandatory"
            );
            let chain = run(&tls_for(mode, Some(&pin)), &good_flight(&[])).unwrap();
            assert_eq!(chain, vec![cert_der.clone()], "{mode}");
            assert!(run(&tls_for(mode, Some(&wrong_pin)), &good_flight(&[])).is_err());
            // No pin: no CertificateRequest, Finished only.
            let chain = run(&tls_for(mode, None), &[fin_msg(transcript0)]).unwrap();
            assert!(chain.is_empty(), "{mode}");
        }
        // request + pin: optional, pin ignored.
        let chain = run(&tls_for("request", Some(&pin)), &empty_flight()).unwrap();
        assert!(chain.is_empty());
        let chain = run(&tls_for("request", Some(&wrong_pin)), &good_flight(&[])).unwrap();
        assert_eq!(chain, vec![cert_der.clone()]);
        // verify-if-given + pin: optional, presented must match.
        let chain = run(&tls_for("verify-if-given", Some(&pin)), &empty_flight()).unwrap();
        assert!(chain.is_empty());
        assert!(run(
            &tls_for("verify-if-given", Some(&wrong_pin)),
            &good_flight(&[])
        )
        .is_err());
        // require-any + pin: mandatory, pin ignored.
        assert!(run(&tls_for("require-any", Some(&pin)), &empty_flight()).is_err());
        let chain = run(&tls_for("require-any", Some(&wrong_pin)), &good_flight(&[])).unwrap();
        assert_eq!(chain, vec![cert_der.clone()]);
        // require-and-verify + pin: mandatory match.
        assert!(run(&tls_for("require-and-verify", Some(&pin)), &empty_flight()).is_err());
        assert!(run(
            &tls_for("require-and-verify", Some(&wrong_pin)),
            &good_flight(&[])
        )
        .is_err());
        // Verify modes without credential: config error.
        for mode in ["verify-if-given", "require-and-verify"] {
            assert!(
                run(&tls_for(mode, None), &empty_flight()).is_err(),
                "{mode}"
            );
        }
        // request/require-any without pin: any cert.
        let chain = run(&tls_for("request", None), &empty_flight()).unwrap();
        assert!(chain.is_empty());
        assert!(run(&tls_for("require-any", None), &empty_flight()).is_err());
        let chain = run(&tls_for("require-any", None), &good_flight(&[])).unwrap();
        assert_eq!(chain, vec![cert_der.clone()]);
        // 108: non-empty request context (server sent empty).
        assert!(run(&tls_for("verify-if-given", Some(&pin)), &good_flight(b"x")).is_err());
        // 109: extra Certificate after Finished, duplicate
        // Certificate, duplicate CertificateVerify.
        let mut after = good_flight(&[]);
        after.push(cert_msg(&[], Some(&cert_der)));
        assert!(run(&tls_for("verify-if-given", Some(&pin)), &after).is_err());
        let mut dup = good_flight(&[]);
        dup.insert(1, cert_msg(&[], Some(&cert_der)));
        assert!(run(&tls_for("verify-if-given", Some(&pin)), &dup).is_err());
        let mut dup_cv = good_flight(&[]);
        let cv = dup_cv[1].clone();
        dup_cv.insert(2, cv);
        assert!(run(&tls_for("verify-if-given", Some(&pin)), &dup_cv).is_err());
        // 111: unsolicited Certificate/CertificateVerify
        // when client authentication was not requested
        // (empty certificate and verify-only included);
        // peer identity is only ever the chain returned
        // after successful policy verification.
        assert!(run(&tls_for("no", None), &good_flight(&[])).is_err());
        assert!(run(&tls_for("", None), &empty_flight()).is_err());
        let cv_only = {
            let cv = cv_msg(transcript0);
            let mut t = transcript0.to_vec();
            t.extend_from_slice(&raw(cv.0, &cv.1));
            vec![cv, fin_msg(&t)]
        };
        assert!(run(&tls_for("no", None), &cv_only).is_err());
    }

    #[tokio::test]
    async fn ech_pin_mode_semantics() {
        use sha2::Digest as _;
        let (key_pem, config_pem, _) = ech_key_material();
        let leaf = rcgen::generate_simple_self_signed(vec!["client".into()]).unwrap();
        let pin = b64_encode(&sha2::Sha256::digest(leaf.cert.der().as_ref()));
        // verify-if-given + pin + no client certificate: ok
        // (official pinned_certificate_test.go).
        let mut server_tls = ech_server_tls(key_pem.clone());
        server_tls.client_authentication = "verify-if-given".into();
        server_tls.client_certificate_sha256 = vec![pin.clone()];
        echo_round_trip(server_tls.clone(), ech_client_tls(config_pem.clone()))
            .await
            .unwrap();
        // require-any + pin + no client certificate: fail.
        server_tls.client_authentication = "require-any".into();
        assert!(echo_round_trip(server_tls, ech_client_tls(config_pem))
            .await
            .is_err());
    }

    #[test]
    fn hello_duplicate_extensions_and_trailing_rejected() {
        // 113: outer hello duplicate extension + trailing
        // body bytes; encoded inner duplicates (direct,
        // second outer_extensions, expanded collision).
        let ext = |t: u16, data: &[u8]| {
            let mut e = t.to_be_bytes().to_vec();
            e.extend_from_slice(&(data.len() as u16).to_be_bytes());
            e.extend_from_slice(data);
            e
        };
        let body = |exts: &[u8]| {
            let mut b = vec![0x03, 0x03];
            b.extend_from_slice(&[1u8; 32]);
            b.push(0); // session id
            b.extend_from_slice(&2u16.to_be_bytes());
            b.extend_from_slice(&0x1301u16.to_be_bytes());
            b.extend_from_slice(&[1, 0]); // compression
            b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            b.extend_from_slice(exts);
            b
        };
        let one = ext(43, &[2, 0x03, 0x04]);
        assert!(parse_hello_body(&body(&one)).is_ok());
        let mut dup = one.clone();
        dup.extend_from_slice(&one);
        assert!(parse_hello_body(&body(&dup)).is_err());
        let mut trailing = body(&one);
        trailing.push(0);
        assert!(parse_hello_body(&trailing).is_err());

        // Encoded inner: inner ECH ext is mandatory.
        let inner_ech = ext(EXT_ECH, &[1]);
        let outer = parse_hello_body(&body(&one)).unwrap();
        let encoded = |exts: &[u8]| body(exts);
        let mut ok_exts = inner_ech.clone();
        ok_exts.extend_from_slice(&one);
        assert!(reconstruct_inner(&encoded(&ok_exts), &outer).is_ok());
        // Duplicate inner extension.
        let mut dup_inner = ok_exts.clone();
        dup_inner.extend_from_slice(&one);
        assert!(reconstruct_inner(&encoded(&dup_inner), &outer).is_err());
        // outer_extensions listing 43 while inner also has 43:
        // expansion collision.
        let outer_exts = ext(EXT_ECH_OUTER_EXTENSIONS, &[2, 0, 43]);
        let mut collision = inner_ech.clone();
        collision.extend_from_slice(&one);
        collision.extend_from_slice(&outer_exts);
        assert!(reconstruct_inner(&encoded(&collision), &outer).is_err());
        // outer_extensions listing 43 twice.
        let outer_exts_twice = ext(EXT_ECH_OUTER_EXTENSIONS, &[4, 0, 43, 0, 43]);
        let mut twice = inner_ech.clone();
        twice.extend_from_slice(&outer_exts_twice);
        assert!(reconstruct_inner(&encoded(&twice), &outer).is_err());
        // Two outer_extensions extensions.
        let mut two = inner_ech.clone();
        two.extend_from_slice(&outer_exts);
        two.extend_from_slice(&ext(EXT_ECH_OUTER_EXTENSIONS, &[0]));
        assert!(reconstruct_inner(&encoded(&two), &outer).is_err());
        // Non-zero trailing padding in encoded inner.
        let mut padded = encoded(&ok_exts);
        padded.push(1);
        assert!(reconstruct_inner(&padded, &outer).is_err());
    }

    #[test]
    fn hello_extension_parsers_strict() {
        // 114: malformed present extensions reject
        // decode_error; absent stays empty; full consume.
        let hello_with = |exts: &[(u16, Vec<u8>)]| {
            let mut raw = Vec::new();
            for (t, d) in exts {
                raw.extend_from_slice(&t.to_be_bytes());
                raw.extend_from_slice(&(d.len() as u16).to_be_bytes());
                raw.extend_from_slice(d);
            }
            let mut b = vec![0x03, 0x03];
            b.extend_from_slice(&[1u8; 32]);
            b.push(0);
            b.extend_from_slice(&2u16.to_be_bytes());
            b.extend_from_slice(&0x1301u16.to_be_bytes());
            b.extend_from_slice(&[1, 0]);
            b.extend_from_slice(&(raw.len() as u16).to_be_bytes());
            b.extend_from_slice(&raw);
            parse_hello_body(&b).unwrap()
        };
        let empty = hello_with(&[]);
        assert_eq!(hello_sni(&empty).unwrap(), "");
        assert!(hello_alpn(&empty).unwrap().is_empty());
        assert!(hello_u16_list(&empty, 43).unwrap().is_empty());
        assert!(hello_key_shares(&empty).unwrap().is_empty());
        // SNI good / trailing / truncated / empty name / dup host
        let sni = |entries: &[u8]| {
            let mut d = (entries.len() as u16).to_be_bytes().to_vec();
            d.extend_from_slice(entries);
            d
        };
        let host = |name: &[u8]| {
            let mut e = vec![0u8];
            e.extend_from_slice(&(name.len() as u16).to_be_bytes());
            e.extend_from_slice(name);
            e
        };
        assert_eq!(
            hello_sni(&hello_with(&[(0, sni(&host(b"a.com")))])).unwrap(),
            "a.com"
        );
        let mut trailing = sni(&host(b"a.com"));
        trailing.push(0);
        assert_eq!(
            hello_sni(&hello_with(&[(0, trailing)])).unwrap_err().alert,
            Some(50)
        );
        assert!(hello_sni(&hello_with(&[(0, vec![0, 5, 0])])).is_err());
        assert!(hello_sni(&hello_with(&[(0, sni(&host(b"")))])).is_err());
        let mut two = host(b"a.com");
        two.extend_from_slice(&host(b"b.com"));
        assert!(hello_sni(&hello_with(&[(0, sni(&two))])).is_err());
        // ALPN good / empty entry / trailing
        assert_eq!(
            hello_alpn(&hello_with(&[(16, vec![0, 3, 2, b'h', b'2'])])).unwrap(),
            vec!["h2".to_string()]
        );
        assert!(hello_alpn(&hello_with(&[(16, vec![0, 1, 0])])).is_err());
        assert!(hello_alpn(&hello_with(&[(16, vec![0, 2, 2, b'h', 0])])).is_err());
        // u16 lists: supported_versions u8 list odd/trailing
        assert_eq!(
            hello_u16_list(&hello_with(&[(43, vec![2, 0x03, 0x04])]), 43).unwrap(),
            vec![0x0304]
        );
        assert!(hello_u16_list(&hello_with(&[(43, vec![3, 0x03, 0x04, 0x03])]), 43).is_err());
        assert!(hello_u16_list(&hello_with(&[(43, vec![2, 0x03, 0x04, 0])]), 43).is_err());
        assert!(hello_u16_list(&hello_with(&[(13, vec![0, 3, 0x04, 0x03, 0x08])]), 13).is_err());
        // key_share good / dup group / empty share / truncated
        let share = |group: u16, data: &[u8]| {
            let mut e = group.to_be_bytes().to_vec();
            e.extend_from_slice(&(data.len() as u16).to_be_bytes());
            e.extend_from_slice(data);
            e
        };
        let ks = |entries: &[u8]| {
            let mut d = (entries.len() as u16).to_be_bytes().to_vec();
            d.extend_from_slice(entries);
            d
        };
        assert_eq!(
            hello_key_shares(&hello_with(&[(51, ks(&share(29, &[1; 32])))]))
                .unwrap()
                .len(),
            1
        );
        let mut dup = share(29, &[1; 32]);
        dup.extend_from_slice(&share(29, &[2; 32]));
        assert!(hello_key_shares(&hello_with(&[(51, ks(&dup))])).is_err());
        assert!(hello_key_shares(&hello_with(&[(51, ks(&share(29, &[])))])).is_err());
        assert!(hello_key_shares(&hello_with(&[(51, vec![0, 4, 0, 29, 0, 32])])).is_err());
    }

    #[test]
    fn ech_keys_keypair_match_validated_at_load() {
        // 115: X25519/P-256/P-384 matching pair loads,
        // mismatched public key and unknown KEM reject.
        let build = |kem_id: u16, private: &[u8], public: &[u8]| {
            let mut contents = vec![0u8];
            contents.extend_from_slice(&kem_id.to_be_bytes());
            contents.extend_from_slice(&(public.len() as u16).to_be_bytes());
            contents.extend_from_slice(public);
            contents.extend_from_slice(&4u16.to_be_bytes());
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.push(0);
            contents.push(11);
            contents.extend_from_slice(b"example.com");
            contents.extend_from_slice(&0u16.to_be_bytes());
            let mut config = vec![0xfe, 0x0d];
            config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
            config.extend_from_slice(&contents);
            let mut key_bytes = (private.len() as u16).to_be_bytes().to_vec();
            key_bytes.extend_from_slice(private);
            key_bytes.extend_from_slice(&(config.len() as u16).to_be_bytes());
            key_bytes.extend_from_slice(&config);
            let pem = format!(
                "-----BEGIN ECH KEYS-----\n{}\n-----END ECH KEYS-----",
                b64_encode(&key_bytes)
            );
            common::InboundTlsOptions {
                ech_enabled: true,
                ech_key: vec![pem],
                ..Default::default()
            }
        };
        for kem_id in [0x0020u16, 0x0010, 0x0011] {
            let len = if kem_id == 0x0011 { 48 } else { 32 };
            let mut private = vec![7u8; len];
            private[len - 1] = 9;
            let public = crate::hpke::public_from_secret(kem_id, &private).unwrap();
            assert!(
                parse_ech_keys(&build(kem_id, &private, &public)).is_ok(),
                "kem {kem_id:#06x} matching pair"
            );
            let mut wrong = public.clone();
            wrong[0] ^= 1;
            if kem_id != 0x0020 {
                // keep SEC1 uncompressed marker; flip a
                // coordinate byte instead
                wrong = public.clone();
                let last = wrong.len() - 1;
                wrong[last] ^= 1;
            }
            assert!(
                parse_ech_keys(&build(kem_id, &private, &wrong)).is_err(),
                "kem {kem_id:#06x} mismatched pair"
            );
        }
        // Unknown KEM: explicit load error (116).
        assert!(parse_ech_keys(&build(0x0012, &[7u8; 32], &[1u8; 32])).is_err());
    }

    #[test]
    fn ech_config_structure_and_decrypt_candidates() {
        // 118 negative config structure; 119 inner/unknown
        // ech type illegal_parameter; 120 duplicate
        // config_id tries every candidate key.
        let make_key = |config_id: u8, secret_byte: u8| {
            let private = vec![secret_byte; 32];
            let public = crate::hpke::public_from_secret(0x0020, &private).unwrap();
            let mut contents = vec![config_id];
            contents.extend_from_slice(&0x0020u16.to_be_bytes());
            contents.extend_from_slice(&32u16.to_be_bytes());
            contents.extend_from_slice(&public);
            contents.extend_from_slice(&4u16.to_be_bytes());
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.push(0); // maximum_name_length
            contents.push(11);
            contents.extend_from_slice(b"example.com");
            contents.extend_from_slice(&0u16.to_be_bytes());
            let mut config = vec![0xfe, 0x0d];
            config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
            config.extend_from_slice(&contents);
            (private, public, config, contents)
        };
        let pem_for = |private: &[u8], config: &[u8]| {
            let mut key_bytes = (private.len() as u16).to_be_bytes().to_vec();
            key_bytes.extend_from_slice(private);
            key_bytes.extend_from_slice(&(config.len() as u16).to_be_bytes());
            key_bytes.extend_from_slice(config);
            common::InboundTlsOptions {
                ech_enabled: true,
                ech_key: vec![format!(
                    "-----BEGIN ECH KEYS-----\n{}\n-----END ECH KEYS-----",
                    b64_encode(&key_bytes)
                )],
                ..Default::default()
            }
        };
        let (private, _public, config, contents) = make_key(0, 7);
        assert!(parse_ech_keys(&pem_for(&private, &config)).is_ok());
        // Trailing byte in ECHConfig.
        let mut bad = config.clone();
        bad.push(0);
        assert!(parse_ech_keys(&pem_for(&private, &bad)).is_err());
        // Truncated contents (missing extensions).
        let trunc = &contents[..contents.len() - 2];
        let mut bad = vec![0xfe, 0x0d];
        bad.extend_from_slice(&(trunc.len() as u16).to_be_bytes());
        bad.extend_from_slice(trunc);
        assert!(parse_ech_keys(&pem_for(&private, &bad)).is_err());
        // Bad public_name and duplicate/mandatory extensions:
        // rebuild contents tail after cipher suites.
        let head = &contents[..contents.len() - 1 - 1 - 11 - 2];
        let with_tail = |tail: &[u8]| {
            let mut c = head.to_vec();
            c.extend_from_slice(tail);
            let mut cfg = vec![0xfe, 0x0d];
            cfg.extend_from_slice(&(c.len() as u16).to_be_bytes());
            cfg.extend_from_slice(&c);
            cfg
        };
        // empty public_name
        assert!(parse_ech_keys(&pem_for(&private, &with_tail(&[0, 0, 0, 0]))).is_err());
        // public_name with empty label
        let mut tail = vec![0, 5];
        tail.extend_from_slice(b"a..bc");
        tail.extend_from_slice(&0u16.to_be_bytes());
        assert!(parse_ech_keys(&pem_for(&private, &with_tail(&tail))).is_err());
        // duplicate extension
        let mut tail = vec![0, 11];
        tail.extend_from_slice(b"example.com");
        let exts = [0u8, 8, 0, 1, 0, 0, 0, 1, 0, 0];
        tail.extend_from_slice(&exts);
        assert!(parse_ech_keys(&pem_for(&private, &with_tail(&tail))).is_err());
        // unknown mandatory extension (high bit)
        let mut tail = vec![0, 11];
        tail.extend_from_slice(b"example.com");
        tail.extend_from_slice(&[0u8, 4, 0x80, 0x01, 0, 0]);
        assert!(parse_ech_keys(&pem_for(&private, &with_tail(&tail))).is_err());
        // unknown optional extension is fine
        let mut tail = vec![0, 11];
        tail.extend_from_slice(b"example.com");
        tail.extend_from_slice(&[0u8, 4, 0x00, 0x01, 0, 0]);
        assert!(parse_ech_keys(&pem_for(&private, &with_tail(&tail))).is_ok());

        // 119/120: outer hello carrying an ech extension.
        let (priv1, _pub1, config1, _) = make_key(5, 7);
        let (priv2, _pub2, config2, _) = make_key(5, 9);
        let keys = vec![
            EchKey {
                private_key: priv1,
                config: config1,
                config_id: 5,
                kem_id: 0x0020,
                suites: vec![(1, 1)],
            },
            EchKey {
                private_key: priv2,
                config: config2.clone(),
                config_id: 5,
                kem_id: 0x0020,
                suites: vec![(1, 1)],
            },
        ];
        // Encoded inner: minimal hello + inner ech ext.
        let inner_ext = [0xfeu8, 0x0d, 0, 1, 1];
        let mut encoded = vec![0x03, 0x03];
        encoded.extend_from_slice(&[2u8; 32]);
        encoded.push(0);
        encoded.extend_from_slice(&2u16.to_be_bytes());
        encoded.extend_from_slice(&0x1301u16.to_be_bytes());
        encoded.extend_from_slice(&[1, 0]);
        encoded.extend_from_slice(&(inner_ext.len() as u16).to_be_bytes());
        encoded.extend_from_slice(&inner_ext);
        let outer_message = |ech_type: u8, enc: &[u8], payload: &[u8]| {
            let mut ext_data = vec![ech_type];
            ext_data.extend_from_slice(&1u16.to_be_bytes());
            ext_data.extend_from_slice(&1u16.to_be_bytes());
            ext_data.push(5);
            ext_data.extend_from_slice(&(enc.len() as u16).to_be_bytes());
            ext_data.extend_from_slice(enc);
            ext_data.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            ext_data.extend_from_slice(payload);
            let mut ext = EXT_ECH.to_be_bytes().to_vec();
            ext.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
            ext.extend_from_slice(&ext_data);
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(&[1u8; 32]);
            body.push(0);
            body.extend_from_slice(&2u16.to_be_bytes());
            body.extend_from_slice(&0x1301u16.to_be_bytes());
            body.extend_from_slice(&[1, 0]);
            body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            body.extend_from_slice(&ext);
            let mut message = vec![1u8];
            message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            message.extend_from_slice(&body);
            message
        };
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&config2);
        // Seal to the SECOND candidate key; AAD is the
        // outer body with payload zeroed. Deterministic
        // enc so the AAD (which contains enc) is exact.
        let ikm = [42u8; 32];
        let (enc, _) = crate::hpke::hpke_seal_with_ikm(
            &ikm,
            &info,
            &[],
            &encoded,
            &crate::hpke::public_from_secret(0x0020, &[9u8; 32]).unwrap(),
        );
        let payload_len = encoded.len() + 16;
        let message = outer_message(0, &enc, &vec![0u8; payload_len]);
        let mut aad = message[4..].to_vec();
        let payload_pos = aad.len() - payload_len;
        aad[payload_pos..].fill(0);
        let (enc, payload) = crate::hpke::hpke_seal_with_ikm(
            &ikm,
            &info,
            &aad,
            &encoded,
            &crate::hpke::public_from_secret(0x0020, &[9u8; 32]).unwrap(),
        );
        let message = outer_message(0, &enc, &payload);
        let outer = parse_hello_body(&message[4..]).unwrap();
        let decrypted = decrypt_ech(&message, &outer, &keys).unwrap();
        assert!(decrypted.is_some(), "second candidate key must be tried");
        // 119: inner/unknown type in outer hello.
        for ech_type in [1u8, 2, 255] {
            let message = outer_message(ech_type, &[0u8; 32], &[0u8; 16]);
            let outer = parse_hello_body(&message[4..]).unwrap();
            let err = match decrypt_ech(&message, &outer, &keys) {
                Ok(_) => panic!("type {ech_type} accepted"),
                Err(e) => e,
            };
            assert_eq!(err.alert, Some(47), "type {ech_type}");
        }
    }
}
