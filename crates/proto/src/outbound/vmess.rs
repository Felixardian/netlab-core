//! VMess outbound (TCP), reproduced from official sources:
//! - `protocol/vmess/outbound.go` (SagerNet/sing-box): security default
//!   `auto`, `auto`+TLS -> `zero`, packet_encoding validation,
//!   global_padding/authenticated_length options, tls->transport layering.
//! - sagernet/sing-vmess `client.go`: NewClient security switch, AEAD
//!   header (AuthID + encrypted length/header), legacy alterId header
//!   (HMAC-MD5 id + AES-CFB header), response header handling,
//!   dialRaw option bits.
//! - sing-vmess `protocol.go`: constants, Key/AlterId/AuthID, KDF salts,
//!   CreateReader/CreateWriter layering; `kdf.go`: nested HMAC-SHA256 KDF.
//! - sing-vmess `chunk_aead.go`, `chunk_length_aead.go`,
//!   `chunk_length_stream.go`, `chunk_stream.go`,
//!   `chunk_stream_checksum.go`: data-plane chunk formats.
//!
//! UDP: CommandUDP plain chunk packets, packetaddr magic destination
//! and CommandMux XUDP (protocol/vmess/outbound.go ListenPacket,
//! sing-vmess client.go DialEarlyPacketConn/DialEarlyXUDPPacketConn;
//! dialRaw option bits: none+UDP gets chunk-stream length framing).
//! Deviations (explicit): multiplex unimplemented (config layer
//! errors); header padding bytes are zero (official leaves buffer
//! contents); see WriteRecords for the UDP record boundary and
//! PacketAddr tail handling;
//! the response header must arrive within 30s of dial (official
//! early-conn reads it on first Read under the caller's ctx only),
//! so a blackholed server fails instead of hanging the reader.

use crate::outbound::protocol::vmess_addr_pub;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes_gcm::aead::Aead;
use common::{msg, BoxStream, CoreError, Target, VmessLengthMode};
use sha2::Digest;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SEC_LEGACY: u8 = 1;
const SEC_AES: u8 = 3;
const SEC_CHACHA: u8 = 4;
const SEC_NONE: u8 = 5;
const OPT_CHUNK_STREAM: u8 = 1;
const OPT_CHUNK_MASKING: u8 = 4;
const OPT_GLOBAL_PADDING: u8 = 8;
const OPT_AUTH_LENGTH: u8 = 16;
const OPT_KNOWN_MASK: u8 =
    OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING | OPT_AUTH_LENGTH;

pub struct VmessParams {
    pub uuid: String,
    pub security: String,
    pub alter_id: i64,
    pub global_padding: bool,
    pub authenticated_length: bool,
    pub tls_enabled: bool,
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

fn fnv1a(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    for b in data {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for b in data {
        crc ^= *b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Nested HMAC-SHA256 KDF (sing-vmess kdf.go): innermost hash is
/// HMAC(key="VMess AEAD KDF"), wrapped by salt, then each path element;
/// the result is HMAC over `key` under that nested hash function.
fn kdf(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 32] {
    // Layers from innermost hash function outward: each layer is an HMAC
    // key. digest(data) applies them inside-out.
    let mut layers: Vec<Vec<u8>> = vec![b"VMess AEAD KDF".to_vec(), salt.as_bytes().to_vec()];
    for p in path {
        layers.push(p.to_vec());
    }
    fn digest(layers: &[Vec<u8>], data: &[u8]) -> [u8; 32] {
        // layers[0] is the innermost HMAC key (hash = SHA256);
        // layers[i] wraps digest(layers[..i], .).
        if layers.len() == 1 {
            return hmac_sha256(&layers[0], data, |d| sha2::Sha256::digest(d).into());
        }
        let (outer, inner) = layers.split_last().unwrap();
        hmac_sha256(outer, data, |d| digest(inner, d))
    }
    digest(&layers, key)
}

fn hmac_sha256(key: &[u8], data: &[u8], hash: impl Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&hash(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let inner_hash = hash(&inner);
    let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    hash(&outer)
}

fn aes_ecb_encrypt(key: &[u8], block: &mut [u8; 16]) {
    match key.len() {
        16 => aes::Aes128::new(key.into()).encrypt_block(block.into()),
        32 => aes::Aes256::new(key.into()).encrypt_block(block.into()),
        _ => unreachable!(),
    }
}

/// AES-CFB128 stream (sing-vmess chunk_stream.go NewStreamReader/Writer).
struct AesCfb {
    key: [u8; 16],
    feedback: [u8; 16],
    pos: usize,
    encrypt: bool,
}

impl AesCfb {
    fn new(key: &[u8], iv: &[u8], encrypt: bool) -> Self {
        let mut k = [0u8; 16];
        k.copy_from_slice(&key[..16]);
        let mut feedback = [0u8; 16];
        feedback.copy_from_slice(&iv[..16]);
        Self {
            key: k,
            feedback,
            pos: 16,
            encrypt,
        }
    }
    fn apply(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.pos == 16 {
                let mut block = self.feedback;
                aes_ecb_encrypt(&self.key, &mut block);
                self.feedback = block;
                self.pos = 0;
            }
            let cipher_byte = *byte ^ self.feedback[self.pos];
            // CFB feedback is the ciphertext segment.
            self.feedback[self.pos] = if self.encrypt { cipher_byte } else { *byte };
            *byte = cipher_byte;
            self.pos += 1;
        }
    }
}

fn md5(data: &[u8]) -> [u8; 16] {
    use md5::Digest as _;
    md5::Md5::digest(data).into()
}

fn vmess_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut buf = uuid.to_vec();
    buf.extend_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    md5(&buf)
}

fn alter_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut buf = uuid.to_vec();
    buf.extend_from_slice(b"16167dc8-16b6-4e6d-b8bb-65dd68113a81");
    loop {
        let out = md5(&buf);
        if &out != uuid {
            return out;
        }
        buf.extend_from_slice(b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2");
    }
}

fn chacha_key(key16: &[u8]) -> [u8; 32] {
    // GenerateChacha20Poly1305Key (protocol.go).
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&md5(key16));
    let second = md5(&out[..16]);
    out[16..].copy_from_slice(&second);
    out
}

enum AeadKind {
    Aes,
    ChaCha,
}

// Only the VMess chunk AEAD uses this backend (including authenticated
// lengths). Header encryption and the protocol's nonce construction stay
// independent. The existing ring dependency avoids the generic GHASH path
// used by this build of aes-gcm on macOS arm64.
fn aes_chunk_key(key16: &[u8]) -> ring::aead::LessSafeKey {
    use ring::aead::{LessSafeKey, UnboundKey, AES_128_GCM};
    LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key16[..16]).expect("16-byte VMess AES key"))
}

fn aead_encrypt(kind: &AeadKind, key16: &[u8], nonce16: &[u8], counter: u16, pt: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce16[..12]);
    nonce[..2].copy_from_slice(&counter.to_be_bytes());
    match kind {
        AeadKind::Aes => {
            use ring::aead::{Aad, Nonce};
            let key = aes_chunk_key(key16);
            let mut out = Vec::with_capacity(pt.len() + key.algorithm().tag_len());
            out.extend_from_slice(pt);
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut out,
            )
            .expect("bounded VMess chunk");
            out
        }
        AeadKind::ChaCha => chacha20poly1305::ChaCha20Poly1305::new((&chacha_key(key16)).into())
            .encrypt((&nonce).into(), pt)
            .unwrap(),
    }
}

fn aead_decrypt(
    kind: &AeadKind,
    key16: &[u8],
    nonce16: &[u8],
    counter: u16,
    ct: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce16[..12]);
    nonce[..2].copy_from_slice(&counter.to_be_bytes());
    let failed = || msg("vmess: AEAD decrypt failed");
    match kind {
        AeadKind::Aes => {
            use ring::aead::{Aad, Nonce};
            let mut out = ct.to_vec();
            let len = aes_chunk_key(key16)
                .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut out)
                .map_err(|_| failed())?
                .len();
            out.truncate(len);
            Ok(out)
        }
        AeadKind::ChaCha => chacha20poly1305::ChaCha20Poly1305::new((&chacha_key(key16)).into())
            .decrypt((&nonce).into(), ct)
            .map_err(|_| failed()),
    }
}

struct Shake {
    reader: sha3::Shake128Reader,
}

impl Shake {
    fn new(seed: &[u8]) -> Self {
        let mut hasher = sha3::Shake128::default();
        hasher.update(seed);
        Self {
            reader: hasher.finalize_xof(),
        }
    }
    fn next_u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.reader.read(&mut b);
        u16::from_be_bytes(b)
    }
}

pub const COMMAND_TCP: u8 = 1;
pub const COMMAND_UDP: u8 = 2;
pub const COMMAND_MUX: u8 = 3;

/// TCP dial (sing-vmess DialEarlyConn, CommandTCP).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn vmess_dial(
    stream: BoxStream,
    params: &VmessParams,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    vmess_dial_with_mode(stream, params, target, VmessLengthMode::default()).await
}

pub async fn vmess_dial_with_mode(
    stream: BoxStream,
    params: &VmessParams,
    target: &Target,
    mode: VmessLengthMode,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        vmess_dial_inner(stream, params, target, mode).await?,
        underlay_fd,
    ))
}

async fn vmess_dial_inner(
    stream: BoxStream,
    params: &VmessParams,
    target: &Target,
    mode: VmessLengthMode,
) -> Result<BoxStream, CoreError> {
    let failure = super::handshake::ReadFailure::default();
    let (tx, mut rx) = open_channels(
        stream,
        params,
        target,
        COMMAND_TCP,
        mode,
        Some(failure.clone()),
    )
    .await?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        let mut buf = vec![0u8; 15000];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    runtime::spawn_scoped(async move {
        while let Some(plain) = rx.recv().await {
            if app_wr.write_all(&plain).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(failure.wrap(app))
}

const WRITE_CHUNK_SIZE: usize = 15_000;

/// sing-vmess protocol.go CreateWriter: encrypted writes are chunked,
/// security none/zero uses one length-prefixed UDP record. PacketAddr
/// encodes the address *before* chunking. Only its first record carries
/// an address: discard the tail instead of parsing payload as a new peer.
enum WriteRecords {
    Single,
    Split,
    PacketAddr,
}

impl WriteRecords {
    fn udp(sec: u8, host: &str) -> Self {
        if sec == SEC_NONE {
            Self::Single
        } else if host == crate::outbound::udp::PACKETADDR_MAGIC {
            Self::PacketAddr
        } else {
            Self::Split
        }
    }

    fn pieces<'a>(&self, data: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        let (first, rest) = data.split_at(data.len().min(WRITE_CHUNK_SIZE));
        let (first, rest) = match self {
            Self::Single => (data, &[][..]),
            Self::Split => (first, rest),
            Self::PacketAddr => (first, &[][..]),
        };
        std::iter::once(first).chain(rest.chunks(WRITE_CHUNK_SIZE))
    }
}

/// Send one datagram per CommandUDP message. The selected writer sets
/// record boundaries. Each received message is one decrypted record.
/// The header is written immediately (official early
/// conn writes on first use; wire format identical).
pub async fn vmess_open(
    stream: BoxStream,
    params: &VmessParams,
    target: &Target,
    command: u8,
) -> Result<
    (
        tokio::sync::mpsc::Sender<Vec<u8>>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
    ),
    CoreError,
> {
    vmess_open_with_mode(stream, params, target, command, VmessLengthMode::default()).await
}

pub async fn vmess_open_with_mode(
    stream: BoxStream,
    params: &VmessParams,
    target: &Target,
    command: u8,
    mode: VmessLengthMode,
) -> Result<
    (
        tokio::sync::mpsc::Sender<Vec<u8>>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
    ),
    CoreError,
> {
    open_channels(stream, params, target, command, mode, None).await
}

async fn open_channels(
    mut stream: BoxStream,
    params: &VmessParams,
    target: &Target,
    command: u8,
    mode: VmessLengthMode,
    failure: Option<super::handshake::ReadFailure>,
) -> Result<
    (
        tokio::sync::mpsc::Sender<Vec<u8>>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
    ),
    CoreError,
> {
    // protocol/vmess/outbound.go security resolution.
    let mut security = if params.security.is_empty() {
        "auto"
    } else {
        params.security.as_str()
    };
    if security == "auto" && params.tls_enabled {
        security = "zero";
    }
    let sec: u8 = match security {
        "auto" => {
            if cfg!(any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "s390x"
            )) {
                SEC_AES
            } else {
                SEC_CHACHA
            }
        }
        "none" | "zero" => SEC_NONE,
        "aes-128-cfb" => SEC_LEGACY,
        "aes-128-gcm" => SEC_AES,
        "chacha20-poly1305" => SEC_CHACHA,
        other => return Err(msg(format!("vmess: unsupported security type {other}"))),
    };
    if mode == VmessLengthMode::Beta6
        && params.authenticated_length
        && !matches!(sec, SEC_AES | SEC_CHACHA)
    {
        return Err(msg(
            "vmess: beta.6 authenticated_length requires AES-GCM or ChaCha20-Poly1305",
        ));
    }
    // dialRaw option bits (sing-vmess client.go).
    let mut option: u8 = 0;
    match sec {
        SEC_NONE => {
            if command == COMMAND_UDP {
                option = OPT_CHUNK_STREAM;
            }
        }
        SEC_LEGACY => option = OPT_CHUNK_STREAM,
        SEC_AES | SEC_CHACHA => {
            option = OPT_CHUNK_STREAM | OPT_CHUNK_MASKING;
            if params.global_padding {
                option |= OPT_GLOBAL_PADDING;
            }
            if params.authenticated_length {
                option |= OPT_AUTH_LENGTH;
            }
        }
        _ => {}
    }

    let uuid = crate::outbound::protocol::parse_uuid_pub(&params.uuid);
    let key = vmess_key(&uuid);
    let request_key: [u8; 16] = random_bytes(16).try_into().unwrap();
    let request_nonce: [u8; 16] = random_bytes(16).try_into().unwrap();
    let response_header = random_bytes(1)[0];
    let padding_len = (random_bytes(1)[0] % 16) as usize;

    // encodeHeader (client.go).
    let mut header = vec![1u8]; // Version
    header.extend_from_slice(&request_nonce);
    header.extend_from_slice(&request_key);
    header.push(response_header);
    header.push(option);
    header.push(((padding_len as u8) << 4) | sec);
    header.push(0);
    header.push(command);
    // sing-vmess/client.go encodeHeader: XUDP carries the destination
    // in its inner frame. The MUX header ends at the command.
    if command != COMMAND_MUX {
        header.extend_from_slice(&target.port.to_be_bytes());
        header.extend_from_slice(&vmess_addr_pub(&target.host)?);
    }
    header.resize(header.len() + padding_len, 0);
    header.extend_from_slice(&fnv1a(&header).to_be_bytes());

    let now = runtime::unix_now_secs();
    let request = if params.alter_id > 0 {
        // Legacy header: HMAC-MD5(alterKey, timestamp) + CFB header.
        let alter = alter_key(&uuid);
        let mut id_hash = hmac_md5(&alter, &now.to_be_bytes());
        let mut time_buf = Vec::new();
        for _ in 0..4 {
            time_buf.extend_from_slice(&now.to_be_bytes());
        }
        let iv = md5(&time_buf);
        let mut enc_header = header.clone();
        AesCfb::new(&key, &iv, true).apply(&mut enc_header);
        id_hash.extend_from_slice(&enc_header);
        id_hash
    } else {
        // AEAD header: AuthID + encrypted length + nonce + encrypted header.
        let mut auth_id = Vec::new();
        auth_id.extend_from_slice(&now.to_be_bytes());
        auth_id.extend_from_slice(&random_bytes(4));
        let crc = crc32_ieee(&auth_id);
        auth_id.extend_from_slice(&crc.to_be_bytes());
        let auth_key = kdf(&key, "AES Auth ID Encryption", &[]);
        let mut block: [u8; 16] = auth_id.clone().try_into().unwrap();
        aes_ecb_encrypt(&auth_key[..16], &mut block);
        auth_id = block.to_vec();

        let connection_nonce = random_bytes(8);
        let length_key = kdf(
            &key,
            "VMess Header AEAD Key_Length",
            &[&auth_id, &connection_nonce],
        );
        let length_nonce = kdf(
            &key,
            "VMess Header AEAD Nonce_Length",
            &[&auth_id, &connection_nonce],
        );
        let header_key = kdf(
            &key,
            "VMess Header AEAD Key",
            &[&auth_id, &connection_nonce],
        );
        let header_nonce = kdf(
            &key,
            "VMess Header AEAD Nonce",
            &[&auth_id, &connection_nonce],
        );
        let len_ct = aes_gcm::Aes128Gcm::new((&length_key[..16]).into())
            .encrypt(
                (&length_nonce[..12]).into(),
                aes_gcm::aead::Payload {
                    msg: &(header.len() as u16).to_be_bytes(),
                    aad: &auth_id,
                },
            )
            .unwrap();
        let header_ct = aes_gcm::Aes128Gcm::new((&header_key[..16]).into())
            .encrypt(
                (&header_nonce[..12]).into(),
                aes_gcm::aead::Payload {
                    msg: &header,
                    aad: &auth_id,
                },
            )
            .unwrap();
        let mut out = auth_id;
        out.extend_from_slice(&len_ct);
        out.extend_from_slice(&connection_nonce);
        out.extend_from_slice(&header_ct);
        out
    };
    stream.write_all(&request).await?;

    let (mut rd, mut wr) = tokio::io::split(stream);
    let (in_tx, in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let alter = params.alter_id > 0;

    let flush_idle = command == COMMAND_TCP
        && (sec == SEC_AES
            || (sec == SEC_CHACHA && params.global_padding && !params.authenticated_length));
    let records = if command == COMMAND_UDP {
        WriteRecords::udp(sec, &target.host)
    } else {
        WriteRecords::Split
    };
    runtime::spawn_scoped(async move {
        let mut shake = if option & (OPT_GLOBAL_PADDING | OPT_CHUNK_MASKING) != 0 {
            Some(Shake::new(&request_nonce))
        } else {
            None
        };
        let mut cfb = AesCfb::new(&request_key, &request_nonce, true);
        let mut counter: u16 = 0;
        let mut length_counter: u16 = 0;
        while let Some(data) = out_rx.recv().await {
            if command == COMMAND_UDP && data.len() > u16::MAX as usize {
                continue; // Raw channel users bypass BoundChannel::send_to.
            }
            if command != COMMAND_UDP && data.is_empty() {
                continue;
            }
            let mut write_failed = false;
            for data in records.pieces(&data) {
                let frame: Vec<u8> = match sec {
                    SEC_NONE => {
                        if option & OPT_CHUNK_STREAM != 0 {
                            // chunk_stream.go ChunkStreamWriter.
                            let mut framed = (data.len() as u16).to_be_bytes().to_vec();
                            framed.extend_from_slice(data);
                            framed
                        } else {
                            data.to_vec()
                        }
                    }
                    SEC_LEGACY => {
                        let mut inner = fnv1a(data).to_be_bytes().to_vec();
                        inner.extend_from_slice(data);
                        let mut framed = (inner.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&inner);
                        cfb.apply(&mut framed);
                        framed
                    }
                    _ => {
                        let kind = if sec == SEC_AES {
                            AeadKind::Aes
                        } else {
                            AeadKind::ChaCha
                        };
                        let ct = aead_encrypt(&kind, &request_key, &request_nonce, counter, data);
                        counter = counter.wrapping_add(1);
                        frame_chunk(
                            &kind,
                            &request_key,
                            &request_nonce,
                            option,
                            &mut shake,
                            &mut length_counter,
                            ct,
                        )
                    }
                };
                if wr.write_all(&frame).await.is_err() {
                    write_failed = true;
                    break;
                }
            }
            if write_failed {
                break;
            }
            // A buffered transport can accept a frame while its socket is
            // blocked. Drain the last write before waiting for input.
            if flush_idle && out_rx.is_empty() && wr.flush().await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    // Reader task: response header first (client.go readResponse),
    // then one message per decrypted chunk.
    runtime::spawn_scoped(async move {
        let (resp_key, resp_nonce): ([u8; 16], [u8; 16]) = if alter {
            (md5(&request_key), md5(&request_nonce))
        } else {
            let k = sha2::Sha256::digest(request_key);
            let n = sha2::Sha256::digest(request_nonce);
            (k[..16].try_into().unwrap(), n[..16].try_into().unwrap())
        };
        // Response-header phase under a deadline (see module
        // deviations): returns the legacy CFB state when the
        // data plane needs it, None on any header failure.
        use std::io::ErrorKind;
        let header_phase = async {
            let mut cfb: Option<AesCfb> = None;
            if alter {
                let mut state = AesCfb::new(&resp_key, &resp_nonce, false);
                let mut head = [0u8; 4];
                rd.read_exact(&mut head).await.map_err(|e| e.kind())?;
                state.apply(&mut head);
                if head[0] != response_header {
                    return Err(ErrorKind::InvalidData);
                }
                let cmd_len = head[3] as usize;
                if cmd_len > 0 {
                    let mut skip = vec![0u8; cmd_len];
                    rd.read_exact(&mut skip).await.map_err(|e| e.kind())?;
                    // Command bytes are inside the CFB stream;
                    // skipping them without applying desyncs
                    // every following chunk (client.go
                    // readResponse decrypts them).
                    state.apply(&mut skip);
                }
                cfb = Some(state);
            } else {
                // AEAD response header.
                let len_key = kdf(&resp_key, "AEAD Resp Header Len Key", &[]);
                let len_nonce = kdf(&resp_nonce, "AEAD Resp Header Len IV", &[]);
                let mut len_ct = [0u8; 18];
                rd.read_exact(&mut len_ct).await.map_err(|e| e.kind())?;
                let len_pt = aes_gcm::Aes128Gcm::new((&len_key[..16]).into())
                    .decrypt((&len_nonce[..12]).into(), &len_ct[..])
                    .map_err(|_| ErrorKind::InvalidData)?;
                let header_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
                if header_len < 4 {
                    return Err(ErrorKind::InvalidData);
                }
                let head_key = kdf(&resp_key, "AEAD Resp Header Key", &[]);
                let head_nonce = kdf(&resp_nonce, "AEAD Resp Header IV", &[]);
                let mut head_ct = vec![0u8; header_len + 16];
                rd.read_exact(&mut head_ct).await.map_err(|e| e.kind())?;
                let head_pt = aes_gcm::Aes128Gcm::new((&head_key[..16]).into())
                    .decrypt((&head_nonce[..12]).into(), &head_ct[..])
                    .map_err(|_| ErrorKind::InvalidData)?;
                // Keep the local echo check in addition to AEAD verification.
                if head_pt.first() != Some(&response_header) {
                    return Err(ErrorKind::InvalidData);
                }
                if sec == SEC_LEGACY {
                    cfb = Some(AesCfb::new(&resp_key, &resp_nonce, false));
                }
            }
            Ok(cfb)
        };
        let mut cfb = match tokio::time::timeout(std::time::Duration::from_secs(30), header_phase)
            .await
            .unwrap_or(Err(ErrorKind::TimedOut))
        {
            Ok(cfb) => cfb,
            Err(kind) => {
                if let Some(failure) = failure {
                    failure.set(kind, "vmess: read response header");
                }
                return;
            }
        };
        if sec == SEC_NONE && option & OPT_CHUNK_STREAM == 0 {
            let mut buf = [0u8; 16384];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if in_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
            return;
        }

        let (length_key, length_nonce) = response_length_inputs(
            mode,
            (&request_key, &request_nonce),
            (&resp_key, &resp_nonce),
        );
        let mut shake = if option & (OPT_GLOBAL_PADDING | OPT_CHUNK_MASKING) != 0 {
            Some(Shake::new(&resp_nonce))
        } else {
            None
        };
        let mut counter: u16 = 0;
        let mut length_counter: u16 = 0;
        loop {
            let plain: Vec<u8> = match sec {
                SEC_NONE => {
                    // chunk_stream.go ChunkStreamReader.
                    let mut len_buf = [0u8; 2];
                    if rd.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    if len == 0 {
                        break;
                    }
                    let mut data = vec![0u8; len];
                    if rd.read_exact(&mut data).await.is_err() {
                        break;
                    }
                    data
                }
                SEC_LEGACY => {
                    let state = cfb.as_mut().unwrap();
                    let mut len_buf = [0u8; 2];
                    if rd.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    state.apply(&mut len_buf);
                    let len = u16::from_be_bytes(len_buf) as usize;
                    if len == 0 {
                        break;
                    }
                    let mut inner = vec![0u8; len];
                    if rd.read_exact(&mut inner).await.is_err() {
                        break;
                    }
                    state.apply(&mut inner);
                    if inner.len() < 4
                        || fnv1a(&inner[4..]) != u32::from_be_bytes(inner[..4].try_into().unwrap())
                    {
                        break;
                    }
                    inner[4..].to_vec()
                }
                SEC_AES | SEC_CHACHA => {
                    let kind = if sec == SEC_AES {
                        AeadKind::Aes
                    } else {
                        AeadKind::ChaCha
                    };
                    let Some(ct) = read_chunk(
                        &mut rd,
                        &kind,
                        length_key,
                        length_nonce,
                        option,
                        &mut shake,
                        &mut length_counter,
                    )
                    .await
                    else {
                        break;
                    };
                    match aead_decrypt(&kind, &resp_key, &resp_nonce, counter, &ct) {
                        Ok(pt) => {
                            counter = counter.wrapping_add(1);
                            pt
                        }
                        Err(_) => break,
                    }
                }
                _ => unreachable!("vmess client security from fixed set"),
            };
            if in_tx.send(plain).await.is_err() {
                break;
            }
        }
    });
    Ok((out_tx, in_rx))
}

// sing-vmess client.go/service.go -> protocol.go: only authenticated
// response lengths change source. The body and padding stay response-based.
// Select once per stream, never try the other policy after an error.
fn response_length_inputs<'a>(
    mode: VmessLengthMode,
    request: (&'a [u8; 16], &'a [u8; 16]),
    response: (&'a [u8; 16], &'a [u8; 16]),
) -> (&'a [u8; 16], &'a [u8; 16]) {
    match mode {
        VmessLengthMode::Legacy => response,
        VmessLengthMode::Beta6 => request,
    }
}

fn frame_chunk(
    kind: &AeadKind,
    request_key: &[u8; 16],
    request_nonce: &[u8; 16],
    option: u8,
    shake: &mut Option<Shake>,
    length_counter: &mut u16,
    ct: Vec<u8>,
) -> Vec<u8> {
    if option & OPT_AUTH_LENGTH != 0 {
        // AEADChunkWriter: length = ct+padding-16, encrypted with
        // the selected length inputs and a separate length counter.
        let mut padding_len = 0usize;
        if option & OPT_GLOBAL_PADDING != 0 {
            padding_len = (shake.as_mut().unwrap().next_u16() % 64) as usize;
        }
        let data_len = (ct.len() + padding_len - 16) as u16;
        let len_key_full = kdf(request_key, "auth_len", &[]);
        let len_ct = aead_encrypt(
            kind,
            &len_key_full[..16],
            request_nonce,
            *length_counter,
            &data_len.to_be_bytes(),
        );
        *length_counter = length_counter.wrapping_add(1);
        let mut frame = len_ct;
        frame.extend_from_slice(&ct);
        frame.extend_from_slice(&random_bytes(padding_len));
        frame
    } else {
        // StreamChunkWriter: padding hash first, then masking hash.
        let mut padding_len = 0usize;
        if option & OPT_GLOBAL_PADDING != 0 {
            padding_len = (shake.as_mut().unwrap().next_u16() % 64) as usize;
        }
        let mut data_len = (ct.len() + padding_len) as u16;
        if option & OPT_CHUNK_MASKING != 0 {
            data_len ^= shake.as_mut().unwrap().next_u16();
        }
        let mut frame = data_len.to_be_bytes().to_vec();
        frame.extend_from_slice(&ct);
        frame.extend_from_slice(&random_bytes(padding_len));
        frame
    }
}

async fn read_chunk(
    rd: &mut tokio::io::ReadHalf<BoxStream>,
    kind: &AeadKind,
    request_key: &[u8; 16],
    request_nonce: &[u8; 16],
    option: u8,
    shake: &mut Option<Shake>,
    length_counter: &mut u16,
) -> Option<Vec<u8>> {
    if option & OPT_AUTH_LENGTH != 0 {
        let mut len_ct = [0u8; 18];
        rd.read_exact(&mut len_ct).await.ok()?;
        let len_key_full = kdf(request_key, "auth_len", &[]);
        let len_pt = aead_decrypt(
            kind,
            &len_key_full[..16],
            request_nonce,
            *length_counter,
            &len_ct,
        )
        .ok()?;
        *length_counter = length_counter.wrapping_add(1);
        let mut data_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize + 16;
        let mut padding_len = 0usize;
        if option & OPT_GLOBAL_PADDING != 0 {
            padding_len = (shake.as_mut().unwrap().next_u16() % 64) as usize;
            data_len = data_len.checked_sub(padding_len)?;
        }
        if data_len == 0 {
            return None;
        }
        let mut ct = vec![0u8; data_len];
        rd.read_exact(&mut ct).await.ok()?;
        if padding_len > 0 {
            let mut skip = vec![0u8; padding_len];
            rd.read_exact(&mut skip).await.ok()?;
        }
        Some(ct)
    } else {
        let mut len_buf = [0u8; 2];
        rd.read_exact(&mut len_buf).await.ok()?;
        let mut length = u16::from_be_bytes(len_buf);
        let mut padding_len = 0usize;
        if option & OPT_GLOBAL_PADDING != 0 {
            padding_len = (shake.as_mut().unwrap().next_u16() % 64) as usize;
        }
        if option & OPT_CHUNK_MASKING != 0 {
            length ^= shake.as_mut().unwrap().next_u16();
        }
        let data_len = (length as usize).checked_sub(padding_len)?;
        if data_len == 0 {
            return None;
        }
        let mut ct = vec![0u8; data_len];
        rd.read_exact(&mut ct).await.ok()?;
        if padding_len > 0 {
            let mut skip = vec![0u8; padding_len];
            rd.read_exact(&mut skip).await.ok()?;
        }
        Some(ct)
    }
}

fn hmac_md5(key: &[u8], data: &[u8]) -> Vec<u8> {
    use md5::Digest as _;
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..16].copy_from_slice(&md5::Md5::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let inner_hash = md5::Md5::digest(&inner);
    let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    md5::Md5::digest(&outer).to_vec()
}

// ---- VMess server (sing-vmess server.go, reversed) ----

pub enum VmessAccepted {
    Tcp {
        stream: BoxStream,
        dst: common::UdpAddr,
        auth_user: Option<String>,
    },
    Udp {
        tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        dst: common::UdpAddr,
        auth_user: Option<String>,
    },
}

fn aes_ecb_decrypt(key: &[u8], block: &mut [u8; 16]) {
    use aes::cipher::BlockDecrypt;
    match key.len() {
        16 => aes::Aes128::new(key.into()).decrypt_block(block.into()),
        32 => aes::Aes256::new(key.into()).decrypt_block(block.into()),
        _ => unreachable!(),
    }
}

struct VmessHeader {
    request_nonce: [u8; 16],
    request_key: [u8; 16],
    response_header: u8,
    option: u8,
    sec: u8,
    command: u8,
    encoded_len: usize,
    dst: common::UdpAddr,
}

/// Strict server-side field validation (sing-vmess protocol.go
/// security/command/option constants): an unknown security must
/// be rejected, not silently treated as ChaCha; command is
/// checked here so no data-plane task is created for an
/// unsupported command; option bits outside the known mask and
/// combinations the data plane cannot honor (masking/padding/
/// auth-length on none/legacy, legacy without chunk-stream)
/// are rejected instead of misparsed.
fn validate_vmess_fields(sec: u8, command: u8, option: u8) -> Result<(), CoreError> {
    match sec {
        SEC_LEGACY | SEC_AES | SEC_CHACHA | SEC_NONE => {}
        other => return Err(msg(format!("vmess: unsupported security {other}"))),
    }
    match command {
        COMMAND_TCP | COMMAND_UDP | COMMAND_MUX => {}
        other => return Err(msg(format!("vmess: unknown command {other}"))),
    }
    if option & !OPT_KNOWN_MASK != 0 {
        return Err(msg(format!("vmess: unknown option bits {option:#04x}")));
    }
    match sec {
        SEC_NONE if option & !OPT_CHUNK_STREAM != 0 => {
            return Err(msg(format!(
                "vmess: unsupported option {option:#04x} for security none"
            )));
        }
        SEC_LEGACY if option != OPT_CHUNK_STREAM => {
            return Err(msg(format!(
                "vmess: unsupported option {option:#04x} for security aes-128-cfb"
            )));
        }
        _ => {}
    }
    Ok(())
}

fn parse_vmess_header(header: &[u8]) -> Result<VmessHeader, CoreError> {
    if header.len() < 42 || header[0] != 1 {
        return Err(msg("vmess: bad header"));
    }
    let request_nonce: [u8; 16] = header[1..17].try_into().unwrap();
    let request_key: [u8; 16] = header[17..33].try_into().unwrap();
    let response_header = header[33];
    let option = header[34];
    let padding_len = (header[35] >> 4) as usize;
    let sec = header[35] & 0x0f;
    let command = header[37];
    // sing-vmess service.go: CommandMux has no outer destination.
    // Older local senders include one. The framed header length selects
    // the layout before checksum validation; never route MUX by this field.
    let addressless = command == COMMAND_MUX && header.len() == 38 + padding_len + 4;
    let port = if addressless {
        0
    } else {
        u16::from_be_bytes([header[38], header[39]])
    };
    let (host, used) = match header[40] {
        _ if addressless => (String::new(), 38),
        1 => {
            if header.len() < 45 {
                return Err(msg("vmess: short header"));
            }
            (
                std::net::Ipv4Addr::new(header[41], header[42], header[43], header[44]).to_string(),
                45,
            )
        }
        3 => {
            if header.len() < 57 {
                return Err(msg("vmess: short header"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&header[41..57]);
            (std::net::Ipv6Addr::from(octets).to_string(), 57)
        }
        2 => {
            if header.len() < 42 {
                return Err(msg("vmess: short header"));
            }
            let len = header[41] as usize;
            if header.len() < 42 + len {
                return Err(msg("vmess: short header"));
            }
            (
                String::from_utf8_lossy(&header[42..42 + len]).into_owned(),
                42 + len,
            )
        }
        other => return Err(msg(format!("vmess: unknown address family {other}"))),
    };
    if header.len() < used + padding_len + 4 {
        return Err(msg("vmess: short header padding"));
    }
    let fnv = u32::from_be_bytes(
        header[used + padding_len..used + padding_len + 4]
            .try_into()
            .unwrap(),
    );
    if fnv1a(&header[..used + padding_len]) != fnv {
        return Err(msg("vmess: header checksum mismatch"));
    }
    validate_vmess_fields(sec, command, option)?;
    Ok(VmessHeader {
        request_nonce,
        request_key,
        response_header,
        option,
        sec,
        command,
        encoded_len: used + padding_len + 4,
        dst: common::UdpAddr { host, port },
    })
}

/// Accept one vmess connection (AEAD header, or legacy alterId
/// header for users with alter_id > 0). Wrong uuid = no user
/// decrypts the header, connection dropped.
pub async fn vmess_accept(
    stream: BoxStream,
    users: &[common::NamedUser],
) -> Result<VmessAccepted, CoreError> {
    vmess_accept_with_mode(stream, users, VmessLengthMode::default()).await
}

pub async fn vmess_accept_with_mode(
    stream: BoxStream,
    users: &[common::NamedUser],
    mode: VmessLengthMode,
) -> Result<VmessAccepted, CoreError> {
    Ok(vmess_accept_with_command(stream, users, mode, None)
        .await?
        .0)
}

/// Keep the public channel API intact. The inbound handler also needs
/// the validated wire command to distinguish UDP from a MUX stream.
pub(crate) async fn vmess_accept_with_command(
    mut stream: BoxStream,
    users: &[common::NamedUser],
    mode: VmessLengthMode,
    replay: Option<(&adapter::InboundReplay, &str)>,
) -> Result<(VmessAccepted, u8), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    // Peek the first 16 bytes: AEAD AuthID or legacy id hash.
    let mut first = vec![0u8; 16];
    stream.read_exact(&mut first).await?;
    let now = runtime::unix_now_secs();
    // Try AEAD users first.
    let mut aead_match: Option<(usize, [u8; 16])> = None; // (user, key)
    for (index, user) in users.iter().enumerate() {
        if user.alter_id > 0 {
            continue;
        }
        let uuid = crate::outbound::protocol::parse_uuid_pub(&user.uuid);
        let key = vmess_key(&uuid);
        let auth_key = kdf(&key, "AES Auth ID Encryption", &[]);
        let mut block: [u8; 16] = first.clone().try_into().unwrap();
        aes_ecb_decrypt(&auth_key[..16], &mut block);
        let ts = i64::from_be_bytes(block[..8].try_into().unwrap()).unsigned_abs();
        let crc = u32::from_be_bytes(block[12..16].try_into().unwrap());
        if crc32_ieee(&block[..12]) == crc {
            if now.abs_diff(ts) > 120 {
                return Err(msg("vmess: bad timestamp"));
            }
            if replay
                .is_some_and(|(r, tag)| !r.check(tag, &block, std::time::Duration::from_secs(120)))
            {
                return Err(msg("vmess: replayed request"));
            }
            aead_match = Some((index, key));
            break;
        }
    }
    let (user_index, header, alter) = if let Some((index, key)) = aead_match {
        let auth_id = first.clone();
        let mut rest = vec![0u8; 18 + 8];
        stream.read_exact(&mut rest).await?;
        let (len_ct, connection_nonce) = rest.split_at(18);
        let length_key = kdf(
            &key,
            "VMess Header AEAD Key_Length",
            &[&auth_id, connection_nonce],
        );
        let length_nonce = kdf(
            &key,
            "VMess Header AEAD Nonce_Length",
            &[&auth_id, connection_nonce],
        );
        let len_pt = aes_gcm::Aes128Gcm::new((&length_key[..16]).into())
            .decrypt(
                (&length_nonce[..12]).into(),
                aes_gcm::aead::Payload {
                    msg: len_ct,
                    aad: &auth_id,
                },
            )
            .map_err(|_| msg("vmess: header length decrypt failed"))?;
        let header_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
        if header_len > 4096 {
            return Err(msg("vmess: header too large"));
        }
        let mut header_ct = vec![0u8; header_len + 16];
        stream.read_exact(&mut header_ct).await?;
        let header_key = kdf(&key, "VMess Header AEAD Key", &[&auth_id, connection_nonce]);
        let header_nonce = kdf(
            &key,
            "VMess Header AEAD Nonce",
            &[&auth_id, connection_nonce],
        );
        let header = aes_gcm::Aes128Gcm::new((&header_key[..16]).into())
            .decrypt(
                (&header_nonce[..12]).into(),
                aes_gcm::aead::Payload {
                    msg: &header_ct,
                    aad: &auth_id,
                },
            )
            .map_err(|_| msg("vmess: header decrypt failed"))?;
        let parsed = parse_vmess_header(&header)?;
        if parsed.command == COMMAND_MUX && parsed.encoded_len != header.len() {
            return Err(msg("vmess: trailing mux header bytes"));
        }
        (index, parsed, false)
    } else {
        // Legacy: id hash = HMAC-MD5(alterKey, timestamp).
        let mut legacy_match: Option<(usize, [u8; 16], u64)> = None;
        for (index, user) in users.iter().enumerate() {
            if user.alter_id <= 0 {
                continue;
            }
            let uuid = crate::outbound::protocol::parse_uuid_pub(&user.uuid);
            let alter = alter_key(&uuid);
            for delta in -120i64..=120 {
                let ts = (now as i64 + delta) as u64;
                if hmac_md5(&alter, &ts.to_be_bytes()) == first {
                    legacy_match = Some((index, vmess_key(&uuid), ts));
                    break;
                }
            }
            if legacy_match.is_some() {
                break;
            }
        }
        let (index, key, ts) = legacy_match.ok_or_else(|| msg("vmess: unknown user (bad uuid)"))?;
        let mut time_buf = Vec::new();
        for _ in 0..4 {
            time_buf.extend_from_slice(&ts.to_be_bytes());
        }
        let iv = md5(&time_buf);
        let mut cfb = AesCfb::new(&key, &iv, false);
        // Decrypt incrementally until the header parses.
        let mut plain: Vec<u8> = Vec::new();
        let header = loop {
            let mut chunk = [0u8; 64];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(msg("vmess: truncated legacy header"));
            }
            let mut data = chunk[..n].to_vec();
            cfb.apply(&mut data);
            plain.extend_from_slice(&data);
            // The alterId stream has no outer length. A coalesced first
            // chunk must not be counted as part of an addressless MUX header.
            let prefix = mux_header_prefix(&plain);
            match parse_vmess_header(prefix) {
                Ok(header) => {
                    let leftover = if header.command == COMMAND_MUX {
                        // Only header bytes use the header CFB state.
                        chunk[n - (plain.len() - header.encoded_len)..n].to_vec()
                    } else {
                        plain[header.encoded_len..].to_vec()
                    };
                    stream = crate::inbound::server::prefixed(leftover, stream);
                    break header;
                }
                // Field-validation failures on a checksum-valid
                // header are final; only short/checksum errors
                // can mean "header not fully arrived yet".
                Err(e)
                    if e.to_string().contains("unsupported security")
                        || e.to_string().contains("unknown command")
                        || e.to_string().contains("option") =>
                {
                    return Err(e)
                }
                Err(_) if plain.len() < 1024 => continue,
                Err(e) => return Err(e),
            }
        };
        (index, header, true)
    };
    let user = &users[user_index];
    let auth_user = (!user.name.is_empty()).then(|| user.name.clone());
    let (tx, rx) = vmess_server_open(stream, &header, alter, mode).await?;
    let accepted = match header.command {
        COMMAND_TCP => {
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
            let mut rx = rx;
            runtime::spawn_scoped(async move {
                let mut buf = vec![0u8; 15000];
                loop {
                    match app_rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            runtime::spawn_scoped(async move {
                while let Some(plain) = rx.recv().await {
                    if app_wr.write_all(&plain).await.is_err() {
                        break;
                    }
                }
                let _ = app_wr.shutdown().await;
            });
            Ok(VmessAccepted::Tcp {
                stream: common::tag_stream(app, underlay_fd),
                dst: header.dst,
                auth_user,
            })
        }
        COMMAND_UDP | COMMAND_MUX => Ok(VmessAccepted::Udp {
            tx,
            rx,
            dst: header.dst,
            auth_user,
        }),
        other => Err(msg(format!("vmess: unknown command {other}"))),
    }?;
    Ok((accepted, header.command))
}

// For the unframed alterId reader only. A complete checksum at the
// command + padding boundary identifies the shorter MUX header.
fn mux_header_prefix(plain: &[u8]) -> &[u8] {
    if plain.len() >= 42 && plain[37] == COMMAND_MUX {
        let end = 38 + (plain[35] >> 4) as usize;
        if plain.len() >= end + 4 && plain[end..end + 4] == fnv1a(&plain[..end]).to_be_bytes() {
            return &plain[..end + 4];
        }
    }
    plain
}

/// Server data plane: decrypt request chunks, encrypt response
/// chunks (response header first). Mirrors vmess_open reversed.
async fn vmess_server_open(
    stream: BoxStream,
    header: &VmessHeader,
    alter: bool,
    mode: VmessLengthMode,
) -> Result<
    (
        tokio::sync::mpsc::Sender<Vec<u8>>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
    ),
    CoreError,
> {
    let sec = header.sec;
    let request_key = header.request_key;
    let request_nonce = header.request_nonce;
    let (resp_key, resp_nonce): ([u8; 16], [u8; 16]) = if alter {
        (md5(&request_key), md5(&request_nonce))
    } else {
        let k = sha2::Sha256::digest(request_key);
        let n = sha2::Sha256::digest(request_nonce);
        (k[..16].try_into().unwrap(), n[..16].try_into().unwrap())
    };
    let (rd, mut wr) = tokio::io::split(stream);
    // Response header.
    if alter {
        let mut cfb = AesCfb::new(&resp_key, &resp_nonce, true);
        let mut head = [header.response_header, 0, 0, 0];
        cfb.apply(&mut head);
        wr.write_all(&head).await?;
        // Writer continues the same CFB state for legacy data.
        return vmess_server_tasks(rd, wr, header, mode, Some(cfb), resp_key, resp_nonce);
    }
    let resp_plain = [header.response_header, 0, 0, 0];
    let len_key = kdf(&resp_key, "AEAD Resp Header Len Key", &[]);
    let len_nonce = kdf(&resp_nonce, "AEAD Resp Header Len IV", &[]);
    let len_ct = aes_gcm::Aes128Gcm::new((&len_key[..16]).into())
        .encrypt((&len_nonce[..12]).into(), &4u16.to_be_bytes()[..])
        .unwrap();
    let head_key = kdf(&resp_key, "AEAD Resp Header Key", &[]);
    let head_nonce = kdf(&resp_nonce, "AEAD Resp Header IV", &[]);
    let head_ct = aes_gcm::Aes128Gcm::new((&head_key[..16]).into())
        .encrypt((&head_nonce[..12]).into(), &resp_plain[..])
        .unwrap();
    wr.write_all(&len_ct).await?;
    wr.write_all(&head_ct).await?;
    // With an AEAD header there is no header cipher to continue. Legacy
    // UDP still needs a fresh CFB state for its length-prefixed replies.
    let resp_cfb = (header.command == COMMAND_UDP && sec == SEC_LEGACY)
        .then(|| AesCfb::new(&resp_key, &resp_nonce, true));
    vmess_server_tasks(rd, wr, header, mode, resp_cfb, resp_key, resp_nonce)
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn vmess_server_tasks(
    mut rd: tokio::io::ReadHalf<BoxStream>,
    mut wr: tokio::io::WriteHalf<BoxStream>,
    header: &VmessHeader,
    mode: VmessLengthMode,
    resp_cfb: Option<AesCfb>,
    resp_key: [u8; 16],
    resp_nonce: [u8; 16],
) -> Result<
    (
        tokio::sync::mpsc::Sender<Vec<u8>>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
    ),
    CoreError,
> {
    let sec = header.sec;
    let option = header.option;
    let request_key = header.request_key;
    let request_nonce = header.request_nonce;
    let (in_tx, in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    // TCP and MUX replies already arrive in bounded stream pieces.
    let udp = header.command == COMMAND_UDP;
    let records = if udp {
        WriteRecords::udp(sec, &header.dst.host)
    } else {
        WriteRecords::Single
    };
    // Writer: response chunks.
    let flush_idle = sec == SEC_AES && header.command == COMMAND_TCP;
    runtime::spawn_scoped(async move {
        let (length_key, length_nonce) = response_length_inputs(
            mode,
            (&request_key, &request_nonce),
            (&resp_key, &resp_nonce),
        );
        let mut shake = if option & (OPT_GLOBAL_PADDING | OPT_CHUNK_MASKING) != 0 {
            Some(Shake::new(&resp_nonce))
        } else {
            None
        };
        let mut cfb = resp_cfb;
        let mut counter: u16 = 0;
        let mut length_counter: u16 = 0;
        'write: while let Some(data) = out_rx.recv().await {
            if udp && data.len() > u16::MAX as usize {
                adapter::record_vmess_udp_reply_encode_failed();
                continue;
            }
            for data in records.pieces(&data) {
                let frame: Vec<u8> = match sec {
                    SEC_NONE if option & OPT_CHUNK_STREAM == 0 => {
                        if wr.write_all(data).await.is_err() {
                            break 'write;
                        }
                        continue;
                    }
                    SEC_NONE => {
                        let mut framed = (data.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(data);
                        framed
                    }
                    SEC_LEGACY => {
                        let state = cfb.as_mut().unwrap();
                        let mut inner = fnv1a(data).to_be_bytes().to_vec();
                        inner.extend_from_slice(data);
                        let mut framed = (inner.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&inner);
                        state.apply(&mut framed);
                        framed
                    }
                    SEC_AES | SEC_CHACHA => {
                        let kind = if sec == SEC_AES {
                            AeadKind::Aes
                        } else {
                            AeadKind::ChaCha
                        };
                        let ct = aead_encrypt(&kind, &resp_key, &resp_nonce, counter, data);
                        counter = counter.wrapping_add(1);
                        frame_chunk(
                            &kind,
                            length_key,
                            length_nonce,
                            option,
                            &mut shake,
                            &mut length_counter,
                            ct,
                        )
                    }
                    // validate_vmess_fields rejects other securities
                    // before any task is created.
                    _ => unreachable!("vmess security validated in parse_vmess_header"),
                };
                if wr.write_all(&frame).await.is_err() {
                    break 'write;
                }
            }
            // A client waiting for the tail may never issue a second request.
            if flush_idle && out_rx.is_empty() && wr.flush().await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
    // Reader: request chunks.
    runtime::spawn_scoped(async move {
        if sec == SEC_NONE && option & OPT_CHUNK_STREAM == 0 {
            let mut buf = [0u8; 16384];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if in_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
            return;
        }
        let mut shake = if option & (OPT_GLOBAL_PADDING | OPT_CHUNK_MASKING) != 0 {
            Some(Shake::new(&request_nonce))
        } else {
            None
        };
        let mut cfb = if sec == SEC_LEGACY {
            Some(AesCfb::new(&request_key, &request_nonce, false))
        } else {
            None
        };
        let mut counter: u16 = 0;
        let mut length_counter: u16 = 0;
        loop {
            let plain: Vec<u8> = match sec {
                SEC_NONE => {
                    let mut len_buf = [0u8; 2];
                    if rd.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    if len == 0 {
                        break;
                    }
                    let mut data = vec![0u8; len];
                    if rd.read_exact(&mut data).await.is_err() {
                        break;
                    }
                    data
                }
                SEC_LEGACY => {
                    let state = cfb.as_mut().unwrap();
                    let mut len_buf = [0u8; 2];
                    if rd.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    state.apply(&mut len_buf);
                    let len = u16::from_be_bytes(len_buf) as usize;
                    if len == 0 {
                        break;
                    }
                    let mut inner = vec![0u8; len];
                    if rd.read_exact(&mut inner).await.is_err() {
                        break;
                    }
                    state.apply(&mut inner);
                    if inner.len() < 4
                        || fnv1a(&inner[4..]) != u32::from_be_bytes(inner[..4].try_into().unwrap())
                    {
                        break;
                    }
                    inner[4..].to_vec()
                }
                SEC_AES | SEC_CHACHA => {
                    let kind = if sec == SEC_AES {
                        AeadKind::Aes
                    } else {
                        AeadKind::ChaCha
                    };
                    let Some(ct) = read_chunk(
                        &mut rd,
                        &kind,
                        &request_key,
                        &request_nonce,
                        option,
                        &mut shake,
                        &mut length_counter,
                    )
                    .await
                    else {
                        break;
                    };
                    match aead_decrypt(&kind, &request_key, &request_nonce, counter, &ct) {
                        Ok(pt) => {
                            counter = counter.wrapping_add(1);
                            pt
                        }
                        Err(_) => break,
                    }
                }
                _ => unreachable!("vmess security validated in parse_vmess_header"),
            };
            if in_tx.send(plain).await.is_err() {
                break;
            }
        }
    });
    Ok((out_tx, in_rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_boundaries_in_both_directions() {
        use crate::outbound::udp::{
            packetaddr_decode, packetaddr_encode, BoundChannel, PacketConnKind, PACKETADDR_MAGIC,
        };
        use common::UdpAddr;
        use tokio::time::{timeout, Duration};

        for security in [
            "aes-128-gcm",
            "chacha20-poly1305",
            "aes-128-cfb",
            "none",
            "zero",
        ] {
            for (host, overhead) in [("127.0.0.1", 0), ("127.0.0.1", 7), ("::1", 19)] {
                let dst = UdpAddr::new(host, 8000);
                let pa = overhead != 0;
                let target = Target {
                    host: if pa {
                        PACKETADDR_MAGIC.into()
                    } else {
                        dst.host.clone()
                    },
                    port: if pa { 0 } else { dst.port },
                    network: "udp".into(),
                    inbound: String::new(),
                    meta: Default::default(),
                };
                let params = VmessParams {
                    uuid: format!(
                        "{:032x}",
                        u128::from_be_bytes(random_bytes(16).try_into().unwrap())
                    ),
                    security: security.into(),
                    alter_id: 0,
                    global_padding: false,
                    authenticated_length: false,
                    tls_enabled: false,
                };
                let user = common::NamedUser {
                    uuid: params.uuid.clone(),
                    ..Default::default()
                };
                let (wire, peer) = tokio::io::duplex(131072);
                let (tx, rx) = vmess_open(Box::pin(wire), &params, &target, COMMAND_UDP)
                    .await
                    .unwrap();
                let VmessAccepted::Udp {
                    tx: replies,
                    rx: mut incoming,
                    ..
                } = vmess_accept(Box::pin(peer), &[user]).await.unwrap()
                else {
                    panic!("expected UDP")
                };
                let inner = PacketConnKind::BoundChannel(Box::new(BoundChannel {
                    tx,
                    rx: tokio::sync::Mutex::new(rx),
                    destination: dst.clone(),
                }));
                let client = if pa {
                    PacketConnKind::PacketAddr {
                        inner: Box::new(inner),
                    }
                } else {
                    inner
                };
                let limit = 15000 - overhead;
                for n in [
                    limit - 1,
                    limit,
                    limit + 1,
                    15001,
                    30001,
                    65535 - overhead,
                    65536 - overhead,
                    1,
                ] {
                    let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
                    let encoded = if pa {
                        packetaddr_encode(&dst, &data).unwrap()
                    } else {
                        data.clone()
                    };
                    let sent = client.send_to(&data, &dst).await;
                    replies.send(encoded).await.unwrap();
                    if n + overhead > 65535 {
                        assert!(sent.is_err());
                        continue;
                    }
                    sent.unwrap();
                    let pieces: Vec<_> = if matches!(security, "none" | "zero") {
                        vec![&data[..]]
                    } else if pa {
                        vec![&data[..n.min(limit)]]
                    } else {
                        data.chunks(15000).collect()
                    };
                    for expected in pieces {
                        let frame = timeout(Duration::from_secs(2), incoming.recv())
                            .await
                            .unwrap()
                            .unwrap();
                        let up = if pa {
                            packetaddr_decode(&frame).unwrap()
                        } else {
                            (dst.clone(), frame)
                        };
                        let down = timeout(Duration::from_secs(2), client.recv_from())
                            .await
                            .unwrap()
                            .unwrap();
                        for (peer, payload) in [up, down] {
                            assert_eq!(peer, dst);
                            assert_eq!(
                                payload.len(),
                                expected.len(),
                                "{security} {host} {overhead} {n}"
                            );
                            assert!(payload == expected);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn response_length_mode_selects_one_pair() {
        let parts: [[u8; 16]; 4] = std::array::from_fn(|_| random_bytes(16).try_into().unwrap());
        assert_eq!(VmessLengthMode::default(), VmessLengthMode::Beta6);
        let request = (&parts[0], &parts[1]);
        let response = (&parts[2], &parts[3]);
        assert_eq!(
            response_length_inputs(VmessLengthMode::default(), request, response),
            request
        );
        assert_eq!(
            response_length_inputs(VmessLengthMode::Legacy, request, response),
            response
        );
        assert_eq!(
            response_length_inputs(VmessLengthMode::Beta6, request, response),
            request
        );
    }

    #[tokio::test]
    async fn authenticated_length_rejects_first_and_later_bad_tags() {
        for kind in [AeadKind::Aes, AeadKind::ChaCha] {
            for mode in [VmessLengthMode::Legacy, VmessLengthMode::Beta6] {
                for bad_chunk in [0, 1] {
                    for padding in [0, OPT_GLOBAL_PADDING] {
                        let parts: [[u8; 16]; 4] =
                            std::array::from_fn(|_| random_bytes(16).try_into().unwrap());
                        let (body_key, body_nonce) = (&parts[2], &parts[3]);
                        let (key, nonce) = response_length_inputs(
                            mode,
                            (&parts[0], &parts[1]),
                            (body_key, body_nonce),
                        );
                        let option =
                            OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_AUTH_LENGTH | padding;
                        let (mut peer, wire) = tokio::io::duplex(4096);
                        let wire: BoxStream = Box::pin(wire);
                        let (mut rd, _) = tokio::io::split(wire);
                        let mut write_shake = Some(Shake::new(body_nonce));
                        let mut read_shake = Some(Shake::new(body_nonce));
                        let (mut sent, mut read) = (0, 0);
                        for i in 0..=bad_chunk {
                            let data = random_bytes(31);
                            let ct = aead_encrypt(&kind, body_key, body_nonce, i, &data);
                            let mut frame = frame_chunk(
                                &kind,
                                key,
                                nonce,
                                option,
                                &mut write_shake,
                                &mut sent,
                                ct,
                            );
                            assert_eq!(sent, i + 1);
                            if i == bad_chunk {
                                frame[17] ^= 1;
                            }
                            peer.write_all(&frame).await.unwrap();
                            if i == bad_chunk {
                                peer.shutdown().await.unwrap();
                            }
                            let result = read_chunk(
                                &mut rd,
                                &kind,
                                key,
                                nonce,
                                option,
                                &mut read_shake,
                                &mut read,
                            )
                            .await;
                            if i == bad_chunk {
                                assert!(result.is_none());
                                assert_eq!(read, i);
                            } else {
                                assert_eq!(read, i + 1);
                                let pt =
                                    aead_decrypt(&kind, body_key, body_nonce, i, &result.unwrap())
                                        .unwrap();
                                assert_eq!(pt, data);
                            }
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn buffered_chacha_pad_upload_reaches_peer_while_idle() {
        // Keep the writer open after the last partial frame, just like a
        // client waiting for a reply from an origin that needs the full body.
        let (client, server) = tokio::io::duplex(64 * 1024);
        let client = Box::pin(tokio::io::BufWriter::with_capacity(64 * 1024, client));
        let params = VmessParams {
            uuid: format!(
                "{:032x}",
                u128::from_be_bytes(random_bytes(16).try_into().unwrap())
            ),
            security: "chacha20-poly1305".into(),
            alter_id: 0,
            global_padding: true,
            authenticated_length: false,
            tls_enabled: true,
        };
        let target = Target {
            host: "127.0.0.1".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        let mut client = vmess_dial(client, &params, &target).await.unwrap();
        let user = common::NamedUser {
            uuid: params.uuid,
            ..Default::default()
        };
        let body = vec![b'U'; 4 * 1024 * 1024 + 13];
        let upload = async {
            client.write_all(b"U 4194317\n").await.unwrap();
            client.write_all(&body).await.unwrap();
        };
        let receive = async {
            let VmessAccepted::Tcp { mut stream, .. } =
                vmess_accept(Box::pin(server), &[user]).await.unwrap()
            else {
                panic!("expected TCP");
            };
            let mut header = [0; 10];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(&header, b"U 4194317\n");
            let mut data = vec![0; body.len()];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(data, body);
        };
        tokio::time::timeout(std::time::Duration::from_secs(6), async {
            tokio::join!(upload, receive);
        })
        .await
        .expect("ChaCha padded upload stalled in buffered writer");
    }

    // Model a TLS writer that has accepted the last frame but has not
    // pushed it to the peer. Neither side gets another message or EOF
    // to help it finish the exchange.
    async fn buffered_aes_exchange(buffer_client: bool) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (client, server): (BoxStream, BoxStream) = if buffer_client {
            (
                Box::pin(tokio::io::BufWriter::new(client)),
                Box::pin(server),
            )
        } else {
            (
                Box::pin(client),
                Box::pin(tokio::io::BufWriter::new(server)),
            )
        };
        let params = VmessParams {
            uuid: format!(
                "{:032x}",
                u128::from_be_bytes(random_bytes(16).try_into().unwrap())
            ),
            security: "aes-128-gcm".into(),
            alter_id: 0,
            global_padding: true,
            authenticated_length: true,
            tls_enabled: true,
        };
        let target = Target {
            host: "127.0.0.1".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        let mut client = vmess_dial(client, &params, &target).await.unwrap();
        let user = common::NamedUser {
            uuid: params.uuid,
            ..Default::default()
        };
        client.write_all(b"request").await.unwrap();
        let VmessAccepted::Tcp { mut stream, .. } = vmess_accept(server, &[user]).await.unwrap()
        else {
            panic!("expected TCP");
        };
        let mut request = [0; 7];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");
        stream.write_all(b"response").await.unwrap();
        let mut response = [0; 8];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"response");
    }

    #[tokio::test]
    async fn buffered_aes_request_reaches_peer_while_idle() {
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            buffered_aes_exchange(true),
        )
        .await
        .expect("request stalled in buffered writer");
    }

    #[tokio::test]
    async fn buffered_aes_response_reaches_peer_while_idle() {
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            buffered_aes_exchange(false),
        )
        .await
        .expect("response stalled in buffered writer");
    }

    #[test]
    fn aes_chunks_match_reference_and_reject_invalid_tags() {
        let key = random_bytes(16);
        let iv = random_bytes(16);
        let reference = aes_gcm::Aes128Gcm::new(key.as_slice().into());
        for (counter, size) in [(0u16, 0), (1, 2), (257, 15000), (u16::MAX, 16384)] {
            let data = random_bytes(size);
            let mut nonce = [0; 12];
            nonce[..2].copy_from_slice(&counter.to_be_bytes());
            nonce[2..].copy_from_slice(&iv[2..12]);
            let expected = reference.encrypt((&nonce).into(), data.as_slice()).unwrap();
            let mut wire = aead_encrypt(&AeadKind::Aes, &key, &iv, counter, &data);
            assert!(wire == expected);
            let open = |buf: &[u8]| aead_decrypt(&AeadKind::Aes, &key, &iv, counter, buf);
            assert!(open(&expected).unwrap() == data);
            assert!(open(&wire[..wire.len() - 1]).is_err());
            *wire.last_mut().unwrap() ^= 1;
            assert!(open(&wire).is_err());
        }
    }

    fn header(sec: u8, command: u8, option: u8) -> Vec<u8> {
        let mut h = vec![1u8];
        h.extend_from_slice(&[0u8; 16]); // request nonce
        h.extend_from_slice(&[0u8; 16]); // request key
        h.push(0); // response header
        h.push(option);
        h.push(sec); // padding_len 0 in high nibble
        h.push(0); // reserved
        h.push(command);
        h.extend_from_slice(&443u16.to_be_bytes());
        h.push(1); // ipv4
        h.extend_from_slice(&[127, 0, 0, 1]);
        let fnv = fnv1a(&h);
        h.extend_from_slice(&fnv.to_be_bytes());
        h
    }

    #[test]
    fn mux_header_layouts_validate_command_padding_and_checksum() {
        for padding in 0..=15 {
            let mut h = header(SEC_AES, COMMAND_MUX, OPT_CHUNK_STREAM);
            let local = parse_vmess_header(&h).unwrap();
            assert_eq!(local.command, COMMAND_MUX);
            assert_eq!(local.dst.port, 443);
            assert_eq!(local.encoded_len, h.len());
            h.truncate(38);
            h[35] |= padding << 4;
            h.resize(38 + padding as usize, 0);
            h.extend_from_slice(&fnv1a(&h).to_be_bytes());
            let parsed = parse_vmess_header(&h).unwrap();
            assert_eq!(parsed.command, COMMAND_MUX);
            assert!(parsed.dst.host.is_empty());
            assert_eq!(parsed.dst.port, 0);
            assert_eq!(parsed.encoded_len, h.len());
            let mut stream = h.clone();
            stream.extend_from_slice(b"body");
            assert_eq!(mux_header_prefix(&stream), h);
            *h.last_mut().unwrap() ^= 1;
            assert!(parse_vmess_header(&h).is_err());
            h.truncate(h.len() - 4);
            h[37] = COMMAND_UDP;
            h.extend_from_slice(&fnv1a(&h).to_be_bytes());
            assert!(parse_vmess_header(&h).is_err());
        }
    }

    #[test]
    fn valid_headers_parse() {
        for (sec, option) in [
            (SEC_NONE, 0),
            (SEC_NONE, OPT_CHUNK_STREAM),
            (SEC_LEGACY, OPT_CHUNK_STREAM),
            (SEC_AES, OPT_CHUNK_STREAM | OPT_CHUNK_MASKING),
            (
                SEC_CHACHA,
                OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING | OPT_AUTH_LENGTH,
            ),
        ] {
            for command in [COMMAND_TCP, COMMAND_UDP, COMMAND_MUX] {
                let parsed = parse_vmess_header(&header(sec, command, option)).unwrap();
                assert_eq!(parsed.sec, sec);
                assert_eq!(parsed.command, command);
            }
        }
    }

    #[test]
    fn invalid_security_rejected_not_chacha() {
        for sec in [0u8, 2, 6, 15] {
            let err = parse_vmess_header(&header(sec, COMMAND_TCP, OPT_CHUNK_STREAM))
                .err()
                .unwrap();
            assert!(err.to_string().contains("unsupported security"), "{err}");
        }
    }

    #[test]
    fn invalid_command_rejected_in_parse() {
        for command in [0u8, 4, 255] {
            let err = parse_vmess_header(&header(SEC_AES, command, OPT_CHUNK_STREAM))
                .err()
                .unwrap();
            assert!(err.to_string().contains("unknown command"), "{err}");
        }
    }

    #[test]
    fn invalid_option_rejected() {
        // Unknown bit.
        let err = parse_vmess_header(&header(SEC_AES, COMMAND_TCP, 0x02))
            .err()
            .unwrap();
        assert!(err.to_string().contains("unknown option"), "{err}");
        // Masking/padding/auth-length on none and legacy.
        for (sec, option) in [
            (SEC_NONE, OPT_CHUNK_MASKING),
            (SEC_NONE, OPT_GLOBAL_PADDING),
            (SEC_LEGACY, OPT_CHUNK_STREAM | OPT_AUTH_LENGTH),
            (SEC_LEGACY, 0),
        ] {
            let err = parse_vmess_header(&header(sec, COMMAND_TCP, option))
                .err()
                .unwrap();
            assert!(err.to_string().contains("unsupported option"), "{err}");
        }
    }
}
