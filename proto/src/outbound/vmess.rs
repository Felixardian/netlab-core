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
//! contents); chunk write size 15000 as official WriteChunkSize, so a
//! single UDP packet over 15000 bytes errors instead of splitting.

use crate::outbound::protocol::vmess_addr_pub;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes_gcm::aead::Aead;
use common::{msg, BoxStream, CoreError, Target};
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

fn aead_encrypt(kind: &AeadKind, key16: &[u8], nonce16: &[u8], counter: u16, pt: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce16[..12]);
    nonce[..2].copy_from_slice(&counter.to_be_bytes());
    match kind {
        AeadKind::Aes => aes_gcm::Aes128Gcm::new(key16[..16].into())
            .encrypt((&nonce).into(), pt)
            .unwrap(),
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
    let r = match kind {
        AeadKind::Aes => aes_gcm::Aes128Gcm::new(key16[..16].into()).decrypt((&nonce).into(), ct),
        AeadKind::ChaCha => chacha20poly1305::ChaCha20Poly1305::new((&chacha_key(key16)).into())
            .decrypt((&nonce).into(), ct),
    };
    r.map_err(|_| msg("vmess: AEAD decrypt failed"))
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
pub async fn vmess_dial(
    stream: BoxStream,
    params: &VmessParams,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let (tx, mut rx) = vmess_open(stream, params, target, COMMAND_TCP).await?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    tokio::spawn(async move {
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
    tokio::spawn(async move {
        while let Some(plain) = rx.recv().await {
            if app_wr.write_all(&plain).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}

/// Open a vmess session: each message sent is one data-plane chunk
/// (one UDP packet for CommandUDP), each message received is one
/// decrypted chunk. Header is written immediately (official early
/// conn writes on first use; wire format identical).
pub async fn vmess_open(
    mut stream: BoxStream,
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
    header.extend_from_slice(&target.port.to_be_bytes());
    header.extend_from_slice(&vmess_addr_pub(&target.host));
    header.resize(header.len() + padding_len, 0);
    header.extend_from_slice(&fnv1a(&header).to_be_bytes());

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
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

    // Writer task: one message = one chunk.
    tokio::spawn(async move {
        let mut shake = if option & (OPT_GLOBAL_PADDING | OPT_CHUNK_MASKING) != 0 {
            Some(Shake::new(&request_nonce))
        } else {
            None
        };
        let mut cfb = AesCfb::new(&request_key, &request_nonce, true);
        let mut counter: u16 = 0;
        let mut length_counter: u16 = 0;
        while let Some(data) = out_rx.recv().await {
            let frame: Vec<u8> = match sec {
                SEC_NONE => {
                    if option & OPT_CHUNK_STREAM != 0 {
                        // chunk_stream.go ChunkStreamWriter.
                        let mut framed = (data.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&data);
                        framed
                    } else {
                        data
                    }
                }
                SEC_LEGACY => {
                    let mut inner = fnv1a(&data).to_be_bytes().to_vec();
                    inner.extend_from_slice(&data);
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
                    let ct = aead_encrypt(&kind, &request_key, &request_nonce, counter, &data);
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
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    // Reader task: response header first (client.go readResponse),
    // then one message per decrypted chunk.
    tokio::spawn(async move {
        let (resp_key, resp_nonce): ([u8; 16], [u8; 16]) = if alter {
            (md5(&request_key), md5(&request_nonce))
        } else {
            let k = sha2::Sha256::digest(request_key);
            let n = sha2::Sha256::digest(request_nonce);
            (k[..16].try_into().unwrap(), n[..16].try_into().unwrap())
        };
        let mut cfb: Option<AesCfb> = None;
        if alter {
            let mut state = AesCfb::new(&resp_key, &resp_nonce, false);
            let mut head = [0u8; 4];
            if rd.read_exact(&mut head).await.is_err() {
                return;
            }
            state.apply(&mut head);
            if head[0] != response_header {
                return;
            }
            let cmd_len = head[3] as usize;
            if cmd_len > 0 {
                let mut skip = vec![0u8; cmd_len];
                if rd.read_exact(&mut skip).await.is_err() {
                    return;
                }
            }
            cfb = Some(state);
        } else {
            // AEAD response header.
            let len_key = kdf(&resp_key, "AEAD Resp Header Len Key", &[]);
            let len_nonce = kdf(&resp_nonce, "AEAD Resp Header Len IV", &[]);
            let mut len_ct = [0u8; 18];
            if rd.read_exact(&mut len_ct).await.is_err() {
                return;
            }
            let Ok(len_pt) = aes_gcm::Aes128Gcm::new((&len_key[..16]).into())
                .decrypt((&len_nonce[..12]).into(), &len_ct[..])
            else {
                return;
            };
            let header_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            let head_key = kdf(&resp_key, "AEAD Resp Header Key", &[]);
            let head_nonce = kdf(&resp_nonce, "AEAD Resp Header IV", &[]);
            let mut head_ct = vec![0u8; header_len + 16];
            if rd.read_exact(&mut head_ct).await.is_err() {
                return;
            }
            if aes_gcm::Aes128Gcm::new((&head_key[..16]).into())
                .decrypt((&head_nonce[..12]).into(), &head_ct[..])
                .is_err()
            {
                return;
            }
            if sec == SEC_LEGACY {
                cfb = Some(AesCfb::new(&resp_key, &resp_nonce, false));
            }
        }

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
                _ => {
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
                    match aead_decrypt(&kind, &resp_key, &resp_nonce, counter, &ct) {
                        Ok(pt) => {
                            counter = counter.wrapping_add(1);
                            pt
                        }
                        Err(_) => break,
                    }
                }
            };
            if in_tx.send(plain).await.is_err() {
                break;
            }
        }
    });
    Ok((out_tx, in_rx))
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
        // KDF(requestKey, "auth_len") key, requestNonce counter.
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
