//! VLESS Encryption client (`mlkem768x25519plus`), SBR extension
//! (official sing-box has no `encryption` field). Ported from
//! Felixardian/sing-box branch SBR `protocol/vless/encryption/`
//! (config.go/client.go/common.go/xor.go), itself wire-compatible
//! with Xray-core proxy/vless/encryption.
//!
//! Library choices: `ml-kem` (RustCrypto ML-KEM-768, FIPS 203),
//! `blake3` derive-key (same KDF as Go lukechampine.com/blake3),
//! `x25519-dalek`, aes-gcm/chacha20poly1305 selected by AES
//! hardware support exactly like the Go `hasAESGCMHardwareSupport`
//! (both peers must agree; that is inherent to the protocol).
//!
//! Implemented: native/xorpub/random modes, 1rtt and 0rtt (session
//! ticket cache shared per outbound), padding parameters, record
//! layer with nonce-exhaustion rekey. The bridge is a duplex task
//! pair instead of Go's CommonConn; vision direct-splice into this
//! layer is not done (vision padding runs inside, still wire-valid).

use std::sync::Mutex;
use std::time::{Duration, Instant};

use aes::cipher::{BlockEncrypt, KeyInit};
use common::{msg, BoxStream, CoreError};
use ml_kem::{Decapsulate, EncapsulationKey768, KeyExport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MLKEM768_CT: usize = 1088;
const MLKEM768_EK: usize = 1184;
const MAX_RECORD_DATA: usize = 8192;
const MAX_RECORD_LEN: usize = 16640;

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| *b != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        for (i, b) in chunk.iter().enumerate() {
            vals[i] = table[*b as usize];
            if vals[i] == 255 {
                return None;
            }
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | vals[3] as u32;
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

fn rand_between(from: i64, to: i64) -> i64 {
    if from == to {
        return from;
    }
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let span = (to - from) as u64;
    let r = u64::from_le_bytes(rand_bytes::<8>()) % span;
    from + r as i64
}

fn has_aes_hw() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// aeadCipher from common.go: blake3 derive-key(ctx, key), nonce
/// incremented big-endian before each use.
struct AeadCipher {
    key: [u8; 32],
    use_aes: bool,
    nonce: [u8; 12],
}

impl AeadCipher {
    fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        // Go passes arbitrary bytes as the derive-key context string;
        // blake3 hashes the context bytes as-is, so the unchecked
        // conversion yields the identical key.
        let ctx_str = unsafe { std::str::from_utf8_unchecked(ctx) };
        Self {
            key: blake3::derive_key(ctx_str, key),
            use_aes,
            nonce: [0u8; 12],
        }
    }
    fn next_nonce(&mut self) -> [u8; 12] {
        for i in 0..12 {
            self.nonce[11 - i] = self.nonce[11 - i].wrapping_add(1);
            if self.nonce[11 - i] != 0 {
                break;
            }
        }
        self.nonce
    }
    fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        self.seal_nonce(None, plaintext, aad)
    }
    fn seal_nonce(&mut self, nonce: Option<[u8; 12]>, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let nonce = nonce.unwrap_or_else(|| self.next_nonce());
        if self.use_aes {
            use aes_gcm::aead::{Aead, Payload};
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&self.key).expect("key");
            cipher
                .encrypt(
                    aes_gcm::Nonce::from_slice(&nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .expect("seal")
        } else {
            use chacha20poly1305::aead::{Aead, Payload};
            let cipher =
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key).expect("key");
            cipher
                .encrypt(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .expect("seal")
        }
    }
    fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.open_nonce(None, ciphertext, aad)
    }
    fn open_nonce(
        &mut self,
        nonce: Option<[u8; 12]>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let nonce = nonce.unwrap_or_else(|| self.next_nonce());
        let result = if self.use_aes {
            use aes_gcm::aead::{Aead, Payload};
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&self.key).expect("key");
            cipher.decrypt(
                aes_gcm::Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
        } else {
            use chacha20poly1305::aead::{Aead, Payload};
            let cipher =
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key).expect("key");
            cipher.decrypt(
                chacha20poly1305::Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
        };
        result.map_err(|_| msg("vless encryption: decrypt failed"))
    }
}

/// AES-256-CTR stream from xor.go newCTR.
struct Ctr {
    cipher: aes::Aes256,
    counter: [u8; 16],
    keystream: [u8; 16],
    pos: usize,
}

impl Ctr {
    fn new(key: &[u8], iv: &[u8]) -> Self {
        let derived = blake3::derive_key("VLESS", key);
        let mut counter = [0u8; 16];
        counter.copy_from_slice(&iv[..16]);
        Self {
            cipher: aes::Aes256::new_from_slice(&derived).expect("key"),
            counter,
            keystream: [0u8; 16],
            pos: 16,
        }
    }
    fn xor(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.pos == 16 {
                let mut block = aes::Block::clone_from_slice(&self.counter);
                self.cipher.encrypt_block(&mut block);
                self.keystream.copy_from_slice(&block);
                // Go cipher.NewCTR increments big-endian.
                for i in (0..16).rev() {
                    self.counter[i] = self.counter[i].wrapping_add(1);
                    if self.counter[i] != 0 {
                        break;
                    }
                }
                self.pos = 0;
            }
            *byte ^= self.keystream[self.pos];
            self.pos += 1;
        }
    }
}

enum NfsKey {
    X25519([u8; 32]),
    MlKem(Vec<u8>),
}

struct Session {
    expire: Instant,
    pfs_key: Vec<u8>,
    ticket: Vec<u8>,
}

pub struct VlessEncryption {
    keys: Vec<NfsKey>,
    keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds: u32,
    padding_lens: Vec<[i64; 3]>,
    padding_gaps: Vec<[i64; 3]>,
    session: Mutex<Option<Session>>,
}

impl VlessEncryption {
    /// config.go NewClient. Returns Ok(None) for ""/"none".
    pub fn parse(encryption: &str) -> Result<Option<Self>, CoreError> {
        if encryption.is_empty() || encryption == "none" {
            return Ok(None);
        }
        let invalid = |m: &str| msg(format!("invalid VLESS encryption: {m}"));
        let parts: Vec<&str> = encryption.split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            return Err(invalid("method"));
        }
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            _ => return Err(invalid("unknown mode")),
        };
        let seconds = match parts[2] {
            "1rtt" => 0,
            "0rtt" => 1,
            _ => return Err(invalid("unknown RTT mode")),
        };
        let mut paddings: Vec<&str> = Vec::new();
        let mut keys_bytes: Vec<Vec<u8>> = Vec::new();
        for field in &parts[3..] {
            if field.len() < 20 {
                if !keys_bytes.is_empty() {
                    return Err(invalid("padding parameter after keys"));
                }
                paddings.push(field);
                continue;
            }
            let key = b64url_decode(field).ok_or_else(|| invalid("decode key"))?;
            if key.len() != 32 && key.len() != MLKEM768_EK {
                return Err(invalid(&format!("invalid key length: {}", key.len())));
            }
            keys_bytes.push(key);
        }
        if keys_bytes.is_empty() {
            return Err(invalid("missing key"));
        }
        let mut keys = Vec::new();
        let mut hash32s = Vec::new();
        let mut relays_length = 0usize;
        for key in &keys_bytes {
            if key.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(key);
                keys.push(NfsKey::X25519(arr));
                relays_length += 64;
            } else {
                // Validate encapsulation key parses (Go
                // mlkem.NewEncapsulationKey768 errors likewise).
                let key_array =
                    ml_kem::array::Array::try_from(key.as_slice()).expect("key length checked");
                EncapsulationKey768::new(&key_array)
                    .map_err(|_| invalid("invalid ML-KEM-768 encapsulation key"))?;
                keys.push(NfsKey::MlKem(key.clone()));
                relays_length += MLKEM768_CT + 32;
            }
            hash32s.push(*blake3::hash(key).as_bytes());
        }
        relays_length -= 32;
        let (padding_lens, padding_gaps) = parse_padding(&paddings.join("."))?;
        Ok(Some(Self {
            keys,
            keys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds,
            padding_lens,
            padding_gaps,
            session: Mutex::new(None),
        }))
    }

    /// client.go Handshake.
    pub async fn handshake(
        self: &std::sync::Arc<Self>,
        mut stream: BoxStream,
    ) -> Result<BoxStream, CoreError> {
        let use_aes = has_aes_hw();
        let iv_and_relays = 16 + self.relays_length;
        let pfs_exchange_len = 18 + MLKEM768_EK + 32 + 16;
        let (padding_length, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);
        let mut client_hello = vec![0u8; iv_and_relays + pfs_exchange_len + padding_length];
        let iv: [u8; 16] = rand_bytes();
        client_hello[..16].copy_from_slice(&iv);
        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Ctr> = None;
        let mut offset = 16usize;
        for (j, key) in self.keys.iter().enumerate() {
            let index;
            match key {
                NfsKey::X25519(public) => {
                    let secret = x25519_dalek::StaticSecret::from(rand_bytes::<32>());
                    let my_public = x25519_dalek::PublicKey::from(&secret);
                    client_hello[offset..offset + 32].copy_from_slice(my_public.as_bytes());
                    nfs_key = secret
                        .diffie_hellman(&x25519_dalek::PublicKey::from(*public))
                        .as_bytes()
                        .to_vec();
                    index = 32;
                }
                NfsKey::MlKem(ek_bytes) => {
                    let ek = EncapsulationKey768::new(
                        &ml_kem::array::Array::try_from(ek_bytes.as_slice())
                            .expect("key length checked"),
                    )
                    .map_err(|_| msg("vless encryption: invalid encapsulation key"))?;
                    let m = ml_kem::B32::from(rand_bytes::<32>());
                    let (ct, ss) = ek.encapsulate_deterministic(&m);
                    client_hello[offset..offset + MLKEM768_CT].copy_from_slice(&ct);
                    nfs_key = ss.to_vec();
                    index = MLKEM768_CT;
                }
            }
            if self.xor_mode > 0 {
                Ctr::new(&self.keys_bytes[j], &iv).xor(&mut client_hello[offset..offset + index]);
            }
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.xor(&mut client_hello[offset..offset + 32]);
            }
            if j == self.keys.len() - 1 {
                break;
            }
            let mut ctr = Ctr::new(&nfs_key, &iv);
            let mut hash = self.hash32s[j + 1];
            ctr.xor(&mut hash);
            client_hello[offset + index..offset + index + 32].copy_from_slice(&hash);
            last_ctr = Some(ctr);
            offset += index + 32;
        }
        let mut nfs_aead = AeadCipher::new(&iv, &nfs_key, use_aes);

        // 0-RTT with a valid session: preWrite only.
        if self.seconds > 0 {
            let session = self.session.lock().unwrap();
            if let Some(session) = session.as_ref().filter(|s| Instant::now() < s.expire) {
                let mut united_key = session.pfs_key.clone();
                united_key.extend_from_slice(&nfs_key);
                let sealed_len = nfs_aead.seal(&encode_length(32), &[]);
                client_hello[iv_and_relays..iv_and_relays + sealed_len.len()]
                    .copy_from_slice(&sealed_len);
                let sealed_ticket = nfs_aead.seal(&session.ticket, &[]);
                client_hello[iv_and_relays + 18..iv_and_relays + 18 + sealed_ticket.len()]
                    .copy_from_slice(&sealed_ticket);
                let pre_write = client_hello[..iv_and_relays + 18 + 32].to_vec();
                let aead = AeadCipher::new(
                    &client_hello[iv_and_relays + 18..iv_and_relays + 18 + 32],
                    &united_key,
                    use_aes,
                );
                let out_ctr = (self.xor_mode == 2).then(|| Ctr::new(&united_key, &iv));
                return Ok(bridge(
                    stream,
                    BridgeState {
                        united_key,
                        use_aes,
                        aead,
                        peer_aead: None,
                        peer_padding: None,
                        pre_write: Some(pre_write),
                        out_ctr,
                        peer_ctr: None,
                        xor_random: self.xor_mode == 2,
                        client: Some(self.clone()),
                    },
                ));
            }
        }

        // 1-RTT PFS exchange.
        let sealed = nfs_aead.seal(&encode_length(pfs_exchange_len - 18), &[]);
        client_hello[iv_and_relays..iv_and_relays + sealed.len()].copy_from_slice(&sealed);
        let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(rand_bytes::<64>()));
        let ek = dk.encapsulation_key().clone();
        let x_secret = x25519_dalek::StaticSecret::from(rand_bytes::<32>());
        let x_public = x25519_dalek::PublicKey::from(&x_secret);
        let mut pfs_public = ek.to_bytes().to_vec();
        pfs_public.extend_from_slice(x_public.as_bytes());
        let sealed = nfs_aead.seal(&pfs_public, &[]);
        client_hello[iv_and_relays + 18..iv_and_relays + 18 + sealed.len()]
            .copy_from_slice(&sealed);
        let padding_start = iv_and_relays + pfs_exchange_len;
        let sealed = nfs_aead.seal(&encode_length(padding_length - 18), &[]);
        client_hello[padding_start..padding_start + sealed.len()].copy_from_slice(&sealed);
        let padding_plain =
            client_hello[padding_start + 18..padding_start + padding_length - 16].to_vec();
        let sealed = nfs_aead.seal(&padding_plain, &[]);
        client_hello[padding_start + 18..padding_start + 18 + sealed.len()]
            .copy_from_slice(&sealed);

        padding_lens[0] += (iv_and_relays + pfs_exchange_len) as i64;
        let mut sent = 0usize;
        for (index, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                let end = sent + *l as usize;
                stream
                    .write_all(&client_hello[sent..end])
                    .await
                    .map_err(|e| msg(format!("vless encryption write: {e}")))?;
                sent = end;
            }
            if let Some(gap) = padding_gaps.get(index) {
                if *gap > 0 {
                    tokio::time::sleep(Duration::from_millis(*gap as u64)).await;
                }
            }
        }
        if sent < client_hello.len() {
            stream
                .write_all(&client_hello[sent..])
                .await
                .map_err(|e| msg(format!("vless encryption write: {e}")))?;
        }

        let mut encrypted_pfs = vec![0u8; MLKEM768_CT + 32 + 16];
        stream
            .read_exact(&mut encrypted_pfs)
            .await
            .map_err(|e| msg(format!("vless encryption read server hello: {e}")))?;
        let server_pfs = nfs_aead
            .open_nonce(Some([0xff; 12]), &encrypted_pfs, &[])
            .map_err(|_| msg("vless encryption: decrypt server hello"))?;
        let ct = ml_kem::ml_kem_768::Ciphertext::try_from(&server_pfs[..MLKEM768_CT])
            .expect("ciphertext length");
        let mlkem_key = dk.decapsulate(&ct);
        let mut peer_public = [0u8; 32];
        peer_public.copy_from_slice(&server_pfs[MLKEM768_CT..MLKEM768_CT + 32]);
        let x_key = x_secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer_public));
        let mut pfs_key = mlkem_key.to_vec();
        pfs_key.extend_from_slice(x_key.as_bytes());
        let mut united_key = pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);
        let aead = AeadCipher::new(&pfs_public, &united_key, use_aes);
        let mut peer_aead = AeadCipher::new(&server_pfs[..MLKEM768_CT + 32], &united_key, use_aes);
        let mut encrypted_ticket = vec![0u8; 32];
        stream
            .read_exact(&mut encrypted_ticket)
            .await
            .map_err(|e| msg(format!("vless encryption read ticket: {e}")))?;
        let ticket_plain = peer_aead.open(&encrypted_ticket, &[])?;
        let seconds = decode_length(&ticket_plain) as u64;
        if self.seconds > 0 && seconds > 0 {
            *self.session.lock().unwrap() = Some(Session {
                expire: Instant::now() + Duration::from_secs(seconds),
                pfs_key: pfs_key.clone(),
                ticket: ticket_plain[..16].to_vec(),
            });
        }
        let mut encrypted_length = vec![0u8; 18];
        stream
            .read_exact(&mut encrypted_length)
            .await
            .map_err(|e| msg(format!("vless encryption read padding length: {e}")))?;
        let length_plain = peer_aead.open(&encrypted_length, &[])?;
        let peer_padding_len = decode_length(&length_plain);
        let (out_ctr, peer_ctr) = if self.xor_mode == 2 {
            (
                Some(Ctr::new(&united_key, &iv)),
                Some(Ctr::new(&united_key, &ticket_plain[..16])),
            )
        } else {
            (None, None)
        };
        Ok(bridge(
            stream,
            BridgeState {
                united_key,
                use_aes,
                aead,
                peer_aead: Some(peer_aead),
                peer_padding: Some(peer_padding_len),
                pre_write: None,
                out_ctr,
                peer_ctr,
                xor_random: self.xor_mode == 2,
                client: None,
            },
        ))
    }

    fn expire_session(&self, united_key: &[u8]) {
        let mut session = self.session.lock().unwrap();
        if let Some(s) = session.as_mut() {
            if united_key.starts_with(&s.pfs_key) {
                s.expire = Instant::now();
            }
        }
    }
}

fn encode_length(l: usize) -> [u8; 2] {
    [(l >> 8) as u8, l as u8]
}
fn decode_length(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | b[1] as usize
}

#[allow(clippy::type_complexity)]
fn parse_padding(padding: &str) -> Result<(Vec<[i64; 3]>, Vec<[i64; 3]>), CoreError> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len = 0i64;
    for (i, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() < 3 || x[0].is_empty() || x[1].is_empty() || x[2].is_empty() {
            return Err(msg("invalid padding length/gap parameter"));
        }
        let mut y = [0i64; 3];
        for j in 0..3 {
            y[j] = x[j]
                .parse()
                .map_err(|_| msg("invalid padding length/gap parameter"))?;
        }
        if i == 0 && (y[0] < 100 || y[1] < 35 || y[2] < 35) {
            return Err(msg("first padding length must not be smaller than 35"));
        }
        if i % 2 == 0 {
            lens.push(y);
            max_len += y[1].max(y[2]);
        } else {
            gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err(msg("total padding length must not be larger than 65553"));
    }
    Ok((lens, gaps))
}

fn create_padding(
    padding_lens: &[[i64; 3]],
    padding_gaps: &[[i64; 3]],
) -> (usize, Vec<i64>, Vec<i64>) {
    let default_lens = [[100, 111, 1111], [50, 0, 3333]];
    let default_gaps = [[75, 0, 111]];
    let (lens_cfg, gaps_cfg): (&[[i64; 3]], &[[i64; 3]]) = if padding_lens.is_empty() {
        (&default_lens, &default_gaps)
    } else {
        (padding_lens, padding_gaps)
    };
    let mut length = 0usize;
    let mut lens = Vec::new();
    for y in lens_cfg {
        let l = if y[0] >= rand_between(0, 100) {
            rand_between(y[1], y[2])
        } else {
            0
        };
        lens.push(l);
        length += l as usize;
    }
    let mut gaps = Vec::new();
    for y in gaps_cfg {
        let g = if y[0] >= rand_between(0, 100) {
            rand_between(y[1], y[2])
        } else {
            0
        };
        gaps.push(g);
    }
    (length, lens, gaps)
}

struct BridgeState {
    united_key: Vec<u8>,
    use_aes: bool,
    aead: AeadCipher,
    peer_aead: Option<AeadCipher>,
    peer_padding: Option<usize>,
    pre_write: Option<Vec<u8>>,
    out_ctr: Option<Ctr>,
    peer_ctr: Option<Ctr>,
    xor_random: bool,
    client: Option<std::sync::Arc<VlessEncryption>>,
}

/// Record-layer bridge (common.go CommonConn Read/Write).
fn bridge(stream: BoxStream, state: BridgeState) -> BoxStream {
    let (app, inner) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(inner);
    let (mut raw_rd, mut raw_wr) = tokio::io::split(stream);
    let BridgeState {
        united_key,
        use_aes,
        mut aead,
        mut peer_aead,
        peer_padding,
        pre_write,
        mut out_ctr,
        mut peer_ctr,
        xor_random,
        client,
    } = state;
    let write_united = united_key.clone();
    tokio::spawn(async move {
        let mut pre_write = pre_write;
        let mut buf = vec![0u8; MAX_RECORD_DATA];
        loop {
            let n = match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut out = Vec::new();
            if let Some(pre) = pre_write.take() {
                out.extend_from_slice(&pre);
            }
            let mut header = [23u8, 3, 3, ((n + 16) >> 8) as u8, (n + 16) as u8];
            let nonce_exhausted = aead.nonce == [0xff; 12];
            let sealed = aead.seal(&buf[..n], &header);
            if nonce_exhausted {
                let mut ctx = header.to_vec();
                ctx.extend_from_slice(&sealed);
                aead = AeadCipher::new(&ctx, &write_united, use_aes);
            }
            if let Some(ctr) = out_ctr.as_mut() {
                ctr.xor(&mut header);
            }
            out.extend_from_slice(&header);
            out.extend_from_slice(&sealed);
            if raw_wr.write_all(&out).await.is_err() {
                break;
            }
        }
        let _ = raw_wr.shutdown().await;
    });
    tokio::spawn(async move {
        // 0-RTT: first read serverRandom.
        if peer_aead.is_none() {
            let mut server_random = [0u8; 16];
            if raw_rd.read_exact(&mut server_random).await.is_err() {
                return;
            }
            peer_aead = Some(AeadCipher::new(&server_random, &united_key, use_aes));
            if xor_random {
                peer_ctr = Some(Ctr::new(&united_key, &server_random));
            }
        }
        let mut peer_aead = peer_aead.unwrap();
        if let Some(padding_len) = peer_padding {
            let mut padding = vec![0u8; padding_len];
            if raw_rd.read_exact(&mut padding).await.is_err() {
                return;
            }
            if peer_aead.open(&padding, &[]).is_err() {
                return;
            }
        }
        loop {
            let mut header = [0u8; 5];
            if raw_rd.read_exact(&mut header).await.is_err() {
                break;
            }
            if let Some(ctr) = peer_ctr.as_mut() {
                ctr.xor(&mut header);
            }
            let length = ((header[3] as usize) << 8) | header[4] as usize;
            if header[0] != 23
                || header[1] != 3
                || header[2] != 3
                || !(17..=MAX_RECORD_LEN).contains(&length)
            {
                if let Some(client) = &client {
                    client.expire_session(&united_key);
                }
                break;
            }
            let mut data = vec![0u8; length];
            if raw_rd.read_exact(&mut data).await.is_err() {
                break;
            }
            let new_peer = (peer_aead.nonce == [0xff; 12]).then(|| {
                let mut ctx = header.to_vec();
                ctx.extend_from_slice(&data);
                AeadCipher::new(&ctx, &united_key, use_aes)
            });
            let plain = match peer_aead.open(&data, &header) {
                Ok(p) => p,
                Err(_) => break,
            };
            if let Some(new_peer) = new_peer {
                peer_aead = new_peer;
            }
            if app_wr.write_all(&plain).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}
