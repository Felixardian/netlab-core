//! VLESS Encryption client + server (`mlkem768x25519plus`), SBR
//! extension (official sing-box has no `encryption`/`decryption`
//! field). Client ported from Felixardian/sing-box branch SBR
//! `protocol/vless/encryption/` (config.go/client.go/common.go/
//! xor.go); server reimplemented against Xray-core
//! proxy/vless/encryption semantics (see the server section).
//! Both wire-compatible with Xray-core.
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
    runtime::spawn_scoped(async move {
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
    runtime::spawn_scoped(async move {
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

// ---- server (`decryption`) ----
//
// Semantics checked against Xray-core `proxy/vless/encryption`
// (server.go/config parsing in infra/conf/vless.go) and the
// Project X VLESS docs, reimplemented here (not copied):
// - third block is ticket seconds: `600s`, `600`, or a range
//   `300-600s` (only the trailing `s` is stripped, so
//   `300s-600s` is invalid); `0s` disables 0-RTT. A single value
//   issues tickets valid for a random 50-100% of it, a range for
//   a random value inside it; the issued seconds overwrite the
//   first two ticket bytes. The server keeps the session for
//   max(from, to) plus a cleanup grace (Xray's per-minute bucket
//   sweep), i.e. longer than the seconds told to the client.
// - replay: a 0-RTT presentation whose NFS key was already used
//   with that ticket is rejected (`replay detected`); the used
//   NFS keys are remembered per ticket for its whole lifetime.
// - relays run in config key order; each relay after the first
//   has its first 32 bytes masked by a CTR stream keyed with the
//   previous relay's NFS key (the stream first unmasks the
//   blake3 hash32 of the next public key, which is verified),
//   and xorpub/random additionally mask each relay with a CTR
//   keyed by that relay's public key bytes.
// - failure: handshake errors just close the connection, except
//   an unknown/expired ticket, which is answered with 1279-2279
//   random noise bytes (not a valid record header) so the client
//   drops the ticket and re-handshakes. There is no fallback
//   (Xray forbids fallbacks together with decryption).
// - padding timing: the server hello is written in padding
//   fragments with the configured gaps between them, and only
//   then is the client's padding read, so a slowly-padded
//   client hello does not stall the exchange.

enum NfsSKey {
    X25519([u8; 32]),
    MlKemSeed([u8; 64]),
}

struct ServerSession {
    expire: Instant,
    pfs_key: Vec<u8>,
    nfs_keys: std::collections::HashSet<[u8; 32]>,
}

/// VLESS Encryption server instance. One instance per inbound:
/// the ticket/session table must survive across connections for
/// 0-RTT resumption and replay detection.
pub struct VlessDecryption {
    keys: Vec<NfsSKey>,
    public_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds_from: i64,
    seconds_to: i64,
    padding_lens: Vec<[i64; 3]>,
    padding_gaps: Vec<[i64; 3]>,
    sessions: Mutex<std::collections::HashMap<[u8; 16], ServerSession>>,
}

impl VlessDecryption {
    /// Server counterpart of the client's `parse`. Returns
    /// Ok(None) for ""/"none".
    pub fn parse(decryption: &str) -> Result<Option<Self>, CoreError> {
        if decryption.is_empty() || decryption == "none" {
            return Ok(None);
        }
        let invalid = |m: &str| msg(format!("invalid VLESS decryption: {m}"));
        let parts: Vec<&str> = decryption.split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            return Err(invalid("method"));
        }
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            _ => return Err(invalid("unknown mode")),
        };
        // Ticket seconds: `600s` / `600` / `300-600s` / `0s`.
        let seconds_part = parts[2].strip_suffix('s').unwrap_or(parts[2]);
        let (from_s, to_s) = match seconds_part.split_once('-') {
            Some((a, b)) => (a, Some(b)),
            None => (seconds_part, None),
        };
        let parse_seconds = |s: &str| -> Result<i64, CoreError> {
            let v: i64 = s.parse().map_err(|_| invalid("invalid ticket seconds"))?;
            // The issued seconds travel in a u16 ticket prefix;
            // Xray silently truncates, we reject instead.
            if !(0..=65535).contains(&v) {
                return Err(invalid("ticket seconds out of range"));
            }
            Ok(v)
        };
        let seconds_from = parse_seconds(from_s)?;
        let seconds_to = match to_s {
            Some(s) => parse_seconds(s)?,
            None => 0,
        };
        if seconds_to != 0 && seconds_to < seconds_from {
            return Err(invalid("ticket seconds range is reversed"));
        }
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
            if key.len() != 32 && key.len() != 64 {
                return Err(invalid(&format!("invalid key length: {}", key.len())));
            }
            keys_bytes.push(key);
        }
        if keys_bytes.is_empty() {
            return Err(invalid("missing key"));
        }
        let mut keys = Vec::new();
        let mut public_bytes = Vec::new();
        let mut hash32s = Vec::new();
        let mut relays_length = 0usize;
        for key in &keys_bytes {
            if key.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(key);
                let secret = x25519_dalek::StaticSecret::from(arr);
                public_bytes.push(x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec());
                keys.push(NfsSKey::X25519(arr));
                relays_length += 64;
            } else {
                let mut seed = [0u8; 64];
                seed.copy_from_slice(key);
                let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(seed));
                public_bytes.push(dk.encapsulation_key().to_bytes().to_vec());
                keys.push(NfsSKey::MlKemSeed(seed));
                relays_length += MLKEM768_CT + 32;
            }
            hash32s.push(*blake3::hash(public_bytes.last().unwrap()).as_bytes());
        }
        relays_length -= 32;
        let (padding_lens, padding_gaps) = parse_padding(&paddings.join("."))?;
        Ok(Some(Self {
            keys,
            public_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds_from,
            seconds_to,
            padding_lens,
            padding_gaps,
            sessions: Mutex::new(std::collections::HashMap::new()),
        }))
    }

    fn prune_sessions(&self, sessions: &mut std::collections::HashMap<[u8; 16], ServerSession>) {
        let now = Instant::now();
        sessions.retain(|_, s| now < s.expire);
    }

    /// Server handshake: consumes the client hello (and, for
    /// 1-RTT, the client padding after sending the server hello)
    /// and returns the record-layer stream carrying plain VLESS.
    pub async fn handshake(&self, mut stream: BoxStream) -> Result<BoxStream, CoreError> {
        let mut iv_and_relays = vec![0u8; 16 + self.relays_length];
        stream
            .read_exact(&mut iv_and_relays)
            .await
            .map_err(|e| msg(format!("vless decryption read client hello: {e}")))?;
        let iv: [u8; 16] = iv_and_relays[..16].try_into().unwrap();
        let mut relays = iv_and_relays[16..].to_vec();
        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Ctr> = None;
        let mut offset = 0usize;
        for (j, key) in self.keys.iter().enumerate() {
            if let Some(ctr) = last_ctr.as_mut() {
                // Recover this relay's first 32 bytes; the CTR
                // stream continues from unmasking the hash32.
                ctr.xor(&mut relays[offset..offset + 32]);
            }
            let index = match key {
                NfsSKey::X25519(_) => 32,
                NfsSKey::MlKemSeed(_) => MLKEM768_CT,
            };
            if self.xor_mode > 0 {
                Ctr::new(&self.public_bytes[j], &iv).xor(&mut relays[offset..offset + index]);
            }
            nfs_key = match key {
                NfsSKey::X25519(private) => {
                    let mut peer = [0u8; 32];
                    peer.copy_from_slice(&relays[offset..offset + 32]);
                    if peer[31] > 127 {
                        return Err(msg(
                            "vless decryption: highest bit of peer X25519 public key is not 0",
                        ));
                    }
                    let secret = x25519_dalek::StaticSecret::from(*private);
                    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
                    if !shared.was_contributory() {
                        return Err(msg("vless decryption: low-order X25519 public key"));
                    }
                    shared.as_bytes().to_vec()
                }
                NfsSKey::MlKemSeed(seed) => {
                    let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(*seed));
                    let ct = ml_kem::ml_kem_768::Ciphertext::try_from(
                        &relays[offset..offset + MLKEM768_CT],
                    )
                    .expect("ciphertext length");
                    dk.decapsulate(&ct).to_vec()
                }
            };
            if j == self.keys.len() - 1 {
                break;
            }
            offset += index;
            let mut ctr = Ctr::new(&nfs_key, &iv);
            ctr.xor(&mut relays[offset..offset + 32]);
            if relays[offset..offset + 32] != self.hash32s[j + 1] {
                return Err(msg("vless decryption: unexpected hash32"));
            }
            last_ctr = Some(ctr);
            offset += 32;
        }

        // The record AEAD choice (AES-GCM vs ChaCha) is the
        // client's hardware call; if our guess fails to open the
        // length, flip it once like Xray does.
        let mut use_aes = has_aes_hw();
        let mut encrypted_length = vec![0u8; 18];
        stream
            .read_exact(&mut encrypted_length)
            .await
            .map_err(|e| msg(format!("vless decryption read length: {e}")))?;
        let mut nfs_aead = AeadCipher::new(&iv, &nfs_key, use_aes);
        let length_plain = match nfs_aead.open(&encrypted_length, &[]) {
            Ok(p) => p,
            Err(_) => {
                use_aes = !use_aes;
                nfs_aead = AeadCipher::new(&iv, &nfs_key, use_aes);
                nfs_aead
                    .open(&encrypted_length, &[])
                    .map_err(|_| msg("vless decryption: decrypt length failed"))?
            }
        };
        let length = decode_length(&length_plain);

        if length == 32 {
            // 0-RTT resumption.
            if self.seconds_from == 0 && self.seconds_to == 0 {
                return Err(msg("vless decryption: 0-RTT is not allowed"));
            }
            let mut encrypted_ticket = vec![0u8; 32];
            stream
                .read_exact(&mut encrypted_ticket)
                .await
                .map_err(|e| msg(format!("vless decryption read ticket: {e}")))?;
            let ticket_plain = nfs_aead
                .open(&encrypted_ticket, &[])
                .map_err(|_| msg("vless decryption: decrypt ticket failed"))?;
            let ticket: [u8; 16] = ticket_plain[..16].try_into().unwrap();
            let nfs_key_arr: [u8; 32] = nfs_key[..32].try_into().unwrap();
            let pfs_key = {
                let mut sessions = self.sessions.lock().unwrap();
                self.prune_sessions(&mut sessions);
                match sessions.get_mut(&ticket) {
                    None => None,
                    Some(session) => {
                        if !session.nfs_keys.insert(nfs_key_arr) {
                            return Err(msg("vless decryption: replay detected"));
                        }
                        Some(session.pfs_key.clone())
                    }
                }
            };
            let Some(pfs_key) = pfs_key else {
                // Unknown/expired ticket: answer with noise that
                // is not a valid record header so the client
                // drops the ticket and re-handshakes.
                let noise_len = rand_between(1279, 2279) as usize;
                let mut noise = vec![0u8; noise_len];
                loop {
                    getrandom::fill(&mut noise).expect("getrandom");
                    let rec_len = ((noise[3] as usize) << 8) | noise[4] as usize;
                    if !(noise[0] == 23
                        && noise[1] == 3
                        && noise[2] == 3
                        && (17..=MAX_RECORD_LEN).contains(&rec_len))
                    {
                        break;
                    }
                }
                let _ = stream.write_all(&noise).await;
                return Err(msg("vless decryption: expired ticket"));
            };
            let mut united_key = pfs_key;
            united_key.extend_from_slice(&nfs_key);
            let server_random: [u8; 16] = rand_bytes();
            let aead = AeadCipher::new(&server_random, &united_key, use_aes);
            let peer_aead = AeadCipher::new(&encrypted_ticket, &united_key, use_aes);
            let (out_ctr, peer_ctr) = if self.xor_mode == 2 {
                (
                    Some(Ctr::new(&united_key, &server_random)),
                    Some(Ctr::new(&united_key, &iv)),
                )
            } else {
                (None, None)
            };
            return Ok(bridge(
                stream,
                BridgeState {
                    united_key,
                    use_aes,
                    aead,
                    peer_aead: Some(peer_aead),
                    peer_padding: None,
                    pre_write: Some(server_random.to_vec()),
                    out_ctr,
                    peer_ctr,
                    xor_random: self.xor_mode == 2,
                    client: None,
                },
            ));
        }

        // 1-RTT PFS exchange.
        if length < MLKEM768_EK + 32 + 16 {
            return Err(msg("vless decryption: too short length"));
        }
        let mut encrypted_pfs = vec![0u8; length];
        stream
            .read_exact(&mut encrypted_pfs)
            .await
            .map_err(|e| msg(format!("vless decryption read pfs public key: {e}")))?;
        let pfs_public = nfs_aead
            .open(&encrypted_pfs, &[])
            .map_err(|_| msg("vless decryption: decrypt pfs public key failed"))?;
        let client_ek = EncapsulationKey768::new(
            &ml_kem::array::Array::try_from(&pfs_public[..MLKEM768_EK])
                .expect("key length checked"),
        )
        .map_err(|_| msg("vless decryption: invalid ML-KEM-768 encapsulation key"))?;
        let m = ml_kem::B32::from(rand_bytes::<32>());
        let (ct, mlkem_key) = client_ek.encapsulate_deterministic(&m);
        let mut peer_x = [0u8; 32];
        peer_x.copy_from_slice(&pfs_public[MLKEM768_EK..MLKEM768_EK + 32]);
        let x_secret = x25519_dalek::StaticSecret::from(rand_bytes::<32>());
        let x_public = x25519_dalek::PublicKey::from(&x_secret);
        let x_shared = x_secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x));
        if !x_shared.was_contributory() {
            return Err(msg("vless decryption: low-order X25519 public key"));
        }
        let mut pfs_key = mlkem_key.to_vec();
        pfs_key.extend_from_slice(x_shared.as_bytes());
        let mut server_pfs_public = ct.to_vec();
        server_pfs_public.extend_from_slice(x_public.as_bytes());
        let mut united_key = pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);
        let mut aead = AeadCipher::new(&server_pfs_public, &united_key, use_aes);
        let peer_aead = AeadCipher::new(&pfs_public[..MLKEM768_EK + 32], &united_key, use_aes);

        let mut ticket: [u8; 16] = rand_bytes();
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * rand_between(50, 100) / 100
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        };
        ticket[..2].copy_from_slice(&encode_length(seconds as usize));
        if seconds > 0 {
            // Retain for max(from, to) plus cleanup grace, not
            // just the seconds issued to the client.
            let retain = self.seconds_from.max(self.seconds_to) as u64 + 120;
            let mut sessions = self.sessions.lock().unwrap();
            self.prune_sessions(&mut sessions);
            sessions.insert(
                ticket,
                ServerSession {
                    expire: Instant::now() + Duration::from_secs(retain),
                    pfs_key: pfs_key.clone(),
                    nfs_keys: std::collections::HashSet::new(),
                },
            );
        }

        let (padding_length, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);
        let pfs_exchange_len = MLKEM768_CT + 32 + 16;
        let mut server_hello = vec![0u8; pfs_exchange_len + 32 + padding_length];
        let sealed = nfs_aead.seal_nonce(Some([0xff; 12]), &server_pfs_public, &[]);
        server_hello[..sealed.len()].copy_from_slice(&sealed);
        let sealed = aead.seal(&ticket, &[]);
        server_hello[pfs_exchange_len..pfs_exchange_len + sealed.len()].copy_from_slice(&sealed);
        let padding_start = pfs_exchange_len + 32;
        let sealed = aead.seal(&encode_length(padding_length - 18), &[]);
        server_hello[padding_start..padding_start + sealed.len()].copy_from_slice(&sealed);
        let padding_plain =
            server_hello[padding_start + 18..padding_start + padding_length - 16].to_vec();
        let sealed = aead.seal(&padding_plain, &[]);
        server_hello[padding_start + 18..padding_start + 18 + sealed.len()]
            .copy_from_slice(&sealed);

        // Fragmented write with gaps, then read the client
        // padding (the client may still be sending it slowly).
        padding_lens[0] += (pfs_exchange_len + 32) as i64;
        let mut sent = 0usize;
        for (index, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                let end = sent + *l as usize;
                stream
                    .write_all(&server_hello[sent..end])
                    .await
                    .map_err(|e| msg(format!("vless decryption write server hello: {e}")))?;
                sent = end;
            }
            if let Some(gap) = padding_gaps.get(index) {
                if *gap > 0 {
                    tokio::time::sleep(Duration::from_millis(*gap as u64)).await;
                }
            }
        }
        if sent < server_hello.len() {
            stream
                .write_all(&server_hello[sent..])
                .await
                .map_err(|e| msg(format!("vless decryption write server hello: {e}")))?;
        }

        let mut encrypted_pad_length = vec![0u8; 18];
        stream
            .read_exact(&mut encrypted_pad_length)
            .await
            .map_err(|e| msg(format!("vless decryption read padding length: {e}")))?;
        let pad_length_plain = nfs_aead
            .open(&encrypted_pad_length, &[])
            .map_err(|_| msg("vless decryption: decrypt padding length failed"))?;
        let pad_length = decode_length(&pad_length_plain);
        let mut encrypted_padding = vec![0u8; pad_length];
        stream
            .read_exact(&mut encrypted_padding)
            .await
            .map_err(|e| msg(format!("vless decryption read padding: {e}")))?;
        nfs_aead
            .open(&encrypted_padding, &[])
            .map_err(|_| msg("vless decryption: decrypt padding failed"))?;

        let (out_ctr, peer_ctr) = if self.xor_mode == 2 {
            (
                Some(Ctr::new(&united_key, &ticket)),
                Some(Ctr::new(&united_key, &iv)),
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
                peer_padding: None,
                pre_write: None,
                out_ctr,
                peer_ctr,
                xor_random: self.xor_mode == 2,
                client: None,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn b64url(data: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = ((chunk[0] as u32) << 16)
                | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
                | (*chunk.get(2).unwrap_or(&0) as u32);
            out.push(ALPHABET[(n >> 18) as usize & 63] as char);
            out.push(ALPHABET[(n >> 12) as usize & 63] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[(n >> 6) as usize & 63] as char);
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[n as usize & 63] as char);
            }
        }
        out
    }

    /// (server private/seed, client public) for one relay key.
    fn x25519_pair() -> (String, String) {
        let secret = x25519_dalek::StaticSecret::from([7u8; 32]);
        (
            b64url(&[7u8; 32]),
            b64url(x25519_dalek::PublicKey::from(&secret).as_bytes()),
        )
    }
    fn mlkem_pair() -> (String, String) {
        let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from([5u8; 64]));
        (
            b64url(&[5u8; 64]),
            b64url(&dk.encapsulation_key().to_bytes()),
        )
    }

    #[test]
    fn parse_server_forms() {
        let (priv_key, _) = x25519_pair();
        let (seed, _) = mlkem_pair();
        for ok in [
            format!("mlkem768x25519plus.native.600s.{priv_key}"),
            format!("mlkem768x25519plus.xorpub.600.{priv_key}"),
            format!("mlkem768x25519plus.random.300-600s.{priv_key}"),
            format!("mlkem768x25519plus.native.0s.{priv_key}"),
            format!("mlkem768x25519plus.native.0-600s.{priv_key}"),
            format!("mlkem768x25519plus.native.600s.100-111-1111.75-0-111.50-0-3333.{seed}"),
            format!("mlkem768x25519plus.native.600s.{priv_key}.{seed}"),
            format!("mlkem768x25519plus.native.65535s.{priv_key}"),
        ] {
            assert!(
                VlessDecryption::parse(&ok).unwrap().is_some(),
                "should parse: {ok}"
            );
        }
        assert!(VlessDecryption::parse("").unwrap().is_none());
        assert!(VlessDecryption::parse("none").unwrap().is_none());
        for bad in [
            format!("mlkem768x25519plus.native.0rtt.{priv_key}"),
            format!("mlkem768x25519plus.native.1rtt.{priv_key}"),
            format!("mlkem768x25519plus.bogus.600s.{priv_key}"),
            format!("bogus.native.600s.{priv_key}"),
            format!("mlkem768x25519plus.native.300s-600s.{priv_key}"),
            format!("mlkem768x25519plus.native.600-300s.{priv_key}"),
            format!("mlkem768x25519plus.native.65536s.{priv_key}"),
            format!("mlkem768x25519plus.native.-5s.{priv_key}"),
            format!("mlkem768x25519plus.native.abcs.{priv_key}"),
            format!("mlkem768x25519plus.native.600s.{}", b64url(&[1u8; 33])),
            format!("mlkem768x25519plus.native.600s.{}", b64url(&[1u8; 1184])),
            format!("mlkem768x25519plus.native.600s.{priv_key}.100-111-1111"),
            "mlkem768x25519plus.native.600s".to_string(),
            "mlkem768x25519plus.native.600s.100-111-1111".to_string(),
        ] {
            assert!(
                VlessDecryption::parse(&bad).is_err(),
                "should reject: {bad}"
            );
        }
    }

    /// One echo round-trip through client+server instances;
    /// repeated calls on the same instances exercise 0-RTT.
    async fn echo_round(
        client: &Arc<VlessEncryption>,
        server: &Arc<VlessDecryption>,
        payload: &[u8],
    ) {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let server = server.clone();
        let server_task = runtime::spawn_scoped(async move {
            let mut stream = server.handshake(Box::pin(server_side)).await.unwrap();
            let mut buf = vec![0u8; 8192];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let mut stream = client.handshake(Box::pin(client_side)).await.unwrap();
        stream.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
        drop(stream);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn server_echo_modes_and_rtt() {
        let (x_priv, x_pub) = x25519_pair();
        let (m_seed, m_pub) = mlkem_pair();
        for (mode, rtt, server_keys, client_keys) in [
            ("native", "1rtt", x_priv.clone(), x_pub.clone()),
            ("xorpub", "0rtt", x_priv.clone(), x_pub.clone()),
            ("random", "0rtt", x_priv.clone(), x_pub.clone()),
            ("native", "0rtt", m_seed.clone(), m_pub.clone()),
            ("xorpub", "1rtt", m_seed.clone(), m_pub.clone()),
            // Relay chains in both orders.
            (
                "random",
                "0rtt",
                format!("{x_priv}.{m_seed}"),
                format!("{x_pub}.{m_pub}"),
            ),
            (
                "xorpub",
                "0rtt",
                format!("{m_seed}.{x_priv}"),
                format!("{m_pub}.{x_pub}"),
            ),
        ] {
            let server = Arc::new(
                VlessDecryption::parse(&format!("mlkem768x25519plus.{mode}.600s.{server_keys}"))
                    .unwrap()
                    .unwrap(),
            );
            let client = Arc::new(
                VlessEncryption::parse(&format!("mlkem768x25519plus.{mode}.{rtt}.{client_keys}"))
                    .unwrap()
                    .unwrap(),
            );
            // Second round is the 0-RTT ticket path when rtt=0rtt.
            echo_round(&client, &server, b"first payload").await;
            echo_round(&client, &server, b"second payload, somewhat longer").await;
        }
        // Range seconds + custom padding on both sides.
        let server = Arc::new(
            VlessDecryption::parse(&format!(
                "mlkem768x25519plus.native.300-600s.100-111-1111.75-0-111.50-0-3333.{x_priv}"
            ))
            .unwrap()
            .unwrap(),
        );
        let client = Arc::new(
            VlessEncryption::parse(&format!(
                "mlkem768x25519plus.native.0rtt.100-35-100.0-0-0.50-0-100.{x_pub}"
            ))
            .unwrap()
            .unwrap(),
        );
        echo_round(&client, &server, b"range ticket").await;
        echo_round(&client, &server, b"range ticket 0rtt").await;
    }

    /// Capture the client's 0-RTT pre-write + first record so it
    /// can be replayed verbatim at a server instance.
    async fn capture_0rtt(client: &Arc<VlessEncryption>) -> Vec<u8> {
        let (client_side, mut raw) = tokio::io::duplex(64 * 1024);
        let mut stream = client.handshake(Box::pin(client_side)).await.unwrap();
        stream.write_all(b"replay me").await.unwrap();
        // iv(16) + relay(32) + length(18) + ticket(32) + record.
        let mut buf = vec![0u8; 16 + 32 + 18 + 32 + 5 + 9 + 16];
        raw.read_exact(&mut buf).await.unwrap();
        buf
    }

    async fn feed(server: &Arc<VlessDecryption>, bytes: &[u8]) -> (Result<(), String>, Vec<u8>) {
        let (mut raw, server_side) = tokio::io::duplex(64 * 1024);
        raw.write_all(bytes).await.unwrap();
        let server = server.clone();
        let task = runtime::spawn_scoped(async move {
            server
                .handshake(Box::pin(server_side))
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        let result = task.await.unwrap();
        let mut noise = Vec::new();
        let mut buf = [0u8; 4096];
        // Whatever the server wrote back before closing.
        loop {
            match tokio::time::timeout(std::time::Duration::from_millis(200), raw.read(&mut buf))
                .await
            {
                Ok(Ok(n)) if n > 0 => noise.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
        (result, noise)
    }

    #[tokio::test]
    async fn server_replay_expired_and_disabled_0rtt() {
        let (x_priv, x_pub) = x25519_pair();
        let server = Arc::new(
            VlessDecryption::parse(&format!("mlkem768x25519plus.native.600s.{x_priv}"))
                .unwrap()
                .unwrap(),
        );
        let client = Arc::new(
            VlessEncryption::parse(&format!("mlkem768x25519plus.native.0rtt.{x_pub}"))
                .unwrap()
                .unwrap(),
        );
        echo_round(&client, &server, b"issue ticket").await;
        let captured = capture_0rtt(&client).await;
        // First presentation succeeds, verbatim replay is rejected.
        let (first, _) = feed(&server, &captured).await;
        assert!(first.is_ok(), "{first:?}");
        let (replay, _) = feed(&server, &captured).await;
        assert!(
            replay.unwrap_err().contains("replay detected"),
            "replay must be rejected"
        );
        // Same ticket at a fresh instance (restart): expired
        // ticket answered with noise, not silence.
        let fresh = Arc::new(
            VlessDecryption::parse(&format!("mlkem768x25519plus.native.600s.{x_priv}"))
                .unwrap()
                .unwrap(),
        );
        let (expired, noise) = feed(&fresh, &captured).await;
        assert!(expired.unwrap_err().contains("expired ticket"));
        assert!(
            (1279..=2279).contains(&noise.len()),
            "noise length {}",
            noise.len()
        );
        // 0s server refuses 0-RTT outright.
        let disabled = Arc::new(
            VlessDecryption::parse(&format!("mlkem768x25519plus.native.0s.{x_priv}"))
                .unwrap()
                .unwrap(),
        );
        let (refused, _) = feed(&disabled, &captured).await;
        assert!(refused.unwrap_err().contains("0-RTT is not allowed"));
    }

    #[tokio::test]
    async fn server_rejects_garbage_and_bad_relays() {
        let (x_priv, x_pub) = x25519_pair();
        let server = Arc::new(
            VlessDecryption::parse(&format!("mlkem768x25519plus.native.600s.{x_priv}"))
                .unwrap()
                .unwrap(),
        );
        // Random garbage of plausible length: length AEAD fails
        // under both cipher choices, connection just errors.
        let garbage: Vec<u8> = (0..16 + 32 + 18).map(|i| (i * 37 + 11) as u8).collect();
        let (result, noise) = feed(&server, &garbage).await;
        assert!(result.is_err());
        assert!(noise.is_empty(), "no noise for non-ticket failures");
        // Highest bit set on the peer X25519 public key.
        let mut hello = vec![0u8; 16 + 32];
        hello[47] = 0xff;
        let (result, _) = feed(&server, &hello).await;
        assert!(result.unwrap_err().contains("highest bit"));
        // Well-formed NFS layer but a too-short PFS length.
        let iv = [3u8; 16];
        let ephemeral = x25519_dalek::StaticSecret::from([9u8; 32]);
        let eph_pub = x25519_dalek::PublicKey::from(&ephemeral);
        let server_pub: [u8; 32] = b64url_decode(&x_pub).unwrap().try_into().unwrap();
        let nfs_key = ephemeral
            .diffie_hellman(&x25519_dalek::PublicKey::from(server_pub))
            .as_bytes()
            .to_vec();
        let mut aead = AeadCipher::new(&iv, &nfs_key, has_aes_hw());
        let mut hello = iv.to_vec();
        hello.extend_from_slice(eph_pub.as_bytes());
        hello.extend_from_slice(&aead.seal(&encode_length(100), &[]));
        let (result, _) = feed(&server, &hello).await;
        assert!(result.unwrap_err().contains("too short"));
        // Wrong server key on the client side: handshake fails.
        let (other_priv, _) = {
            let secret = x25519_dalek::StaticSecret::from([8u8; 32]);
            (
                b64url(&[8u8; 32]),
                b64url(x25519_dalek::PublicKey::from(&secret).as_bytes()),
            )
        };
        let wrong_server = Arc::new(
            VlessDecryption::parse(&format!("mlkem768x25519plus.native.600s.{other_priv}"))
                .unwrap()
                .unwrap(),
        );
        let client = Arc::new(
            VlessEncryption::parse(&format!("mlkem768x25519plus.native.1rtt.{x_pub}"))
                .unwrap()
                .unwrap(),
        );
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let server_task = runtime::spawn_scoped(async move {
            wrong_server
                .handshake(Box::pin(server_side))
                .await
                .map(|_| ())
        });
        assert!(client.handshake(Box::pin(client_side)).await.is_err());
        assert!(server_task.await.unwrap().is_err());
    }
}
