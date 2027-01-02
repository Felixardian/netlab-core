//! Shadowsocks outbound/accept (official:
//! `protocol/shadowsocks/outbound.go`, sing-shadowsocks;
//! split from `protocol.rs`, layout batch 3, pure move).

use aes_gcm::aead::Aead;
use aes_gcm::aead::KeyInit;
use common::msg;
use common::socksaddr;
use common::BoxStream;
use common::CoreError;
use common::Target;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use transport::stream::random_bytes;
// ---- Shadowsocks AEAD (shadowaead) ----

pub enum Cipher {
    Aes128(aes_gcm::Aes128Gcm),
    Aes192(aes_gcm::AesGcm<aes_gcm::aes::Aes192, aes_gcm::aead::consts::U12>),
    Aes256(aes_gcm::Aes256Gcm),
    ChaCha(chacha20poly1305::ChaCha20Poly1305),
    XChaCha(chacha20poly1305::XChaCha20Poly1305),
}

impl Cipher {
    fn nonce_len(&self) -> usize {
        match self {
            Cipher::XChaCha(_) => 24,
            _ => 12,
        }
    }
    pub(crate) fn encrypt(&self, nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
        match self {
            Cipher::Aes128(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::Aes192(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::Aes256(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::ChaCha(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::XChaCha(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
        }
    }
    fn decrypt(&self, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let r = match self {
            Cipher::Aes128(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::Aes192(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::Aes256(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::ChaCha(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::XChaCha(c) => c.decrypt(nonce.into(), ciphertext),
        };
        r.map_err(|_| msg("shadowsocks: AEAD decrypt failed"))
    }
}

fn ss_key_len(method: &str) -> Option<usize> {
    match method {
        "aes-128-gcm" => Some(16),
        "aes-192-gcm" => Some(24),
        "aes-256-gcm" | "chacha20-ietf-poly1305" | "xchacha20-ietf-poly1305" => Some(32),
        _ => None,
    }
}

/// EVP_BytesToKey with MD5, no salt, 1 iteration (shadowaead Key()).
fn evp_bytes_to_key(password: &str, key_len: usize) -> Vec<u8> {
    use md5::Digest;
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = md5::Md5::new();
        h.update(&prev);
        h.update(password.as_bytes());
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn ss_cipher(method: &str, subkey: &[u8]) -> Cipher {
    match method {
        "aes-128-gcm" => Cipher::Aes128(aes_gcm::Aes128Gcm::new(subkey.into())),
        "aes-192-gcm" => Cipher::Aes192(aes_gcm::AesGcm::new(subkey.into())),
        "aes-256-gcm" => Cipher::Aes256(aes_gcm::Aes256Gcm::new(subkey.into())),
        "chacha20-ietf-poly1305" => {
            Cipher::ChaCha(chacha20poly1305::ChaCha20Poly1305::new(subkey.into()))
        }
        _ => Cipher::XChaCha(chacha20poly1305::XChaCha20Poly1305::new(subkey.into())),
    }
}

fn ss_subkey(master: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let hk = hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), master);
    let mut out = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut out).unwrap();
    out
}

pub(crate) fn nonce(counter: u64, len: usize) -> Vec<u8> {
    let mut n = vec![0u8; len];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

// ---- Shadowsocks legacy stream ciphers (shadowstream) ----

/// (key_len, iv_len) for legacy stream methods
/// (option/shadowsocks.go outbound enum; inbound enum excludes
/// them officially).
fn ss_stream_params(method: &str) -> Option<(usize, usize)> {
    match method {
        "aes-128-ctr" | "aes-128-cfb" => Some((16, 16)),
        "aes-192-ctr" | "aes-192-cfb" => Some((24, 16)),
        "aes-256-ctr" | "aes-256-cfb" => Some((32, 16)),
        "rc4-md5" => Some((16, 16)),
        "chacha20-ietf" => Some((32, 12)),
        "xchacha20" => Some((32, 24)),
        _ => None,
    }
}

pub(crate) enum AesBlock {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl AesBlock {
    fn new(key: &[u8]) -> Self {
        use aes::cipher::KeyInit as _;
        match key.len() {
            16 => Self::A128(aes::Aes128::new(key.into())),
            24 => Self::A192(aes::Aes192::new(key.into())),
            _ => Self::A256(aes::Aes256::new(key.into())),
        }
    }
    fn encrypt(&self, block: &mut [u8; 16]) {
        use aes::cipher::BlockEncrypt as _;
        match self {
            Self::A128(c) => c.encrypt_block(block.into()),
            Self::A192(c) => c.encrypt_block(block.into()),
            Self::A256(c) => c.encrypt_block(block.into()),
        }
    }
}

pub(crate) fn chacha_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    fn qr(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(12);
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(7);
    }
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let initial = state;
    for _ in 0..10 {
        qr(&mut state, 0, 4, 8, 12);
        qr(&mut state, 1, 5, 9, 13);
        qr(&mut state, 2, 6, 10, 14);
        qr(&mut state, 3, 7, 11, 15);
        qr(&mut state, 0, 5, 10, 15);
        qr(&mut state, 1, 6, 11, 12);
        qr(&mut state, 2, 7, 8, 13);
        qr(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].wrapping_add(initial[i]).to_le_bytes());
    }
    out
}

fn hchacha20(key: &[u8; 32], nonce16: &[u8]) -> [u8; 32] {
    fn qr(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(12);
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(7);
    }
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 0..4 {
        state[12 + i] = u32::from_le_bytes(nonce16[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for _ in 0..10 {
        qr(&mut state, 0, 4, 8, 12);
        qr(&mut state, 1, 5, 9, 13);
        qr(&mut state, 2, 6, 10, 14);
        qr(&mut state, 3, 7, 11, 15);
        qr(&mut state, 0, 5, 10, 15);
        qr(&mut state, 1, 6, 11, 12);
        qr(&mut state, 2, 7, 8, 13);
        qr(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for (j, i) in [0usize, 1, 2, 3, 12, 13, 14, 15].into_iter().enumerate() {
        out[j * 4..j * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

/// Continuous legacy stream cipher state. `encrypt` selects the
/// CFB feedback direction (other modes are symmetric).
pub(crate) enum StreamCipher {
    AesCtr {
        cipher: AesBlock,
        counter: [u8; 16],
        keystream: [u8; 16],
        pos: usize,
    },
    AesCfb {
        cipher: AesBlock,
        feedback: [u8; 16],
        keystream: [u8; 16],
        pos: usize,
        encrypt: bool,
    },
    ChaCha {
        key: [u8; 32],
        nonce: [u8; 12],
        counter: u32,
        keystream: [u8; 64],
        pos: usize,
    },
    Rc4 {
        state: [u8; 256],
        i: usize,
        j: usize,
    },
}

impl StreamCipher {
    pub(crate) fn new(method: &str, master: &[u8], iv: &[u8], encrypt: bool) -> Self {
        match method {
            "aes-128-ctr" | "aes-192-ctr" | "aes-256-ctr" => {
                let cipher = AesBlock::new(master);
                let mut counter = [0u8; 16];
                counter.copy_from_slice(iv);
                let mut keystream = counter;
                cipher.encrypt(&mut keystream);
                Self::AesCtr {
                    cipher,
                    counter,
                    keystream,
                    pos: 0,
                }
            }
            "aes-128-cfb" | "aes-192-cfb" | "aes-256-cfb" => {
                let cipher = AesBlock::new(master);
                let mut feedback = [0u8; 16];
                feedback.copy_from_slice(iv);
                let mut keystream = feedback;
                cipher.encrypt(&mut keystream);
                Self::AesCfb {
                    cipher,
                    feedback,
                    keystream,
                    pos: 0,
                    encrypt,
                }
            }
            "chacha20-ietf" => {
                let key: [u8; 32] = master.try_into().unwrap();
                let nonce: [u8; 12] = iv.try_into().unwrap();
                Self::ChaCha {
                    keystream: chacha_block(&key, &nonce, 0),
                    key,
                    nonce,
                    counter: 0,
                    pos: 0,
                }
            }
            "xchacha20" => {
                let key32: [u8; 32] = master.try_into().unwrap();
                let subkey = hchacha20(&key32, &iv[..16]);
                let mut nonce = [0u8; 12];
                nonce[4..].copy_from_slice(&iv[16..24]);
                Self::ChaCha {
                    keystream: chacha_block(&subkey, &nonce, 0),
                    key: subkey,
                    nonce,
                    counter: 0,
                    pos: 0,
                }
            }
            _ => {
                // rc4-md5: RC4 key = MD5(master || iv)
                // (shadowstream rc4md5.go).
                use md5::Digest;
                let mut h = md5::Md5::new();
                h.update(master);
                h.update(iv);
                let rc4_key = h.finalize();
                let mut state = [0u8; 256];
                for (i, b) in state.iter_mut().enumerate() {
                    *b = i as u8;
                }
                let mut j = 0usize;
                for i in 0..256 {
                    j = (j + state[i] as usize + rc4_key[i % 16] as usize) % 256;
                    state.swap(i, j);
                }
                Self::Rc4 { state, i: 0, j: 0 }
            }
        }
    }

    pub(crate) fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::AesCtr {
                cipher,
                counter,
                keystream,
                pos,
            } => {
                for byte in data.iter_mut() {
                    *byte ^= keystream[*pos];
                    *pos += 1;
                    if *pos == 16 {
                        *pos = 0;
                        for k in (0..16).rev() {
                            counter[k] = counter[k].wrapping_add(1);
                            if counter[k] != 0 {
                                break;
                            }
                        }
                        *keystream = *counter;
                        cipher.encrypt(keystream);
                    }
                }
            }
            Self::AesCfb {
                cipher,
                feedback,
                keystream,
                pos,
                encrypt,
            } => {
                for byte in data.iter_mut() {
                    let input = *byte;
                    *byte ^= keystream[*pos];
                    feedback[*pos] = if *encrypt { *byte } else { input };
                    *pos += 1;
                    if *pos == 16 {
                        *pos = 0;
                        *keystream = *feedback;
                        cipher.encrypt(keystream);
                    }
                }
            }
            Self::ChaCha {
                key,
                nonce,
                counter,
                keystream,
                pos,
            } => {
                for byte in data.iter_mut() {
                    *byte ^= keystream[*pos];
                    *pos += 1;
                    if *pos == 64 {
                        *pos = 0;
                        *counter = counter.wrapping_add(1);
                        *keystream = chacha_block(key, nonce, *counter);
                    }
                }
            }
            Self::Rc4 { state, i, j } => {
                for byte in data.iter_mut() {
                    *i = (*i + 1) % 256;
                    *j = (*j + state[*i] as usize) % 256;
                    state.swap(*i, *j);
                    let k = state[(state[*i] as usize + state[*j] as usize) % 256];
                    *byte ^= k;
                }
            }
        }
    }
}

async fn shadowsocks_stream_dial(
    mut stream: BoxStream,
    method: &str,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let (key_len, iv_len) = ss_stream_params(method).unwrap();
    let master = evp_bytes_to_key(password, key_len);
    let iv = random_bytes(iv_len);
    let mut enc = StreamCipher::new(method, &master, &iv, true);
    let mut first = socksaddr(&target.host, target.port);
    enc.apply(&mut first);
    let mut head = iv;
    head.extend_from_slice(&first);
    stream.write_all(&head).await?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut chunk = buf[..n].to_vec();
                    enc.apply(&mut chunk);
                    if wr.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    let method = method.to_string();
    runtime::spawn_scoped(async move {
        let mut server_iv = vec![0u8; iv_len];
        if rd.read_exact(&mut server_iv).await.is_err() {
            return;
        }
        let mut dec = StreamCipher::new(&method, &master, &server_iv, false);
        let mut buf = [0u8; 16 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut chunk = buf[..n].to_vec();
                    dec.apply(&mut chunk);
                    if app_wr.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn shadowsocks_dial(
    stream: BoxStream,
    method: &str,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        shadowsocks_dial_inner(stream, method, password, target).await?,
        underlay_fd,
    ))
}

// Classic SS client streams only. Keep the existing frame boundaries,
// little-endian per-direction counters and empty associated data. The
// existing ring dependency handles AES-128/256-GCM and IETF ChaCha20.
// UDP, server streams and SIP022 still use Cipher directly.
enum ClassicClientCipher {
    Gcm(Box<ring::aead::LessSafeKey>),
    ChaCha(Box<ring::aead::LessSafeKey>),
    Other(Box<Cipher>),
}

impl ClassicClientCipher {
    fn new(method: &str, subkey: &[u8]) -> Self {
        use ring::aead;
        let algorithm = match method {
            "aes-128-gcm" => &aead::AES_128_GCM,
            "aes-256-gcm" => &aead::AES_256_GCM,
            "chacha20-ietf-poly1305" => &aead::CHACHA20_POLY1305,
            _ => return Self::Other(Box::new(ss_cipher(method, subkey))),
        };
        let key = aead::UnboundKey::new(algorithm, subkey)
            .expect("ss_subkey uses the validated method key length");
        let key = Box::new(aead::LessSafeKey::new(key));
        if method == "chacha20-ietf-poly1305" {
            Self::ChaCha(key)
        } else {
            Self::Gcm(key)
        }
    }

    #[cfg(test)]
    fn nonce_len(&self) -> usize {
        match self {
            Self::Gcm(_) | Self::ChaCha(_) => ring::aead::NONCE_LEN,
            Self::Other(cipher) => cipher.nonce_len(),
        }
    }

    #[cfg(test)]
    fn encrypt(&self, nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
        use ring::aead;
        let key = match self {
            Self::Gcm(key) | Self::ChaCha(key) => key,
            Self::Other(cipher) => return cipher.encrypt(nonce, plaintext),
        };
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce).expect("SS nonce length");
        let mut out = Vec::with_capacity(plaintext.len() + key.algorithm().tag_len());
        out.extend_from_slice(plaintext);
        key.seal_in_place_append_tag(nonce, aead::Aad::empty(), &mut out)
            .expect("bounded SS record");
        out
    }

    // Open only a complete length or body. A failed record terminates
    // the read side; its storage must never be published to the caller.
    fn open_record(&self, counter: u64, record: &mut [u8]) -> Result<(), CoreError> {
        match self {
            Self::Gcm(key) | Self::ChaCha(key) => {
                key.open_in_place(classic_nonce(counter), ring::aead::Aad::empty(), record)
                    .map_err(|_| msg("shadowsocks: AEAD decrypt failed"))?;
            }
            Self::Other(cipher) => {
                let body = cipher.decrypt(&nonce(counter, cipher.nonce_len()), record)?;
                record[..body.len()].copy_from_slice(&body);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn decrypt(&self, iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CoreError> {
        assert_eq!(iv.len(), self.nonce_len());
        let mut out = ciphertext.to_vec();
        self.open_record(u64::from_le_bytes(iv[..8].try_into().unwrap()), &mut out)?;
        out.truncate(out.len() - CLASSIC_TAG);
        Ok(out)
    }
}

async fn shadowsocks_dial_inner(
    mut stream: BoxStream,
    method: &str,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    common::addr::check_socks_host(&target.host)?;
    let addr = socksaddr(&target.host, target.port);
    if method == "none" {
        stream.write_all(&addr).await?;
        return Ok(stream);
    }
    if method.starts_with("2022-blake3-") {
        return shadowsocks2022_dial(stream, method, password, target).await;
    }
    if ss_stream_params(method).is_some() {
        return shadowsocks_stream_dial(stream, method, password, target).await;
    }
    let Some(key_len) = ss_key_len(method) else {
        return Err(msg(format!("shadowsocks method {method} unimplemented")));
    };
    let master = evp_bytes_to_key(password, key_len);
    let salt = random_bytes(key_len);
    let enc = ClassicClientCipher::new(method, &ss_subkey(&master, &salt, key_len));
    stream.write_all(&salt).await?;
    let (app, mut app_wr) = tokio::io::duplex(64 * 1024);
    let (mut rd, wr) = tokio::io::split(stream);
    let method_w = method.to_string();
    let (start, wait) = tokio::sync::oneshot::channel::<WireHandoff>();
    let send = ClassicSend {
        enc,
        counter: 0,
        first: Some(addr),
        frame: Vec::new(),
    };
    runtime::spawn_scoped(async move {
        let Ok((mut wr, frame, written, address_only, mut queue, recycle)) = wait.await else {
            return;
        };
        // The first frame may already have a committed prefix. Drain the
        // suffix exactly once before consuming any of the queued frames.
        if wr.write_all(&frame[written..]).await.is_err()
            || (address_only && wr.flush().await.is_err())
        {
            return;
        }
        drop(frame);
        while let Some(mut next) = queue.recv().await {
            if wr.write_all(&next).await.is_err()
                || (address_only && queue.is_empty() && wr.flush().await.is_err())
            {
                return;
            }
            next.clear();
            let _ = recycle.try_send(next);
        }
        let _ = wr.shutdown().await;
    });
    // encrypted chunks -> app; first reads server salt.
    let failure = super::handshake::ReadFailure::default();
    let response = failure.clone();
    runtime::spawn_scoped(async move {
        let mut salt = vec![0u8; key_len];
        if let Err(e) = rd.read_exact(&mut salt).await {
            response.set(e.kind(), "shadowsocks: read response salt");
            let _ = app_wr.shutdown().await;
            return;
        }
        let dec = ClassicClientCipher::new(&method_w, &ss_subkey(&master, &salt, key_len));
        // Keep the scoped reader and its cancellation boundary. A single
        // read can contain several records, a split tag or just one byte.
        let mut buf = vec![0; 64 * 1024];
        let mut used = 0;
        let mut counter = 0u64;
        let mut pending_len = None;
        loop {
            match rd.read(&mut buf[used..]).await {
                Ok(0) if counter < 2 => {
                    response.set(
                        std::io::ErrorKind::UnexpectedEof,
                        "shadowsocks: short first record",
                    );
                    break;
                }
                Err(e) if counter < 2 => {
                    response.set(e.kind(), "shadowsocks: read first record");
                    break;
                }
                Ok(0) | Err(_) => break,
                Ok(n) => used += n,
            }
            let mut pos = 0;
            let mut ready = 0;
            let mut failed = false;
            loop {
                if pending_len.is_none() {
                    if used - pos < CLASSIC_HEADER {
                        break;
                    }
                    let header = &mut buf[pos..pos + CLASSIC_HEADER];
                    if dec.open_record(counter, header).is_err() {
                        failed = true;
                        break;
                    }
                    counter += 1;
                    let len = u16::from_be_bytes([header[0], header[1]]) as usize;
                    if len > CLASSIC_MAX {
                        failed = true;
                        break;
                    }
                    pending_len = Some(len);
                    pos += CLASSIC_HEADER;
                }
                let len = pending_len.expect("authenticated length");
                let end = pos + len + CLASSIC_TAG;
                if used < end {
                    break;
                }
                if dec.open_record(counter, &mut buf[pos..end]).is_err() {
                    failed = true;
                    break;
                }
                counter += 1;
                // Only compact authenticated bytes, before the unread tail.
                buf.copy_within(pos..pos + len, ready);
                ready += len;
                pos = end;
                pending_len = None;
            }
            // A valid prefix survives a bad following record. Publish it
            // before reading again, even when the sender stays open.
            if ready != 0 && app_wr.write_all(&buf[..ready]).await.is_err() {
                break;
            }
            if failed {
                if counter < 2 {
                    response.set(
                        std::io::ErrorKind::InvalidData,
                        "shadowsocks: invalid first record",
                    );
                }
                break;
            }
            buf.copy_within(pos..used, 0);
            used -= pos;
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(failure.wrap(ClassicClient {
        app,
        send,
        read_wait: None,
        wire: Some((start, wr)),
        queue: None,
    }))
}

const CLASSIC_MAX: usize = 0x3fff;
// Match one relay slab and one bridge window. Four full records
// leave a four-byte tail on a 64 KiB read. Include that last record
// in the same carrier write, without changing the per-record limit.
const CLASSIC_BATCH: usize = 64 * 1024;
const CLASSIC_TAG: usize = 16;
const CLASSIC_HEADER: usize = 2 + CLASSIC_TAG;

fn classic_nonce(counter: u64) -> ring::aead::Nonce {
    let mut iv = [0; ring::aead::NONCE_LEN];
    iv[..8].copy_from_slice(&counter.to_le_bytes());
    ring::aead::Nonce::assume_unique_for_key(iv)
}

// The body is already in its final wire position. Seal the two records
// separately, in wire order, before handing the frame to write_all.
fn seal_ring_frame(key: &ring::aead::LessSafeKey, counter: &mut u64, frame: &mut [u8]) {
    use ring::aead;
    let (header, body) = frame.split_at_mut(CLASSIC_HEADER);
    let len = body.len() - CLASSIC_TAG;
    debug_assert!(len <= 0x3fff);
    header[..2].copy_from_slice(&(len as u16).to_be_bytes());
    for record in [header, body] {
        let (plain, tag) = record.split_at_mut(record.len() - CLASSIC_TAG);
        let nonce = classic_nonce(*counter);
        let auth = key
            .seal_in_place_separate_tag(nonce, aead::Aad::empty(), plain)
            .expect("bounded SS record");
        tag.copy_from_slice(auth.as_ref());
        *counter += 1;
    }
}

struct ClassicSend {
    enc: ClassicClientCipher,
    counter: u64,
    first: Option<Vec<u8>>,
    frame: Vec<u8>,
}

impl ClassicSend {
    fn prepare(&mut self, mut data: &[u8]) {
        self.frame.clear();
        // One allocation even for a first burst spanning the destination.
        let head = self.first.as_ref().map_or(0, Vec::len);
        let frames = data.len().div_ceil(CLASSIC_MAX) + usize::from(head != 0);
        self.frame
            .reserve(data.len() + head + frames * (CLASSIC_HEADER + CLASSIC_TAG));
        // Keep the old first-read boundary: the address can overflow
        // the first record and must precede all later payload chunks.
        if let Some(mut header) = self.first.take() {
            let n = data.len().min(CLASSIC_MAX);
            header.extend_from_slice(&data[..n]);
            for chunk in header.chunks(CLASSIC_MAX) {
                self.append(chunk);
            }
            data = &data[n..];
        }
        for chunk in data.chunks(CLASSIC_MAX) {
            self.append(chunk);
        }
    }

    fn append(&mut self, chunk: &[u8]) {
        match &self.enc {
            ClassicClientCipher::Gcm(key) | ClassicClientCipher::ChaCha(key) => {
                let start = self.frame.len();
                self.frame.extend_from_slice(&[0; CLASSIC_HEADER]);
                self.frame.extend_from_slice(chunk);
                self.frame.extend_from_slice(&[0; CLASSIC_TAG]);
                seal_ring_frame(key, &mut self.counter, &mut self.frame[start..]);
            }
            ClassicClientCipher::Other(enc) => {
                for record in [&(chunk.len() as u16).to_be_bytes()[..], chunk] {
                    let iv = nonce(self.counter, enc.nonce_len());
                    self.frame.extend(enc.encrypt(&iv, record));
                    self.counter += 1;
                }
            }
        }
    }
}

type WireHandoff = (
    tokio::io::WriteHalf<BoxStream>,
    Vec<u8>,
    usize,
    bool,
    tokio::sync::mpsc::Receiver<Vec<u8>>,
    tokio::sync::mpsc::Sender<Vec<u8>>,
);

type DirectWriter = (
    tokio::sync::oneshot::Sender<WireHandoff>,
    tokio::io::WriteHalf<BoxStream>,
);

struct FrameQueue {
    ready: tokio::sync::mpsc::Sender<Vec<u8>>,
    free: tokio::sync::mpsc::Receiver<Vec<u8>>,
}

struct ClassicClient {
    app: tokio::io::DuplexStream,
    send: ClassicSend,
    read_wait: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    wire: Option<DirectWriter>,
    queue: Option<FrameQueue>,
}

impl ClassicClient {
    fn handoff(&mut self, written: usize) {
        if let Some((start, wr)) = self.wire.take() {
            self.read_wait = None;
            let address_only = self.send.first.is_some();
            if address_only {
                self.send.prepare(&[]);
            }
            // Both queues share four slots. Each frame is in exactly one of
            // the queues, in the encoder or in the writer. Never await a
            // second permit after sealing a record.
            const SLOTS: usize = 4;
            let (ready, queue) = tokio::sync::mpsc::channel(SLOTS);
            let (recycle, free) = tokio::sync::mpsc::channel(SLOTS);
            for _ in 0..SLOTS {
                let _ = recycle.try_send(Vec::new());
            }
            let frame = std::mem::take(&mut self.send.frame);
            if start
                .send((wr, frame, written, address_only, queue, recycle))
                .is_ok()
            {
                self.queue = Some(FrameQueue { ready, free });
            }
        }
    }
}

impl Drop for ClassicClient {
    fn drop(&mut self) {
        self.handoff(0);
    }
}

impl tokio::io::AsyncRead for ClassicClient {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        dst: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future;
        let result = std::pin::Pin::new(&mut self.app).poll_read(cx, dst);
        if result.is_pending()
            && dst.remaining() != 0
            && self.send.first.is_some()
            && self.wire.is_some()
        {
            // Leave room for a client-first payload. A waiting reader must also
            // make progress when the destination speaks first (route/conn.go).
            let wait = self.read_wait.get_or_insert_with(|| {
                Box::pin(tokio::time::sleep(std::time::Duration::from_millis(300)))
            });
            if wait.as_mut().poll(cx).is_ready() {
                // Reuse the short-write path: it owns the header and drains it
                // before any later application data, even under backpressure.
                self.handoff(0);
            }
        }
        result
    }
}

impl tokio::io::AsyncWrite for ClassicClient {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::pin::Pin;
        use std::task::Poll;

        use std::io::ErrorKind;
        let this = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let data = &data[..data.len().min(CLASSIC_BATCH)];
        if let Some((start, wr)) = this.wire.as_mut() {
            if start.is_closed() {
                this.wire = None;
                return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
            }
            this.read_wait = None;
            this.send.prepare(data);
            match Pin::new(wr).poll_write(cx, &this.send.frame) {
                Poll::Ready(Ok(n)) if n == this.send.frame.len() => this.send.frame.clear(),
                Poll::Ready(Ok(0)) => {
                    this.wire = None;
                    return Poll::Ready(Err(ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => this.handoff(n),
                Poll::Pending => this.handoff(0),
                Poll::Ready(Err(e)) => {
                    this.wire = None;
                    return Poll::Ready(Err(e));
                }
            }
        } else {
            let Some(queue) = &mut this.queue else {
                return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
            };
            this.send.frame =
                std::task::ready!(queue.free.poll_recv(cx)).ok_or(ErrorKind::BrokenPipe)?;
            this.send.prepare(data);
            queue
                .ready
                .try_send(std::mem::take(&mut this.send.frame))
                .map_err(|_| ErrorKind::BrokenPipe)?;
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.app).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.handoff(0);
        self.queue = None;
        std::task::Poll::Ready(Ok(()))
    }
}

fn base64_decode_std(s: &str) -> Result<Vec<u8>, CoreError> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(msg("shadowsocks 2022: decode key: bad base64 length"));
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut vals = [0u32; 4];
        let mut pad = 0;
        for (i, c) in chunk.iter().enumerate() {
            if *c == b'=' {
                pad += 1;
            } else if pad > 0 {
                return Err(msg("shadowsocks 2022: decode key: bad base64"));
            } else {
                vals[i] = T
                    .iter()
                    .position(|t| t == c)
                    .ok_or_else(|| msg("shadowsocks 2022: decode key: bad base64"))?
                    as u32;
            }
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

fn blake3_derive(context: &str, material: &[u8], out_len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(material);
    let mut out = vec![0u8; out_len];
    hasher.finalize_xof().fill(&mut out);
    out
}

pub(crate) fn ss2022_cipher(method: &str, key: &[u8]) -> Cipher {
    match method {
        "2022-blake3-aes-128-gcm" => Cipher::Aes128(aes_gcm::Aes128Gcm::new(key.into())),
        "2022-blake3-aes-256-gcm" => Cipher::Aes256(aes_gcm::Aes256Gcm::new(key.into())),
        _ => Cipher::ChaCha(chacha20poly1305::ChaCha20Poly1305::new(key.into())),
    }
}

fn aes_block_encrypt(key: &[u8], block: &mut [u8; 16]) {
    use aes::cipher::{BlockEncrypt, KeyInit as _};
    match key.len() {
        16 => aes::Aes128::new(key.into()).encrypt_block(block.into()),
        _ => aes::Aes256::new(key.into()).encrypt_block(block.into()),
    }
}

pub fn aes_block_encrypt_pub(key: &[u8], block: &mut [u8; 16]) {
    aes_block_encrypt(key, block)
}

pub fn aes_block_decrypt_pub(key: &[u8], block: &mut [u8; 16]) {
    use aes::cipher::{BlockDecrypt, KeyInit as _};
    match key.len() {
        16 => aes::Aes128::new(key.into()).decrypt_block(block.into()),
        _ => aes::Aes256::new(key.into()).decrypt_block(block.into()),
    }
}

/// AEAD seal/open helpers for the UDP codecs in `udp.rs`.
pub fn cipher_encrypt(cipher: &Cipher, nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
    cipher.encrypt(nonce, plaintext)
}

pub fn cipher_decrypt(
    cipher: &Cipher,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    cipher.decrypt(nonce, ciphertext)
}

pub fn ss2022_cipher_pub(method: &str, key: &[u8]) -> Cipher {
    ss2022_cipher(method, key)
}

/// XChaCha20-Poly1305 with the raw PSK (shadowaead_2022 udpCipher).
pub fn ss2022_xchacha(psk: &[u8]) -> Cipher {
    Cipher::XChaCha(chacha20poly1305::XChaCha20Poly1305::new(psk.into()))
}

/// Session subkey (shadowaead_2022 SessionKey).
pub fn ss2022_session_key(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut material = psk.to_vec();
    material.extend_from_slice(salt);
    blake3_derive("shadowsocks 2022 session subkey", &material, key_len)
}

/// PSK list parsing/validation shared by TCP and UDP
/// (shadowaead_2022 NewWithPassword/New): returns
/// (key_len, psk_list, psk_hash for identity headers).
#[allow(clippy::type_complexity)]
pub fn ss2022_psk_list(
    method: &str,
    password: &str,
) -> Result<(usize, Vec<Vec<u8>>, Vec<[u8; 16]>), CoreError> {
    if password.is_empty() {
        return Err(msg("shadowsocks 2022: missing psk"));
    }
    let key_len = if method == "2022-blake3-aes-128-gcm" {
        16
    } else {
        32
    };
    let mut psk_list: Vec<Vec<u8>> = Vec::new();
    for part in password.split(':') {
        psk_list.push(base64_decode_std(part)?);
    }
    if method == "2022-blake3-chacha20-poly1305" && psk_list.len() > 1 {
        return Err(msg(
            "shadowsocks 2022: chacha20-poly1305 does not support multiple psks",
        ));
    }
    for psk in psk_list.iter_mut() {
        if psk.len() < key_len {
            return Err(msg("shadowsocks 2022: bad key (psk too short)"));
        } else if psk.len() > key_len {
            use sha2::Digest;
            *psk = sha2::Sha256::digest(&*psk)[..key_len].to_vec();
        }
    }
    let psk_hash: Vec<[u8; 16]> = psk_list[1..]
        .iter()
        .map(|psk| blake3::hash(psk).as_bytes()[..16].try_into().unwrap())
        .collect();
    Ok((key_len, psk_list, psk_hash))
}

pub(crate) fn ss_chunk_encrypt(cipher: &Cipher, counter: &mut u64, data: &[u8]) -> Vec<u8> {
    let mut out = cipher.encrypt(&nonce(*counter, 12), &(data.len() as u16).to_be_bytes());
    *counter += 1;
    out.extend_from_slice(&cipher.encrypt(&nonce(*counter, 12), data));
    *counter += 1;
    out
}

pub(crate) async fn ss_chunk_decrypt(
    rd: &mut tokio::io::ReadHalf<BoxStream>,
    cipher: &Cipher,
    counter: &mut u64,
) -> Result<Vec<u8>, CoreError> {
    let mut len_ct = [0u8; 18];
    rd.read_exact(&mut len_ct).await?;
    let len_pt = cipher.decrypt(&nonce(*counter, 12), &len_ct)?;
    *counter += 1;
    let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
    // SIP022 chunk length is a u16 with no 0x3FFF cap
    // (that cap is classic shadowaead only; official
    // SS2022 writers emit 16384-byte chunks, proven by
    // interop). Allocation is therefore bounded by
    // 65535+16 by construction; no extra check needed.
    let mut body_ct = vec![0u8; len + 16];
    rd.read_exact(&mut body_ct).await?;
    let body = cipher.decrypt(&nonce(*counter, 12), &body_ct)?;
    *counter += 1;
    Ok(body)
}

async fn shadowsocks2022_dial(
    mut stream: BoxStream,
    method: &str,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let (key_len, psk_list, psk_hash) = ss2022_psk_list(method, password)?;
    let salt = random_bytes(key_len);
    let last_psk = psk_list.last().unwrap().clone();
    let session_key = move |salt: &[u8]| {
        let mut material = last_psk.clone();
        material.extend_from_slice(salt);
        blake3_derive("shadowsocks 2022 session subkey", &material, key_len)
    };
    let enc = ss2022_cipher(method, &session_key(&salt));

    // writeRequest: salt + identity headers + fixed chunk + variable chunk.
    let mut request = salt.clone();
    if psk_list.len() > 1 {
        for (i, psk) in psk_list.iter().enumerate() {
            let mut material = vec![0u8; key_len * 2];
            material[..key_len].copy_from_slice(psk);
            material[key_len..].copy_from_slice(&salt);
            let identity_subkey =
                blake3_derive("shadowsocks 2022 identity subkey", &material, key_len);
            let mut header = psk_hash[i];
            aes_block_encrypt(&identity_subkey, &mut header);
            request.extend_from_slice(&header);
            if i == psk_list.len() - 2 {
                break;
            }
        }
    }
    let now = runtime::unix_now_secs();
    // Padding: payload empty at dial, official picks 1..=900.
    let padding_len = 1 + (u16::from_be_bytes(random_bytes(2).try_into().unwrap()) % 900) as usize;
    let addr = socksaddr(&target.host, target.port);
    let variable_len = addr.len() + 2 + padding_len;
    let mut fixed = vec![0u8]; // HeaderTypeClient
    fixed.extend_from_slice(&now.to_be_bytes());
    fixed.extend_from_slice(&(variable_len as u16).to_be_bytes());
    let mut variable = addr;
    variable.extend_from_slice(&(padding_len as u16).to_be_bytes());
    variable.resize(variable.len() + padding_len, 0);
    // SIP022: fixed/variable headers are single AEAD messages
    // (nonce 0/1), app-data chunks follow from nonce 2.
    request.extend_from_slice(&enc.encrypt(&nonce(0, 12), &fixed));
    request.extend_from_slice(&enc.encrypt(&nonce(1, 12), &variable));
    let mut counter = 2u64;
    stream.write_all(&request).await?;

    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 0x3FFF];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = ss_chunk_encrypt(&enc, &mut counter, &buf[..n]);
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    let method_owned = method.to_string();
    let failure = super::handshake::ReadFailure::default();
    let response = failure.clone();
    runtime::spawn_scoped(async move {
        use std::io::ErrorKind;
        let header = async {
            // readResponse validation.
            let mut resp_salt = vec![0u8; key_len];
            rd.read_exact(&mut resp_salt).await.map_err(|e| e.kind())?;
            let dec = ss2022_cipher(&method_owned, &session_key(&resp_salt));
            let mut fixed_ct = vec![0u8; 1 + 8 + key_len + 2 + 16];
            rd.read_exact(&mut fixed_ct).await.map_err(|e| e.kind())?;
            let fixed = dec
                .decrypt(&nonce(0, 12), &fixed_ct)
                .map_err(|_| ErrorKind::InvalidData)?;
            if fixed.len() != 1 + 8 + key_len + 2 || fixed[0] != 1 {
                return Err(ErrorKind::InvalidData); // bad header type
            }
            let epoch = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
            let now = runtime::unix_now_secs();
            if now.abs_diff(epoch) > 30 {
                return Err(ErrorKind::InvalidData); // bad timestamp
            }
            if fixed[9..9 + key_len] != salt[..] {
                return Err(ErrorKind::InvalidData); // bad request salt
            }
            let var_len =
                u16::from_be_bytes(fixed[9 + key_len..11 + key_len].try_into().unwrap()) as usize;
            let mut variable_ct = vec![0u8; var_len + 16];
            rd.read_exact(&mut variable_ct)
                .await
                .map_err(|e| e.kind())?;
            let variable = dec
                .decrypt(&nonce(1, 12), &variable_ct)
                .map_err(|_| ErrorKind::InvalidData)?;
            if variable.len() != var_len {
                return Err(ErrorKind::InvalidData);
            }
            // Response variable header carries initial payload.
            Ok((dec, variable))
        };
        let (dec, variable) = match header.await {
            Ok(v) => v,
            Err(kind) => {
                response.set(kind, "shadowsocks 2022: read response header");
                let _ = app_wr.shutdown().await;
                return;
            }
        };
        if !variable.is_empty() && app_wr.write_all(&variable).await.is_err() {
            return;
        }
        let mut rcounter = 2u64;
        while let Ok(body) = ss_chunk_decrypt(&mut rd, &dec, &mut rcounter).await {
            if app_wr.write_all(&body).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(failure.wrap(app))
}

// ---- Shadowsocks classic UDP (shadowaead clientPacketConn) ----

pub fn ss_udp_supported(method: &str) -> bool {
    ss_key_len(method).is_some() || ss_stream_params(method).is_some()
}

/// Per-packet salt + AEAD(socksaddr || payload) with zero nonce.
pub fn ss_udp_encode(
    method: &str,
    password: &str,
    dst: &common::UdpAddr,
    payload: &[u8],
) -> Result<Vec<u8>, CoreError> {
    common::addr::check_socks_host(&dst.host)?;
    if let Some((key_len, iv_len)) = ss_stream_params(method) {
        let master = evp_bytes_to_key(password, key_len);
        let iv = random_bytes(iv_len);
        let mut cipher = StreamCipher::new(method, &master, &iv, true);
        let mut plain = socksaddr(&dst.host, dst.port);
        plain.extend_from_slice(payload);
        cipher.apply(&mut plain);
        let mut out = iv;
        out.extend_from_slice(&plain);
        return Ok(out);
    }
    let key_len = ss_key_len(method)
        .ok_or_else(|| msg(format!("shadowsocks method {method} unimplemented")))?;
    let master = evp_bytes_to_key(password, key_len);
    let salt = random_bytes(key_len);
    let cipher = ss_cipher(method, &ss_subkey(&master, &salt, key_len));
    let mut plain = socksaddr(&dst.host, dst.port);
    plain.extend_from_slice(payload);
    let mut out = salt;
    out.extend_from_slice(&cipher.encrypt(&nonce(0, cipher.nonce_len()), &plain));
    Ok(out)
}

pub fn ss_udp_decode(
    method: &str,
    password: &str,
    packet: &[u8],
) -> Result<(common::UdpAddr, Vec<u8>), CoreError> {
    if let Some((key_len, iv_len)) = ss_stream_params(method) {
        if packet.len() < iv_len {
            return Err(msg("shadowsocks udp: packet too short"));
        }
        let master = evp_bytes_to_key(password, key_len);
        let mut cipher = StreamCipher::new(method, &master, &packet[..iv_len], false);
        let mut plain = packet[iv_len..].to_vec();
        cipher.apply(&mut plain);
        let (dst, used) = common::parse_socksaddr(&plain)?;
        return Ok((dst, plain[used..].to_vec()));
    }
    let key_len = ss_key_len(method)
        .ok_or_else(|| msg(format!("shadowsocks method {method} unimplemented")))?;
    if packet.len() < key_len {
        return Err(msg("shadowsocks udp: packet too short"));
    }
    let master = evp_bytes_to_key(password, key_len);
    let cipher = ss_cipher(method, &ss_subkey(&master, &packet[..key_len], key_len));
    let plain = cipher.decrypt(&nonce(0, cipher.nonce_len()), &packet[key_len..])?;
    let (dst, used) = common::parse_socksaddr(&plain)?;
    Ok((dst, plain[used..].to_vec()))
}

// ---- Shadowsocks server (sing-shadowsocks shadowaead /
// shadowaead_2022 server side, reversed from the client above) ----

/// Accept one shadowsocks TCP connection: try each password
/// (users), decrypt the first chunk, parse the socksaddr header.
/// Returns the plaintext stream (leftover included), target and
/// matched password index. Wrong password = decrypt failure for
/// every candidate, connection dropped (official behavior).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn shadowsocks_accept(
    stream: BoxStream,
    method: &str,
    passwords: &[String],
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, addr, used) = shadowsocks_accept_inner(stream, method, passwords).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), addr, used))
}

async fn shadowsocks_accept_inner(
    mut stream: BoxStream,
    method: &str,
    passwords: &[String],
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    if method == "none" {
        let mut buf = vec![0u8; 512];
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(msg("shadowsocks: empty connection"));
        }
        buf.truncate(n);
        let (dst, used) = common::parse_socksaddr(&buf)?;
        let leftover = buf[used..].to_vec();
        return Ok((prepend(leftover, stream), dst, 0));
    }
    if method.starts_with("2022-blake3-") {
        return shadowsocks2022_accept(stream, method, passwords).await;
    }
    let Some(key_len) = ss_key_len(method) else {
        return Err(msg(format!("shadowsocks method {method} unimplemented")));
    };
    let mut salt = vec![0u8; key_len];
    stream.read_exact(&mut salt).await?;
    // First chunk: len_ct(18) + body_ct. Read len with each key.
    let mut len_ct = [0u8; 18];
    stream.read_exact(&mut len_ct).await?;
    let mut matched: Option<(usize, Cipher, usize)> = None;
    for (index, password) in passwords.iter().enumerate() {
        let master = evp_bytes_to_key(password, key_len);
        let dec = ss_cipher(method, &ss_subkey(&master, &salt, key_len));
        if let Ok(len_pt) = dec.decrypt(&nonce(0, dec.nonce_len()), &len_ct) {
            let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            if len <= 0x3FFF {
                matched = Some((index, dec, len));
                break;
            }
        }
    }
    let (index, dec, first_len) =
        matched.ok_or_else(|| msg("shadowsocks: AEAD decrypt failed (bad password)"))?;
    let mut body_ct = vec![0u8; first_len + 16];
    stream.read_exact(&mut body_ct).await?;
    let first = dec.decrypt(&nonce(1, dec.nonce_len()), &body_ct)?;
    let (dst, used) = common::parse_socksaddr(&first)?;
    let leftover = first[used..].to_vec();

    // Response direction: own salt + chunk writer.
    let master = evp_bytes_to_key(&passwords[index], key_len);
    let resp_salt = random_bytes(key_len);
    let enc = ss_cipher(method, &ss_subkey(&master, &resp_salt, key_len));
    stream.write_all(&resp_salt).await?;

    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        if !leftover.is_empty() && app_wr.write_all(&leftover).await.is_err() {
            return;
        }
        let mut counter = 2u64;
        loop {
            let mut len_ct = [0u8; 18];
            if rd.read_exact(&mut len_ct).await.is_err() {
                break;
            }
            let Ok(len_pt) = dec.decrypt(&nonce(counter, dec.nonce_len()), &len_ct) else {
                break;
            };
            counter += 1;
            let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            if len > 0x3FFF {
                break;
            }
            let mut body_ct = vec![0u8; len + 16];
            if rd.read_exact(&mut body_ct).await.is_err() {
                break;
            }
            let Ok(body) = dec.decrypt(&nonce(counter, dec.nonce_len()), &body_ct) else {
                break;
            };
            counter += 1;
            if app_wr.write_all(&body).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        let mut counter = 0u64;
        let mut buf = [0u8; 0x3FFF];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    for chunk in buf[..n].chunks(0x3FFF) {
                        let len_ct = enc.encrypt(
                            &nonce(counter, enc.nonce_len()),
                            &(chunk.len() as u16).to_be_bytes(),
                        );
                        counter += 1;
                        let body_ct = enc.encrypt(&nonce(counter, enc.nonce_len()), chunk);
                        counter += 1;
                        if wr.write_all(&len_ct).await.is_err()
                            || wr.write_all(&body_ct).await.is_err()
                        {
                            return;
                        }
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    Ok((Box::pin(app), dst, index))
}

fn prepend(prefix: Vec<u8>, inner: BoxStream) -> BoxStream {
    crate::inbound::server::prefixed(prefix, inner)
}

async fn shadowsocks2022_accept(
    stream: BoxStream,
    method: &str,
    passwords: &[String],
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    shadowsocks2022_accept_timeout(
        stream,
        method,
        passwords,
        std::time::Duration::from_secs(10),
    )
    .await
}

pub(crate) async fn shadowsocks2022_accept_timeout(
    mut stream: BoxStream,
    method: &str,
    passwords: &[String],
    handshake_timeout: std::time::Duration,
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    // Server PSK is the first (identity) key; user PSKs follow in
    // the client list. With a single configured password the
    // client must present exactly it. Multi-user: each configured
    // password is tried as the session PSK (identity headers for
    // intermediate keys are consumed when present).
    let key_len = if method == "2022-blake3-aes-128-gcm" {
        16
    } else {
        32
    };
    // One deadline for the whole handshake (salt, fixed
    // header, variable header): a peer that authenticates
    // the fixed header then stalls the variable header must
    // not hold the accept task forever.
    let deadline = tokio::time::Instant::now() + handshake_timeout;
    let mut salt = vec![0u8; key_len];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut salt))
        .await
        .map_err(|_| msg("shadowsocks 2022: handshake timeout"))??;
    // Peek identity headers + fixed chunk: we must decide how
    // many identity headers precede the fixed chunk. Try 0..=8
    // headers against each password by buffering.
    let mut buffered: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    // Incremental: the client may send only the header and wait
    // for the response, so parse as soon as enough bytes arrive
    // instead of buffering a fixed amount.
    let mut found: Option<(usize, Cipher, usize, Vec<u8>)> = None;
    while found.is_none() {
        'outer: for (index, password) in passwords.iter().enumerate() {
            let Ok((_, psk_list, _)) = ss2022_psk_list(method, password) else {
                continue;
            };
            let last_psk = psk_list.last().unwrap().clone();
            let session_key = ss2022_session_key(&last_psk, &salt, key_len);
            let dec = ss2022_cipher(method, &session_key);
            for identity_count in 0..=8usize {
                let offset = identity_count * 16;
                // SIP022 fixed header: single AEAD of 11 bytes.
                if buffered.len() < offset + 11 + 16 {
                    continue;
                }
                let Ok(fixed) = dec.decrypt(&nonce(0, 12), &buffered[offset..offset + 11 + 16])
                else {
                    continue;
                };
                if fixed.len() != 11 || fixed[0] != 0 {
                    continue;
                }
                let epoch = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
                let now = runtime::unix_now_secs();
                if now.abs_diff(epoch) > 30 {
                    return Err(msg("shadowsocks 2022: bad timestamp"));
                }
                let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
                found = Some((index, dec, offset + 11 + 16, {
                    let mut v = Vec::new();
                    v.extend_from_slice(&(var_len as u16).to_be_bytes());
                    v
                }));
                break 'outer;
            }
        }
        if found.is_some() {
            break;
        }
        if buffered.len() > 16 * 8 + 27 + 4096 {
            break;
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buffered.extend_from_slice(&chunk[..n]),
        }
    }
    let (index, dec, mut consumed, var_len_bytes) =
        found.ok_or_else(|| msg("shadowsocks 2022: bad request header (bad password)"))?;
    let var_len = u16::from_be_bytes([var_len_bytes[0], var_len_bytes[1]]) as usize;
    // Variable header: single AEAD (nonce 1).
    let need = consumed + var_len + 16;
    while buffered.len() < need {
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| msg("shadowsocks 2022: handshake timeout"))??;
        if n == 0 {
            return Err(msg("shadowsocks 2022: truncated variable header"));
        }
        buffered.extend_from_slice(&chunk[..n]);
    }
    let variable = dec.decrypt(&nonce(1, 12), &buffered[consumed..consumed + var_len + 16])?;
    consumed += var_len + 16;
    let (dst, used) = common::parse_socksaddr(&variable)?;
    // variable: socksaddr + padding_len u16 + padding.
    if variable.len() < used + 2 {
        return Err(msg("shadowsocks 2022: short variable header"));
    }
    let padding_len = u16::from_be_bytes([variable[used], variable[used + 1]]) as usize;
    if used + 2 + padding_len > variable.len() {
        return Err(msg("shadowsocks 2022: bad padding length"));
    }
    let initial_payload = variable[used + 2 + padding_len..].to_vec();
    let leftover_cipher = buffered[consumed..].to_vec();

    // shadowaead_2022/service.go writeResponse is lazy. A failed dial
    // or a silent upstream must not generate a synthetic empty response.
    let (_, psk_list, _) = ss2022_psk_list(method, &passwords[index])?;
    let last_psk = psk_list.last().unwrap().clone();
    let method = method.to_owned();
    let stream = prepend(leftover_cipher, stream);
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        if !initial_payload.is_empty() && app_wr.write_all(&initial_payload).await.is_err() {
            return;
        }
        let mut rcounter = 2u64;
        loop {
            let Ok(body) = ss_chunk_decrypt(&mut rd, &dec, &mut rcounter).await else {
                break;
            };
            if app_wr.write_all(&body).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        let mut first = vec![0; 0x3fff];
        let Ok(n @ 1..) = app_rd.read(&mut first).await else {
            let _ = wr.shutdown().await;
            return;
        };
        let mut response = random_bytes(key_len);
        let enc = ss2022_cipher(&method, &ss2022_session_key(&last_psk, &response, key_len));
        let mut fixed = vec![1u8];
        fixed.extend_from_slice(&runtime::unix_now_secs().to_be_bytes());
        fixed.extend_from_slice(&salt);
        fixed.extend_from_slice(&(n as u16).to_be_bytes());
        response.extend_from_slice(&enc.encrypt(&nonce(0, 12), &fixed));
        response.extend_from_slice(&enc.encrypt(&nonce(1, 12), &first[..n]));
        if wr.write_all(&response).await.is_err() {
            return;
        }
        let mut counter = 2u64;
        let mut buf = first;

        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = ss_chunk_encrypt(&enc, &mut counter, &buf[..n]);
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    Ok((Box::pin(app), dst, index))
}

#[cfg(test)]
mod classic_client_tests {
    use super::*;

    async fn request_pair(
        method: &str,
        capacity: usize,
    ) -> (BoxStream, tokio::io::DuplexStream, Vec<u8>, Vec<u8>) {
        let target = Target {
            host: "127.0.0.1".into(),
            port: 8080,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        let password = format!("{:x?}", random_bytes(16));
        let master = evp_bytes_to_key(&password, ss_key_len(method).unwrap());
        let (wire, peer) = tokio::io::duplex(capacity);
        let app = shadowsocks_dial_inner(Box::pin(wire), method, &password, &target)
            .await
            .unwrap();
        (app, peer, master, socksaddr(&target.host, target.port))
    }

    #[tokio::test]
    async fn server_first_greeting_and_followup() {
        use tokio::time::{timeout, Duration};
        let target = Target {
            host: "127.0.0.1".into(),
            port: 8080,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        for method in [
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
        ] {
            let password =
                transport::stream::base64_encode(&random_bytes(if method.contains("128") {
                    16
                } else {
                    32
                }));
            let (wire, peer) = tokio::io::duplex(2048);
            // A buffered transport must flush both the initial address and
            // the first queued application write after a server-first read.
            let wire: BoxStream = if method == "aes-128-gcm" {
                Box::pin(tokio::io::BufWriter::new(wire))
            } else {
                Box::pin(wire)
            };
            let mut client = shadowsocks_dial(wire, method, &password, &target)
                .await
                .unwrap();
            let server = async {
                let (mut stream, addr, _) = shadowsocks_accept(Box::pin(peer), method, &[password])
                    .await
                    .unwrap();
                assert_eq!(addr, common::UdpAddr::new("127.0.0.1", 8080));
                stream.write_all(b"hello").await.unwrap();
                let mut ack = [0; 3];
                stream.read_exact(&mut ack).await.unwrap();
                assert_eq!(&ack, b"ack");
            };
            let app = async {
                let mut greeting = [0; 5];
                client.read_exact(&mut greeting).await.unwrap();
                assert_eq!(&greeting, b"hello");
                client.write_all(b"ack").await.unwrap();
            };
            timeout(Duration::from_secs(3), async { tokio::join!(server, app) })
                .await
                .expect(method);
        }
    }

    #[tokio::test]
    async fn empty_write_is_inert_and_early_payload_still_coalesces() {
        use tokio::time::{timeout, Duration};
        let (mut app, mut peer, _, addr) = request_pair("aes-128-gcm", 4096).await;
        peer.read_exact(&mut [0; 16]).await.unwrap();
        assert_eq!(app.write(&[]).await.unwrap(), 0);
        assert!(timeout(Duration::from_millis(20), app.read_u8())
            .await
            .is_err());
        assert!(timeout(Duration::from_millis(20), peer.read_u8())
            .await
            .is_err());
        app.write_all(b"first").await.unwrap();
        let mut frame = vec![0; addr.len() + 34 + 5];
        peer.read_exact(&mut frame).await.unwrap();
        assert!(timeout(Duration::from_millis(350), app.read_u8())
            .await
            .is_err());
        assert!(timeout(Duration::from_millis(20), peer.read_u8())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn classic_ready_request_needs_no_task_turn() {
        use tokio::io::AsyncRead;
        let (mut app, mut peer, _, addr) = request_pair("aes-128-gcm", 4096).await;
        let mut salt = [0; 16];
        peer.read_exact(&mut salt).await.unwrap();
        for n in [64, 256, 1024] {
            app.write_all(&vec![1; n]).await.unwrap();
            // No yield on the current-thread runtime between write and poll.
            let mut bytes = [0; 2048];
            let mut dst = tokio::io::ReadBuf::new(&mut bytes);
            std::future::poll_fn(|cx| {
                assert!(matches!(
                    std::pin::Pin::new(&mut peer).poll_read(cx, &mut dst),
                    std::task::Poll::Ready(Ok(()))
                ));
                std::task::Poll::Ready(())
            })
            .await;
            assert_eq!(
                dst.filled().len(),
                n + 34 + if n == 64 { addr.len() } else { 0 }
            );
        }
    }

    #[tokio::test]
    async fn classic_short_request_handoff_preserves_every_byte() {
        for method in [
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
        ] {
            let size = ss_key_len(method).unwrap();
            // Salt fills the wire, leaves seven bytes, or allows full writes.
            for capacity in [size, size + 7, 65536] {
                let (mut app, mut peer, master, mut expected) =
                    request_pair(method, capacity).await;
                for n in [0, 64, 2048, 2049, 0x4001, 1] {
                    let data = random_bytes(n);
                    app.write_all(&data).await.unwrap();
                    expected.extend_from_slice(&data);
                }
                app.shutdown().await.unwrap();
                let mut wire = Vec::new();
                tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    peer.read_to_end(&mut wire),
                )
                .await
                .unwrap()
                .unwrap();
                let (salt, mut records) = wire.split_at(size);
                let cipher = ss_cipher(method, &ss_subkey(&master, salt, size));
                let mut counter = 0;
                let mut open = |record: &[u8]| {
                    let plain = cipher
                        .decrypt(&nonce(counter, cipher.nonce_len()), record)
                        .unwrap();
                    counter += 1;
                    plain
                };
                let mut got = Vec::new();
                while !records.is_empty() {
                    let len = u16::from_be_bytes(open(&records[..18]).try_into().unwrap()) as usize;
                    assert!(len <= 0x3fff);
                    got.extend(open(&records[18..34 + len]));
                    records = &records[34 + len..];
                }
                assert_eq!(got, expected, "{method} capacity {capacity}");
            }
        }
    }

    #[tokio::test]
    async fn classic_bulk_first_write_and_tail_survive_backpressure() {
        for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let size = ss_key_len(method).unwrap();
            let (mut app, mut peer, master, mut first) = request_pair(method, size + 7).await;
            // Fill the application side before yielding. The address splits
            // the first read, and the tiny wire forces partial frame writes.
            let data = random_bytes(3 * 0x3fff + 23);
            app.write_all(&data).await.unwrap();
            app.shutdown().await.unwrap();
            let mut wire = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                peer.read_to_end(&mut wire),
            )
            .await
            .unwrap()
            .unwrap();
            let (salt, records) = wire.split_at(size);
            let cipher = ss_cipher(method, &ss_subkey(&master, salt, size));
            first.extend_from_slice(&data[..0x3fff]);
            let mut counter = 0;
            let mut expected = Vec::new();
            for chunk in first.chunks(0x3fff).chain(data[0x3fff..].chunks(0x3fff)) {
                expected.extend(ss_chunk_encrypt(&cipher, &mut counter, chunk));
            }
            assert_eq!(counter, 10);
            assert_eq!(records, expected, "{method}");
        }
    }

    #[test]
    fn classic_bulk_gcm_matches_wire_across_counter_carries() {
        for method in ["aes-128-gcm", "aes-256-gcm"] {
            let material = random_bytes(ss_key_len(method).unwrap());
            let reference = ss_cipher(method, &material);
            let ClassicClientCipher::Gcm(key) = ClassicClientCipher::new(method, &material) else {
                panic!("expected GCM");
            };
            let mut buf = vec![0xa5; 0x3fff + 34];
            for start in [0, 0xff, 0xffff, 0xffff_ffff, 0x0102_0304_0506_0708] {
                let mut counter = start;
                let mut expected_counter = start;
                for n in [0x3fff, 1, 0x3ffe, 2049, 2] {
                    let data = random_bytes(n);
                    buf[18..18 + n].copy_from_slice(&data);
                    let expected = ss_chunk_encrypt(&reference, &mut expected_counter, &data);
                    seal_ring_frame(&key, &mut counter, &mut buf[..n + 34]);
                    assert_eq!(counter, expected_counter);
                    assert_eq!(&buf[..n + 34], expected, "{method} {start} {n}");
                }
            }
        }
    }

    #[tokio::test]
    async fn classic_drop_still_finishes_request() {
        for n in [0, 64] {
            let (mut app, mut peer, master, mut expected) = request_pair("aes-128-gcm", 4096).await;
            let data = random_bytes(n);
            app.write_all(&data).await.unwrap();
            expected.extend(data);
            drop(app);
            let mut wire = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                peer.read_to_end(&mut wire),
            )
            .await
            .unwrap()
            .unwrap();
            let cipher = ss_cipher("aes-128-gcm", &ss_subkey(&master, &wire[..16], 16));
            assert_eq!(&wire[16..], ss_chunk_encrypt(&cipher, &mut 0, &expected));
        }
    }

    #[tokio::test]
    async fn classic_download_handles_short_reads_bursts_and_invalid_tail() {
        for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let target = Target {
                host: "127.0.0.1".into(),
                port: 8080,
                network: "tcp".into(),
                inbound: String::new(),
                meta: Default::default(),
            };
            let pass = format!("{:x?}", random_bytes(24));
            let size = ss_key_len(method).unwrap();
            let master = evp_bytes_to_key(&pass, size);
            let salt = random_bytes(size);
            let cipher = ss_cipher(method, &ss_subkey(&master, &salt, size));
            let mut counter = 0;
            let (wire, mut peer) = tokio::io::duplex(256 * 1024);
            let mut app = shadowsocks_dial(Box::pin(wire), method, &pass, &target)
                .await
                .unwrap();
            peer.write_all(&salt).await.unwrap();
            let first = ss_chunk_encrypt(&cipher, &mut counter, b"ok");
            peer.write_all(&first[..7]).await.unwrap();
            tokio::task::yield_now().await;
            peer.write_all(&first[7..]).await.unwrap();
            // A short response must not wait for another frame or for EOF.
            let mut prefix = [0; 2];
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                app.read_exact(&mut prefix),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&prefix, b"ok");

            let mut burst = Vec::new();
            let mut expected = Vec::new();
            for n in [1, 0x3fff, 31, 0x3fff, 0x3ffe, 0x3fff, 93, 0x3fff] {
                let plain = random_bytes(n);
                burst.extend(ss_chunk_encrypt(&cipher, &mut counter, &plain));
                expected.extend(plain);
            }
            let mut invalid = ss_chunk_encrypt(&cipher, &mut counter, b"invalid");
            *invalid.last_mut().unwrap() ^= 1;
            burst.extend(invalid);
            burst.extend(ss_chunk_encrypt(&cipher, &mut counter, b"unreachable"));
            peer.write_all(&burst).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut got = Vec::new();
            tokio::time::timeout(std::time::Duration::from_secs(3), app.read_to_end(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, expected, "{method}");
        }
    }

    #[tokio::test]
    async fn classic_fragmented_header_body_and_invalid_successor() {
        for method in [
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
        ] {
            let size = ss_key_len(method).unwrap();
            let (mut app, mut peer, master, _) = request_pair(method, 128 * 1024).await;
            let salt = random_bytes(size);
            let cipher = ss_cipher(method, &ss_subkey(&master, &salt, size));
            peer.write_all(&salt).await.unwrap();
            let mut counter = 0;
            let mut frame = |data: &[u8]| {
                let mut encoded = Vec::new();
                for part in [&(data.len() as u16).to_be_bytes()[..], data] {
                    encoded.extend(cipher.encrypt(&nonce(counter, cipher.nonce_len()), part));
                    counter += 1;
                }
                encoded
            };
            let mut wire = frame(b"");
            wire.extend(frame(b"one"));
            for byte in wire {
                peer.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            let mut got = [0; 3];
            tokio::time::timeout(std::time::Duration::from_secs(2), app.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&got, b"one");
            let tail = random_bytes(CLASSIC_MAX);
            let mut wire = frame(&tail);
            let mut bad = frame(b"hidden");
            bad[CLASSIC_HEADER - 1] ^= 1;
            wire.extend(bad);
            wire.extend(frame(b"later"));
            peer.write_all(&wire).await.unwrap();
            let mut plain = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                app.read_to_end(&mut plain),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(plain, tail, "{method}");
        }
    }

    #[tokio::test]
    async fn classic_queued_frames_wait_before_sealing_and_drain_in_order() {
        use tokio::io::AsyncWrite;
        let (mut app, mut peer, master, mut addr) = request_pair("aes-128-gcm", 23).await;
        // Salt and seven bytes of the first frame exhaust the carrier.
        app.write_all(b"start").await.unwrap();
        addr.extend_from_slice(b"start");
        let batch = vec![0x53; CLASSIC_BATCH];
        for _ in 0..4 {
            app.write_all(&batch).await.unwrap();
        }
        std::future::poll_fn(|cx| {
            assert!(std::pin::Pin::new(&mut app)
                .poll_write(cx, b"cancel")
                .is_pending());
            std::task::Poll::Ready(())
        })
        .await;

        let mut wire = Vec::new();
        let drain = async {
            peer.read_to_end(&mut wire).await.unwrap();
        };
        let finish = async {
            // Reuse a returned slot after a cancelled write, then drop with
            // outstanding frames. No counter may be consumed by cancellation.
            app.write_all(b"end").await.unwrap();
            drop(app);
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(drain, finish);
        })
        .await
        .unwrap();
        let (salt, body) = wire.split_at(16);
        let cipher = ss_cipher("aes-128-gcm", &ss_subkey(&master, salt, 16));
        let mut counter = 0;
        let mut expected = ss_chunk_encrypt(&cipher, &mut counter, &addr);
        for _ in 0..4 {
            for chunk in batch.chunks(CLASSIC_MAX) {
                expected.extend(ss_chunk_encrypt(&cipher, &mut counter, chunk));
            }
        }
        expected.extend(ss_chunk_encrypt(&cipher, &mut counter, b"end"));
        assert_eq!(body, expected);
    }

    #[tokio::test]
    async fn classic_full_batch_short_wire_then_drop() {
        for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let size = ss_key_len(method).unwrap();
            for spare in [0, 7, CLASSIC_HEADER + CLASSIC_MAX + CLASSIC_TAG + 3] {
                let (mut app, mut peer, master, mut addr) =
                    request_pair(method, size + spare).await;
                let payload = random_bytes(64 * 1024);
                // A full relay read is accepted once even if the wire stalls.
                assert_eq!(app.write(&payload).await.unwrap(), payload.len());
                drop(app);
                let mut wire = Vec::new();
                tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    peer.read_to_end(&mut wire),
                )
                .await
                .unwrap()
                .unwrap();
                let (salt, body) = wire.split_at(size);
                let cipher = ss_cipher(method, &ss_subkey(&master, salt, size));
                addr.extend_from_slice(&payload[..CLASSIC_MAX]);
                let mut counter = 0;
                let mut expected = Vec::new();
                for chunk in addr
                    .chunks(CLASSIC_MAX)
                    .chain(payload[CLASSIC_MAX..].chunks(CLASSIC_MAX))
                {
                    expected.extend(ss_chunk_encrypt(&cipher, &mut counter, chunk));
                }
                assert_eq!(expected, body, "{method} {spare}");
            }
        }
    }

    #[test]
    fn client_records_match_existing_cipher() {
        for method in [
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
        ] {
            let key = random_bytes(ss_key_len(method).unwrap());
            let old = ss_cipher(method, &key);
            let new = ClassicClientCipher::new(method, &key);
            assert_eq!(new.nonce_len(), old.nonce_len());
            assert_eq!(
                matches!(new, ClassicClientCipher::Gcm(_)),
                matches!(method, "aes-128-gcm" | "aes-256-gcm")
            );
            for (index, size) in [0, 1, 2, 15, 16, 17, 512, 4096, 0x3ffe, 0x3fff]
                .into_iter()
                .enumerate()
            {
                let body: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
                let length = (size as u16).to_be_bytes();
                let start = [
                    0,
                    2,
                    254,
                    256,
                    65534,
                    65536,
                    1 << 32,
                    1 << 40,
                    1 << 56,
                    u64::MAX - 1,
                ][index];
                for (counter, plain) in [(start, &length[..]), (start + 1, &body[..])] {
                    let iv = nonce(counter, old.nonce_len());
                    let expected = old.encrypt(&iv, plain);
                    let actual = new.encrypt(&iv, plain);
                    assert_eq!(actual, expected, "{method} record {index}");
                    assert_eq!(new.decrypt(&iv, &expected).unwrap(), plain);
                    assert_eq!(old.decrypt(&iv, &actual).unwrap(), plain);
                }
            }
        }
    }

    #[test]
    fn client_gcm_rejects_incomplete_or_invalid_records() {
        for method in ["aes-128-gcm", "aes-256-gcm"] {
            let key = random_bytes(ss_key_len(method).unwrap());
            let old = ss_cipher(method, &key);
            let new = ClassicClientCipher::new(method, &key);
            for (i, n) in [2, 16383].into_iter().enumerate() {
                let iv = nonce(i as u64, old.nonce_len());
                let mut record = old.encrypt(&iv, &vec![17; n]);
                for end in [0, 15, record.len() - 1] {
                    let err = new.decrypt(&iv, &record[..end]).unwrap_err();
                    assert_eq!(err.to_string(), "shadowsocks: AEAD decrypt failed");
                }
                *record.last_mut().unwrap() ^= 1;
                assert!(old.decrypt(&iv, &record).is_err());
                assert!(new.decrypt(&iv, &record).is_err());
            }
        }
    }
}
