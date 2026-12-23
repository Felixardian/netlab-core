//! Split from `openvpn.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- Cipher / auth ----

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Cipher {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
}

impl Cipher {
    pub(super) fn parse(name: &str) -> Result<Cipher, CoreError> {
        match name.to_ascii_uppercase().as_str() {
            "AES-128-GCM" => Ok(Cipher::Aes128Gcm),
            "AES-192-GCM" => Ok(Cipher::Aes192Gcm),
            "AES-256-GCM" => Ok(Cipher::Aes256Gcm),
            "CHACHA20-POLY1305" => Ok(Cipher::ChaCha20Poly1305),
            "AES-128-CBC" => Ok(Cipher::Aes128Cbc),
            "AES-192-CBC" => Ok(Cipher::Aes192Cbc),
            "AES-256-CBC" => Ok(Cipher::Aes256Cbc),
            other => Err(msg(format!("openvpn: cipher {other} unimplemented"))),
        }
    }
    pub(super) fn name(&self) -> &'static str {
        match self {
            Cipher::Aes128Gcm => "AES-128-GCM",
            Cipher::Aes192Gcm => "AES-192-GCM",
            Cipher::Aes256Gcm => "AES-256-GCM",
            Cipher::ChaCha20Poly1305 => "CHACHA20-POLY1305",
            Cipher::Aes128Cbc => "AES-128-CBC",
            Cipher::Aes192Cbc => "AES-192-CBC",
            Cipher::Aes256Cbc => "AES-256-CBC",
        }
    }
    pub(super) fn key_len(&self) -> usize {
        match self {
            Cipher::Aes128Gcm | Cipher::Aes128Cbc => 16,
            Cipher::Aes192Gcm | Cipher::Aes192Cbc => 24,
            Cipher::Aes256Gcm | Cipher::ChaCha20Poly1305 | Cipher::Aes256Cbc => 32,
        }
    }
    pub(super) fn is_aead(&self) -> bool {
        matches!(
            self,
            Cipher::Aes128Gcm | Cipher::Aes192Gcm | Cipher::Aes256Gcm | Cipher::ChaCha20Poly1305
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Auth {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    None,
}

impl Auth {
    pub(super) fn parse(name: &str) -> Result<Auth, CoreError> {
        match name.to_ascii_uppercase().as_str() {
            "" | "SHA1" => Ok(Auth::Sha1),
            "SHA256" => Ok(Auth::Sha256),
            "SHA384" => Ok(Auth::Sha384),
            "SHA512" => Ok(Auth::Sha512),
            "NONE" => Ok(Auth::None),
            other => Err(msg(format!("openvpn: auth {other} unimplemented"))),
        }
    }
    pub(super) fn digest_len(&self) -> usize {
        match self {
            Auth::Sha1 => 20,
            Auth::Sha256 => 32,
            Auth::Sha384 => 48,
            Auth::Sha512 => 64,
            Auth::None => 0,
        }
    }
    pub(super) fn hmac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        fn hmac<D: sha2::Digest>(key: &[u8], data: &[u8], block: usize) -> Vec<u8> {
            let mut key_block = vec![0u8; block];
            if key.len() > block {
                let digest = D::digest(key);
                key_block[..digest.len()].copy_from_slice(&digest);
            } else {
                key_block[..key.len()].copy_from_slice(key);
            }
            let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
            inner.extend_from_slice(data);
            let inner_hash = D::digest(&inner);
            let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
            outer.extend_from_slice(&inner_hash);
            D::digest(&outer).to_vec()
        }
        match self {
            Auth::Sha1 => hmac::<sha1::Sha1>(key, data, 64),
            Auth::Sha256 => hmac::<sha2::Sha256>(key, data, 64),
            Auth::Sha384 => hmac::<sha2::Sha384>(key, data, 128),
            Auth::Sha512 => hmac::<sha2::Sha512>(key, data, 128),
            Auth::None => Vec::new(),
        }
    }
}

// ---- AES block helpers ----

pub(super) fn aes_encrypt_block(key: &[u8], block: &mut [u8; 16]) {
    match key.len() {
        16 => aes::Aes128::new(key.into()).encrypt_block(block.into()),
        24 => aes::Aes192::new(key.into()).encrypt_block(block.into()),
        _ => aes::Aes256::new(key.into()).encrypt_block(block.into()),
    }
}

pub(super) fn aes_decrypt_block(key: &[u8], block: &mut [u8; 16]) {
    match key.len() {
        16 => aes::Aes128::new(key.into()).decrypt_block(block.into()),
        24 => aes::Aes192::new(key.into()).decrypt_block(block.into()),
        _ => aes::Aes256::new(key.into()).decrypt_block(block.into()),
    }
}

pub(super) fn cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let pad = 16 - (plain.len() % 16);
    let mut data = plain.to_vec();
    data.extend(std::iter::repeat_n(pad as u8, pad));
    let mut previous = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ previous[i];
        }
        aes_encrypt_block(key, &mut block);
        out.extend_from_slice(&block);
        previous = block;
    }
    out
}

pub(super) fn cbc_decrypt(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return None;
    }
    let mut previous = *iv;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.as_chunks::<16>().0 {
        let mut block: [u8; 16] = *chunk;
        let cipher_block = block;
        aes_decrypt_block(key, &mut block);
        for i in 0..16 {
            out.push(block[i] ^ previous[i]);
        }
        previous = cipher_block;
    }
    let pad = *out.last()? as usize;
    if pad == 0 || pad > 16 || pad > out.len() {
        return None;
    }
    if out[out.len() - pad..].iter().any(|b| *b != pad as u8) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

pub(super) fn ctr_crypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter = u128::from_be_bytes(*iv);
    for chunk in data.chunks(16) {
        let mut block = counter.to_be_bytes();
        aes_encrypt_block(key, &mut block);
        for (i, byte) in chunk.iter().enumerate() {
            out.push(byte ^ block[i]);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

pub(super) fn aead_encrypt(
    cipher: Cipher,
    key: &[u8],
    nonce: &[u8; 12],
    plain: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    match cipher {
        Cipher::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(
                aes_gcm::Nonce::from_slice(nonce),
                AeadPayload { msg: plain, aad },
            )
            .unwrap(),
        Cipher::Aes192Gcm => {
            aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aes::cipher::typenum::U12>::new_from_slice(key)
                .unwrap()
                .encrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    AeadPayload { msg: plain, aad },
                )
                .unwrap()
        }
        Cipher::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(
                aes_gcm::Nonce::from_slice(nonce),
                AeadPayload { msg: plain, aad },
            )
            .unwrap(),
        Cipher::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .encrypt(
                ChaChaNonce::from_slice(nonce),
                chacha20poly1305::aead::Payload { msg: plain, aad },
            )
            .unwrap(),
        _ => unreachable!(),
    }
}

pub(super) fn aead_decrypt(
    cipher: Cipher,
    key: &[u8],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    match cipher {
        Cipher::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
            .unwrap()
            .decrypt(
                aes_gcm::Nonce::from_slice(nonce),
                AeadPayload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok(),
        Cipher::Aes192Gcm => {
            aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aes::cipher::typenum::U12>::new_from_slice(key)
                .unwrap()
                .decrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    AeadPayload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .ok()
        }
        Cipher::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
            .unwrap()
            .decrypt(
                aes_gcm::Nonce::from_slice(nonce),
                AeadPayload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok(),
        Cipher::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .decrypt(
                ChaChaNonce::from_slice(nonce),
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok(),
        _ => None,
    }
}
