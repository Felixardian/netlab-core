//! Split from `ikev2.rs` (layout batch 4, pure move).

use super::*;

// ---- HMAC-SHA256 / prf / prf+ (RFC 7296 §2.13) ----

pub(super) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = Sha256::digest(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    Sha256::digest(&outer).into()
}

pub(super) fn prf(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256(key, data)
}

pub(super) fn prf_plus(key: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        let mut data = previous.clone();
        data.extend_from_slice(seed);
        data.push(counter);
        previous = prf(key, &data).to_vec();
        out.extend_from_slice(&previous);
        counter += 1;
    }
    out.truncate(length);
    out
}

// ---- AES-CBC (RFC 3602) ----

pub(super) fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    assert!(plain.len().is_multiple_of(16));
    let mut out = Vec::with_capacity(plain.len());
    let mut previous = *iv;
    for chunk in plain.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ previous[i];
        }
        let mut block = aes::Block::from(block);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
            _ => aes::Aes256::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
        }
        previous = block.into();
        out.extend_from_slice(&previous);
    }
    out
}

pub(super) fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], cipher: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{BlockDecrypt, KeyInit};
    if cipher.is_empty() || !cipher.len().is_multiple_of(16) {
        return None;
    }
    let mut out = Vec::with_capacity(cipher.len());
    let mut previous = *iv;
    for chunk in cipher.as_chunks::<16>().0 {
        let mut block = *aes::Block::from_slice(chunk);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .unwrap()
                .decrypt_block(&mut block),
            _ => aes::Aes256::new_from_slice(key)
                .unwrap()
                .decrypt_block(&mut block),
        }
        for i in 0..16 {
            out.push(block[i] ^ previous[i]);
        }
        previous = *chunk;
    }
    Some(out)
}

/// HMAC-SHA2-256 truncated to 128 bits
/// (AUTH_HMAC_SHA2_256_128, RFC 4868).
pub(super) fn hmac_sha256_128(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut data = Vec::new();
    for part in parts {
        data.extend_from_slice(part);
    }
    let full = hmac_sha256(key, &data);
    full[..16].try_into().unwrap()
}

// ---- DH ----

pub(super) struct DhKeypair {
    pub(super) public: Vec<u8>,
    pub(super) secret: DhSecret,
}

pub(super) enum DhSecret {
    X25519(x25519_dalek::StaticSecret),
    P256(p256::SecretKey),
    Modp {
        group: u16,
        exponent: num_bigint::BigUint,
    },
}

pub(super) fn dh_generate(group: u16) -> Result<DhKeypair, CoreError> {
    match group {
        DH_CURVE25519 => {
            let secret = x25519_dalek::StaticSecret::from(
                <[u8; 32]>::try_from(random_bytes(32).as_slice()).unwrap(),
            );
            let public = x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec();
            Ok(DhKeypair {
                public,
                secret: DhSecret::X25519(secret),
            })
        }
        DH_P256 => {
            let secret = p256::SecretKey::from_slice(&random_bytes(32))
                .map_err(|e| msg(format!("ikev2: p256 key: {e}")))?;
            let point = secret.public_key().to_encoded_point(false);
            let public = point.as_bytes()[1..].to_vec(); // x||y, no 0x04
            Ok(DhKeypair {
                public,
                secret: DhSecret::P256(secret),
            })
        }
        DH_MODP2048 | DH_MODP3072 => {
            let prime = modp_prime(group).unwrap();
            let size = (prime.bits() as usize).div_ceil(8);
            // 256-bit private exponent (RFC 7296 §2.4: at
            // least half the key strength; 256 bits exceeds
            // the ~112/128-bit MODP security level).
            let mut exponent_bytes = random_bytes(32);
            exponent_bytes[0] |= 0x80;
            let exponent = num_bigint::BigUint::from_bytes_be(&exponent_bytes);
            let public = num_bigint::BigUint::from(2u32).modpow(&exponent, &prime);
            let mut public_bytes = public.to_bytes_be();
            if public_bytes.len() < size {
                let mut padded = vec![0u8; size - public_bytes.len()];
                padded.append(&mut public_bytes);
                public_bytes = padded;
            }
            Ok(DhKeypair {
                public: public_bytes,
                secret: DhSecret::Modp { group, exponent },
            })
        }
        other => Err(msg(format!("ikev2: DH group {other} unimplemented"))),
    }
}

pub(super) fn dh_shared(keypair: &DhKeypair, peer_public: &[u8]) -> Result<Vec<u8>, CoreError> {
    match &keypair.secret {
        DhSecret::X25519(secret) => {
            let peer: [u8; 32] = peer_public
                .try_into()
                .map_err(|_| msg("ikev2: invalid Curve25519 public key length"))?;
            let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
            if shared.as_bytes().iter().all(|b| *b == 0) {
                return Err(msg("ikev2: all-zero Curve25519 shared secret"));
            }
            Ok(shared.as_bytes().to_vec())
        }
        DhSecret::P256(secret) => {
            if peer_public.len() != 64 {
                return Err(msg("ikev2: invalid P-256 public key length"));
            }
            let mut encoded = vec![0x04];
            encoded.extend_from_slice(peer_public);
            let peer = p256::PublicKey::from_sec1_bytes(&encoded)
                .map_err(|e| msg(format!("ikev2: invalid P-256 public key: {e}")))?;
            let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
            // RFC 5903 §2.2: IKEv2 ECP DH shared secret is the
            // x coordinate only (32 bytes for P-256), unlike the
            // x||y form used for the KE public value.
            Ok(shared.raw_secret_bytes().as_slice().to_vec())
        }
        DhSecret::Modp { group, exponent } => {
            let prime = modp_prime(*group).unwrap();
            let size = (prime.bits() as usize).div_ceil(8);
            if peer_public.len() != size {
                return Err(msg("ikev2: invalid MODP public key length"));
            }
            let peer = num_bigint::BigUint::from_bytes_be(peer_public);
            if peer < num_bigint::BigUint::from(2u32) || peer >= &prime - 1u32 {
                return Err(msg("ikev2: MODP public key out of range"));
            }
            let shared = peer.modpow(exponent, &prime);
            let mut shared_bytes = shared.to_bytes_be();
            if shared_bytes.len() < size {
                let mut padded = vec![0u8; size - shared_bytes.len()];
                padded.append(&mut shared_bytes);
                shared_bytes = padded;
            }
            Ok(shared_bytes)
        }
    }
}
