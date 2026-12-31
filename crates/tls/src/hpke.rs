//! HPKE base mode (RFC 9180) for ECH: DHKEM(X25519,
//! HKDF-SHA256), DHKEM(P-256, HKDF-SHA256) and DHKEM(P-384,
//! HKDF-SHA384) with HKDF-SHA256/SHA384 and AES-128/256-GCM /
//! ChaCha20Poly1305, implementing rustls's `Hpke` trait (the
//! ring provider ships no HPKE suites; only aws-lc-rs does).
//! HKDF-SHA512 suites are not implemented; ECH configs
//! offering only those error explicitly at config selection.

use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;

const KEM_X25519: u16 = 0x0020;
const KEM_P256: u16 = 0x0010;
const KEM_P384: u16 = 0x0011;
const KDF_SHA256: u16 = 0x0001;
const KDF_SHA384: u16 = 0x0002;

fn unsupported(what: &str, id: u16) -> rustls::Error {
    rustls::Error::General(format!("hpke: unsupported {what} {id:#06x}"))
}

/// KDF bound to a KEM (RFC 9180 Table 2). Unknown KEM is an
/// explicit error (116), never a silent X25519/SHA256 default.
fn kem_kdf(kem_id: u16) -> Result<u16, rustls::Error> {
    match kem_id {
        KEM_X25519 | KEM_P256 => Ok(KDF_SHA256),
        KEM_P384 => Ok(KDF_SHA384),
        other => Err(unsupported("kem", other)),
    }
}

fn check_kdf(kdf_id: u16) -> Result<(), rustls::Error> {
    match kdf_id {
        KDF_SHA256 | KDF_SHA384 => Ok(()),
        other => Err(unsupported("kdf", other)),
    }
}

fn check_aead(aead_id: u16) -> Result<(), rustls::Error> {
    match aead_id {
        0x0001..=0x0003 => Ok(()),
        other => Err(unsupported("aead", other)),
    }
}

// Callers validate kdf via check_kdf/kem_kdf first; the
// match is exhaustive over supported ids with no default.
fn hash_len(kdf_id: u16) -> usize {
    match kdf_id {
        KDF_SHA384 => 48,
        KDF_SHA256 => 32,
        other => unreachable!("unvalidated hpke kdf {other:#06x}"),
    }
}

fn hmac(kdf_id: u16, key: &[u8], data: &[u8]) -> Vec<u8> {
    match kdf_id {
        KDF_SHA384 => crate::tls13::hmac::<sha2::Sha384>(key, data, 128),
        KDF_SHA256 => crate::tls13::hmac::<sha2::Sha256>(key, data, 64),
        other => unreachable!("unvalidated hpke kdf {other:#06x}"),
    }
}

fn hkdf_extract(kdf_id: u16, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if salt.is_empty() {
        hmac(kdf_id, &vec![0u8; hash_len(kdf_id)], ikm)
    } else {
        hmac(kdf_id, salt, ikm)
    }
}

fn hkdf_expand(kdf_id: u16, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut data = t.clone();
        data.extend_from_slice(info);
        data.push(counter);
        t = hmac(kdf_id, prk, &data);
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(len);
    out
}

fn suite_id_kem(kem_id: u16) -> Vec<u8> {
    let mut id = b"KEM".to_vec();
    id.extend_from_slice(&kem_id.to_be_bytes());
    id
}

fn suite_id_hpke(kem_id: u16, kdf_id: u16, aead_id: u16) -> Vec<u8> {
    let mut id = b"HPKE".to_vec();
    id.extend_from_slice(&kem_id.to_be_bytes());
    id.extend_from_slice(&kdf_id.to_be_bytes());
    id.extend_from_slice(&aead_id.to_be_bytes());
    id
}

fn labeled_extract(kdf_id: u16, suite_id: &[u8], salt: &[u8], label: &str, ikm: &[u8]) -> Vec<u8> {
    let mut data = b"HPKE-v1".to_vec();
    data.extend_from_slice(suite_id);
    data.extend_from_slice(label.as_bytes());
    data.extend_from_slice(ikm);
    hkdf_extract(kdf_id, salt, &data)
}

fn labeled_expand(
    kdf_id: u16,
    suite_id: &[u8],
    prk: &[u8],
    label: &str,
    info: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut data = (len as u16).to_be_bytes().to_vec();
    data.extend_from_slice(b"HPKE-v1");
    data.extend_from_slice(suite_id);
    data.extend_from_slice(label.as_bytes());
    data.extend_from_slice(info);
    hkdf_expand(kdf_id, prk, &data, len)
}

/// DHKEM ExtractAndExpand (RFC 9180 §4.1).
fn extract_and_expand(
    kem_id: u16,
    dh: &[u8],
    kem_context: &[u8],
) -> Result<Vec<u8>, rustls::Error> {
    let kdf_id = kem_kdf(kem_id)?;
    let suite_id = suite_id_kem(kem_id);
    let eae_prk = labeled_extract(kdf_id, &suite_id, &[], "eae_prk", dh);
    // Nsecret = hash length for all three KEMs.
    Ok(labeled_expand(
        kdf_id,
        &suite_id,
        &eae_prk,
        "shared_secret",
        kem_context,
        hash_len(kdf_id),
    ))
}

fn derive_key_pair(kem_id: u16, ikm: &[u8]) -> Result<(Vec<u8>, Vec<u8>), rustls::Error> {
    let kdf_id = kem_kdf(kem_id)?;
    let suite_id = suite_id_kem(kem_id);
    let dkp_prk = labeled_extract(kdf_id, &suite_id, &[], "dkp_prk", ikm);
    if kem_id == KEM_P384 {
        // RFC 9180 §7.1.3 DeriveKeyPair for P-384.
        const ORDER: [u8; 48] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81,
            0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec,
            0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
        ];
        for counter in 0u8..=255 {
            let candidate =
                labeled_expand(kdf_id, &suite_id, &dkp_prk, "candidate", &[counter], 48);
            if candidate.iter().all(|b| *b == 0) || candidate.as_slice() >= ORDER.as_slice() {
                continue;
            }
            let secret = p384::SecretKey::from_slice(&candidate).expect("valid scalar");
            use p384::elliptic_curve::sec1::ToSec1Point;
            let pk = secret.public_key().to_sec1_point(false);
            return Ok((candidate, pk.as_bytes().to_vec()));
        }
        unreachable!("P-384 DeriveKeyPair counter exhausted");
    }
    if kem_id == KEM_P256 {
        // RFC 9180 §7.1.3 DeriveKeyPair for P-256: rejection
        // sampling with a counter byte.
        const ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x51,
        ];
        for counter in 0u8..=255 {
            let candidate =
                labeled_expand(kdf_id, &suite_id, &dkp_prk, "candidate", &[counter], 32);
            if candidate.iter().all(|b| *b == 0) || candidate.as_slice() >= ORDER.as_slice() {
                continue;
            }
            let secret = p256::SecretKey::from_slice(&candidate).expect("valid scalar");
            use p256::elliptic_curve::sec1::ToSec1Point;
            let pk = secret.public_key().to_sec1_point(false);
            return Ok((candidate, pk.as_bytes().to_vec()));
        }
        unreachable!("P-256 DeriveKeyPair counter exhausted");
    }
    if kem_id != KEM_X25519 {
        return Err(unsupported("kem", kem_id));
    }
    // RFC 9180 §7.1.2 DeriveKeyPair for X25519.
    let sk = labeled_expand(kdf_id, &suite_id, &dkp_prk, "sk", &[], 32);
    let secret =
        x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(sk.as_slice()).expect("32 bytes"));
    let pk = x25519_dalek::PublicKey::from(&secret);
    Ok((sk, pk.to_bytes().to_vec()))
}

fn dh(kem_id: u16, sk: &[u8], pk: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    if kem_id == KEM_P384 {
        let secret = p384::SecretKey::from_slice(sk)
            .map_err(|_| rustls::Error::General("hpke: bad secret key".into()))?;
        let peer = p384::PublicKey::from_sec1_bytes(pk)
            .map_err(|_| rustls::Error::General("hpke: bad public key".into()))?;
        let shared = p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
        return Ok(shared.raw_secret_bytes().as_slice().to_vec());
    }
    if kem_id == KEM_P256 {
        let secret = p256::SecretKey::from_slice(sk)
            .map_err(|_| rustls::Error::General("hpke: bad secret key".into()))?;
        let peer = p256::PublicKey::from_sec1_bytes(pk)
            .map_err(|_| rustls::Error::General("hpke: bad public key".into()))?;
        let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
        return Ok(shared.raw_secret_bytes().as_slice().to_vec());
    }
    if kem_id != KEM_X25519 {
        return Err(unsupported("kem", kem_id));
    }
    let sk: [u8; 32] = sk
        .try_into()
        .map_err(|_| rustls::Error::General("hpke: bad secret key".into()))?;
    let pk: [u8; 32] = pk
        .try_into()
        .map_err(|_| rustls::Error::General("hpke: bad public key".into()))?;
    let secret = x25519_dalek::StaticSecret::from(sk);
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(pk));
    // 117: reject all-zero shared secret (low-order peer
    // public key, RFC 9180 7.1.2 / RFC 7748 6.1).
    // was_contributory() is the constant-time check.
    if !shared.was_contributory() {
        return Err(rustls::Error::General(
            "hpke: x25519 low-order public key".into(),
        ));
    }
    Ok(shared.as_bytes().to_vec())
}

pub(crate) fn public_from_secret(kem_id: u16, sk: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    if kem_id == KEM_P384 {
        let secret = p384::SecretKey::from_slice(sk)
            .map_err(|_| rustls::Error::General("hpke: bad secret key".into()))?;
        use p384::elliptic_curve::sec1::ToSec1Point;
        return Ok(secret.public_key().to_sec1_point(false).as_bytes().to_vec());
    }
    if kem_id == KEM_P256 {
        let secret = p256::SecretKey::from_slice(sk)
            .map_err(|_| rustls::Error::General("hpke: bad secret key".into()))?;
        use p256::elliptic_curve::sec1::ToSec1Point;
        return Ok(secret.public_key().to_sec1_point(false).as_bytes().to_vec());
    }
    if kem_id != KEM_X25519 {
        return Err(unsupported("kem", kem_id));
    }
    let sk: [u8; 32] = sk
        .try_into()
        .map_err(|_| rustls::Error::General("hpke: bad secret key".into()))?;
    Ok(
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(sk))
            .as_bytes()
            .to_vec(),
    )
}

struct Context {
    aead_id: u16,
    key: Vec<u8>,
    base_nonce: Vec<u8>,
    seq: u64,
}

impl Context {
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&self.base_nonce);
        for (i, b) in self.seq.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        nonce
    }
    fn crypt(&mut self, aad: &[u8], data: &[u8], encrypt: bool) -> Result<Vec<u8>, rustls::Error> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let nonce = self.nonce();
        self.seq += 1;
        let payload = Payload { msg: data, aad };
        let result = match self.aead_id {
            0x0002 => {
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(&self.key)
                    .map_err(|_| rustls::Error::General("hpke: bad key".into()))?;
                if encrypt {
                    cipher.encrypt((&nonce).into(), payload)
                } else {
                    cipher.decrypt((&nonce).into(), payload)
                }
            }
            0x0001 => {
                let cipher = aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                    .map_err(|_| rustls::Error::General("hpke: bad key".into()))?;
                if encrypt {
                    cipher.encrypt((&nonce).into(), payload)
                } else {
                    cipher.decrypt((&nonce).into(), payload)
                }
            }
            0x0003 => {
                let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| rustls::Error::General("hpke: bad key".into()))?;
                if encrypt {
                    cipher.encrypt((&nonce).into(), payload)
                } else {
                    cipher.decrypt((&nonce).into(), payload)
                }
            }
            _ => return Err(rustls::Error::General("hpke: unsupported aead".into())),
        };
        result.map_err(|_| rustls::Error::General("hpke: aead failure".into()))
    }
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpkeContext").finish_non_exhaustive()
    }
}

impl HpkeSealer for Context {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.crypt(aad, plaintext, true)
    }
}

impl HpkeOpener for Context {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.crypt(aad, ciphertext, false)
    }
}

/// KeySchedule base mode (RFC 9180 §5.1).
fn key_schedule(
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<Context, rustls::Error> {
    kem_kdf(kem_id)?;
    check_kdf(kdf_id)?;
    check_aead(aead_id)?;
    let suite_id = suite_id_hpke(kem_id, kdf_id, aead_id);
    let psk_id_hash = labeled_extract(kdf_id, &suite_id, &[], "psk_id_hash", &[]);
    let info_hash = labeled_extract(kdf_id, &suite_id, &[], "info_hash", info);
    let mut context = vec![0u8]; // mode_base
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    let secret = labeled_extract(kdf_id, &suite_id, shared_secret, "secret", &[]);
    let key_len = match aead_id {
        0x0001 => 16,
        0x0002 | 0x0003 => 32,
        other => return Err(unsupported("aead", other)),
    };
    let key = labeled_expand(kdf_id, &suite_id, &secret, "key", &context, key_len);
    let base_nonce = labeled_expand(kdf_id, &suite_id, &secret, "base_nonce", &context, 12);
    Ok(Context {
        aead_id,
        key,
        base_nonce,
        seq: 0,
    })
}

#[derive(Debug)]
pub struct HpkeImpl {
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
}

pub static HPKE_AES128: HpkeImpl = HpkeImpl {
    kem_id: KEM_X25519,
    kdf_id: KDF_SHA256,
    aead_id: 0x0001,
};
pub static HPKE_AES256: HpkeImpl = HpkeImpl {
    kem_id: KEM_X25519,
    kdf_id: KDF_SHA256,
    aead_id: 0x0002,
};
pub static HPKE_CHACHA: HpkeImpl = HpkeImpl {
    kem_id: KEM_X25519,
    kdf_id: KDF_SHA256,
    aead_id: 0x0003,
};
pub static HPKE_P256_AES128: HpkeImpl = HpkeImpl {
    kem_id: KEM_P256,
    kdf_id: KDF_SHA256,
    aead_id: 0x0001,
};
pub static HPKE_P256_AES256: HpkeImpl = HpkeImpl {
    kem_id: KEM_P256,
    kdf_id: KDF_SHA256,
    aead_id: 0x0002,
};
pub static HPKE_P256_CHACHA: HpkeImpl = HpkeImpl {
    kem_id: KEM_P256,
    kdf_id: KDF_SHA256,
    aead_id: 0x0003,
};
pub static HPKE_P384_AES128: HpkeImpl = HpkeImpl {
    kem_id: KEM_P384,
    kdf_id: KDF_SHA384,
    aead_id: 0x0001,
};
pub static HPKE_P384_AES256: HpkeImpl = HpkeImpl {
    kem_id: KEM_P384,
    kdf_id: KDF_SHA384,
    aead_id: 0x0002,
};
pub static HPKE_P384_CHACHA: HpkeImpl = HpkeImpl {
    kem_id: KEM_P384,
    kdf_id: KDF_SHA384,
    aead_id: 0x0003,
};
pub static ALL_SUITES: &[&dyn Hpke] = &[
    &HPKE_AES128,
    &HPKE_AES256,
    &HPKE_CHACHA,
    &HPKE_P256_AES128,
    &HPKE_P256_AES256,
    &HPKE_P256_CHACHA,
    &HPKE_P384_AES128,
    &HPKE_P384_AES256,
    &HPKE_P384_CHACHA,
];

impl HpkeImpl {
    fn encap(
        &self,
        pub_key: &HpkePublicKey,
        ephemeral_ikm: Option<&[u8]>,
    ) -> Result<(Vec<u8>, Vec<u8>), rustls::Error> {
        let pk_r = pub_key.0.as_slice();
        let (sk_e, pk_e) = match ephemeral_ikm {
            Some(ikm) => derive_key_pair(self.kem_id, ikm)?,
            None => {
                let mut ikm = vec![0u8; 32];
                getrandom::fill(&mut ikm).expect("getrandom");
                derive_key_pair(self.kem_id, &ikm)?
            }
        };
        let dh = dh(self.kem_id, &sk_e, pk_r)?;
        let mut kem_context = pk_e.clone();
        kem_context.extend_from_slice(pk_r);
        let shared = extract_and_expand(self.kem_id, &dh, &kem_context)?;
        Ok((pk_e, shared))
    }

    fn decap(
        &self,
        enc: &EncapsulatedSecret,
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, rustls::Error> {
        let pk_e = enc.0.as_slice();
        let sk_r = secret_key.secret_bytes();
        let pk_r = public_from_secret(self.kem_id, sk_r)?;
        let dh = dh(self.kem_id, sk_r, pk_e)?;
        let mut kem_context = pk_e.to_vec();
        kem_context.extend_from_slice(&pk_r);
        extract_and_expand(self.kem_id, &dh, &kem_context)
    }
}

impl Hpke for HpkeImpl {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), rustls::Error> {
        let (enc, mut sealer) = self.setup_sealer(info, pub_key)?;
        let ciphertext = sealer.seal(aad, plaintext)?;
        Ok((enc, ciphertext))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), rustls::Error> {
        let (enc, shared) = self.encap(pub_key, None)?;
        Ok((
            EncapsulatedSecret(enc),
            Box::new(key_schedule(
                self.kem_id,
                self.kdf_id,
                self.aead_id,
                &shared,
                info,
            )?),
        ))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, rustls::Error> {
        let mut opener = self.setup_opener(enc, info, secret_key)?;
        opener.open(aad, ciphertext)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener + 'static>, rustls::Error> {
        let shared = self.decap(enc, secret_key)?;
        Ok(Box::new(key_schedule(
            self.kem_id,
            self.kdf_id,
            self.aead_id,
            &shared,
            info,
        )?))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), rustls::Error> {
        let mut ikm = vec![0u8; 32];
        getrandom::fill(&mut ikm).expect("getrandom");
        let (sk, pk) = derive_key_pair(self.kem_id, &ikm)?;
        Ok((HpkePublicKey(pk), HpkePrivateKey::from(sk)))
    }

    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            // Statics only: ids are the supported set,
            // no default mapping for unknown ids (116).
            kem: match self.kem_id {
                KEM_P256 => HpkeKem::DHKEM_P256_HKDF_SHA256,
                KEM_P384 => HpkeKem::DHKEM_P384_HKDF_SHA384,
                KEM_X25519 => HpkeKem::DHKEM_X25519_HKDF_SHA256,
                other => unreachable!("unsupported hpke kem {other:#06x}"),
            },
            sym: HpkeSymmetricCipherSuite {
                kdf_id: match self.kdf_id {
                    KDF_SHA384 => HpkeKdf::HKDF_SHA384,
                    KDF_SHA256 => HpkeKdf::HKDF_SHA256,
                    other => unreachable!("unsupported hpke kdf {other:#06x}"),
                },
                aead_id: match self.aead_id {
                    0x0001 => HpkeAead::AES_128_GCM,
                    0x0002 => HpkeAead::AES_256_GCM,
                    0x0003 => HpkeAead::CHACHA20_POLY_1305,
                    other => unreachable!("unsupported hpke aead {other:#06x}"),
                },
            },
        }
    }
}

/// HPKE base-mode open for the ECH server path
/// (draft-ietf-tls-esni-18 §7.1): recipient side of `seal`.
#[allow(clippy::too_many_arguments)]
pub fn hpke_open(
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    secret_key: &[u8],
) -> Result<Vec<u8>, common::CoreError> {
    hpke_opener(kem_id, kdf_id, aead_id, enc, info, secret_key)?
        .open(aad, ciphertext)
        .map_err(|e| common::msg(format!("hpke open: {e}")))
}

/// One per handshake. RFC 9849 CH2 reuses the CH1 context and next sequence.
pub(crate) fn hpke_opener(
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    enc: &[u8],
    info: &[u8],
    secret_key: &[u8],
) -> Result<Box<dyn HpkeOpener>, common::CoreError> {
    let err = |e| common::msg(format!("hpke open: {e}"));
    kem_kdf(kem_id).map_err(err)?;
    check_kdf(kdf_id).map_err(err)?;
    check_aead(aead_id).map_err(err)?;
    HpkeImpl {
        kem_id,
        kdf_id,
        aead_id,
    }
    .setup_opener(
        &EncapsulatedSecret(enc.to_vec()),
        info,
        &HpkePrivateKey::from(secret_key.to_vec()),
    )
    .map_err(err)
}

/// Deterministic seal for tests that must know `enc`
/// before computing AAD over a message containing it.
#[cfg(test)]
pub(crate) fn hpke_seal_with_ikm(
    ikm: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    pub_key: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let (enc, shared) = HPKE_AES128
        .encap(&HpkePublicKey(pub_key.to_vec()), Some(ikm))
        .unwrap();
    let mut sealer = key_schedule(KEM_X25519, KDF_SHA256, 0x0001, &shared, info).unwrap();
    let ciphertext = sealer.seal(aad, plaintext).unwrap();
    (enc, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 9180 Appendix A.1.1 (base mode, X25519/HKDF-SHA256/
    /// AES-128-GCM): enc, shared_secret, key and base_nonce are
    /// pinned to the published vector.
    #[test]
    fn rfc9180_a11_vector() {
        let ikm_e = hex("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
        let pk_r = HpkePublicKey(hex(
            "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        ));
        let info = hex("4f6465206f6e2061204772656369616e2055726e");
        let (enc, shared) = HPKE_AES128.encap(&pk_r, Some(&ikm_e)).unwrap();
        assert_eq!(
            enc,
            hex("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
        );
        assert_eq!(
            shared,
            hex("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc")
        );
        let context = key_schedule(KEM_X25519, KDF_SHA256, 0x0001, &shared, &info).unwrap();
        assert_eq!(context.key, hex("4531685d41d65f03dc48f6b8302c05b0"));
        assert_eq!(context.base_nonce, hex("56d890e5accaaf011cff4b7d"));
        // Recipient side derives the same context and opens.
        let sk_r = HpkePrivateKey::from(hex(
            "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        ));
        let (enc2, ciphertext) = HPKE_AES128
            .seal(&info, b"aad", b"hello ech", &pk_r)
            .unwrap();
        let opened = HPKE_AES128
            .open(&enc2, &info, b"aad", &ciphertext, &sk_r)
            .unwrap();
        assert_eq!(opened, b"hello ech");
    }

    /// RFC 9180 Appendix A.3.1 (base mode, P-256/HKDF-SHA256/
    /// AES-128-GCM): enc, shared_secret, key, base_nonce pinned.
    #[test]
    fn rfc9180_a31_p256_vector() {
        let ikm_e = hex("4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e");
        let pk_r = HpkePublicKey(hex(
            "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a\
             826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
        ));
        let info = hex("4f6465206f6e2061204772656369616e2055726e");
        let (enc, shared) = HPKE_P256_AES128.encap(&pk_r, Some(&ikm_e)).unwrap();
        assert_eq!(
            enc,
            hex(
                "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325a\
                 c98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4"
            )
        );
        assert_eq!(
            shared,
            hex("c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8")
        );
        let context = key_schedule(KEM_P256, KDF_SHA256, 0x0001, &shared, &info).unwrap();
        assert_eq!(context.key, hex("868c066ef58aae6dc589b6cfdd18f97e"));
        assert_eq!(context.base_nonce, hex("4e0bc5018beba4bf004cca59"));
        // Recipient opens with skRm.
        let sk_r = HpkePrivateKey::from(hex(
            "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
        ));
        let (enc2, ciphertext) = HPKE_P256_AES128
            .seal(&info, b"aad", b"hello p256 ech", &pk_r)
            .unwrap();
        let opened = HPKE_P256_AES128
            .open(&enc2, &info, b"aad", &ciphertext, &sk_r)
            .unwrap();
        assert_eq!(opened, b"hello p256 ech");
    }

    #[test]
    fn p384_roundtrip() {
        // No RFC 9180 P-384 test vector exists; pin shape and
        // self-consistency (enc 97 bytes, secret 48 bytes).
        let (pk_r, sk_r) = HPKE_P384_AES256.generate_key_pair().unwrap();
        assert_eq!(pk_r.0.len(), 97);
        let info = b"ech";
        let (enc, ciphertext) = HPKE_P384_AES256
            .seal(info, b"aad", b"hello p384 ech", &pk_r)
            .unwrap();
        assert_eq!(enc.0.len(), 97);
        let opened = HPKE_P384_AES256
            .open(&enc, info, b"aad", &ciphertext, &sk_r)
            .unwrap();
        assert_eq!(opened, b"hello p384 ech");
    }

    #[test]
    fn unknown_kem_kdf_aead_explicit_error() {
        // 116: no silent X25519/SHA256/AES defaults.
        assert!(kem_kdf(0x0012).is_err());
        assert!(derive_key_pair(0x0012, &[1u8; 32]).is_err());
        assert!(dh(0x0012, &[1u8; 32], &[2u8; 32]).is_err());
        assert!(public_from_secret(0x0012, &[1u8; 32]).is_err());
        assert!(extract_and_expand(0x0012, &[1u8; 32], &[]).is_err());
        assert!(key_schedule(KEM_X25519, 0x0003, 0x0001, &[1u8; 32], &[]).is_err());
        assert!(key_schedule(KEM_X25519, KDF_SHA256, 0x0004, &[1u8; 32], &[]).is_err());
        assert!(hpke_open(0x0012, 1, 1, &[], &[], &[], &[], &[1u8; 32]).is_err());
        assert!(hpke_open(KEM_X25519, 0x0003, 1, &[], &[], &[], &[], &[1u8; 32]).is_err());
        assert!(hpke_open(KEM_X25519, 1, 0x0004, &[], &[], &[], &[], &[1u8; 32]).is_err());
    }

    #[test]
    fn x25519_low_order_public_key_rejected() {
        // 117: known low-order points produce all-zero
        // shared secret and must reject; normal peer ok.
        let sk = [9u8; 32];
        let low_order: [[u8; 32]; 4] = [
            [0; 32],
            {
                let mut p = [0u8; 32];
                p[0] = 1;
                p
            },
            // 2^255 - 19 (p)
            [
                0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            // p + 1
            [
                0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
        ];
        for pk in low_order {
            assert!(dh(KEM_X25519, &sk, &pk).is_err(), "pk {pk:02x?}");
        }
        let peer = public_from_secret(KEM_X25519, &[3u8; 32]).unwrap();
        assert!(dh(KEM_X25519, &sk, &peer).is_ok());
    }
}
