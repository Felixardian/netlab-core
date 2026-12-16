//! HPKE base mode (RFC 9180) for ECH: DHKEM(X25519,
//! HKDF-SHA256) with HKDF-SHA256 and AES-128-GCM /
//! ChaCha20Poly1305, implementing rustls's `Hpke` trait (the
//! ring provider ships no HPKE suites; only aws-lc-rs does).
//! P-256/P-384 KEMs and HKDF-SHA384/512 suites are not
//! implemented; ECH configs offering only those error
//! explicitly at config selection.

use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;

const KEM_ID: u16 = 0x0020;
const KDF_ID: u16 = 0x0001;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    crate::tls13::hmac::<sha2::Sha256>(key, data, 64)
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if salt.is_empty() {
        hmac_sha256(&[0u8; 32], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut data = t.clone();
        data.extend_from_slice(info);
        data.push(counter);
        t = hmac_sha256(prk, &data);
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(len);
    out
}

fn suite_id_kem() -> Vec<u8> {
    let mut id = b"KEM".to_vec();
    id.extend_from_slice(&KEM_ID.to_be_bytes());
    id
}

fn suite_id_hpke(aead_id: u16) -> Vec<u8> {
    let mut id = b"HPKE".to_vec();
    id.extend_from_slice(&KEM_ID.to_be_bytes());
    id.extend_from_slice(&KDF_ID.to_be_bytes());
    id.extend_from_slice(&aead_id.to_be_bytes());
    id
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &str, ikm: &[u8]) -> Vec<u8> {
    let mut data = b"HPKE-v1".to_vec();
    data.extend_from_slice(suite_id);
    data.extend_from_slice(label.as_bytes());
    data.extend_from_slice(ikm);
    hkdf_extract(salt, &data)
}

fn labeled_expand(suite_id: &[u8], prk: &[u8], label: &str, info: &[u8], len: usize) -> Vec<u8> {
    let mut data = (len as u16).to_be_bytes().to_vec();
    data.extend_from_slice(b"HPKE-v1");
    data.extend_from_slice(suite_id);
    data.extend_from_slice(label.as_bytes());
    data.extend_from_slice(info);
    hkdf_expand(prk, &data, len)
}

/// DHKEM ExtractAndExpand (RFC 9180 §4.1).
fn extract_and_expand(dh: &[u8], kem_context: &[u8]) -> Vec<u8> {
    let suite_id = suite_id_kem();
    let eae_prk = labeled_extract(&suite_id, &[], "eae_prk", dh);
    labeled_expand(&suite_id, &eae_prk, "shared_secret", kem_context, 32)
}

fn derive_key_pair(ikm: &[u8]) -> (Vec<u8>, Vec<u8>) {
    // RFC 9180 §7.1.2 DeriveKeyPair for X25519.
    let suite_id = suite_id_kem();
    let dkp_prk = labeled_extract(&suite_id, &[], "dkp_prk", ikm);
    let sk = labeled_expand(&suite_id, &dkp_prk, "sk", &[], 32);
    let secret =
        x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(sk.as_slice()).expect("32 bytes"));
    let pk = x25519_dalek::PublicKey::from(&secret);
    (sk, pk.to_bytes().to_vec())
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
fn key_schedule(aead_id: u16, shared_secret: &[u8], info: &[u8]) -> Context {
    let suite_id = suite_id_hpke(aead_id);
    let psk_id_hash = labeled_extract(&suite_id, &[], "psk_id_hash", &[]);
    let info_hash = labeled_extract(&suite_id, &[], "info_hash", info);
    let mut context = vec![0u8]; // mode_base
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    let secret = labeled_extract(&suite_id, shared_secret, "secret", &[]);
    let key_len = if aead_id == 0x0001 { 16 } else { 32 };
    let key = labeled_expand(&suite_id, &secret, "key", &context, key_len);
    let base_nonce = labeled_expand(&suite_id, &secret, "base_nonce", &context, 12);
    Context {
        aead_id,
        key,
        base_nonce,
        seq: 0,
    }
}

#[derive(Debug)]
pub struct X25519Hpke {
    aead_id: u16,
}

pub static HPKE_AES128: X25519Hpke = X25519Hpke { aead_id: 0x0001 };
pub static HPKE_CHACHA: X25519Hpke = X25519Hpke { aead_id: 0x0003 };
pub static ALL_SUITES: &[&dyn Hpke] = &[&HPKE_AES128, &HPKE_CHACHA];

impl X25519Hpke {
    fn encap(
        &self,
        pub_key: &HpkePublicKey,
        ephemeral_ikm: Option<&[u8]>,
    ) -> Result<(Vec<u8>, Vec<u8>), rustls::Error> {
        let pk_r: [u8; 32] = pub_key
            .0
            .as_slice()
            .try_into()
            .map_err(|_| rustls::Error::General("hpke: bad public key".into()))?;
        let (sk_e, pk_e) = match ephemeral_ikm {
            Some(ikm) => derive_key_pair(ikm),
            None => {
                let mut ikm = vec![0u8; 32];
                getrandom::fill(&mut ikm).expect("getrandom");
                derive_key_pair(&ikm)
            }
        };
        let secret = x25519_dalek::StaticSecret::from(
            <[u8; 32]>::try_from(sk_e.as_slice()).expect("32 bytes"),
        );
        let dh = secret.diffie_hellman(&x25519_dalek::PublicKey::from(pk_r));
        let mut kem_context = pk_e.clone();
        kem_context.extend_from_slice(&pk_r);
        let shared = extract_and_expand(dh.as_bytes(), &kem_context);
        Ok((pk_e, shared))
    }

    fn decap(
        &self,
        enc: &EncapsulatedSecret,
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, rustls::Error> {
        let pk_e: [u8; 32] = enc
            .0
            .as_slice()
            .try_into()
            .map_err(|_| rustls::Error::General("hpke: bad enc".into()))?;
        let sk_r: [u8; 32] = secret_key
            .secret_bytes()
            .try_into()
            .map_err(|_| rustls::Error::General("hpke: bad secret key".into()))?;
        let secret = x25519_dalek::StaticSecret::from(sk_r);
        let pk_r = x25519_dalek::PublicKey::from(&secret);
        let dh = secret.diffie_hellman(&x25519_dalek::PublicKey::from(pk_e));
        let mut kem_context = pk_e.to_vec();
        kem_context.extend_from_slice(pk_r.as_bytes());
        Ok(extract_and_expand(dh.as_bytes(), &kem_context))
    }
}

impl Hpke for X25519Hpke {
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
            Box::new(key_schedule(self.aead_id, &shared, info)),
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
        Ok(Box::new(key_schedule(self.aead_id, &shared, info)))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), rustls::Error> {
        let mut ikm = vec![0u8; 32];
        getrandom::fill(&mut ikm).expect("getrandom");
        let (sk, pk) = derive_key_pair(&ikm);
        Ok((HpkePublicKey(pk), HpkePrivateKey::from(sk)))
    }

    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::HKDF_SHA256,
                aead_id: if self.aead_id == 0x0001 {
                    HpkeAead::AES_128_GCM
                } else {
                    HpkeAead::CHACHA20_POLY_1305
                },
            },
        }
    }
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
        let context = key_schedule(0x0001, &shared, &info);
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
}
