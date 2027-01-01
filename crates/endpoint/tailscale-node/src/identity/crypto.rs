//! Host boundary. Never export Android protected material to the Rust store.
pub use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    Rejected,
    Unavailable,
    Invalidated,
    UnsupportedLegacy,
}

pub type CryptoResult<T> = std::result::Result<T, CryptoError>;

/// One host-supplied instance per directory. Use authenticated encryption
/// with a fresh nonce, bind all AAD bytes, and return nonce + ciphertext + tag.
/// Never fall back to plaintext. Errors carry no platform strings or input.
pub trait StorageCrypto: Send + Sync {
    fn seal(&self, aad: &[u8], clear: &[u8]) -> CryptoResult<Vec<u8>>;
    fn open(&self, aad: &[u8], sealed: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>>;

    /// Only a host with the original XChaCha20-Poly1305 material can migrate v1.
    fn open_v1(&self, _aad: &[u8], _sealed: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        Err(CryptoError::UnsupportedLegacy)
    }
}

#[cfg(all(unix, not(target_os = "android")))]
mod local {
    use super::*;
    use chacha20poly1305::{
        KeyInit, XChaCha20Poly1305, XNonce,
        aead::{Aead, Payload},
    };

    /// Optional desktop provider compatible with the original encrypted API.
    pub struct LocalCipher(XChaCha20Poly1305);

    impl LocalCipher {
        pub fn new(material: &[u8; 32]) -> Self {
            Self(XChaCha20Poly1305::new(material.into()))
        }
    }

    impl StorageCrypto for LocalCipher {
        fn seal(&self, aad: &[u8], clear: &[u8]) -> CryptoResult<Vec<u8>> {
            let nonce = XNonce::from(rand::random::<[u8; 24]>());
            let mut out = nonce.to_vec();
            let encrypted = self
                .0
                .encrypt(&nonce, Payload { msg: clear, aad })
                .map_err(|_| CryptoError::Rejected)?;
            out.extend_from_slice(&encrypted);
            Ok(out)
        }

        fn open(&self, aad: &[u8], sealed: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
            let (iv, msg) = sealed.split_at_checked(24).ok_or(CryptoError::Rejected)?;
            let nonce = XNonce::try_from(iv).map_err(|_| CryptoError::Rejected)?;
            self.0
                .decrypt(&nonce, Payload { msg, aad })
                .map(Zeroizing::new)
                .map_err(|_| CryptoError::Rejected)
        }

        fn open_v1(&self, aad: &[u8], sealed: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
            self.open(aad, sealed)
        }
    }
}

#[cfg(all(unix, not(target_os = "android")))]
pub use local::LocalCipher;
