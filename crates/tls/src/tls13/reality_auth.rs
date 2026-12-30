//! Shared client authentication for both TLS engines (common/tls/reality_client.go).
//! No Debug implementation: options, shared material and payload are per dial.
use super::{decode_hex, hkdf_sha256};
use common::{msg, CoreError, RealityOptions};
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};

pub(crate) struct RealityAuth {
    peer: PublicKey,
    short_id: [u8; 8],
}

impl RealityAuth {
    pub(crate) fn new(options: &RealityOptions) -> Result<Self, CoreError> {
        let peer: [u8; 32] = crate::tls::base64_decode_url(options.public_key.trim())
            .ok_or_else(|| msg("reality: decode public_key"))?
            .try_into()
            .map_err(|_| msg("reality: invalid public_key"))?;
        let bytes = decode_hex(&options.short_id).ok_or_else(|| msg("reality: decode short_id"))?;
        let mut short_id = [0; 8];
        short_id
            .get_mut(..bytes.len())
            .ok_or_else(|| msg("reality: invalid short_id"))?
            .copy_from_slice(&bytes);
        Ok(Self {
            peer: PublicKey::from(peer),
            short_id,
        })
    }

    pub(crate) fn payload(&self) -> [u8; 16] {
        let mut plain = [0; 16];
        // Deliberate compatibility marker, distinct from sing-box's 1.8.2.
        plain[..3].copy_from_slice(&[26, 10, 31]);
        let now = runtime::unix_now_secs() as u32;
        plain[4..8].copy_from_slice(&now.to_be_bytes());
        plain[8..].copy_from_slice(&self.short_id);
        plain
    }

    pub(crate) fn shared(&self, secret: &StaticSecret) -> SharedSecret {
        secret.diffie_hellman(&self.peer)
    }
}

/// Both engines pass the complete handshake message, without record framing.
/// Bind only the final encoding, with the session ID temporarily zeroed.
pub(crate) fn seal_reality_id(
    shared: &SharedSecret,
    hello: &[u8],
    plain: &[u8; 16],
) -> Result<([u8; 32], Vec<u8>), CoreError> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    if hello.len() < 71 || hello[0] != 1 || hello[38] != 32 || hello[39..71] != [0; 32] {
        return Err(msg("reality: invalid ClientHello binding"));
    }
    let random = &hello[6..38];
    let key = hkdf_sha256(shared.as_bytes(), &random[..20], b"REALITY", 32);
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key)
        .map_err(|_| msg("reality: invalid auth key length"))?;
    let sealed = cipher
        .encrypt(
            (&random[20..]).into(),
            Payload {
                msg: plain,
                aad: hello,
            },
        )
        .map_err(|_| msg("reality: seal session id failed"))?;
    Ok((
        sealed
            .try_into()
            .map_err(|_| msg("reality: invalid session id length"))?,
        key,
    ))
}
