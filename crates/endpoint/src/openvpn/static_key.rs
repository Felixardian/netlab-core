//! Split from `openvpn.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- Static key slots ----

#[derive(Clone)]
pub(super) struct KeySlots {
    // [slot][cipher64 | hmac64]
    pub(super) slots: [[u8; 128]; 2],
}

impl KeySlots {
    pub(super) fn from_bytes(bytes: &[u8]) -> Result<KeySlots, CoreError> {
        if bytes.len() != 256 {
            return Err(msg(format!(
                "openvpn: static key must be 256 bytes, got {}",
                bytes.len()
            )));
        }
        let mut slots = [[0u8; 128]; 2];
        slots[0].copy_from_slice(&bytes[..128]);
        slots[1].copy_from_slice(&bytes[128..]);
        Ok(KeySlots { slots })
    }
    pub(super) fn cipher_key(&self, slot: usize, len: usize) -> &[u8] {
        &self.slots[slot][..len]
    }
    pub(super) fn hmac_key(&self, slot: usize, len: usize) -> &[u8] {
        &self.slots[slot][64..64 + len]
    }
}

pub(super) fn parse_static_key(lines: &[String], path: &str) -> Result<KeySlots, CoreError> {
    let mut text = lines.join("\n");
    if text.trim().is_empty() && !path.is_empty() {
        text = std::fs::read_to_string(path)
            .map_err(|e| msg(format!("openvpn: read static key: {e}")))?;
    }
    let hex: String = text
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.starts_with('#') && !line.starts_with('-'))
        .collect::<Vec<_>>()
        .join("")
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if hex.len() != 512 {
        return Err(msg(format!(
            "openvpn: static key must contain 512 hex characters, got {}",
            hex.len()
        )));
    }
    let bytes: Vec<u8> = (0..512)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    KeySlots::from_bytes(&bytes)
}

/// (send_slot, recv_slot) from key_direction.
pub(super) fn direction_slots(direction: &str) -> (usize, usize) {
    match direction {
        "server" | "0" => (0, 1),
        "client" | "1" => (1, 0),
        _ => (0, 0),
    }
}

/// unwrapTLSCryptV2ClientKey (sing-openvpn control_wrap.go):
/// tag = HMAC-SHA256(server_key[64:96], net_len || plaintext),
/// ciphertext AES-256-CTR(server_key[..32], iv = tag[..16]).
pub(super) fn unwrap_tls_crypt_v2_client_key(
    wrapped: &[u8],
    server_key: &[u8],
) -> Option<KeySlots> {
    if server_key.len() < 128 || wrapped.len() < 34 {
        return None;
    }
    let net_len = u16::from_be_bytes(wrapped[wrapped.len() - 2..].try_into().ok()?) as usize;
    if net_len != wrapped.len() {
        return None;
    }
    let tag = &wrapped[..32];
    let ciphertext = &wrapped[32..wrapped.len() - 2];
    let iv: [u8; 16] = tag[..16].try_into().ok()?;
    let plaintext = ctr_crypt(&server_key[..32], &iv, ciphertext);
    let mut mac_data = wrapped[wrapped.len() - 2..].to_vec();
    mac_data.extend_from_slice(&plaintext);
    let expected = Auth::Sha256.hmac(&server_key[64..96], &mac_data);
    if tag != expected.as_slice() || plaintext.len() < 256 {
        return None;
    }
    KeySlots::from_bytes(&plaintext[..256]).ok()
}

pub(super) fn parse_pem_key(
    lines: &[String],
    path: &str,
    expected_type: &str,
) -> Result<Vec<u8>, CoreError> {
    let mut text = lines.join("\n");
    if text.trim().is_empty() && !path.is_empty() {
        text = std::fs::read_to_string(path)
            .map_err(|e| msg(format!("openvpn: read control wrap key: {e}")))?;
    }
    let blocks = tls::tls::pem_blocks(&text, expected_type);
    blocks.into_iter().next().ok_or_else(|| {
        msg(format!(
            "openvpn: invalid pem content (want {expected_type})"
        ))
    })
}
