//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

/// TOTP/HOTP token code (option/openconnect.go
/// OpenConnectTokenOptions; RFC 4226/6238, SHA1, 6 digits).
pub(super) fn openconnect_token_code(options: &OpenConnectOptions) -> Result<String, CoreError> {
    let secret_text = if !options.token_secret.is_empty() {
        options.token_secret.clone()
    } else if !options.token_secret_path.is_empty() {
        std::fs::read_to_string(&options.token_secret_path)
            .map_err(|e| msg(format!("openconnect token secret_path: {e}")))?
            .trim()
            .to_string()
    } else {
        return Err(msg("openconnect token: missing secret"));
    };
    let secret = base32_decode(&secret_text)
        .ok_or_else(|| msg("openconnect token: secret is not base32"))?;
    let counter = match options.token_mode.as_str() {
        "totp" => {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                / 30
        }
        "hotp" => options.token_counter,
        other => {
            return Err(msg(format!(
                "openconnect token mode {other}: unimplemented"
            )))
        }
    };
    let digest = hmac_sha1(&secret, &counter.to_be_bytes());
    let offset = (digest[19] & 0x0f) as usize;
    let code = (u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]) % 1_000_000)
        .to_string();
    Ok(format!("{}{code}", options.token_pin,))
}

pub(super) fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut value = 0u32;
    let mut out = Vec::new();
    for ch in text.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let digit = match ch.to_ascii_uppercase() {
            'A'..='Z' => ch.to_ascii_uppercase() as u32 - 'A' as u32,
            '2'..='7' => ch as u32 - '2' as u32 + 26,
            _ => return None,
        };
        value = (value << 5) | digit;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((value >> bits) as u8);
        }
    }
    Some(out)
}

pub(super) fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    use sha1::Digest as _;
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1::Sha1::digest(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = sha1::Sha1::new();
    inner.update(key_block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = sha1::Sha1::new();
    outer.update(key_block.map(|b| b ^ 0x5c));
    outer.update(inner_digest);
    outer.finalize().into()
}
