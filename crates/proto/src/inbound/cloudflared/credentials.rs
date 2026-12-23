//! Split from `cloudflared.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ----------------------------------------------------------------
// Credentials / token
// ----------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Credentials {
    pub account_tag: String,
    pub tunnel_id: [u8; 16],
    pub secret: Vec<u8>,
}

/// Parse a tunnel token: base64(JSON {"a","t","s"}) as
/// issued by the Cloudflare dashboard, or a credentials
/// JSON object {"AccountTag","TunnelID","TunnelSecret"}
/// (the cloudflared credentials-file shape). The secret is
/// base64 in both shapes. Never logs the token.
pub fn parse_token(token: &str) -> Result<Credentials, CoreError> {
    let token = token.trim();
    if token.is_empty() {
        return Err(msg("cloudflared: token is empty"));
    }
    let json_text = if token.starts_with('{') {
        token.to_string()
    } else {
        let decoded =
            base64_decode(token).ok_or_else(|| msg("cloudflared: token is not valid base64"))?;
        String::from_utf8(decoded)
            .map_err(|_| msg("cloudflared: token payload is not UTF-8 JSON"))?
    };
    let value: serde_json::Value = serde_json::from_str(&json_text)
        .map_err(|e| msg(format!("cloudflared: token payload is not valid JSON: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| msg("cloudflared: token payload is not a JSON object"))?;
    let pick = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(|v| v.as_str()).map(str::to_string))
    };
    let account_tag = pick(&["a", "AccountTag", "accountTag"])
        .filter(|v| !v.is_empty())
        .ok_or_else(|| msg("cloudflared: token is missing the account tag"))?;
    let tunnel_id_text = pick(&["t", "TunnelID", "tunnelId", "tunnelID"])
        .filter(|v| !v.is_empty())
        .ok_or_else(|| msg("cloudflared: token is missing the tunnel id"))?;
    let tunnel_id = parse_uuid(&tunnel_id_text)
        .ok_or_else(|| msg("cloudflared: token tunnel id is not a UUID"))?;
    let secret_text = pick(&["s", "TunnelSecret", "tunnelSecret"])
        .filter(|v| !v.is_empty())
        .ok_or_else(|| msg("cloudflared: token is missing the tunnel secret"))?;
    let secret = base64_decode(&secret_text)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| msg("cloudflared: token tunnel secret is not valid base64"))?;
    Ok(Credentials {
        account_tag,
        tunnel_id,
        secret,
    })
}

pub(super) fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub(super) fn format_uuid(bytes: &[u8]) -> String {
    if bytes.len() != 16 {
        return format!("{} bytes", bytes.len());
    }
    let h: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h[0..4].join(""),
        h[4..6].join(""),
        h[6..8].join(""),
        h[8..10].join(""),
        h[10..16].join("")
    )
}

/// Base64 decode accepting standard and URL-safe alphabets,
/// padded or unpadded. Whitespace is rejected.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    if text.is_empty() || text.len() % 4 == 1 {
        return None;
    }
    let value = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let take = (bytes.len() - i).min(4);
        let mut acc: u32 = 0;
        for j in 0..4 {
            acc <<= 6;
            if j < take {
                acc |= value(bytes[i + j])?;
            }
        }
        out.push((acc >> 16) as u8);
        if take > 2 {
            out.push((acc >> 8) as u8);
        }
        if take > 3 {
            out.push(acc as u8);
        }
        i += take;
    }
    Some(out)
}
