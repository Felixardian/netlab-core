//! VLESS Encryption configuration parsing
//! (`mlkem768x25519plus`, SBR extension; config.go
//! NewClient). Sunk from proto (Builder convergence B1):
//! the service ui construct check validates the handshake
//! value exactly as construction does, without depending
//! on proto; proto builds its client state from the
//! parsed config. Error texts unchanged.

use crate::{msg, CoreError};
use ml_kem::EncapsulationKey768;

pub const MLKEM768_EK: usize = 1184;

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| *b != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        for (i, b) in chunk.iter().enumerate() {
            vals[i] = table[*b as usize];
            if vals[i] == 255 {
                return None;
            }
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | vals[3] as u32;
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Parsed `encryption` value (config.go NewClient fields).
pub struct VlessEncryptionConfig {
    pub keys_bytes: Vec<Vec<u8>>,
    pub xor_mode: u32,
    pub seconds: u32,
    pub padding_lens: Vec<[i64; 3]>,
    pub padding_gaps: Vec<[i64; 3]>,
}

/// config.go NewClient. Returns Ok(None) for ""/"none".
pub fn parse_vless_encryption(
    encryption: &str,
) -> Result<Option<VlessEncryptionConfig>, CoreError> {
    if encryption.is_empty() || encryption == "none" {
        return Ok(None);
    }
    let invalid = |m: &str| msg(format!("invalid VLESS encryption: {m}"));
    let parts: Vec<&str> = encryption.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return Err(invalid("method"));
    }
    let xor_mode = match parts[1] {
        "native" => 0,
        "xorpub" => 1,
        "random" => 2,
        _ => return Err(invalid("unknown mode")),
    };
    let seconds = match parts[2] {
        "1rtt" => 0,
        "0rtt" => 1,
        _ => return Err(invalid("unknown RTT mode")),
    };
    let mut paddings: Vec<&str> = Vec::new();
    let mut keys_bytes: Vec<Vec<u8>> = Vec::new();
    for field in &parts[3..] {
        if field.len() < 20 {
            if !keys_bytes.is_empty() {
                return Err(invalid("padding parameter after keys"));
            }
            paddings.push(field);
            continue;
        }
        let key = b64url_decode(field).ok_or_else(|| invalid("decode key"))?;
        if key.len() != 32 && key.len() != MLKEM768_EK {
            return Err(invalid(&format!("invalid key length: {}", key.len())));
        }
        keys_bytes.push(key);
    }
    if keys_bytes.is_empty() {
        return Err(invalid("missing key"));
    }
    for key in &keys_bytes {
        if key.len() != 32 {
            // Validate encapsulation key parses (Go
            // mlkem.NewEncapsulationKey768 errors likewise).
            let key_array =
                ml_kem::array::Array::try_from(key.as_slice()).expect("key length checked");
            EncapsulationKey768::new(&key_array)
                .map_err(|_| invalid("invalid ML-KEM-768 encapsulation key"))?;
        }
    }
    let (padding_lens, padding_gaps) = parse_padding(&paddings.join("."))?;
    Ok(Some(VlessEncryptionConfig {
        keys_bytes,
        xor_mode,
        seconds,
        padding_lens,
        padding_gaps,
    }))
}

#[allow(clippy::type_complexity)]
pub fn parse_padding(padding: &str) -> Result<(Vec<[i64; 3]>, Vec<[i64; 3]>), CoreError> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len = 0i64;
    for (i, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() < 3 || x[0].is_empty() || x[1].is_empty() || x[2].is_empty() {
            return Err(msg("invalid padding length/gap parameter"));
        }
        let mut y = [0i64; 3];
        for j in 0..3 {
            y[j] = x[j]
                .parse()
                .map_err(|_| msg("invalid padding length/gap parameter"))?;
        }
        if i == 0 && (y[0] < 100 || y[1] < 35 || y[2] < 35) {
            return Err(msg("first padding length must not be smaller than 35"));
        }
        if i % 2 == 0 {
            lens.push(y);
            max_len += y[1].max(y[2]);
        } else {
            gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err(msg("total padding length must not be larger than 65553"));
    }
    Ok((lens, gaps))
}
