//! Split from `batch3.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::{decode, decode_object, encode, err, int_value, Object, UiError, UiResult, Value};
#[allow(unused_imports)]
use std::io::{Read, Write};
#[allow(unused_imports)]
use std::net::{IpAddr, ToSocketAddrs};
#[allow(unused_imports)]
use std::sync::atomic::{AtomicBool, Ordering};
#[allow(unused_imports)]
use std::sync::Arc;
#[allow(unused_imports)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Decoded sing-box profile file (`ProfileContent` fields).
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileContent {
    pub name: String,
    pub profile_type: i32,
    pub config: String,
    pub remote_path: String,
    pub auto_update: bool,
    pub auto_update_interval: i32,
    pub last_updated: i64,
}

impl ProfileContent {
    pub fn to_json(&self) -> String {
        encode(
            &Value::Object(Object::of(vec![
                ("name", Value::Str(self.name.clone())),
                ("type", int_value(i64::from(self.profile_type))),
                ("config", Value::Str(self.config.clone())),
                ("remotePath", Value::Str(self.remote_path.clone())),
                ("autoUpdate", Value::Bool(self.auto_update)),
                (
                    "autoUpdateInterval",
                    int_value(i64::from(self.auto_update_interval)),
                ),
                ("lastUpdated", int_value(self.last_updated)),
            ])),
            false,
        )
    }
}

pub(crate) struct ByteReader<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
}

impl ByteReader<'_> {
    pub(crate) fn byte(&mut self) -> Result<u8, String> {
        let value = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected EOF".to_string())?;
        self.pos += 1;
        Ok(value)
    }
    pub(crate) fn take<const N: usize>(&mut self) -> Result<[u8; N], String> {
        if self.pos + N > self.bytes.len() {
            return Err("unexpected EOF".to_string());
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.bytes[self.pos..self.pos + N]);
        self.pos += N;
        Ok(out)
    }
    pub(crate) fn uvarint(&mut self) -> Result<u64, String> {
        let mut value: u64 = 0;
        let mut shift = 0;
        loop {
            let byte = self.byte()?;
            if shift == 63 && byte > 1 {
                return Err("varint overflows a 64-bit integer".to_string());
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift >= 70 {
                return Err("varint overflows a 64-bit integer".to_string());
            }
        }
    }
    pub(crate) fn string(&mut self) -> Result<String, String> {
        let length = self.uvarint()? as usize;
        if self.pos + length > self.bytes.len() {
            return Err("unexpected EOF".to_string());
        }
        let text = String::from_utf8_lossy(&self.bytes[self.pos..self.pos + length]).into_owned();
        self.pos += length;
        Ok(text)
    }
}

/// `DecodeProfileContent`: byte 3 (MessageTypeProfileContent),
/// version byte, then gzip of uvarint-length strings and
/// big-endian fields. ProfileType: 0 local, 1 iCloud, 2 remote
/// (the SBR client maps its own local/remote constants).
pub fn decode_profile_content(data: &[u8]) -> Result<ProfileContent, String> {
    let mut reader = ByteReader {
        bytes: data,
        pos: 0,
    };
    if reader.byte()? != 3 {
        return Err("invalid message".to_string());
    }
    let version = reader.byte()?;
    let mut gzip = flate2::read::GzDecoder::new(&data[reader.pos..]);
    let mut plain = Vec::new();
    gzip.read_to_end(&mut plain)
        .map_err(|error| format!("unsupported profile: {error}"))?;
    let mut inner = ByteReader {
        bytes: &plain,
        pos: 0,
    };
    let name = inner.string()?;
    let profile_type = i32::from_be_bytes(inner.take()?);
    let config = inner.string()?;
    let mut content = ProfileContent {
        name,
        profile_type,
        config,
        remote_path: String::new(),
        auto_update: false,
        auto_update_interval: 0,
        last_updated: 0,
    };
    if profile_type != 0 {
        content.remote_path = inner.string()?;
    }
    if profile_type == 2 || (version == 0 && profile_type != 0) {
        content.auto_update = inner.byte()? != 0;
        if version >= 1 {
            content.auto_update_interval = i32::from_be_bytes(inner.take()?);
        }
        content.last_updated = i64::from_be_bytes(inner.take()?);
    }
    Ok(content)
}

/// `ProfileContent.Encode` (version 1); used by tests and hosts
/// that export profiles.
pub fn encode_profile_content(content: &ProfileContent) -> Vec<u8> {
    let mut plain = Vec::new();
    let write_string = |plain: &mut Vec<u8>, text: &str| {
        let mut length = text.len() as u64;
        loop {
            let mut byte = (length & 0x7f) as u8;
            length >>= 7;
            if length > 0 {
                byte |= 0x80;
            }
            plain.push(byte);
            if length == 0 {
                break;
            }
        }
        plain.extend_from_slice(text.as_bytes());
    };
    write_string(&mut plain, &content.name);
    plain.extend_from_slice(&content.profile_type.to_be_bytes());
    write_string(&mut plain, &content.config);
    if content.profile_type != 0 {
        write_string(&mut plain, &content.remote_path);
    }
    if content.profile_type == 2 {
        plain.push(u8::from(content.auto_update));
        plain.extend_from_slice(&content.auto_update_interval.to_be_bytes());
        plain.extend_from_slice(&content.last_updated.to_be_bytes());
    }
    let mut out = vec![3u8, 1u8];
    let mut encoder = flate2::write::GzEncoder::new(&mut out, flate2::Compression::default());
    let _ = encoder.write_all(&plain);
    let _ = encoder.finish();
    out
}
