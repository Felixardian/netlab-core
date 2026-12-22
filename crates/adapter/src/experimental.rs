//! Experimental/cachefile boundary types (official:
//! `adapter/experimental.go`).
//!
//! Phase 3d: `SavedBinary` moved here from the engine's
//! service state so the group domain (provider cache
//! records) and the engine (cache_file store, rule-set
//! and external-UI records) share one type without the
//! group crate depending on the engine. Wire format and
//! semantics are unchanged.

/// One saved binary record (adapter/experimental.go
/// SavedBinary + the SBR branch envelope in
/// experimental/cachefile/saved_binary.go; Hash is MD5,
/// common/hash).
#[derive(Debug, Clone, Default)]
pub struct SavedBinary {
    pub hash: [u8; 16],
    pub content: Vec<u8>,
    pub last_updated_unix: i64,
    pub last_etag: String,
    pub url_hash: Vec<u8>,
}

fn write_uvarint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn read_uvarint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = *data.get(*pos)?;
        *pos += 1;
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

impl SavedBinary {
    /// adapter.SavedBinary.MarshalBinary (version 2).
    pub fn marshal(&self) -> Vec<u8> {
        let mut out = vec![2u8];
        write_uvarint(&mut out, self.content.len() as u64);
        out.extend_from_slice(&self.content);
        out.extend_from_slice(&self.last_updated_unix.to_be_bytes());
        write_uvarint(&mut out, self.last_etag.len() as u64);
        out.extend_from_slice(self.last_etag.as_bytes());
        write_uvarint(&mut out, self.url_hash.len() as u64);
        out.extend_from_slice(&self.url_hash);
        out
    }

    pub fn unmarshal(data: &[u8]) -> Option<SavedBinary> {
        let version = *data.first()?;
        if version != 1 && version != 2 {
            return None;
        }
        let mut pos = 1;
        let content_len = read_uvarint(data, &mut pos)? as usize;
        let content = data.get(pos..pos + content_len)?.to_vec();
        pos += content_len;
        let last_updated_unix = i64::from_be_bytes(data.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let etag_len = read_uvarint(data, &mut pos)? as usize;
        let last_etag = String::from_utf8_lossy(data.get(pos..pos + etag_len)?).into_owned();
        pos += etag_len;
        let url_hash = if version >= 2 {
            let hash_len = read_uvarint(data, &mut pos)? as usize;
            let hash = data.get(pos..pos + hash_len)?.to_vec();
            pos += hash_len;
            hash
        } else {
            Vec::new()
        };
        let _ = pos;
        Some(SavedBinary {
            hash: [0; 16],
            content,
            last_updated_unix,
            last_etag,
            url_hash,
        })
    }
}
