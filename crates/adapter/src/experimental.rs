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
/// Boundedness batch 3: hard cap on a saved record's
/// content (rule-set / subscription / external-UI cache
/// payloads). Remote bodies are already capped at 32MiB
/// by the HTTP client and SRS plain text at 128MiB; a
/// cache record larger than this is corrupt or hostile
/// and is rejected instead of being copied into memory
/// on every load/refresh.
pub const MAX_SAVED_BINARY_CONTENT: usize = 128 << 20;
/// ETag / URL-hash sanity caps (real values are tens of
/// bytes); oversized metadata marks a corrupt record.
pub const MAX_SAVED_BINARY_ETAG: usize = 64 << 10;
pub const MAX_SAVED_BINARY_URL_HASH: usize = 1024;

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
    /// Exact marshaled length (version 2).
    pub fn marshal_len(&self) -> usize {
        fn uvarint_len(mut value: u64) -> usize {
            let mut len = 1;
            while value >= 0x80 {
                value >>= 7;
                len += 1;
            }
            len
        }
        1 + uvarint_len(self.content.len() as u64)
            + self.content.len()
            + 8
            + uvarint_len(self.last_etag.len() as u64)
            + self.last_etag.len()
            + uvarint_len(self.url_hash.len() as u64)
            + self.url_hash.len()
    }

    /// Append the marshaled record to `out` (streaming
    /// form: callers building an envelope write header +
    /// record + trailer into one allocation instead of
    /// materializing the payload twice).
    pub fn marshal_into(&self, out: &mut Vec<u8>) {
        out.reserve(self.marshal_len());
        out.push(2u8);
        write_uvarint(out, self.content.len() as u64);
        out.extend_from_slice(&self.content);
        out.extend_from_slice(&self.last_updated_unix.to_be_bytes());
        write_uvarint(out, self.last_etag.len() as u64);
        out.extend_from_slice(self.last_etag.as_bytes());
        write_uvarint(out, self.url_hash.len() as u64);
        out.extend_from_slice(&self.url_hash);
    }

    /// adapter.SavedBinary.MarshalBinary (version 2).
    /// One exact-size allocation (the previous push-built
    /// vec doubled through the content size).
    pub fn marshal(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.marshal_len());
        self.marshal_into(&mut out);
        out
    }

    /// True when the record fits the content/metadata
    /// caps and may be persisted.
    pub fn within_caps(&self) -> bool {
        self.content.len() <= MAX_SAVED_BINARY_CONTENT
            && self.last_etag.len() <= MAX_SAVED_BINARY_ETAG
            && self.url_hash.len() <= MAX_SAVED_BINARY_URL_HASH
    }

    pub fn unmarshal(data: &[u8]) -> Option<SavedBinary> {
        let version = *data.first()?;
        if version != 1 && version != 2 {
            return None;
        }
        let mut pos = 1;
        let content_len = usize::try_from(read_uvarint(data, &mut pos)?).ok()?;
        if content_len > MAX_SAVED_BINARY_CONTENT {
            return None;
        }
        let content_end = pos.checked_add(content_len)?;
        let content = data.get(pos..content_end)?.to_vec();
        pos = content_end;
        let ts_end = pos.checked_add(8)?;
        let last_updated_unix = i64::from_be_bytes(data.get(pos..ts_end)?.try_into().ok()?);
        pos = ts_end;
        let etag_len = usize::try_from(read_uvarint(data, &mut pos)?).ok()?;
        if etag_len > MAX_SAVED_BINARY_ETAG {
            return None;
        }
        let etag_end = pos.checked_add(etag_len)?;
        let last_etag = String::from_utf8_lossy(data.get(pos..etag_end)?).into_owned();
        pos = etag_end;
        let url_hash = if version >= 2 {
            let hash_len = usize::try_from(read_uvarint(data, &mut pos)?).ok()?;
            if hash_len > MAX_SAVED_BINARY_URL_HASH {
                return None;
            }
            let hash_end = pos.checked_add(hash_len)?;
            let hash = data.get(pos..hash_end)?.to_vec();
            pos = hash_end;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversize_content_rejected_before_copy() {
        // Forged header claiming cap+1 content bytes: the
        // record is rejected on the length alone, without
        // needing cap+1 actual bytes present.
        let mut data = vec![2u8];
        write_uvarint(&mut data, (MAX_SAVED_BINARY_CONTENT + 1) as u64);
        data.extend_from_slice(b"tiny");
        assert!(SavedBinary::unmarshal(&data).is_none());
        // Oversized etag / url_hash metadata likewise.
        let mut record = SavedBinary {
            content: b"ok".to_vec(),
            last_etag: "x".repeat(MAX_SAVED_BINARY_ETAG + 1),
            ..Default::default()
        };
        assert!(!record.within_caps());
        assert!(SavedBinary::unmarshal(&record.marshal()).is_none());
        record.last_etag.clear();
        record.url_hash = vec![0; MAX_SAVED_BINARY_URL_HASH + 1];
        assert!(!record.within_caps());
        assert!(SavedBinary::unmarshal(&record.marshal()).is_none());
    }

    #[test]
    fn marshal_exact_capacity_and_round_trip() {
        let record = SavedBinary {
            hash: [7; 16],
            content: vec![0xAB; 100_000],
            last_updated_unix: 1_700_000_000,
            last_etag: "\"etag\"".into(),
            url_hash: vec![3; 32],
        };
        let data = record.marshal();
        assert_eq!(data.len(), record.marshal_len());
        assert_eq!(data.capacity(), data.len(), "one exact allocation");
        // Streaming form appends into an envelope buffer.
        let mut envelope = b"hdr".to_vec();
        record.marshal_into(&mut envelope);
        assert_eq!(&envelope[3..], data.as_slice());
        let back = SavedBinary::unmarshal(&data).unwrap();
        assert_eq!(back.content, record.content);
        assert_eq!(back.last_updated_unix, record.last_updated_unix);
        assert_eq!(back.last_etag, record.last_etag);
        assert_eq!(back.url_hash, record.url_hash);
        assert!(record.within_caps());
    }
}
