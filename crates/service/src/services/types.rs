// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) use common::unix_now;

/// ConnectionInfo moved to the tunnel crate with the
/// connection table (Phase 3f); service surfaces read
/// it through tunnel manager snapshot accessors.
/// NTP sync state (official sing `common/ntp` TimeService).
#[derive(Debug, Clone, Default)]
pub struct NtpStatus {
    pub server: Option<String>,
    pub last_sync_unix: Option<u64>,
    /// Clock offset at last sync, milliseconds (upstream
    /// `clockOffset`; add to local time for corrected time).
    pub offset_ms: Option<i64>,
    /// Same offset at nanosecond precision (upstream
    /// time.Duration); `time_now()` applies this one.
    pub offset_nanos: Option<i64>,
    pub last_error: Option<String>,
}

/// clash_api external UI download state (server.go
/// lastEtag/lastUpdated).
#[derive(Default)]
pub struct ExternalUiState {
    pub last_etag: String,
    pub last_updated_unix: i64,
}

/// adapter.FakeIPMetadata decoded: (inet4 range, inet6
/// range, inet4 current, inet6 current).
pub(crate) type FakeIpMetadata = (
    Option<(u128, u32)>,
    Option<(u128, u32)>,
    Option<u128>,
    Option<u128>,
);

/// SavedBinary moved to adapter (Phase 3d, official
/// adapter/experimental.go) so the group domain shares
/// the provider cache record type; re-exported for the
/// existing service paths.
pub use adapter::SavedBinary;

pub(crate) fn write_uvarint(out: &mut Vec<u8>, mut value: u64) {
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

pub(crate) fn read_uvarint(data: &[u8], pos: &mut usize) -> Option<u64> {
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

/// Hash helpers moved to common (Phase 3d); re-exported
/// for the existing service paths.
pub(crate) use common::{md5_hash, sha256_hash};

pub(crate) const BRANCH_MAGIC: &[u8] = b"\x00reF1nd:SavedBinary\x00";

pub(crate) fn marshal_branch_binary(value: &SavedBinary) -> Vec<u8> {
    // One allocation: envelope header + streamed record +
    // hash trailer (the payload used to be materialized
    // separately and copied in).
    let payload_len = value.marshal_len();
    let mut out = Vec::with_capacity(BRANCH_MAGIC.len() + 1 + 10 + payload_len + 16);
    out.extend_from_slice(BRANCH_MAGIC);
    out.push(1);
    write_uvarint(&mut out, payload_len as u64);
    value.marshal_into(&mut out);
    out.extend_from_slice(&value.hash);
    out
}

pub(crate) fn unmarshal_branch_binary(data: &[u8]) -> Option<SavedBinary> {
    let rest = data.strip_prefix(BRANCH_MAGIC)?;
    if rest.first() != Some(&1) {
        return None;
    }
    let mut pos = 1;
    let length = usize::try_from(read_uvarint(rest, &mut pos)?).ok()?;
    // Content cap plus metadata slack: reject a forged
    // envelope length before slicing/copying anything.
    if length > adapter::MAX_SAVED_BINARY_CONTENT + (128 << 10) {
        return None;
    }
    if rest.len().checked_sub(pos) != length.checked_add(16) {
        return None;
    }
    let mut value = SavedBinary::unmarshal(&rest[pos..pos + length])?;
    value.hash = rest[pos + length..].try_into().ok()?;
    Some(value)
}

/// 304 metadata patch (boundedness batch 3): update a
/// branch record's last-updated + URL hash in place,
/// walking offsets only — the content bytes are never
/// copied (same allocation, untouched span) when the
/// URL-hash length is unchanged, which is the steady
/// state (SHA-256, 32 bytes). A length change rebuilds
/// the record with one content copy. Returns false for
/// a malformed/oversize record, leaving `data` as-is
/// where possible.
pub(crate) fn patch_branch_binary_metadata(
    data: &mut Vec<u8>,
    last_updated_unix: i64,
    url_hash: &[u8],
) -> bool {
    // Locate payload: magic + version + uvarint length.
    let Some(rest) = data.strip_prefix(BRANCH_MAGIC) else {
        return false;
    };
    if rest.first() != Some(&1) {
        return false;
    }
    let mut pos = 1;
    let Some(length) = read_uvarint(rest, &mut pos).and_then(|v| usize::try_from(v).ok()) else {
        return false;
    };
    if length > adapter::MAX_SAVED_BINARY_CONTENT + (128 << 10)
        || rest.len().checked_sub(pos) != length.checked_add(16)
    {
        return false;
    }
    let payload_start = BRANCH_MAGIC.len() + pos;
    // Walk the SavedBinary payload offsets.
    let payload = &data[payload_start..payload_start + length];
    let version = match payload.first() {
        Some(version @ (1 | 2)) => *version,
        _ => return false,
    };
    let mut cursor = 1;
    let Some(content_len) =
        read_uvarint(payload, &mut cursor).and_then(|v| usize::try_from(v).ok())
    else {
        return false;
    };
    if content_len > adapter::MAX_SAVED_BINARY_CONTENT {
        return false;
    }
    let Some(ts_offset) = cursor.checked_add(content_len) else {
        return false;
    };
    let Some(etag_len_at) = ts_offset.checked_add(8) else {
        return false;
    };
    let mut etag_cursor = etag_len_at;
    let Some(etag_len) =
        read_uvarint(payload, &mut etag_cursor).and_then(|v| usize::try_from(v).ok())
    else {
        return false;
    };
    let Some(hash_len_at) = etag_cursor.checked_add(etag_len) else {
        return false;
    };
    if version < 2 {
        // No URL-hash field to patch: rebuild as v2 via
        // the full record (legacy migration path).
        let Some(mut value) = unmarshal_branch_binary(data) else {
            return false;
        };
        value.last_updated_unix = last_updated_unix;
        value.url_hash = url_hash.to_vec();
        *data = marshal_branch_binary(&value);
        return true;
    }
    let mut hash_cursor = hash_len_at;
    let Some(hash_len) =
        read_uvarint(payload, &mut hash_cursor).and_then(|v| usize::try_from(v).ok())
    else {
        return false;
    };
    if hash_cursor.checked_add(hash_len) != Some(length) {
        return false;
    }
    if hash_len == url_hash.len() {
        // Steady state: patch timestamp + hash bytes in
        // place; content span and allocation untouched.
        data[payload_start + ts_offset..payload_start + ts_offset + 8]
            .copy_from_slice(&last_updated_unix.to_be_bytes());
        data[payload_start + hash_cursor..payload_start + hash_cursor + hash_len]
            .copy_from_slice(url_hash);
        return true;
    }
    // Hash length changed: rebuild with a single content
    // copy through the parsed record.
    let Some(mut value) = unmarshal_branch_binary(data) else {
        return false;
    };
    value.last_updated_unix = last_updated_unix;
    value.url_hash = url_hash.to_vec();
    *data = marshal_branch_binary(&value);
    true
}

#[cfg(test)]
mod branch_binary_tests {
    use super::*;

    #[test]
    fn metadata_patch_is_in_place_and_preserves_content() {
        let value = SavedBinary {
            hash: [9; 16],
            content: vec![0x5A; 50_000],
            last_updated_unix: 111,
            last_etag: "\"e\"".into(),
            url_hash: vec![1; 32],
        };
        let mut data = marshal_branch_binary(&value);
        let ptr = data.as_ptr();
        let content_span = data.windows(4).position(|w| w == [0x5A; 4]).unwrap();
        assert!(patch_branch_binary_metadata(&mut data, 222, &[2; 32]));
        // Zero-copy: same allocation, content untouched.
        assert_eq!(data.as_ptr(), ptr);
        assert!(data[content_span..content_span + 50_000]
            .iter()
            .all(|b| *b == 0x5A));
        let back = unmarshal_branch_binary(&data).unwrap();
        assert_eq!(back.content, value.content);
        assert_eq!(back.hash, [9; 16]);
        assert_eq!(back.last_updated_unix, 222);
        assert_eq!(back.url_hash, vec![2; 32]);
        assert_eq!(back.last_etag, "\"e\"");
        // Length-changing hash rebuilds correctly.
        assert!(patch_branch_binary_metadata(&mut data, 333, &[3; 16]));
        let back = unmarshal_branch_binary(&data).unwrap();
        assert_eq!(back.last_updated_unix, 333);
        assert_eq!(back.url_hash, vec![3; 16]);
        assert_eq!(back.content, value.content);
        // Malformed input is rejected.
        assert!(!patch_branch_binary_metadata(
            &mut vec![1, 2, 3],
            1,
            &[0; 32]
        ));
    }
}
