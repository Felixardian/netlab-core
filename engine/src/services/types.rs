// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One tracked TCP connection (official
/// `common/trafficcontrol` TrackerMetadata subset).
pub struct ConnectionInfo {
    pub id: String,
    /// Numeric connection id for log prefixes (log ID).
    pub seq: u32,
    pub created: Instant,
    pub inbound: String,
    pub network: String,
    pub host: String,
    pub destination_port: u16,
    pub source: Option<String>,
    pub outbound: String,
    pub start_unix: u64,
    pub upload: Arc<AtomicU64>,
    pub download: Arc<AtomicU64>,
    pub(crate) closed: Arc<AtomicBool>,
    // trafficcontrol.TrackerMetadata fields for clash_api
    // /connections and observability.
    pub inbound_type: String,
    pub source_ip: Option<std::net::IpAddr>,
    pub source_port: Option<u16>,
    pub destination_ip: Option<std::net::IpAddr>,
    pub domain: String,
    pub sniff_host: String,
    pub process_path: String,
    pub package_name: String,
    pub user: String,
    pub user_id: Option<i32>,
    pub source_mac: String,
    pub source_hostname: String,
    pub outbound_type: String,
    pub chain: Vec<String>,
    /// `<rule> => <action>` or None for final.
    pub rule: Option<String>,
    pub start_unix_ms: u64,
    /// 0 while open.
    pub closed_unix_ms: AtomicU64,
}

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

impl SavedBinary {
    /// adapter.SavedBinary.MarshalBinary (version 2).
    pub(crate) fn marshal(&self) -> Vec<u8> {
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

    pub(crate) fn unmarshal(data: &[u8]) -> Option<SavedBinary> {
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

pub(crate) fn md5_hash(data: &[u8]) -> [u8; 16] {
    use md5::Digest;
    md5::Md5::digest(data).into()
}

pub(crate) fn sha256_hash(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

pub(crate) const BRANCH_MAGIC: &[u8] = b"\x00reF1nd:SavedBinary\x00";

pub(crate) fn marshal_branch_binary(value: &SavedBinary) -> Vec<u8> {
    let payload = value.marshal();
    let mut out = BRANCH_MAGIC.to_vec();
    out.push(1);
    write_uvarint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&value.hash);
    out
}

pub(crate) fn unmarshal_branch_binary(data: &[u8]) -> Option<SavedBinary> {
    let rest = data.strip_prefix(BRANCH_MAGIC)?;
    if rest.first() != Some(&1) {
        return None;
    }
    let mut pos = 1;
    let length = read_uvarint(rest, &mut pos)? as usize;
    if rest.len() - pos != length + 16 {
        return None;
    }
    let mut value = SavedBinary::unmarshal(&rest[pos..pos + length])?;
    value.hash = rest[pos + length..].try_into().ok()?;
    Some(value)
}
