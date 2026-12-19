//! Services / experimental runtime: log wiring, cache_file,
//! clash_api, ntp, and startup rejection of unported sections.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Log construction: `log/log.go` New, levels `log/level.go`.
//! - Cache file: `experimental/cachefile/cache.go` (path default
//!   `cache.db`, cache_id namespacing, LoadMode/StoreMode,
//!   LoadSelected/StoreSelected, fakeip store), `dns_cache.go`
//!   (store_dns), selector restore/store in
//!   `protocol/group/selector.go`, mode restore in
//!   `experimental/clashmode/manager.go` Start/SetMode (unknown
//!   mode is a no-op, DNS cache cleared, mode persisted).
//! - Clash API routes/auth/errors: `experimental/clashapi/
//!   {server,configs,proxies,rules,connections}.go`,
//!   `errors.go`; mode list from rules:
//!   `experimental/clashmode/mode_list.go` CalculateModeList
//!   (default mode "Rule", prepended when absent).
//! - NTP: `option/ntp.go`, wiring in `box.go` (enabled gate,
//!   write_to_system security check, dialer), sing `common/ntp`
//!   service semantics (periodic sync, time service for TLS).
//! - Unported services/experimental sections are modeled in
//!   option::service and rejected here at startup, all listed.
//!
//! Deviations:
//! - Cache file is the official bbolt layout (crate::bbolt);
//!   a cache.db written by the official kernel is readable
//!   here and vice versa. Whole-tree rewrite through the
//!   lifetime flock()ed file instead of in-place bbolt
//!   transactions (see bbolt module docs). A pre-bbolt JSON cache.db
//!   from this kernel is migrated into the bucket shape.
//!   store_rdrc is its own channel (rdrc2 bucket,
//!   rdrc_timeout, deprecated warning); the only upstream
//!   consumer is the DNS response-checker path
//!   (dns/client.go LoadRDRC/SaveRDRCAsync), which this
//!   kernel does not have, so entries are stored/cleaned
//!   but never consulted.
//! - Clash API: websocket upgrade for /traffic, /logs,
//!   /connections and /memory (panels connect over ws with
//!   ?token= auth), plain HTTP streaming otherwise.
//!   /script and /profile/tracing replicate the upstream
//!   stubs (400 not implemented / 204 / 404). PUT /gc and
//!   /debug/pprof are unreachable upstream too
//!   (setupMetaAPI mounts them on a discarded router), so
//!   they 404 here as well. PUT /configs reload is not
//!   mounted (no ConfigChecker in this kernel), matching
//!   upstream without one: chi answers 405 for a known path
//!   with an unregistered method, and so does this handler.
//! - External UI (experimental/clashapi/server.go +
//!   server_resources.go): checkAndDownload runs
//!   synchronously before the listener binds (download
//!   failure only logs, as upstream), update interval
//!   clamps to >= 1h, etag/lastUpdated/urlHash persist in
//!   cache_file when enabled (`.etag`/`.external-ui-url`
//!   markers remain as the no-cache fallback), and
//!   external_ui_http_client + external_ui_download_detour
//!   together fail startup with the upstream text. The
//!   download keeps a 300s cap upstream does not have, so
//!   a hung UI host cannot stall startup forever.
//! - experimental.debug: listen serves /debug/gc,
//!   /debug/memory and /debug/pprof (index + cmdline real;
//!   profile/symbol/trace and named profiles answer 501 —
//!   Go pprof formats have no Rust equivalent). The Go
//!   runtime knobs are accepted and logged, not applied.
//!   oom_killer presence fails startup (upstream text).
//! - experimental.observability: full HTTP surface under
//!   clash_api /observability/v1. Memory/goroutine figures
//!   are process equivalents (RSS, OS thread count), not Go
//!   runtime stats. Closed-connection retention defaults
//!   (1000, no TTL) match trafficcontrol; observability
//!   overrides limit/TTL as upstream.
//! - NTP (sing `common/ntp` service.go/message.go/ntp.go,
//!   wiring in `box.go`): server defaults to time.apple.com,
//!   port 0 to 123, interval <= 0 to 30m; the first sync blocks
//!   startup (failure only logs, as upstream Start), then a
//!   ticker-grid loop re-syncs; detour dials UDP through the
//!   named outbound (domain passed through unless an explicit
//!   domain_resolver resolves it first, `common/dialer`
//!   NewWithOptions); write_to_system sets the system clock
//!   after each sync on Linux (clock_settime; upstream
//!   settimeofday on linux/darwin, SetSystemTime on windows,
//!   ErrInvalid elsewhere incl. Android — darwin/windows are
//!   not implemented here and log the failure like upstream
//!   logs a SetSystemTime error; no host SecurityPolicy is
//!   modeled, matching upstream's nil-policy allow). The
//!   synced offset is exposed via `ntp_status()` and
//!   `time_now()` (upstream TimeService.TimeFunc), but is NOT
//!   yet fed into the TLS/REALITY/uTLS/vmess/shadowsocks-2022/
//!   IKEv2/MASQUE/urltest time consumers upstream wires via
//!   `ntp.TimeFuncFromContext` — those still read the system
//!   clock. There is no pause manager in this kernel, so the
//!   upstream pause/wake re-sync (service/pause RegisterTicker)
//!   does not happen; the ticker simply resumes after wake.

use crate::{geo, Engine};
use common::{msg, BoxStream, CoreError, LogLevel, Logger, Target};
use option::OutboundKind;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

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
type FakeIpMetadata = (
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
    fn marshal(&self) -> Vec<u8> {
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

    fn unmarshal(data: &[u8]) -> Option<SavedBinary> {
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

const BRANCH_MAGIC: &[u8] = b"\x00reF1nd:SavedBinary\x00";

fn marshal_branch_binary(value: &SavedBinary) -> Vec<u8> {
    let payload = value.marshal();
    let mut out = BRANCH_MAGIC.to_vec();
    out.push(1);
    write_uvarint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&value.hash);
    out
}

fn unmarshal_branch_binary(data: &[u8]) -> Option<SavedBinary> {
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

type DnsCacheKey3 = (String, String, u16);

#[derive(Default)]
struct PendingWrites {
    dns_cache: HashMap<DnsCacheKey3, Vec<u8>>,
    rdrc: HashMap<DnsCacheKey3, u64>,
    count: usize,
    size: i64,
}

struct CacheState {
    root: crate::bbolt::Bucket,
    txid: u64,
    pending: PendingWrites,
    writing: Option<PendingWrites>,
    /// FakeIP ranges from config (base, prefix, is_v6) for
    /// metadata; set once at start_cache_file.
    fakeip_range4: Option<(u128, u32)>,
    fakeip_range6: Option<(u128, u32)>,
    /// Last allocated offsets, mirroring dns FakeIpState
    /// counters so metadata current addresses stay truthful
    /// even when store_fakeip snapshots race.
    fakeip_next4: u32,
    fakeip_next6: u128,
}

/// cache_file on the official bbolt layout
/// (experimental/cachefile/*.go; see crate::bbolt for the
/// file format and its deviations). Bucket names and
/// namespacing follow cache.go: selected/group_expand/
/// rule_set/external_ui/ref1nd{rule_set,outbound_provider}/
/// rdrc2/dns_cache live under the cache_id namespace bucket
/// (`0x00` + cache_id) when set; clash_mode is a top-level
/// bucket keyed by `default` or the namespace key; the
/// fakeip_* buckets are always top-level.
pub struct CacheFile {
    path: String,
    cache_id: String,
    pub store_fakeip: bool,
    pub store_dns: bool,
    pub store_rdrc: bool,
    rdrc_timeout: Duration,
    buffer_size: i64,
    flush_interval: Duration,
    state: Mutex<CacheState>,
    /// Serializes flush() like official flushAccess.
    flush_lock: Mutex<()>,
    /// Wakeup for the pending flush loop (buffer full or
    /// flush_interval timer armed by the first pending entry).
    flush_notify: Arc<tokio::sync::Notify>,
    logger: Arc<Logger>,
    /// Lifetime flock on the cache file (bbolt Open holds
    /// LOCK_EX until Close; cache.go retries a 1s lock
    /// timeout up to 10 times). Rewrites go through this
    /// handle so the locked inode is never replaced.
    /// On non-unix the handle is held without a lock.
    lock_file: Mutex<Option<std::fs::File>>,
}

const BUCKET_SELECTED: &[u8] = b"selected";
const BUCKET_EXPAND: &[u8] = b"group_expand";
const BUCKET_MODE: &[u8] = b"clash_mode";
const BUCKET_RULE_SET: &[u8] = b"rule_set";
const BUCKET_EXTERNAL_UI: &[u8] = b"external_ui";
const BUCKET_BRANCH: &[u8] = b"ref1nd";
const BUCKET_OUTBOUND_PROVIDER: &[u8] = b"outbound_provider";
const BUCKET_RDRC: &[u8] = b"rdrc2";
const BUCKET_DNS_CACHE: &[u8] = b"dns_cache";
const BUCKET_FAKEIP: &[u8] = b"fakeip_address";
const BUCKET_FAKEIP_DOMAIN4: &[u8] = b"fakeip_domain4";
const BUCKET_FAKEIP_DOMAIN6: &[u8] = b"fakeip_domain6";
const KEY_FAKEIP_METADATA: &[u8] = b"fakeip_metadata";
const BUCKET_NAME_LIST: &[&[u8]] = &[
    BUCKET_SELECTED,
    BUCKET_EXPAND,
    BUCKET_MODE,
    BUCKET_RULE_SET,
    BUCKET_EXTERNAL_UI,
    BUCKET_BRANCH,
    BUCKET_RDRC,
    BUCKET_DNS_CACHE,
];

/// bbolt flock with timeout (unix flock(2) LOCK_EX|LOCK_NB
/// polled until the deadline). Non-unix: no lock, always
/// succeeds (stated deviation; bbolt uses LockFileEx there).
#[cfg(unix)]
fn try_flock(file: &std::fs::File, timeout: Duration) -> bool {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: fd is owned by `file` for the call.
        if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } == 0 {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(not(unix))]
fn try_flock(_file: &std::fs::File, _timeout: Duration) -> bool {
    true
}

impl CacheFile {
    #[allow(clippy::too_many_arguments)]
    fn open(
        path: String,
        cache_id: String,
        store_fakeip: bool,
        store_dns: bool,
        store_rdrc: bool,
        rdrc_timeout: Duration,
        buffer_size: u64,
        flush_interval: Duration,
        logger: Arc<Logger>,
    ) -> Result<CacheFile, CoreError> {
        // cache.go start(): open-or-create under the bbolt
        // lifetime flock (databaseOptions Timeout 1s, outer
        // loop 10 attempts: lock timeout retries immediately,
        // other non-corruption errors sleep 100ms, a corrupt
        // database is reset empty). The reset truncates in
        // place instead of unlinking so the lock (and inode)
        // survives, unlike upstream remove+reopen.
        if let Some(parent) = std::path::Path::new(&path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| msg(format!("cache_file {path}: {e}")))?;
            }
        }
        let mut root = crate::bbolt::Bucket::default();
        let mut lock_file: Option<std::fs::File> = None;
        let mut dirty = false;
        let mut last_error: Option<String> = None;
        for attempt in 0..10 {
            let mut file = match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
            {
                Ok(file) => file,
                Err(e) => {
                    last_error = Some(format!("cache_file {path}: {e}"));
                    if attempt < 9 {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    continue;
                }
            };
            if !try_flock(&file, Duration::from_secs(1)) {
                last_error = Some(format!("cache_file {path}: timeout waiting for file lock"));
                continue;
            }
            use std::io::{Read, Seek, SeekFrom, Write};
            let mut bytes = Vec::new();
            let read_result = file
                .seek(SeekFrom::Start(0))
                .and_then(|_| file.read_to_end(&mut bytes));
            if let Err(e) = read_result {
                last_error = Some(format!("cache_file {path}: {e}"));
                if attempt < 9 {
                    std::thread::sleep(Duration::from_millis(100));
                }
                continue;
            }
            if !bytes.is_empty() {
                if bytes.first() == Some(&b'{') {
                    // Pre-bbolt JSON cache.db written by this
                    // kernel: migrate namespaces into the
                    // official bucket shape instead of wiping
                    // selections/mode/fakeip on upgrade.
                    match migrate_legacy_json(&bytes) {
                        Some(migrated) => {
                            logger.log_tagged(
                                LogLevel::Info,
                                "cache-file",
                                "migrated legacy JSON cache to bbolt format",
                            );
                            root = migrated;
                            dirty = true;
                        }
                        None => {
                            logger.log_tagged(
                                LogLevel::Error,
                                "cache-file",
                                "database corrupted: invalid legacy cache: resetting",
                            );
                            let _ = file.set_len(0);
                            let _ = file.seek(SeekFrom::Start(0));
                            let _ = file.flush();
                            dirty = true;
                        }
                    }
                } else {
                    match crate::bbolt::parse(&bytes) {
                        Ok(parsed) => root = parsed,
                        Err(error) => {
                            logger.log_tagged(
                                LogLevel::Error,
                                "cache-file",
                                format!("database corrupted: {error}: resetting"),
                            );
                            let _ = file.set_len(0);
                            let _ = file.seek(SeekFrom::Start(0));
                            let _ = file.flush();
                            dirty = true;
                        }
                    }
                }
            }
            lock_file = Some(file);
            last_error = None;
            break;
        }
        if let Some(error) = last_error {
            return Err(msg(error));
        }
        // cache.go start() unknown-bucket cleanup. The
        // namespaced branch upstream deletes the namespace
        // bucket itself when it finds an unknown sub-bucket
        // (b.DeleteBucket(name) with the outer name); that
        // wipes every namespaced bucket, so it is not
        // replicated — unknown sub-buckets are deleted
        // individually instead (stated deviation).
        let top_keys: Vec<Vec<u8>> = root.entries.keys().cloned().collect();
        for name in top_keys {
            if name.first() == Some(&0) {
                if let Some(crate::bbolt::Entry::Bucket(namespace)) = root.entries.get_mut(&name) {
                    namespace
                        .entries
                        .retain(|key, _| BUCKET_NAME_LIST.contains(&key.as_slice()));
                }
            } else if !BUCKET_NAME_LIST.contains(&name.as_slice()) && !name.starts_with(b"fakeip_")
            {
                root.entries.remove(&name);
            }
        }
        let cache = CacheFile {
            path,
            cache_id,
            store_fakeip,
            store_dns,
            store_rdrc,
            rdrc_timeout,
            buffer_size: if buffer_size == 0 {
                1024 * 1024
            } else {
                buffer_size as i64
            },
            flush_interval,
            state: Mutex::new(CacheState {
                root,
                txid: 0,
                pending: PendingWrites::default(),
                writing: None,
                fakeip_range4: None,
                fakeip_range6: None,
                fakeip_next4: 0,
                fakeip_next6: 0,
            }),
            flush_lock: Mutex::new(()),
            flush_notify: Arc::new(tokio::sync::Notify::new()),
            logger,
            lock_file: Mutex::new(lock_file),
        };
        if dirty {
            // Persist the reset/migrated tree immediately
            // (upstream reset recreates the database file).
            let mut state = cache.state.lock().unwrap();
            if let Err(e) = cache.save_locked(&mut state) {
                cache
                    .logger
                    .log(LogLevel::Warn, format!("cache_file save failed: {e}"));
            }
        }
        Ok(cache)
    }

    fn namespace_key(&self) -> Option<Vec<u8>> {
        if self.cache_id.is_empty() {
            None
        } else {
            let mut key = vec![0u8];
            key.extend_from_slice(self.cache_id.as_bytes());
            Some(key)
        }
    }

    /// cache.go bucket(): namespaced lookup, no creation.
    fn bucket<'a>(
        &self,
        root: &'a crate::bbolt::Bucket,
        key: &[u8],
    ) -> Option<&'a crate::bbolt::Bucket> {
        match self.namespace_key() {
            None => root.bucket(key),
            Some(namespace) => root.bucket(&namespace)?.bucket(key),
        }
    }

    /// cache.go createBucket().
    fn create_bucket<'a>(
        &self,
        root: &'a mut crate::bbolt::Bucket,
        key: &[u8],
    ) -> &'a mut crate::bbolt::Bucket {
        match self.namespace_key() {
            None => root.bucket_mut(key),
            Some(namespace) => root.bucket_mut(&namespace).bucket_mut(key),
        }
    }

    fn delete_bucket(&self, root: &mut crate::bbolt::Bucket, key: &[u8]) {
        match self.namespace_key() {
            None => root.delete_bucket(key),
            Some(namespace) => {
                if let Some(crate::bbolt::Entry::Bucket(bucket)) = root.entries.get_mut(&namespace)
                {
                    bucket.delete_bucket(key);
                }
            }
        }
    }

    fn save_locked(&self, state: &mut CacheState) -> Result<(), CoreError> {
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
            }
        }
        state.txid += 1;
        let bytes = crate::bbolt::serialize(&state.root, state.txid);
        // Write through the flock()ed handle: renaming a tmp
        // file over the path would replace the locked inode
        // and silently drop the lifetime lock. A crash
        // mid-write leaves a corrupt file, which the next
        // open resets (cache.go corrupted-database path).
        let mut guard = self.lock_file.lock().unwrap();
        match guard.as_mut() {
            Some(file) => {
                use std::io::{Seek, SeekFrom, Write};
                file.seek(SeekFrom::Start(0))
                    .and_then(|_| file.write_all(&bytes))
                    .and_then(|_| file.set_len(bytes.len() as u64))
                    .and_then(|_| file.sync_all())
                    .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))
            }
            None => {
                let tmp = format!("{}.tmp", self.path);
                std::fs::write(&tmp, bytes)
                    .and_then(|_| std::fs::rename(&tmp, &self.path))
                    .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))
            }
        }
    }

    /// Mutate the bucket tree and persist (official batch()).
    fn mutate(&self, f: impl FnOnce(&Self, &mut crate::bbolt::Bucket)) {
        let mut state = self.state.lock().unwrap();
        f(self, &mut state.root);
        if let Err(e) = self.save_locked(&mut state) {
            self.logger
                .log(LogLevel::Warn, format!("cache_file save failed: {e}"));
        }
    }

    fn read<T>(&self, f: impl FnOnce(&Self, &crate::bbolt::Bucket) -> T) -> T {
        let state = self.state.lock().unwrap();
        f(self, &state.root)
    }

    pub fn load_mode(&self) -> Option<String> {
        self.read(|cache, root| {
            let bucket = root.bucket(BUCKET_MODE)?;
            let key = cache.namespace_key().unwrap_or_else(|| b"default".to_vec());
            bucket
                .get(&key)
                .map(|value| String::from_utf8_lossy(value).into_owned())
                .filter(|mode| !mode.is_empty())
        })
    }

    pub fn store_mode(&self, mode: &str) {
        let mode = mode.to_string();
        self.mutate(|cache, root| {
            let key = cache.namespace_key().unwrap_or_else(|| b"default".to_vec());
            root.bucket_mut(BUCKET_MODE).put(key, mode.into_bytes());
        });
    }

    pub fn load_selected(&self) -> HashMap<String, String> {
        self.read(|cache, root| {
            cache
                .bucket(root, BUCKET_SELECTED)
                .map(|bucket| {
                    bucket
                        .entries
                        .iter()
                        .filter_map(|(k, v)| match v {
                            crate::bbolt::Entry::Value(value) if !value.is_empty() => Some((
                                String::from_utf8_lossy(k).into_owned(),
                                String::from_utf8_lossy(value).into_owned(),
                            )),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default()
        })
    }

    pub fn store_selected(&self, group: &str, member: &str) {
        let (group, member) = (group.to_string(), member.to_string());
        self.mutate(|cache, root| {
            cache
                .create_bucket(root, BUCKET_SELECTED)
                .put(group.into_bytes(), member.into_bytes());
        });
    }

    /// cache.go LoadGroupExpand: (isExpand, loaded).
    pub fn load_group_expand(&self, group: &str) -> (bool, bool) {
        self.read(|cache, root| {
            match cache
                .bucket(root, BUCKET_EXPAND)
                .and_then(|bucket| bucket.get(group.as_bytes()))
            {
                Some([value]) => (*value == 1, true),
                _ => (false, false),
            }
        })
    }

    pub fn store_group_expand(&self, group: &str, expand: bool) {
        let group = group.to_string();
        self.mutate(|cache, root| {
            cache
                .create_bucket(root, BUCKET_EXPAND)
                .put(group.into_bytes(), vec![u8::from(expand)]);
        });
    }

    fn load_branch_binary(&self, kind: &[u8], tag: &str, legacy: bool) -> Option<SavedBinary> {
        self.read(|cache, root| {
            if let Some(data) = cache
                .bucket(root, BUCKET_BRANCH)
                .and_then(|namespace| namespace.bucket(kind))
                .and_then(|bucket| bucket.get(tag.as_bytes()))
            {
                // A corrupt new record must not resurrect an
                // old record (saved_binary.go).
                return unmarshal_branch_binary(data);
            }
            if !legacy {
                return None;
            }
            let data = cache.bucket(root, kind)?.get(tag.as_bytes())?;
            if data.is_empty() || (data[0] != 1 && data[0] != 2) {
                return None;
            }
            let mut value = SavedBinary::unmarshal(data)?;
            if !value.content.is_empty() {
                value.hash = md5_hash(&value.content);
            }
            Some(value)
        })
    }

    fn save_branch_binary(&self, kind: &[u8], tag: &str, value: &SavedBinary) {
        let data = marshal_branch_binary(value);
        let tag = tag.to_string();
        let kind = kind.to_vec();
        self.mutate(|cache, root| {
            cache
                .create_bucket(root, BUCKET_BRANCH)
                .bucket_mut(&kind)
                .put(tag.into_bytes(), data);
        });
    }

    pub fn load_rule_set(&self, tag: &str) -> Option<SavedBinary> {
        self.load_branch_binary(BUCKET_RULE_SET, tag, true)
    }

    pub fn save_rule_set(&self, tag: &str, value: &SavedBinary) {
        self.save_branch_binary(BUCKET_RULE_SET, tag, value);
    }

    pub fn load_subscription(&self, tag: &str) -> Option<SavedBinary> {
        self.load_branch_binary(BUCKET_OUTBOUND_PROVIDER, tag, false)
    }

    pub fn save_subscription(&self, tag: &str, value: &SavedBinary) {
        self.save_branch_binary(BUCKET_OUTBOUND_PROVIDER, tag, value);
    }

    pub fn load_external_ui(&self, tag: &str) -> Option<SavedBinary> {
        self.read(|cache, root| {
            let data = cache
                .bucket(root, BUCKET_EXTERNAL_UI)?
                .get(tag.as_bytes())?;
            if data.is_empty() {
                return None;
            }
            SavedBinary::unmarshal(data)
        })
    }

    pub fn save_external_ui(&self, tag: &str, value: &SavedBinary) {
        let data = value.marshal();
        let tag = tag.to_string();
        self.mutate(|cache, root| {
            cache
                .create_bucket(root, BUCKET_EXTERNAL_UI)
                .put(tag.into_bytes(), data);
        });
    }

    // ---- fakeip (experimental/cachefile/fakeip.go) ----

    pub fn set_fakeip_ranges(&self, range4: Option<(u128, u32)>, range6: Option<(u128, u32)>) {
        let mut state = self.state.lock().unwrap();
        state.fakeip_range4 = range4;
        state.fakeip_range6 = range6;
    }

    fn fakeip_metadata_bytes(state: &CacheState) -> Vec<u8> {
        // adapter/fakeip_metadata.go: four length-prefixed
        // netip Prefix/Addr MarshalBinary values. Prefix =
        // addr bytes + bits byte; invalid = empty.
        fn prefix(range: Option<(u128, u32)>, v6: bool) -> Vec<u8> {
            match range {
                None => Vec::new(),
                Some((base, bits)) => {
                    let mut out = if v6 {
                        base.to_be_bytes().to_vec()
                    } else {
                        (base as u32).to_be_bytes().to_vec()
                    };
                    out.push(bits as u8);
                    out
                }
            }
        }
        fn current(range: Option<(u128, u32)>, next: u128, v6: bool) -> Vec<u8> {
            match range {
                None => Vec::new(),
                Some((base, _)) => {
                    // Official pool current starts at
                    // network+1 before any allocation.
                    let value = base + next.max(1);
                    if v6 {
                        value.to_be_bytes().to_vec()
                    } else {
                        (value as u32).to_be_bytes().to_vec()
                    }
                }
            }
        }
        let mut out = Vec::new();
        for part in [
            prefix(state.fakeip_range4, false),
            prefix(state.fakeip_range6, true),
            current(state.fakeip_range4, state.fakeip_next4 as u128, false),
            current(state.fakeip_range6, state.fakeip_next6, true),
        ] {
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(&part);
        }
        out
    }

    fn parse_fakeip_metadata(data: &[u8]) -> Option<FakeIpMetadata> {
        let mut pos = 0;
        let mut parts: Vec<&[u8]> = Vec::new();
        for _ in 0..4 {
            let len = u16::from_be_bytes(data.get(pos..pos + 2)?.try_into().ok()?) as usize;
            pos += 2;
            parts.push(data.get(pos..pos + len)?);
            pos += len;
        }
        fn prefix(part: &[u8]) -> Option<Option<(u128, u32)>> {
            match part.len() {
                0 => Some(None),
                5 => Some(Some((
                    u32::from_be_bytes(part[..4].try_into().ok()?) as u128,
                    u32::from(part[4]),
                ))),
                17 => Some(Some((
                    u128::from_be_bytes(part[..16].try_into().ok()?),
                    u32::from(part[16]),
                ))),
                _ => None,
            }
        }
        fn addr(part: &[u8]) -> Option<Option<u128>> {
            match part.len() {
                0 => Some(None),
                4 => Some(Some(u32::from_be_bytes(part.try_into().ok()?) as u128)),
                16 => Some(Some(u128::from_be_bytes(part.try_into().ok()?))),
                _ => None,
            }
        }
        Some((
            prefix(parts[0])?,
            prefix(parts[1])?,
            addr(parts[2])?,
            addr(parts[3])?,
        ))
    }

    /// Load persisted fakeip mappings in the dns snapshot
    /// shape (`domain#4`/`domain#6` -> ip, next offsets).
    /// Official store Start: metadata ranges must match the
    /// configured ranges or storage is reset (mappings
    /// wiped). A legacy-migrated file carries synthesized
    /// metadata only when ranges were known at migration;
    /// see migrate_legacy_json.
    pub fn load_fakeip(&self) -> (HashMap<String, String>, u32, u128) {
        let mut state = self.state.lock().unwrap();
        let metadata = state
            .root
            .bucket(BUCKET_FAKEIP)
            .and_then(|bucket| bucket.get(KEY_FAKEIP_METADATA))
            .and_then(Self::parse_fakeip_metadata);
        let ranges_match = match &metadata {
            Some((range4, range6, _, _)) => {
                *range4 == state.fakeip_range4 && *range6 == state.fakeip_range6
            }
            None => false,
        };
        if !ranges_match {
            // dns/transport/fakeip/store.go Start resetPools +
            // FakeIPReset. Only when a fakeip range is
            // configured at all; with no fakeip server the
            // buckets are left untouched.
            if state.fakeip_range4.is_some() || state.fakeip_range6.is_some() {
                state.root.delete_bucket(BUCKET_FAKEIP);
                state.root.delete_bucket(BUCKET_FAKEIP_DOMAIN4);
                state.root.delete_bucket(BUCKET_FAKEIP_DOMAIN6);
                state.fakeip_next4 = 0;
                state.fakeip_next6 = 0;
                if let Err(e) = self.save_locked(&mut state) {
                    self.logger
                        .log(LogLevel::Warn, format!("cache_file save failed: {e}"));
                }
            }
            return (HashMap::new(), 0, 0);
        }
        let (_, _, current4, current6) = metadata.unwrap();
        let next4 = match (state.fakeip_range4, current4) {
            (Some((base, _)), Some(current)) => {
                current.saturating_sub(base).min(u32::MAX as u128) as u32
            }
            _ => 0,
        };
        let next6 = match (state.fakeip_range6, current6) {
            (Some((base, _)), Some(current)) => current.saturating_sub(base),
            _ => 0,
        };
        state.fakeip_next4 = state.fakeip_next4.max(next4);
        state.fakeip_next6 = state.fakeip_next6.max(next6);
        // loadFakeIP: domain buckets only count when the
        // address bucket agrees.
        let mut map = HashMap::new();
        if let Some(address_bucket) = state.root.bucket(BUCKET_FAKEIP) {
            for (bucket_name, suffix, v6) in [
                (BUCKET_FAKEIP_DOMAIN4, "4", false),
                (BUCKET_FAKEIP_DOMAIN6, "6", true),
            ] {
                if let Some(domain_bucket) = state.root.bucket(bucket_name) {
                    for (domain, entry) in &domain_bucket.entries {
                        let crate::bbolt::Entry::Value(address) = entry else {
                            continue;
                        };
                        if address.len() != if v6 { 16 } else { 4 } || domain.is_empty() {
                            continue;
                        }
                        if address_bucket.get(address) == Some(domain.as_slice()) {
                            let ip: std::net::IpAddr = if v6 {
                                std::net::Ipv6Addr::from(
                                    <[u8; 16]>::try_from(address.as_slice()).unwrap(),
                                )
                                .into()
                            } else {
                                std::net::Ipv4Addr::from(
                                    <[u8; 4]>::try_from(address.as_slice()).unwrap(),
                                )
                                .into()
                            };
                            map.insert(
                                format!("{}#{suffix}", String::from_utf8_lossy(domain)),
                                ip.to_string(),
                            );
                        }
                    }
                }
            }
        }
        (map, state.fakeip_next4, state.fakeip_next6)
    }

    pub fn store_fakeip(&self, map: &HashMap<String, String>, next4: u32, next6: u128) {
        // Merge, never replace: exchange_fakeip snapshots and
        // stores on every query from concurrent tasks, so an
        // older snapshot can land after a newer one. Counters
        // only move forward. Each entry goes through the
        // official putFakeIP bidirectional dedupe.
        let entries: Vec<(String, String)> =
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let mut state = self.state.lock().unwrap();
        state.fakeip_next4 = state.fakeip_next4.max(next4);
        state.fakeip_next6 = state.fakeip_next6.max(next6);
        for (key, ip_text) in entries {
            let Ok(ip) = ip_text.parse::<std::net::IpAddr>() else {
                continue;
            };
            let domain = match key.rsplit_once('#') {
                Some((domain, "4" | "6")) => domain.to_string(),
                _ => key,
            };
            put_fakeip(&mut state.root, ip, &domain);
        }
        let metadata = Self::fakeip_metadata_bytes(&state);
        state
            .root
            .bucket_mut(BUCKET_FAKEIP)
            .put(KEY_FAKEIP_METADATA.to_vec(), metadata);
        if let Err(e) = self.save_locked(&mut state) {
            self.logger
                .log(LogLevel::Warn, format!("cache_file save failed: {e}"));
        }
    }

    /// clash_api fakeip flush (FakeIPReset): drop the three
    /// buckets including metadata. The in-memory allocation
    /// counters also restart (dns flush_fakeip), matching
    /// official Store.Reset.
    pub fn clear_fakeip(&self) {
        let mut state = self.state.lock().unwrap();
        state.root.delete_bucket(BUCKET_FAKEIP);
        state.root.delete_bucket(BUCKET_FAKEIP_DOMAIN4);
        state.root.delete_bucket(BUCKET_FAKEIP_DOMAIN6);
        state.fakeip_next4 = 0;
        state.fakeip_next6 = 0;
        if let Err(e) = self.save_locked(&mut state) {
            self.logger
                .log(LogLevel::Warn, format!("cache_file save failed: {e}"));
        }
    }

    // ---- dns_cache / rdrc pending writes (pending.go) ----

    fn enqueue_locked(&self, state: &mut CacheState, added: bool, size_delta: i64) {
        if added {
            state.pending.count += 1;
            if state.pending.count == 1 && !self.flush_interval.is_zero() {
                self.flush_notify.notify_one();
            }
        }
        state.pending.size += size_delta;
        if state.pending.size >= self.buffer_size {
            self.flush_notify.notify_one();
        }
    }

    /// SaveDNSCacheAsync: queue only; flush by buffer_size /
    /// flush_interval / explicit flush().
    pub fn store_dns_entry(
        &self,
        transport: &str,
        qname: &str,
        qtype: u16,
        expire_unix: u64,
        raw_message: &[u8],
    ) {
        let mut value = Vec::with_capacity(8 + raw_message.len());
        value.extend_from_slice(&expire_unix.to_be_bytes());
        value.extend_from_slice(raw_message);
        let key = (transport.to_string(), qname.to_string(), qtype);
        let mut state = self.state.lock().unwrap();
        let old_len = state
            .pending
            .dns_cache
            .get(&key)
            .map(|old| old.len() as i64);
        let size_delta = value.len() as i64 - old_len.unwrap_or(0)
            + if old_len.is_none() {
                qname.len() as i64
            } else {
                0
            };
        state.pending.dns_cache.insert(key, value);
        self.enqueue_locked(&mut state, old_len.is_none(), size_delta);
    }

    /// LoadDNSCache: pending/writing first, then the bucket.
    pub fn load_dns_entry(
        &self,
        transport: &str,
        qname: &str,
        qtype: u16,
    ) -> Option<(Vec<u8>, u64)> {
        let key = (transport.to_string(), qname.to_string(), qtype);
        let state = self.state.lock().unwrap();
        let pending_value = state
            .pending
            .dns_cache
            .get(&key)
            .or_else(|| {
                state
                    .writing
                    .as_ref()
                    .and_then(|writing| writing.dns_cache.get(&key))
            })
            .cloned();
        let value = match pending_value {
            Some(value) => Some(value),
            None => self
                .bucket(&state.root, BUCKET_DNS_CACHE)
                .and_then(|bucket| bucket.bucket(transport.as_bytes()))
                .and_then(|bucket| bucket.get(&dns_cache_key_bytes(qname, qtype)))
                .map(|value| value.to_vec()),
        }?;
        if value.len() < 8 {
            return None;
        }
        let expire = u64::from_be_bytes(value[..8].try_into().ok()?);
        Some((value[8..].to_vec(), expire))
    }

    /// All persisted dns_cache entries for startup restore:
    /// (transport bucket name, qname, qtype, expire, raw).
    pub fn load_dns(&self) -> Vec<(String, String, u16, u64, Vec<u8>)> {
        self.read(|cache, root| {
            let mut out = Vec::new();
            if let Some(bucket) = cache.bucket(root, BUCKET_DNS_CACHE) {
                for (transport, entry) in &bucket.entries {
                    let crate::bbolt::Entry::Bucket(transport_bucket) = entry else {
                        continue;
                    };
                    for (key, entry) in &transport_bucket.entries {
                        let crate::bbolt::Entry::Value(value) = entry else {
                            continue;
                        };
                        if key.len() < 2 || value.len() < 8 {
                            continue;
                        }
                        let qtype = u16::from_be_bytes([key[0], key[1]]);
                        let qname = String::from_utf8_lossy(&key[2..]).into_owned();
                        let expire = u64::from_be_bytes(value[..8].try_into().unwrap());
                        out.push((
                            String::from_utf8_lossy(transport).into_owned(),
                            qname,
                            qtype,
                            expire,
                            value[8..].to_vec(),
                        ));
                    }
                }
            }
            out
        })
    }

    /// ClearDNSCache (clash_api /cache/dns/flush reaches this
    /// through dnsRouter.ClearCache upstream).
    pub fn clear_dns_cache(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let mut state = self.state.lock().unwrap();
        let drained: Vec<_> = state.pending.dns_cache.drain().collect();
        for (key, entry) in drained {
            state.pending.count -= 1;
            state.pending.size -= (key.1.len() + entry.len()) as i64;
        }
        self.delete_bucket(&mut state.root, BUCKET_DNS_CACHE);
        if let Err(e) = self.save_locked(&mut state) {
            self.logger
                .log(LogLevel::Warn, format!("cache_file save failed: {e}"));
        }
    }

    /// SaveRDRCAsync (rdrc.go queueRDRC).
    pub fn store_rdrc(&self, transport: &str, qname: &str, qtype: u16) {
        let key = (transport.to_string(), qname.to_string(), qtype);
        let expire = unix_now() + self.rdrc_timeout.as_secs();
        let mut state = self.state.lock().unwrap();
        let loaded = state.pending.rdrc.contains_key(&key);
        state.pending.rdrc.insert(key, expire);
        if !loaded {
            self.enqueue_locked(&mut state, true, qname.len() as i64);
        }
    }

    /// LoadRDRC: rejected while the entry is unexpired.
    pub fn load_rdrc(&self, transport: &str, qname: &str, qtype: u16) -> bool {
        let key = (transport.to_string(), qname.to_string(), qtype);
        let now = unix_now();
        let state = self.state.lock().unwrap();
        if let Some(expire) = state.pending.rdrc.get(&key).or_else(|| {
            state
                .writing
                .as_ref()
                .and_then(|writing| writing.rdrc.get(&key))
        }) {
            if now < *expire {
                return true;
            }
        }
        match self
            .bucket(&state.root, BUCKET_RDRC)
            .and_then(|bucket| bucket.bucket(transport.as_bytes()))
            .and_then(|bucket| bucket.get(&dns_cache_key_bytes(qname, qtype)))
        {
            Some(content) if content.len() >= 8 => {
                now < u64::from_be_bytes(content[..8].try_into().unwrap())
            }
            _ => false,
        }
    }

    fn clear_rdrc(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let mut state = self.state.lock().unwrap();
        for key in state.pending.rdrc.keys().cloned().collect::<Vec<_>>() {
            state.pending.count -= 1;
            state.pending.size -= key.1.len() as i64;
        }
        state.pending.rdrc.clear();
        self.delete_bucket(&mut state.root, BUCKET_RDRC);
        if let Err(e) = self.save_locked(&mut state) {
            self.logger
                .log_tagged(LogLevel::Warn, "cache-file", format!("clear RDRC: {e}"));
        }
    }

    /// cleanupDNSCache / cleanupRDRC: drop expired (and
    /// malformed) entries and empty transport buckets.
    fn cleanup_bucket(&self, bucket_name: &[u8], optimistic: Duration) {
        let now = unix_now();
        self.mutate(|cache, root| {
            let Some(bucket) = (match cache.namespace_key() {
                None => root.entries.get_mut(bucket_name),
                Some(namespace) => root
                    .entries
                    .get_mut(&namespace)
                    .and_then(|entry| match entry {
                        crate::bbolt::Entry::Bucket(ns) => ns.entries.get_mut(bucket_name),
                        _ => None,
                    }),
            }) else {
                return;
            };
            let crate::bbolt::Entry::Bucket(bucket) = bucket else {
                return;
            };
            let mut empty_transports = Vec::new();
            for (transport, entry) in bucket.entries.iter_mut() {
                let crate::bbolt::Entry::Bucket(transport_bucket) = entry else {
                    continue;
                };
                transport_bucket.entries.retain(|_, entry| match entry {
                    crate::bbolt::Entry::Value(value) => {
                        if value.len() < 8 {
                            return false;
                        }
                        let expire = u64::from_be_bytes(value[..8].try_into().unwrap());
                        now <= expire + optimistic.as_secs()
                    }
                    crate::bbolt::Entry::Bucket(_) => true,
                });
                if transport_bucket.entries.is_empty() {
                    empty_transports.push(transport.clone());
                }
            }
            for transport in empty_transports {
                bucket.entries.remove(&transport);
            }
        });
    }

    /// pending.go Flush: write pending dns/rdrc entries;
    /// on failure they return to pending.
    pub fn flush(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let mut state = self.state.lock().unwrap();
        if state.pending.count == 0 {
            return;
        }
        let writing = std::mem::take(&mut state.pending);
        for (key, value) in &writing.dns_cache {
            let (transport, qname, qtype) = key;
            self.create_bucket(&mut state.root, BUCKET_DNS_CACHE)
                .bucket_mut(transport.as_bytes())
                .put(dns_cache_key_bytes(qname, *qtype), value.clone());
        }
        for (key, expire) in &writing.rdrc {
            let (transport, qname, qtype) = key;
            self.create_bucket(&mut state.root, BUCKET_RDRC)
                .bucket_mut(transport.as_bytes())
                .put(
                    dns_cache_key_bytes(qname, *qtype),
                    expire.to_be_bytes().to_vec(),
                );
        }
        if let Err(e) = self.save_locked(&mut state) {
            self.logger
                .log_tagged(LogLevel::Warn, "cache-file", format!("save cache: {e}"));
            // Entries go back to pending (pending.go Flush).
            let was_empty = state.pending.count == 0;
            for (key, entry) in writing.dns_cache {
                if !state.pending.dns_cache.contains_key(&key) {
                    state.pending.size += (key.1.len() + entry.len()) as i64;
                    state.pending.count += 1;
                    state.pending.dns_cache.insert(key, entry);
                }
            }
            for (key, expire) in writing.rdrc {
                if !state.pending.rdrc.contains_key(&key) {
                    state.pending.size += key.1.len() as i64;
                    state.pending.count += 1;
                    state.pending.rdrc.insert(key, expire);
                }
            }
            if was_empty && state.pending.count > 0 && !self.flush_interval.is_zero() {
                self.flush_notify.notify_one();
            }
        }
    }

    /// Background pending flush loop (pending.go loopFlush):
    /// buffer_size signal flushes immediately; the first
    /// pending entry arms a flush_interval timer. Spawned by
    /// start_cache_file; exits when the cache is dropped.
    pub fn spawn_flush_loop(self: &Arc<Self>) {
        // The loop must not hold a strong reference while
        // waiting: that would keep the lifetime flock (and
        // the cache) alive after the engine is dropped,
        // blocking a restart on the same path.
        let weak = Arc::downgrade(self);
        let notify = self.flush_notify.clone();
        tokio::spawn(async move {
            loop {
                if weak.upgrade().is_none() {
                    return;
                }
                // Wait for a signal, but re-check periodically
                // so a dropped cache ends the loop.
                let notified = notify.notified();
                tokio::pin!(notified);
                let signaled = tokio::select! {
                    _ = &mut notified => true,
                    _ = tokio::time::sleep(Duration::from_secs(60)) => false,
                };
                if !signaled {
                    continue;
                }
                // flush_interval timer: the first pending
                // entry arms it; a buffer-full signal flushes
                // without waiting. Distinguish by size.
                let wait = {
                    let Some(cache) = weak.upgrade() else {
                        return;
                    };
                    let (count, size) = {
                        let state = cache.state.lock().unwrap();
                        (state.pending.count, state.pending.size)
                    };
                    if count > 0 && size < cache.buffer_size && !cache.flush_interval.is_zero() {
                        cache.flush_interval
                    } else {
                        Duration::ZERO
                    }
                };
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                if let Some(cache) = weak.upgrade() {
                    cache.flush();
                }
            }
        });
    }

    /// startCacheCleanup (cache.go): store_dns clears rdrc
    /// and periodically cleans dns_cache; store_rdrc alone
    /// periodically cleans rdrc. Optimistic timeout /
    /// disable-expire are DNS-client settings this kernel
    /// does not model yet, so cleanup uses expire as-is.
    pub fn start_cache_cleanup(self: &Arc<Self>) {
        if self.store_dns {
            self.clear_rdrc();
            self.cleanup_bucket(BUCKET_DNS_CACHE, Duration::ZERO);
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    let Some(cache) = weak.upgrade() else {
                        return;
                    };
                    cache.cleanup_bucket(BUCKET_DNS_CACHE, Duration::ZERO);
                }
            });
        } else if self.store_rdrc {
            self.cleanup_bucket(BUCKET_RDRC, Duration::ZERO);
            let interval = (self.rdrc_timeout / 2).max(Duration::from_secs(1));
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    let Some(cache) = weak.upgrade() else {
                        return;
                    };
                    cache.cleanup_bucket(BUCKET_RDRC, Duration::ZERO);
                }
            });
        }
    }
}

fn dns_cache_key_bytes(qname: &str, qtype: u16) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + qname.len());
    key.extend_from_slice(&qtype.to_be_bytes());
    key.extend_from_slice(qname.as_bytes());
    key
}

/// fakeip.go putFakeIP bidirectional dedupe.
fn put_fakeip(root: &mut crate::bbolt::Bucket, ip: std::net::IpAddr, domain: &str) {
    let address_bytes: Vec<u8> = match ip {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    let domain_bucket_name = if ip.is_ipv4() {
        BUCKET_FAKEIP_DOMAIN4
    } else {
        BUCKET_FAKEIP_DOMAIN6
    };
    let old_domain = root
        .bucket(BUCKET_FAKEIP)
        .and_then(|bucket| bucket.get(&address_bytes))
        .map(|value| value.to_vec());
    if let Some(old_domain) = old_domain {
        if old_domain != domain.as_bytes()
            && root
                .bucket(domain_bucket_name)
                .and_then(|bucket| bucket.get(&old_domain))
                == Some(address_bytes.as_slice())
        {
            root.bucket_mut(domain_bucket_name).delete(&old_domain);
        }
    }
    let old_address = root
        .bucket(domain_bucket_name)
        .and_then(|bucket| bucket.get(domain.as_bytes()))
        .map(|value| value.to_vec());
    if let Some(old_address) = old_address {
        if old_address != address_bytes {
            root.bucket_mut(BUCKET_FAKEIP).delete(&old_address);
        }
    }
    root.bucket_mut(BUCKET_FAKEIP)
        .put(address_bytes.clone(), domain.as_bytes().to_vec());
    root.bucket_mut(domain_bucket_name)
        .put(domain.as_bytes().to_vec(), address_bytes);
}

/// Migrate a pre-bbolt JSON cache.db (this kernel's old
/// format: {version, namespaces:{cache_id:{mode, selected,
/// fakeip, fakeip_next4/6, dns}}}) into the official bucket
/// shape. FakeIP metadata is synthesized with zero ranges
/// here; load_fakeip then resets mappings unless ranges
/// match, so migrated fakeip entries are preserved only
/// when the caller stamps real ranges before loading —
/// start_cache_file does that via stamp_migrated_fakeip.
fn migrate_legacy_json(bytes: &[u8]) -> Option<crate::bbolt::Bucket> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let namespaces = value.get("namespaces")?.as_object()?;
    let mut root = crate::bbolt::Bucket::default();
    for (cache_id, namespace) in namespaces {
        let Some(namespace) = namespace.as_object() else {
            continue;
        };
        let ns_key: Option<Vec<u8>> = if cache_id.is_empty() {
            None
        } else {
            let mut key = vec![0u8];
            key.extend_from_slice(cache_id.as_bytes());
            Some(key)
        };
        if let Some(mode) = namespace.get("mode").and_then(Value::as_str) {
            let key = ns_key.clone().unwrap_or_else(|| b"default".to_vec());
            root.bucket_mut(BUCKET_MODE)
                .put(key, mode.as_bytes().to_vec());
        }
        // Selected/dns go under the namespace bucket when set.
        let target: &mut crate::bbolt::Bucket = match &ns_key {
            None => &mut root,
            Some(key) => root.bucket_mut(key),
        };
        if let Some(selected) = namespace.get("selected").and_then(Value::as_object) {
            let bucket = target.bucket_mut(BUCKET_SELECTED);
            for (group, member) in selected {
                if let Some(member) = member.as_str() {
                    bucket.put(group.as_bytes().to_vec(), member.as_bytes().to_vec());
                }
            }
        }
        if let Some(dns) = namespace.get("dns").and_then(Value::as_object) {
            for (key, entry) in dns {
                let (Some(expire), Some(hex)) = (
                    entry.get("expire").and_then(Value::as_u64),
                    entry.get("message").and_then(Value::as_str),
                ) else {
                    continue;
                };
                let Some(raw) = hex_decode(hex) else {
                    continue;
                };
                // Old persistent key: v2\ntransport\nname\n
                // qtype\nqclass\nsubnet\nenvironment or legacy
                // transport\nname\nqtype.
                let parts: Vec<&str> = key.split('\n').collect();
                let (transport, name, qtype, subnet, environment) = match parts.as_slice() {
                    ["v2", transport, name, qtype, _qclass, subnet, environment] => {
                        (*transport, *name, *qtype, *subnet, *environment)
                    }
                    [transport, name, qtype] if !transport.is_empty() => {
                        (*transport, *name, *qtype, "", "0")
                    }
                    _ => continue,
                };
                let Ok(qtype) = qtype.parse::<u16>() else {
                    continue;
                };
                // dns/client.go persistentName.
                let mut bucket_name = transport.to_string();
                if !subnet.is_empty() {
                    bucket_name.push('\x00');
                    bucket_name.push_str(subnet);
                }
                if let Ok(environment) = environment.parse::<u64>() {
                    if environment != 0 {
                        bucket_name.push('\x01');
                        bucket_name.push_str(&to_base36(environment));
                    }
                }
                let qname = if name.ends_with('.') {
                    name.to_string()
                } else {
                    format!("{name}.")
                };
                let mut value = expire.to_be_bytes().to_vec();
                value.extend_from_slice(&raw);
                target
                    .bucket_mut(BUCKET_DNS_CACHE)
                    .bucket_mut(bucket_name.as_bytes())
                    .put(dns_cache_key_bytes(&qname, qtype), value);
            }
        }
        if let Some(fakeip) = namespace.get("fakeip").and_then(Value::as_object) {
            for (key, ip_text) in fakeip {
                let Some(ip_text) = ip_text.as_str() else {
                    continue;
                };
                let Ok(ip) = ip_text.parse::<std::net::IpAddr>() else {
                    continue;
                };
                let domain = match key.rsplit_once('#') {
                    Some((domain, "4" | "6")) => domain,
                    _ => key.as_str(),
                };
                put_fakeip(&mut root, ip, domain);
            }
            // Counters ride along in a marker the loader
            // stamps into real metadata (see
            // stamp_migrated_fakeip); without ranges the
            // official reset rule applies on first load.
            let next4 = namespace
                .get("fakeip_next4")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let next6 = namespace
                .get("fakeip_next6")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u128>().ok())
                .unwrap_or(0);
            root.bucket_mut(BUCKET_FAKEIP).put(
                b"fakeip_legacy_next".to_vec(),
                format!("{next4}:{next6}").into_bytes(),
            );
        }
    }
    Some(root)
}

pub(crate) fn to_base36(mut value: u64) -> String {
    if value == 0 {
        return "0".to_string();
    }
    let mut digits = Vec::new();
    while value > 0 {
        let digit = (value % 36) as u8;
        digits.push(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        });
        value /= 36;
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

impl CacheFile {
    /// After legacy migration, stamp fakeip metadata with
    /// the configured ranges + migrated counters so the
    /// official range-match rule keeps the mappings. No-op
    /// for native bbolt files (no legacy marker).
    pub fn stamp_migrated_fakeip(&self) {
        let mut state = self.state.lock().unwrap();
        let marker = state
            .root
            .bucket(BUCKET_FAKEIP)
            .and_then(|bucket| bucket.get(b"fakeip_legacy_next"))
            .map(|value| String::from_utf8_lossy(value).into_owned());
        let Some(marker) = marker else {
            return;
        };
        if let Some((next4, next6)) = marker.split_once(':') {
            state.fakeip_next4 = next4.parse().unwrap_or(0);
            state.fakeip_next6 = next6.parse().unwrap_or(0);
        }
        state
            .root
            .bucket_mut(BUCKET_FAKEIP)
            .delete(b"fakeip_legacy_next");
        let metadata = Self::fakeip_metadata_bytes(&state);
        state
            .root
            .bucket_mut(BUCKET_FAKEIP)
            .put(KEY_FAKEIP_METADATA.to_vec(), metadata);
        if let Err(e) = self.save_locked(&mut state) {
            self.logger
                .log(LogLevel::Warn, format!("cache_file save failed: {e}"));
        }
    }
}

pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Counting wrapper for /traffic and /connections totals
/// (official trafficcontrol tracker wrapping the dialed stream).
struct CountingStream {
    inner: BoxStream,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    total_up: Arc<AtomicU64>,
    total_down: Arc<AtomicU64>,
    extra_up: Vec<Arc<AtomicU64>>,
    extra_down: Vec<Arc<AtomicU64>>,
    closed: Arc<AtomicBool>,
    on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let n = (buf.filled().len() - before) as u64;
            self.download.fetch_add(n, Ordering::Relaxed);
            self.total_down.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_down {
                counter.fetch_add(n, Ordering::Relaxed);
            }
        }
        result
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed via clash_api",
            )));
        }
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            self.upload.fetch_add(*n as u64, Ordering::Relaxed);
            self.total_up.fetch_add(*n as u64, Ordering::Relaxed);
            for counter in &self.extra_up {
                counter.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for CountingStream {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.take() {
            on_drop();
        }
    }
}

/// Counting wrapper for UDP packet connections: upload =
/// payload sent to the outbound, download = payload received
/// (trafficcontrol tracker for packet connections).
struct CountingPacket {
    inner: adapter::PacketConn,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    total_up: Arc<AtomicU64>,
    total_down: Arc<AtomicU64>,
    extra_up: Vec<Arc<AtomicU64>>,
    extra_down: Vec<Arc<AtomicU64>>,
    closed: Arc<AtomicBool>,
    on_drop: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Drop for CountingPacket {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.lock().unwrap().take() {
            on_drop();
        }
    }
}

impl adapter::PacketConnection for CountingPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a common::UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Relaxed) {
                return Err(msg("connection closed via clash_api"));
            }
            self.inner.send_to(payload, dst).await?;
            let n = payload.len() as u64;
            self.upload.fetch_add(n, Ordering::Relaxed);
            self.total_up.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_up {
                counter.fetch_add(n, Ordering::Relaxed);
            }
            Ok(())
        })
    }
    fn recv_from<'a>(
        &'a self,
    ) -> adapter::BoxFuture<'a, Result<(common::UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Relaxed) {
                return Err(msg("connection closed via clash_api"));
            }
            let (source, payload) = self.inner.recv_from().await?;
            let n = payload.len() as u64;
            self.download.fetch_add(n, Ordering::Relaxed);
            self.total_down.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_down {
                counter.fetch_add(n, Ordering::Relaxed);
            }
            Ok((source, payload))
        })
    }
}

/// Flow tracker for packet-forwarded flows (sing-tun
/// FlowTracker + route/flow_tracker.go): counts full IP packet
/// lengths into the same trafficcontrol/v2ray/observability
/// counters as L4 connections, and tears the flow down on
/// group interrupt or clash API close.
pub struct EngineFlowTracker {
    engine: std::sync::Weak<Engine>,
    info: Arc<ConnectionInfo>,
    extra_up: Vec<Arc<AtomicU64>>,
    extra_down: Vec<Arc<AtomicU64>>,
    total_up: Arc<AtomicU64>,
    total_down: Arc<AtomicU64>,
    interrupt: Mutex<Option<Arc<crate::InterruptHandle>>>,
    handle: Mutex<Option<Arc<dyn adapter::FlowHandle>>>,
    closed: Arc<AtomicBool>,
}

impl EngineFlowTracker {
    pub(crate) fn set_interrupt(&self, interrupt: Option<Arc<crate::InterruptHandle>>) {
        *self.interrupt.lock().unwrap() = interrupt;
    }
}

impl adapter::FlowTracker for EngineFlowTracker {
    fn attach_flow(&self, handle: Arc<dyn adapter::FlowHandle>) {
        *self.handle.lock().unwrap() = Some(handle.clone());
        // Watch for group interrupt / clash API close and tear
        // the dispatcher flow down (common/interrupt +
        // trafficcontrol close).
        let interrupt = self.interrupt.lock().unwrap().clone();
        let closed_flag = self.info.closed.clone();
        let tracker_closed = self.closed.clone();
        tokio::spawn(async move {
            loop {
                if tracker_closed.load(Ordering::Relaxed) {
                    return;
                }
                let interrupted = interrupt.as_ref().is_some_and(|handle| handle.is_closed());
                if interrupted || closed_flag.load(Ordering::Relaxed) {
                    handle.close_flow();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
    }
    fn count_forward(&self, bytes: usize) {
        let n = bytes as u64;
        self.info.upload.fetch_add(n, Ordering::Relaxed);
        self.total_up.fetch_add(n, Ordering::Relaxed);
        for counter in &self.extra_up {
            counter.fetch_add(n, Ordering::Relaxed);
        }
    }
    fn count_reverse(&self, bytes: usize) {
        let n = bytes as u64;
        self.info.download.fetch_add(n, Ordering::Relaxed);
        self.total_down.fetch_add(n, Ordering::Relaxed);
        for counter in &self.extra_down {
            counter.fetch_add(n, Ordering::Relaxed);
        }
    }
    fn flow_established(&self) {}
    fn close_flow(&self, _reason: adapter::FlowCloseReason) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        if let Some(engine) = self.engine.upgrade() {
            engine.unregister_connection(&self.info);
        }
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl Engine {
    pub fn logger(&self) -> &Arc<Logger> {
        &self.logger
    }

    pub(crate) fn log(&self, level: LogLevel, message: impl Into<String>) {
        self.logger.log(level, message);
    }

    pub(crate) fn log_tagged(&self, level: LogLevel, tag: &str, message: impl Into<String>) {
        self.logger.log_tagged(level, tag, message);
    }

    /// Current clash mode (experimental/clashmode Manager.Mode).
    pub fn clash_mode(&self) -> String {
        self.clash_mode.lock().unwrap().clone()
    }

    pub fn clash_mode_list(&self) -> Vec<String> {
        self.mode_list.clone()
    }

    /// experimental/clashmode Manager.SetMode: unknown mode is a
    /// no-op, matching is case-insensitive, DNS cache is cleared
    /// and the mode persisted to cache_file when present.
    pub fn set_clash_mode(&self, new_mode: &str) {
        let canonical = self
            .mode_list
            .iter()
            .find(|m| m.eq_ignore_ascii_case(new_mode))
            .cloned();
        let Some(canonical) = canonical else {
            return;
        };
        {
            let mut mode = self.clash_mode.lock().unwrap();
            if *mode == canonical {
                return;
            }
            *mode = canonical.clone();
        }
        self.clear_dns_cache();
        if let Some(cache) = self.cache_file() {
            cache.store_mode(&canonical);
        }
        self.log(LogLevel::Info, format!("updated mode: {canonical}"));
        self.fire_clash_mode_hook(&canonical);
    }

    pub(crate) fn cache_file(&self) -> Option<Arc<CacheFile>> {
        self.cache_file.lock().unwrap().clone()
    }

    /// dns/router.go ClearCache: in-memory cache + reverse
    /// mapping, and the persistent dns_cache bucket through
    /// the client (dns/client.go ClearCache ->
    /// ClearDNSCache). Every caller (clash flush, mode
    /// switch, resolved FlushCaches, UI) goes through here
    /// so the persistent bucket is never left behind.
    pub fn clear_dns_cache(&self) {
        self.dns_state.clear_cache();
        if let Some(cache) = self.cache_file() {
            cache.clear_dns_cache();
        }
    }

    pub fn traffic_totals(&self) -> (u64, u64) {
        (
            self.traffic_up.load(Ordering::Relaxed),
            self.traffic_down.load(Ordering::Relaxed),
        )
    }

    pub fn ntp_status(&self) -> NtpStatus {
        self.ntp_status.lock().unwrap().clone()
    }

    /// Upstream TimeService.TimeFunc (sing `common/ntp`
    /// service.go): system time plus the last synced clock
    /// offset; plain system time before the first sync or when
    /// NTP is disabled. NOTE: the TLS/REALITY/uTLS/vmess/
    /// shadowsocks-2022/IKEv2/MASQUE/urltest consumers upstream
    /// feeds from this are not wired yet (see module docs).
    pub fn time_now(&self) -> SystemTime {
        let offset_nanos = self.ntp_status.lock().unwrap().offset_nanos.unwrap_or(0);
        apply_offset(SystemTime::now(), offset_nanos)
    }

    /// Last synced clock offset in nanoseconds, if any.
    pub fn time_offset_nanos(&self) -> Option<i64> {
        self.ntp_status.lock().unwrap().offset_nanos
    }

    /// Bound clash_api address once started (external_controller
    /// may use port 0 in tests; upstream requires a real port).
    pub fn clash_api_addr(&self) -> Option<SocketAddr> {
        *self.clash_api_addr.lock().unwrap()
    }

    /// Everything configured whose runtime is not ported yet.
    /// Startup fails listing all of it (never silently accepted).
    pub(crate) fn unimplemented_services(&self) -> Vec<String> {
        let options = &self.options;
        let mut bad: Vec<String> = Vec::new();
        for service in &options.services {
            bad.extend(crate::service_runtime::service_unimplemented(
                options, service,
            ));
        }
        for provider in &options.certificate_providers {
            // Deep fields were validated/defaulted in option
            // parsing like the official constructors; the
            // provider runtimes (acme/cloudflare-origin-ca/
            // tailscale) are not ported yet.
            bad.push(provider.summary());
        }
        // http_clients: the default client is resolved at
        // start (start_http_client_manager); other clients are
        // lazy and an unused one never blocks startup
        // (upstream lazy manager).
        // network_namespaces: the manager is constructed in
        // Engine::new and started at the Initialize stage of
        // start_services (common/netns); nothing to reject here.
        // certificate store (system/mozilla/chrome/none +
        // custom roots/directories, hot reload) is
        // implemented in transport::cert_store and installed
        // in start_services; nothing to reject here.
        // ntp: enabled/detour/write_to_system/default server
        // are all implemented in start_ntp (sing common/ntp);
        // nothing to reject here.
        let exp = &options.experimental;
        // cache_file (bbolt buckets + pending buffer_size/
        // flush_interval), debug, observability and
        // urltest_unified_delay are implemented below.
        if let Some(debug) = &exp.debug {
            if debug.oom_killer.is_some() {
                // debug.go checkDebugOptions.
                bad.push(
                    "legacy oom_killer in debug options is removed, use oom-killer service instead"
                        .into(),
                );
            }
        }
        if let Some(obs) = &exp.observability {
            if obs.enabled {
                // observability.New validation texts.
                if obs.recent_connections > 100000 {
                    bad.push(
                        "create observability service: observability recent_connections must not exceed 100000"
                            .into(),
                    );
                }
                if obs.top_k_size > 1000 {
                    bad.push(
                        "create observability service: observability top_k_size must not exceed 1000"
                            .into(),
                    );
                }
            }
        }
        if let Some(api) = &exp.clash_api {
            if api.deprecated_cache_fields {
                // experimental/clashapi/server.go NewServer error text.
                bad.push(
                    "cache_file and related fields in Clash API is deprecated in sing-box 1.8.0, use experimental.cache_file instead."
                        .into(),
                );
            }
            // external_ui download runs in the background at
            // clash_api start and never blocks startup (see
            // module docs); without external_controller the
            // clash API (and its UI) is simply not served,
            // as upstream only constructs the server then.
        }
        // SBR deep processing (mitm/http_rewrite/scripts/modules)
        // runs in engine::processing; compile problems and a
        // missing CA fail startup listing all of them.
        if let Some(error) = &self.processing.compile_error {
            bad.push(format!("experimental processing: {error}"));
        }
        if exp.mitm.as_ref().is_some_and(|mitm| mitm.active()) && self.processing.ca().is_none() {
            bad.push("MITM needs a generated CA: set one via the host interface first".into());
        }
        bad
    }

    /// Start log/cache_file/clash_api/ntp (official box.go service
    /// stages, simplified). Idempotent.
    pub async fn start_services(self: &Arc<Self>) -> Result<(), CoreError> {
        {
            let mut started = self.services_started.lock().unwrap();
            if *started {
                return Ok(());
            }
            *started = true;
        }
        if let Some(error) = self.logger_error.lock().unwrap().clone() {
            return Err(msg(error));
        }
        // log factory Start: open file output, flush pending.
        self.logger.start().map_err(msg)?;
        // DNS transport creation / rule build stage errors
        // and warnings (fakeip default, speculative, ...).
        self.validate_dns_startup()?;
        // Internal services Initialize stage: the netns manager
        // stat-checks default namespaces and creates unshare
        // namespaces before anything dials or listens
        // (box.go startInternalServices(StartStateInitialize)).
        self.start_network_namespaces()?;
        // box.go: certificate store construction (eager load
        // for non-system/custom/Android) fails startup on a
        // bad pool; installed for every TLS client dial.
        let logger = self.logger.clone();
        let cert_store = transport::cert_store::CertificateStore::new(
            self.options.certificate.clone(),
            Some(std::sync::Arc::new(move |message: String| {
                logger.log(common::LogLevel::Error, message);
            })),
        )?;
        transport::cert_store::install_certificate_store(Some(cert_store));
        let bad = self.unimplemented_services();
        if !bad.is_empty() {
            return Err(msg(format!(
                "unimplemented services/experimental: {}",
                bad.join("; ")
            )));
        }
        // common/httpclient manager Start: resolve (validate)
        // the default http client before anything downloads.
        self.start_http_client_manager()?;
        self.start_observability();
        self.start_cache_file()?;
        self.start_debug_http().await?;
        self.ensure_geo_databases().await?;
        self.start_service_runtimes().await?;
        if self.options.experimental.clash_api.is_some() {
            self.start_clash_api().await?;
        }
        self.start_v2ray_api().await?;
        if self.options.ntp.enabled {
            // box.go start(): ntpService.Start() blocks on the
            // first sync before inbounds start; a sync failure
            // only logs (sing common/ntp Service.Start).
            self.start_ntp().await;
        }
        if self.processing.active() {
            self.processing.clone().start_cron(self.clone());
            self.processing.notify_event(self, "engine-started");
            self.log(
                LogLevel::Info,
                "Profile MITM, HTTP rewrite and script settings applied",
            );
        }
        Ok(())
    }

    /// Legacy geoip/geosite: download missing databases (route
    /// geoip/geosite options) and refuse geo conditions without a
    /// loaded database instead of silently never matching.
    async fn ensure_geo_databases(self: &Arc<Self>) -> Result<(), CoreError> {
        for (kind, options, default_url, default_path) in [
            (
                "geoip",
                &self.options.route.geoip,
                "https://github.com/SagerNet/sing-geoip/releases/latest/download/geoip.db",
                "geoip.db",
            ),
            (
                "geosite",
                &self.options.route.geosite,
                "https://github.com/SagerNet/sing-geosite/releases/latest/download/geosite.db",
                "geosite.db",
            ),
        ] {
            let Some(options) = options else { continue };
            let path = options.path.as_deref().unwrap_or(default_path);
            if std::path::Path::new(path).exists() {
                continue;
            }
            let url = options.download_url.as_deref().unwrap_or(default_url);
            let client = self.resolve_http_client(&None, options.download_detour.as_deref())?;
            let response = self
                .http_get(url, None, "", &client)
                .await
                .map_err(|e| msg(format!("download {kind} database: {e}")))?;
            if response.status != 200 {
                return Err(msg(format!(
                    "download {kind} database: HTTP {}",
                    response.status
                )));
            }
            if let Some(parent) = std::path::Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| msg(format!("create {kind} database directory: {e}")))?;
                }
            }
            std::fs::write(path, &response.body)
                .map_err(|e| msg(format!("write {kind} database: {e}")))?;
        }
        *self.geo_db.lock().unwrap() = geo::GeoDb::load(
            self.options
                .route
                .geoip
                .as_ref()
                .map(|g| g.path.as_deref().unwrap_or("geoip.db")),
            self.options
                .route
                .geosite
                .as_ref()
                .map(|g| g.path.as_deref().unwrap_or("geosite.db")),
        );
        fn rule_uses(rule: &option::Rule, geoip: bool) -> bool {
            match rule {
                option::Rule::Default { conditions, .. } => {
                    if geoip {
                        !conditions.geoip.is_empty() || !conditions.source_geoip.is_empty()
                    } else {
                        !conditions.geosite.is_empty()
                    }
                }
                option::Rule::Logical { rules, .. } => {
                    rules.iter().any(|rule| rule_uses(rule, geoip))
                }
            }
        }
        let uses_geoip = self
            .options
            .route
            .rules
            .iter()
            .any(|rule| rule_uses(rule, true));
        let uses_geosite = self
            .options
            .route
            .rules
            .iter()
            .any(|rule| rule_uses(rule, false));
        let db = self.geo_db.lock().unwrap();
        if uses_geoip && db.geoip.is_none() {
            return Err(msg(
                "geoip condition requires route.geoip database (missing or unreadable)",
            ));
        }
        if uses_geosite && db.geosite.is_empty() {
            return Err(msg(
                "geosite condition requires route.geosite database (missing or unreadable)",
            ));
        }
        Ok(())
    }

    fn start_cache_file(self: &Arc<Self>) -> Result<(), CoreError> {
        let mut fakeip_range4 = None;
        let mut fakeip_range6 = None;
        let mut has_fakeip = false;
        for server in &self.options.dns.servers {
            if let option::DnsServerKind::FakeIp {
                inet4_range,
                inet6_range,
            } = &server.kind
            {
                has_fakeip = true;
                if fakeip_range4.is_none() {
                    fakeip_range4 = inet4_range
                        .as_deref()
                        .and_then(option::parse_cidr)
                        .filter(|(_, _, v6)| !v6)
                        .map(|(base, prefix, _)| (base, prefix));
                }
                if fakeip_range6.is_none() {
                    fakeip_range6 = inet6_range
                        .as_deref()
                        .and_then(option::parse_cidr)
                        .filter(|(_, _, v6)| *v6)
                        .map(|(base, prefix, _)| (base, prefix));
                }
            }
        }
        let Some(options) = &self.options.experimental.cache_file else {
            if has_fakeip {
                self.log(
                    LogLevel::Warn,
                    "fakeip: cache_file store_fakeip not enabled; mappings will be lost on restart (in-flight fake addresses will have no domain mapping)",
                );
            }
            return Ok(());
        };
        if !options.enabled {
            if has_fakeip {
                self.log(
                    LogLevel::Warn,
                    "fakeip: cache_file store_fakeip not enabled; mappings will be lost on restart (in-flight fake addresses will have no domain mapping)",
                );
            }
            return Ok(());
        }
        if has_fakeip && !options.store_fakeip {
            self.log(
                LogLevel::Warn,
                "fakeip: cache_file store_fakeip not enabled; mappings will be lost on restart (in-flight fake addresses will have no domain mapping)",
            );
        }
        // experimental/cachefile/cache.go New: default path
        // cache.db, buffer_size 0 -> 1MiB, store_rdrc
        // deprecated with rdrc_timeout default 7d.
        let path = options.path.clone().unwrap_or_else(|| "cache.db".into());
        let rdrc_timeout = if options.store_rdrc {
            self.log(
                LogLevel::Warn,
                "`store_rdrc` cache file option is deprecated in sing-box 1.14.0 and will be removed in sing-box 1.16.0, use `store_dns` instead",
            );
            options
                .rdrc_timeout
                .as_deref()
                .and_then(option::parse_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(7 * 24 * 3600))
        } else {
            Duration::ZERO
        };
        let cache = Arc::new(CacheFile::open(
            path,
            options.cache_id.clone().unwrap_or_default(),
            options.store_fakeip,
            options.store_dns,
            options.store_rdrc,
            rdrc_timeout,
            options.buffer_size.unwrap_or(0),
            options
                .flush_interval
                .as_deref()
                .and_then(option::parse_duration)
                .unwrap_or(Duration::ZERO),
            self.logger.clone(),
        )?);
        cache.set_fakeip_ranges(fakeip_range4, fakeip_range6);
        cache.stamp_migrated_fakeip();
        // clashmode Manager.Start: restore mode if still
        // listed (case-insensitive, cached spelling kept).
        if let Some(mode) = cache.load_mode() {
            if self.mode_list.iter().any(|m| m.eq_ignore_ascii_case(&mode)) {
                *self.clash_mode.lock().unwrap() = mode;
            }
        }
        // protocol/group/selector.go: restore selections. Do not
        // validate membership here: providers have not loaded yet
        // at service start, so provider-node selections looked
        // stale and were dropped (selection reset to default on
        // every restart/import). Use sites filter by current
        // membership, so a truly stale entry is inert.
        let mut restored = HashMap::new();
        for (group, member) in cache.load_selected() {
            if matches!(self.kind_clone(&group), Some(OutboundKind::Selector { .. })) {
                restored.insert(group, member);
            }
        }
        if !restored.is_empty() {
            self.log(
                LogLevel::Info,
                format!(
                    "selector: restored {} selection(s) from cache_file",
                    restored.len()
                ),
            );
            self.selections.lock().unwrap().extend(restored);
        }
        if cache.store_fakeip {
            let (map, next4, next6) = cache.load_fakeip();
            let restored = self.dns_state.restore_fakeip(map, next4, next6);
            self.log(
                LogLevel::Info,
                format!("fakeip: restored {restored} mappings from cache_file"),
            );
        }
        if cache.store_dns {
            let now = unix_now();
            for (bucket, qname, qtype, expire, raw) in cache.load_dns() {
                if expire <= now {
                    continue;
                }
                let Ok(message) = crate::dns::Message::decode(&raw) else {
                    continue;
                };
                let Some(key) = crate::dns::parse_persistent_cache_key(&bucket, &qname, qtype)
                else {
                    continue;
                };
                self.dns_state.restore_dns_cache(
                    key,
                    Duration::from_secs(expire - now),
                    message,
                    crate::dns::cache_capacity(self.options.dns.cache_capacity),
                );
            }
        }
        cache.spawn_flush_loop();
        cache.start_cache_cleanup();
        *self.cache_file.lock().unwrap() = Some(cache);
        Ok(())
    }

    fn new_connection_info(
        &self,
        target: &Target,
        network: &str,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> Arc<ConnectionInfo> {
        let seq = self.connection_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let id = format!("{seq:016x}");
        let inbound_type = self
            .options
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == target.inbound)
            .map(|inbound| inbound.type_name().to_string())
            .unwrap_or_default();
        // trafficcontrol Chain: groups resolved during the
        // dial, leaf last (route/route.go OutboundChain).
        let mut chain = crate::group_chain_snapshot();
        if chain.last().map(String::as_str) != Some(leaf) {
            chain.push(leaf.to_string());
        }
        let rule = matched_rule.and_then(|index| {
            self.options.route.rules.get(index).map(|rule| {
                format!(
                    "{} => {}",
                    rule_string(rule),
                    route_action_string(rule.action())
                )
            })
        });
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Arc::new(ConnectionInfo {
            id,
            seq: seq as u32,
            created: Instant::now(),
            inbound: target.inbound.clone(),
            network: network.to_string(),
            host: target.host.clone(),
            destination_port: target.port,
            source: target
                .meta
                .source_ip
                .map(|ip| match target.meta.source_port {
                    Some(port) => format!("{ip}:{port}"),
                    None => ip.to_string(),
                }),
            outbound: leaf.to_string(),
            start_unix: now_ms / 1000,
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
            inbound_type,
            source_ip: target.meta.source_ip,
            source_port: target.meta.source_port,
            destination_ip: target
                .meta
                .destination_ips
                .first()
                .copied()
                .or_else(|| target.host.parse().ok()),
            domain: if target.host.parse::<std::net::IpAddr>().is_ok() {
                target.meta.sniffed_domain.clone().unwrap_or_default()
            } else {
                target.host.clone()
            },
            sniff_host: target.meta.sniffed_domain.clone().unwrap_or_default(),
            process_path: target.meta.process_path.clone().unwrap_or_default(),
            package_name: target.meta.package_name.clone().unwrap_or_default(),
            user: target
                .meta
                .user
                .clone()
                .or_else(|| target.meta.auth_user.clone())
                .unwrap_or_default(),
            user_id: target.meta.user_id,
            source_mac: target.meta.source_mac_address.clone().unwrap_or_default(),
            source_hostname: target.meta.source_hostname.clone().unwrap_or_default(),
            outbound_type: self
                .outbound_type_name(leaf)
                .map(|name| name.to_ascii_lowercase())
                .unwrap_or_default(),
            chain,
            rule,
            start_unix_ms: now_ms,
            closed_unix_ms: AtomicU64::new(0),
        })
    }

    /// Register a tracked connection: active table,
    /// observability open event/statistics, and the extra
    /// counters (v2ray stats + observability outbound bytes).
    fn register_connection(
        &self,
        info: &Arc<ConnectionInfo>,
        target: &Target,
        leaf: &str,
    ) -> (Vec<Arc<AtomicU64>>, Vec<Arc<AtomicU64>>) {
        self.connections
            .lock()
            .unwrap()
            .insert(info.id.clone(), info.clone());
        let (mut extra_up, mut extra_down) = self.stats_counters_for(target, leaf);
        if let Some(observability) = self.observability_state() {
            let (up, down) = observability.connection_opened(info);
            extra_up.push(up);
            extra_down.push(down);
        }
        (extra_up, extra_down)
    }

    fn unregister_connection(&self, info: &Arc<ConnectionInfo>) {
        self.connections.lock().unwrap().remove(&info.id);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        info.closed_unix_ms.store(now_ms.max(1), Ordering::Relaxed);
        // trafficcontrol closed-connection retention: default
        // limit 1000 with no TTL; observability overrides
        // both (manager.go Start). Retained even without
        // observability so enabling it later in the same
        // process is not required for recent history.
        let (limit, ttl) = match self.observability_state() {
            Some(observability) => (observability.recent_limit, Some(observability.recent_ttl)),
            None => (1000, None),
        };
        {
            let mut recent = self.recent_connections.lock().unwrap();
            recent.push_back(info.clone());
            if let Some(ttl) = ttl {
                let cutoff = now_ms.saturating_sub(ttl.as_millis() as u64);
                while recent
                    .front()
                    .is_some_and(|old| old.closed_unix_ms.load(Ordering::Relaxed) < cutoff)
                {
                    recent.pop_front();
                }
            }
            while recent.len() > limit {
                recent.pop_front();
            }
        }
        if let Some(observability) = self.observability_state() {
            observability.connection_closed(info);
        }
    }

    /// daemon SetGroupExpand persistence (cache_file
    /// group_expand bucket).
    pub(crate) fn store_group_expand(&self, group: &str, expand: bool) {
        if let Some(cache) = self.cache_file() {
            cache.store_group_expand(group, expand);
        }
    }

    pub(crate) fn load_group_expand(&self, group: &str) -> Option<bool> {
        let cache = self.cache_file()?;
        let (expand, loaded) = cache.load_group_expand(group);
        loaded.then_some(expand)
    }

    pub(crate) fn observability_state(&self) -> Option<Arc<ObservabilityState>> {
        self.observability.lock().unwrap().clone()
    }

    /// Wrap a dialed stream with traffic counting + connection
    /// tracking (official trafficcontrol.Manager tracker).
    pub(crate) fn track_connection(
        self: &Arc<Self>,
        stream: BoxStream,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> BoxStream {
        let info = self.new_connection_info(target, &target.network, leaf, matched_rule);
        // protocol inbound logger: tag inbound/<type>[<tag>],
        // connection id prefix, "inbound connection to <dst>".
        self.logger.log_with_id(
            LogLevel::Info,
            &format!("inbound/{}[{}]", info.inbound_type, info.inbound),
            info.seq,
            info.created,
            format!("inbound connection to {}:{}", target.host, target.port),
        );
        let (extra_up, extra_down) = self.register_connection(&info, target, leaf);
        let weak = Arc::downgrade(self);
        let info_on_drop = info.clone();
        Box::pin(CountingStream {
            inner: stream,
            upload: info.upload.clone(),
            download: info.download.clone(),
            total_up: self.traffic_up.clone(),
            total_down: self.traffic_down.clone(),
            extra_up,
            extra_down,
            closed: info.closed.clone(),
            on_drop: Some(Box::new(move || {
                if let Some(engine) = weak.upgrade() {
                    engine.unregister_connection(&info_on_drop);
                }
            })),
        })
    }

    /// v2ray_api counters for one connection
    /// (experimental/v2rayapi/stats.go RoutedConnection):
    /// a category counts only when its tag is non-empty and
    /// listed; empty allow-lists count nothing.
    fn stats_counters_for(
        &self,
        target: &Target,
        leaf: &str,
    ) -> (Vec<Arc<AtomicU64>>, Vec<Arc<AtomicU64>>) {
        let Some(api) = &self.options.experimental.v2ray_api else {
            return (Vec::new(), Vec::new());
        };
        if !api.stats_enabled {
            return (Vec::new(), Vec::new());
        }
        let mut names = Vec::new();
        if !target.inbound.is_empty() && api.stats_inbounds.contains(&target.inbound) {
            names.push(format!("inbound>>>{}", target.inbound));
        }
        if !leaf.is_empty() && api.stats_outbounds.iter().any(|t| t == leaf) {
            names.push(format!("outbound>>>{leaf}"));
        }
        if let Some(user) = &target.meta.auth_user {
            if !user.is_empty() && api.stats_users.contains(user) {
                names.push(format!("user>>>{user}"));
            }
        }
        let up = names
            .iter()
            .map(|name| self.stat_counter(&format!("{name}>>>traffic>>>uplink")))
            .collect();
        let down = names
            .iter()
            .map(|name| self.stat_counter(&format!("{name}>>>traffic>>>downlink")))
            .collect();
        (up, down)
    }

    /// Wrap a routed UDP packet connection with traffic
    /// counting + connection tracking (status/connections
    /// totals include UDP, like upstream trafficcontrol).
    pub(crate) fn track_packet_connection(
        self: &Arc<Self>,
        conn: adapter::PacketConn,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> adapter::PacketConn {
        let info = self.new_connection_info(target, "udp", leaf, matched_rule);
        self.logger.log_with_id(
            LogLevel::Info,
            &format!("inbound/{}[{}]", info.inbound_type, info.inbound),
            info.seq,
            info.created,
            format!(
                "inbound packet connection to {}:{}",
                target.host, target.port
            ),
        );
        let (extra_up, extra_down) = self.register_connection(&info, target, leaf);
        let weak = Arc::downgrade(self);
        let info_on_drop = info.clone();
        Arc::new(CountingPacket {
            inner: conn,
            upload: info.upload.clone(),
            download: info.download.clone(),
            total_up: self.traffic_up.clone(),
            total_down: self.traffic_down.clone(),
            extra_up,
            extra_down,
            closed: info.closed.clone(),
            on_drop: Mutex::new(Some(Box::new(move || {
                if let Some(engine) = weak.upgrade() {
                    engine.unregister_connection(&info_on_drop);
                }
            }))),
        })
    }

    /// Create + register a flow tracker for a pre-match
    /// packet-forwarded flow.
    pub(crate) fn new_flow_tracker(
        self: &Arc<Self>,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> Arc<dyn adapter::FlowTracker> {
        let info = self.new_connection_info(target, &target.network, leaf, matched_rule);
        self.logger.log_with_id(
            LogLevel::Info,
            &format!("inbound/{}[{}]", info.inbound_type, info.inbound),
            info.seq,
            info.created,
            format!(
                "inbound {} flow to {}:{}",
                target.network, target.host, target.port
            ),
        );
        let (extra_up, extra_down) = self.register_connection(&info, target, leaf);
        Arc::new(EngineFlowTracker {
            engine: Arc::downgrade(self),
            info,
            extra_up,
            extra_down,
            total_up: self.traffic_up.clone(),
            total_down: self.traffic_down.clone(),
            interrupt: Mutex::new(None),
            handle: Mutex::new(None),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// sing `common/ntp` Service.Start: first sync blocks
    /// (failure only logs "initialize time"), then the ticker
    /// loop re-syncs every interval on a fixed grid.
    async fn start_ntp(self: &Arc<Self>) {
        match self.ntp_update().await {
            Ok(_) => self.log(
                LogLevel::Info,
                format!("updated time: {}", format_ntp_time(self.time_now())),
            ),
            Err(e) => self.log(LogLevel::Error, format!("initialize time: {e}")),
        }
        let interval = self.options.ntp.interval_or_default();
        // Weak: no engine Close hook exists to cancel this loop
        // (upstream Service.Close stops the ticker); holding a
        // Weak lets the engine drop and the loop exit at the
        // next wake check instead of leaking the engine.
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let start = Instant::now();
            let mut tick: u128 = 1;
            loop {
                // Wait for the next grid tick (start + tick *
                // interval), waking at least once a minute to
                // notice engine drop. Go time.Ticker grid: a
                // slow sync does not shift later ticks, and
                // ticks missed during a sync collapse into one
                // immediate re-sync (channel buffer 1).
                loop {
                    let target = interval
                        .checked_mul(u32::try_from(tick).unwrap_or(u32::MAX))
                        .unwrap_or(Duration::MAX);
                    let elapsed = start.elapsed();
                    if elapsed >= target {
                        break;
                    }
                    if weak.upgrade().is_none() {
                        return;
                    }
                    tokio::time::sleep((target - elapsed).min(Duration::from_secs(60))).await;
                }
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                match engine.ntp_update().await {
                    Ok(_) => engine.log(
                        LogLevel::Info,
                        format!("updated time: {}", format_ntp_time(engine.time_now())),
                    ),
                    Err(e) => engine.log(LogLevel::Error, format!("update time: {e}")),
                }
                tick = ntp_next_tick(tick, start.elapsed(), interval);
            }
        });
    }

    /// One NTP sync, logged like the periodic update (sing
    /// `common/ntp` updateOnce). Public for host/tests; the
    /// startup sync goes through ntp_update directly so its
    /// failure logs as "initialize time".
    pub async fn ntp_sync_once(self: &Arc<Self>) -> Result<NtpStatus, CoreError> {
        match self.ntp_update().await {
            Ok(status) => {
                self.log(
                    LogLevel::Info,
                    format!("updated time: {}", format_ntp_time(self.time_now())),
                );
                Ok(status)
            }
            Err(e) => {
                self.log(LogLevel::Error, format!("update time: {e}"));
                Err(e)
            }
        }
    }

    /// sing `common/ntp` Service.update: exchange, store the
    /// clock offset, then write_to_system if configured (a
    /// write failure only logs, upstream behavior). No
    /// response validation: upstream Exchange/update never
    /// call Response.Validate, so kiss-of-death/stratum/mode
    /// are not checked.
    async fn ntp_update(self: &Arc<Self>) -> Result<NtpStatus, CoreError> {
        let server = self.options.ntp.server_or_default().to_string();
        let port = self.options.ntp.server_port_or_default();
        let result = self.ntp_exchange(&server, port).await;
        {
            let mut status = self.ntp_status.lock().unwrap();
            status.server = Some(format!("{server}:{port}"));
            match &result {
                Ok(offset_nanos) => {
                    status.last_sync_unix = Some(unix_now());
                    status.offset_nanos = Some(*offset_nanos);
                    status.offset_ms = Some(offset_nanos / 1_000_000);
                    status.last_error = None;
                }
                Err(e) => {
                    status.last_error = Some(e.to_string());
                }
            }
        }
        let _ = result?;
        if self.options.ntp.write_to_system {
            if let Err(e) = set_system_time(self.time_now()) {
                self.log(LogLevel::Error, format!("write time to system: {e}"));
            }
        }
        Ok(self.ntp_status())
    }

    /// sing `common/ntp` Exchange over the configured dialer:
    /// detour outbound UDP, or direct UDP with dialer socket
    /// options. Returns the clock offset in nanoseconds.
    async fn ntp_exchange(self: &Arc<Self>, server: &str, port: u16) -> Result<i64, CoreError> {
        if let Some(detour) = self.options.ntp.detour.as_deref() {
            // common/dialer NewWithOptions: with a detour, a
            // domain server is resolved locally only when an
            // explicit domain_resolver is set; otherwise the
            // domain is passed to the detour outbound. Other
            // dialer socket options are ignored with a detour
            // upstream too (only udp_gso is carried over).
            let dst =
                if ntp_detour_resolves_locally(server, self.options.ntp.domain_resolver.as_deref())
                {
                    let ip = self.ntp_resolve(server).await?;
                    common::UdpAddr::new(ip.to_string(), port)
                } else {
                    common::UdpAddr::new(server.to_string(), port)
                };
            let leaf = self.resolve_group_network(detour, 0, "udp")?;
            let conn = Box::pin(self.listen_packet_leaf(&leaf, &dst, "", 0)).await?;
            let request = ntp_request();
            // Exchange sets a 5s deadline covering write+read.
            tokio::time::timeout(Duration::from_secs(5), async {
                let sent = SystemTime::now();
                conn.send_to(&request, &dst).await?;
                let (_src, payload) = conn.recv_from().await?;
                let received = SystemTime::now();
                ntp_clock_offset_nanos(&payload, sent, received)
            })
            .await
            .map_err(|_| msg("ntp: sync timeout"))?
        } else {
            let ip = self.ntp_resolve(server).await?;
            let socket = common::with_dialer_options(
                self.options.ntp.dialer.clone(),
                common::bind_udp(
                    if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }
                        .parse()
                        .unwrap(),
                ),
            )
            .await?;
            socket.connect((ip, port)).await?;
            let request = ntp_request();
            tokio::time::timeout(Duration::from_secs(5), async {
                let sent = SystemTime::now();
                socket.send(&request).await?;
                let mut buf = [0u8; 512];
                let n = socket.recv(&mut buf).await?;
                let received = SystemTime::now();
                ntp_clock_offset_nanos(&buf[..n], sent, received)
            })
            .await
            .map_err(|_| msg("ntp: sync timeout"))?
        }
    }

    async fn ntp_resolve(self: &Arc<Self>, server: &str) -> Result<std::net::IpAddr, CoreError> {
        let ips = self
            .resolve_domain(
                server,
                self.options
                    .ntp
                    .domain_resolver
                    .as_deref()
                    .filter(|s| !s.is_empty()),
                self.options
                    .ntp
                    .domain_strategy
                    .as_deref()
                    .filter(|s| !s.is_empty()),
                "",
                true,
            )
            .await?;
        ips.first()
            .copied()
            .ok_or_else(|| msg("ntp: no server address"))
    }
}

/// Whether a detour NTP exchange resolves the server domain
/// locally before dialing (common/dialer NewWithOptions:
/// detour + explicit domain_resolver server).
pub(crate) fn ntp_detour_resolves_locally(server: &str, domain_resolver: Option<&str>) -> bool {
    server.parse::<std::net::IpAddr>().is_err()
        && domain_resolver.is_some_and(|tag| !tag.is_empty())
}

/// Next ticker grid index after a sync that finished at
/// `elapsed` (Go time.Ticker: missed ticks collapse into one
/// queued tick, so at most one immediate re-sync).
pub(crate) fn ntp_next_tick(tick: u128, elapsed: Duration, interval: Duration) -> u128 {
    let next = tick + 1;
    if interval.is_zero() {
        return next;
    }
    // If at least one whole tick beyond `next` was missed,
    // jump to the last grid point already reached: that tick
    // fires immediately (the one queued tick), the following
    // one is in the future again.
    let reached = elapsed.as_nanos() / interval.as_nanos();
    if reached > next {
        reached
    } else {
        next
    }
}

fn apply_offset(now: SystemTime, offset_nanos: i64) -> SystemTime {
    // Checked: a bogus server can report an offset near the
    // i64-nanosecond range; upstream time.Add saturates
    // instead of panicking.
    if offset_nanos >= 0 {
        now.checked_add(Duration::from_nanos(offset_nanos as u64))
            .unwrap_or(now)
    } else {
        now.checked_sub(Duration::from_nanos(offset_nanos.unsigned_abs()))
            .unwrap_or(now)
    }
}

/// sing `common/ntp` TimeLayout in local time:
/// "2006-01-02 15:04:05 -0700".
fn format_ntp_time(now: SystemTime) -> String {
    let unix_secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_else(|e| -(e.duration().as_secs() as i64));
    let Ok(timestamp) = jiff::Timestamp::from_second(unix_secs) else {
        return format!("{unix_secs} (unix)");
    };
    let zoned = timestamp.to_zoned(jiff::tz::TimeZone::system());
    let offset_secs = zoned.offset().seconds();
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let offset_abs = offset_secs.unsigned_abs();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {sign}{:02}{:02}",
        zoned.year(),
        zoned.month(),
        zoned.day(),
        zoned.hour(),
        zoned.minute(),
        zoned.second(),
        offset_abs / 3600,
        (offset_abs % 3600) / 60,
    )
}

/// sing `common/ntp` SetSystemTime: settimeofday on
/// linux/darwin, SetSystemTime on windows, ErrInvalid on
/// other platforms (including Android). Implemented here for
/// Linux via clock_settime(CLOCK_REALTIME) (same effect);
/// darwin/windows return an explicit error, which the caller
/// logs like upstream logs a SetSystemTime failure.
fn set_system_time(now: SystemTime) -> Result<(), CoreError> {
    #[cfg(target_os = "linux")]
    {
        let unix = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| msg("set system time: time before unix epoch"))?;
        let timespec = libc::timespec {
            tv_sec: unix.as_secs() as libc::time_t,
            tv_nsec: i64::from(unix.subsec_nanos()) as _,
        };
        let rc = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &timespec) };
        if rc != 0 {
            return Err(msg(format!(
                "set system time: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = now;
        Err(msg(
            "set system time: unsupported on this platform (write_to_system)",
        ))
    }
}

/// sing `common/ntp` Exchange request packet: LI=3
/// (LeapNotInSync), VN=4, Mode=3 (client), transmit timestamp
/// filled with 8 random bytes (upstream anti-spoofing; falls
/// back to the current timestamp if the RNG fails).
pub(crate) fn ntp_request() -> [u8; 48] {
    let mut transmit = [0u8; 8];
    if getrandom::fill(&mut transmit).is_err() {
        let (secs, frac) = ntp_timestamp(SystemTime::now());
        transmit[0..4].copy_from_slice(&secs.to_be_bytes());
        transmit[4..8].copy_from_slice(&frac.to_be_bytes());
    }
    ntp_request_with_transmit(transmit)
}

pub(crate) fn ntp_request_with_transmit(transmit: [u8; 8]) -> [u8; 48] {
    let mut packet = [0u8; 48];
    packet[0] = 0b11_100_011;
    packet[40..48].copy_from_slice(&transmit);
    packet
}

fn ntp_timestamp(now: SystemTime) -> (u32, u32) {
    // NTP epoch 1900-01-01; unix offset 2208988800 seconds.
    let unix = now.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = (unix.as_secs() + 2_208_988_800) as u32;
    let frac = ((unix.subsec_nanos() as u64 * (1u64 << 32)) / 1_000_000_000) as u32;
    (secs, frac)
}

/// Unix nanoseconds for an NTP timestamp field (sing
/// `common/ntp` ntpTime.Time: 1900 epoch plus the fixed-point
/// duration, no era unwrapping).
fn ntp_field_unix_nanos(field: &[u8]) -> i128 {
    let secs = u32::from_be_bytes(field[0..4].try_into().unwrap()) as i128;
    let frac = u32::from_be_bytes(field[4..8].try_into().unwrap()) as i128;
    (secs - 2_208_988_800) * 1_000_000_000 + ((frac * 1_000_000_000) >> 32)
}

fn unix_nanos(now: SystemTime) -> i128 {
    match now.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

/// Clock offset from a server response, sing `common/ntp`
/// message.go offset(): ((receive - origin) + (transmit -
/// destination)) / 2, where origin is the local send time
/// (upstream overwrites the echoed origin timestamp with it)
/// and destination is the local receive time. No validation
/// of mode/stratum/leap/timestamps: upstream Exchange never
/// calls Response.Validate. A short packet is the only error
/// (upstream binary.Read unexpected EOF).
pub(crate) fn ntp_clock_offset_nanos(
    response: &[u8],
    sent: SystemTime,
    received: SystemTime,
) -> Result<i64, CoreError> {
    if response.len() < 48 {
        return Err(msg("unexpected EOF"));
    }
    let org = unix_nanos(sent);
    let rec = ntp_field_unix_nanos(&response[32..40]);
    let xmt = ntp_field_unix_nanos(&response[40..48]);
    let dst = unix_nanos(received);
    let offset = ((rec - org) + (xmt - dst)) / 2;
    Ok(offset.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
}

// ---- clash_api (experimental/clashapi) ----

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(content_length);
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (
            url_decode(path),
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .map(|(k, v)| (url_decode(k), url_decode(v)))
                .collect(),
        ),
        None => (url_decode(&target), HashMap::new()),
    };
    Some(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown",
    }
}

fn websocket_accept_key(key: &str) -> String {
    use sha1::Digest as _;
    let mut hasher = sha1::Sha1::new();
    hasher.update(key.trim().as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    crate::service_runtime::base64_encode(&hasher.finalize())
}

fn websocket_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x81u8];
    match payload.len() {
        len if len < 126 => frame.push(len as u8),
        len if len <= 0xffff => {
            frame.push(126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            frame.push(127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(payload);
    frame
}

impl Engine {
    async fn websocket_upgrade(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) -> bool {
        let is_upgrade = request
            .headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        if !is_upgrade {
            return false;
        }
        let Some(key) = request.headers.get("sec-websocket-key") else {
            return false;
        };
        let head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n{}\r\n",
            websocket_accept_key(key),
            self.cors_headers(api)
        );
        stream.write_all(head.as_bytes()).await.is_ok() && stream.flush().await.is_ok()
    }

    /// clashapi/server.go StartStateStarted external UI:
    /// restore etag/lastUpdated from cache_file, synchronous
    /// checkAndDownload before listening (failure only logs),
    /// then the update loop when an interval is set.
    async fn start_external_ui(self: &Arc<Self>, api: &option::ClashApiOptions) {
        let Some(dir) = api.external_ui.clone() else {
            return;
        };
        let url = api
            .external_ui_download_url
            .clone()
            .unwrap_or_else(|| DEFAULT_EXTERNAL_UI_URL.to_string());
        let url_hash = sha256_hash(url.as_bytes());
        let mut force_update = false;
        if let Some(cache) = self.cache_file() {
            if let Some(saved) = cache.load_external_ui("ExternalUI") {
                if !saved.url_hash.is_empty() && saved.url_hash != url_hash {
                    self.log(
                        LogLevel::Info,
                        "cached external UI was downloaded from another URL, will refetch",
                    );
                    force_update = true;
                } else {
                    let mut state = self.external_ui_state.lock().unwrap();
                    state.last_updated_unix = saved.last_updated_unix;
                    state.last_etag = saved.last_etag;
                }
            }
        }
        if let Err(error) = self
            .check_and_download_external_ui(api, &dir, &url, force_update)
            .await
        {
            self.log(
                LogLevel::Error,
                format!("download external UI error: {error}"),
            );
        }
        // server.go NewServer: interval clamps to >= 1h.
        let interval = api
            .external_ui_update_interval
            .as_deref()
            .and_then(option::parse_duration)
            .filter(|d| !d.is_zero())
            .map(|d| d.max(Duration::from_secs(3600)));
        if let Some(interval) = interval {
            let engine = self.clone();
            let api = api.clone();
            tokio::spawn(async move {
                // loopUpdate: overdue at start updates once
                // immediately, then on the ticker.
                let last_updated = engine.external_ui_state.lock().unwrap().last_updated_unix;
                if unix_now() as i64 - last_updated > interval.as_secs() as i64 {
                    if let Err(error) = engine
                        .check_and_download_external_ui(&api, &dir, &url, true)
                        .await
                    {
                        engine.log(
                            LogLevel::Error,
                            format!("download external UI error: {error}"),
                        );
                    }
                }
                loop {
                    tokio::time::sleep(interval).await;
                    if let Err(error) = engine
                        .check_and_download_external_ui(&api, &dir, &url, true)
                        .await
                    {
                        engine.log(
                            LogLevel::Error,
                            format!("download external UI error: {error}"),
                        );
                    }
                }
            });
        }
    }

    /// server_resources.go checkAndDownloadExternalUIContext.
    async fn check_and_download_external_ui(
        self: &Arc<Self>,
        api: &option::ClashApiOptions,
        dir: &str,
        url: &str,
        update: bool,
    ) -> Result<(), CoreError> {
        let _guard = self.external_ui_lock.lock().await;
        let entries = std::fs::read_dir(dir)
            .map(|entries| entries.count())
            .unwrap_or(0);
        if entries == 0 {
            let _ = std::fs::create_dir_all(dir);
        }
        {
            let mut state = self.external_ui_state.lock().unwrap();
            if entries != 0 && state.last_updated_unix == 0 {
                state.last_updated_unix = std::fs::metadata(dir)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
            }
        }
        // No-cache fallback markers: a managed directory
        // fetched from another URL refetches (cache_file
        // urlHash covers this upstream when enabled).
        let url_changed =
            std::fs::read_to_string(std::path::Path::new(dir).join(".external-ui-url"))
                .is_ok_and(|previous| previous.trim() != url);
        if entries == 0 || update || url_changed {
            if entries == 0 {
                self.external_ui_state.lock().unwrap().last_etag.clear();
            }
            self.download_external_ui(api, dir, url).await?;
        }
        Ok(())
    }

    /// server_resources.go downloadExternalUIContext.
    async fn download_external_ui(
        self: &Arc<Self>,
        api: &option::ClashApiOptions,
        dir: &str,
        url: &str,
    ) -> Result<(), CoreError> {
        self.log(LogLevel::Info, "downloading external UI");
        let client = self.resolve_http_client(
            &api.external_ui_http_client,
            api.external_ui_download_detour.as_deref(),
        )?;
        let etag = {
            let state = self.external_ui_state.lock().unwrap();
            if !state.last_etag.is_empty() {
                state.last_etag.clone()
            } else if external_ui_has_content(dir) {
                // No-cache fallback marker.
                std::fs::read_to_string(std::path::Path::new(dir).join(".etag"))
                    .map(|text| text.trim().to_string())
                    .unwrap_or_default()
            } else {
                String::new()
            }
        };
        let response = tokio::time::timeout(
            Duration::from_secs(300),
            self.http_get(url, None, &etag, &client),
        )
        .await
        .map_err(|_| msg("external UI download timeout"))??;
        let url_hash = sha256_hash(url.as_bytes());
        match response.status {
            200 => {}
            304 => {
                let now = unix_now() as i64;
                self.external_ui_state.lock().unwrap().last_updated_unix = now;
                if let Some(cache) = self.cache_file() {
                    if let Some(mut saved) = cache.load_external_ui("ExternalUI") {
                        saved.last_updated_unix = now;
                        saved.url_hash = url_hash.to_vec();
                        cache.save_external_ui("ExternalUI", &saved);
                    }
                }
                self.log(LogLevel::Info, "update external UI: not modified");
                return Ok(());
            }
            other => {
                return Err(msg(format!(
                    "download external UI failed: {other} {}",
                    response.reason
                )))
            }
        }
        crate::service_runtime::extract_zip_dir(
            dir,
            &response.body,
            &response.etag,
            "external UI",
        )?;
        let _ = std::fs::write(std::path::Path::new(dir).join(".external-ui-url"), url);
        let now = unix_now() as i64;
        {
            let mut state = self.external_ui_state.lock().unwrap();
            state.last_etag = response.etag.clone();
            state.last_updated_unix = now;
        }
        if let Some(cache) = self.cache_file() {
            cache.save_external_ui(
                "ExternalUI",
                &SavedBinary {
                    hash: [0; 16],
                    content: Vec::new(),
                    last_updated_unix: now,
                    last_etag: response.etag,
                    url_hash: url_hash.to_vec(),
                },
            );
        }
        self.log(LogLevel::Info, "updated external UI");
        Ok(())
    }

    async fn start_clash_api(self: &Arc<Self>) -> Result<(), CoreError> {
        let api = self
            .options
            .experimental
            .clash_api
            .clone()
            .expect("clash_api present");
        let Some(controller) = api.external_controller.clone() else {
            // Mode manager still runs (default_mode + rules), only
            // the HTTP listener is absent (box.go needClashAPI).
            if api.external_ui.is_some() {
                self.log(
                    LogLevel::Warn,
                    "experimental.clash_api.external_ui ignored: external_controller is not set",
                );
            }
            return Ok(());
        };
        if api.external_ui.is_some()
            && api.external_ui_http_client.is_some()
            && api.external_ui_download_detour.is_some()
        {
            // server_resources.go resolveExternalUITransport,
            // wrapped by StartStateStart.
            return Err(msg(
                "create external UI http client: external_ui_http_client conflicts with deprecated external_ui_download_detour field",
            ));
        }
        self.start_external_ui(&api).await;
        let listener = common::bind_tcp_listener_str(&controller)
            .await
            .map_err(|e| msg(format!("external controller listen error: {e}")))?;
        let addr = listener.local_addr()?;
        *self.clash_api_addr.lock().unwrap() = Some(addr);
        self.log(LogLevel::Info, format!("restful api listening at {addr}"));
        let engine = self.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let engine = engine.clone();
                let api = api.clone();
                tokio::spawn(async move {
                    engine.handle_clash_api(stream, &api).await;
                });
            }
        });
        Ok(())
    }

    fn cors_headers(&self, api: &option::ClashApiOptions) -> String {
        // experimental/clashapi/server.go CORS defaults.
        let origin = if api.access_control_allow_origin.is_empty() {
            "*".to_string()
        } else {
            api.access_control_allow_origin.join(", ")
        };
        let mut headers = format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE\r\n\
             Access-Control-Allow-Headers: Content-Type, Authorization\r\n\
             Access-Control-Max-Age: 300\r\n"
        );
        if api.access_control_allow_private_network {
            headers.push_str("Access-Control-Allow-Private-Network: true\r\n");
        }
        headers
    }

    async fn respond<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: &mut W,
        api: &option::ClashApiOptions,
        status: u16,
        content_type: &str,
        body: &[u8],
        extra_headers: &str,
    ) {
        let head = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{}{extra_headers}\r\n",
            status_text(status),
            body.len(),
            self.cors_headers(api),
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
    }

    async fn respond_json<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: &mut W,
        api: &option::ClashApiOptions,
        status: u16,
        value: Value,
    ) {
        let body = serde_json::to_vec(&value).unwrap_or_default();
        self.respond(stream, api, status, "application/json", &body, "")
            .await;
    }

    async fn respond_error<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: &mut W,
        api: &option::ClashApiOptions,
        status: u16,
        message: &str,
    ) {
        // experimental/clashapi/errors.go HTTPError.
        self.respond_json(stream, api, status, json!({"message": message}))
            .await;
    }

    async fn handle_clash_api(
        self: &Arc<Self>,
        mut stream: TcpStream,
        api: &option::ClashApiOptions,
    ) {
        let Some(request) = read_request(&mut stream).await else {
            return;
        };
        if request.method == "OPTIONS" {
            self.respond(&mut stream, api, 204, "text/plain", b"", "")
                .await;
            return;
        }
        // External UI is mounted outside the auth group upstream.
        if request.path == "/ui" {
            self.respond(
                &mut stream,
                api,
                301,
                "text/plain",
                b"",
                "Location: /ui/\r\n",
            )
            .await;
            return;
        }
        if let Some(rest) = request.path.strip_prefix("/ui/") {
            self.serve_external_ui(&mut stream, api, rest).await;
            return;
        }
        // authentication() in server.go.
        if let Some(secret) = &api.secret {
            // server.go authentication: websocket upgrade with
            // a non-empty token query checks the token,
            // everything else checks the Bearer header.
            let token = request.query.get("token").filter(|t| !t.is_empty());
            let websocket = request
                .headers
                .get("upgrade")
                .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
            let authorized = if websocket && token.is_some() {
                token == Some(secret)
            } else {
                request
                    .headers
                    .get("authorization")
                    .and_then(|header| header.split_once(' '))
                    .is_some_and(|(bearer, value)| bearer == "Bearer" && value == secret)
            };
            if !authorized {
                self.respond_error(&mut stream, api, 401, "Unauthorized")
                    .await;
                return;
            }
        }
        let path = request.path.trim_end_matches('/');
        let path = if path.is_empty() { "/" } else { path };
        match (request.method.as_str(), path) {
            ("GET", "/") => {
                if api.external_ui.is_some()
                    && request
                        .headers
                        .get("content-type")
                        .is_none_or(|v| v != "application/json")
                {
                    self.respond(
                        &mut stream,
                        api,
                        307,
                        "text/plain",
                        b"",
                        "Location: /ui/\r\n",
                    )
                    .await;
                } else {
                    self.respond_json(&mut stream, api, 200, json!({"hello": "clash"}))
                        .await;
                }
            }
            ("GET", "/version") => {
                self.respond_json(
                    &mut stream,
                    api,
                    200,
                    json!({
                        "version": "sing-box 1.15.0-beta.1",
                        "premium": true,
                        "meta": true,
                    }),
                )
                .await;
            }
            ("GET", "/configs") => {
                // configs.go getConfigs (ports are not tracked).
                let level = match self.logger.level() {
                    LogLevel::Trace => LogLevel::Debug,
                    level if level < LogLevel::Error => LogLevel::Error,
                    level => level,
                };
                self.respond_json(
                    &mut stream,
                    api,
                    200,
                    json!({
                        "port": 0,
                        "socks-port": 0,
                        "redir-port": 0,
                        "tproxy-port": 0,
                        "mixed-port": 0,
                        "allow-lan": true,
                        "bind-address": "*",
                        "mode": self.clash_mode(),
                        "mode-list": self.mode_list,
                        "modes": self.mode_list,
                        "log-level": level.name(),
                        "ipv6": false,
                        "tun": null,
                    }),
                )
                .await;
            }
            ("PATCH", "/configs") => match serde_json::from_slice::<Value>(&request.body) {
                Ok(body) => {
                    if let Some(mode) = body.get("mode").and_then(Value::as_str) {
                        if !mode.is_empty() {
                            self.set_clash_mode(mode);
                        }
                    }
                    self.respond(&mut stream, api, 204, "text/plain", b"", "")
                        .await;
                }
                Err(_) => {
                    self.respond_error(&mut stream, api, 400, "Body invalid")
                        .await;
                }
            },
            ("GET", "/proxies") => {
                let value = self.proxies_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("GET", "/rules") => {
                let value = self.rules_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("PUT", path) if path.starts_with("/rules/") => {
                // experimental/clashapi/rules.go changeRuleStatus:
                // toggle disabled by UUID, 404 when unknown.
                let uuid = path.trim_start_matches("/rules/").trim_end_matches('/');
                if self.toggle_rule_status(uuid) {
                    self.respond(&mut stream, api, 204, "text/plain", b"", "")
                        .await;
                } else {
                    self.respond_error(&mut stream, api, 404, "Resource not found")
                        .await;
                }
            }
            ("GET", "/connections") => {
                if self.websocket_upgrade(&mut stream, api, &request).await {
                    // api_meta.go getConnections: interval query
                    // in milliseconds, default 1000.
                    let interval = match request.query.get("interval") {
                        None => Some(1000u64),
                        Some(text) => text.parse::<u64>().ok().filter(|v| *v > 0),
                    };
                    let Some(interval) = interval else {
                        let frame = websocket_frame(br#"{"message":"invalid interval"}"#);
                        let _ = stream.write_all(&frame).await;
                        let _ = stream.flush().await;
                        return;
                    };
                    loop {
                        let frame = websocket_frame(
                            serde_json::to_string(&self.connections_json())
                                .unwrap_or_default()
                                .as_bytes(),
                        );
                        if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err()
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(interval)).await;
                    }
                } else {
                    let value = self.connections_json();
                    self.respond_json(&mut stream, api, 200, value).await;
                }
            }
            ("GET", "/memory") => {
                // api_meta.go getMemory: one frame per second,
                // the first frame reports inuse 0.
                if self.websocket_upgrade(&mut stream, api, &request).await {
                    let mut first = true;
                    loop {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        let inuse = if first { 0 } else { process_memory_bytes() };
                        first = false;
                        let frame = websocket_frame(
                            format!("{{\"inuse\":{inuse},\"oslimit\":0}}").as_bytes(),
                        );
                        if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err()
                        {
                            break;
                        }
                    }
                } else {
                    // Chunked JSON lines, same cadence.
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{}Connection: close\r\n\r\n",
                        self.cors_headers(api)
                    );
                    if stream.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut first = true;
                    loop {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        let inuse = if first { 0 } else { process_memory_bytes() };
                        first = false;
                        let line = format!("{{\"inuse\":{inuse},\"oslimit\":0}}\n");
                        let chunk = format!("{:x}\r\n{line}\r\n", line.len());
                        if stream.write_all(chunk.as_bytes()).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
            ("GET", "/providers/rules") => {
                let value = self.rule_providers_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("GET", "/dns/query") => {
                self.handle_dns_query(&mut stream, api, &request).await;
            }
            ("POST", "/cache/fakeip/flush") => {
                self.dns_state.flush_fakeip();
                if let Some(cache_file) = self.cache_file() {
                    if cache_file.store_fakeip {
                        cache_file.clear_fakeip();
                    }
                }
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("POST", "/cache/dns/flush") => {
                // api_meta.go flushDNS (router ClearCache).
                self.clear_dns_cache();
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("POST", "/upgrade/ui") => {
                // api_meta.go upgradeUI.
                match &api.external_ui {
                    None => {
                        self.respond_error(&mut stream, api, 404, "external UI not enabled")
                            .await;
                    }
                    Some(dir) => {
                        self.log(LogLevel::Info, "upgrading external UI");
                        let url = api
                            .external_ui_download_url
                            .clone()
                            .unwrap_or_else(|| DEFAULT_EXTERNAL_UI_URL.to_string());
                        match self
                            .check_and_download_external_ui(api, dir, &url, true)
                            .await
                        {
                            Ok(()) => {
                                self.respond_json(&mut stream, api, 200, json!({"status": "ok"}))
                                    .await;
                            }
                            Err(error) => {
                                self.log(LogLevel::Error, format!("upgrade external UI: {error}"));
                                self.respond_error(&mut stream, api, 500, &error.to_string())
                                    .await;
                            }
                        }
                    }
                }
            }
            ("POST", "/script") => {
                // script.go: upstream stub.
                self.respond_error(&mut stream, api, 400, "not implemented")
                    .await;
            }
            ("PATCH", "/script") => {
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("GET", "/profile/tracing") => {
                // profile.go: upstream stub.
                self.respond_error(&mut stream, api, 404, "Resource not found")
                    .await;
            }
            ("POST", "/restart") => {
                // api_meta.go restart: not mounted with a
                // platform interface (libbox host).
                if self.platform_host.load(Ordering::Relaxed) {
                    self.respond_error(&mut stream, api, 404, "Resource not found")
                        .await;
                } else if self.restart_in_progress.swap(true, Ordering::Relaxed) {
                    self.respond_error(&mut stream, api, 409, "restart already in progress")
                        .await;
                } else {
                    self.respond_json(&mut stream, api, 200, json!({"status": "ok"}))
                        .await;
                    let _ = stream.flush().await;
                    self.log(LogLevel::Info, "sing-box restarting");
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        restart_process();
                    });
                }
            }
            (method, path)
                if path == "/observability/v1" || path.starts_with("/observability/v1/") =>
            {
                self.handle_observability(&mut stream, api, method, path, &request)
                    .await;
            }
            ("GET", "/providers/proxies") => {
                let value = self.providers_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("GET", "/group") => {
                let groups: Vec<Value> = self
                    .options
                    .outbounds
                    .iter()
                    .filter(|o| !self.group_members(&o.tag).is_empty())
                    .filter_map(|o| self.proxy_info_json(&o.tag))
                    .collect();
                self.respond_json(&mut stream, api, 200, json!({"groups": groups}))
                    .await;
            }
            ("DELETE", "/connections") => {
                for info in self.connections.lock().unwrap().values() {
                    info.closed.store(true, Ordering::Relaxed);
                }
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("GET", "/traffic") => {
                self.stream_traffic(&mut stream, api, &request).await;
            }
            ("GET", "/logs") => {
                self.stream_logs(&mut stream, api, &request).await;
            }
            _ => {
                if (path.starts_with("/rules/") && request.method != "PUT")
                    || (path.starts_with("/group/") && request.method != "GET")
                {
                    self.respond(&mut stream, api, 405, "text/plain", b"", "")
                        .await;
                } else if let Some(rest) = path.strip_prefix("/providers/rules/") {
                    self.handle_rule_provider(&mut stream, api, &request, rest)
                        .await;
                } else if let Some(rest) = path.strip_prefix("/providers/proxies/") {
                    self.handle_provider(&mut stream, api, &request, rest).await;
                } else if let Some(rest) = path.strip_prefix("/group/") {
                    // /group/{name} and /group/{name}/delay
                    // (panels). The name is everything before a
                    // trailing /delay, not the first path segment:
                    // group/node tags may contain '/' (arriving
                    // percent-encoded, decoded with the path), and
                    // splitting on it 404'd those groups.
                    if let Some(name) = rest.strip_suffix("/delay") {
                        if self.outbound_type_name(name).is_none() {
                            self.respond_error(&mut stream, api, 404, "Resource not found")
                                .await;
                        } else {
                            self.handle_group_delay(&mut stream, api, &request, name)
                                .await;
                        }
                    } else if self.outbound_type_name(rest).is_none() {
                        self.respond_error(&mut stream, api, 404, "Resource not found")
                            .await;
                    } else {
                        let info = self.proxy_info_json(rest).unwrap_or(Value::Null);
                        self.respond_json(&mut stream, api, 200, info).await;
                    }
                } else if let Some(rest) = path.strip_prefix("/proxies/") {
                    self.handle_proxy(&mut stream, api, &request, rest).await;
                } else if let Some(id) = path.strip_prefix("/connections/") {
                    if request.method == "DELETE" {
                        if let Some(info) = self.connections.lock().unwrap().get(id) {
                            info.closed.store(true, Ordering::Relaxed);
                        }
                        self.respond(&mut stream, api, 204, "text/plain", b"", "")
                            .await;
                    } else {
                        // chi: known path, unregistered method.
                        self.respond(&mut stream, api, 405, "text/plain", b"", "")
                            .await;
                    }
                } else if matches!(
                    path,
                    "/" | "/version"
                        | "/configs"
                        | "/proxies"
                        | "/rules"
                        | "/connections"
                        | "/providers/rules"
                        | "/providers/proxies"
                        | "/dns/query"
                        | "/cache/fakeip/flush"
                        | "/cache/dns/flush"
                        | "/upgrade/ui"
                        | "/script"
                        | "/profile/tracing"
                        | "/restart"
                        | "/group"
                        | "/traffic"
                        | "/logs"
                        | "/memory"
                ) {
                    // chi MethodNotAllowed (e.g. PUT /configs
                    // without a ConfigChecker, configs.go).
                    self.respond(&mut stream, api, 405, "text/plain", b"", "")
                        .await;
                } else {
                    self.respond_error(&mut stream, api, 404, "Resource not found")
                        .await;
                }
            }
        }
    }

    fn outbound_type_name(&self, tag: &str) -> Option<&'static str> {
        if self.is_endpoint(tag) {
            return Some("WireGuard");
        }
        // constant/proxy.go ProxyDisplayName; block -> Reject
        // (proxies.go proxyInfo).
        Some(match self.kind_clone(tag)? {
            OutboundKind::Direct { .. } => "Direct",
            OutboundKind::Block => "Reject",
            OutboundKind::Pass => "Pass",
            OutboundKind::Socks { .. } => "SOCKS",
            OutboundKind::Selector { .. } => "Selector",
            OutboundKind::UrlTest { .. } => "URLTest",
            OutboundKind::LoadBalance { .. } => "LoadBalance",
            OutboundKind::Shadowsocks { .. } => "Shadowsocks",
            OutboundKind::Vless { .. } => "VLESS",
            OutboundKind::Vmess { .. } => "VMess",
            OutboundKind::Trojan { .. } => "Trojan",
            OutboundKind::AnyTls { .. } => "AnyTLS",
            OutboundKind::ShadowTls { .. } => "ShadowTLS",
            OutboundKind::Hysteria2 { .. } => "Hysteria2",
            OutboundKind::Tuic { .. } => "TUIC",
            OutboundKind::Ssh { .. } => "SSH",
            OutboundKind::Http { .. } => "HTTP",
            OutboundKind::Naive { .. } => "Naive",
            OutboundKind::Snell { .. } => "Snell",
            OutboundKind::Hysteria { .. } => "Hysteria",
            OutboundKind::Cns { .. } => "CNS",
            OutboundKind::Tor { .. } => "Tor",
            OutboundKind::Bridge { .. } => "Bridge",
        })
    }

    fn proxy_info_json(&self, tag: &str) -> Option<Value> {
        let type_name = self.outbound_type_name(tag)?;
        // Panels render delay from history[-1].delay; an always
        // empty history made every node look untested in the web
        // UI even after urltest/manual checks completed.
        let history = match self.known_delay(tag) {
            Some(delay) => json!([{
                "time": jiff::Timestamp::now().to_string(),
                "delay": delay,
            }]),
            None => json!([]),
        };
        let mut info = json!({
            "type": type_name,
            "name": tag,
            "udp": self.member_supports_network(tag, "udp"),
            "history": history,
            "alive": true,
            "extra": {},
        });
        let members = self.group_members(tag);
        if !members.is_empty() {
            let now = match self.kind_clone(tag) {
                Some(OutboundKind::UrlTest { .. }) => self
                    .urltest_selected(tag)
                    .unwrap_or_else(|| members[0].clone()),
                Some(OutboundKind::Selector { default, .. }) => self
                    .selections
                    .lock()
                    .unwrap()
                    .get(tag)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.filter(|d| members.contains(d)))
                    .unwrap_or_else(|| members[0].clone()),
                _ => members[0].clone(),
            };
            info["now"] = json!(now);
            info["all"] = json!(members);
        }
        Some(info)
    }

    fn proxies_json(&self) -> Value {
        // proxies.go getProxies: GLOBAL pseudo-group first, default
        // outbound first in its member list, direct/block excluded
        // from GLOBAL (but present as entries).
        let mut tags: Vec<String> = self
            .options
            .outbounds
            .iter()
            .map(|o| o.tag.clone())
            .collect();
        let mut dynamic: Vec<String> = self.dynamic.lock().unwrap().keys().cloned().collect();
        dynamic.sort();
        tags.extend(dynamic);
        tags.extend(self.options.endpoints.iter().map(|e| e.tag.clone()));
        let default_tag = self.default_outbound_tag();
        let mut global_all: Vec<String> = tags
            .iter()
            .filter(|tag| {
                !matches!(
                    self.kind_clone(tag),
                    Some(OutboundKind::Direct { .. } | OutboundKind::Block)
                )
            })
            .cloned()
            .collect();
        global_all.sort_by_key(|tag| tag != &default_tag);
        let mut proxies = Map::new();
        proxies.insert(
            "GLOBAL".into(),
            json!({
                "type": "Fallback",
                "name": "GLOBAL",
                "udp": true,
                "history": [],
                "alive": true,
                "extra": {},
                "all": global_all,
                "now": default_tag,
            }),
        );
        for tag in &tags {
            if let Some(info) = self.proxy_info_json(tag) {
                proxies.insert(tag.clone(), info);
            }
        }
        json!({"proxies": proxies})
    }

    /// proxies.go delay query: `timeout` (ms, required) and
    /// `url` (default the generate_204 link). The panel's url
    /// is used as given — panels commonly configure an http://
    /// test url to skip the TLS handshake, and silently
    /// rewriting it to https made probes slower and fail on
    /// nodes that pass plain HTTP fine.
    fn delay_params(request: &Request) -> Option<(String, u64)> {
        let timeout_ms: u64 = request.query.get("timeout").and_then(|v| v.parse().ok())?;
        let url = request
            .query
            .get("url")
            .filter(|u| !u.is_empty())
            .cloned()
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into());
        Some((url, timeout_ms))
    }

    /// proxies.go getGroupDelay: probe every member, respond
    /// with the member -> delay map (reachable members only).
    async fn handle_group_delay(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        name: &str,
    ) {
        let Some((url, timeout_ms)) = Self::delay_params(request) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        match self
            .group_delay_check(name, &url, Duration::from_millis(timeout_ms))
            .await
        {
            Ok(delays) => {
                self.respond_json(stream, api, 200, json!(delays)).await;
            }
            Err(e) => {
                self.respond_error(stream, api, 503, &e.to_string()).await;
            }
        }
    }

    async fn handle_proxy(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        rest: &str,
    ) {
        // Tags may contain '/' (percent-encoded in the request,
        // decoded with the path): prefer a whole-rest known tag,
        // then a known tag before a trailing /delay, over
        // splitting at the first '/'.
        let (name, sub) = if self.outbound_type_name(rest).is_some() {
            (rest, None)
        } else if let Some(name) = rest
            .strip_suffix("/delay")
            .filter(|name| self.outbound_type_name(name).is_some())
        {
            (name, Some("delay"))
        } else {
            match rest.split_once('/') {
                Some((name, sub)) => (name, Some(sub)),
                None => (rest, None),
            }
        };
        if self.outbound_type_name(name).is_none() {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        match (request.method.as_str(), sub) {
            ("GET", None) => {
                let info = self.proxy_info_json(name).unwrap_or(Value::Null);
                self.respond_json(stream, api, 200, info).await;
            }
            ("PUT", None) => {
                // proxies.go updateProxy.
                let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
                    self.respond_error(stream, api, 400, "Body invalid").await;
                    return;
                };
                if !matches!(self.kind_clone(name), Some(OutboundKind::Selector { .. })) {
                    self.respond_error(stream, api, 400, "Must be a Selector")
                        .await;
                    return;
                }
                let member = body.get("name").and_then(Value::as_str).unwrap_or("");
                match self.select(name, member) {
                    Ok(()) => {
                        self.respond(stream, api, 204, "text/plain", b"", "").await;
                    }
                    Err(_) => {
                        self.respond_error(stream, api, 400, "Selector update error: not found")
                            .await;
                    }
                }
            }
            ("GET", Some("delay")) => {
                // proxies.go getProxyDelay.
                let Some((url, timeout_ms)) = Self::delay_params(request) else {
                    self.respond_error(stream, api, 400, "Body invalid").await;
                    return;
                };
                let started = Instant::now();
                match self
                    .probe_timeout(name, &url, Duration::from_millis(timeout_ms))
                    .await
                {
                    Ok(delay) => {
                        self.manual_delays
                            .lock()
                            .unwrap()
                            .entry("__clash__".to_string())
                            .or_default()
                            .insert(name.to_string(), delay);
                        self.respond_json(stream, api, 200, json!({"delay": delay}))
                            .await;
                    }
                    Err(error) => {
                        // A failed probe must not leave a stale
                        // success in history: panels render the
                        // node alive with the old delay.
                        self.log(
                            LogLevel::Warn,
                            format!(
                                "urltest probe failed {} {}",
                                crate::urltest::member_descriptor(self, name),
                                crate::urltest::probe_error_summary(&error.to_string())
                            ),
                        );
                        if let Some(entry) = self.manual_delays.lock().unwrap().get_mut("__clash__")
                        {
                            entry.remove(name);
                        }
                        if started.elapsed() >= Duration::from_millis(timeout_ms) {
                            self.respond_error(stream, api, 504, "Timeout").await;
                        } else {
                            self.respond_error(stream, api, 503, &error.to_string())
                                .await;
                        }
                    }
                }
            }
            (_, None) | (_, Some("delay")) => {
                // chi: /proxies/{name}[/delay] known, method not.
                self.respond(stream, api, 405, "text/plain", b"", "").await;
            }
            _ => {
                self.respond_error(stream, api, 404, "Resource not found")
                    .await;
            }
        }
    }

    /// Last known delay for a node from any source: manual
    /// checks, urltest/loadbalance groups, provider health.
    fn known_delay(&self, tag: &str) -> Option<u16> {
        if let Some(delay) = self
            .manual_delays
            .lock()
            .unwrap()
            .values()
            .find_map(|group| group.get(tag).copied())
        {
            return Some(delay);
        }
        for outbound in &self.options.outbounds {
            if let Some(delay) = self
                .urltest_latencies(&outbound.tag)
                .get(tag)
                .copied()
                .or_else(|| self.loadbalance_latencies(&outbound.tag).get(tag).copied())
            {
                return Some(delay);
            }
        }
        for provider in &self.options.providers {
            if let Some(delay) = self.provider_health(&provider.tag).get(tag).copied() {
                return Some(delay);
            }
        }
        None
    }

    /// experimental/observability http.go, mounted at
    /// /observability/v1 inside clash_api.
    pub(crate) async fn handle_observability_api(
        self: &Arc<Self>,
        stream: &mut common::BoxStream,
        secret: Option<&str>,
        method: &str,
        path: &str,
        query: &HashMap<String, String>,
        authorization: Option<&str>,
    ) {
        // service/api/server.go authenticateObservability.
        if let Some(secret) = secret.filter(|secret| !secret.is_empty()) {
            if authorization != Some(&format!("Bearer {secret}")) {
                let body = br#"{"error":{"code":"unauthorized","message":"unauthorized"}}
"#;
                let head = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.flush().await;
                return;
            }
        }
        let api = option::ClashApiOptions::default();
        let request = Request {
            method: method.to_string(),
            path: path.to_string(),
            query: query.clone(),
            headers: HashMap::new(),
            body: Vec::new(),
        };
        self.handle_observability(stream, &api, method, path, &request)
            .await;
    }

    async fn handle_observability<W: tokio::io::AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream: &mut W,
        api: &option::ClashApiOptions,
        method: &str,
        path: &str,
        request: &Request,
    ) {
        let started = Instant::now();
        let Some(state) = self.observability_state() else {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        };
        let sub = path
            .trim_start_matches("/observability/v1")
            .trim_end_matches('/');
        let endpoint = match sub {
            "" => "root",
            "/capabilities" => "capabilities",
            "/metrics" => "metrics",
            "/status" => "status",
            "/connections/active" => "connections/active",
            "/connections/recent" => "connections/recent",
            "/top" => "top",
            "/events" => "events",
            _ => "unknown",
        };
        if method != "GET" {
            let body = obs_error_body("method_not_allowed", "method not allowed", None, None);
            state.observe_api(endpoint, 405, body.len(), started.elapsed());
            self.respond(
                stream,
                api,
                405,
                "application/json",
                &body,
                "Allow: GET\r\n",
            )
            .await;
            return;
        }
        let allowed: &[&str] = match sub {
            "/connections/active" => &["cursor", "limit"],
            "/connections/recent" => &["cursor", "limit", "window"],
            "/top" => &["dimension", "limit", "window"],
            "/events" => &["heartbeat"],
            _ => &[],
        };
        for key in request.query.keys() {
            if !allowed.contains(&key.as_str()) {
                let body = obs_error_body(
                    "unknown_query_parameter",
                    &format!("unsupported query parameter: {key}"),
                    Some(key),
                    None,
                );
                state.observe_api(endpoint, 400, body.len(), started.elapsed());
                self.respond(stream, api, 400, "application/json", &body, "")
                    .await;
                return;
            }
        }
        let result: Result<(u16, &'static str, Vec<u8>), ObsHttpError> = match sub {
            "" => Ok((
                200,
                "application/json",
                serde_json::to_vec(&json!({
                    "name": "sing-box observability API",
                    "version": 1,
                    "endpoints": ["capabilities", "metrics", "status", "connections/active", "connections/recent", "events", "top"],
                }))
                .unwrap_or_default(),
            )),
            "/capabilities" => Ok((
                200,
                "application/json",
                serde_json::to_vec(&json!({
                    "apiVersion": 1,
                    "endpoints": ["capabilities", "metrics", "status", "connections/active", "connections/recent", "events", "top"],
                    "topDimensions": ["network", "inbound", "outbound", "rule", "domain", "destination_ip", "source", "process", "user"],
                    "sensitiveDimensions": ["rule", "domain", "destination_ip", "source", "process", "user"],
                    "exposeSensitive": state.expose_sensitive,
                    "recentLimit": state.recent_limit,
                    "recentTTL": go_duration_string(state.recent_ttl),
                    "topKLimit": state.top_k,
                    "activePageLimit": 500,
                    "cursorPagination": true,
                    "eventReplay": false,
                }))
                .unwrap_or_default(),
            )),
            "/status" => Ok((
                200,
                "application/json",
                serde_json::to_vec(&self.observability_status(&state)).unwrap_or_default(),
            )),
            "/metrics" => Ok((
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                self.observability_metrics(&state).into_bytes(),
            )),
            "/connections/active" => self
                .observability_connections_page(&state, request, false)
                .map(|value| (200, "application/json", serde_json::to_vec(&value).unwrap_or_default())),
            "/connections/recent" => self
                .observability_connections_page(&state, request, true)
                .map(|value| (200, "application/json", serde_json::to_vec(&value).unwrap_or_default())),
            "/top" => self
                .observability_top(&state, request)
                .map(|value| (200, "application/json", serde_json::to_vec(&value).unwrap_or_default())),
            "/events" => {
                self.observability_events(stream, api, &state, request, started)
                    .await;
                return;
            }
            _ => Err(ObsHttpError {
                status: 404,
                code: "not_found",
                message: "resource not found".into(),
                parameter: None,
                maximum: None,
            }),
        };
        match result {
            Ok((status, content_type, body)) => {
                state.observe_api(endpoint, status, body.len(), started.elapsed());
                self.respond(stream, api, status, content_type, &body, "")
                    .await;
            }
            Err(error) => {
                let body = obs_error_body(
                    error.code,
                    &error.message,
                    error.parameter.as_deref(),
                    error.maximum.as_deref(),
                );
                state.observe_api(endpoint, error.status, body.len(), started.elapsed());
                self.respond(stream, api, error.status, "application/json", &body, "")
                    .await;
            }
        }
    }

    fn observability_status(&self, state: &ObservabilityState) -> Value {
        let (up, down) = self.traffic_totals();
        json!({
            "version": concat!("sing-box-rust ", env!("CARGO_PKG_VERSION")),
            "uptimeSeconds": state.started_at.elapsed().as_secs_f64(),
            "memoryBytes": process_memory_bytes(),
            "goroutines": process_thread_count(),
            "activeConnections": self.connections.lock().unwrap().len(),
            "recentConnections": self.recent_in_window(state.recent_ttl).len(),
            "connectionsTotal": state.connections_total.load(Ordering::Relaxed),
            "uploadBytesTotal": up,
            "downloadBytesTotal": down,
            "recentConnectionLimit": state.recent_limit,
            "recentTTL": go_duration_string(state.recent_ttl),
            "topKSize": state.top_k,
            "exposeSensitive": state.expose_sensitive,
        })
    }

    fn recent_in_window(&self, window: Duration) -> Vec<Arc<ConnectionInfo>> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let cutoff = now_ms.saturating_sub(window.as_millis() as u64);
        let recent = self.recent_connections.lock().unwrap();
        let mut out = Vec::new();
        for info in recent.iter().rev() {
            if info.closed_unix_ms.load(Ordering::Relaxed) < cutoff {
                break;
            }
            out.push(info.clone());
        }
        out
    }

    fn observability_connections_page(
        &self,
        state: &ObservabilityState,
        request: &Request,
        recent: bool,
    ) -> Result<Value, ObsHttpError> {
        let (default_limit, max_limit) = if recent {
            (state.recent_limit.min(100), state.recent_limit)
        } else {
            (100, 500)
        };
        let limit = parse_obs_limit(request, default_limit, max_limit)?;
        let cursor = parse_obs_cursor(request)?;
        let mut infos: Vec<Arc<ConnectionInfo>> = if recent {
            let window = parse_obs_window(request, state.recent_ttl)?;
            self.recent_in_window(window)
        } else {
            self.connections.lock().unwrap().values().cloned().collect()
        };
        let key = |info: &ConnectionInfo| {
            if recent {
                info.closed_unix_ms.load(Ordering::Relaxed)
            } else {
                info.start_unix_ms
            }
        };
        infos.sort_by(|a, b| key(b).cmp(&key(a)).then_with(|| b.id.cmp(&a.id)));
        let total = infos.len();
        if let Some((cursor_ms, cursor_id)) = &cursor {
            infos.retain(|info| {
                let item_ms = key(info);
                item_ms < *cursor_ms || (item_ms == *cursor_ms && info.id < *cursor_id)
            });
        }
        let has_more = infos.len() > limit;
        let page: Vec<&Arc<ConnectionInfo>> = infos.iter().take(limit).collect();
        let mut out = Map::new();
        out.insert(
            "data".into(),
            Value::Array(
                page.iter()
                    .map(|info| state.connection_json(info))
                    .collect(),
            ),
        );
        out.insert("total".into(), json!(total));
        if has_more {
            if let Some(last) = page.last() {
                out.insert(
                    "nextCursor".into(),
                    json!(encode_obs_cursor(key(last), &last.id)),
                );
            }
        }
        out.insert("hasMore".into(), json!(has_more));
        Ok(Value::Object(out))
    }

    fn observability_top(
        &self,
        state: &ObservabilityState,
        request: &Request,
    ) -> Result<Value, ObsHttpError> {
        let dimension = request
            .query
            .get("dimension")
            .map(String::as_str)
            .unwrap_or("outbound");
        const DIMENSIONS: [&str; 9] = [
            "network",
            "inbound",
            "outbound",
            "rule",
            "domain",
            "destination_ip",
            "source",
            "process",
            "user",
        ];
        const SENSITIVE: [&str; 6] = [
            "rule",
            "domain",
            "destination_ip",
            "source",
            "process",
            "user",
        ];
        if !DIMENSIONS.contains(&dimension) {
            return Err(ObsHttpError::invalid(
                "dimension",
                format!("unsupported dimension: {dimension}"),
                None,
            ));
        }
        if SENSITIVE.contains(&dimension) && !state.expose_sensitive {
            return Err(ObsHttpError::invalid(
                "dimension",
                "sensitive dimensions are disabled".into(),
                None,
            ));
        }
        let limit = parse_obs_limit(request, state.top_k, state.top_k)?;
        let window = parse_obs_window(request, state.recent_ttl)?;
        let mut totals: HashMap<String, (u64, u64, u64)> = HashMap::new();
        for info in self.recent_in_window(window) {
            let value = match dimension {
                "network" => info.network.clone(),
                "inbound" => inbound_name(&info),
                "outbound" => outbound_chain_name(&info),
                "rule" => info.rule.clone().unwrap_or_else(|| "final".into()),
                "domain" => info.domain.clone(),
                "destination_ip" => info
                    .destination_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_default(),
                "source" => {
                    if !info.source_hostname.is_empty() {
                        info.source_hostname.clone()
                    } else {
                        info.source_ip.map(|ip| ip.to_string()).unwrap_or_default()
                    }
                }
                "process" => {
                    if !info.process_path.is_empty() {
                        info.process_path.clone()
                    } else {
                        info.package_name.clone()
                    }
                }
                "user" => info.user.clone(),
                _ => String::new(),
            };
            if value.is_empty() {
                continue;
            }
            let entry = totals.entry(value).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += info.upload.load(Ordering::Relaxed);
            entry.2 += info.download.load(Ordering::Relaxed);
        }
        let total = totals.len();
        let mut rows: Vec<(String, u64, u64, u64)> = totals
            .into_iter()
            .map(|(value, (count, up, down))| (value, count, up, down))
            .collect();
        rows.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)).then_with(|| a.0.cmp(&b.0)));
        let data: Vec<Value> = rows
            .iter()
            .take(limit)
            .map(|(value, count, up, down)| {
                json!({
                    "value": value,
                    "connections": count,
                    "upload": up,
                    "download": down,
                    "total": up + down,
                })
            })
            .collect();
        Ok(json!({
            "dimension": dimension,
            "window": go_duration_string(window),
            "data": data,
            "total": total,
        }))
    }

    async fn observability_events<W: tokio::io::AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream: &mut W,
        api: &option::ClashApiOptions,
        state: &Arc<ObservabilityState>,
        request: &Request,
        started: Instant,
    ) {
        let heartbeat = match request.query.get("heartbeat") {
            None => Duration::from_secs(15),
            Some(text) => match option::parse_duration(text) {
                Some(duration)
                    if duration >= Duration::from_secs(1)
                        && duration <= Duration::from_secs(60) =>
                {
                    duration
                }
                _ => {
                    let body = obs_error_body(
                        "invalid_query_parameter",
                        "heartbeat must be between 1s and 1m",
                        Some("heartbeat"),
                        Some("1m"),
                    );
                    state.observe_api("events", 400, body.len(), started.elapsed());
                    self.respond(stream, api, 400, "application/json", &body, "")
                        .await;
                    return;
                }
            },
        };
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<ObsEvent>();
        state.subscribers.lock().unwrap().push(sender);
        state.sse_subscribers.fetch_add(1, Ordering::Relaxed);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n{}Transfer-Encoding: chunked\r\n\r\n",
            self.cors_headers(api)
        );
        let mut bytes = 0usize;
        let write_chunk = |chunk: &str| format!("{:x}\r\n{chunk}\r\n", chunk.len());
        let mut sequence = 0u64;
        if stream.write_all(head.as_bytes()).await.is_ok() {
            let retry = "retry: 3000\n\n";
            bytes += retry.len();
            let _ = stream.write_all(write_chunk(retry).as_bytes()).await;
            let _ = stream.flush().await;
            loop {
                tokio::select! {
                    event = receiver.recv() => {
                        let Some(event) = event else { break };
                        sequence += 1;
                        state.sse_events.fetch_add(1, Ordering::Relaxed);
                        let data = serde_json::to_string(&state.connection_json(&event.info))
                            .unwrap_or_default();
                        let frame = format!("id: {sequence}\nevent: {}\ndata: {data}\n\n", event.kind);
                        bytes += frame.len();
                        if stream.write_all(write_chunk(&frame).as_bytes()).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(heartbeat) => {
                        let frame = ": keepalive\n\n";
                        bytes += frame.len();
                        if stream.write_all(write_chunk(frame).as_bytes()).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
        state.sse_subscribers.fetch_sub(1, Ordering::Relaxed);
        state.observe_api("events", 200, bytes, started.elapsed());
    }

    fn observability_metrics(&self, state: &ObservabilityState) -> String {
        let (up, down) = self.traffic_totals();
        let mut out = String::new();
        let mut series = |help: &str, name: &str, kind: &str, lines: Vec<String>| {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
            for line in lines {
                out.push_str(&line);
                out.push('\n');
            }
        };
        series(
            "Build information for the running sing-box instance.",
            "singbox_build_info",
            "gauge",
            vec![format!(
                "singbox_build_info{{version=\"{}\",go_version=\"rust\",os=\"{}\",arch=\"{}\"}} 1",
                concat!("sing-box-rust ", env!("CARGO_PKG_VERSION")),
                std::env::consts::OS,
                std::env::consts::ARCH,
            )],
        );
        series(
            "Time since the observability service started.",
            "singbox_uptime_seconds",
            "gauge",
            vec![format!(
                "singbox_uptime_seconds {:.3}",
                state.started_at.elapsed().as_secs_f64()
            )],
        );
        series(
            "Memory obtained from the OS and currently retained by the Go runtime.",
            "singbox_memory_bytes",
            "gauge",
            vec![format!("singbox_memory_bytes {}", process_memory_bytes())],
        );
        series(
            "Current number of goroutines.",
            "singbox_goroutines",
            "gauge",
            vec![format!("singbox_goroutines {}", process_thread_count())],
        );
        series(
            "Current number of active tracked connections.",
            "singbox_connections_active",
            "gauge",
            vec![format!(
                "singbox_connections_active {}",
                self.connections.lock().unwrap().len()
            )],
        );
        series(
            "Tracked connections opened since the observability service started.",
            "singbox_connections_total",
            "counter",
            vec![format!(
                "singbox_connections_total {}",
                state.connections_total.load(Ordering::Relaxed)
            )],
        );
        series(
            "Bytes uploaded since sing-box started.",
            "singbox_traffic_upload_bytes_total",
            "counter",
            vec![format!("singbox_traffic_upload_bytes_total {up}")],
        );
        series(
            "Bytes downloaded since sing-box started.",
            "singbox_traffic_download_bytes_total",
            "counter",
            vec![format!("singbox_traffic_download_bytes_total {down}")],
        );
        series(
            "Closed connections currently retained in memory.",
            "singbox_recent_connections",
            "gauge",
            vec![format!(
                "singbox_recent_connections {}",
                self.recent_in_window(state.recent_ttl).len()
            )],
        );
        series(
            "Configured maximum number of closed connections retained in memory.",
            "singbox_recent_connections_capacity",
            "gauge",
            vec![format!(
                "singbox_recent_connections_capacity {}",
                state.recent_limit
            )],
        );
        let mut outbound: Vec<(String, Arc<OutboundStats>)> = state
            .outbound_stats
            .lock()
            .unwrap()
            .iter()
            .map(|(name, stats)| (name.clone(), stats.clone()))
            .collect();
        outbound.sort_by(|a, b| a.0.cmp(&b.0));
        let label = |name: &str| prom_escape(name);
        series(
            "Current active connections grouped by outbound chain.",
            "singbox_outbound_connections_active",
            "gauge",
            outbound
                .iter()
                .map(|(name, stats)| {
                    format!(
                        "singbox_outbound_connections_active{{outbound=\"{}\"}} {}",
                        label(name),
                        stats.active.load(Ordering::Relaxed)
                    )
                })
                .collect(),
        );
        series(
            "Connections opened since observability started grouped by outbound chain.",
            "singbox_outbound_connections_total",
            "counter",
            outbound
                .iter()
                .map(|(name, stats)| {
                    format!(
                        "singbox_outbound_connections_total{{outbound=\"{}\"}} {}",
                        label(name),
                        stats.total.load(Ordering::Relaxed)
                    )
                })
                .collect(),
        );
        series(
            "Bytes uploaded grouped by outbound chain.",
            "singbox_outbound_upload_bytes_total",
            "counter",
            outbound
                .iter()
                .map(|(name, stats)| {
                    format!(
                        "singbox_outbound_upload_bytes_total{{outbound=\"{}\"}} {}",
                        label(name),
                        stats.upload.load(Ordering::Relaxed)
                    )
                })
                .collect(),
        );
        series(
            "Bytes downloaded grouped by outbound chain.",
            "singbox_outbound_download_bytes_total",
            "counter",
            outbound
                .iter()
                .map(|(name, stats)| {
                    format!(
                        "singbox_outbound_download_bytes_total{{outbound=\"{}\"}} {}",
                        label(name),
                        stats.download.load(Ordering::Relaxed)
                    )
                })
                .collect(),
        );
        for kind in ["network", "inbound"] {
            let mut rows: Vec<(String, Arc<DimensionStats>)> = state
                .dimension_stats
                .lock()
                .unwrap()
                .iter()
                .filter(|((row_kind, name), _)| row_kind == kind && !name.is_empty())
                .map(|((_, name), stats)| (name.clone(), stats.clone()))
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            series(
                &format!("Current active connections grouped by {kind}."),
                &format!("singbox_{kind}_connections_active"),
                "gauge",
                rows.iter()
                    .map(|(name, stats)| {
                        format!(
                            "singbox_{kind}_connections_active{{{kind}=\"{}\"}} {}",
                            label(name),
                            stats.active.load(Ordering::Relaxed)
                        )
                    })
                    .collect(),
            );
            series(
                &format!("Connections opened since observability started grouped by {kind}."),
                &format!("singbox_{kind}_connections_total"),
                "counter",
                rows.iter()
                    .map(|(name, stats)| {
                        format!(
                            "singbox_{kind}_connections_total{{{kind}=\"{}\"}} {}",
                            label(name),
                            stats.total.load(Ordering::Relaxed)
                        )
                    })
                    .collect(),
            );
        }
        let mut delays: Vec<(String, u16)> = Vec::new();
        for members in self.manual_delays.lock().unwrap().values() {
            for (tag, delay) in members {
                delays.push((tag.clone(), *delay));
            }
        }
        delays.sort();
        delays.dedup();
        series(
            "Latest URL test delay for an outbound.",
            "singbox_outbound_urltest_delay_milliseconds",
            "gauge",
            delays
                .iter()
                .map(|(tag, delay)| {
                    format!(
                        "singbox_outbound_urltest_delay_milliseconds{{outbound=\"{}\"}} {delay}",
                        label(tag)
                    )
                })
                .collect(),
        );
        series(
            "Unix timestamp of the latest outbound URL test.",
            "singbox_outbound_urltest_timestamp_seconds",
            "gauge",
            Vec::new(),
        );
        let mut api_rows: Vec<_> = state
            .api_metrics
            .lock()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), *value))
            .collect();
        api_rows.sort();
        series(
            "Observability API requests grouped by endpoint and HTTP status.",
            "singbox_observability_http_requests_total",
            "counter",
            api_rows
                .iter()
                .map(|((endpoint, status), (count, _, _))| {
                    format!(
                        "singbox_observability_http_requests_total{{endpoint=\"{}\",status=\"{status}\"}} {count}",
                        label(endpoint)
                    )
                })
                .collect(),
        );
        series(
            "Observability API response bytes grouped by endpoint and HTTP status.",
            "singbox_observability_http_response_bytes_total",
            "counter",
            api_rows
                .iter()
                .map(|((endpoint, status), (_, bytes, _))| {
                    format!(
                        "singbox_observability_http_response_bytes_total{{endpoint=\"{}\",status=\"{status}\"}} {bytes}",
                        label(endpoint)
                    )
                })
                .collect(),
        );
        series(
            "Total observability API request duration grouped by endpoint and HTTP status.",
            "singbox_observability_http_request_duration_seconds_total",
            "counter",
            api_rows
                .iter()
                .map(|((endpoint, status), (_, _, duration))| {
                    format!(
                        "singbox_observability_http_request_duration_seconds_total{{endpoint=\"{}\",status=\"{status}\"}} {:.6}",
                        label(endpoint),
                        duration.as_secs_f64()
                    )
                })
                .collect(),
        );
        series(
            "Current observability event stream subscribers.",
            "singbox_observability_sse_subscribers",
            "gauge",
            vec![format!(
                "singbox_observability_sse_subscribers {}",
                state.sse_subscribers.load(Ordering::Relaxed)
            )],
        );
        series(
            "Connection events sent to observability event stream subscribers.",
            "singbox_observability_sse_events_total",
            "counter",
            vec![format!(
                "singbox_observability_sse_events_total {}",
                state.sse_events.load(Ordering::Relaxed)
            )],
        );
        out
    }

    fn rules_json(&self) -> Value {
        // experimental/clashapi/rules.go getRules: DNS rules
        // first, then route rules; type is the rule kind
        // (default/logical), payload the rule String, proxy
        // the action String. disabled/uuid are omitempty.
        let mut rules: Vec<Value> = Vec::new();
        for (index, rule) in self.options.dns.rules.iter().enumerate() {
            let mut entry = Map::new();
            entry.insert(
                "type".into(),
                json!(match rule {
                    option::DnsRule::Default { .. } => "default",
                    option::DnsRule::Logical { .. } => "logical",
                }),
            );
            entry.insert("payload".into(), json!(dns_rule_string(rule)));
            entry.insert("proxy".into(), json!(dns_action_string(rule.action())));
            if self.dns_rule_disabled(index) {
                entry.insert("disabled".into(), json!(true));
            }
            if let Some(uuid) = self.dns_rule_uuids.get(index).filter(|u| !u.is_empty()) {
                entry.insert("uuid".into(), json!(uuid));
            }
            rules.push(Value::Object(entry));
        }
        for (index, rule) in self.options.route.rules.iter().enumerate() {
            let mut entry = Map::new();
            entry.insert(
                "type".into(),
                json!(match rule {
                    option::Rule::Default { .. } => "default",
                    option::Rule::Logical { .. } => "logical",
                }),
            );
            entry.insert("payload".into(), json!(rule_string(rule)));
            entry.insert("proxy".into(), json!(route_action_string(rule.action())));
            if self.rule_disabled(index) {
                entry.insert("disabled".into(), json!(true));
            }
            if let Some(uuid) = self.rule_uuids.get(index).filter(|u| !u.is_empty()) {
                entry.insert("uuid".into(), json!(uuid));
            }
            rules.push(Value::Object(entry));
        }
        json!({ "rules": rules })
    }

    fn rule_providers_json(&self) -> Value {
        let mut providers = Map::new();
        for set in &self.options.route.rule_sets {
            let (vehicle, behavior, format) = match &set.kind {
                option::RuleSetKind::Remote { format, .. } => {
                    ("HTTP", "classical", format.as_str())
                }
                option::RuleSetKind::Local { format, .. } => ("File", "classical", format.as_str()),
                option::RuleSetKind::Inline { .. } => ("Compatible", "classical", "source"),
            };
            for tag in &set.tags {
                let updated = self
                    .rule_set_last_updated(tag)
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                providers.insert(
                    tag.clone(),
                    json!({
                        "name": tag,
                        "type": "Rule",
                        "vehicleType": vehicle,
                        "behavior": behavior,
                        "format": format,
                        "ruleCount": self.rule_set_rule_count(tag),
                        "updatedAt": jiff::Timestamp::from_second(updated)
                            .map(|t| t.to_string())
                            .unwrap_or_default(),
                    }),
                );
            }
        }
        json!({"providers": providers})
    }

    async fn handle_rule_provider(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        rest: &str,
    ) {
        let name = rest.split('/').next().unwrap_or_default();
        let exists = self
            .options
            .route
            .rule_sets
            .iter()
            .any(|s| s.tags.iter().any(|t| t == name));
        if !exists {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        match request.method.as_str() {
            "GET" => {
                let value = self
                    .rule_providers_json()
                    .get("providers")
                    .and_then(|p| p.get(name))
                    .cloned()
                    .unwrap_or(Value::Null);
                self.respond_json(stream, api, 200, value).await;
            }
            "PUT" => match self.refresh_rule_set(name).await {
                Ok(()) => self.respond(stream, api, 204, "text/plain", b"", "").await,
                Err(e) => self.respond_error(stream, api, 503, &e.to_string()).await,
            },
            _ => {
                self.respond(stream, api, 405, "text/plain", b"", "").await;
            }
        }
    }

    /// GET /dns/query?name=&type= (clash dns.go shape).
    async fn handle_dns_query(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) {
        let Some(name) = request.query.get("name").filter(|n| !n.is_empty()) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        let qtype = match request
            .query
            .get("type")
            .map(|t| t.to_ascii_uppercase())
            .as_deref()
        {
            Some("AAAA") => 28,
            Some("CNAME") => 5,
            Some("MX") => 15,
            Some("TXT") => 16,
            Some("NS") => 2,
            Some("SOA") => 6,
            Some("SRV") => 33,
            Some("HTTPS") => 65,
            Some(other) => other.parse().unwrap_or(1),
            None => 1,
        };
        let query = crate::dns::Message::query(0, name, qtype);
        match self.dns_exchange(&query, "").await {
            Ok(response) => {
                let answers: Vec<Value> = response
                    .answers
                    .iter()
                    .map(|record| {
                        let data = match record.ip() {
                            Some(ip) => ip.to_string(),
                            None => record
                                .rdata
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>(),
                        };
                        json!({
                            "name": record.name,
                            "type": record.rtype,
                            "TTL": record.ttl,
                            "data": data,
                        })
                    })
                    .collect();
                self.respond_json(
                    stream,
                    api,
                    200,
                    json!({
                        "Status": response.flags & 0x000f,
                        "TC": response.flags & 0x0200 != 0,
                        "RD": response.flags & 0x0100 != 0,
                        "RA": response.flags & 0x0080 != 0,
                        "AD": false,
                        "CD": false,
                        "Question": [{"Name": name, "type": qtype}],
                        "Answer": answers,
                    }),
                )
                .await;
            }
            Err(e) => {
                self.respond_error(stream, api, 503, &e.to_string()).await;
            }
        }
    }

    fn connections_json(&self) -> Value {
        // connections.go connectionsSnapshot: dns outbound
        // connections are filtered out.
        let (up, down) = self.traffic_totals();
        let connections: Vec<Value> = self
            .connections
            .lock()
            .unwrap()
            .values()
            .filter(|info| info.outbound_type != "dns")
            .map(|info| {
                let process_path = if !info.process_path.is_empty() {
                    info.process_path.clone()
                } else if !info.package_name.is_empty() {
                    info.package_name.clone()
                } else {
                    String::new()
                };
                let process_path = if !process_path.is_empty() {
                    if !info.user.is_empty() {
                        format!("{process_path} ({})", info.user)
                    } else if let Some(uid) = info.user_id.filter(|uid| *uid >= 0) {
                        format!("{process_path} ({uid})")
                    } else {
                        process_path
                    }
                } else if let Some(uid) = info.user_id.filter(|uid| *uid >= 0) {
                    uid.to_string()
                } else {
                    String::new()
                };
                json!({
                    "id": info.id,
                    "metadata": {
                        "network": info.network,
                        "type": inbound_name(info),
                        "sourceIP": info.source_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        "destinationIP": info.destination_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        "sourcePort": info.source_port.map(|port| port.to_string()).unwrap_or_default(),
                        "destinationPort": info.destination_port.to_string(),
                        "host": if !info.domain.is_empty() { info.domain.clone() } else { info.host.clone() },
                        "sniffHost": info.sniff_host,
                        "dnsMode": "normal",
                        "processPath": process_path,
                    },
                    "upload": info.upload.load(Ordering::Relaxed),
                    "download": info.download.load(Ordering::Relaxed),
                    "start": rfc3339_ms(info.start_unix_ms),
                    "chains": if info.chain.is_empty() { vec![info.outbound.clone()] } else { info.chain.clone() },
                    "rule": info.rule.clone().unwrap_or_else(|| "final".into()),
                    "rulePayload": "",
                })
            })
            .collect();
        json!({
            "downloadTotal": down,
            "uploadTotal": up,
            "connections": connections,
            "memory": process_memory_bytes(),
        })
    }

    fn providers_json(&self) -> Value {
        // providers.go getProviders shape (panel subset).
        let mut providers = Map::new();
        for provider in &self.options.providers {
            let (vehicle, updated_at) = match &provider.kind {
                option::ProviderKind::Remote { .. } => ("HTTP", 0u64),
                option::ProviderKind::Local { .. } => ("File", 0),
                option::ProviderKind::Inline { .. } => ("Compatible", 0),
            };
            let members = self.group_members(&provider.tag);
            let proxies: Vec<Value> = members
                .iter()
                .filter_map(|tag| self.proxy_info_json(tag))
                .collect();
            providers.insert(
                provider.tag.clone(),
                json!({
                    "name": provider.tag,
                    "type": "Proxy",
                    "vehicleType": vehicle,
                    "updatedAt": jiff::Timestamp::from_second(updated_at as i64).map(|t| t.to_string()).unwrap_or_default(),
                    "proxies": proxies,
                    "testUrl": "",
                    "expectedStatus": "",
                }),
            );
        }
        json!({"providers": providers})
    }

    async fn handle_provider(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        rest: &str,
    ) {
        let (name, sub) = match rest.split_once('/') {
            Some((name, sub)) => (name, Some(sub)),
            None => (rest, None),
        };
        let exists = self.options.providers.iter().any(|p| p.tag == name);
        if !exists {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        match (request.method.as_str(), sub) {
            ("GET", None) => {
                let value = self
                    .providers_json()
                    .get("providers")
                    .and_then(|p| p.get(name))
                    .cloned()
                    .unwrap_or(Value::Null);
                self.respond_json(stream, api, 200, value).await;
            }
            ("PUT", None) => match self.refresh_provider(name).await {
                Ok(()) => self.respond(stream, api, 204, "text/plain", b"", "").await,
                Err(e) => self.respond_error(stream, api, 503, &e.to_string()).await,
            },
            ("GET", Some("healthcheck")) => {
                self.respond(stream, api, 204, "text/plain", b"", "").await;
            }
            (_, None) | (_, Some("healthcheck")) => {
                self.respond(stream, api, 405, "text/plain", b"", "").await;
            }
            _ => {
                self.respond_error(stream, api, 404, "Resource not found")
                    .await;
            }
        }
    }

    async fn stream_traffic(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) {
        // server.go traffic(): one {"up":n,"down":n} per second
        // with per-second deltas, websocket when upgraded.
        let websocket = self.websocket_upgrade(stream, api, request).await;
        if !websocket {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n{}\r\n",
                self.cors_headers(api)
            );
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
        }
        let (mut last_up, mut last_down) = self.traffic_totals();
        loop {
            // server.go traffic(): first frame after one tick.
            tokio::time::sleep(Duration::from_secs(1)).await;
            let (up, down) = self.traffic_totals();
            let line = format!(
                "{{\"up\":{},\"down\":{}}}",
                up.saturating_sub(last_up),
                down.saturating_sub(last_down)
            );
            last_up = up;
            last_down = down;
            let payload = if websocket {
                websocket_frame(line.as_bytes())
            } else {
                format!("{line}\n").into_bytes()
            };
            if stream.write_all(&payload).await.is_err() || stream.flush().await.is_err() {
                return;
            }
        }
    }

    async fn stream_logs(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) {
        // server.go getLogs(): ?level= defaults to info, invalid
        // level is 400; lines are {"type":level,"payload":msg}.
        let level_text = request
            .query
            .get("level")
            .map(String::as_str)
            .unwrap_or("info");
        let Some(level) = LogLevel::parse(level_text) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        let websocket = self.websocket_upgrade(stream, api, request).await;
        if !websocket {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n{}\r\n",
                self.cors_headers(api)
            );
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
        }
        // Observable subscription is live-only upstream: entries
        // from before this subscription are not replayed. Push
        // channel (observable.go), capacity 128; lagging drops.
        let mut subscription = self.logger.subscribe();
        loop {
            match subscription.recv().await {
                Ok(entry) => {
                    if entry.level > level {
                        continue;
                    }
                    let line =
                        json!({"type": entry.level.name(), "payload": entry.payload()}).to_string();
                    let payload = if websocket {
                        websocket_frame(line.as_bytes())
                    } else {
                        format!("{line}\n").into_bytes()
                    };
                    if stream.write_all(&payload).await.is_err() {
                        return;
                    }
                    if stream.flush().await.is_err() {
                        return;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
    }

    async fn serve_external_ui(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        rest: &str,
    ) {
        let Some(dir) = &api.external_ui else {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        };
        let rel = if rest.is_empty() { "index.html" } else { rest };
        // Path traversal guard: reject parent segments, absolute
        // paths (Path::join would replace the UI root) and
        // backslashes; the canonical check below also stops
        // symlink escapes. The request path is already
        // percent-decoded, so %2e%2e lands here as "..".
        if rel.starts_with('/') || rel.contains('\\') || rel.split('/').any(|part| part == "..") {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        let root = std::path::Path::new(dir);
        let index = root.join("index.html");
        let path = root.join(rel);
        let path = if path.is_dir() {
            path.join("index.html")
        } else {
            path
        };
        let resolved = match (std::fs::canonicalize(root), std::fs::canonicalize(&path)) {
            (Ok(root_real), Ok(path_real)) if path_real.starts_with(&root_real) => Some(path_real),
            _ => None,
        };
        if let Some(path) = resolved {
            if let Ok(body) = std::fs::read(&path) {
                let content_type = match path.extension().and_then(|e| e.to_str()) {
                    Some("html") => "text/html; charset=utf-8",
                    Some("js") | Some("mjs") => "text/javascript",
                    Some("css") => "text/css",
                    Some("json") => "application/json",
                    Some("png") => "image/png",
                    Some("jpg") | Some("jpeg") => "image/jpeg",
                    Some("gif") => "image/gif",
                    Some("svg") => "image/svg+xml",
                    Some("ico") => "image/x-icon",
                    Some("webp") => "image/webp",
                    Some("woff") => "font/woff",
                    Some("woff2") => "font/woff2",
                    Some("ttf") => "font/ttf",
                    Some("map") => "application/json",
                    Some("txt") => "text/plain; charset=utf-8",
                    Some("wasm") => "application/wasm",
                    _ => "application/octet-stream",
                };
                // index.html must revalidate so a re-downloaded UI
                // is picked up; hashed assets may cache.
                let extra = if content_type.starts_with("text/html") {
                    "Cache-Control: no-cache\r\n"
                } else {
                    ""
                };
                self.respond(stream, api, 200, content_type, &body, extra)
                    .await;
                return;
            }
        }
        if !index.is_file() {
            // Not downloaded yet (or the download failed): the API
            // keeps serving and startup was never blocked; say so
            // explicitly instead of a bare 404.
            let body = b"<!doctype html><html><head><meta charset=\"utf-8\"><title>external UI</title></head><body><h1>External UI not ready</h1><p>The web UI is still downloading in the background, or its download failed. Check the core log, then reload this page.</p></body></html>";
            self.respond(
                stream,
                api,
                503,
                "text/html; charset=utf-8",
                body,
                "Cache-Control: no-store\r\nRetry-After: 5\r\n",
            )
            .await;
            return;
        }
        // SPA fallback: an extensionless route is a client-side
        // route, serve the app shell. Missing assets (with an
        // extension) stay a real 404.
        let last = rel.rsplit('/').next().unwrap_or(rel);
        if !last.contains('.') {
            if let Ok(body) = std::fs::read(&index) {
                self.respond(
                    stream,
                    api,
                    200,
                    "text/html; charset=utf-8",
                    &body,
                    "Cache-Control: no-cache\r\n",
                )
                .await;
                return;
            }
        }
        self.respond_error(stream, api, 404, "Resource not found")
            .await;
    }
}

/// option/experimental.go default external UI download URL.
const DEFAULT_EXTERNAL_UI_URL: &str = "https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip";

fn external_ui_has_content(dir: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut entries| {
        entries.any(|entry| {
            entry.is_ok_and(|entry| {
                !matches!(
                    entry.file_name().to_str(),
                    Some(".etag") | Some(".external-ui-url")
                )
            })
        })
    })
}

#[derive(Debug)]
struct ObsHttpError {
    status: u16,
    code: &'static str,
    message: String,
    parameter: Option<String>,
    maximum: Option<String>,
}

impl ObsHttpError {
    fn invalid(parameter: &str, message: String, maximum: Option<String>) -> ObsHttpError {
        ObsHttpError {
            status: 400,
            code: "invalid_query_parameter",
            message,
            parameter: Some(parameter.to_string()),
            maximum,
        }
    }
}

fn obs_error_body(
    code: &str,
    message: &str,
    parameter: Option<&str>,
    maximum: Option<&str>,
) -> Vec<u8> {
    let mut error = Map::new();
    error.insert("code".into(), json!(code));
    error.insert("message".into(), json!(message));
    if let Some(parameter) = parameter {
        error.insert("parameter".into(), json!(parameter));
    }
    if let Some(maximum) = maximum {
        error.insert("maximum".into(), json!(maximum));
    }
    serde_json::to_vec(&json!({ "error": error })).unwrap_or_default()
}

fn parse_obs_limit(
    request: &Request,
    default: usize,
    maximum: usize,
) -> Result<usize, ObsHttpError> {
    match request.query.get("limit") {
        None => Ok(default),
        Some(text) => match text.parse::<usize>() {
            Ok(limit) if limit >= 1 && limit <= maximum => Ok(limit),
            _ => Err(ObsHttpError::invalid(
                "limit",
                format!("limit must be between 1 and {maximum}"),
                Some(maximum.to_string()),
            )),
        },
    }
}

fn parse_obs_window(request: &Request, recent_ttl: Duration) -> Result<Duration, ObsHttpError> {
    match request.query.get("window") {
        None => Ok(recent_ttl),
        Some(text) => match option::parse_duration(text) {
            Some(window) if !window.is_zero() && window <= recent_ttl => Ok(window),
            _ => Err(ObsHttpError::invalid(
                "window",
                "window must be positive and no greater than recent_ttl".into(),
                Some(go_duration_string(recent_ttl)),
            )),
        },
    }
}

fn encode_obs_cursor(unix_ms: u64, id: &str) -> String {
    let payload = format!("{{\"t\":\"{}\",\"i\":\"{}\"}}", rfc3339_ms(unix_ms), id);
    base64_raw_url_encode(payload.as_bytes())
}

fn parse_obs_cursor(request: &Request) -> Result<Option<(u64, String)>, ObsHttpError> {
    let Some(text) = request.query.get("cursor") else {
        return Ok(None);
    };
    let invalid = || ObsHttpError::invalid("cursor", "invalid cursor".into(), None);
    let decoded = base64_raw_url_decode(text).ok_or_else(invalid)?;
    let value: Value = serde_json::from_slice(&decoded).map_err(|_| invalid())?;
    let time = value.get("t").and_then(Value::as_str).ok_or_else(invalid)?;
    let id = value.get("i").and_then(Value::as_str).ok_or_else(invalid)?;
    let timestamp: jiff::Timestamp = time.parse().map_err(|_| invalid())?;
    Ok(Some((timestamp.as_millisecond() as u64, id.to_string())))
}

fn prom_escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace(
            '\n', "\
",
        )
        .replace('"', "\\\"")
}

// ---- rule String() descriptions (route/rule) ----

/// rule_item_*.go Description: single value `name=value`,
/// multiple `name=[a b c]`, truncated past three.
fn item_description(name: &str, values: &[String]) -> Option<String> {
    match values.len() {
        0 => None,
        1 => Some(format!("{name}={}", values[0])),
        2..=3 => Some(format!("{name}=[{}]", values.join(" "))),
        _ => Some(format!("{name}=[{}...]", values[..3].join(" "))),
    }
}

fn numbers_description<T: std::fmt::Display>(name: &str, values: &[T]) -> Option<String> {
    let values: Vec<String> = values.iter().map(ToString::to_string).collect();
    item_description(name, &values)
}

/// rule_default.go allItems order.
fn conditions_description(c: &option::Conditions) -> String {
    let mut items: Vec<String> = Vec::new();
    let mut push = |item: Option<String>| {
        if let Some(item) = item {
            items.push(item);
        }
    };
    push(item_description("inbound", &c.inbound));
    if let Some(version) = c.ip_version {
        push(Some(format!("ip_version={version}")));
    }
    push(item_description("network", &c.network));
    push(item_description("auth_user", &c.auth_user));
    push(item_description("protocol", &c.protocol));
    push(item_description("client", &c.client));
    // DomainItem merges domain and domain_suffix descriptions.
    let domain = item_description("domain", &c.domain);
    let domain_suffix = item_description("domain_suffix", &c.domain_suffix);
    match (domain, domain_suffix) {
        (Some(domain), Some(suffix)) => push(Some(format!("{domain} {suffix}"))),
        (domain, suffix) => {
            push(domain);
            push(suffix);
        }
    }
    push(item_description("domain_keyword", &c.domain_keyword));
    push(item_description("domain_regex", &c.domain_regex));
    if c.domain_is_ech {
        push(Some("domain_is_ech=true".into()));
    }
    push(item_description("source_ip_cidr", &c.source_ip_cidr));
    if c.source_ip_is_private {
        push(Some("source_ip_is_private=true".into()));
    }
    push(item_description("ip_cidr", &c.ip_cidr));
    if c.ip_is_private {
        push(Some("ip_is_private=true".into()));
    }
    push(numbers_description("source_port", &c.source_port));
    push(item_description("source_port_range", &c.source_port_range));
    push(numbers_description("port", &c.port));
    push(item_description("port_range", &c.port_range));
    push(item_description("process_name", &c.process_name));
    push(item_description("process_path", &c.process_path));
    push(item_description(
        "process_path_regex",
        &c.process_path_regex,
    ));
    push(item_description("package_name", &c.package_name));
    push(item_description(
        "package_name_regex",
        &c.package_name_regex,
    ));
    push(item_description("user", &c.user));
    push(numbers_description("user_id", &c.user_id));
    push(item_description("clash_mode", &c.clash_mode));
    push(item_description("network_type", &c.network_type));
    if c.network_is_expensive {
        push(Some("network_is_expensive=true".into()));
    }
    if c.network_is_constrained {
        // Upstream description also reads "expensive"
        // (rule_item_network_constrained.go).
        push(Some("network_is_expensive=true".into()));
    }
    push(item_description("wifi_ssid", &c.wifi_ssid));
    push(item_description("wifi_bssid", &c.wifi_bssid));
    for (key, values) in &c.interface_address {
        push(item_description(
            &format!("interface_address[{key}]"),
            values,
        ));
    }
    for (key, values) in &c.network_interface_address {
        push(item_description(
            &format!("network_interface_address[{key}]"),
            values,
        ));
    }
    push(item_description(
        "default_interface_address",
        &c.default_interface_address,
    ));
    push(item_description(
        "source_mac_address",
        &c.source_mac_address,
    ));
    push(item_description("source_hostname", &c.source_hostname));
    push(item_description("preferred_by", &c.preferred_by));
    for (key, values) in &c.dns_server_address {
        push(item_description(
            &format!("dns_server_address[{key}]"),
            values,
        ));
    }
    for (key, values) in &c.dns_search_domain {
        push(item_description(
            &format!("dns_search_domain[{key}]"),
            values,
        ));
    }
    push(item_description("rule_set", &c.rule_set));
    if c.rule_set_ip_cidr_match_source {
        push(Some("rule_set_ip_cidr_match_source=true".into()));
    }
    push(numbers_description("query_type", &c.query_type));
    if !c.adguard_domain.is_empty() {
        push(Some("adguard_domain_rules".into()));
    }
    let joined = items.join(" ");
    if c.invert {
        format!("!({joined})")
    } else {
        joined
    }
}

fn rule_string(rule: &option::Rule) -> String {
    match rule {
        option::Rule::Default { conditions, .. } => conditions_description(conditions),
        option::Rule::Logical {
            mode,
            rules,
            invert,
            ..
        } => {
            let separator = if mode.eq_ignore_ascii_case("or") {
                " || "
            } else {
                " && "
            };
            let joined = rules
                .iter()
                .map(rule_string)
                .collect::<Vec<_>>()
                .join(separator);
            if *invert {
                format!("!({joined})")
            } else {
                joined
            }
        }
    }
}

fn dns_rule_string(rule: &option::DnsRule) -> String {
    match rule {
        option::DnsRule::Default {
            conditions,
            response,
            ..
        } => {
            let mut description = conditions_description(conditions);
            if response.is_enabled() {
                let tag = response.tag().unwrap_or_default();
                if !description.is_empty() {
                    description.push(' ');
                }
                description.push_str(&format!("match_response={tag}"));
            }
            description
        }
        option::DnsRule::Logical {
            mode,
            rules,
            invert,
            ..
        } => {
            let separator = if mode.eq_ignore_ascii_case("or") {
                " || "
            } else {
                " && "
            };
            let joined = rules
                .iter()
                .map(dns_rule_string)
                .collect::<Vec<_>>()
                .join(separator);
            if *invert {
                format!("!({joined})")
            } else {
                joined
            }
        }
    }
}

/// rule_action.go RuleActionRouteOptions.Descriptions.
fn route_options_descriptions(options: &option::RouteOptionsFields) -> Vec<String> {
    let mut descriptions = Vec::new();
    if let Some(address) = &options.override_address {
        descriptions.push(format!("override-address={address}"));
    }
    if options.override_port > 0 {
        descriptions.push(format!("override-port={}", options.override_port));
    }
    if let Some(strategy) = &options.network_strategy {
        descriptions.push(format!("network-strategy={strategy}"));
    }
    if let Some(delay) = options.fallback_delay.filter(|d| !d.is_zero()) {
        descriptions.push(format!("fallback-delay={}", go_duration_string(delay)));
    }
    if options.udp_disable_domain_unmapping {
        descriptions.push("udp-disable-domain-unmapping".into());
    }
    if options.udp_connect {
        descriptions.push("udp-connect".into());
    }
    if options.udp_timeout.is_some_and(|d| !d.is_zero()) {
        descriptions.push("udp-timeout".into());
    }
    if options.tls_fragment {
        descriptions.push("tls-fragment".into());
    }
    if let Some(delay) = options.tls_fragment_fallback_delay.filter(|d| !d.is_zero()) {
        descriptions.push(format!(
            "tls-fragment-fallback-delay={}",
            go_duration_string(delay)
        ));
    }
    if options.tls_record_fragment {
        descriptions.push("tls-record-fragment".into());
    }
    if let Some(spoof) = &options.tls_spoof {
        descriptions.push(format!("tls-spoof={spoof}"));
        descriptions.push(format!(
            "tls-spoof-method={}",
            options.tls_spoof_method.as_deref().unwrap_or_default()
        ));
    }
    descriptions
}

fn route_action_string(action: &option::RuleAction) -> String {
    match action {
        option::RuleAction::Route { outbound, options } => {
            let mut descriptions = vec![outbound.clone()];
            descriptions.extend(route_options_descriptions(options));
            format!("route({})", descriptions.join(","))
        }
        option::RuleAction::RouteOptions { options } => format!(
            "route-options({})",
            route_options_descriptions(options).join(",")
        ),
        option::RuleAction::Bypass { outbound, options } => match outbound {
            None => "bypass()".into(),
            Some(outbound) => {
                let mut descriptions = vec![outbound.clone()];
                descriptions.extend(route_options_descriptions(options));
                format!("bypass({})", descriptions.join(","))
            }
        },
        option::RuleAction::Sniff { sniffers, timeout } => {
            let timeout = timeout
                .as_deref()
                .and_then(option::parse_duration)
                .filter(|d| !d.is_zero());
            match (sniffers.is_empty(), timeout) {
                (true, None) => "sniff".into(),
                (false, None) => format!("sniff({})", sniffers.join(",")),
                (true, Some(timeout)) => format!("sniff({})", go_duration_string(timeout)),
                (false, Some(timeout)) => format!(
                    "sniff({},{})",
                    sniffers.join(","),
                    go_duration_string(timeout)
                ),
            }
        }
        option::RuleAction::SniffOverrideDestination => "sniff-override-destination".into(),
        option::RuleAction::Reject { method, .. } => match method {
            option::RejectMethod::Default => "reject".into(),
            method => format!("reject({})", method.as_str()),
        },
        option::RuleAction::HijackDns => "hijack-dns".into(),
        option::RuleAction::Resolve {
            server,
            timeout,
            strategy,
            disable_cache,
            disable_optimistic_cache,
            rewrite_ttl,
            client_subnet,
            match_only,
        } => {
            let mut options = Vec::new();
            if let Some(server) = server {
                options.push(server.clone());
            }
            if let Some(strategy) = strategy {
                options.push(strategy.clone());
            }
            if *disable_cache {
                options.push("disable_cache".into());
            }
            if *disable_optimistic_cache {
                options.push("disable_optimistic_cache".into());
            }
            if let Some(ttl) = rewrite_ttl {
                options.push(format!("rewrite_ttl={ttl}"));
            }
            if let Some(timeout) = timeout
                .as_deref()
                .and_then(option::parse_duration)
                .filter(|d| !d.is_zero())
            {
                options.push(format!("timeout={}", go_duration_string(timeout)));
            }
            if let Some(subnet) = client_subnet {
                options.push(format!("client_subnet={subnet}"));
            }
            if *match_only {
                options.push("match_only".into());
            }
            format!("resolve({})", options.join(","))
        }
    }
}

fn dns_options_descriptions(options: &option::DnsActionOptions) -> Vec<String> {
    let mut descriptions = Vec::new();
    if options.disable_cache {
        descriptions.push("disable-cache".into());
    }
    if options.disable_optimistic_cache {
        descriptions.push("disable-optimistic-cache".into());
    }
    if let Some(ttl) = options.rewrite_ttl {
        descriptions.push(format!("rewrite-ttl={ttl}"));
    }
    if let Some(timeout) = options
        .timeout
        .as_deref()
        .and_then(option::parse_duration)
        .filter(|d| !d.is_zero())
    {
        descriptions.push(format!("timeout={}", go_duration_string(timeout)));
    }
    if let Some(subnet) = &options.client_subnet {
        descriptions.push(format!("client-subnet={subnet}"));
    }
    if options.remove_client_subnet {
        descriptions.push("remove-client-subnet".into());
    }
    descriptions
}

fn dns_action_string(action: &option::DnsAction) -> String {
    match action {
        option::DnsAction::Route {
            server,
            speculative,
            options,
        } => {
            let mut descriptions = vec![server.clone().unwrap_or_default()];
            if *speculative {
                descriptions.push("speculative".into());
            }
            descriptions.extend(dns_options_descriptions(options));
            format!("route({})", descriptions.join(","))
        }
        option::DnsAction::Evaluate {
            server,
            speculative,
            options,
            ..
        } => {
            let mut descriptions = vec![server.clone().unwrap_or_default()];
            if *speculative {
                descriptions.push("speculative".into());
            }
            descriptions.extend(dns_options_descriptions(options));
            format!("evaluate({})", descriptions.join(","))
        }
        option::DnsAction::Respond => "respond".into(),
        option::DnsAction::RouteOptions { options } => format!(
            "route-options({})",
            dns_options_descriptions(options).join(",")
        ),
        option::DnsAction::Reject { method, .. } => match method {
            option::RejectMethod::Default => "reject".into(),
            method => format!("reject({})", method.as_str()),
        },
        option::DnsAction::Predefined {
            rcode,
            answer,
            ns,
            extra,
        } => {
            let mut options = vec![rcode.map(|c| c.to_string()).unwrap_or_default()];
            options.extend(answer.iter().cloned());
            options.extend(ns.iter().cloned());
            options.extend(extra.iter().cloned());
            format!("predefined({})", options.join(","))
        }
    }
}

/// api_meta.go restart: re-exec self with the same args/env
/// (Windows: spawn + exit).
fn restart_process() {
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe)
                .args(std::env::args_os().skip(1))
                .spawn();
        }
        std::process::exit(0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe)
                .args(std::env::args_os().skip(1))
                .exec();
        }
        std::process::exit(1);
    }
    #[cfg(not(any(unix, windows)))]
    std::process::exit(1);
}

// ---- experimental.v2ray_api StatsService (gRPC h2c) ----
//
// experimental/v2rayapi: v2ray.core.app.stats.command
// StatsService GetStats/QueryStats/GetSysStats. Counter names
// follow v2ray: inbound>>>tag>>>traffic>>>uplink|downlink,
// outbound>>>tag>>>traffic>>>..., user>>>name>>>traffic>>>...

fn proto_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn proto_string(out: &mut Vec<u8>, field: u64, value: &str) {
    proto_varint(out, (field << 3) | 2);
    proto_varint(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn proto_int64(out: &mut Vec<u8>, field: u64, value: i64) {
    proto_varint(out, field << 3);
    proto_varint(out, value as u64);
}

fn proto_message(out: &mut Vec<u8>, field: u64, body: &[u8]) {
    proto_varint(out, (field << 3) | 2);
    proto_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// Parse a protobuf message into (field, wire, value bytes /
/// varint) tuples; enough for the stats requests.
fn proto_fields(body: &[u8]) -> Vec<(u64, u64, Vec<u8>)> {
    fn read_varint(body: &[u8], pos: &mut usize) -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = *body.get(*pos)?;
            *pos += 1;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        let Some(tag) = read_varint(body, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        match tag & 7 {
            0 => {
                let Some(value) = read_varint(body, &mut pos) else {
                    break;
                };
                out.push((field, 0, value.to_be_bytes().to_vec()));
            }
            2 => {
                let Some(len) = read_varint(body, &mut pos) else {
                    break;
                };
                let len = len as usize;
                if pos + len > body.len() {
                    break;
                }
                out.push((field, 2, body[pos..pos + len].to_vec()));
                pos += len;
            }
            5 => {
                if pos + 4 > body.len() {
                    break;
                }
                out.push((field, 5, body[pos..pos + 4].to_vec()));
                pos += 4;
            }
            1 => {
                if pos + 8 > body.len() {
                    break;
                }
                out.push((field, 1, body[pos..pos + 8].to_vec()));
                pos += 8;
            }
            _ => break,
        }
    }
    out
}

/// gRPC grpc-message percent-encoding.
fn grpc_message_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn stat_message(name: &str, value: i64) -> Vec<u8> {
    let mut stat = Vec::new();
    proto_string(&mut stat, 1, name);
    proto_int64(&mut stat, 2, value);
    stat
}

impl Engine {
    pub(crate) fn stat_counter(&self, name: &str) -> Arc<AtomicU64> {
        self.stats_counters
            .lock()
            .unwrap()
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone()
    }

    async fn start_v2ray_api(self: &Arc<Self>) -> Result<(), CoreError> {
        let Some(api) = &self.options.experimental.v2ray_api else {
            return Ok(());
        };
        let Some(listen) = &api.listen else {
            return Ok(());
        };
        let listener = common::bind_tcp_listener_str(listen)
            .await
            .map_err(|e| msg(format!("v2ray_api listen {listen}: {e}")))?;
        self.service_addrs
            .lock()
            .unwrap()
            .insert("v2ray_api".to_string(), listener.local_addr().unwrap());
        let engine = self.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let engine = engine.clone();
                tokio::spawn(async move {
                    let _ = engine.serve_v2ray_api_conn(tcp).await;
                });
            }
        });
        Ok(())
    }

    async fn serve_v2ray_api_conn(self: &Arc<Self>, tcp: TcpStream) -> Result<(), CoreError> {
        let mut connection = h2::server::handshake(tcp)
            .await
            .map_err(|e| msg(format!("v2ray_api h2: {e}")))?;
        while let Some(request) = connection.accept().await {
            let (request, mut respond) =
                request.map_err(|e| msg(format!("v2ray_api accept: {e}")))?;
            let path = request.uri().path().to_string();
            let mut body = request.into_body();
            let mut raw = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(|e| msg(format!("v2ray_api body: {e}")))?;
                let _ = body.flow_control().release_capacity(chunk.len());
                raw.extend_from_slice(&chunk);
            }
            // gRPC frame: compressed flag + length + message.
            let message: &[u8] = if raw.len() >= 5 {
                let len = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
                &raw[5..(5 + len).min(raw.len())]
            } else {
                &[]
            };
            let (status, message_text, payload) = self.v2ray_api_dispatch(&path, message);
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut send = respond
                .send_response(response, false)
                .map_err(|e| msg(format!("v2ray_api respond: {e}")))?;
            if let Some(payload) = payload {
                let mut frame = vec![0u8];
                frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                frame.extend_from_slice(&payload);
                let _ = send.send_data(bytes::Bytes::from(frame), false);
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", status.to_string().parse().unwrap());
            if let Some(text) = message_text {
                if let Ok(value) = grpc_message_encode(&text).parse() {
                    trailers.insert("grpc-message", value);
                }
            }
            let _ = send.send_trailers(trailers);
        }
        Ok(())
    }

    /// experimental/v2rayapi/stats.go. Errors carry gRPC
    /// status Unknown (2) with the upstream message text.
    fn v2ray_api_dispatch(
        &self,
        path: &str,
        message: &[u8],
    ) -> (u32, Option<String>, Option<Vec<u8>>) {
        let fields = proto_fields(message);
        let get_string = |field: u64| {
            fields
                .iter()
                .find(|(f, w, _)| *f == field && *w == 2)
                .map(|(_, _, v)| String::from_utf8_lossy(v).into_owned())
                .unwrap_or_default()
        };
        let get_strings = |field: u64| {
            fields
                .iter()
                .filter(|(f, w, _)| *f == field && *w == 2)
                .map(|(_, _, v)| String::from_utf8_lossy(v).into_owned())
                .collect::<Vec<_>>()
        };
        let get_bool = |field: u64| {
            fields
                .iter()
                .find(|(f, w, _)| *f == field && *w == 0)
                .is_some_and(|(_, _, v)| v.iter().any(|b| *b != 0))
        };
        match path {
            "/v2ray.core.app.stats.command.StatsService/GetStats" => {
                let name = get_string(1);
                let reset = get_bool(2);
                let counter = self.stats_counters.lock().unwrap().get(&name).cloned();
                let Some(counter) = counter else {
                    return (2, Some(format!("{name} not found.")), None);
                };
                let value = if reset {
                    counter.swap(0, Ordering::Relaxed)
                } else {
                    counter.load(Ordering::Relaxed)
                };
                let mut out = Vec::new();
                proto_message(&mut out, 1, &stat_message(&name, value as i64));
                (0, None, Some(out))
            }
            "/v2ray.core.app.stats.command.StatsService/QueryStats" => {
                // pattern (1) is deprecated and ignored;
                // patterns (3) with regexp flag (4).
                let reset = get_bool(2);
                let patterns = get_strings(3);
                let use_regexp = get_bool(4);
                let mut matchers: Vec<Option<regex::Regex>> = Vec::new();
                if use_regexp {
                    for pattern in &patterns {
                        match regex::Regex::new(pattern) {
                            Ok(regex) => matchers.push(Some(regex)),
                            Err(error) => {
                                return (2, Some(error.to_string()), None);
                            }
                        }
                    }
                }
                let counters: Vec<(String, Arc<AtomicU64>)> = {
                    let counters = self.stats_counters.lock().unwrap();
                    let mut rows: Vec<_> = counters
                        .iter()
                        .map(|(name, counter)| (name.clone(), counter.clone()))
                        .collect();
                    rows.sort_by(|a, b| a.0.cmp(&b.0));
                    rows
                };
                let mut out = Vec::new();
                for (name, counter) in counters {
                    // A counter matched by several patterns is
                    // reported once per match; with reset each
                    // match swaps, so later matches read 0
                    // (stats.go QueryStats).
                    let hits = if patterns.is_empty() {
                        1
                    } else if use_regexp {
                        matchers
                            .iter()
                            .filter(|matcher| matcher.as_ref().is_some_and(|re| re.is_match(&name)))
                            .count()
                    } else {
                        patterns
                            .iter()
                            .filter(|pattern| name.contains(pattern.as_str()))
                            .count()
                    };
                    for _ in 0..hits {
                        let value = if reset {
                            counter.swap(0, Ordering::Relaxed)
                        } else {
                            counter.load(Ordering::Relaxed)
                        };
                        proto_message(&mut out, 1, &stat_message(&name, value as i64));
                    }
                }
                (0, None, Some(out))
            }
            "/v2ray.core.app.stats.command.StatsService/GetSysStats" => {
                // Go runtime figures mapped to process
                // equivalents: NumGoroutine=threads,
                // Alloc=RSS, Sys=virtual size, the rest 0.
                let mut out = Vec::new();
                proto_int64(&mut out, 1, process_thread_count() as i64);
                proto_int64(&mut out, 2, 0);
                proto_int64(&mut out, 3, process_memory_bytes() as i64);
                proto_int64(&mut out, 4, process_memory_bytes() as i64);
                proto_int64(&mut out, 5, process_virtual_bytes() as i64);
                proto_int64(&mut out, 6, 0);
                proto_int64(&mut out, 7, 0);
                proto_int64(&mut out, 8, 0);
                proto_int64(&mut out, 9, 0);
                proto_int64(
                    &mut out,
                    10,
                    unix_now().saturating_sub(self.started_at) as i64,
                );
                (0, None, Some(out))
            }
            _ => (12, None, None), // UNIMPLEMENTED
        }
    }
}

// ---- process figures (Go runtime equivalents) ----

/// In-use memory figure for clash_api /memory, observability
/// status/metrics and debug /debug/memory. Upstream reports
/// Go MemStats (StackInuse+HeapInuse+HeapIdle-HeapReleased);
/// this kernel reports resident set size instead (stated
/// deviation, same order of magnitude for panels).
pub(crate) fn process_memory_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Ok(kb) = rest.trim().trim_end_matches("kB").trim().parse::<u64>() {
                        return kb * 1024;
                    }
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Virtual memory size (v2ray GetSysStats Sys equivalent).
pub(crate) fn process_virtual_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmSize:") {
                    if let Ok(kb) = rest.trim().trim_end_matches("kB").trim().parse::<u64>() {
                        return kb * 1024;
                    }
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        process_memory_bytes()
    }
}

/// OS thread count (NumGoroutine equivalent).
pub(crate) fn process_thread_count() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Threads:") {
                    if let Ok(count) = rest.trim().parse::<u64>() {
                        return count;
                    }
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// debug.FreeOSMemory equivalent: return free heap pages to
/// the OS where the allocator supports it.
pub(crate) fn free_os_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Go time.Duration.String().
pub(crate) fn go_duration_string(duration: Duration) -> String {
    let nanos = duration.as_nanos();
    if nanos == 0 {
        return "0s".to_string();
    }
    if nanos < 1000 {
        return format!("{nanos}ns");
    }
    if nanos < 1_000_000 {
        return format!("{}µs", trim_fraction(nanos, 1000));
    }
    if nanos < 1_000_000_000 {
        return format!("{}ms", trim_fraction(nanos, 1_000_000));
    }
    let total_seconds = nanos / 1_000_000_000;
    let fraction = nanos % 1_000_000_000;
    let hours = total_seconds / 3600;
    let minutes = (total_seconds % 3600) / 60;
    let seconds = total_seconds % 60;
    let seconds_text = if fraction == 0 {
        format!("{seconds}s")
    } else {
        let mut frac = format!("{fraction:09}");
        while frac.ends_with('0') {
            frac.pop();
        }
        format!("{seconds}.{frac}s")
    };
    if hours > 0 {
        format!("{hours}h{minutes}m{seconds_text}")
    } else if minutes > 0 {
        format!("{minutes}m{seconds_text}")
    } else {
        seconds_text
    }
}

fn trim_fraction(nanos: u128, unit: u128) -> String {
    let whole = nanos / unit;
    let fraction = nanos % unit;
    if fraction == 0 {
        return whole.to_string();
    }
    let digits = unit.to_string().len() - 1;
    let mut frac = format!("{fraction:0digits$}");
    while frac.ends_with('0') {
        frac.pop();
    }
    format!("{whole}.{frac}")
}

/// Format unix milliseconds as RFC3339 (Go time.Time JSON).
pub(crate) fn rfc3339_ms(unix_ms: u64) -> String {
    jiff::Timestamp::from_millisecond(unix_ms as i64)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

fn base64_raw_url_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[n as usize & 63] as char);
        }
    }
    out
}

fn base64_raw_url_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, byte) in chunk.iter().enumerate() {
            n |= value(*byte)? << (18 - 6 * i);
        }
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

// ---- experimental.observability ----

type ApiMetricsMap = HashMap<(String, u16), (u64, u64, Duration)>;

pub struct ObservabilityState {
    pub recent_limit: usize,
    pub recent_ttl: Duration,
    top_k: usize,
    expose_sensitive: bool,
    started_at: Instant,
    connections_total: AtomicU64,
    outbound_stats: Mutex<HashMap<String, Arc<OutboundStats>>>,
    dimension_stats: Mutex<HashMap<(String, String), Arc<DimensionStats>>>,
    api_metrics: Mutex<ApiMetricsMap>,
    sse_subscribers: std::sync::atomic::AtomicI64,
    sse_events: AtomicU64,
    subscribers: Mutex<Vec<tokio::sync::mpsc::UnboundedSender<ObsEvent>>>,
}

struct OutboundStats {
    total: AtomicU64,
    active: std::sync::atomic::AtomicI64,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
}

#[derive(Default)]
struct DimensionStats {
    total: AtomicU64,
    active: std::sync::atomic::AtomicI64,
}

#[derive(Clone)]
struct ObsEvent {
    kind: &'static str,
    info: Arc<ConnectionInfo>,
}

fn outbound_chain_name(info: &ConnectionInfo) -> String {
    if !info.chain.is_empty() {
        info.chain.join(" > ")
    } else if !info.outbound.is_empty() {
        info.outbound.clone()
    } else {
        "unknown".to_string()
    }
}

fn inbound_name(info: &ConnectionInfo) -> String {
    if info.inbound.is_empty() {
        info.inbound_type.clone()
    } else if info.inbound_type.is_empty() {
        info.inbound.clone()
    } else {
        format!("{}/{}", info.inbound_type, info.inbound)
    }
}

impl ObservabilityState {
    fn new(options: &option::ObservabilityOptions) -> ObservabilityState {
        // observability.New defaults (validation of the
        // maxima happens in unimplemented_services).
        ObservabilityState {
            recent_limit: if options.recent_connections <= 0 {
                1000
            } else {
                options.recent_connections as usize
            },
            recent_ttl: options
                .recent_ttl
                .as_deref()
                .and_then(option::parse_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(30 * 60)),
            top_k: if options.top_k_size <= 0 {
                100
            } else {
                options.top_k_size as usize
            },
            expose_sensitive: options.expose_sensitive,
            started_at: Instant::now(),
            connections_total: AtomicU64::new(0),
            outbound_stats: Mutex::new(HashMap::new()),
            dimension_stats: Mutex::new(HashMap::new()),
            api_metrics: Mutex::new(HashMap::new()),
            sse_subscribers: std::sync::atomic::AtomicI64::new(0),
            sse_events: AtomicU64::new(0),
            subscribers: Mutex::new(Vec::new()),
        }
    }

    fn outbound_stats(&self, name: &str) -> Arc<OutboundStats> {
        self.outbound_stats
            .lock()
            .unwrap()
            .entry(name.to_string())
            .or_insert_with(|| {
                Arc::new(OutboundStats {
                    total: AtomicU64::new(0),
                    active: std::sync::atomic::AtomicI64::new(0),
                    upload: Arc::new(AtomicU64::new(0)),
                    download: Arc::new(AtomicU64::new(0)),
                })
            })
            .clone()
    }

    fn dimension_stats(&self, kind: &str, name: &str) -> Arc<DimensionStats> {
        self.dimension_stats
            .lock()
            .unwrap()
            .entry((kind.to_string(), name.to_string()))
            .or_insert_with(|| Arc::new(DimensionStats::default()))
            .clone()
    }

    fn connection_opened(&self, info: &Arc<ConnectionInfo>) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        self.connections_total.fetch_add(1, Ordering::Relaxed);
        let stats = self.outbound_stats(&outbound_chain_name(info));
        stats.total.fetch_add(1, Ordering::Relaxed);
        stats.active.fetch_add(1, Ordering::Relaxed);
        for (kind, name) in [
            ("network", info.network.clone()),
            ("inbound", inbound_name(info)),
        ] {
            let stats = self.dimension_stats(kind, &name);
            stats.total.fetch_add(1, Ordering::Relaxed);
            stats.active.fetch_add(1, Ordering::Relaxed);
        }
        self.publish(ObsEvent {
            kind: "open",
            info: info.clone(),
        });
        (stats.upload.clone(), stats.download.clone())
    }

    fn connection_closed(&self, info: &Arc<ConnectionInfo>) {
        self.outbound_stats(&outbound_chain_name(info))
            .active
            .fetch_sub(1, Ordering::Relaxed);
        for (kind, name) in [
            ("network", info.network.clone()),
            ("inbound", inbound_name(info)),
        ] {
            self.dimension_stats(kind, &name)
                .active
                .fetch_sub(1, Ordering::Relaxed);
        }
        self.publish(ObsEvent {
            kind: "close",
            info: info.clone(),
        });
    }

    fn publish(&self, event: ObsEvent) {
        let mut subscribers = self.subscribers.lock().unwrap();
        subscribers.retain(|sender| sender.send(event.clone()).is_ok());
    }

    fn observe_api(&self, endpoint: &str, status: u16, bytes: usize, duration: Duration) {
        let mut metrics = self.api_metrics.lock().unwrap();
        let entry = metrics
            .entry((endpoint.to_string(), status))
            .or_insert((0, 0, Duration::ZERO));
        entry.0 += 1;
        entry.1 += bytes as u64;
        entry.2 += duration;
    }

    /// observability/manager.go connectionFromMetadata.
    fn connection_json(&self, info: &ConnectionInfo) -> Value {
        let mut out = Map::new();
        out.insert("id".into(), json!(info.id));
        out.insert("network".into(), json!(info.network));
        let inbound = inbound_name(info);
        if !inbound.is_empty() {
            out.insert("inbound".into(), json!(inbound));
        }
        if self.expose_sensitive {
            if let Some(ip) = info.source_ip {
                out.insert("sourceIP".into(), json!(ip.to_string()));
            }
            if let Some(port) = info.source_port.filter(|port| *port != 0) {
                out.insert("sourcePort".into(), json!(port));
            }
            if !info.source_mac.is_empty() {
                out.insert("sourceMAC".into(), json!(info.source_mac));
            }
            if !info.source_hostname.is_empty() {
                out.insert("sourceHostname".into(), json!(info.source_hostname));
            }
            if let Some(ip) = info.destination_ip {
                out.insert("destinationIP".into(), json!(ip.to_string()));
            }
        }
        if info.destination_port != 0 {
            out.insert("destinationPort".into(), json!(info.destination_port));
        }
        if self.expose_sensitive {
            if !info.domain.is_empty() {
                out.insert("domain".into(), json!(info.domain));
            }
            let process = if !info.process_path.is_empty() {
                info.process_path.clone()
            } else {
                info.package_name.clone()
            };
            if !process.is_empty() {
                out.insert("process".into(), json!(process));
            }
            if !info.user.is_empty() {
                out.insert("user".into(), json!(info.user));
            }
        }
        if !info.outbound.is_empty() {
            out.insert("outbound".into(), json!(info.outbound));
        }
        if !info.outbound_type.is_empty() {
            out.insert("outboundType".into(), json!(info.outbound_type));
        }
        if !info.chain.is_empty() {
            out.insert("chain".into(), json!(info.chain));
        }
        if self.expose_sensitive {
            out.insert(
                "rule".into(),
                json!(info.rule.clone().unwrap_or_else(|| "final".into())),
            );
        }
        out.insert("startedAt".into(), json!(rfc3339_ms(info.start_unix_ms)));
        let closed = info.closed_unix_ms.load(Ordering::Relaxed);
        if closed != 0 {
            out.insert("closedAt".into(), json!(rfc3339_ms(closed)));
        }
        out.insert("upload".into(), json!(info.upload.load(Ordering::Relaxed)));
        out.insert(
            "download".into(),
            json!(info.download.load(Ordering::Relaxed)),
        );
        Value::Object(out)
    }
}

impl Engine {
    fn start_observability(&self) {
        let Some(options) = &self.options.experimental.observability else {
            return;
        };
        if !options.enabled {
            return;
        }
        let state = Arc::new(ObservabilityState::new(options));
        self.log(
            LogLevel::Info,
            format!(
                "observability started with {} recent connections in memory",
                state.recent_limit
            ),
        );
        *self.observability.lock().unwrap() = Some(state);
    }

    /// experimental.debug listen server (debug_http.go).
    async fn start_debug_http(self: &Arc<Self>) -> Result<(), CoreError> {
        let Some(debug) = &self.options.experimental.debug else {
            return Ok(());
        };
        // applyDebugOptions: Go runtime knobs have no Rust
        // equivalent; record them in the log instead of
        // pretending they took effect.
        let mut knobs = Vec::new();
        if let Some(value) = debug.gc_percent {
            knobs.push(format!("gc_percent={value}"));
        }
        if let Some(value) = debug.max_stack {
            knobs.push(format!("max_stack={value}"));
        }
        if let Some(value) = debug.max_threads {
            knobs.push(format!("max_threads={value}"));
        }
        if let Some(value) = debug.panic_on_fault {
            knobs.push(format!("panic_on_fault={value}"));
        }
        if let Some(value) = &debug.trace_back {
            knobs.push(format!("trace_back={value}"));
        }
        if let Some(value) = debug.memory_limit {
            knobs.push(format!("memory_limit={value}"));
        }
        if !knobs.is_empty() {
            self.log(
                LogLevel::Warn,
                format!(
                    "experimental.debug Go runtime options have no effect in this kernel: {}",
                    knobs.join(", ")
                ),
            );
        }
        let Some(listen) = &debug.listen else {
            return Ok(());
        };
        let listener = common::bind_tcp_listener_str(listen)
            .await
            .map_err(|e| msg(format!("listen debug HTTP server: {e}")))?;
        let addr = listener.local_addr()?;
        self.service_addrs
            .lock()
            .unwrap()
            .insert("debug".to_string(), addr);
        self.log(
            LogLevel::Info,
            format!("debug HTTP server listening at {addr}"),
        );
        let engine = self.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let engine = engine.clone();
                tokio::spawn(async move {
                    engine.handle_debug_http(stream).await;
                });
            }
        });
        Ok(())
    }

    async fn handle_debug_http(self: &Arc<Self>, mut stream: TcpStream) {
        let Some(request) = read_request(&mut stream).await else {
            return;
        };
        let respond = |status: u16, content_type: &'static str, body: Vec<u8>| {
            let head = format!(
                "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status_text(status),
                body.len()
            );
            (head, body)
        };
        let (head, body) = match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/debug/gc") => {
                tokio::task::spawn_blocking(free_os_memory);
                respond(204, "text/plain", Vec::new())
            }
            ("GET", "/debug/memory") => {
                // debug_http.go: heap/stack/idle formatted
                // memory strings, goroutines, rss. RSS is the
                // only real figure here; heap carries it.
                let rss = process_memory_bytes();
                let body = format!(
                    "{{\n  \"heap\": \"{}\",\n  \"stack\": \"{}\",\n  \"idle\": \"{}\",\n  \"goroutines\": {},\n  \"rss\": \"{}\"\n}}\n",
                    format_memory_bytes(rss),
                    format_memory_bytes(0),
                    format_memory_bytes(0),
                    process_thread_count(),
                    format_memory_bytes(rss),
                );
                respond(200, "application/json", body.into_bytes())
            }
            ("GET", "/debug/pprof") => {
                let head = "HTTP/1.1 301 Moved Permanently\r\nLocation: /debug/pprof/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string();
                (head, Vec::new())
            }
            ("GET", path) if path.starts_with("/debug/pprof/") => {
                let (status, content_type, body) =
                    pprof_response(path.trim_start_matches("/debug/pprof/"));
                respond(status, content_type, body)
            }
            _ => respond(
                404,
                "text/plain; charset=utf-8",
                b"404 page not found\n".to_vec(),
            ),
        };
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(&body).await;
        let _ = stream.flush().await;
    }
}

/// sing common/byteformats FormatMemoryBytes.
fn format_memory_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// net/http/pprof equivalents: index and cmdline are real;
/// Go profile formats (heap/goroutine/profile/trace/symbol)
/// have no Rust equivalent and answer 501 explicitly.
fn pprof_response(name: &str) -> (u16, &'static str, Vec<u8>) {
    match name {
        "" => (
            200,
            "text/html; charset=utf-8",
            b"<!DOCTYPE html>\n<html><head><title>/debug/pprof/</title></head><body>\n/debug/pprof/\n<br>\nTypes of profiles available:\n<table>\n<tr><td>cmdline</td></tr>\n</table>\n<p>Go pprof profile formats are not available in this Rust kernel; heap/goroutine/profile/trace/symbol return 501.</p>\n</body></html>\n".to_vec(),
        ),
        "cmdline" => {
            let args: Vec<String> = std::env::args().collect();
            (200, "text/plain; charset=utf-8", args.join("\x00").into_bytes())
        }
        "allocs" | "block" | "goroutine" | "heap" | "mutex" | "threadcreate" | "profile"
        | "symbol" | "trace" => (
            501,
            "text/plain; charset=utf-8",
            format!("pprof profile {name} is not available in this Rust kernel\n").into_bytes(),
        ),
        _ => (
            404,
            "text/plain; charset=utf-8",
            b"404 page not found\n".to_vec(),
        ),
    }
}

#[cfg(test)]
mod experimental_tests {
    use super::*;

    #[test]
    fn go_duration_formatting() {
        assert_eq!(go_duration_string(Duration::ZERO), "0s");
        assert_eq!(go_duration_string(Duration::from_secs(90)), "1m30s");
        assert_eq!(go_duration_string(Duration::from_secs(3600)), "1h0m0s");
        assert_eq!(go_duration_string(Duration::from_millis(1500)), "1.5s");
        assert_eq!(go_duration_string(Duration::from_secs(30 * 60)), "30m0s");
    }

    #[test]
    fn observability_cursor_roundtrip() {
        let cursor = encode_obs_cursor(1_700_000_000_123, "abc");
        let request = Request {
            method: "GET".into(),
            path: "/".into(),
            query: HashMap::from([("cursor".to_string(), cursor)]),
            headers: HashMap::new(),
            body: Vec::new(),
        };
        let (ms, id) = parse_obs_cursor(&request).unwrap().unwrap();
        assert_eq!(ms, 1_700_000_000_123);
        assert_eq!(id, "abc");
    }

    #[test]
    fn v2ray_stats_allowlist_and_query_semantics() {
        // stats.go: empty allow-lists count nothing.
        let options = option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                "experimental":{"v2ray_api":{"listen":"127.0.0.1:0",
                "stats":{"enabled":true,"outbounds":["direct"]}}}}"#,
        )
        .unwrap();
        let engine = Engine::new(options);
        let target = Target {
            host: "example.com".into(),
            port: 443,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        };
        let (up, _) = engine.stats_counters_for(&target, "direct");
        assert_eq!(up.len(), 1);
        let (up, _) = engine.stats_counters_for(&target, "block");
        assert!(up.is_empty());

        // GetStats unknown name errors like upstream.
        let mut message = Vec::new();
        proto_string(&mut message, 1, "outbound>>>nope>>>traffic>>>uplink");
        let (status, text, _) = engine.v2ray_api_dispatch(
            "/v2ray.core.app.stats.command.StatsService/GetStats",
            &message,
        );
        assert_eq!(status, 2);
        assert_eq!(
            text.as_deref(),
            Some("outbound>>>nope>>>traffic>>>uplink not found.")
        );

        // QueryStats: patterns field 3, duplicate pattern hits
        // duplicate the counter.
        engine
            .stat_counter("outbound>>>direct>>>traffic>>>uplink")
            .store(7, Ordering::Relaxed);
        let mut message = Vec::new();
        proto_string(&mut message, 3, "direct");
        proto_string(&mut message, 3, "uplink");
        let (status, _, payload) = engine.v2ray_api_dispatch(
            "/v2ray.core.app.stats.command.StatsService/QueryStats",
            &message,
        );
        assert_eq!(status, 0);
        let payload = payload.unwrap();
        let fields = proto_fields(&payload);
        // uplink counter matched twice, downlink once.
        assert_eq!(fields.len(), 3);
    }
}

#[cfg(test)]
mod ntp_tests {
    use super::*;

    fn response(rec_unix_secs: i64, xmt_unix_secs: i64) -> [u8; 48] {
        let mut packet = [0u8; 48];
        // Deliberately invalid per RFC 5905 (LI=3, mode=3,
        // stratum=0 kiss-of-death): upstream accepts it.
        packet[0] = 0b11_100_011;
        packet[1] = 0;
        for (at, secs) in [(32, rec_unix_secs), (40, xmt_unix_secs)] {
            let ntp_secs = (secs + 2_208_988_800) as u32;
            packet[at..at + 4].copy_from_slice(&ntp_secs.to_be_bytes());
        }
        packet
    }

    #[test]
    fn request_header_and_transmit() {
        let packet = ntp_request_with_transmit([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(packet[0], 0b11_100_011);
        assert_eq!(&packet[40..48], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(packet[1..40].iter().all(|b| *b == 0));
    }

    #[test]
    fn offset_formula_no_validation() {
        // Sent at unix 1000, received at 1002 (2s RTT); server
        // received at 1011 and transmitted at 1011 (server
        // clock 10s ahead, no server processing time):
        // offset = ((1011-1000) + (1011-1002)) / 2 = 10s.
        let sent = UNIX_EPOCH + Duration::from_secs(1000);
        let received = UNIX_EPOCH + Duration::from_secs(1002);
        let offset = ntp_clock_offset_nanos(&response(1011, 1011), sent, received).unwrap();
        assert_eq!(offset, 10_000_000_000);
        // Short packet is the only rejection.
        assert!(ntp_clock_offset_nanos(&[0u8; 47], sent, received).is_err());
    }

    #[test]
    fn detour_resolve_locally_rule() {
        assert!(ntp_detour_resolves_locally("time.apple.com", Some("local")));
        assert!(!ntp_detour_resolves_locally("time.apple.com", None));
        assert!(!ntp_detour_resolves_locally("time.apple.com", Some("")));
        assert!(!ntp_detour_resolves_locally("127.0.0.1", Some("local")));
    }

    #[test]
    fn ticker_grid_collapses_missed_ticks() {
        let interval = Duration::from_secs(10);
        // Sync for tick 1 finished at 15s: next is tick 2 (20s).
        assert_eq!(ntp_next_tick(1, Duration::from_secs(15), interval), 2);
        // Finished at 25s: tick 2 already due, fires now.
        assert_eq!(ntp_next_tick(1, Duration::from_secs(25), interval), 2);
        // Finished at 35s: ticks 2 and 3 missed, collapse to
        // one immediate sync (tick 3), then tick 4 at 40s.
        assert_eq!(ntp_next_tick(1, Duration::from_secs(35), interval), 3);
        assert_eq!(ntp_next_tick(3, Duration::from_secs(35), interval), 4);
    }
    #[test]
    fn cache_file_flock_is_exclusive() {
        // bbolt lifetime flock: a second open of the same
        // path blocks (here: short timeout via try_flock
        // directly) until the holder drops.
        let dir = std::env::temp_dir().join(format!("netlab-flock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");
        let first = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        assert!(super::try_flock(&first, Duration::from_millis(100)));
        let second = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        assert!(!super::try_flock(&second, Duration::from_millis(100)));
        drop(first);
        assert!(super::try_flock(&second, Duration::from_millis(100)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
