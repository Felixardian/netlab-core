// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) type DnsCacheKey3 = (String, String, u16);

/// In-process cache_file registry by absolute path. A
/// restart/reload in the same process (libbox
/// StartOrReloadService) can race the previous engine's
/// detached tasks still holding the CacheFile Arc — and
/// with it the lifetime flock — so the new open burned
/// the official 10x1s lock retries and failed startup
/// (services stage timeout) even though the holder was
/// this same process. Reusing the live instance is a
/// stated deviation from upstream (a second box in one
/// process shares the cache instead of failing); a lock
/// held by another process still fails after the retries.
pub(crate) fn cache_registry() -> &'static Mutex<HashMap<String, std::sync::Weak<CacheFile>>> {
    static REGISTRY: std::sync::OnceLock<Mutex<HashMap<String, std::sync::Weak<CacheFile>>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn cache_registry_key(path: &str) -> String {
    let path = std::path::Path::new(path);
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(path)
    };
    // Normalize `.`/`..` lexically so `cache.db`, `./cache.db`
    // and `sub/../cache.db` share one registry entry (and one
    // flock) instead of missing the reuse and burning the
    // 10x1s lock retries against this same process.
    let mut normalized = std::path::PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized.to_string_lossy().into_owned()
}

#[derive(Default, Clone)]
pub(crate) struct PendingWrites {
    /// Arc-shared with the bucket tree after flush
    /// (put_arc), so a queued entry is never copied into
    /// the tree. FakeIP allocations are NOT pending
    /// writes: they are durable leases acked before the
    /// DNS answer (cache_fakeip_lease).
    pub(crate) dns_cache: HashMap<DnsCacheKey3, std::sync::Arc<[u8]>>,
    pub(crate) rdrc: HashMap<DnsCacheKey3, u64>,
    pub(crate) count: usize,
    pub(crate) size: i64,
}

pub(crate) struct CacheState {
    /// Immutable committed snapshot (mmap / on-demand
    /// page reads, crate::bbolt_db). The bucket tree is
    /// never materialized in the heap; reads touch only
    /// the pages they need, write transactions load only
    /// their dirty paths.
    pub(crate) db: crate::bbolt_db::Db,
    /// Deep corruption found by a read (data page, not
    /// meta): the next write transaction resets the
    /// database before proceeding, like official
    /// resetDB on a failed batch.
    pub(crate) db_corrupt: Option<String>,
    pub(crate) pending: PendingWrites,
    pub(crate) writing: Option<PendingWrites>,
    /// FakeIP ranges from config (base, prefix, is_v6) for
    /// metadata; set once at start_cache_file.
    pub(crate) fakeip_range4: Option<(u128, u32)>,
    pub(crate) fakeip_range6: Option<(u128, u32)>,
    /// Last allocated offsets, mirroring dns FakeIpState
    /// counters so metadata current addresses stay truthful
    /// even when store_fakeip snapshots race.
    pub(crate) fakeip_next4: u32,
    pub(crate) fakeip_next6: u128,
    /// Cost of the most recent commit (pages loaded /
    /// written / freed): the incremental-commit evidence,
    /// asserted by tests.
    pub(crate) last_commit: Option<crate::bbolt_db::CommitStats>,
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
    pub(crate) path: String,
    pub(crate) cache_id: String,
    pub store_fakeip: bool,
    pub store_dns: bool,
    pub store_rdrc: bool,
    pub(crate) rdrc_timeout: Duration,
    pub(crate) buffer_size: i64,
    pub(crate) flush_interval: Duration,
    pub(crate) state: Mutex<CacheState>,
    /// Serializes flush() like official flushAccess.
    pub(crate) flush_lock: Mutex<()>,
    /// Serializes write transactions (build + apply +
    /// fsync). Lock order: flush -> commit -> state ->
    /// lock_file. A transaction is built against the
    /// current snapshot under commit+state, then the
    /// state lock drops for apply+fsync, so a query-path
    /// enqueue only ever waits on the brief state lock,
    /// never on fsync; readers keep using the previous
    /// snapshot until the committed one swaps in.
    pub(crate) commit_lock: Mutex<()>,
    /// Wakeup for the pending flush loop (buffer full or
    /// flush_interval timer armed by the first pending entry).
    pub(crate) flush_notify: Arc<tokio::sync::Notify>,
    /// Background loop generations + liveness. The flush
    /// and cleanup loops are spawned into one engine
    /// generation's scope and aborted by its stop; a reused
    /// in-process cache (restart/reload racing residual
    /// holders of the Arc) must respawn them into the new
    /// generation or pending writes only ever drop their
    /// flush signal. Each (re)spawn claims the next
    /// generation, superseding the previous loop, which
    /// exits at its next wake; the alive guard clears only
    /// for the current generation.
    pub(crate) flush_loop_gen: std::sync::atomic::AtomicU64,
    pub(crate) flush_loop_alive: std::sync::atomic::AtomicBool,
    pub(crate) cleanup_loop_gen: std::sync::atomic::AtomicU64,
    pub(crate) cleanup_loop_alive: std::sync::atomic::AtomicBool,
    /// Wakes a superseded cleanup loop out of its sleep.
    pub(crate) loop_wake: Arc<tokio::sync::Notify>,
    /// FakeIP durable-lease group-commit queue
    /// (cache_fakeip_lease): bounded, single-flight,
    /// acked only after commit+fsync.
    pub(crate) fakeip_lease: LeaseQueue,
    pub(crate) logger: Arc<Logger>,
    /// Lifetime flock on the cache file (bbolt Open holds
    /// LOCK_EX until Close; cache.go retries a 1s lock
    /// timeout up to 10 times). Rewrites go through this
    /// handle so the locked inode is never replaced.
    /// Windows uses LockFileEx; other non-unix platforms
    /// hold the handle without a lock.
    pub(crate) lock_file: Mutex<Option<std::fs::File>>,
}

impl Drop for CacheFile {
    /// experimental/cachefile Close: pending dns/rdrc
    /// writes flush before the lifetime flock is
    /// released, instead of waiting for the flush loop
    /// (which exits when the last Arc drops).
    fn drop(&mut self) {
        self.flush();
        // Wake the flush loop so it observes the dropped
        // weak reference and exits (detail batch 6; it no
        // longer polls on a 60s timer).
        self.flush_notify.notify_waiters();
    }
}

pub(crate) const BUCKET_SELECTED: &[u8] = b"selected";
pub(crate) const BUCKET_EXPAND: &[u8] = b"group_expand";
pub(crate) const BUCKET_MODE: &[u8] = b"clash_mode";
pub(crate) const BUCKET_RULE_SET: &[u8] = b"rule_set";
pub(crate) const BUCKET_EXTERNAL_UI: &[u8] = b"external_ui";
pub(crate) const BUCKET_BRANCH: &[u8] = b"ref1nd";
pub(crate) const BUCKET_OUTBOUND_PROVIDER: &[u8] = b"outbound_provider";
pub(crate) const BUCKET_RDRC: &[u8] = b"rdrc2";
pub(crate) const BUCKET_DNS_CACHE: &[u8] = b"dns_cache";
pub(crate) const BUCKET_FAKEIP: &[u8] = b"fakeip_address";
pub(crate) const BUCKET_FAKEIP_DOMAIN4: &[u8] = b"fakeip_domain4";
pub(crate) const BUCKET_FAKEIP_DOMAIN6: &[u8] = b"fakeip_domain6";
/// Durable-lease state: generation, fingerprint,
/// cursors, per-address lease records. Extra bucket
/// beyond the official three; the fakeip_ prefix keeps
/// it through unknown-bucket cleanup.
pub(crate) const BUCKET_FAKEIP_LEASE: &[u8] = b"fakeip_lease";
pub(crate) const KEY_FAKEIP_METADATA: &[u8] = b"fakeip_metadata";
pub(crate) const BUCKET_NAME_LIST: &[&[u8]] = &[
    BUCKET_SELECTED,
    BUCKET_EXPAND,
    BUCKET_MODE,
    BUCKET_RULE_SET,
    BUCKET_EXTERNAL_UI,
    BUCKET_BRANCH,
    BUCKET_RDRC,
    BUCKET_DNS_CACHE,
];

/// Sync the cache file's parent directory once at open
/// so a newly created file's directory entry survives
/// power loss before any commit ack relies on it.
/// Best-effort with a warning: some filesystems reject
/// directory sync, and failing startup over it would be
/// worse than the (logged) weaker guarantee. Windows
/// has no directory-fsync equivalent in this shape;
/// NTFS metadata journaling covers the entry there.
pub(crate) fn sync_parent_dir(path: &str, logger: &Arc<Logger>) {
    #[cfg(unix)]
    {
        let parent = std::path::Path::new(path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(|parent| parent.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let result = std::fs::File::open(&parent).and_then(|dir| dir.sync_all());
        if let Err(error) = result {
            logger.log_tagged(
                LogLevel::Warn,
                "cache-file",
                format!(
                    "parent directory sync failed for {path}: {error}; \
                     new-file durability is filesystem-dependent"
                ),
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, logger);
    }
}

/// bbolt lifetime lock with timeout: unix flock(2)
/// LOCK_EX|LOCK_NB, windows LockFileEx
/// LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY (what
/// bbolt's flock_windows.go uses), both polled until the
/// deadline and released by closing the handle. Other
/// platforms have no lock (stated deviation).
#[cfg(unix)]
pub(crate) fn try_flock(file: &std::fs::File, timeout: Duration) -> bool {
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

#[cfg(windows)]
pub(crate) fn try_flock(file: &std::fs::File, timeout: Duration) -> bool {
    use std::os::windows::io::AsRawHandle;
    // OVERLAPPED is 32 bytes on 64-bit windows (usize
    // fields + hEvent); zeroed is the documented init for
    // a synchronous LockFileEx call.
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: isize,
    }
    extern "system" {
        fn LockFileEx(
            handle: isize,
            flags: u32,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;
    let deadline = Instant::now() + timeout;
    loop {
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event: 0,
        };
        // SAFETY: handle is owned by `file` for the call;
        // overlapped outlives it (synchronous, no event).
        let locked = unsafe {
            LockFileEx(
                file.as_raw_handle() as isize,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        };
        if locked != 0 {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn try_flock(_file: &std::fs::File, _timeout: Duration) -> bool {
    true
}
