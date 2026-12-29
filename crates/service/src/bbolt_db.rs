//! mmap / on-demand bbolt engine for `cache_file`
//! (detail batch 2). The on-disk format is exactly the
//! official bbolt layout documented in `crate::bbolt`;
//! this module is the runtime engine on top of it:
//!
//! - [`Db`] is an immutable committed snapshot: on unix
//!   the file is `mmap`ed read-only (`MAP_SHARED`,
//!   `PROT_READ`) and pages are faulted in only when a
//!   lookup/iteration actually touches them; elsewhere
//!   (or if mmap fails) pages are read on demand with
//!   positioned reads. Opening a synced-freelist file
//!   reads only the two meta pages and the freelist run
//!   — the bucket tree is never materialized into the
//!   heap, however large the cache. A `NoFreelistSync`
//!   file (what the official kernel writes) has no
//!   synced freelist, so open reconstructs it by a
//!   header-only page walk, exactly like bbolt; the
//!   first commit here writes a synced freelist, so
//!   later opens are O(freelist).
//! - [`WriteTx`] is one copy-on-write write transaction
//!   against a snapshot, bbolt-shaped: nodes are loaded
//!   only along the paths the transaction touches,
//!   untouched subtrees keep their page ids, dirty
//!   nodes are split with balanced fill and written to
//!   pages the previous transaction freed (or by
//!   extending the file), the new freelist names every
//!   page the new tree no longer references, and the
//!   alternate meta page flips last. Commit cost and
//!   write volume are proportional to the dirty paths,
//!   not to the database size; there is no whole-tree
//!   walk, hash, or fingerprint on the commit path.
//!   Dropping a `WriteTx` without planning a commit is
//!   a rollback (nothing was written yet).
//!
//! This is also the incremental-transaction interface
//! the future FakeIP durable-lease work builds on: a
//! lease allocation can check the address/domain
//! buckets, write both directions plus the metadata
//! counter, and commit (or roll back by dropping) as
//! one atomic transaction through
//! `CacheFile::transact`, instead of the current
//! pending-queue batch. A transaction closure runs
//! under the cache commit+state locks, so it must be
//! short, must not await, and must not re-enter
//! `CacheFile` methods that take those locks.
//!
//! Deviations from bbolt, stated: the freelist is
//! always synced (official cache.go sets
//! `NoFreelistSync`; a synced freelist is readable by
//! the official kernel either way); fresh files use a
//! 4096 page size while an existing file keeps its own
//! page size (e.g. 16KiB from a device whose OS page is
//! 16KiB — no migration rewrite); there are no
//! concurrent read transactions with page-retention
//! (readers use the current snapshot under the cache
//! state lock; a commit writes only pages the old
//! snapshot does not reference, so in-flight snapshot
//! reads stay consistent); node rebalancing on delete
//! is limited to dropping empty nodes and collapsing
//! single-child branches (sparse leaves are rewritten
//! balanced when next touched, not merged eagerly).
//! External truncation of the file under a live mmap
//! can fault, the same exposure official bbolt has;
//! the lifetime flock is what normally prevents it.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub const PAGE_SIZE: usize = 4096;
const MAGIC: u32 = 0xED0C_DAED;
const VERSION: u32 = 2;
const BRANCH_FLAG: u16 = 0x01;
const LEAF_FLAG: u16 = 0x02;
const META_FLAG: u16 = 0x04;
const FREELIST_FLAG: u16 = 0x10;
const BUCKET_LEAF_FLAG: u32 = 0x01;
const HEADER: usize = 16;
const ELEM: usize = 16;
/// pgidNoFreelist in bbolt: meta.freelist value when
/// `NoFreelistSync` is set.
const NO_FREELIST: u64 = u64::MAX;
const MAX_DEPTH: usize = 64;

/// Streaming bucket-entry callback: (key, is_bucket,
/// value) borrowed from the touched page; false stops.
type EntryFn<'a> = dyn FnMut(&[u8], bool, &[u8]) -> bool + 'a;
/// Serialized leaf items: (key, flags, value).
type LeafItem = (Arc<[u8]>, u32, Arc<[u8]>);
type LeafItems = Vec<LeafItem>;
/// Spilled page list: (first key, pgid).
type PageList = Vec<(Arc<[u8]>, u64)>;
/// Leaf-entry visitor for node descent: returns the
/// value plus whether the entry became dirty.
type EntryFnMut<'a, T> =
    dyn FnMut(&mut TxCtx<'_>, &mut LeafValue) -> Result<(T, bool), String> + 'a;

fn fnv64a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// Positioned read that works on a shared `&File`.
fn read_at(file: &std::fs::File, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
    }
    #[cfg(not(any(unix, windows)))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut clone = file.try_clone()?;
        clone.seek(SeekFrom::Start(offset))?;
        clone.read(buf)
    }
}

fn read_exact_at(file: &std::fs::File, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        match read_at(file, offset + filled as u64, &mut buf[filled..]) {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(buf)
}

/// Read-only file mapping (unix). The mapping is never
/// written through; commits go through the locked file
/// handle and a fresh snapshot is mapped afterwards.
#[cfg(unix)]
struct Mmap {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: the mapping is read-only and outlives every
// slice borrowed from it (slices are tied to &Db).
#[cfg(unix)]
unsafe impl Send for Mmap {}
#[cfg(unix)]
unsafe impl Sync for Mmap {}

#[cfg(unix)]
impl Mmap {
    fn map(file: &std::fs::File, len: usize) -> Option<Mmap> {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn mmap(
                addr: *mut u8,
                len: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut u8;
        }
        const PROT_READ: i32 = 1;
        const MAP_SHARED: i32 = 1;
        if len == 0 {
            return None;
        }
        // SAFETY: fd is owned by `file`, which the caller
        // keeps alive for the snapshot's lifetime through
        // the cache lock handle; len is the file length.
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr.is_null() || ptr as isize == -1 {
            return None;
        }
        Some(Mmap { ptr, len })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: ptr/len describe the live mapping.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

#[cfg(unix)]
impl Drop for Mmap {
    fn drop(&mut self) {
        extern "C" {
            fn munmap(addr: *mut u8, len: usize) -> i32;
        }
        // SAFETY: ptr/len are the mapping from Mmap::map.
        unsafe {
            munmap(self.ptr, self.len);
        }
    }
}

#[derive(Clone)]
enum Source {
    #[cfg(unix)]
    Mmap(Arc<Mmap>),
    /// Positioned-read fallback (non-unix, mmap failure,
    /// or a snapshot adopted from an in-memory image in
    /// tests). Holds its own handle so page reads never
    /// disturb the locked handle's cursor.
    File(Arc<std::fs::File>),
    Bytes(Arc<[u8]>),
}

impl Source {
    fn slice(&self, offset: usize, len: usize) -> Result<Cow<'_, [u8]>, String> {
        match self {
            #[cfg(unix)]
            Source::Mmap(mmap) => mmap
                .as_slice()
                .get(offset..offset + len)
                .map(Cow::Borrowed)
                .ok_or_else(|| "page out of bounds".to_string()),
            Source::Bytes(bytes) => bytes
                .get(offset..offset + len)
                .map(Cow::Borrowed)
                .ok_or_else(|| "page out of bounds".to_string()),
            Source::File(file) => read_exact_at(file, offset as u64, len)
                .map(Cow::Owned)
                .map_err(|e| e.to_string()),
        }
    }

    fn len(&self) -> usize {
        match self {
            #[cfg(unix)]
            Source::Mmap(mmap) => mmap.len,
            Source::Bytes(bytes) => bytes.len(),
            Source::File(file) => file.metadata().map(|m| m.len() as usize).unwrap_or(0),
        }
    }
}

/// Meta-page identity of a committed snapshot, for the
/// O(1) runtime damage check (no whole-file fingerprint).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaInfo {
    pub page_size: usize,
    pub txid: u64,
    pub root: u64,
    pub root_sequence: u64,
    pub freelist: u64,
    pub high_water: u64,
}

fn parse_meta_bytes(header_and_meta: &[u8], page_id: u64) -> Option<MetaInfo> {
    if u64_at(header_and_meta, 0)? != page_id {
        return None;
    }
    if u16_at(header_and_meta, 8)? != META_FLAG {
        return None;
    }
    let meta = &header_and_meta[HEADER..];
    if u32_at(meta, 0)? != MAGIC || u32_at(meta, 4)? != VERSION {
        return None;
    }
    let page_size = u32_at(meta, 8)? as usize;
    if page_size < 1024 || !page_size.is_power_of_two() || u64_at(meta, 48)? % 2 != page_id {
        return None;
    }
    if fnv64a(meta.get(..56)?) != u64_at(meta, 56)? {
        return None;
    }
    Some(MetaInfo {
        page_size,
        txid: u64_at(meta, 48)?,
        root: u64_at(meta, 16)?,
        root_sequence: u64_at(meta, 24)?,
        freelist: u64_at(meta, 32)?,
        high_water: u64_at(meta, 40)?,
    })
}

fn validate_meta(meta: &MetaInfo, len: u64) -> Result<(), String> {
    // A meta is usable when every page it references is
    // fully present. Trailing bytes past high-water (a
    // torn newest transaction's partial page) do not
    // invalidate an older meta whose pages are intact.
    if meta.high_water < 4
        || meta
            .high_water
            .checked_mul(meta.page_size as u64)
            .is_none_or(|end| end > len)
    {
        return Err("invalid database: high-water out of bounds".into());
    }
    if meta.root < 2 || meta.root >= meta.high_water {
        return Err("invalid database: root out of bounds".into());
    }
    if meta.freelist != NO_FREELIST && (meta.freelist < 2 || meta.freelist >= meta.high_water) {
        return Err("invalid database: freelist out of bounds".into());
    }
    Ok(())
}

/// Probe both slots the same way for files and test images. Never
/// trust a torn slot's page size or txid, even for diagnostics.
fn meta_candidates<E>(
    len: u64,
    mut read: impl FnMut(u64) -> Result<Vec<u8>, E>,
) -> Result<Vec<MetaInfo>, E> {
    if len < 4 * 1024 {
        return Ok(Vec::new());
    }
    let mut metas = Vec::with_capacity(2);
    if let Some(first) = parse_meta_bytes(&read(0)?, 0) {
        metas.push(first);
    }
    // bbolt probes powers of two when slot zero cannot locate slot one.
    // Check the physical offset against slot one's own page size.
    let known = metas.first().map(|m| m.page_size as u64);
    let mut offset = known.unwrap_or(1024);
    while offset <= len / 4 {
        if let Some(second) = parse_meta_bytes(&read(offset)?, 1) {
            if second.page_size as u64 == offset {
                metas.push(second);
                break;
            }
        }
        if known.is_some() || offset >= 1 << 31 {
            break;
        }
        offset *= 2;
    }
    metas.sort_by_key(|meta| std::cmp::Reverse(meta.txid));
    Ok(metas)
}

/// A valid checksum only protects the meta itself. At open, try the
/// previous transaction when the newest root or freelist was torn as
/// well. The pre-write identity probe deliberately stays O(1).
fn select_meta<T>(
    metas: &[MetaInfo],
    len: u64,
    mut open: impl FnMut(MetaInfo) -> Result<T, String>,
) -> Result<(T, Option<String>), String> {
    let mut rejected = None;
    for &meta in metas {
        match validate_meta(&meta, len).and_then(|()| open(meta)) {
            Ok(value) => {
                let note = match rejected {
                    Some(reason) => Some(format!(
                        "newest meta txid {} invalid ({reason}): fell back to txid {}",
                        metas[0].txid, meta.txid
                    )),
                    None if metas.len() == 1 => Some(format!(
                        "meta slot {} invalid or missing: only txid {} is usable",
                        1 - meta.txid % 2,
                        meta.txid
                    )),
                    None => None,
                };
                return Ok((value, note));
            }
            Err(error) => {
                rejected.get_or_insert(error);
            }
        }
    }
    Err(rejected.unwrap_or_else(|| "invalid database: no valid meta".into()))
}

pub fn probe_meta(file: &std::fs::File) -> Result<MetaInfo, String> {
    Ok(probe_meta_report(file)?.0)
}

pub fn probe_meta_report(file: &std::fs::File) -> Result<(MetaInfo, Option<String>), String> {
    let (metas, len) = file_metas(file).map_err(|e| e.to_string())?;
    select_meta(&metas, len, Ok)
}

fn file_metas(file: &std::fs::File) -> std::io::Result<(Vec<MetaInfo>, u64)> {
    let len = file.metadata()?.len();
    let metas = meta_candidates(len, |offset| read_exact_at(file, offset, HEADER + 64))?;
    Ok((metas, len))
}

/// A failed read is not evidence of corruption. Propagate I/O errors
/// without taking a destructive migration/reset path.
pub(crate) fn checked_meta(file: &std::fs::File) -> std::io::Result<Result<MetaInfo, String>> {
    let (metas, len) = file_metas(file)?;
    Ok(select_meta(&metas, len, Ok).map(|(meta, _)| meta))
}

struct DbInner {
    source: Source,
    meta: MetaInfo,
    /// Set when open fell back to an older meta because
    /// the newest was torn; the caller logs it once.
    meta_fallback: Option<String>,
    file_len: u64,
    /// Pages named by the synced freelist (allocatable
    /// by the next write transaction), sorted.
    free: Vec<u64>,
    freelist_run: u64,
    /// Page runs actually read through this snapshot
    /// (open + lookups + iterations). The on-demand
    /// evidence counter: opening/reading a large cache
    /// touches O(depth + freelist) pages, not O(tree).
    pages_touched: AtomicU64,
}

/// Immutable committed snapshot of a bbolt file. Cheap
/// to clone (Arc); reads fault in / fetch only the
/// pages they touch.
#[derive(Clone)]
pub struct Db {
    inner: Arc<DbInner>,
}

/// One bucket reference inside a snapshot: page-backed
/// or inline in its parent leaf.
#[derive(Clone)]
enum BucketRef {
    Page { root: u64, sequence: u64 },
    Inline { leaf: Arc<[u8]>, sequence: u64 },
}

impl Db {
    /// Empty placeholder (no file): used while a reset
    /// truncates/recreates the real file so the old
    /// mapping is dropped first.
    pub fn empty() -> Db {
        Db {
            inner: Arc::new(DbInner {
                source: Source::Bytes(Arc::from(&[][..])),
                meta: MetaInfo {
                    page_size: PAGE_SIZE,
                    txid: 0,
                    root: 3,
                    root_sequence: 0,
                    freelist: 2,
                    high_water: 4,
                },
                meta_fallback: None,
                file_len: 0,
                free: Vec::new(),
                freelist_run: 1,
                pages_touched: AtomicU64::new(0),
            }),
        }
    }

    /// Snapshot an existing bbolt file: meta + freelist
    /// only (plus the header walk a NoFreelistSync file
    /// forces, like bbolt). The tree stays on disk.
    pub fn open(file: &std::fs::File) -> Result<Db, String> {
        Self::open_checked(file).map_err(|e| e.to_string())?
    }

    pub(crate) fn open_checked(file: &std::fs::File) -> std::io::Result<Result<Db, String>> {
        let file_len = file.metadata()?.len();
        let len = usize::try_from(file_len)
            .map_err(|_| std::io::Error::other("cache file exceeds address space"))?;
        #[cfg(unix)]
        let source = match Mmap::map(file, len) {
            Some(mmap) => Source::Mmap(Arc::new(mmap)),
            None => Source::File(Arc::new(file.try_clone()?)),
        };
        #[cfg(not(unix))]
        let source = Source::File(Arc::new(file.try_clone()?));
        Ok(Self::open_source(source, len as u64))
    }

    /// Snapshot an in-memory image (tests, migration
    /// verification). Same lazy reads as a mapped file.
    pub fn from_bytes(bytes: Arc<[u8]>) -> Result<Db, String> {
        let file_len = bytes.len() as u64;
        Self::open_source(Source::Bytes(bytes), file_len)
    }

    fn open_source(source: Source, file_len: u64) -> Result<Db, String> {
        let metas = meta_candidates(file_len, |offset| {
            source
                .slice(offset as usize, HEADER + 64)
                .map(Cow::into_owned)
        })?;
        let (mut db, note) = select_meta(&metas, file_len, |meta| {
            Self::from_source(source.clone(), meta, file_len)
        })?;
        Arc::get_mut(&mut db.inner)
            .expect("fresh snapshot")
            .meta_fallback = note;
        Ok(db)
    }

    fn from_source(source: Source, meta: MetaInfo, file_len: u64) -> Result<Db, String> {
        let mut db = Db {
            inner: Arc::new(DbInner {
                source,
                meta,
                meta_fallback: None,
                file_len,
                free: Vec::new(),
                freelist_run: 0,
                pages_touched: AtomicU64::new(0),
            }),
        };
        // Validate the root page header (one page touch)
        // so a meta pointing at garbage fails at open,
        // not on first lookup.
        let root_page = db.page_run(meta.root)?;
        let flags = u16_at(&root_page, 8).unwrap_or(0);
        if flags != LEAF_FLAG && flags != BRANCH_FLAG {
            return Err(format!("invalid database: root page flags {flags:#x}"));
        }
        let root_run = meta.root..meta.root + (root_page.len() / meta.page_size) as u64;
        let count = u16_at(&root_page, 10).unwrap_or(0) as usize;
        if flags == BRANCH_FLAG && count == 0 {
            return Err("invalid database: empty root branch".into());
        }
        // Validate just the root page we already fetched. A damaged
        // element table must not turn an entire cache into a reset.
        for i in 0..count {
            if flags == BRANCH_FLAG {
                let (key, child) = branch_element(&root_page, i)?;
                if key.is_empty()
                    || child < 2
                    || child >= meta.high_water
                    || root_run.contains(&child)
                {
                    return Err("invalid database: root branch child".into());
                }
            } else {
                leaf_element(&root_page, i)?;
            }
        }
        let (free, freelist_run) = if meta.freelist == NO_FREELIST {
            // Official NoFreelistSync shape: reconstruct
            // by complement of the used set (header walk,
            // no key/value copies), like bbolt's
            // freelist.read under NoFreelistSync.
            let mut used = BTreeSet::from([0, 1]);
            db.collect_used(meta.root, 0, &mut used)?;
            let free = (2..meta.high_water)
                .filter(|id| !used.contains(id))
                .collect();
            (free, 0)
        } else {
            let page = db.page_run(meta.freelist)?;
            if u16_at(&page, 8) != Some(FREELIST_FLAG) {
                return Err("invalid database: freelist page flags".into());
            }
            let run = (page.len() / meta.page_size) as u64;
            let count = u16_at(&page, 10).unwrap_or(0) as usize;
            let (count, first) = if count == 0xFFFF {
                (
                    usize::try_from(u64_at(&page, HEADER).ok_or("freelist count truncated")?)
                        .map_err(|_| "freelist count overflow")?,
                    1,
                )
            } else {
                (count, 0)
            };
            let list_run = meta.freelist..meta.freelist + run;
            if (list_run.start < root_run.end && root_run.start < list_run.end)
                || count > (page.len() - HEADER) / 8 - first
            {
                return Err("invalid database: freelist bounds".into());
            }
            let mut free = Vec::with_capacity(count.min(1 << 20));
            for i in 0..count {
                let id = u64_at(&page, HEADER + (first + i) * 8)
                    .ok_or("invalid database: freelist truncated")?;
                if id < 2
                    || id >= meta.high_water
                    || root_run.contains(&id)
                    || list_run.contains(&id)
                {
                    return Err("invalid database: freelist references reserved page".into());
                }
                free.push(id);
            }
            free.sort_unstable();
            if free.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err("invalid database: duplicate free page".into());
            }
            (free, run)
        };
        let inner = Arc::get_mut(&mut db.inner).expect("fresh snapshot");
        inner.free = free;
        inner.freelist_run = freelist_run;
        Ok(db)
    }

    pub fn meta(&self) -> MetaInfo {
        self.inner.meta
    }

    /// Note recorded at open when the newest meta was
    /// torn and this snapshot serves the previous
    /// transaction instead; the caller logs it once.
    pub fn meta_fallback(&self) -> Option<&str> {
        self.inner.meta_fallback.as_deref()
    }

    pub fn file_len(&self) -> u64 {
        self.inner.file_len
    }

    pub fn pages_touched(&self) -> u64 {
        self.inner.pages_touched.load(Ordering::Relaxed)
    }

    pub fn reset_pages_touched(&self) {
        self.inner.pages_touched.store(0, Ordering::Relaxed);
    }

    pub fn free_page_count(&self) -> usize {
        self.inner.free.len()
    }

    /// Whole committed image, streamed from the mapping
    /// in chunks (deleted/replaced-file recovery rewrites
    /// it into the recreated file; heap stays bounded).
    pub fn write_image_to(&self, out: &mut std::fs::File) -> std::io::Result<()> {
        use std::io::Write;
        let len = self.inner.source.len();
        let mut offset = 0usize;
        while offset < len {
            let chunk = (len - offset).min(256 * 1024);
            let bytes = self
                .inner
                .source
                .slice(offset, chunk)
                .map_err(std::io::Error::other)?;
            out.write_all(&bytes)?;
            offset += chunk;
        }
        Ok(())
    }

    /// One page run (header + overflow) with the page-id
    /// check. Counts as one touched page run.
    fn page_run(&self, id: u64) -> Result<Cow<'_, [u8]>, String> {
        let page_size = self.inner.meta.page_size;
        if id >= self.inner.meta.high_water {
            return Err("page out of bounds".into());
        }
        self.inner.pages_touched.fetch_add(1, Ordering::Relaxed);
        let base = (id as usize)
            .checked_mul(page_size)
            .ok_or("page offset overflow")?;
        let header = self.inner.source.slice(base, HEADER)?;
        if u64_at(&header, 0) != Some(id) {
            return Err("page id mismatch".into());
        }
        let overflow = u32_at(&header, 12).unwrap_or(0) as usize;
        let run_len = overflow
            .checked_add(1)
            .and_then(|n| n.checked_mul(page_size))
            .ok_or("page overflow out of bounds")?;
        if id + overflow as u64 >= self.inner.meta.high_water {
            return Err("page overflow out of bounds".into());
        }
        self.inner.source.slice(base, run_len)
    }

    /// Header-only used-page walk (NoFreelistSync open
    /// and delete-bucket page collection share the
    /// shape; this one also follows sub-bucket roots).
    fn collect_used(&self, id: u64, depth: usize, used: &mut BTreeSet<u64>) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err("bucket nesting too deep".into());
        }
        if !used.insert(id) {
            return Err("page cycle".into());
        }
        let page = self.page_run(id)?;
        let run = (page.len() / self.inner.meta.page_size) as u64;
        for used_id in id..id + run {
            used.insert(used_id);
        }
        let flags = u16_at(&page, 8).unwrap_or(0);
        let count = u16_at(&page, 10).unwrap_or(0) as usize;
        match flags {
            LEAF_FLAG => {
                for i in 0..count {
                    let (elem_flags, _key, value) = leaf_element(&page, i)?;
                    if elem_flags & BUCKET_LEAF_FLAG != 0 {
                        self.collect_used_bucket_value(value, depth, used)?;
                    }
                }
                Ok(())
            }
            BRANCH_FLAG => {
                if count == 0 {
                    return Err("empty branch page".into());
                }
                for i in 0..count {
                    let child = branch_child(&page, i)?;
                    self.collect_used(child, depth + 1, used)?;
                }
                Ok(())
            }
            _ => Err(format!("unexpected page flags {flags:#x}")),
        }
    }

    fn collect_used_bucket_value(
        &self,
        value: &[u8],
        depth: usize,
        used: &mut BTreeSet<u64>,
    ) -> Result<(), String> {
        if value.len() < HEADER {
            return Err("bucket header truncated".into());
        }
        let root = u64_at(value, 0).unwrap_or(0);
        if root != 0 {
            return self.collect_used(root, depth + 1, used);
        }
        let inline = &value[HEADER..];
        if inline.len() < HEADER || u16_at(inline, 8) != Some(LEAF_FLAG) {
            return Err("inline bucket is not a leaf page".into());
        }
        let count = u16_at(inline, 10).unwrap_or(0) as usize;
        for i in 0..count {
            let (elem_flags, _key, sub_value) = leaf_element(inline, i)?;
            if elem_flags & BUCKET_LEAF_FLAG != 0 {
                self.collect_used_bucket_value(sub_value, depth + 1, used)?;
            }
        }
        Ok(())
    }

    fn root_bucket(&self) -> BucketRef {
        BucketRef::Page {
            root: self.inner.meta.root,
            sequence: self.inner.meta.root_sequence,
        }
    }

    /// Resolve a bucket path (empty = root bucket).
    fn resolve_bucket(&self, path: &[&[u8]]) -> Result<Option<BucketRef>, String> {
        let mut bucket = self.root_bucket();
        for name in path {
            let Some((flags, value)) = self.bucket_get_entry(&bucket, name)? else {
                return Ok(None);
            };
            if flags & BUCKET_LEAF_FLAG == 0 {
                return Ok(None);
            }
            bucket = parse_bucket_value(&value)?;
        }
        Ok(Some(bucket))
    }

    pub fn bucket_exists(&self, path: &[&[u8]]) -> Result<bool, String> {
        Ok(self.resolve_bucket(path)?.is_some())
    }

    /// Point lookup: bucket path + key. Copies only the
    /// value; touches O(depth) pages.
    pub fn get_path(&self, path: &[&[u8]], key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let Some(bucket) = self.resolve_bucket(path)? else {
            return Ok(None);
        };
        match self.bucket_get_entry(&bucket, key)? {
            Some((flags, value)) if flags & BUCKET_LEAF_FLAG == 0 => Ok(Some(value)),
            _ => Ok(None),
        }
    }

    fn bucket_get_entry(
        &self,
        bucket: &BucketRef,
        key: &[u8],
    ) -> Result<Option<(u32, Vec<u8>)>, String> {
        match bucket {
            BucketRef::Inline { leaf, .. } => leaf_search(leaf, key),
            BucketRef::Page { root, .. } => self.page_search(*root, key, 0),
        }
    }

    fn page_search(
        &self,
        id: u64,
        key: &[u8],
        depth: usize,
    ) -> Result<Option<(u32, Vec<u8>)>, String> {
        if depth > MAX_DEPTH {
            return Err("page tree too deep".into());
        }
        let page = self.page_run(id)?;
        let flags = u16_at(&page, 8).unwrap_or(0);
        let count = u16_at(&page, 10).unwrap_or(0) as usize;
        match flags {
            LEAF_FLAG => leaf_search(&page, key),
            BRANCH_FLAG => {
                if count == 0 {
                    return Err("empty branch page".into());
                }
                let child = branch_child_for(&page, count, key)?;
                self.page_search(child, key, depth + 1)
            }
            _ => Err(format!("unexpected page flags {flags:#x}")),
        }
    }

    /// Stream one bucket's entries in key order. The
    /// callback receives (key, is_bucket, value) with
    /// slices borrowed from the touched page; returning
    /// false stops early. Nothing is materialized beyond
    /// the current page run.
    pub fn for_each_path(&self, path: &[&[u8]], f: &mut EntryFn<'_>) -> Result<bool, String> {
        let Some(bucket) = self.resolve_bucket(path)? else {
            return Ok(false);
        };
        self.for_each_bucket(&bucket, f)?;
        Ok(true)
    }

    fn for_each_bucket(&self, bucket: &BucketRef, f: &mut EntryFn<'_>) -> Result<bool, String> {
        match bucket {
            BucketRef::Inline { leaf, .. } => leaf_for_each(leaf, f),
            BucketRef::Page { root, .. } => self.page_for_each(*root, 0, f),
        }
    }

    fn page_for_each(&self, id: u64, depth: usize, f: &mut EntryFn<'_>) -> Result<bool, String> {
        if depth > MAX_DEPTH {
            return Err("page tree too deep".into());
        }
        let page = self.page_run(id)?;
        let flags = u16_at(&page, 8).unwrap_or(0);
        let count = u16_at(&page, 10).unwrap_or(0) as usize;
        match flags {
            LEAF_FLAG => leaf_for_each(&page, f),
            BRANCH_FLAG => {
                if count == 0 {
                    return Err("empty branch page".into());
                }
                for i in 0..count {
                    let child = branch_child(&page, i)?;
                    if !self.page_for_each(child, depth + 1, f)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            _ => Err(format!("unexpected page flags {flags:#x}")),
        }
    }

    pub fn begin_write(&self) -> WriteTx {
        WriteTx {
            base: self.clone(),
            root: BucketNode {
                sequence: self.inner.meta.root_sequence,
                orig: BucketOrig::Page(self.inner.meta.root),
                root: NodeRef::Page(self.inner.meta.root),
                dirty: false,
            },
            freed: BTreeSet::new(),
            loaded_pages: 0,
        }
    }
}

/// One leaf element: (flags, key, value) borrowed from
/// the page/inline leaf slice, bounds-checked.
fn leaf_element(page: &[u8], i: usize) -> Result<(u32, &[u8], &[u8]), String> {
    let elem = HEADER + i * ELEM;
    let flags = u32_at(page, elem).ok_or("leaf element truncated")?;
    let pos = u32_at(page, elem + 4).ok_or("leaf element truncated")? as usize;
    let ksize = u32_at(page, elem + 8).ok_or("leaf element truncated")? as usize;
    let vsize = u32_at(page, elem + 12).ok_or("leaf element truncated")? as usize;
    let start = elem.checked_add(pos).ok_or("leaf key out of bounds")?;
    let value_start = start.checked_add(ksize).ok_or("leaf key out of bounds")?;
    let value_end = value_start
        .checked_add(vsize)
        .ok_or("leaf value out of bounds")?;
    let key = page
        .get(start..value_start)
        .ok_or("leaf key out of bounds")?;
    if key.is_empty() {
        return Err("zero-length key".into());
    }
    let value = page
        .get(value_start..value_end)
        .ok_or("leaf value out of bounds")?;
    Ok((flags, key, value))
}

fn leaf_search(page: &[u8], key: &[u8]) -> Result<Option<(u32, Vec<u8>)>, String> {
    if u16_at(page, 8) != Some(LEAF_FLAG) {
        return Err("not a leaf page".into());
    }
    let count = u16_at(page, 10).unwrap_or(0) as usize;
    // Binary search over the sorted leaf elements.
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let (_flags, mid_key, _value) = leaf_element(page, mid)?;
        match mid_key.cmp(key) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                let (flags, _key, value) = leaf_element(page, mid)?;
                return Ok(Some((flags, value.to_vec())));
            }
        }
    }
    Ok(None)
}

fn leaf_for_each(page: &[u8], f: &mut EntryFn<'_>) -> Result<bool, String> {
    if u16_at(page, 8) != Some(LEAF_FLAG) {
        return Err("not a leaf page".into());
    }
    let count = u16_at(page, 10).unwrap_or(0) as usize;
    for i in 0..count {
        let (flags, key, value) = leaf_element(page, i)?;
        if !f(key, flags & BUCKET_LEAF_FLAG != 0, value) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn branch_element(page: &[u8], i: usize) -> Result<(&[u8], u64), String> {
    let elem = HEADER + i * ELEM;
    let pos = u32_at(page, elem).ok_or("branch element truncated")? as usize;
    let ksize = u32_at(page, elem + 4).ok_or("branch element truncated")? as usize;
    let child = u64_at(page, elem + 8).ok_or("branch element truncated")?;
    let start = elem.checked_add(pos).ok_or("branch key out of bounds")?;
    let end = start.checked_add(ksize).ok_or("branch key out of bounds")?;
    let key = page.get(start..end).ok_or("branch key out of bounds")?;
    Ok((key, child))
}

fn branch_child(page: &[u8], i: usize) -> Result<u64, String> {
    Ok(branch_element(page, i)?.1)
}

/// Child that may hold `key`: last branch key <= key,
/// else the first child (bbolt search semantics).
fn branch_child_for(page: &[u8], count: usize, key: &[u8]) -> Result<u64, String> {
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let (mid_key, _child) = branch_element(page, mid)?;
        if mid_key <= key {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let index = lo.saturating_sub(1);
    branch_child(page, index)
}

fn parse_bucket_value(value: &[u8]) -> Result<BucketRef, String> {
    if value.len() < HEADER {
        return Err("bucket header truncated".into());
    }
    let root = u64_at(value, 0).unwrap_or(0);
    let sequence = u64_at(value, 8).unwrap_or(0);
    if root != 0 {
        return Ok(BucketRef::Page { root, sequence });
    }
    let inline = &value[HEADER..];
    if inline.len() < HEADER || u16_at(inline, 8) != Some(LEAF_FLAG) {
        return Err("inline bucket is not a leaf page".into());
    }
    Ok(BucketRef::Inline {
        leaf: Arc::from(inline),
        sequence,
    })
}

// ---- write transaction ----

#[derive(Clone)]
enum BucketOrig {
    Page(u64),
    /// Full bucket value bytes ({0, sequence} + inline
    /// leaf) as stored in the parent, for untouched
    /// reuse.
    Inline(Arc<[u8]>),
    New,
}

struct BucketNode {
    sequence: u64,
    orig: BucketOrig,
    root: NodeRef,
    dirty: bool,
}

enum NodeRef {
    /// Untouched page subtree from the base snapshot.
    Page(u64),
    Loaded(Box<LoadedNode>),
}

struct LoadedNode {
    node: Node,
    /// (first pgid, run length) this node was loaded
    /// from; freed when the node is rewritten.
    orig: Option<(u64, u64)>,
    dirty: bool,
}

enum Node {
    Leaf(Vec<LeafEntry>),
    Branch(Vec<BranchEntry>),
}

struct LeafEntry {
    key: Arc<[u8]>,
    value: LeafValue,
}

enum LeafValue {
    Bytes(Arc<[u8]>),
    /// Sub-bucket entry; `flags` on disk is
    /// BUCKET_LEAF_FLAG. Untouched sub-buckets that were
    /// never descended into stay `Bytes` with the bucket
    /// flag recorded in `bucket_bytes`.
    Bucket(Box<BucketNode>),
    BucketBytes(Arc<[u8]>),
}

impl LeafValue {
    fn is_bucket(&self) -> bool {
        !matches!(self, LeafValue::Bytes(_))
    }
}

struct BranchEntry {
    key: Arc<[u8]>,
    child: NodeRef,
}

/// Commit cost evidence: pages loaded from the base
/// snapshot, pages written, pages freed. All scale with
/// the dirty paths, not the database size.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommitStats {
    pub loaded_pages: u64,
    pub written_pages: u64,
    pub freed_pages: u64,
    pub total_pages: u64,
}

/// One planned copy-on-write transaction. The previous root
/// remains readable until dirty pages are synced and meta flips.
pub struct CommitPlan {
    /// Invalidate a rejected slot before file growth or page reuse
    /// could make its stale transaction appear valid again.
    pub retire_meta: bool,
    pub txid: u64,
    pub writes: Vec<(u64, Vec<u8>)>,
    pub meta_write: (u64, Vec<u8>),
    pub image_len: u64,
    pub stats: CommitStats,
}

/// A write transaction against a [`Db`] snapshot. See
/// the module docs for the FakeIP-lease interface
/// contract. Dropping without `plan_commit` rolls back.
pub struct WriteTx {
    base: Db,
    root: BucketNode,
    /// Pages freed by explicit deletes (bucket/entry
    /// removal). Pages freed by rewriting dirty nodes
    /// are collected during spill. None of them are
    /// allocatable by this transaction (crash atomicity:
    /// the previous meta must stay readable until the
    /// flip).
    freed: BTreeSet<u64>,
    loaded_pages: u64,
}

impl WriteTx {
    pub fn is_dirty(&self) -> bool {
        self.root.dirty
    }

    /// Point lookup inside the transaction (sees its own
    /// writes). Bucket path + key.
    pub fn get_path(&mut self, path: &[&[u8]], key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let root = &mut self.root;
        // Split borrows: descend with free functions that
        // take the loader state explicitly.
        let mut ctx = TxCtx {
            base: &self.base,
            freed: &mut self.freed,
            loaded_pages: &mut self.loaded_pages,
        };
        match ctx.bucket_get(root, path, key)? {
            Some(LeafValue::Bytes(value)) => Ok(Some(value.to_vec())),
            _ => Ok(None),
        }
    }

    pub fn bucket_exists(&mut self, path: &[&[u8]]) -> Result<bool, String> {
        let mut ctx = TxCtx {
            base: &self.base,
            freed: &mut self.freed,
            loaded_pages: &mut self.loaded_pages,
        };
        ctx.bucket_exists(&mut self.root, path)
    }

    /// Insert/replace, creating intermediate buckets.
    pub fn put_path(&mut self, path: &[&[u8]], key: &[u8], value: &[u8]) -> Result<(), String> {
        if key.is_empty() {
            return Err("zero-length key".into());
        }
        let mut ctx = TxCtx {
            base: &self.base,
            freed: &mut self.freed,
            loaded_pages: &mut self.loaded_pages,
        };
        ctx.bucket_put(
            &mut self.root,
            path,
            key,
            LeafValue::Bytes(Arc::from(value)),
        )?;
        Ok(())
    }

    /// Create a bucket (and intermediates) if missing.
    /// Returns true when it already existed.
    pub fn create_bucket_path(&mut self, path: &[&[u8]]) -> Result<bool, String> {
        if path.is_empty() {
            return Ok(true);
        }
        let mut ctx = TxCtx {
            base: &self.base,
            freed: &mut self.freed,
            loaded_pages: &mut self.loaded_pages,
        };
        ctx.bucket_create(&mut self.root, path)
    }

    /// Delete a key. Returns true when it existed.
    pub fn delete_path(&mut self, path: &[&[u8]], key: &[u8]) -> Result<bool, String> {
        let mut ctx = TxCtx {
            base: &self.base,
            freed: &mut self.freed,
            loaded_pages: &mut self.loaded_pages,
        };
        ctx.bucket_delete(&mut self.root, path, key)
    }

    /// Delete a whole bucket subtree; its pages join
    /// the new freelist. Returns true when it existed.
    pub fn delete_bucket_path(&mut self, path: &[&[u8]]) -> Result<bool, String> {
        if path.is_empty() {
            return Err("cannot delete the root bucket".into());
        }
        let (parent, name) = path.split_at(path.len() - 1);
        self.delete_path(parent, name[0])
    }

    /// Stream a bucket's entries in key order, seeing
    /// this transaction's writes.
    pub fn for_each_path(&mut self, path: &[&[u8]], f: &mut EntryFn<'_>) -> Result<bool, String> {
        let mut ctx = TxCtx {
            base: &self.base,
            freed: &mut self.freed,
            loaded_pages: &mut self.loaded_pages,
        };
        ctx.bucket_for_each(&mut self.root, path, f)
    }

    /// Plan the commit. `Ok(None)` when the transaction
    /// changed nothing (no pages written, no meta flip).
    pub fn plan_commit(mut self) -> Result<Option<CommitPlan>, String> {
        if !self.root.dirty {
            return Ok(None);
        }
        let meta = self.base.inner.meta;
        let mut spiller = Spiller {
            page_size: meta.page_size,
            free: self.base.inner.free.iter().copied().collect(),
            high_water: meta.high_water,
            writes: BTreeMap::new(),
            freed: std::mem::take(&mut self.freed),
        };
        let root_page = match spiller.spill_bucket(&mut self.root, true)? {
            BucketOut::Page(id) => id,
            BucketOut::Inline(_) => unreachable!("root bucket is never inline"),
        };
        // Freelist: every page below the new high-water
        // that the new tree does not reference and this
        // transaction did not allocate: remaining old
        // free pages + pages freed by rewrites/deletes +
        // the old freelist run. Reserve the run first
        // (allocated from old free / extension), then
        // name the exact set.
        let old_freelist_run: Vec<u64> = if meta.freelist == NO_FREELIST {
            Vec::new()
        } else {
            (meta.freelist..meta.freelist + self.base.inner.freelist_run).collect()
        };
        let bound = spiller.free.len() + spiller.freed.len() + old_freelist_run.len() + 1;
        let freelist_pages = (HEADER + 8 * (bound + 1)).div_ceil(meta.page_size).max(1);
        let freelist_page = spiller.alloc_run(freelist_pages);
        let mut new_free: BTreeSet<u64> = spiller.free.iter().copied().collect();
        new_free.extend(spiller.freed.iter().copied());
        new_free.extend(old_freelist_run.iter().copied());
        new_free.retain(|id| *id >= 2 && *id < spiller.high_water);
        debug_assert!(new_free.len() <= bound);
        let freelist_bytes = freelist_page_bytes(
            freelist_page,
            &new_free.iter().copied().collect::<Vec<_>>(),
            freelist_pages,
            meta.page_size,
        );
        spiller.set_page_run(freelist_page, freelist_bytes);
        let txid = meta
            .txid
            .checked_add(1)
            .ok_or("cache transaction id exhausted")?;
        let meta_id = txid % 2;
        let meta_bytes = meta_page_bytes(
            meta_id,
            root_page,
            self.root.sequence,
            freelist_page,
            spiller.high_water,
            txid,
            meta.page_size,
        );
        let stats = CommitStats {
            loaded_pages: self.loaded_pages,
            written_pages: spiller.writes.len() as u64,
            freed_pages: spiller.freed.len() as u64,
            total_pages: spiller.high_water,
        };
        let writes = spiller
            .writes
            .into_iter()
            .map(|(id, chunk)| (id * meta.page_size as u64, chunk))
            .collect();
        Ok(Some(CommitPlan {
            retire_meta: self.base.meta_fallback().is_some(),
            txid,
            writes,
            meta_write: (meta_id * meta.page_size as u64, meta_bytes),
            image_len: spiller.high_water * meta.page_size as u64,
            stats,
        }))
    }
}

/// Loader/freed state shared by the recursive bucket
/// operations (split from WriteTx so bucket nodes can be
/// borrowed mutably while loading).
struct TxCtx<'a> {
    base: &'a Db,
    freed: &'a mut BTreeSet<u64>,
    loaded_pages: &'a mut u64,
}

impl TxCtx<'_> {
    fn ensure_loaded<'n>(&mut self, node: &'n mut NodeRef) -> Result<&'n mut LoadedNode, String> {
        if let NodeRef::Page(id) = *node {
            // Load through a temporary WriteTx-shaped
            // loader: reuse the page parser directly.
            let loaded = load_page_node(self.base, id, self.loaded_pages)?;
            *node = NodeRef::Loaded(Box::new(loaded));
        }
        match node {
            NodeRef::Loaded(loaded) => Ok(loaded),
            NodeRef::Page(_) => unreachable!(),
        }
    }

    /// Descend one bucket level: find (or, when
    /// `create`, create) the sub-bucket entry `name` in
    /// `bucket` and run `f` on it. Returns Ok(None)
    /// when missing and not creating. Dirty propagation:
    /// the bucket is marked dirty when the sub-bucket
    /// ends dirty or the entry was created/replaced.
    fn with_sub_bucket<T>(
        &mut self,
        bucket: &mut BucketNode,
        name: &[u8],
        create: bool,
        f: &mut dyn FnMut(&mut TxCtx<'_>, &mut BucketNode) -> Result<T, String>,
    ) -> Result<Option<T>, String> {
        let result: Result<Option<T>, String> =
            self.node_with_entry(&mut bucket.root, name, create, &mut |ctx, entry| {
                // Convert the entry value into a BucketNode.
                if !create && matches!(entry, LeafValue::Bytes(_)) {
                    return Err(MISSING_BUCKET.to_string());
                }
                let mut sub = match std::mem::replace(entry, LeafValue::Bytes(Arc::from(&[][..]))) {
                    LeafValue::Bucket(sub) => *sub,
                    LeafValue::BucketBytes(bytes) => ctx.bucket_from_value(&bytes)?,
                    LeafValue::Bytes(_) => BucketNode {
                        sequence: 0,
                        orig: BucketOrig::New,
                        root: NodeRef::Loaded(Box::new(LoadedNode {
                            node: Node::Leaf(Vec::new()),
                            orig: None,
                            dirty: true,
                        })),
                        dirty: true,
                    },
                };
                let out = f(ctx, &mut sub);
                let sub_dirty = sub.dirty;
                *entry = LeafValue::Bucket(Box::new(sub));
                out.map(|value| (value, sub_dirty))
            });
        match result {
            Ok(Some(value)) => {
                if node_is_dirty(&bucket.root) {
                    bucket.dirty = true;
                }
                Ok(Some(value))
            }
            Ok(None) => Ok(None),
            Err(e) if e == MISSING_BUCKET => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn bucket_from_value(&mut self, value: &[u8]) -> Result<BucketNode, String> {
        match parse_bucket_value(value)? {
            BucketRef::Page { root, sequence } => Ok(BucketNode {
                sequence,
                orig: BucketOrig::Page(root),
                root: NodeRef::Page(root),
                dirty: false,
            }),
            BucketRef::Inline { leaf, sequence } => {
                let loaded = load_inline_node(&leaf, self.loaded_pages)?;
                Ok(BucketNode {
                    sequence,
                    orig: BucketOrig::Inline(Arc::from(value)),
                    root: NodeRef::Loaded(Box::new(loaded)),
                    dirty: false,
                })
            }
        }
    }

    /// Run `f` on the leaf entry for `key` in a node
    /// tree, descending branches. When `create` and the
    /// key is missing, an empty Bytes entry is inserted
    /// first. Marks nodes dirty when `f` reports dirty
    /// or an entry was inserted.
    fn node_with_entry<T>(
        &mut self,
        node: &mut NodeRef,
        key: &[u8],
        create: bool,
        f: &mut EntryFnMut<'_, T>,
    ) -> Result<Option<T>, String> {
        let loaded = self.ensure_loaded(node)?;
        match &mut loaded.node {
            Node::Leaf(entries) => {
                let pos = entries.binary_search_by(|entry| entry.key.as_ref().cmp(key));
                let index = match pos {
                    Ok(index) => index,
                    Err(index) => {
                        if !create {
                            return Ok(None);
                        }
                        entries.insert(
                            index,
                            LeafEntry {
                                key: Arc::from(key),
                                value: LeafValue::Bytes(Arc::from(&[][..])),
                            },
                        );
                        loaded.dirty = true;
                        index
                    }
                };
                let (value, dirty) = f(self, &mut entries[index].value)?;
                if dirty {
                    loaded.dirty = true;
                }
                Ok(Some(value))
            }
            Node::Branch(entries) => {
                let index = branch_index(entries, key);
                let child = &mut entries[index].child;
                let out = self.node_with_entry(child, key, create, f)?;
                if out.is_some() {
                    // Child dirty state is inside the child
                    // NodeRef; check it to propagate.
                    if node_is_dirty(child) {
                        loaded.dirty = true;
                    }
                }
                Ok(out)
            }
        }
    }

    fn bucket_get(
        &mut self,
        bucket: &mut BucketNode,
        path: &[&[u8]],
        key: &[u8],
    ) -> Result<Option<LeafValue>, String> {
        if path.is_empty() {
            let mut found = None;
            self.node_with_entry(&mut bucket.root, key, false, &mut |_ctx, entry| {
                found = Some(match entry {
                    LeafValue::Bytes(value) => LeafValue::Bytes(value.clone()),
                    LeafValue::Bucket(_) | LeafValue::BucketBytes(_) => {
                        LeafValue::BucketBytes(Arc::from(&[][..]))
                    }
                });
                Ok(((), false))
            })?;
            return Ok(found);
        }
        let (name, rest) = path.split_first().unwrap();
        let out = self.with_sub_bucket(bucket, name, false, &mut |ctx, sub| {
            ctx.bucket_get(sub, rest, key)
        })?;
        Ok(out.flatten())
    }

    fn bucket_exists(&mut self, bucket: &mut BucketNode, path: &[&[u8]]) -> Result<bool, String> {
        if path.is_empty() {
            return Ok(true);
        }
        let (name, rest) = path.split_first().unwrap();
        let out = self.with_sub_bucket(bucket, name, false, &mut |ctx, sub| {
            ctx.bucket_exists(sub, rest)
        })?;
        Ok(out.unwrap_or(false))
    }

    fn bucket_put(
        &mut self,
        bucket: &mut BucketNode,
        path: &[&[u8]],
        key: &[u8],
        value: LeafValue,
    ) -> Result<(), String> {
        if path.is_empty() {
            let mut value = Some(value);
            self.node_with_entry(&mut bucket.root, key, true, &mut |ctx, entry| {
                let old = std::mem::replace(entry, value.take().unwrap());
                ctx.collect_value_pages(old)?;
                Ok(((), true))
            })?;
            bucket.dirty = true;
            return Ok(());
        }
        let (name, rest) = path.split_first().unwrap();
        let mut value = Some(value);
        self.with_sub_bucket(bucket, name, true, &mut |ctx, sub| {
            ctx.bucket_put(sub, rest, key, value.take().unwrap())
        })?;
        Ok(())
    }

    fn bucket_create(&mut self, bucket: &mut BucketNode, path: &[&[u8]]) -> Result<bool, String> {
        let (name, rest) = path.split_first().unwrap();
        // Existence check first so a no-op create does
        // not dirty the tree.
        let existed = self.bucket_exists(bucket, path)?;
        if existed {
            return Ok(true);
        }
        if rest.is_empty() {
            self.with_sub_bucket(bucket, name, true, &mut |_ctx, _sub| Ok(()))?;
        } else {
            self.with_sub_bucket(bucket, name, true, &mut |ctx, sub| {
                ctx.bucket_create(sub, rest).map(|_| ())
            })?;
        }
        Ok(false)
    }

    fn bucket_delete(
        &mut self,
        bucket: &mut BucketNode,
        path: &[&[u8]],
        key: &[u8],
    ) -> Result<bool, String> {
        if !path.is_empty() {
            let (name, rest) = path.split_first().unwrap();
            let out = self.with_sub_bucket(bucket, name, false, &mut |ctx, sub| {
                ctx.bucket_delete(sub, rest, key)
            })?;
            return Ok(out.unwrap_or(false));
        }
        let deleted = self.node_delete(&mut bucket.root, key)?;
        if deleted {
            bucket.dirty = true;
        }
        Ok(deleted)
    }

    fn node_delete(&mut self, node: &mut NodeRef, key: &[u8]) -> Result<bool, String> {
        let loaded = self.ensure_loaded(node)?;
        match &mut loaded.node {
            Node::Leaf(entries) => {
                let Ok(index) = entries.binary_search_by(|entry| entry.key.as_ref().cmp(key))
                else {
                    return Ok(false);
                };
                let removed = entries.remove(index);
                loaded.dirty = true;
                self.collect_value_pages(removed.value)?;
                Ok(true)
            }
            Node::Branch(entries) => {
                let index = branch_index(entries, key);
                let child = &mut entries[index].child;
                let deleted = self.node_delete(child, key)?;
                if deleted && node_is_dirty(child) {
                    loaded.dirty = true;
                }
                Ok(deleted)
            }
        }
    }

    fn bucket_for_each(
        &mut self,
        bucket: &mut BucketNode,
        path: &[&[u8]],
        f: &mut EntryFn<'_>,
    ) -> Result<bool, String> {
        if !path.is_empty() {
            let (name, rest) = path.split_first().unwrap();
            let out = self.with_sub_bucket(bucket, name, false, &mut |ctx, sub| {
                ctx.bucket_for_each(sub, rest, f)
            })?;
            return Ok(out.unwrap_or(false));
        }
        self.node_for_each(&mut bucket.root, f)?;
        Ok(true)
    }

    fn node_for_each(&mut self, node: &mut NodeRef, f: &mut EntryFn<'_>) -> Result<bool, String> {
        match node {
            NodeRef::Page(id) => {
                let id = *id;
                self.base.page_for_each(id, 0, f)
            }
            NodeRef::Loaded(loaded) => match &mut loaded.node {
                Node::Leaf(entries) => {
                    for entry in entries.iter() {
                        let (is_bucket, value): (bool, &[u8]) = match &entry.value {
                            LeafValue::Bytes(value) => (false, value),
                            LeafValue::BucketBytes(value) => (true, value),
                            LeafValue::Bucket(_) => (true, &[]),
                        };
                        if !f(&entry.key, is_bucket, value) {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                Node::Branch(entries) => {
                    for entry in entries.iter_mut() {
                        if !self.node_for_each(&mut entry.child, f)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
            },
        }
    }

    /// Pages of a removed/replaced entry value join the
    /// freed set (sub-bucket subtrees only).
    fn collect_value_pages(&mut self, value: LeafValue) -> Result<(), String> {
        match value {
            LeafValue::Bytes(_) => Ok(()),
            LeafValue::BucketBytes(bytes) => self.collect_bucket_value_pages(&bytes),
            LeafValue::Bucket(bucket) => self.collect_bucket_pages(&bucket),
        }
    }

    fn collect_bucket_value_pages(&mut self, value: &[u8]) -> Result<(), String> {
        let mut used = BTreeSet::new();
        self.base.collect_used_bucket_value(value, 0, &mut used)?;
        self.freed.extend(used);
        Ok(())
    }

    fn collect_bucket_pages(&mut self, bucket: &BucketNode) -> Result<(), String> {
        match &bucket.root {
            NodeRef::Page(id) => {
                let mut used = BTreeSet::new();
                self.base.collect_used(*id, 0, &mut used)?;
                self.freed.extend(used);
                Ok(())
            }
            NodeRef::Loaded(loaded) => self.collect_loaded_pages(loaded),
        }
    }

    fn collect_loaded_pages(&mut self, loaded: &LoadedNode) -> Result<(), String> {
        if let Some((id, run)) = loaded.orig {
            for page in id..id + run {
                self.freed.insert(page);
            }
        }
        match &loaded.node {
            Node::Leaf(entries) => {
                for entry in entries {
                    match &entry.value {
                        LeafValue::Bytes(_) => {}
                        LeafValue::BucketBytes(bytes) => {
                            self.collect_bucket_value_pages(bytes)?;
                        }
                        LeafValue::Bucket(bucket) => self.collect_bucket_pages(bucket)?,
                    }
                }
                Ok(())
            }
            Node::Branch(entries) => {
                for entry in entries {
                    match &entry.child {
                        NodeRef::Page(id) => {
                            let mut used = BTreeSet::new();
                            self.base.collect_used(*id, 0, &mut used)?;
                            self.freed.extend(used);
                        }
                        NodeRef::Loaded(child) => self.collect_loaded_pages(child)?,
                    }
                }
                Ok(())
            }
        }
    }
}

const MISSING_BUCKET: &str = "\u{1}missing-bucket";

fn node_is_dirty(node: &NodeRef) -> bool {
    match node {
        NodeRef::Page(_) => false,
        NodeRef::Loaded(loaded) => loaded.dirty,
    }
}

fn branch_index(entries: &[BranchEntry], key: &[u8]) -> usize {
    let pos = entries.partition_point(|entry| entry.key.as_ref() <= key);
    pos.saturating_sub(1)
}

fn load_page_node(base: &Db, id: u64, loaded_pages: &mut u64) -> Result<LoadedNode, String> {
    let page = base.page_run(id)?.into_owned();
    *loaded_pages += 1;
    let run = (page.len() / base.inner.meta.page_size) as u64;
    let flags = u16_at(&page, 8).unwrap_or(0);
    let count = u16_at(&page, 10).unwrap_or(0) as usize;
    let node = match flags {
        LEAF_FLAG => {
            let mut entries = Vec::with_capacity(count);
            for i in 0..count {
                let (elem_flags, key, value) = leaf_element(&page, i)?;
                let value = if elem_flags & BUCKET_LEAF_FLAG != 0 {
                    LeafValue::BucketBytes(Arc::from(value))
                } else {
                    LeafValue::Bytes(Arc::from(value))
                };
                entries.push(LeafEntry {
                    key: Arc::from(key),
                    value,
                });
            }
            Node::Leaf(entries)
        }
        BRANCH_FLAG => {
            if count == 0 {
                return Err("empty branch page".into());
            }
            let mut entries = Vec::with_capacity(count);
            for i in 0..count {
                let (key, child) = branch_element(&page, i)?;
                entries.push(BranchEntry {
                    key: Arc::from(key),
                    child: NodeRef::Page(child),
                });
            }
            Node::Branch(entries)
        }
        _ => return Err(format!("unexpected page flags {flags:#x}")),
    };
    Ok(LoadedNode {
        node,
        orig: Some((id, run)),
        dirty: false,
    })
}

fn load_inline_node(leaf: &[u8], loaded_pages: &mut u64) -> Result<LoadedNode, String> {
    *loaded_pages += 1;
    let count = u16_at(leaf, 10).unwrap_or(0) as usize;
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let (elem_flags, key, value) = leaf_element(leaf, i)?;
        let value = if elem_flags & BUCKET_LEAF_FLAG != 0 {
            LeafValue::BucketBytes(Arc::from(value))
        } else {
            LeafValue::Bytes(Arc::from(value))
        };
        entries.push(LeafEntry {
            key: Arc::from(key),
            value,
        });
    }
    Ok(LoadedNode {
        node: Node::Leaf(entries),
        orig: None,
        dirty: false,
    })
}

// ---- spill (dirty-node write-out) ----

enum BucketOut {
    Page(u64),
    Inline(Arc<[u8]>),
}

struct Spiller {
    page_size: usize,
    /// Allocatable pages: the previous transaction's
    /// freelist only.
    free: BTreeSet<u64>,
    high_water: u64,
    writes: BTreeMap<u64, Vec<u8>>,
    freed: BTreeSet<u64>,
}

impl Spiller {
    fn alloc_run(&mut self, count: usize) -> u64 {
        if count == 1 {
            if let Some(id) = self.free.iter().next().copied() {
                self.free.remove(&id);
                return id;
            }
        } else {
            let mut run_start = None;
            let mut run_len = 0usize;
            for id in self.free.iter().copied() {
                match run_start {
                    Some(start) if id == start + run_len as u64 => run_len += 1,
                    _ => {
                        run_start = Some(id);
                        run_len = 1;
                    }
                }
                if run_len == count {
                    let start = run_start.unwrap();
                    for used in start..start + count as u64 {
                        self.free.remove(&used);
                    }
                    return start;
                }
            }
        }
        let id = self.high_water;
        self.high_water += count as u64;
        id
    }

    fn set_page_run(&mut self, id: u64, bytes: Vec<u8>) {
        debug_assert_eq!(bytes.len() % self.page_size, 0);
        for (i, chunk) in bytes.chunks(self.page_size).enumerate() {
            self.writes.insert(id + i as u64, chunk.to_vec());
            self.free.remove(&(id + i as u64));
        }
        self.high_water = self
            .high_water
            .max(id + (bytes.len() / self.page_size) as u64);
    }

    /// Allocate + queue one page run; stamps the page id.
    fn write_page_run(&mut self, mut bytes: Vec<u8>) -> u64 {
        let run = bytes.len() / self.page_size;
        let id = self.alloc_run(run);
        bytes[0..8].copy_from_slice(&id.to_le_bytes());
        self.set_page_run(id, bytes);
        id
    }

    fn spill_bucket(
        &mut self,
        bucket: &mut BucketNode,
        is_root: bool,
    ) -> Result<BucketOut, String> {
        if !bucket.dirty {
            return Ok(match &bucket.orig {
                BucketOrig::Page(id) => BucketOut::Page(*id),
                BucketOrig::Inline(bytes) => BucketOut::Inline(bytes.clone()),
                BucketOrig::New => unreachable!("new bucket is always dirty"),
            });
        }
        // Inline candidate: a single loaded leaf with no
        // sub-buckets whose serialized size fits
        // pageSize/4 (bbolt inlineable()).
        if !is_root {
            if let NodeRef::Loaded(loaded) = &bucket.root {
                if let Node::Leaf(entries) = &loaded.node {
                    let has_sub = entries.iter().any(|entry| entry.value.is_bucket());
                    let leaf_size = HEADER
                        + entries
                            .iter()
                            .map(|entry| {
                                ELEM + entry.key.len()
                                    + match &entry.value {
                                        LeafValue::Bytes(value) => value.len(),
                                        LeafValue::BucketBytes(value) => value.len(),
                                        LeafValue::Bucket(_) => 0,
                                    }
                            })
                            .sum::<usize>();
                    if !has_sub && leaf_size <= self.page_size / 4 {
                        let items: LeafItems = entries
                            .iter()
                            .map(|entry| {
                                let value = match &entry.value {
                                    LeafValue::Bytes(value) => value.clone(),
                                    _ => unreachable!("no sub-buckets checked above"),
                                };
                                (entry.key.clone(), 0, value)
                            })
                            .collect();
                        let leaf = leaf_page_bytes(0, &items, self.page_size);
                        let mut value = Vec::with_capacity(HEADER + leaf_size);
                        value.extend_from_slice(&0u64.to_le_bytes());
                        value.extend_from_slice(&bucket.sequence.to_le_bytes());
                        value.extend_from_slice(&leaf[..leaf_size]);
                        // The bucket's old pages (if it was
                        // page-backed) are freed.
                        self.free_bucket_orig(bucket)?;
                        return Ok(BucketOut::Inline(Arc::from(value)));
                    }
                }
            }
        }
        let pages = self.spill_node(&mut bucket.root, None)?;
        let root_page = if pages.is_empty() {
            // Empty bucket: one empty leaf page (root or
            // a page-backed bucket that shrank past
            // inlineable only via sub-buckets since
            // removed).
            self.write_page_run(leaf_page_bytes(0, &[], self.page_size))
        } else if pages.len() == 1 {
            pages[0].1
        } else {
            self.spill_branch_level(pages)?
        };
        Ok(BucketOut::Page(root_page))
    }

    /// Free the pages a bucket occupied before it became
    /// inline (its loaded nodes' originals and untouched
    /// subtrees). Only called on the inline path, where
    /// the root is a single loaded leaf with no
    /// sub-buckets, so only the leaf's own orig run can
    /// exist.
    fn free_bucket_orig(&mut self, bucket: &BucketNode) -> Result<(), String> {
        if let NodeRef::Loaded(loaded) = &bucket.root {
            if let Some((id, run)) = loaded.orig {
                for page in id..id + run {
                    self.freed.insert(page);
                }
            }
        }
        Ok(())
    }

    /// Spill one node; returns the (first key, pgid)
    /// list the parent should reference — empty when
    /// the node became empty, several entries when it
    /// split. `known_key` is the parent's stored first
    /// key for an untouched page node.
    fn spill_node(
        &mut self,
        node: &mut NodeRef,
        known_key: Option<Arc<[u8]>>,
    ) -> Result<PageList, String> {
        match node {
            NodeRef::Page(id) => Ok(vec![(known_key.unwrap_or_else(|| Arc::from(&[][..])), *id)]),
            NodeRef::Loaded(loaded) => {
                if !loaded.dirty {
                    let (id, _run) = loaded.orig.expect("clean loaded node has an orig page");
                    return Ok(vec![(known_key.unwrap_or_else(|| Arc::from(&[][..])), id)]);
                }
                if let Some((id, run)) = loaded.orig {
                    for page in id..id + run {
                        self.freed.insert(page);
                    }
                }
                match &mut loaded.node {
                    Node::Leaf(entries) => {
                        if entries.is_empty() {
                            return Ok(Vec::new());
                        }
                        // Spill sub-buckets first so their
                        // value bytes are final.
                        let mut items: LeafItems = Vec::with_capacity(entries.len());
                        for entry in entries.iter_mut() {
                            let (flags, value) = match &mut entry.value {
                                LeafValue::Bytes(value) => (0, value.clone()),
                                LeafValue::BucketBytes(value) => (BUCKET_LEAF_FLAG, value.clone()),
                                LeafValue::Bucket(sub) => {
                                    let out = self.spill_bucket(sub, false)?;
                                    let value = match out {
                                        BucketOut::Inline(bytes) => bytes,
                                        BucketOut::Page(id) => {
                                            let mut header = Vec::with_capacity(HEADER);
                                            header.extend_from_slice(&id.to_le_bytes());
                                            header.extend_from_slice(&sub.sequence.to_le_bytes());
                                            Arc::from(header)
                                        }
                                    };
                                    (BUCKET_LEAF_FLAG, value)
                                }
                            };
                            items.push((entry.key.clone(), flags, value));
                        }
                        let sizes: Vec<usize> = items
                            .iter()
                            .map(|(key, _flags, value)| ELEM + key.len() + value.len())
                            .collect();
                        let mut out = Vec::new();
                        for group in pack_groups(&sizes, self.page_size) {
                            let first_key = items[group.start].0.clone();
                            let id = self.write_page_run(leaf_page_bytes(
                                0,
                                &items[group],
                                self.page_size,
                            ));
                            out.push((first_key, id));
                        }
                        Ok(out)
                    }
                    Node::Branch(entries) => {
                        let mut children: PageList = Vec::new();
                        for entry in entries.iter_mut() {
                            let spilled =
                                self.spill_node(&mut entry.child, Some(entry.key.clone()))?;
                            children.extend(spilled);
                        }
                        if children.is_empty() {
                            return Ok(Vec::new());
                        }
                        if children.len() == 1 {
                            // Collapse: the parent references
                            // the single child directly.
                            return Ok(children);
                        }
                        let sizes: Vec<usize> =
                            children.iter().map(|(key, _id)| ELEM + key.len()).collect();
                        let mut out = Vec::new();
                        for group in pack_groups(&sizes, self.page_size) {
                            let first_key = children[group.start].0.clone();
                            let id = self.write_page_run(branch_page_bytes(
                                0,
                                &children[group],
                                self.page_size,
                            ));
                            out.push((first_key, id));
                        }
                        Ok(out)
                    }
                }
            }
        }
    }

    /// Build branch levels above a split root until one
    /// page remains.
    fn spill_branch_level(&mut self, mut level: Vec<(Arc<[u8]>, u64)>) -> Result<u64, String> {
        while level.len() > 1 {
            let sizes: Vec<usize> = level.iter().map(|(key, _id)| ELEM + key.len()).collect();
            let mut next = Vec::new();
            for group in pack_groups(&sizes, self.page_size) {
                let first_key = level[group.start].0.clone();
                let id = self.write_page_run(branch_page_bytes(0, &level[group], self.page_size));
                next.push((first_key, id));
            }
            level = next;
        }
        Ok(level[0].1)
    }
}

/// Balanced page packing: one page when everything
/// fits; otherwise split into groups targeting ~75%
/// fill so the next insert into a page usually fits
/// without splitting again (bbolt's fillPercent idea,
/// applied at spill). A single oversized item gets its
/// own overflow run.
fn pack_groups(sizes: &[usize], page_size: usize) -> Vec<std::ops::Range<usize>> {
    let total = HEADER + sizes.iter().sum::<usize>();
    if total <= page_size {
        #[allow(clippy::single_range_in_vec_init)]
        return vec![0..sizes.len()];
    }
    let target = (page_size * 3 / 4).max(HEADER + ELEM);
    let groups_wanted = total.div_ceil(target).max(2);
    let balanced = total.div_ceil(groups_wanted);
    let mut groups = Vec::new();
    let mut start = 0usize;
    let mut size = HEADER;
    for (i, item) in sizes.iter().enumerate() {
        let would_exceed_page = size + item > page_size && i > start;
        let reached_balance = size >= balanced && i > start && groups.len() + 1 < groups_wanted;
        if would_exceed_page || reached_balance {
            groups.push(start..i);
            start = i;
            size = HEADER;
        }
        size += item;
    }
    groups.push(start..sizes.len());
    groups
}

fn page_bytes(id: u64, flags: u16, count: u16, body: &[u8], page_size: usize) -> Vec<u8> {
    let total = HEADER + body.len();
    let pages = total.div_ceil(page_size).max(1);
    let mut page = vec![0u8; pages * page_size];
    page[0..8].copy_from_slice(&id.to_le_bytes());
    page[8..10].copy_from_slice(&flags.to_le_bytes());
    page[10..12].copy_from_slice(&count.to_le_bytes());
    page[12..16].copy_from_slice(&((pages - 1) as u32).to_le_bytes());
    page[HEADER..HEADER + body.len()].copy_from_slice(body);
    page
}

fn leaf_page_bytes(id: u64, items: &[LeafItem], page_size: usize) -> Vec<u8> {
    let mut body = vec![0u8; items.len() * ELEM];
    let mut data: Vec<u8> = Vec::new();
    for (i, (key, flags, value)) in items.iter().enumerate() {
        let elem = i * ELEM;
        let data_offset = HEADER + items.len() * ELEM + data.len();
        let pos = data_offset - (HEADER + elem);
        body[elem..elem + 4].copy_from_slice(&flags.to_le_bytes());
        body[elem + 4..elem + 8].copy_from_slice(&(pos as u32).to_le_bytes());
        body[elem + 8..elem + 12].copy_from_slice(&(key.len() as u32).to_le_bytes());
        body[elem + 12..elem + 16].copy_from_slice(&(value.len() as u32).to_le_bytes());
        data.extend_from_slice(key);
        data.extend_from_slice(value);
    }
    body.extend_from_slice(&data);
    page_bytes(id, LEAF_FLAG, items.len() as u16, &body, page_size)
}

fn branch_page_bytes(id: u64, items: &[(Arc<[u8]>, u64)], page_size: usize) -> Vec<u8> {
    let mut body = vec![0u8; items.len() * ELEM];
    let mut data: Vec<u8> = Vec::new();
    for (i, (key, child)) in items.iter().enumerate() {
        let elem = i * ELEM;
        let data_offset = HEADER + items.len() * ELEM + data.len();
        let pos = data_offset - (HEADER + elem);
        body[elem..elem + 4].copy_from_slice(&(pos as u32).to_le_bytes());
        body[elem + 4..elem + 8].copy_from_slice(&(key.len() as u32).to_le_bytes());
        body[elem + 8..elem + 16].copy_from_slice(&child.to_le_bytes());
        data.extend_from_slice(key);
    }
    body.extend_from_slice(&data);
    page_bytes(id, BRANCH_FLAG, items.len() as u16, &body, page_size)
}

fn freelist_page_bytes(id: u64, free: &[u64], pages: usize, page_size: usize) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 * (free.len() + 1));
    let count = if free.len() >= 0xFFFF {
        body.extend_from_slice(&(free.len() as u64).to_le_bytes());
        0xFFFF
    } else {
        free.len() as u16
    };
    for page in free {
        body.extend_from_slice(&page.to_le_bytes());
    }
    let mut bytes = page_bytes(id, FREELIST_FLAG, count, &body, page_size);
    bytes.resize(pages * page_size, 0);
    bytes[12..16].copy_from_slice(&((pages - 1) as u32).to_le_bytes());
    bytes
}

fn meta_page_bytes(
    id: u64,
    root: u64,
    root_sequence: u64,
    freelist: u64,
    high_water: u64,
    txid: u64,
    page_size: usize,
) -> Vec<u8> {
    let mut meta = [0u8; 64];
    meta[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    meta[4..8].copy_from_slice(&VERSION.to_le_bytes());
    meta[8..12].copy_from_slice(&(page_size as u32).to_le_bytes());
    meta[16..24].copy_from_slice(&root.to_le_bytes());
    meta[24..32].copy_from_slice(&root_sequence.to_le_bytes());
    meta[32..40].copy_from_slice(&freelist.to_le_bytes());
    meta[40..48].copy_from_slice(&high_water.to_le_bytes());
    meta[48..56].copy_from_slice(&txid.to_le_bytes());
    let checksum = fnv64a(&meta[..56]);
    meta[56..64].copy_from_slice(&checksum.to_le_bytes());
    page_bytes(id, META_FLAG, 0, &meta, page_size)
}

/// Fresh empty database image at the given page size
/// (metas txid 0/1 like bbolt init, empty freelist,
/// empty root leaf). Used for new/reset files.
pub fn fresh_image(page_size: usize) -> Vec<u8> {
    let mut image = Vec::with_capacity(4 * page_size);
    image.extend_from_slice(&meta_page_bytes(0, 3, 0, 2, 4, 0, page_size));
    image.extend_from_slice(&meta_page_bytes(1, 3, 0, 2, 4, 1, page_size));
    image.extend_from_slice(&freelist_page_bytes(2, &[], 1, page_size));
    image.extend_from_slice(&leaf_page_bytes(3, &[], page_size));
    image
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_plan(image: &[u8], plan: &CommitPlan) -> Vec<u8> {
        let mut out = image.to_vec();
        out.resize(plan.image_len as usize, 0);
        for (offset, chunk) in &plan.writes {
            out[*offset as usize..*offset as usize + chunk.len()].copy_from_slice(chunk);
        }
        let (offset, meta) = &plan.meta_write;
        out[*offset as usize..*offset as usize + meta.len()].copy_from_slice(meta);
        out
    }

    fn commit(db: &Db, image: &[u8], f: impl FnOnce(&mut WriteTx)) -> (Db, Vec<u8>, CommitStats) {
        let mut tx = db.begin_write();
        f(&mut tx);
        let plan = tx.plan_commit().unwrap().expect("dirty tx plans a commit");
        let stats = plan.stats;
        let image = apply_plan(image, &plan);
        // The legacy full-materialization parser must read
        // every image this engine writes (format compat).
        crate::bbolt::parse(&image).unwrap();
        let db = Db::from_bytes(Arc::from(image.clone())).unwrap();
        (db, image, stats)
    }

    fn big_db(entries: u32) -> (Db, Vec<u8>) {
        let image = fresh_image(PAGE_SIZE);
        let db = Db::from_bytes(Arc::from(image.clone())).unwrap();
        // Insert in batches like the pending flush does.
        let (mut db, mut image) = (db, image);
        let mut start = 0;
        while start < entries {
            let end = (start + 1000).min(entries);
            let (next_db, next_image, _stats) = commit(&db, &image, |tx| {
                for i in start..end {
                    tx.put_path(
                        &[b"many"],
                        format!("key-{i:06}").as_bytes(),
                        format!("value-{i:06}-{}", "x".repeat(80)).as_bytes(),
                    )
                    .unwrap();
                }
            });
            db = next_db;
            image = next_image;
            start = end;
        }
        (db, image)
    }

    #[test]
    fn large_cache_open_and_point_read_are_on_demand() {
        let (_db, image) = big_db(50_000);
        let total_pages = image.len() / PAGE_SIZE;
        assert!(total_pages > 500, "fixture spans {total_pages} pages");
        // Reopen: meta + root header + freelist only.
        let db = Db::from_bytes(Arc::from(image)).unwrap();
        assert!(
            db.pages_touched() <= 4,
            "open touched {} of {total_pages} pages",
            db.pages_touched()
        );
        db.reset_pages_touched();
        let value = db.get_path(&[b"many"], b"key-025000").unwrap().unwrap();
        assert!(value.starts_with(b"value-025000-"));
        assert!(
            db.pages_touched() <= 6,
            "point read touched {} pages",
            db.pages_touched()
        );
        assert_eq!(db.get_path(&[b"many"], b"key-999999").unwrap(), None);
        // Iteration streams in order without a tree.
        let mut count = 0u32;
        let mut last: Vec<u8> = Vec::new();
        db.for_each_path(&[b"many"], &mut |key, is_bucket, _value| {
            assert!(!is_bucket);
            assert!(key > last.as_slice(), "keys out of order");
            last = key.to_vec();
            count += 1;
            true
        })
        .unwrap();
        assert_eq!(count, 50_000);
    }

    #[test]
    fn incremental_commit_touches_only_dirty_path() {
        let (db, image) = big_db(50_000);
        let total_pages = (image.len() / PAGE_SIZE) as u64;
        // One changed entry in the huge bucket: loaded and
        // written pages stay path-sized, independent of
        // the 500+ page database (the old engine walked,
        // hashed and fingerprinted the whole tree/file).
        let (db, image, stats) = commit(&db, &image, |tx| {
            tx.put_path(&[b"many"], b"key-025000", b"changed").unwrap();
        });
        assert_eq!(stats.total_pages, total_pages.max(stats.total_pages));
        assert!(
            stats.loaded_pages <= 8,
            "loaded {} pages for one put",
            stats.loaded_pages
        );
        assert!(
            stats.written_pages <= 10,
            "wrote {} pages for one put",
            stats.written_pages
        );
        assert_eq!(
            db.get_path(&[b"many"], b"key-025000").unwrap().unwrap(),
            b"changed"
        );
        // Neighbours intact, delete is equally local.
        assert!(db
            .get_path(&[b"many"], b"key-025001")
            .unwrap()
            .unwrap()
            .starts_with(b"value-025001-"));
        let (db, _image, stats) = commit(&db, &image, |tx| {
            assert!(tx.delete_path(&[b"many"], b"key-025000").unwrap());
        });
        assert!(stats.loaded_pages <= 8 && stats.written_pages <= 10);
        assert_eq!(db.get_path(&[b"many"], b"key-025000").unwrap(), None);
        // A no-op transaction writes nothing at all.
        let mut tx = db.begin_write();
        assert!(!tx.delete_path(&[b"many"], b"key-025000").unwrap());
        assert!(tx.plan_commit().unwrap().is_none());
    }

    #[test]
    fn repeated_head_inserts_do_not_fragment() {
        // Balanced split: inserting at the head repeatedly
        // must not leave a 1-entry page per insert.
        let image = fresh_image(PAGE_SIZE);
        let db = Db::from_bytes(Arc::from(image.clone())).unwrap();
        let (mut db, mut image) = (db, image);
        for batch in 0..20u32 {
            let (next_db, next_image, _stats) = commit(&db, &image, |tx| {
                for i in 0..100u32 {
                    let n = batch * 100 + i;
                    // Descending keys: every insert lands at
                    // the head of the bucket.
                    tx.put_path(
                        &[b"head"],
                        format!("key-{:06}", 10_000 - n).as_bytes(),
                        &[7u8; 90],
                    )
                    .unwrap();
                }
            });
            db = next_db;
            image = next_image;
        }
        let pages = image.len() / PAGE_SIZE;
        // 2000 entries x ~110 bytes = ~55 pages packed;
        // balanced fill keeps it well under 2x that.
        assert!(pages < 120, "head inserts fragmented to {pages} pages");
        let mut count = 0;
        db.for_each_path(&[b"head"], &mut |_k, _b, _v| {
            count += 1;
            true
        })
        .unwrap();
        assert_eq!(count, 2000);
    }

    #[test]
    fn crash_before_meta_flip_keeps_old_transaction() {
        let (db, image) = big_db(2_000);
        let mut tx = db.begin_write();
        tx.put_path(&[b"many"], b"key-001000", b"new-value")
            .unwrap();
        let plan = tx.plan_commit().unwrap().unwrap();
        // Apply data writes only (crash before meta).
        let mut crashed = image.clone();
        crashed.resize(plan.image_len as usize, 0);
        for (offset, chunk) in &plan.writes {
            crashed[*offset as usize..*offset as usize + chunk.len()].copy_from_slice(chunk);
        }
        let db = Db::from_bytes(Arc::from(crashed)).unwrap();
        assert!(db
            .get_path(&[b"many"], b"key-001000")
            .unwrap()
            .unwrap()
            .starts_with(b"value-001000-"));
        // Full apply flips to the new value.
        let db = Db::from_bytes(Arc::from(apply_plan(&image, &plan))).unwrap();
        assert_eq!(
            db.get_path(&[b"many"], b"key-001000").unwrap().unwrap(),
            b"new-value"
        );
    }

    #[test]
    fn corrupt_images_error_without_panicking() {
        assert!(Db::from_bytes(Arc::from(&b"garbage"[..])).is_err());
        assert!(Db::from_bytes(Arc::from(vec![0u8; 8192])).is_err());
        let (_db, image) = big_db(100);
        // One meta torn: fall back to the older meta.
        let mut torn = image.clone();
        torn[16] ^= 0xff;
        assert!(Db::from_bytes(Arc::from(torn)).is_ok());
        // Both metas torn: invalid.
        let mut torn = image.clone();
        torn[16] ^= 0xff;
        torn[PAGE_SIZE + 16] ^= 0xff;
        assert!(Db::from_bytes(Arc::from(torn)).is_err());
        // Truncated below both metas' high-water: invalid.
        assert!(Db::from_bytes(Arc::from(image[..2 * PAGE_SIZE].to_vec())).is_err());
        // Data-page corruption surfaces as a read error,
        // not a panic or a wrong value: point the root
        // bucket's first branch/leaf child at garbage by
        // corrupting the "many" bucket root pgid inside
        // the root leaf is fiddly; instead corrupt every
        // non-meta page header id and confirm reads error
        // or miss, never panic.
        let mut corrupt = image.clone();
        for page in 2..corrupt.len() / PAGE_SIZE {
            corrupt[page * PAGE_SIZE] ^= 0xff;
        }
        if let Ok(db) = Db::from_bytes(Arc::from(corrupt)) {
            let _ = db.get_path(&[b"many"], b"key-000001");
            let _ = db.for_each_path(&[b"many"], &mut |_k, _b, _v| true);
        }
    }

    #[test]
    fn torn_newest_transaction_falls_back_to_previous_meta() {
        // Two commits: the second extends the file, then
        // simulate power loss tearing it — meta flipped
        // but the file truncated back below the newest
        // high-water (with a partial trailing page).
        let image = fresh_image(PAGE_SIZE);
        let db = Db::from_bytes(Arc::from(image.clone())).unwrap();
        let (db, image, _) = commit(&db, &image, |tx| {
            tx.put_path(&[b"b"], b"k", b"old").unwrap();
        });
        let old_len = image.len();
        let old_txid = db.meta().txid;
        let (db, image, _) = commit(&db, &image, |tx| {
            for i in 0..500u32 {
                tx.put_path(
                    &[b"b"],
                    format!("key-{i:04}").as_bytes(),
                    vec![b'x'; 200].as_slice(),
                )
                .unwrap();
            }
        });
        assert!(image.len() > old_len, "second commit extends");
        assert_eq!(db.meta().txid, old_txid + 1);
        // Tear: keep the flipped meta, truncate the data.
        let mut torn = image.clone();
        torn.truncate(old_len + PAGE_SIZE / 2);
        let db = Db::from_bytes(Arc::from(torn)).unwrap();
        assert_eq!(db.meta().txid, old_txid);
        assert!(db.meta_fallback().is_some(), "fallback is reported");
        assert_eq!(db.get_path(&[b"b"], b"k").unwrap().unwrap(), b"old");
        // A healthy image reports no fallback.
        let db = Db::from_bytes(Arc::from(image)).unwrap();
        assert!(db.meta_fallback().is_none());
    }

    #[test]
    fn batch80_torn_root_and_freelist_keep_the_last_good_transaction() {
        for size in [1024, 2048, 4096, 16384, 65536] {
            let image = fresh_image(size);
            let db = Db::from_bytes(Arc::from(image.clone())).unwrap();
            let (old, image, _) = commit(&db, &image, |tx| {
                tx.put_path(&[b"selected"], b"group", b"old").unwrap();
            });
            let (latest, image, _) = commit(&old, &image, |tx| {
                tx.put_path(&[b"selected"], b"group", b"new").unwrap();
            });
            let meta = latest.meta();
            let root = meta.root as usize * size;
            let list = meta.freelist as usize * size;
            for fault in 0..7 {
                let mut damaged = image.clone();
                match fault {
                    0 => damaged[root] ^= 1,
                    1 => damaged[list + 8] = 0,
                    2 => damaged[root + 10..root + 12].fill(0xff),
                    3 => damaged[list + 10..list + 20].fill(0xff),
                    4 | 5 => {
                        let page = if fault == 4 { meta.root } else { meta.freelist };
                        damaged[list + 10..list + 12].copy_from_slice(&1u16.to_le_bytes());
                        damaged[list + HEADER..list + HEADER + 8]
                            .copy_from_slice(&page.to_le_bytes());
                    }
                    _ => damaged[size + HEADER + 56] ^= 1,
                }
                let recovered = Db::from_bytes(Arc::from(damaged.clone())).unwrap();
                assert_eq!(recovered.meta(), old.meta(), "{size} fault={fault}");
                assert!(recovered.meta_fallback().is_some());
                assert_eq!(
                    recovered
                        .get_path(&[b"selected"], b"group")
                        .unwrap()
                        .unwrap(),
                    b"old"
                );
                let (next, _, _) = commit(&recovered, &damaged, |tx| {
                    tx.put_path(&[b"selected"], b"group", b"next").unwrap();
                });
                assert!(next.meta_fallback().is_none());
                assert_eq!(
                    next.get_path(&[b"selected"], b"group").unwrap().unwrap(),
                    b"next"
                );
            }
            // Slot zero torn. Discover slot one at its actual offset.
            let mut damaged = image;
            damaged[0] = b'{';
            let db = Db::from_bytes(Arc::from(damaged.clone())).unwrap();
            assert_eq!(db.meta(), meta);
            assert!(db.meta_fallback().is_some());
            damaged[size + HEADER + 56] ^= 1;
            assert!(Db::from_bytes(Arc::from(damaged)).is_err());
        }
    }

    #[test]
    fn go_bbolt_fixture_opens_reads_and_commits() {
        // Real file written by Go sagernet/bbolt with the
        // official cache.go open shape (NoFreelistSync);
        // regenerate with scripts/gen_bbolt_fixture.go.
        // This is the Go -> Rust direction of the format
        // contract; the reverse direction was verified by
        // opening a Rust-committed image (dumped via
        // BBOLT_DUMP_PATH) with the same Go library.
        let image: &[u8] = include_bytes!("../tests/fixtures/go_bbolt_cache.db");
        let db = Db::from_bytes(Arc::from(image)).unwrap();
        assert_eq!(db.meta().page_size, 4096);
        assert_eq!(db.meta().txid, 3);
        assert!(db.meta_fallback().is_none());
        assert_eq!(
            db.get_path(&[b"selected"], b"group-a").unwrap().unwrap(),
            b"node-1"
        );
        assert_eq!(
            db.get_path(&[b"mode"], b"clash_mode").unwrap().unwrap(),
            b"Rule"
        );
        assert_eq!(
            db.get_path(&[b"fakeip_address"], &[198, 18, 0, 1])
                .unwrap()
                .unwrap(),
            b"example.com"
        );
        assert_eq!(
            db.get_path(&[b"outer", b"inner"], b"k").unwrap().unwrap(),
            b"v"
        );
        assert_eq!(
            db.get_path(&[b"unknown_bucket"], b"keep").unwrap().unwrap(),
            b"me"
        );
        let mut count = 0u32;
        db.for_each_path(&[b"many"], &mut |key, is_bucket, value| {
            assert!(!is_bucket);
            assert_eq!(key, format!("key-{count:06}").as_bytes());
            assert_eq!(
                value,
                format!("value-{count:06}-{}", "x".repeat(80)).as_bytes()
            );
            count += 1;
            true
        })
        .unwrap();
        assert_eq!(count, 600);
        // Commit on top of the Go file (first commit here
        // writes a synced freelist), then re-read.
        let (db, image, _) = commit(&db, image, |tx| {
            tx.put_path(&[b"selected"], b"group-a", b"node-2").unwrap();
        });
        assert_eq!(
            db.get_path(&[b"selected"], b"group-a").unwrap().unwrap(),
            b"node-2"
        );
        assert_eq!(
            db.get_path(&[b"unknown_bucket"], b"keep").unwrap().unwrap(),
            b"me"
        );
        if let Ok(path) = std::env::var("BBOLT_DUMP_PATH") {
            std::fs::write(path, &image).unwrap();
        }
    }

    #[test]
    fn legacy_and_foreign_page_size_files_stay_compatible() {
        // Legacy whole-tree image (crate::bbolt::serialize,
        // the pre-batch-2 writer shape): lazy open + tx
        // commit + legacy parse round-trip.
        let mut root = crate::bbolt::Bucket::default();
        root.bucket_mut(b"selected")
            .put(b"sel".to_vec(), b"node-a".to_vec());
        let many = root.bucket_mut(b"many");
        for i in 0..3000u32 {
            many.put(
                format!("key-{i:05}").into_bytes(),
                format!("value-{i}").into_bytes(),
            );
        }
        let image = crate::bbolt::serialize(&root, 3);
        let db = Db::from_bytes(Arc::from(image.clone())).unwrap();
        assert_eq!(
            db.get_path(&[b"selected"], b"sel").unwrap().unwrap(),
            b"node-a"
        );
        let (db, _image, stats) = commit(&db, &image, |tx| {
            tx.put_path(&[b"selected"], b"sel", b"node-b").unwrap();
        });
        assert!(stats.written_pages <= 10);
        assert_eq!(
            db.get_path(&[b"selected"], b"sel").unwrap().unwrap(),
            b"node-b"
        );

        // Foreign page size (16KiB, as an official kernel
        // on a 16K-page device writes): preserved, not
        // migrated; legacy parser reads the result.
        let image = fresh_image(16384);
        let db = Db::from_bytes(Arc::from(image.clone())).unwrap();
        assert_eq!(db.meta().page_size, 16384);
        let (db, image, _stats) = commit(&db, &image, |tx| {
            for i in 0..500u32 {
                tx.put_path(&[b"many"], format!("key-{i:05}").as_bytes(), &[3u8; 200])
                    .unwrap();
            }
        });
        assert_eq!(db.meta().page_size, 16384);
        assert_eq!(image.len() % 16384, 0);
        assert_eq!(
            db.get_path(&[b"many"], b"key-00499")
                .unwrap()
                .unwrap()
                .len(),
            200
        );
    }

    #[test]
    fn no_freelist_sync_file_opens_and_commits() {
        // Official shape: meta.freelist = pgidNoFreelist.
        let (db, mut image) = big_db(2_000);
        let meta = db.meta();
        for index in 0..2usize {
            let base = index * PAGE_SIZE;
            let txid = u64_at(&image, base + HEADER + 48).unwrap();
            let freelist = if txid == meta.txid {
                NO_FREELIST
            } else {
                meta.freelist
            };
            image[base + HEADER + 32..base + HEADER + 40].copy_from_slice(&freelist.to_le_bytes());
            let checksum = fnv64a(&image[base + HEADER..base + HEADER + 56]);
            image[base + HEADER + 56..base + HEADER + 64].copy_from_slice(&checksum.to_le_bytes());
        }
        let db = Db::from_bytes(Arc::from(image.clone())).unwrap();
        assert!(db.get_path(&[b"many"], b"key-001999").unwrap().is_some());
        // First commit writes a synced freelist again and
        // reuses reconstructed free pages (file does not
        // need to grow for one small put if free pages
        // exist; at minimum it stays valid).
        let (db, _image, _stats) = commit(&db, &image, |tx| {
            tx.put_path(&[b"many"], b"key-000001", b"changed").unwrap();
        });
        assert_ne!(db.meta().freelist, NO_FREELIST);
    }

    #[test]
    fn inline_bucket_grows_shrinks_and_deletes() {
        let image = fresh_image(PAGE_SIZE);
        let db = Db::from_bytes(Arc::from(image.clone())).unwrap();
        let (db, image, _) = commit(&db, &image, |tx| {
            tx.put_path(&[b"small"], b"a", b"1").unwrap();
        });
        // Grow past inlineable, then shrink back.
        let (db, image, _) = commit(&db, &image, |tx| {
            for i in 0..200u32 {
                tx.put_path(&[b"small"], format!("k{i:04}").as_bytes(), &[9u8; 60])
                    .unwrap();
            }
        });
        let (db, image, _) = commit(&db, &image, |tx| {
            for i in 0..200u32 {
                tx.delete_path(&[b"small"], format!("k{i:04}").as_bytes())
                    .unwrap();
            }
        });
        assert_eq!(db.get_path(&[b"small"], b"a").unwrap().unwrap(), b"1");
        // Nested buckets + delete-bucket page recycling:
        // repeated create/fill/delete must not grow the
        // file without bound.
        let (mut db, mut image) = (db, image);
        let mut max_len = image.len();
        for _round in 0..10 {
            let (next_db, next_image, _) = commit(&db, &image, |tx| {
                for i in 0..500u32 {
                    tx.put_path(
                        &[b"ns", b"inner"],
                        format!("key-{i:05}").as_bytes(),
                        &[5u8; 100],
                    )
                    .unwrap();
                }
            });
            db = next_db;
            image = next_image;
            max_len = max_len.max(image.len());
            let (next_db, next_image, _) = commit(&db, &image, |tx| {
                assert!(tx.delete_bucket_path(&[b"ns"]).unwrap());
            });
            db = next_db;
            image = next_image;
        }
        assert!(
            max_len <= 80 * PAGE_SIZE,
            "file grew to {max_len} bytes over create/delete cycles"
        );
        assert!(!db.bucket_exists(&[b"ns"]).unwrap());
    }

    #[test]
    fn rollback_by_drop_writes_nothing() {
        let (db, image) = big_db(100);
        let txid = db.meta().txid;
        let mut tx = db.begin_write();
        tx.put_path(&[b"many"], b"key-000001", b"rolled-back")
            .unwrap();
        drop(tx);
        // Snapshot unchanged; a later tx still commits
        // against the same base.
        assert_eq!(db.meta().txid, txid);
        let (db, _image, _) = commit(&db, &image, |tx| {
            tx.put_path(&[b"many"], b"key-000002", b"committed")
                .unwrap();
        });
        assert!(db
            .get_path(&[b"many"], b"key-000001")
            .unwrap()
            .unwrap()
            .starts_with(b"value-000001-"));
        assert_eq!(
            db.get_path(&[b"many"], b"key-000002").unwrap().unwrap(),
            b"committed"
        );
    }
}
