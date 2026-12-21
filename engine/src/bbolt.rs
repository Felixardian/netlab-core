//! bbolt file-format engine for `cache_file` (official
//! `experimental/cachefile/cache.go` opens cache.db with
//! `github.com/sagernet/bbolt`, NoFreelistSync, 1s lock
//! timeout). Meta pages, freelist page, branch/leaf B+tree
//! pages with overflow, and inline buckets (read and write:
//! a bucket whose single leaf fits pageSize/4 and holds no
//! sub-bucket is stored inline, bbolt `inlineable()`).
//! Commits are copy-on-write transactions like bbolt's:
//! `plan_commit` allocates the new tree only from pages the
//! previous transaction already freed (its freelist) or by
//! extending the file, writes a new freelist naming the old
//! tree's pages, and flips the alternate meta page last, so
//! a crash before the meta write leaves the previous
//! transaction fully readable. The caller applies the plan
//! through an mmap on unix (data pages, msync, meta page,
//! msync) and through positioned writes with the same
//! ordering elsewhere. A cache.db written here is readable
//! by the official kernel and vice versa; unknown
//! buckets/keys from the official kernel are preserved.
//!
//! Format reference (bbolt `internal/common`): page header
//! {id u64, flags u16, count u16, overflow u32}; meta
//! {magic 0xED0CDAED, version 2, pageSize, flags, root bucket
//! {root pgid, sequence}, freelist pgid, high-water pgid,
//! txid, fnv64a checksum over the preceding meta bytes};
//! leaf element {flags, pos, ksize, vsize} and branch element
//! {pos, ksize, pgid} with `pos` relative to the element
//! itself; bucket values are {root pgid, sequence} followed
//! by an inline leaf page when root == 0. All integers are
//! little-endian (the format is host-endian; every platform
//! sing-box ships on is little-endian).
//!
//! Deviations: the bucket tree is held in memory (no mmap
//! read path / zero-copy values, no concurrent read
//! transactions); each commit rewrites the whole tree into
//! CoW pages instead of only the dirty path, so write
//! amplification is higher than bbolt's though crash
//! atomicity and the on-disk format match. Files whose
//! page size is not 4096 (official uses the OS page size,
//! e.g. 16KiB on some Android devices) are migrated by one
//! whole-file rewrite at 4096 on first save, which the
//! official reader accepts. The freelist is always synced
//! (official cache.go sets NoFreelistSync and reconstructs
//! it by scanning; a synced freelist is readable either
//! way).

use std::collections::{BTreeMap, BTreeSet};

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

type LeafItem = (Vec<u8>, u32, Vec<u8>);

/// One bucket: sorted entries, each either a value or a
/// sub-bucket. Keys must be non-empty (bbolt invariant).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bucket {
    pub entries: BTreeMap<Vec<u8>, Entry>,
    pub sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Value(Vec<u8>),
    Bucket(Bucket),
}

impl Bucket {
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        match self.entries.get(key) {
            Some(Entry::Value(value)) => Some(value),
            _ => None,
        }
    }

    pub fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.entries.insert(key, Entry::Value(value));
    }

    pub fn delete(&mut self, key: &[u8]) {
        self.entries.remove(key);
    }

    pub fn bucket(&self, key: &[u8]) -> Option<&Bucket> {
        match self.entries.get(key) {
            Some(Entry::Bucket(bucket)) => Some(bucket),
            _ => None,
        }
    }

    pub fn bucket_mut(&mut self, key: &[u8]) -> &mut Bucket {
        let entry = self
            .entries
            .entry(key.to_vec())
            .or_insert_with(|| Entry::Bucket(Bucket::default()));
        if !matches!(entry, Entry::Bucket(_)) {
            *entry = Entry::Bucket(Bucket::default());
        }
        match entry {
            Entry::Bucket(bucket) => bucket,
            Entry::Value(_) => unreachable!(),
        }
    }

    pub fn delete_bucket(&mut self, key: &[u8]) {
        self.entries.remove(key);
    }
}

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

struct Meta {
    page_size: usize,
    root: u64,
    root_sequence: u64,
    freelist: u64,
    high_water: u64,
    txid: u64,
}

/// What `plan_commit` needs to know about the previous
/// transaction in an existing file.
#[derive(Debug, Clone)]
pub struct DbInfo {
    pub page_size: usize,
    pub txid: u64,
    pub root: u64,
    pub freelist: u64,
    pub high_water: u64,
    /// Pages named by the previous freelist (allocatable).
    pub free_pages: Vec<u64>,
    /// Pages reachable from the previous root/freelist/metas.
    pub used_pages: BTreeSet<u64>,
}

fn parse_meta(data: &[u8], page: usize, page_size: usize) -> Option<Meta> {
    let base = page.checked_mul(page_size)?;
    if u64_at(data, base)? != page as u64 {
        return None;
    }
    if u16_at(data, base + 8)? != META_FLAG {
        return None;
    }
    let meta = base + HEADER;
    if u32_at(data, meta)? != MAGIC || u32_at(data, meta + 4)? != VERSION {
        return None;
    }
    let stored_page_size = u32_at(data, meta + 8)? as usize;
    if stored_page_size < 1024 || !stored_page_size.is_power_of_two() {
        return None;
    }
    let checksum = u64_at(data, meta + 56)?;
    if fnv64a(data.get(meta..meta + 56)?) != checksum {
        return None;
    }
    Some(Meta {
        page_size: stored_page_size,
        root: u64_at(data, meta + 16)?,
        root_sequence: u64_at(data, meta + 24)?,
        freelist: u64_at(data, meta + 32)?,
        high_water: u64_at(data, meta + 40)?,
        txid: u64_at(data, meta + 48)?,
    })
}

/// Parse a whole bbolt file into its root bucket. Any
/// structural problem is an error (the caller resets the
/// cache, like official `start()` on ErrInvalid/ErrChecksum/
/// ErrVersionMismatch).
pub fn parse(data: &[u8]) -> Result<Bucket, String> {
    Ok(parse_with_info(data)?.0)
}

/// `parse` plus the previous-transaction metadata
/// `plan_commit` allocates against.
pub fn parse_with_info(data: &[u8]) -> Result<(Bucket, DbInfo), String> {
    if data.len() < 2 * 1024 {
        return Err("invalid database".into());
    }
    // The page size lives in the meta; probe with the first
    // meta at offset 0 (its own page size field), then verify
    // both metas with that size. Meta 0 always starts at 0.
    let probe = parse_meta(data, 0, PAGE_SIZE).or({
        // pageSize may exceed our probe stride only for the
        // checksum window, which is inside page 0 either way.
        None
    });
    let mut metas: Vec<Meta> = Vec::new();
    if let Some(meta) = probe {
        let page_size = meta.page_size;
        metas.push(meta);
        if let Some(second) = parse_meta(data, 1, page_size) {
            if second.page_size == page_size {
                metas.push(second);
            }
        }
    } else if let Some(second) = parse_meta(data, 1, PAGE_SIZE) {
        // Meta 0 torn/corrupt: meta 1 sits at page_size, which
        // we do not know yet; try the common sizes.
        metas.push(second);
    } else {
        for page_size in [4096usize, 8192, 16384, 32768, 65536] {
            if let Some(meta) = parse_meta(data, 1, page_size) {
                metas.push(meta);
                break;
            }
        }
    }
    let meta = metas
        .into_iter()
        .max_by_key(|meta| meta.txid)
        .ok_or_else(|| "invalid database".to_string())?;
    if !data.len().is_multiple_of(meta.page_size) {
        return Err("invalid database: truncated".into());
    }
    let mut reader = Reader {
        data,
        page_size: meta.page_size,
        depth: 0,
        used: BTreeSet::from([0, 1]),
    };
    let mut root = reader.read_bucket_pages(meta.root)?;
    root.sequence = meta.root_sequence;
    // Freelist (bbolt freelist.read): count ids follow the
    // header; count == 0xFFFF means the first id is the real
    // count. pgidNoFreelist (u64::MAX, NoFreelistSync files
    // the official kernel wrote) means reconstruct by
    // complement of the used set below high-water.
    let mut free_pages: Vec<u64> = Vec::new();
    if meta.freelist != u64::MAX && meta.freelist >= 2 {
        if let Ok(page) = reader.page(meta.freelist) {
            let page = page.to_vec();
            if u16_at(&page, 8) == Some(FREELIST_FLAG) {
                let count = u16_at(&page, 10).unwrap_or(0) as usize;
                let (count, first) = if count == 0xFFFF {
                    (u64_at(&page, HEADER).unwrap_or(0) as usize, 1)
                } else {
                    (count, 0)
                };
                for i in 0..count {
                    if let Some(id) = u64_at(&page, HEADER + (first + i) * 8) {
                        free_pages.push(id);
                    }
                }
            }
        }
    }
    if meta.freelist == u64::MAX {
        free_pages = (2..meta.high_water)
            .filter(|id| !reader.used.contains(id))
            .collect();
    }
    let info = DbInfo {
        page_size: meta.page_size,
        txid: meta.txid,
        root: meta.root,
        freelist: meta.freelist,
        high_water: meta.high_water,
        free_pages,
        used_pages: reader.used,
    };
    Ok((root, info))
}

struct Reader<'a> {
    data: &'a [u8],
    page_size: usize,
    depth: usize,
    used: BTreeSet<u64>,
}

impl Reader<'_> {
    fn page(&mut self, id: u64) -> Result<&[u8], String> {
        let base = (id as usize)
            .checked_mul(self.page_size)
            .ok_or_else(|| "invalid page id".to_string())?;
        let header = self
            .data
            .get(base..base + HEADER)
            .ok_or_else(|| "page out of bounds".to_string())?;
        if u64_at(header, 0) != Some(id) {
            return Err("page id mismatch".into());
        }
        let overflow = u32_at(header, 12).unwrap_or(0) as usize;
        for used in id..=id + overflow as u64 {
            self.used.insert(used);
        }
        let end = base + (overflow + 1) * self.page_size;
        self.data
            .get(base..end)
            .ok_or_else(|| "page overflow out of bounds".to_string())
    }

    fn read_bucket_pages(&mut self, root: u64) -> Result<Bucket, String> {
        self.depth += 1;
        if self.depth > 64 {
            return Err("bucket nesting too deep".into());
        }
        let result = self.read_page_tree(root);
        self.depth -= 1;
        result
    }

    fn read_page_tree(&mut self, id: u64) -> Result<Bucket, String> {
        let page = self.page(id)?.to_vec();
        let flags = u16_at(&page, 8).unwrap_or(0);
        let count = u16_at(&page, 10).unwrap_or(0) as usize;
        let mut bucket = Bucket::default();
        match flags {
            LEAF_FLAG => {
                for i in 0..count {
                    let elem = HEADER + i * ELEM;
                    let elem_flags = u32_at(&page, elem).ok_or("leaf element truncated")?;
                    let pos = u32_at(&page, elem + 4).ok_or("leaf element truncated")? as usize;
                    let ksize = u32_at(&page, elem + 8).ok_or("leaf element truncated")? as usize;
                    let vsize = u32_at(&page, elem + 12).ok_or("leaf element truncated")? as usize;
                    let start = elem + pos;
                    let key = page
                        .get(start..start + ksize)
                        .ok_or("leaf key out of bounds")?
                        .to_vec();
                    if key.is_empty() {
                        return Err("zero-length key".into());
                    }
                    let value = page
                        .get(start + ksize..start + ksize + vsize)
                        .ok_or("leaf value out of bounds")?
                        .to_vec();
                    if elem_flags & BUCKET_LEAF_FLAG != 0 {
                        bucket
                            .entries
                            .insert(key, Entry::Bucket(self.read_bucket_value(&value)?));
                    } else {
                        bucket.entries.insert(key, Entry::Value(value));
                    }
                }
                Ok(bucket)
            }
            BRANCH_FLAG => {
                if count == 0 {
                    return Err("empty branch page".into());
                }
                for i in 0..count {
                    let elem = HEADER + i * ELEM;
                    let child = u64_at(&page, elem + 8).ok_or("branch element truncated")?;
                    let sub = self.read_page_tree(child)?;
                    bucket.entries.extend(sub.entries);
                }
                Ok(bucket)
            }
            _ => Err(format!("unexpected page flags {flags:#x}")),
        }
    }

    fn read_bucket_value(&mut self, value: &[u8]) -> Result<Bucket, String> {
        if value.len() < HEADER {
            return Err("bucket header truncated".into());
        }
        let root = u64_at(value, 0).unwrap_or(0);
        let sequence = u64_at(value, 8).unwrap_or(0);
        let mut bucket = if root == 0 {
            // Inline bucket: a leaf page follows the header.
            self.depth += 1;
            if self.depth > 64 {
                return Err("bucket nesting too deep".into());
            }
            let inline = &value[HEADER..];
            let result = self.read_inline_leaf(inline);
            self.depth -= 1;
            result?
        } else {
            self.read_bucket_pages(root)?
        };
        bucket.sequence = sequence;
        Ok(bucket)
    }

    fn read_inline_leaf(&mut self, page: &[u8]) -> Result<Bucket, String> {
        if page.len() < HEADER || u16_at(page, 8) != Some(LEAF_FLAG) {
            return Err("inline bucket is not a leaf page".into());
        }
        let count = u16_at(page, 10).unwrap_or(0) as usize;
        let mut bucket = Bucket::default();
        for i in 0..count {
            let elem = HEADER + i * ELEM;
            let elem_flags = u32_at(page, elem).ok_or("leaf element truncated")?;
            let pos = u32_at(page, elem + 4).ok_or("leaf element truncated")? as usize;
            let ksize = u32_at(page, elem + 8).ok_or("leaf element truncated")? as usize;
            let vsize = u32_at(page, elem + 12).ok_or("leaf element truncated")? as usize;
            let start = elem + pos;
            let key = page
                .get(start..start + ksize)
                .ok_or("leaf key out of bounds")?
                .to_vec();
            if key.is_empty() {
                return Err("zero-length key".into());
            }
            let value = page
                .get(start + ksize..start + ksize + vsize)
                .ok_or("leaf value out of bounds")?
                .to_vec();
            if elem_flags & BUCKET_LEAF_FLAG != 0 {
                bucket
                    .entries
                    .insert(key, Entry::Bucket(self.read_bucket_value(&value)?));
            } else {
                bucket.entries.insert(key, Entry::Value(value));
            }
        }
        Ok(bucket)
    }
}

/// Serialize the root bucket as a complete fresh bbolt
/// file with the given txid (both metas written, the older
/// one at txid-1). Used for new/reset/migrated files;
/// steady-state saves go through `plan_commit`.
pub fn serialize(root: &Bucket, txid: u64) -> Vec<u8> {
    let mut sink = PageSink::fresh();
    let root_page = sink.write_bucket(root, true);
    let high_water = sink.high_water;
    sink.set_page(2, page_bytes(2, FREELIST_FLAG, 0, &[]));
    for index in 0..2usize {
        let this_txid = if (txid % 2) as usize == index {
            txid
        } else {
            txid.saturating_sub(1)
        };
        sink.set_page(
            index as u64,
            meta_page(
                index as u64,
                root_page,
                root.sequence,
                2,
                high_water,
                this_txid,
            ),
        );
    }
    sink.image(&[])
}

/// One copy-on-write transaction against the previous file
/// image (`None`/invalid/foreign page size = fresh file).
/// `writes` are the data/freelist pages; `meta_write` must
/// be applied (and synced) only after them — until then the
/// previous meta still describes a fully readable database,
/// which is bbolt's crash-atomicity contract. `image` is
/// the complete resulting file (for fingerprinting and the
/// non-mmap apply path).
pub struct CommitPlan {
    pub txid: u64,
    pub writes: Vec<(u64, Vec<u8>)>,
    pub meta_write: (u64, Vec<u8>),
    pub image: Vec<u8>,
}

pub fn plan_commit(previous: Option<&[u8]>, root: &Bucket) -> CommitPlan {
    let previous = previous.filter(|bytes| !bytes.is_empty());
    let info = previous.and_then(|bytes| parse_with_info(bytes).ok().map(|(_, info)| info));
    let (Some(previous), Some(info)) = (previous, info) else {
        return fresh_plan(root, 1);
    };
    if info.page_size != PAGE_SIZE
        || info.high_water < 4
        || (info.high_water as usize) * PAGE_SIZE > previous.len()
    {
        // Foreign page size or inconsistent high-water:
        // one whole-file migration rewrite at 4096 (the
        // official reader accepts any page size), keeping
        // the txid monotonic.
        return fresh_plan(root, info.txid + 1);
    }
    let free: BTreeSet<u64> = info
        .free_pages
        .iter()
        .copied()
        .filter(|id| *id >= 2 && *id < info.high_water && !info.used_pages.contains(id))
        .collect();
    let mut sink = PageSink {
        pages: BTreeMap::new(),
        free,
        high_water: info.high_water,
    };
    let root_page = sink.write_bucket(root, true);
    // Reserve the freelist run first (sized for the worst
    // case, every page below high-water free), then name
    // every page the new transaction does not reference:
    // the old tree, the old freelist page, and unused free
    // pages. The next commit allocates from exactly these.
    let freelist_pages = (HEADER + 8 * (sink.high_water as usize + 1)).div_ceil(PAGE_SIZE);
    let freelist_page = sink.alloc_run(freelist_pages);
    let new_free: Vec<u64> = (2..sink.high_water)
        .filter(|id| {
            !sink.pages.contains_key(id)
                && !(*id >= freelist_page && *id < freelist_page + freelist_pages as u64)
        })
        .collect();
    sink.set_page(
        freelist_page,
        freelist_bytes(freelist_page, &new_free, freelist_pages),
    );
    let txid = info.txid + 1;
    let meta_id = txid % 2;
    let meta = meta_page(
        meta_id,
        root_page,
        root.sequence,
        freelist_page,
        sink.high_water,
        txid,
    );
    let writes: Vec<(u64, Vec<u8>)> = sink
        .pages
        .iter()
        .map(|(id, chunk)| (id * PAGE_SIZE as u64, chunk.clone()))
        .collect();
    let mut image = sink.image(&previous[..info.high_water as usize * PAGE_SIZE]);
    let meta_offset = meta_id * PAGE_SIZE as u64;
    image[meta_offset as usize..meta_offset as usize + PAGE_SIZE].copy_from_slice(&meta);
    CommitPlan {
        txid,
        writes,
        meta_write: (meta_offset, meta),
        image,
    }
}

fn fresh_plan(root: &Bucket, txid: u64) -> CommitPlan {
    let image = serialize(root, txid);
    let meta_id = txid % 2;
    let meta_offset = meta_id * PAGE_SIZE as u64;
    let meta = image[meta_offset as usize..meta_offset as usize + PAGE_SIZE].to_vec();
    let writes = image
        .chunks(PAGE_SIZE)
        .enumerate()
        .filter(|(id, _)| *id as u64 != meta_id)
        .map(|(id, chunk)| (id as u64 * PAGE_SIZE as u64, chunk.to_vec()))
        .collect();
    CommitPlan {
        txid,
        writes,
        meta_write: (meta_offset, meta),
        image,
    }
}

fn freelist_bytes(id: u64, free: &[u64], pages: usize) -> Vec<u8> {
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
    let mut bytes = page_bytes(id, FREELIST_FLAG, count, &body);
    bytes.resize(pages * PAGE_SIZE, 0);
    // page_bytes sized the overflow from the body; the run
    // may be larger (worst-case reservation), so restate it.
    bytes[12..16].copy_from_slice(&((pages - 1) as u32).to_le_bytes());
    bytes
}

fn page_bytes(id: u64, flags: u16, count: u16, body: &[u8]) -> Vec<u8> {
    let total = HEADER + body.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let mut page = vec![0u8; pages * PAGE_SIZE];
    page[0..8].copy_from_slice(&id.to_le_bytes());
    page[8..10].copy_from_slice(&flags.to_le_bytes());
    page[10..12].copy_from_slice(&count.to_le_bytes());
    page[12..16].copy_from_slice(&((pages - 1) as u32).to_le_bytes());
    page[HEADER..HEADER + body.len()].copy_from_slice(body);
    page
}

fn meta_page(
    id: u64,
    root: u64,
    root_sequence: u64,
    freelist: u64,
    high_water: u64,
    txid: u64,
) -> Vec<u8> {
    let mut meta = [0u8; 64];
    meta[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    meta[4..8].copy_from_slice(&VERSION.to_le_bytes());
    meta[8..12].copy_from_slice(&(PAGE_SIZE as u32).to_le_bytes());
    // flags at 12: 0
    meta[16..24].copy_from_slice(&root.to_le_bytes());
    meta[24..32].copy_from_slice(&root_sequence.to_le_bytes());
    meta[32..40].copy_from_slice(&freelist.to_le_bytes());
    meta[40..48].copy_from_slice(&high_water.to_le_bytes());
    meta[48..56].copy_from_slice(&txid.to_le_bytes());
    let checksum = fnv64a(&meta[..56]);
    meta[56..64].copy_from_slice(&checksum.to_le_bytes());
    page_bytes(id, META_FLAG, 0, &meta)
}

/// Page allocator + dirty-page set for one transaction.
/// Allocation takes contiguous runs (overflow pages must be
/// contiguous) from the previous freelist first, then
/// extends the high-water mark — never a page the previous
/// transaction still references.
struct PageSink {
    pages: BTreeMap<u64, Vec<u8>>,
    free: BTreeSet<u64>,
    high_water: u64,
}

enum BucketRef {
    Page(u64),
    /// Inline bucket value: header {0, sequence} + leaf page.
    Inline(Vec<u8>),
}

impl PageSink {
    fn fresh() -> Self {
        Self {
            pages: BTreeMap::new(),
            free: BTreeSet::new(),
            high_water: 3,
        }
    }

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

    /// Store a (possibly overflowing) page run at its id:
    /// each PAGE_SIZE chunk is one physical page.
    fn set_page(&mut self, id: u64, bytes: Vec<u8>) {
        debug_assert_eq!(bytes.len() % PAGE_SIZE, 0);
        for (i, chunk) in bytes.chunks(PAGE_SIZE).enumerate() {
            self.pages.insert(id + i as u64, chunk.to_vec());
            self.free.remove(&(id + i as u64));
        }
        self.high_water = self.high_water.max(id + (bytes.len() / PAGE_SIZE) as u64);
    }

    /// Full file image: `base` (previous image, may be
    /// empty) with this sink's pages applied, sized to the
    /// high-water mark.
    fn image(&self, base: &[u8]) -> Vec<u8> {
        let mut image = vec![0u8; self.high_water as usize * PAGE_SIZE];
        let keep = base.len().min(image.len());
        image[..keep].copy_from_slice(&base[..keep]);
        for (id, chunk) in &self.pages {
            let offset = *id as usize * PAGE_SIZE;
            image[offset..offset + PAGE_SIZE].copy_from_slice(chunk);
        }
        image
    }

    /// Write one bucket's B+tree. Small buckets with no
    /// sub-bucket are inlined into the parent leaf (bbolt
    /// `inlineable`: single leaf, size <= pageSize/4); the
    /// root bucket is never inline.
    fn write_bucket(&mut self, bucket: &Bucket, is_root: bool) -> u64 {
        match self.write_bucket_ref(bucket, is_root) {
            BucketRef::Page(id) => id,
            BucketRef::Inline(_) => unreachable!("root bucket is never inline"),
        }
    }

    fn write_bucket_ref(&mut self, bucket: &Bucket, is_root: bool) -> BucketRef {
        // Materialize leaf entries first: sub-buckets recurse
        // so their root page ids / inline values are known.
        let mut items: Vec<LeafItem> = Vec::with_capacity(bucket.entries.len());
        let mut has_sub_bucket = false;
        for (key, entry) in &bucket.entries {
            match entry {
                Entry::Value(value) => items.push((key.clone(), 0, value.clone())),
                Entry::Bucket(sub) => {
                    has_sub_bucket = true;
                    let value = match self.write_bucket_ref(sub, false) {
                        BucketRef::Page(sub_root) => {
                            let mut header = Vec::with_capacity(HEADER);
                            header.extend_from_slice(&sub_root.to_le_bytes());
                            header.extend_from_slice(&sub.sequence.to_le_bytes());
                            header
                        }
                        BucketRef::Inline(value) => value,
                    };
                    items.push((key.clone(), BUCKET_LEAF_FLAG, value));
                }
            }
        }
        let leaf_size = HEADER
            + items
                .iter()
                .map(|(key, _, value)| ELEM + key.len() + value.len())
                .sum::<usize>();
        if !is_root && !has_sub_bucket && leaf_size <= PAGE_SIZE / 4 {
            // Inline leaf page, trimmed to its exact size
            // (bbolt writes header + elements + data only).
            let leaf = leaf_page(0, &items);
            let mut value = Vec::with_capacity(HEADER + leaf_size);
            value.extend_from_slice(&0u64.to_le_bytes());
            value.extend_from_slice(&bucket.sequence.to_le_bytes());
            value.extend_from_slice(&leaf[..leaf_size]);
            return BucketRef::Inline(value);
        }
        // Pack leaves: a leaf holds items while they fit one
        // page (a single oversized item gets overflow pages).
        let mut leaves: Vec<Vec<LeafItem>> = Vec::new();
        let mut current: Vec<LeafItem> = Vec::new();
        let mut current_size = HEADER;
        for item in items {
            let item_size = ELEM + item.0.len() + item.2.len();
            if !current.is_empty() && current_size + item_size > PAGE_SIZE {
                leaves.push(std::mem::take(&mut current));
                current_size = HEADER;
            }
            current_size += item_size;
            current.push(item);
        }
        if !current.is_empty() || leaves.is_empty() {
            leaves.push(current);
        }
        let mut level: Vec<(Vec<u8>, u64)> = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            let first_key = leaf.first().map(|item| item.0.clone()).unwrap_or_default();
            let bytes = leaf_page(0, &leaf);
            let id = self.alloc_run(bytes.len() / PAGE_SIZE);
            let mut bytes = bytes;
            bytes[0..8].copy_from_slice(&id.to_le_bytes());
            self.set_page(id, bytes);
            level.push((first_key, id));
        }
        // Branch levels until one root page remains.
        while level.len() > 1 {
            let mut branches: Vec<Vec<(Vec<u8>, u64)>> = Vec::new();
            let mut current: Vec<(Vec<u8>, u64)> = Vec::new();
            let mut current_size = HEADER;
            for item in level {
                let item_size = ELEM + item.0.len();
                if current.len() >= 2 && current_size + item_size > PAGE_SIZE {
                    branches.push(std::mem::take(&mut current));
                    current_size = HEADER;
                }
                current_size += item_size;
                current.push(item);
            }
            if !current.is_empty() {
                branches.push(current);
            }
            if branches.len() > 1 {
                if let Some(last) = branches.pop_if(|branch| branch.len() == 1) {
                    let single = last.into_iter().next().unwrap();
                    let prev_size: usize = HEADER
                        + branches
                            .last()
                            .unwrap()
                            .iter()
                            .map(|item| ELEM + item.0.len())
                            .sum::<usize>()
                        + ELEM
                        + single.0.len();
                    if prev_size <= PAGE_SIZE {
                        branches.last_mut().unwrap().push(single);
                    } else {
                        branches.push(vec![single]);
                    }
                }
            }
            level = branches
                .into_iter()
                .map(|branch| {
                    let first_key = branch
                        .first()
                        .map(|item| item.0.clone())
                        .unwrap_or_default();
                    let bytes = branch_page(0, &branch);
                    let id = self.alloc_run(bytes.len() / PAGE_SIZE);
                    let mut bytes = bytes;
                    bytes[0..8].copy_from_slice(&id.to_le_bytes());
                    self.set_page(id, bytes);
                    (first_key, id)
                })
                .collect();
        }
        BucketRef::Page(level[0].1)
    }
}

fn leaf_page(id: u64, items: &[(Vec<u8>, u32, Vec<u8>)]) -> Vec<u8> {
    let mut body = vec![0u8; items.len() * ELEM];
    let mut data: Vec<u8> = Vec::new();
    for (i, (key, flags, value)) in items.iter().enumerate() {
        let elem = i * ELEM;
        // pos is relative to the element start in the page:
        // header + element offset -> data offset.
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
    page_bytes(id, LEAF_FLAG, items.len() as u16, &body)
}

fn branch_page(id: u64, items: &[(Vec<u8>, u64)]) -> Vec<u8> {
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
    page_bytes(id, BRANCH_FLAG, items.len() as u16, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Bucket {
        let mut root = Bucket::default();
        root.put(b"clash_mode".to_vec(), b"placeholder".to_vec());
        root.delete(b"clash_mode");
        let mode = root.bucket_mut(b"clash_mode");
        mode.put(b"default".to_vec(), b"Global".to_vec());
        let selected = root.bucket_mut(b"selected");
        selected.put(b"sel".to_vec(), b"node-a".to_vec());
        selected.put(b"sel2".to_vec(), b"node-b".to_vec());
        let big = root.bucket_mut(b"rule_set");
        big.put(b"big".to_vec(), vec![7u8; 100_000]);
        let many = root.bucket_mut(b"many");
        for i in 0..2000u32 {
            many.put(
                format!("key-{i:05}").into_bytes(),
                format!("value-{i}").into_bytes(),
            );
        }
        let nested = root.bucket_mut(b"\x00cache-id");
        nested
            .bucket_mut(b"dns_cache")
            .bucket_mut(b"local")
            .put(vec![0, 1, b'a', b'.'], vec![0u8; 40]);
        root
    }

    #[test]
    fn roundtrip_tree() {
        let root = sample();
        let bytes = serialize(&root, 3);
        assert_eq!(bytes.len() % PAGE_SIZE, 0);
        let parsed = parse(&bytes).unwrap();
        assert_eq!(parsed, root);
    }

    #[test]
    fn empty_root_roundtrip() {
        let root = Bucket::default();
        let parsed = parse(&serialize(&root, 0)).unwrap();
        assert_eq!(parsed, root);
    }

    #[test]
    fn corrupt_inputs_error() {
        assert!(parse(b"garbage").is_err());
        assert!(parse(&vec![0u8; 8192]).is_err());
        let mut bytes = serialize(&sample(), 2);
        bytes[16] ^= 0xff; // break meta 0 magic/checksum
                           // Meta 1 (txid 1) still validates: official bbolt
                           // falls back the same way.
        assert!(parse(&bytes).is_ok());
        let mut bytes = serialize(&sample(), 2);
        bytes[16] ^= 0xff;
        bytes[PAGE_SIZE + 16] ^= 0xff;
        assert!(parse(&bytes).is_err());
    }

    #[test]
    fn inline_bucket_read() {
        // Hand-build a file whose "selected" bucket is inline,
        // the shape the official kernel writes for small
        // buckets: value = header{0, seq} + leaf page.
        let mut inline_leaf_items = vec![(b"sel".to_vec(), 0u32, b"node-a".to_vec())];
        let leaf = leaf_page(0, &inline_leaf_items);
        inline_leaf_items.clear();
        let mut value = Vec::new();
        value.extend_from_slice(&0u64.to_le_bytes());
        value.extend_from_slice(&5u64.to_le_bytes());
        value.extend_from_slice(&leaf[..HEADER + ELEM + 3 + 6]);
        let mut root = Bucket::default();
        root.entries
            .insert(b"selected".to_vec(), Entry::Value(value.clone()));
        // Serialize with the value marked as a bucket by
        // patching the leaf element flags of the root page:
        // simpler to construct the root leaf manually.
        let root_leaf = leaf_page(3, &[(b"selected".to_vec(), BUCKET_LEAF_FLAG, value)]);
        let mut pages = vec![
            meta_page(0, 3, 0, 2, 4, 0),
            meta_page(1, 3, 0, 2, 4, 1),
            page_bytes(2, FREELIST_FLAG, 0, &[]),
            root_leaf,
        ];
        let bytes = pages.concat();
        pages.clear();
        let parsed = parse(&bytes).unwrap();
        let selected = parsed.bucket(b"selected").unwrap();
        assert_eq!(selected.sequence, 5);
        assert_eq!(selected.get(b"sel"), Some(b"node-a".as_slice()));
    }
    #[test]
    fn small_buckets_written_inline() {
        let mut root = Bucket::default();
        root.bucket_mut(b"selected")
            .put(b"sel".to_vec(), b"node-a".to_vec());
        root.bucket_mut(b"empty");
        // A bucket holding a sub-bucket is never inline, and
        // neither is one whose leaf exceeds pageSize/4.
        root.bucket_mut(b"ns")
            .bucket_mut(b"inner")
            .put(b"k".to_vec(), b"v".to_vec());
        root.bucket_mut(b"big")
            .put(b"k".to_vec(), vec![1u8; PAGE_SIZE / 4]);
        let bytes = serialize(&root, 1);
        let (parsed, info) = parse_with_info(&bytes).unwrap();
        assert_eq!(parsed, root);
        // Root leaf is the only tree page: selected/empty are
        // inline values inside it, ns/big are page-backed.
        // (metas 0,1 + freelist 2 + root + ns + inner-inline
        // parent page + big overflow run)
        assert!(info.used_pages.contains(&info.root));
        // Inline shape check: re-read the root leaf raw and
        // confirm selected's bucket header root pgid is 0.
        let root_page = &bytes[info.root as usize * PAGE_SIZE..];
        let count = u16_at(root_page, 10).unwrap() as usize;
        let mut saw_inline = false;
        for i in 0..count {
            let elem = HEADER + i * ELEM;
            let pos = u32_at(root_page, elem + 4).unwrap() as usize;
            let ksize = u32_at(root_page, elem + 8).unwrap() as usize;
            let key = &root_page[elem + pos..elem + pos + ksize];
            if key == b"selected" {
                let value = &root_page[elem + pos + ksize..];
                assert_eq!(u64_at(value, 0), Some(0), "selected must be inline");
                saw_inline = true;
            }
        }
        assert!(saw_inline);
    }

    #[test]
    fn commit_is_crash_atomic_and_reuses_pages() {
        let mut root = Bucket::default();
        root.bucket_mut(b"selected")
            .put(b"sel".to_vec(), b"node-a".to_vec());
        root.bucket_mut(b"rule_set")
            .put(b"big".to_vec(), vec![7u8; 50_000]);
        let plan = plan_commit(None, &root);
        let mut image = plan.image.clone();
        assert_eq!(parse(&image).unwrap(), root);

        // Second transaction: change values, shrink the big
        // one. Applying only the data writes (crash before
        // the meta flip) must leave the old root readable.
        let old_root = root.clone();
        root.bucket_mut(b"selected")
            .put(b"sel".to_vec(), b"node-b".to_vec());
        root.bucket_mut(b"rule_set")
            .put(b"big".to_vec(), vec![9u8; 10]);
        let plan = plan_commit(Some(&image), &root);
        let mut crashed = image.clone();
        crashed.resize(plan.image.len(), 0);
        for (offset, chunk) in &plan.writes {
            crashed[*offset as usize..*offset as usize + chunk.len()].copy_from_slice(chunk);
        }
        assert_eq!(
            parse(&crashed).unwrap(),
            old_root,
            "pre-meta crash keeps old tx"
        );
        image = plan.image.clone();
        assert_eq!(parse(&image).unwrap(), root);
        let (_, info) = parse_with_info(&image).unwrap();
        assert_eq!(info.txid, plan.txid);
        assert!(!info.free_pages.is_empty(), "old tree pages are freed");

        // Repeated commits reuse freed pages: the file does
        // not grow without bound.
        let mut max_len = image.len();
        for i in 0..30u32 {
            root.bucket_mut(b"selected")
                .put(b"sel".to_vec(), format!("node-{i}").into_bytes());
            root.bucket_mut(b"rule_set")
                .put(b"big".to_vec(), vec![i as u8; 50_000]);
            let plan = plan_commit(Some(&image), &root);
            image = plan.image;
            max_len = max_len.max(image.len());
            assert_eq!(parse(&image).unwrap(), root);
        }
        assert!(
            max_len <= 40 * PAGE_SIZE,
            "file grew to {max_len} bytes over 30 commits"
        );
    }

    #[test]
    fn commit_migrates_foreign_page_size() {
        // Hand-build a 8192-page-size file by padding a 4096
        // image's pages is not valid; instead verify the
        // guard: a truncated/invalid previous image falls
        // back to a fresh plan that still parses.
        let mut root = Bucket::default();
        root.put(b"k".to_vec(), b"v".to_vec());
        let plan = plan_commit(Some(b"garbage previous image"), &root);
        assert_eq!(parse(&plan.image).unwrap(), root);
    }
}
