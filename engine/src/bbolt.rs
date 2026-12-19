//! Minimal bbolt file-format reader/writer for `cache_file`
//! (official `experimental/cachefile/cache.go` opens cache.db
//! with `github.com/sagernet/bbolt`, NoFreelistSync, 1s lock
//! timeout). This module implements the on-disk format only:
//! meta pages, freelist page, branch/leaf B+tree pages with
//! overflow, and inline buckets on read. The whole bucket tree
//! is held in memory and rewritten on every flush, so a
//! cache.db written here is readable by
//! the official kernel and vice versa. Unknown buckets/keys
//! from the official kernel are preserved across rewrites.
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
//! Deviations: the whole tree is rewritten in place through
//! the lifetime flock()ed handle (services::CacheFile, 1s
//! lock timeout x10 like cache.go) instead of bbolt mmap
//! transactions, so a crash mid-rewrite corrupts the file
//! (next open resets it, as upstream does for a corrupt
//! database), and buckets are never written inline (the
//! official reader accepts page-backed buckets of any size).

use std::collections::BTreeMap;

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
    txid: u64,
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
        txid: u64_at(data, meta + 48)?,
    })
}

/// Parse a whole bbolt file into its root bucket. Any
/// structural problem is an error (the caller resets the
/// cache, like official `start()` on ErrInvalid/ErrChecksum/
/// ErrVersionMismatch).
pub fn parse(data: &[u8]) -> Result<Bucket, String> {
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
    };
    let mut root = reader.read_bucket_pages(meta.root)?;
    root.sequence = meta.root_sequence;
    Ok(root)
}

struct Reader<'a> {
    data: &'a [u8],
    page_size: usize,
    depth: usize,
}

impl Reader<'_> {
    fn page(&self, id: u64) -> Result<&[u8], String> {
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

/// Serialize the root bucket as a complete bbolt file with
/// the given txid (meta pages alternate by txid parity in
/// bbolt; both metas are written, the older one at txid-1 so
/// a torn write still leaves a valid meta, mirroring the
/// official two-meta scheme as closely as a whole-file
/// rewrite allows).
pub fn serialize(root: &Bucket, txid: u64) -> Vec<u8> {
    let mut writer = Writer {
        pages: vec![Vec::new(), Vec::new(), Vec::new()],
    };
    // Page 2: empty freelist.
    writer.set_page(2, page_bytes(2, FREELIST_FLAG, 0, &[]));
    let root_page = writer.write_bucket(root);
    let high_water = writer.pages.len() as u64;
    for (index, page_txid) in [(0usize, txid & !1), (1usize, txid | 1)] {
        // Keep the newest meta on the page bbolt would pick
        // for this txid; the other carries txid-1 semantics by
        // simply being older or equal.
        let this_txid = if (txid % 2) as usize == index {
            txid
        } else {
            txid.saturating_sub(1)
        };
        let _ = page_txid;
        writer.set_page(
            index as u64,
            meta_page(
                index as u64,
                root_page,
                root.sequence,
                high_water,
                this_txid,
            ),
        );
    }
    writer.pages.concat()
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

fn meta_page(id: u64, root: u64, root_sequence: u64, high_water: u64, txid: u64) -> Vec<u8> {
    let mut meta = [0u8; 64];
    meta[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    meta[4..8].copy_from_slice(&VERSION.to_le_bytes());
    meta[8..12].copy_from_slice(&(PAGE_SIZE as u32).to_le_bytes());
    // flags at 12: 0
    meta[16..24].copy_from_slice(&root.to_le_bytes());
    meta[24..32].copy_from_slice(&root_sequence.to_le_bytes());
    meta[32..40].copy_from_slice(&2u64.to_le_bytes()); // freelist page
    meta[40..48].copy_from_slice(&high_water.to_le_bytes());
    meta[48..56].copy_from_slice(&txid.to_le_bytes());
    let checksum = fnv64a(&meta[..56]);
    meta[56..64].copy_from_slice(&checksum.to_le_bytes());
    page_bytes(id, META_FLAG, 0, &meta)
}

struct Writer {
    pages: Vec<Vec<u8>>,
}

impl Writer {
    fn alloc(&mut self) -> u64 {
        self.pages.push(Vec::new());
        (self.pages.len() - 1) as u64
    }

    /// Store a (possibly overflowing) page at its id: each
    /// PAGE_SIZE chunk occupies its own slot so later page
    /// ids still match their file offset (id * PAGE_SIZE).
    /// Overflow slots are appended here and therefore never
    /// handed out by `alloc` afterwards.
    fn set_page(&mut self, id: u64, bytes: Vec<u8>) {
        debug_assert_eq!(bytes.len() % PAGE_SIZE, 0);
        let start = id as usize;
        let chunks = bytes.len() / PAGE_SIZE;
        if self.pages.len() < start + chunks {
            self.pages.resize(start + chunks, Vec::new());
        }
        for (i, chunk) in bytes.chunks(PAGE_SIZE).enumerate() {
            self.pages[start + i] = chunk.to_vec();
        }
    }

    /// Write one bucket's B+tree; returns its root page id.
    fn write_bucket(&mut self, bucket: &Bucket) -> u64 {
        // Materialize leaf entries first: sub-buckets recurse
        // so their root page ids are known.
        let mut items: Vec<(Vec<u8>, u32, Vec<u8>)> = Vec::with_capacity(bucket.entries.len());
        for (key, entry) in &bucket.entries {
            match entry {
                Entry::Value(value) => items.push((key.clone(), 0, value.clone())),
                Entry::Bucket(sub) => {
                    let sub_root = self.write_bucket(sub);
                    let mut header = Vec::with_capacity(HEADER);
                    header.extend_from_slice(&sub_root.to_le_bytes());
                    header.extend_from_slice(&sub.sequence.to_le_bytes());
                    items.push((key.clone(), BUCKET_LEAF_FLAG, header));
                }
            }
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
            let id = self.alloc();
            self.set_page(id, leaf_page(id, &leaf));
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
            // A trailing single-child branch is legal but
            // wasteful; merge it into the previous branch when
            // that still fits one page (keys are short here).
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
                    let id = self.alloc();
                    self.set_page(id, branch_page(id, &branch));
                    (first_key, id)
                })
                .collect();
        }
        level[0].1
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
            meta_page(0, 3, 0, 4, 0),
            meta_page(1, 3, 0, 4, 1),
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
}
