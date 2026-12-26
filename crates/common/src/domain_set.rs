//! Compact rule-set storage, following official sing-box:
//! domain matchers stay a succinct set (sagernet/sing
//! `common/domain/matcher.go` + `set.go`: LOUDS trie over
//! reversed-domain keys, '\n' root / '\r' prefix labels) and
//! are matched by walking the trie, never expanded back to a
//! string list. AdGuard rule lines use the same succinct set
//! (`common/domain/adguard_matcher.go`: '\n' root / '\r'
//! prefix / '\b' no-end-anchor / '*' any labels), matched by
//! the official trie walk, never kept as resident strings.
//! IP sets stay merged address ranges
//! (`common/srs/ip_set.go` IPSet), split by family so IPv4
//! ranges cost 8 bytes and IPv6 ranges 32, never CIDR
//! strings. Expansion (`dump_*`) exists only for
//! decompile/export.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// Boundedness batch 3: identical compact sets built by
/// different rule-sets (same SRS content under two tags, a
/// refresh that returns unchanged content, inline + remote
/// copies of one list) share one resident allocation via a
/// content-hash intern pool. The pool holds only `Weak`
/// handles, so it never keeps a set alive past its last
/// rule-set, and it is capped: past the cap new sets are
/// simply not interned (sharing is an optimization, never
/// a correctness requirement). Hash hits are verified by
/// full content comparison, so a hash collision can only
/// cost a missed share, never a wrong set.
const INTERN_POOL_CAP: usize = 8192;

/// Content-hash -> weak handles of interned allocations.
type InternPool<T> = OnceLock<Mutex<HashMap<u64, Vec<Weak<T>>>>>;

fn fnv1a(bytes: impl Iterator<Item = u8>) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn hash_u64s(hash: u64, values: &[u64]) -> u64 {
    let mut hash = hash ^ (values.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for value in values {
        hash = fnv1a(hash.to_le_bytes().into_iter().chain(value.to_le_bytes()));
    }
    hash
}

#[derive(Debug, Clone)]
struct SuccinctInner {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
    /// prefix_ones[i] = popcount of label_bitmap[..i] (rank index).
    prefix_ones: Vec<u32>,
}

/// Official domain Matcher succinct set, kept compact.
#[derive(Debug, Clone)]
pub struct DomainSet {
    inner: Arc<SuccinctInner>,
}

fn succinct_hash(inner: &SuccinctInner) -> u64 {
    let hash = hash_u64s(0x6473_6574, &inner.leaves);
    let hash = hash_u64s(hash, &inner.label_bitmap);
    fnv1a(
        hash.to_le_bytes()
            .into_iter()
            .chain((inner.labels.len() as u64).to_le_bytes())
            .chain(inner.labels.iter().copied()),
    )
}

fn intern_succinct(inner: SuccinctInner) -> Arc<SuccinctInner> {
    static POOL: InternPool<SuccinctInner> = OnceLock::new();
    let pool = POOL.get_or_init(|| Mutex::new(HashMap::new()));
    let hash = succinct_hash(&inner);
    let mut pool = pool.lock().unwrap();
    if let Some(bucket) = pool.get_mut(&hash) {
        bucket.retain(|weak| weak.strong_count() > 0);
        for weak in bucket.iter() {
            if let Some(existing) = weak.upgrade() {
                if existing.leaves == inner.leaves
                    && existing.label_bitmap == inner.label_bitmap
                    && existing.labels == inner.labels
                {
                    return existing;
                }
            }
        }
    }
    let arc = Arc::new(inner);
    if pool.len() >= INTERN_POOL_CAP {
        pool.retain(|_, bucket| {
            bucket.retain(|weak| weak.strong_count() > 0);
            !bucket.is_empty()
        });
    }
    if pool.len() < INTERN_POOL_CAP {
        pool.entry(hash).or_default().push(Arc::downgrade(&arc));
    }
    arc
}

impl DomainSet {
    pub fn from_parts(
        mut leaves: Vec<u64>,
        mut label_bitmap: Vec<u64>,
        mut labels: Vec<u8>,
    ) -> Result<Self, String> {
        let ones: usize = label_bitmap.iter().map(|w| w.count_ones() as usize).sum();
        let last_one = label_bitmap
            .iter()
            .rposition(|w| *w != 0)
            .map(|i| i * 64 + (63 - label_bitmap[i].leading_zeros() as usize));
        let zeros = last_one.map(|i| i + 1 - ones).unwrap_or(0);
        if ones != zeros + 1 || labels.len() != zeros {
            return Err("domain: malformed succinct set".into());
        }
        let mut prefix_ones = Vec::with_capacity(label_bitmap.len() + 1);
        prefix_ones.push(0u32);
        for word in &label_bitmap {
            prefix_ones.push(prefix_ones.last().unwrap() + word.count_ones());
        }
        // Resident sets are immutable: return growth slack
        // (push-built bitmaps can sit at ~2x) before the
        // set becomes long-lived.
        leaves.shrink_to_fit();
        label_bitmap.shrink_to_fit();
        labels.shrink_to_fit();
        prefix_ones.shrink_to_fit();
        Ok(Self {
            inner: intern_succinct(SuccinctInner {
                leaves,
                label_bitmap,
                labels,
                prefix_ones,
            }),
        })
    }

    /// Content hash of the succinct parts (intern key;
    /// also the dedup identity for memory estimates).
    pub fn content_hash(&self) -> u64 {
        succinct_hash(&self.inner)
    }

    /// True when both sets share the one resident
    /// allocation (interned or cloned).
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Allocation identity for estimate dedup.
    pub fn allocation_id(&self) -> usize {
        Arc::as_ptr(&self.inner) as usize
    }

    /// Build from exact domains + suffixes (matcher.go
    /// NewMatcher key encoding).
    pub fn from_domains(domains: &[String], suffixes: &[String]) -> Self {
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(domains.len() + suffixes.len());
        for suffix in suffixes {
            if suffix.starts_with('.') {
                keys.push(reverse_bytes(format!("\r{suffix}").as_bytes()));
            } else {
                keys.push(reverse_bytes(format!("\n{suffix}").as_bytes()));
            }
        }
        for domain in domains {
            keys.push(reverse_bytes(domain.as_bytes()));
        }
        Self::from_keys(keys)
    }

    pub fn from_keys(mut keys: Vec<Vec<u8>>) -> Self {
        keys.sort();
        keys.dedup();
        let mut leaves: Vec<u64> = Vec::new();
        let mut label_bitmap: Vec<u64> = Vec::new();
        let mut labels: Vec<u8> = Vec::new();
        let set_bit = |bm: &mut Vec<u64>, i: usize| {
            while i >> 6 >= bm.len() {
                bm.push(0);
            }
            bm[i >> 6] |= 1u64 << (i & 63);
        };
        let mut queue: Vec<(usize, usize, usize)> = vec![(0, keys.len(), 0)];
        let mut l_idx = 0usize;
        let mut i = 0usize;
        while i < queue.len() {
            let (mut s, e, col) = queue[i];
            if s < e && col == keys[s].len() {
                s += 1;
                set_bit(&mut leaves, i);
            }
            let mut j = s;
            while j < e {
                let frm = j;
                while j < e && keys[j][col] == keys[frm][col] {
                    j += 1;
                }
                queue.push((frm, j, col + 1));
                labels.push(keys[frm][col]);
                while l_idx >> 6 >= label_bitmap.len() {
                    label_bitmap.push(0);
                }
                l_idx += 1;
            }
            set_bit(&mut label_bitmap, l_idx);
            l_idx += 1;
            i += 1;
        }
        Self::from_parts(leaves, label_bitmap, labels).expect("built succinct set is valid")
    }

    pub fn is_empty(&self) -> bool {
        self.inner.labels.is_empty()
    }

    /// Approximate resident bytes: heap capacities (not
    /// lengths) of the bitmaps/labels/rank index plus the
    /// Arc allocation header and inline struct.
    pub fn memory_bytes(&self) -> usize {
        let inner = &self.inner;
        (inner.leaves.capacity() + inner.label_bitmap.capacity()) * 8
            + inner.labels.capacity()
            + inner.prefix_ones.capacity() * 4
            + std::mem::size_of::<SuccinctInner>()
            + 16
    }

    pub fn parts(&self) -> (&[u64], &[u64], &[u8]) {
        (
            &self.inner.leaves,
            &self.inner.label_bitmap,
            &self.inner.labels,
        )
    }

    fn bit(bm: &[u64], i: usize) -> bool {
        bm.get(i >> 6).is_some_and(|w| w & (1u64 << (i & 63)) != 0)
    }

    fn count_zeros(&self, i: usize) -> usize {
        let inner = &self.inner;
        let full = (i >> 6).min(inner.label_bitmap.len());
        let mut ones_before = inner.prefix_ones[full] as usize;
        if full < inner.label_bitmap.len() && i & 63 != 0 {
            ones_before +=
                (inner.label_bitmap[full] & ((1u64 << (i & 63)) - 1)).count_ones() as usize;
        }
        i - ones_before
    }

    fn select_one(&self, nth: usize) -> usize {
        let inner = &self.inner;
        if nth >= *inner.prefix_ones.last().unwrap() as usize {
            return inner.label_bitmap.len() * 64;
        }
        let wi = inner
            .prefix_ones
            .partition_point(|&cum| (cum as usize) <= nth)
            - 1;
        let mut w = inner.label_bitmap[wi];
        for _ in 0..(nth - inner.prefix_ones[wi] as usize) {
            w &= w - 1;
        }
        wi * 64 + w.trailing_zeros() as usize
    }

    fn child(&self, node: usize, label: u8) -> Option<usize> {
        let inner = &self.inner;
        let mut pos = if node == 0 {
            0
        } else {
            self.select_one(node - 1) + 1
        };
        while !Self::bit(&inner.label_bitmap, pos) {
            if inner.labels.get(pos - node) == Some(&label) {
                return Some(self.count_zeros(pos + 1));
            }
            pos += 1;
        }
        None
    }

    fn is_leaf(&self, node: usize) -> bool {
        Self::bit(&self.inner.leaves, node)
    }

    /// Visit (label, child node) for every child of `node`,
    /// in label order; stop early when `f` returns false.
    fn for_each_child(&self, node: usize, mut f: impl FnMut(u8, usize) -> bool) {
        let inner = &self.inner;
        let mut pos = if node == 0 {
            0
        } else {
            self.select_one(node - 1) + 1
        };
        while !Self::bit(&inner.label_bitmap, pos) {
            let Some(&label) = inner.labels.get(pos - node) else {
                return;
            };
            if !f(label, self.count_zeros(pos + 1)) {
                return;
            }
            pos += 1;
        }
    }

    fn marker_leaf(&self, node: usize, label: u8) -> bool {
        self.child(node, label).is_some_and(|n| self.is_leaf(n))
    }

    /// matcher.go Match: exact domain, suffix (root +
    /// subdomains, '\n' label), dot-suffix (subdomains only,
    /// '\r' label after the dot).
    pub fn matches(&self, host: &str) -> bool {
        if host.is_empty() || self.is_empty() {
            return false;
        }
        let mut node = 0usize;
        let mut previous_dot = false;
        for (i, ch) in host
            .bytes()
            .rev()
            .map(|b| b.to_ascii_lowercase())
            .enumerate()
        {
            if i > 0 && ch == b'.' && self.marker_leaf(node, b'\n') {
                return true;
            }
            if previous_dot && self.marker_leaf(node, b'\r') {
                return true;
            }
            previous_dot = ch == b'.';
            match self.child(node, ch) {
                Some(next) => node = next,
                None => return false,
            }
        }
        self.is_leaf(node) || self.marker_leaf(node, b'\n')
    }

    /// adguard_matcher.go Match: walk the reversed host;
    /// on failure retry with the '\b' (no-end-anchor) label
    /// prepended, stripping one host label per retry, so
    /// unanchored rules match as substrings.
    fn matches_adguard(&self, host: &str) -> bool {
        if host.is_empty() || self.is_empty() {
            return false;
        }
        let rev: Vec<u8> = host.bytes().rev().map(|b| b.to_ascii_lowercase()).collect();
        if self.adguard_has(&rev, 0, 0) {
            return true;
        }
        // has('\b' + key) == has(key) starting below the
        // root '\b' child; no such child, no retry can hit.
        let Some(suffix_node) = self.child(0, b'\x08') else {
            return false;
        };
        let mut key: &[u8] = &rev;
        loop {
            if self.adguard_has(key, suffix_node, 0) {
                return true;
            }
            match key.iter().position(|&b| b == b'.') {
                Some(idx) => key = &key[idx + 1..],
                None => return false,
            }
        }
    }

    /// adguard_matcher.go hasWithDepth (depth cap 100).
    /// Official scans child labels in order and breaks at
    /// the current-char label; the marker labels
    /// ('\b'/'\n'/'\r'/'*') all sort before any domain
    /// character, so visiting every child is equivalent.
    fn adguard_has(&self, key: &[u8], mut node: usize, depth: usize) -> bool {
        if depth > 100 {
            return false;
        }
        for (i, &current) in key.iter().enumerate() {
            let mut next = None;
            let mut hit = false;
            self.for_each_child(node, |label, child_node| {
                match label {
                    b'\r' => hit = true,
                    b'\n' => {
                        if current == b'.' && self.is_leaf(child_node) {
                            hit = true;
                        }
                    }
                    b'*' | b'\x08' => {
                        // Any/no-anchor label consumes any
                        // suffix of the remaining key.
                        for j in i..=key.len() {
                            if self.adguard_has(&key[j..], child_node, depth + 1) {
                                hit = true;
                                break;
                            }
                        }
                    }
                    _ => {}
                }
                if label == current {
                    next = Some(child_node);
                }
                !hit
            });
            if hit {
                return true;
            }
            match next {
                Some(child_node) => node = child_node,
                None => return false,
            }
        }
        if self.is_leaf(node) {
            return true;
        }
        let mut hit = false;
        self.for_each_child(node, |label, child_node| {
            match label {
                b'\r' | b'\n' | b'\x08' => hit = true,
                b'*' => hit = self.adguard_has(&[], child_node, depth + 1),
                _ => {}
            }
            !hit
        });
        hit
    }

    /// set.go keys(): recover all keys (decompile/export only).
    pub fn dump_keys(&self) -> Vec<Vec<u8>> {
        let inner = &self.inner;
        let mut result = Vec::new();
        let mut current: Vec<u8> = Vec::new();
        if Self::bit(&inner.leaves, 0) {
            result.push(Vec::new());
        }
        let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
        while let Some(&(node_id, bm_idx)) = stack.last() {
            if Self::bit(&inner.label_bitmap, bm_idx) {
                stack.pop();
                if !stack.is_empty() {
                    current.pop();
                    stack.last_mut().unwrap().1 += 1;
                }
                continue;
            }
            let Some(&label) = inner.labels.get(bm_idx - node_id) else {
                break;
            };
            current.push(label);
            let next_node = self.count_zeros(bm_idx + 1);
            let next_bm = self.select_one(next_node - 1) + 1;
            if Self::bit(&inner.leaves, next_node) {
                result.push(current.clone());
            }
            stack.push((next_node, next_bm));
        }
        result
    }

    /// matcher.go Dump(): recover (domain, domain_suffix).
    pub fn dump_domains(&self) -> (Vec<String>, Vec<String>) {
        let mut domains: Vec<String> = Vec::new();
        let mut suffixes: Vec<String> = Vec::new();
        let mut prefix_raw: Vec<String> = Vec::new();
        for key in self.dump_keys() {
            let key = reverse_bytes(&key);
            if key.is_empty() {
                continue;
            }
            match key[0] {
                b'\r' => prefix_raw.push(String::from_utf8_lossy(&key[1..]).into_owned()),
                b'\n' => suffixes.push(String::from_utf8_lossy(&key[1..]).into_owned()),
                _ => domains.push(String::from_utf8_lossy(&key).into_owned()),
            }
        }
        if !prefix_raw.is_empty() {
            let mut domain_set: std::collections::HashSet<String> = domains.into_iter().collect();
            for raw in prefix_raw {
                if let Some(root) = raw.strip_prefix('.') {
                    if domain_set.remove(root) {
                        suffixes.push(root.to_string());
                        continue;
                    }
                }
                suffixes.push(raw);
            }
            domains = domain_set.into_iter().collect();
        }
        domains.sort();
        suffixes.sort();
        (domains, suffixes)
    }
}

pub fn reverse_bytes(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().rev().copied().collect()
}

/// AdGuard domain rules as a succinct set
/// (adguard_matcher.go AdGuardMatcher): rule lines are
/// encoded into reversed-domain keys ('\n' for `||`,
/// '\r' for unanchored start, '\b' for missing `^`
/// end anchor, '*' kept as the any label) and matched by
/// walking the trie. No rule string stays resident;
/// `dump_lines` recovers lines for decompile/export only.
/// Lines are lowercased on encode (the host is matched
/// lowercase), preserving the case-insensitive matching
/// the previous line form had; official encodes as-is and
/// relies on the convertor, so an uppercase SRS key dumps
/// back lowercase here — same match semantics.
#[derive(Debug, Clone)]
pub struct AdguardSet {
    set: DomainSet,
}

impl AdguardSet {
    pub fn from_lines(lines: &[String]) -> Self {
        Self {
            set: DomainSet::from_keys(lines.iter().map(|line| encode_adguard_line(line)).collect()),
        }
    }

    /// Wrap a succinct set read from SRS binary as-is
    /// (ReadAdGuardMatcher): no dump to lines, no rebuild.
    pub fn from_domain_set(set: DomainSet) -> Self {
        Self { set }
    }

    pub fn domain_set(&self) -> &DomainSet {
        &self.set
    }

    /// Union with more rule lines, merging keys (the
    /// resident set is never expanded to strings).
    pub fn merged_with_lines(&self, lines: &[String]) -> Self {
        if lines.is_empty() {
            return self.clone();
        }
        let mut keys = self.set.dump_keys();
        keys.extend(lines.iter().map(|line| encode_adguard_line(line)));
        Self {
            set: DomainSet::from_keys(keys),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    pub fn matches(&self, host: &str) -> bool {
        self.set.matches_adguard(host)
    }

    pub fn memory_bytes(&self) -> usize {
        self.set.memory_bytes()
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        self.set.ptr_eq(&other.set)
    }

    pub fn allocation_id(&self) -> usize {
        self.set.allocation_id()
    }

    /// adguard_matcher.go Dump(): recover rule lines
    /// (decompile/export only).
    pub fn dump_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for key in self.set.dump_keys() {
            let mut key = reverse_bytes(&key);
            if key.is_empty() {
                continue;
            }
            let mut prefix = "";
            match key[0] {
                b'\r' => {
                    key.drain(..1);
                }
                b'\n' => {
                    key.drain(..1);
                    prefix = "||";
                }
                _ => prefix = "|",
            };
            let mut line = format!("{prefix}{}", String::from_utf8_lossy(&key));
            if line.ends_with('\u{8}') {
                line.pop();
            } else {
                line.push('^');
            }
            out.push(line);
        }
        out
    }
}

/// adguard_matcher.go NewAdGuardMatcher line encoding.
fn encode_adguard_line(line: &str) -> Vec<u8> {
    let (is_suffix, has_start, rest) = if let Some(rest) = line.strip_prefix("||") {
        (true, false, rest)
    } else if let Some(rest) = line.strip_prefix('|') {
        (false, true, rest)
    } else {
        (false, false, line)
    };
    let (domain, has_end) = match rest.strip_suffix('^') {
        Some(domain) => (domain, true),
        None => (rest, false),
    };
    let mut plain = String::with_capacity(domain.len() + 2);
    if is_suffix {
        plain.push('\n');
    } else if !has_start {
        plain.push('\r');
    }
    plain.push_str(&domain.to_ascii_lowercase());
    if !has_end {
        if plain.ends_with('.') {
            plain.pop();
        }
        plain.push('\u{8}');
    }
    reverse_bytes(plain.as_bytes())
}

/// Merged IP address ranges (official IPSet), split by
/// family: IPv4 ranges are (u32, u32) pairs (8 bytes),
/// IPv6 ranges (u128, u128) pairs (32 bytes), each sorted
/// and merged (adjacent ranges coalesce); containment is
/// a binary search per family. The previous single
/// (bool, u128, u128) tuple cost 48 bytes per range
/// regardless of family. Delta/varint encoding was
/// rejected: containment needs random access for the
/// binary search, and an index to restore it would eat
/// the saving at rule-set scale.
#[derive(Debug, Clone)]
pub struct IpRanges {
    v4: Arc<[(u32, u32)]>,
    v6: Arc<[(u128, u128)]>,
}

impl Default for IpRanges {
    /// Every empty set shares the two empty slice
    /// allocations (a `Conditions::default()` otherwise
    /// allocated four empty Arc headers).
    fn default() -> Self {
        static EMPTY_V4: OnceLock<Arc<[(u32, u32)]>> = OnceLock::new();
        static EMPTY_V6: OnceLock<Arc<[(u128, u128)]>> = OnceLock::new();
        Self {
            v4: EMPTY_V4.get_or_init(|| Arc::from([])).clone(),
            v6: EMPTY_V6.get_or_init(|| Arc::from([])).clone(),
        }
    }
}

fn merge_ranges<T: Copy + Ord>(
    mut ranges: Vec<(T, T)>,
    adjacent: impl Fn(T, T) -> bool,
) -> Vec<(T, T)> {
    ranges.retain(|(from, to)| from <= to);
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (from, to) in ranges {
        match merged.last_mut() {
            Some((_, last_to)) if adjacent(from, *last_to) => {
                *last_to = (*last_to).max(to);
            }
            _ => merged.push((from, to)),
        }
    }
    merged
}

/// Merge two already sorted+merged range lists in linear
/// time (no re-sort of the resident set).
fn merge_sorted<T: Copy + Ord>(
    a: &[(T, T)],
    b: &[(T, T)],
    adjacent: impl Fn(T, T) -> bool,
) -> Vec<(T, T)> {
    let mut merged: Vec<(T, T)> = Vec::with_capacity(a.len() + b.len());
    let push = |merged: &mut Vec<(T, T)>, (from, to): (T, T)| match merged.last_mut() {
        Some((_, last_to)) if adjacent(from, *last_to) => {
            *last_to = (*last_to).max(to);
        }
        _ => merged.push((from, to)),
    };
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i].0 <= b[j].0 {
            push(&mut merged, a[i]);
            i += 1;
        } else {
            push(&mut merged, b[j]);
            j += 1;
        }
    }
    for range in &a[i..] {
        push(&mut merged, *range);
    }
    for range in &b[j..] {
        push(&mut merged, *range);
    }
    merged
}

fn intern_ranges<T: Copy + Eq>(
    pool: &'static InternPool<[T]>,
    ranges: Vec<T>,
    hash_of: impl Fn(&[T]) -> u64,
) -> Arc<[T]> {
    let pool = pool.get_or_init(|| Mutex::new(HashMap::new()));
    let hash = hash_of(&ranges);
    let mut pool = pool.lock().unwrap();
    if let Some(bucket) = pool.get_mut(&hash) {
        bucket.retain(|weak| weak.strong_count() > 0);
        for weak in bucket.iter() {
            if let Some(existing) = weak.upgrade() {
                if existing.as_ref() == ranges.as_slice() {
                    return existing;
                }
            }
        }
    }
    let arc: Arc<[T]> = ranges.into();
    if pool.len() >= INTERN_POOL_CAP {
        pool.retain(|_, bucket| {
            bucket.retain(|weak| weak.strong_count() > 0);
            !bucket.is_empty()
        });
    }
    if pool.len() < INTERN_POOL_CAP {
        pool.entry(hash).or_default().push(Arc::downgrade(&arc));
    }
    arc
}

fn intern_v4(ranges: Vec<(u32, u32)>) -> Arc<[(u32, u32)]> {
    if ranges.is_empty() {
        return IpRanges::default().v4;
    }
    static POOL: InternPool<[(u32, u32)]> = OnceLock::new();
    intern_ranges(&POOL, ranges, |ranges| {
        fnv1a(
            (ranges.len() as u64).to_le_bytes().into_iter().chain(
                ranges
                    .iter()
                    .flat_map(|(from, to)| from.to_le_bytes().into_iter().chain(to.to_le_bytes())),
            ),
        )
    })
}

fn intern_v6(ranges: Vec<(u128, u128)>) -> Arc<[(u128, u128)]> {
    if ranges.is_empty() {
        return IpRanges::default().v6;
    }
    static POOL: InternPool<[(u128, u128)]> = OnceLock::new();
    intern_ranges(&POOL, ranges, |ranges| {
        fnv1a(
            (ranges.len() as u64).to_le_bytes().into_iter().chain(
                ranges
                    .iter()
                    .flat_map(|(from, to)| from.to_le_bytes().into_iter().chain(to.to_le_bytes())),
            ),
        )
    })
}

impl IpRanges {
    pub fn from_ranges(ranges: Vec<(bool, u128, u128)>) -> Self {
        // Split in one pass with exact upper-bound
        // capacity (the old push-from-empty doubled
        // through several reallocations at SRS scale).
        let v6_count = ranges.iter().filter(|(is_v6, ..)| *is_v6).count();
        let mut v4 = Vec::with_capacity(ranges.len() - v6_count);
        let mut v6 = Vec::with_capacity(v6_count);
        for (is_v6, from, to) in ranges {
            if is_v6 {
                v6.push((from, to));
            } else {
                v4.push((from as u32, to as u32));
            }
        }
        Self {
            v4: intern_v4(merge_ranges(v4, |from, last_to| {
                from <= last_to.saturating_add(1)
            })),
            v6: intern_v6(merge_ranges(v6, |from, last_to| {
                from <= last_to.saturating_add(1)
            })),
        }
    }

    /// True when both family slices share their resident
    /// allocations (interned or cloned).
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.v4, &other.v4) && Arc::ptr_eq(&self.v6, &other.v6)
    }

    /// Per-family allocation identities for estimate
    /// dedup (empty slices still allocate an Arc header
    /// unless interned to the shared empty).
    pub fn allocation_ids(&self) -> (usize, usize) {
        (
            Arc::as_ptr(&self.v4) as *const (u32, u32) as usize,
            Arc::as_ptr(&self.v6) as *const (u128, u128) as usize,
        )
    }

    pub fn from_cidrs(cidrs: &[String]) -> Self {
        let mut ranges = Vec::with_capacity(cidrs.len());
        for cidr in cidrs {
            if let Some(range) = cidr_to_range(cidr) {
                ranges.push(range);
            }
        }
        Self::from_ranges(ranges)
    }

    pub fn merged_with(&self, other: &IpRanges) -> Self {
        if other.is_empty() {
            return self.clone();
        }
        if self.is_empty() {
            return other.clone();
        }
        // Per family: an empty side shares the other
        // side's allocation instead of copying it through
        // the merge; a real merge interns its result.
        Self {
            v4: if self.v4.is_empty() {
                other.v4.clone()
            } else if other.v4.is_empty() {
                self.v4.clone()
            } else {
                intern_v4(merge_sorted(&self.v4, &other.v4, |from, last_to| {
                    from <= last_to.saturating_add(1)
                }))
            },
            v6: if self.v6.is_empty() {
                other.v6.clone()
            } else if other.v6.is_empty() {
                self.v6.clone()
            } else {
                intern_v6(merge_sorted(&self.v6, &other.v6, |from, last_to| {
                    from <= last_to.saturating_add(1)
                }))
            },
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// All ranges as (is_v6, from, to), IPv4 first (SRS
    /// ip_set.go write order is range order; readers sort
    /// and merge, so family grouping is compatible).
    pub fn ranges(&self) -> impl Iterator<Item = (bool, u128, u128)> + '_ {
        self.v4
            .iter()
            .map(|&(from, to)| (false, from as u128, to as u128))
            .chain(self.v6.iter().map(|&(from, to)| (true, from, to)))
    }

    pub fn memory_bytes(&self) -> usize {
        self.v4_memory_bytes() + self.v6_memory_bytes()
    }

    /// Per-family resident bytes (exact-length Arc slice
    /// payload + Arc header), for estimate dedup.
    pub fn v4_memory_bytes(&self) -> usize {
        self.v4.len() * std::mem::size_of::<(u32, u32)>() + 16
    }

    pub fn v6_memory_bytes(&self) -> usize {
        self.v6.len() * std::mem::size_of::<(u128, u128)>() + 16
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let value = u32::from(v4);
                let idx = self.v4.partition_point(|&(from, _)| from <= value);
                idx > 0 && value <= self.v4[idx - 1].1
            }
            IpAddr::V6(v6) => {
                let value = u128::from(v6);
                let idx = self.v6.partition_point(|&(from, _)| from <= value);
                idx > 0 && value <= self.v6[idx - 1].1
            }
        }
    }

    /// Expand to CIDR strings (decompile / tun route sets only).
    pub fn to_cidrs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (is_v6, from, to) in self.ranges() {
            out.extend(range_to_cidrs(is_v6, from, to));
        }
        out
    }
}

fn cidr_to_range(cidr: &str) -> Option<(bool, u128, u128)> {
    let (addr, prefix) = match cidr.split_once('/') {
        Some((addr, prefix)) => (addr, prefix.parse::<u32>().ok()?),
        None => (cidr, if cidr.contains(':') { 128 } else { 32 }),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let (is_v6, value, bits) = match ip {
        IpAddr::V4(v4) => (false, u32::from(v4) as u128, 32),
        IpAddr::V6(v6) => (true, u128::from(v6), 128),
    };
    if prefix > bits {
        return None;
    }
    let host_bits = bits - prefix;
    let from = if host_bits >= 128 {
        0
    } else {
        (value >> host_bits) << host_bits
    };
    let to = if host_bits >= 128 {
        u128::MAX
    } else {
        from + ((1u128 << host_bits) - 1)
    };
    Some((is_v6, from, to))
}

fn range_to_cidrs(is_v6: bool, mut start: u128, end: u128) -> Vec<String> {
    let bits: u32 = if is_v6 { 128 } else { 32 };
    let mut out = Vec::new();
    while start <= end {
        let remaining = end - start + 1;
        let max_size = if start == 0 {
            1u128 << bits.min(127)
        } else {
            start.isolate_lowest_one()
        };
        let mut size = max_size;
        while size > remaining {
            size >>= 1;
        }
        let prefix = bits - size.trailing_zeros();
        let ip: IpAddr = if is_v6 {
            std::net::Ipv6Addr::from(start).into()
        } else {
            std::net::Ipv4Addr::from(start as u32).into()
        };
        out.push(format!("{ip}/{prefix}"));
        match start.checked_add(size) {
            Some(next) if next != 0 => start = next,
            _ => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_set_match_semantics() {
        let set = DomainSet::from_domains(
            &["exact.example.com".into()],
            &["example.com".into(), ".cdn.example.net".into()],
        );
        assert!(set.matches("exact.example.com"));
        assert!(set.matches("example.com"));
        assert!(set.matches("www.example.com"));
        assert!(set.matches("WWW.Example.COM"));
        assert!(!set.matches("badexample.com"));
        assert!(!set.matches("example.com.evil.test"));
        assert!(set.matches("a.cdn.example.net"));
        assert!(!set.matches("cdn.example.net"));
        assert!(!set.matches("other.test"));
        let (domains, suffixes) = set.dump_domains();
        assert!(domains.contains(&"exact.example.com".to_string()));
        assert!(suffixes.contains(&"example.com".to_string()));
        assert!(suffixes.contains(&".cdn.example.net".to_string()));
    }

    #[test]
    fn domain_set_large_compact() {
        let suffixes: Vec<String> = (0..60_000)
            .map(|i| format!("host{i}.example{}.com", i % 997))
            .collect();
        let set = DomainSet::from_domains(&[], &suffixes);
        assert!(set.matches("www.host59999.example179.com"));
        assert!(!set.matches("host59999.example180.com"));
        // String-list form would be several MB; succinct set
        // must stay well under 1MB for this set.
        assert!(set.memory_bytes() < 1_000_000, "{}", set.memory_bytes());
    }

    #[test]
    fn ip_ranges_contains_and_cidrs() {
        let ranges = IpRanges::from_cidrs(&[
            "10.0.0.0/8".into(),
            "10.1.0.0/16".into(),
            "2001:db8::/32".into(),
        ]);
        assert!(ranges.contains("10.2.3.4".parse().unwrap()));
        assert!(!ranges.contains("11.0.0.1".parse().unwrap()));
        assert!(ranges.contains("2001:db8::1".parse().unwrap()));
        assert!(!ranges.contains("2001:db9::1".parse().unwrap()));
        assert_eq!(
            ranges.to_cidrs(),
            vec!["10.0.0.0/8".to_string(), "2001:db8::/32".to_string()]
        );
    }
    #[test]
    fn adguard_match_semantics() {
        // adguard_matcher.go semantics: || suffix anchor,
        // | start anchor, ^ end anchor, unanchored =
        // substring, * any-label wildcard.
        let set = AdguardSet::from_lines(&[
            "||example.org^".into(),
            "|example.com^".into(),
            "example.net^".into(),
            "||example.edu".into(),
            "|example.gov".into(),
            "example.arpa".into(),
            "||ex*le.io^".into(),
            "||*.cdn.example.dev^".into(),
        ]);
        for host in [
            "example.org",
            "www.example.org",
            "deep.sub.example.org",
            "example.com",
            "example.net",
            "isexample.net",
            "www.example.net",
            "example.edu",
            "example.edu.cn",
            "www.example.edu.cn",
            "example.gov",
            "example.gov.cn",
            "example.arpa",
            "isexample.arpa.cn",
            "example.io",
            "ex123le.io",
            "www.example.io",
            "a.cdn.example.dev",
            "WWW.Example.ORG",
        ] {
            assert!(set.matches(host), "{host} should match");
        }
        for host in [
            "example.org.cn",
            "notexample.org",
            "example.com.cn",
            "www.example.com",
            "example.net.cn",
            "notexample.edu",
            "www.example.gov",
            "notexample.gov",
            "example.com.evil.test",
            "cdn.example.dev",
            "other.test",
            "",
        ] {
            assert!(!set.matches(host), "{host} should not match");
        }
        // Dump round-trips the rule lines (sorted).
        let mut lines = set.dump_lines();
        lines.sort();
        assert_eq!(
            lines,
            [
                "example.arpa",
                "example.net^",
                "|example.com^",
                "|example.gov",
                "||*.cdn.example.dev^",
                "||ex*le.io^",
                "||example.edu",
                "||example.org^",
            ]
        );
        // Merging more lines keeps existing rules.
        let merged = set.merged_with_lines(&["||added.example^".into()]);
        assert!(merged.matches("www.added.example"));
        assert!(merged.matches("www.example.org"));
        assert!(!set.matches("www.added.example"));
    }

    #[test]
    fn adguard_large_compact() {
        let lines: Vec<String> = (0..60_000)
            .map(|i| format!("||ads{i}.example{}.com^", i % 997))
            .collect();
        let blob_bytes: usize = lines.iter().map(|line| line.len() + 4).sum();
        let set = AdguardSet::from_lines(&lines);
        assert!(set.matches("www.ads59999.example179.com"));
        assert!(!set.matches("ads59999.example180.com"));
        assert!(!set.matches("notads59999.example179.com"));
        // Succinct set must be far below the resident
        // string blob + offsets it replaces.
        assert!(
            set.memory_bytes() * 2 < blob_bytes,
            "set {} vs blob {blob_bytes}",
            set.memory_bytes()
        );
    }

    #[test]
    fn ip_ranges_boundaries_and_compact() {
        // Full-space, adjacency coalescing, family split.
        let ranges = IpRanges::from_cidrs(&[
            "0.0.0.0/1".into(),
            "128.0.0.0/1".into(),
            "2001:db8::/32".into(),
            "2001:db9::/32".into(),
        ]);
        assert_eq!(ranges.len(), 2);
        assert!(ranges.contains("0.0.0.0".parse().unwrap()));
        assert!(ranges.contains("255.255.255.255".parse().unwrap()));
        assert!(ranges.contains("2001:db8:ffff::ffff".parse().unwrap()));
        assert!(!ranges.contains("2001:dba::1".parse().unwrap()));
        // 8 bytes per v4 range + 32 per v6 range + Arc headers.
        assert_eq!(ranges.memory_bytes(), 8 + 32 + 32);
        assert_eq!(
            ranges.to_cidrs(),
            vec!["0.0.0.0/0".to_string(), "2001:db8::/31".to_string()]
        );
        // Single addresses and range edges.
        let edges = IpRanges::from_ranges(vec![
            (false, 0x0a00_0001, 0x0a00_0001),
            (true, 0, 0),
            (true, u128::MAX, u128::MAX),
        ]);
        assert!(edges.contains("10.0.0.1".parse().unwrap()));
        assert!(!edges.contains("10.0.0.0".parse().unwrap()));
        assert!(!edges.contains("10.0.0.2".parse().unwrap()));
        assert!(edges.contains("::".parse().unwrap()));
        assert!(edges.contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
        assert!(!edges.contains("::1".parse().unwrap()));
        // merged_with coalesces across the seam and
        // keeps families apart.
        let merged =
            IpRanges::from_cidrs(&["10.0.0.0/25".into()]).merged_with(&IpRanges::from_cidrs(&[
                "10.0.0.128/25".into(),
                "::1/128".into(),
            ]));
        assert_eq!(merged.len(), 2);
        assert!(merged.contains("10.0.0.255".parse().unwrap()));
        assert!(!merged.contains("10.0.1.0".parse().unwrap()));
        assert!(merged.contains("::1".parse().unwrap()));
        // Large v4 set: 8 bytes/range + Arc headers, binary-search hits.
        let many =
            IpRanges::from_ranges((0..50_000u128).map(|i| (false, i * 4, i * 4 + 1)).collect());
        assert_eq!(many.len(), 50_000);
        assert_eq!(many.memory_bytes(), 50_000 * 8 + 32);
        assert!(many.contains(std::net::Ipv4Addr::from(49_999 * 4 + 1).into()));
        assert!(!many.contains(std::net::Ipv4Addr::from(49_999 * 4 + 2).into()));
    }

    #[test]
    fn identical_content_shares_one_allocation() {
        // Boundedness batch 3: same content built twice
        // (two tags / unchanged refresh) interns to one
        // Arc; different content does not.
        let domains = vec!["intern.example".to_string()];
        let suffixes = vec!["intern-suffix.example".to_string()];
        let a = DomainSet::from_domains(&domains, &suffixes);
        let b = DomainSet::from_domains(&domains, &suffixes);
        assert!(a.ptr_eq(&b), "identical DomainSet must share");
        assert_eq!(a.content_hash(), b.content_hash());
        let c = DomainSet::from_domains(&["other.example".into()], &[]);
        assert!(!a.ptr_eq(&c));

        let lines = vec!["||intern-ad.example^".to_string()];
        let a = AdguardSet::from_lines(&lines);
        let b = AdguardSet::from_lines(&lines);
        assert!(a.ptr_eq(&b), "identical AdguardSet must share");

        let cidrs = vec!["198.51.100.0/24".to_string(), "2001:db8:1234::/48".into()];
        let a = IpRanges::from_cidrs(&cidrs);
        let b = IpRanges::from_cidrs(&cidrs);
        assert!(a.ptr_eq(&b), "identical IpRanges must share");
        let c = IpRanges::from_cidrs(&["203.0.113.0/24".into()]);
        assert!(!a.ptr_eq(&c));
        // Merge with an empty side shares, never copies.
        let merged = a.merged_with(&IpRanges::default());
        assert!(merged.ptr_eq(&a));
        // Empty ranges intern to the shared empty slices.
        assert!(IpRanges::from_cidrs(&[]).ptr_eq(&IpRanges::from_ranges(vec![])));
    }
}
