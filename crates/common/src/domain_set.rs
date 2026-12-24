//! Compact rule-set storage, following official sing-box:
//! domain matchers stay a succinct set (sagernet/sing
//! `common/domain/matcher.go` + `set.go`: LOUDS trie over
//! reversed-domain keys, '\n' root / '\r' prefix labels) and
//! are matched by walking the trie, never expanded back to a
//! string list; IP sets stay merged address ranges
//! (`common/srs/ip_set.go` IPSet), never CIDR strings.
//! Expansion (`dump_*`) exists only for decompile/export.

use std::net::IpAddr;
use std::sync::Arc;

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

impl DomainSet {
    pub fn from_parts(
        leaves: Vec<u64>,
        label_bitmap: Vec<u64>,
        labels: Vec<u8>,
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
        Ok(Self {
            inner: Arc::new(SuccinctInner {
                leaves,
                label_bitmap,
                labels,
                prefix_ones,
            }),
        })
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

    /// Approximate resident bytes (bitmaps + labels + rank index).
    pub fn memory_bytes(&self) -> usize {
        let inner = &self.inner;
        (inner.leaves.len() + inner.label_bitmap.len()) * 8
            + inner.labels.len()
            + inner.prefix_ones.len() * 4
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
        let rev: Vec<u8> = host.bytes().rev().map(|b| b.to_ascii_lowercase()).collect();
        let mut node = 0usize;
        for (i, &ch) in rev.iter().enumerate() {
            if i > 0 && ch == b'.' && self.marker_leaf(node, b'\n') {
                return true;
            }
            if i > 0 && rev[i - 1] == b'.' && self.marker_leaf(node, b'\r') {
                return true;
            }
            match self.child(node, ch) {
                Some(next) => node = next,
                None => return false,
            }
        }
        self.is_leaf(node) || self.marker_leaf(node, b'\n')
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

/// AdGuard lines in one blob + offsets (no per-line allocation).
#[derive(Debug, Clone, Default)]
pub struct AdguardLines {
    blob: Arc<str>,
    offsets: Arc<[u32]>,
}

impl AdguardLines {
    pub fn from_lines(lines: &[String]) -> Self {
        let mut blob = String::new();
        let mut offsets = Vec::with_capacity(lines.len() + 1);
        for line in lines {
            offsets.push(blob.len() as u32);
            blob.push_str(line);
        }
        offsets.push(blob.len() as u32);
        Self {
            blob: blob.into(),
            offsets: offsets.into(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.offsets.len() <= 1
    }
    pub fn lines(&self) -> impl Iterator<Item = &str> {
        self.offsets
            .windows(2)
            .map(|w| &self.blob[w[0] as usize..w[1] as usize])
    }
    pub fn to_vec(&self) -> Vec<String> {
        self.lines().map(str::to_string).collect()
    }
    pub fn memory_bytes(&self) -> usize {
        self.blob.len() + self.offsets.len() * 4
    }
}

/// Merged IP address ranges (official IPSet), sorted by
/// (family, from); containment is a binary search.
#[derive(Debug, Clone, Default)]
pub struct IpRanges {
    ranges: Arc<[(bool, u128, u128)]>,
}

impl IpRanges {
    pub fn from_ranges(mut ranges: Vec<(bool, u128, u128)>) -> Self {
        ranges.retain(|(_, from, to)| from <= to);
        ranges.sort_unstable();
        let mut merged: Vec<(bool, u128, u128)> = Vec::with_capacity(ranges.len());
        for (is_v6, from, to) in ranges {
            match merged.last_mut() {
                Some((last_v6, _, last_to))
                    if *last_v6 == is_v6 && from <= last_to.saturating_add(1) =>
                {
                    *last_to = (*last_to).max(to);
                }
                _ => merged.push((is_v6, from, to)),
            }
        }
        Self {
            ranges: merged.into(),
        }
    }

    pub fn from_cidrs(cidrs: &[String]) -> Self {
        let mut ranges = Vec::new();
        for cidr in cidrs {
            if let Some(range) = cidr_to_range(cidr) {
                ranges.push(range);
            }
        }
        Self::from_ranges(ranges)
    }

    pub fn merged_with(&self, other: &IpRanges) -> Self {
        let mut ranges = self.ranges.to_vec();
        ranges.extend_from_slice(&other.ranges);
        Self::from_ranges(ranges)
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn ranges(&self) -> &[(bool, u128, u128)] {
        &self.ranges
    }

    pub fn memory_bytes(&self) -> usize {
        self.ranges.len() * std::mem::size_of::<(bool, u128, u128)>()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (is_v6, value) = match ip {
            IpAddr::V4(v4) => (false, u32::from(v4) as u128),
            IpAddr::V6(v6) => (true, u128::from(v6)),
        };
        let idx = self
            .ranges
            .partition_point(|&(v6, from, _)| (v6, from) <= (is_v6, value));
        idx > 0 && {
            let (v6, from, to) = self.ranges[idx - 1];
            v6 == is_v6 && from <= value && value <= to
        }
    }

    /// Expand to CIDR strings (decompile / tun route sets only).
    pub fn to_cidrs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for &(is_v6, from, to) in self.ranges.iter() {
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
}
