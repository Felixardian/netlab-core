//! SRS binary rule-set format.
//!
//! Reference (official sing-box): `common/srs/binary.go` (magic
//! "SRS", version byte, zlib stream, uvarint rule count, rule type
//! 0=default/1=logical, item type bytes, 0xFF final + invert bool),
//! `common/srs/ip_set.go` (version 1, u64be range count, uvarint
//! addr-len + bytes from/to), `common/srs/ip_cidr.go` (prefix:
//! uvarint addr-len + bytes + bits byte); sagernet/sing
//! `common/domain/matcher.go` + `set.go` (succinct set: version
//! byte 0, uvarint-counted u64be leaves/labelBitmap, byte labels;
//! reversed-domain keys with '\\r' prefix / '\\n' root labels) and
//! `common/domain/adguard_matcher.go` (same set, AdGuard lines).
//! Current version is 5 (`constant/rule.go` RuleSetVersionCurrent);
//! item version gates: adguard>=2, network_type/expensive/
//! constrained>=3, interface address>=4, package_name_regex>=5.
//!
//! Deviation: domain/adguard matchers are decoded back to domain /
//! domain_suffix / adguard line lists (official `Dump()` recovery)
//! and matched with list semantics instead of walking the succinct
//! trie; match results are equivalent for recovered lists.

use common::{msg, CoreError};
use common::{Conditions, HeadlessRule};
use std::collections::BTreeMap;
use std::io::Read;

const MAGIC: &[u8; 3] = b"SRS";
pub const SRS_VERSION_CURRENT: u8 = 5;

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, CoreError> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| msg("srs: unexpected EOF"))?;
        self.pos += 1;
        Ok(b)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        if self.pos + n > self.data.len() {
            return Err(msg("srs: unexpected EOF"));
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    fn uvarint(&mut self) -> Result<u64, CoreError> {
        let mut result: u64 = 0;
        let mut shift = 0;
        loop {
            let b = self.byte()?;
            result |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift > 63 {
                return Err(msg("srs: varint overflow"));
            }
        }
    }
    fn string_list(&mut self) -> Result<Vec<String>, CoreError> {
        let len = self.uvarint()? as usize;
        let mut out = Vec::with_capacity(len.min(1 << 20));
        for _ in 0..len {
            let n = self.uvarint()? as usize;
            out.push(String::from_utf8_lossy(self.bytes(n)?).into_owned());
        }
        Ok(out)
    }
    fn u16_list(&mut self) -> Result<Vec<u16>, CoreError> {
        let len = self.uvarint()? as usize;
        let mut out = Vec::with_capacity(len.min(1 << 20));
        for _ in 0..len {
            let b = self.bytes(2)?;
            out.push(u16::from_be_bytes([b[0], b[1]]));
        }
        Ok(out)
    }
    fn prefix(&mut self) -> Result<String, CoreError> {
        let len = self.uvarint()? as usize;
        if len != 4 && len != 16 {
            return Err(msg("srs: invalid prefix address length"));
        }
        let addr = self.bytes(len)?;
        let bits = self.byte()?;
        let ip: std::net::IpAddr = if len == 4 {
            std::net::Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]).into()
        } else {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(addr);
            std::net::Ipv6Addr::from(octets).into()
        };
        Ok(format!("{ip}/{bits}"))
    }
    fn ip_set(&mut self) -> Result<Vec<String>, CoreError> {
        // common/srs/ip_set.go readIPSet: ranges, expanded back to
        // CIDR prefixes for list matching.
        let version = self.byte()?;
        if version != 1 {
            return Err(msg("srs: invalid ip set version"));
        }
        let count = u64::from_be_bytes(self.bytes(8)?.try_into().unwrap());
        let mut out = Vec::new();
        for _ in 0..count {
            let from = self.ip_set_addr()?;
            let to = self.ip_set_addr()?;
            out.extend(range_to_cidrs(&from, &to)?);
        }
        Ok(out)
    }
    fn ip_set_addr(&mut self) -> Result<Vec<u8>, CoreError> {
        let len = self.uvarint()? as usize;
        if len != 4 && len != 16 {
            return Err(msg("srs: invalid ip set address length"));
        }
        Ok(self.bytes(len)?.to_vec())
    }
}

fn range_to_cidrs(from: &[u8], to: &[u8]) -> Result<Vec<String>, CoreError> {
    if from.len() != to.len() {
        return Err(msg("srs: ip set range family mismatch"));
    }
    let bits = (from.len() * 8) as u32;
    let mut start = from.iter().fold(0u128, |acc, b| (acc << 8) | *b as u128);
    let end = to.iter().fold(0u128, |acc, b| (acc << 8) | *b as u128);
    if start > end {
        return Err(msg("srs: ip set range inverted"));
    }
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
        let ip: std::net::IpAddr = if from.len() == 4 {
            std::net::Ipv4Addr::from(start as u32).into()
        } else {
            std::net::Ipv6Addr::from(start).into()
        };
        out.push(format!("{ip}/{prefix}"));
        start += size;
        if start == 0 {
            break;
        }
    }
    Ok(out)
}

/// Decode a succinct set (sagernet/sing common/domain/set.go
/// readSuccinctSet) back to its keys (set.go keys()).
fn read_succinct_keys(r: &mut Reader) -> Result<Vec<Vec<u8>>, CoreError> {
    let _version = r.byte()?;
    let read_u64s = |r: &mut Reader| -> Result<Vec<u64>, CoreError> {
        let len = r.uvarint()? as usize;
        let mut out = Vec::with_capacity(len.min(1 << 22));
        for _ in 0..len {
            out.push(u64::from_be_bytes(r.bytes(8)?.try_into().unwrap()));
        }
        Ok(out)
    };
    let leaves = read_u64s(r)?;
    let label_bitmap = read_u64s(r)?;
    let label_len = r.uvarint()? as usize;
    let labels = r.bytes(label_len)?.to_vec();
    // Validate like newSuccinctSetFromMmap/readSuccinctSet.
    let ones: usize = label_bitmap.iter().map(|w| w.count_ones() as usize).sum();
    let last_one = label_bitmap
        .iter()
        .rposition(|w| *w != 0)
        .map(|i| i * 64 + (63 - label_bitmap[i].leading_zeros() as usize));
    let zeros = last_one.map(|i| i + 1 - ones).unwrap_or(0);
    if ones != zeros + 1 || labels.len() != zeros {
        return Err(msg("domain: malformed succinct set"));
    }
    let get_bit = |bm: &[u64], i: usize| -> bool {
        bm.get(i >> 6).is_some_and(|w| w & (1u64 << (i & 63)) != 0)
    };
    // Rank/select index over label_bitmap: prefix_ones[i] is the
    // popcount of words[..i]. The traversal below queries
    // count_zeros/select_one once per trie node; scanning the
    // bitmap from word 0 for each query made decoding a large
    // domain set (cn-domain scale, ~10^5 keys) quadratic and
    // dominated startup (~4.3s on device for cached sets).
    // Official set.go keeps the succinct set and walks it with
    // rank/select; this index gives the same queries in
    // O(1)/O(log words).
    let mut prefix_ones: Vec<usize> = Vec::with_capacity(label_bitmap.len() + 1);
    prefix_ones.push(0);
    for word in &label_bitmap {
        prefix_ones.push(prefix_ones.last().unwrap() + word.count_ones() as usize);
    }
    let count_zeros = |i: usize| -> usize {
        // zeros in label_bitmap[0..i]
        let full = (i >> 6).min(label_bitmap.len());
        let mut ones_before = prefix_ones[full];
        if full < label_bitmap.len() && i & 63 != 0 {
            ones_before += (label_bitmap[full] & ((1u64 << (i & 63)) - 1)).count_ones() as usize;
        }
        i - ones_before
    };
    let select_one = |nth: usize| -> usize {
        // position of nth (0-based) set bit
        if nth >= *prefix_ones.last().unwrap() {
            return label_bitmap.len() * 64;
        }
        // First word whose cumulative popcount exceeds nth.
        let wi = prefix_ones.partition_point(|&cum| cum <= nth) - 1;
        let mut w = label_bitmap[wi];
        for _ in 0..(nth - prefix_ones[wi]) {
            w &= w - 1;
        }
        wi * 64 + w.trailing_zeros() as usize
    };
    let mut result = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    if get_bit(&leaves, 0) {
        result.push(Vec::new());
    }
    // frame: (node_id, bm_idx)
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    while let Some(&(node_id, bm_idx)) = stack.last() {
        if get_bit(&label_bitmap, bm_idx) {
            stack.pop();
            if !stack.is_empty() {
                current.pop();
                stack.last_mut().unwrap().1 += 1;
            }
            continue;
        }
        let label = *labels
            .get(bm_idx - node_id)
            .ok_or_else(|| msg("domain: malformed succinct set labels"))?;
        current.push(label);
        let next_node = count_zeros(bm_idx + 1);
        let next_bm = select_one(next_node - 1) + 1;
        if get_bit(&leaves, next_node) {
            result.push(current.clone());
        }
        stack.push((next_node, next_bm));
    }
    Ok(result)
}

fn reverse_domain(domain: &[u8]) -> Vec<u8> {
    // matcher.go reverseDomain reverses runes; domains are ASCII in
    // practice (punycode), byte reversal is equivalent there.
    domain.iter().rev().copied().collect()
}

/// matcher.go Dump(): recover (domain, domain_suffix) lists.
fn dump_domain_matcher(keys: Vec<Vec<u8>>) -> (Vec<String>, Vec<String>) {
    let mut domains: Vec<String> = Vec::new();
    let mut suffixes: Vec<String> = Vec::new();
    let mut prefix_raw: Vec<String> = Vec::new();
    for key in keys {
        let key = reverse_domain(&key);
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
        // Set lookup instead of position+remove per prefix
        // entry (quadratic on large domain sets).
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

/// adguard_matcher.go Dump(): recover AdGuard rule lines.
fn dump_adguard(keys: Vec<Vec<u8>>) -> Vec<String> {
    let mut out = Vec::new();
    for key in keys {
        let mut key = reverse_domain(&key);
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
        // suffixLabel '\\b' marks "no end anchor" in the matcher.
        if line.ends_with('\u{8}') {
            line.pop();
        } else {
            line.push('^');
        }
        out.push(line);
    }
    out
}

const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IP_CIDR: u8 = 5;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_ADGUARD: u8 = 16;
const ITEM_PROCESS_PATH_REGEX: u8 = 17;
const ITEM_NETWORK_TYPE: u8 = 18;
const ITEM_NETWORK_EXPENSIVE: u8 = 19;
const ITEM_NETWORK_CONSTRAINED: u8 = 20;
const ITEM_NETWORK_INTERFACE_ADDRESS: u8 = 21;
const ITEM_DEFAULT_INTERFACE_ADDRESS: u8 = 22;
const ITEM_PACKAGE_NAME_REGEX: u8 = 23;
const ITEM_FINAL: u8 = 0xFF;

fn read_rule(r: &mut Reader, depth: usize) -> Result<HeadlessRule, CoreError> {
    if depth > 100 {
        return Err(msg("logical rule nested too deep"));
    }
    match r.byte()? {
        0 => Ok(HeadlessRule::Default(Box::new(read_default_rule(r)?))),
        1 => {
            let mode = match r.byte()? {
                0 => "and",
                1 => "or",
                other => return Err(msg(format!("unknown logical mode: {other}"))),
            };
            let len = r.uvarint()? as usize;
            let mut rules = Vec::new();
            for _ in 0..len {
                rules.push(read_rule(r, depth + 1)?);
            }
            let invert = r.byte()? != 0;
            Ok(HeadlessRule::Logical {
                mode: mode.into(),
                rules,
                invert,
            })
        }
        other => Err(msg(format!("unknown rule type: {other}"))),
    }
}

fn read_default_rule(r: &mut Reader) -> Result<Conditions, CoreError> {
    let mut c = Conditions::default();
    let mut last_item = 0u8;
    loop {
        let item = r.byte()?;
        match item {
            ITEM_QUERY_TYPE => c.query_type = r.u16_list()?,
            ITEM_NETWORK => c.network = r.string_list()?,
            ITEM_DOMAIN => {
                let keys = read_succinct_keys(r)?;
                let (domain, suffix) = dump_domain_matcher(keys);
                c.domain = domain;
                c.domain_suffix = suffix;
            }
            ITEM_DOMAIN_KEYWORD => c.domain_keyword = r.string_list()?,
            ITEM_DOMAIN_REGEX => c.domain_regex = r.string_list()?,
            ITEM_SOURCE_IP_CIDR => c.source_ip_cidr = r.ip_set()?,
            ITEM_IP_CIDR => {
                c.ip_set_present = true;
                c.ip_cidr = r.ip_set()?;
            }
            ITEM_SOURCE_PORT => c.source_port = r.u16_list()?,
            ITEM_SOURCE_PORT_RANGE => c.source_port_range = r.string_list()?,
            ITEM_PORT => c.port = r.u16_list()?,
            ITEM_PORT_RANGE => c.port_range = r.string_list()?,
            ITEM_PROCESS_NAME => c.process_name = r.string_list()?,
            ITEM_PROCESS_PATH => c.process_path = r.string_list()?,
            ITEM_PROCESS_PATH_REGEX => c.process_path_regex = r.string_list()?,
            ITEM_PACKAGE_NAME => c.package_name = r.string_list()?,
            ITEM_PACKAGE_NAME_REGEX => c.package_name_regex = r.string_list()?,
            ITEM_WIFI_SSID => c.wifi_ssid = r.string_list()?,
            ITEM_WIFI_BSSID => c.wifi_bssid = r.string_list()?,
            ITEM_ADGUARD => {
                let keys = read_succinct_keys(r)?;
                c.adguard_domain = dump_adguard(keys);
            }
            ITEM_NETWORK_TYPE => {
                let len = r.uvarint()? as usize;
                for _ in 0..len {
                    let name = match r.byte()? {
                        0 => "wifi",
                        1 => "cellular",
                        2 => "ethernet",
                        3 => "other",
                        other => return Err(msg(format!("srs: unknown interface type: {other}"))),
                    };
                    c.network_type.push(name.into());
                }
            }
            ITEM_NETWORK_EXPENSIVE => c.network_is_expensive = true,
            ITEM_NETWORK_CONSTRAINED => c.network_is_constrained = true,
            ITEM_NETWORK_INTERFACE_ADDRESS => {
                let size = r.uvarint()? as usize;
                let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for _ in 0..size {
                    let key = match r.byte()? {
                        0 => "wifi",
                        1 => "cellular",
                        2 => "ethernet",
                        3 => "other",
                        other => return Err(msg(format!("srs: unknown interface type: {other}"))),
                    };
                    let count = r.uvarint()? as usize;
                    let mut prefixes = Vec::new();
                    for _ in 0..count {
                        prefixes.push(r.prefix()?);
                    }
                    map.insert(key.into(), prefixes);
                }
                c.interface_address = map;
            }
            ITEM_DEFAULT_INTERFACE_ADDRESS => {
                let count = r.uvarint()? as usize;
                let mut prefixes = Vec::new();
                for _ in 0..count {
                    prefixes.push(r.prefix()?);
                }
                c.interface_address.insert(String::new(), prefixes);
            }
            ITEM_FINAL => {
                c.invert = r.byte()? != 0;
                return Ok(c);
            }
            other => {
                return Err(msg(format!(
                    "unknown rule item type: {other}, last type: {last_item}"
                )));
            }
        }
        last_item = item;
    }
}

/// Parse an SRS binary rule-set (common/srs/binary.go Read).
pub fn parse_srs(bytes: &[u8]) -> Result<Vec<HeadlessRule>, CoreError> {
    if bytes.len() < 4 || &bytes[..3] != MAGIC {
        return Err(msg("invalid sing-box rule-set file"));
    }
    let version = bytes[3];
    if version > SRS_VERSION_CURRENT {
        return Err(msg(format!("unsupported version: {version}")));
    }
    let mut decoder = flate2::read::ZlibDecoder::new(&bytes[4..]);
    let mut plain = Vec::new();
    decoder
        .read_to_end(&mut plain)
        .map_err(|e| msg(format!("srs: zlib: {e}")))?;
    let mut r = Reader {
        data: &plain,
        pos: 0,
    };
    let len = r.uvarint()? as usize;
    let mut rules = Vec::new();
    for i in 0..len {
        rules.push(read_rule(&mut r, 0).map_err(|e| msg(format!("read rule[{i}]: {e}")))?);
    }
    Ok(rules)
}

// ---- Writing (fixture generation / future `rule-set compile`) ----

fn write_uvarint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut b = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            b |= 0x80;
        }
        out.push(b);
        if value == 0 {
            break;
        }
    }
}

fn write_string_list(out: &mut Vec<u8>, item: u8, values: &[String]) {
    out.push(item);
    write_uvarint(out, values.len() as u64);
    for v in values {
        write_uvarint(out, v.len() as u64);
        out.extend_from_slice(v.as_bytes());
    }
}

fn write_u16_list(out: &mut Vec<u8>, item: u8, values: &[u16]) {
    out.push(item);
    write_uvarint(out, values.len() as u64);
    for v in values {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Build a succinct set from sorted keys (set.go newSuccinctSet) and
/// serialize it (set.go Write).
fn write_succinct_set(out: &mut Vec<u8>, keys: &[Vec<u8>]) {
    let mut leaves: Vec<u64> = Vec::new();
    let mut label_bitmap: Vec<u64> = Vec::new();
    let mut labels: Vec<u8> = Vec::new();
    let set_bit = |bm: &mut Vec<u64>, i: usize| {
        while i >> 6 >= bm.len() {
            bm.push(0);
        }
        bm[i >> 6] |= 1u64 << (i & 63);
    };
    // queue of (start, end, col)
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
            // labelBitmap bit 0 (ensure capacity)
            while l_idx >> 6 >= label_bitmap.len() {
                label_bitmap.push(0);
            }
            l_idx += 1;
        }
        set_bit(&mut label_bitmap, l_idx);
        l_idx += 1;
        i += 1;
    }
    out.push(0);
    write_uvarint(out, leaves.len() as u64);
    for w in &leaves {
        out.extend_from_slice(&w.to_be_bytes());
    }
    write_uvarint(out, label_bitmap.len() as u64);
    for w in &label_bitmap {
        out.extend_from_slice(&w.to_be_bytes());
    }
    write_uvarint(out, labels.len() as u64);
    out.extend_from_slice(&labels);
}

fn write_domain_matcher(out: &mut Vec<u8>, domains: &[String], suffixes: &[String]) {
    // matcher.go NewMatcher (non-legacy).
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for suffix in suffixes {
        if let Some(rest) = suffix.strip_prefix('.') {
            let _ = rest;
            keys.push(reverse_domain(format!("\r{suffix}").as_bytes()));
        } else {
            keys.push(reverse_domain(format!("\n{suffix}").as_bytes()));
        }
    }
    for domain in domains {
        keys.push(reverse_domain(domain.as_bytes()));
    }
    keys.sort();
    keys.dedup();
    write_succinct_set(out, &keys);
}

/// Inverse of dump_adguard (adguard_matcher.go Add).
fn write_adguard_matcher(out: &mut Vec<u8>, lines: &[String]) {
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for line in lines {
        let (prefix, rest) = if let Some(rest) = line.strip_prefix("||") {
            ("\n", rest)
        } else if let Some(rest) = line.strip_prefix('|') {
            ("", rest)
        } else {
            ("\r", line.as_str())
        };
        let (domain, end_anchor) = match rest.strip_suffix('^') {
            Some(domain) => (domain, true),
            None => (rest, false),
        };
        let mut plain = format!("{prefix}{domain}");
        if !end_anchor {
            plain.push('\u{8}');
        }
        keys.push(reverse_domain(plain.as_bytes()));
    }
    keys.sort();
    keys.dedup();
    write_succinct_set(out, &keys);
}

fn write_ip_set(out: &mut Vec<u8>, cidrs: &[String]) -> Result<(), CoreError> {
    // ip_set.go writeIPSet: ranges from CIDRs (unmerged is fine for
    // readers; official merges via netipx).
    out.push(1);
    out.extend_from_slice(&(cidrs.len() as u64).to_be_bytes());
    for cidr in cidrs {
        let (addr, prefix) = cidr
            .split_once('/')
            .ok_or_else(|| msg(format!("srs: bad cidr {cidr}")))?;
        let ip: std::net::IpAddr = addr
            .parse()
            .map_err(|_| msg(format!("srs: bad cidr {cidr}")))?;
        let prefix: u32 = prefix
            .parse()
            .map_err(|_| msg(format!("srs: bad cidr {cidr}")))?;
        let (bytes, bits): (Vec<u8>, u32) = match ip {
            std::net::IpAddr::V4(v4) => (v4.octets().to_vec(), 32),
            std::net::IpAddr::V6(v6) => (v6.octets().to_vec(), 128),
        };
        let value = bytes.iter().fold(0u128, |a, b| (a << 8) | *b as u128);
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
        for v in [from, to] {
            write_uvarint(out, bytes.len() as u64);
            if bytes.len() == 4 {
                out.extend_from_slice(&(v as u32).to_be_bytes());
            } else {
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
    }
    Ok(())
}

fn write_rule(out: &mut Vec<u8>, rule: &HeadlessRule) -> Result<(), CoreError> {
    match rule {
        HeadlessRule::Logical {
            mode,
            rules,
            invert,
        } => {
            out.push(1);
            out.push(if mode == "or" { 1 } else { 0 });
            write_uvarint(out, rules.len() as u64);
            for sub in rules {
                write_rule(out, sub)?;
            }
            out.push(*invert as u8);
            Ok(())
        }
        HeadlessRule::Default(c) => {
            out.push(0);
            if !c.query_type.is_empty() {
                write_u16_list(out, ITEM_QUERY_TYPE, &c.query_type);
            }
            if !c.network.is_empty() {
                write_string_list(out, ITEM_NETWORK, &c.network);
            }
            if !c.domain.is_empty() || !c.domain_suffix.is_empty() {
                out.push(ITEM_DOMAIN);
                write_domain_matcher(out, &c.domain, &c.domain_suffix);
            }
            if !c.domain_keyword.is_empty() {
                write_string_list(out, ITEM_DOMAIN_KEYWORD, &c.domain_keyword);
            }
            if !c.domain_regex.is_empty() {
                write_string_list(out, ITEM_DOMAIN_REGEX, &c.domain_regex);
            }
            if !c.source_ip_cidr.is_empty() {
                out.push(ITEM_SOURCE_IP_CIDR);
                write_ip_set(out, &c.source_ip_cidr)?;
            }
            if !c.ip_cidr.is_empty() {
                out.push(ITEM_IP_CIDR);
                write_ip_set(out, &c.ip_cidr)?;
            }
            if !c.source_port.is_empty() {
                write_u16_list(out, ITEM_SOURCE_PORT, &c.source_port);
            }
            if !c.source_port_range.is_empty() {
                write_string_list(out, ITEM_SOURCE_PORT_RANGE, &c.source_port_range);
            }
            if !c.port.is_empty() {
                write_u16_list(out, ITEM_PORT, &c.port);
            }
            if !c.port_range.is_empty() {
                write_string_list(out, ITEM_PORT_RANGE, &c.port_range);
            }
            if !c.process_name.is_empty() {
                write_string_list(out, ITEM_PROCESS_NAME, &c.process_name);
            }
            if !c.process_path.is_empty() {
                write_string_list(out, ITEM_PROCESS_PATH, &c.process_path);
            }
            if !c.process_path_regex.is_empty() {
                write_string_list(out, ITEM_PROCESS_PATH_REGEX, &c.process_path_regex);
            }
            if !c.package_name.is_empty() {
                write_string_list(out, ITEM_PACKAGE_NAME, &c.package_name);
            }
            if !c.package_name_regex.is_empty() {
                write_string_list(out, ITEM_PACKAGE_NAME_REGEX, &c.package_name_regex);
            }
            if !c.adguard_domain.is_empty() {
                out.push(ITEM_ADGUARD);
                write_adguard_matcher(out, &c.adguard_domain);
            }
            if !c.network_type.is_empty() {
                out.push(ITEM_NETWORK_TYPE);
                write_uvarint(out, c.network_type.len() as u64);
                for t in &c.network_type {
                    out.push(match t.as_str() {
                        "wifi" => 0,
                        "cellular" => 1,
                        "ethernet" => 2,
                        _ => 3,
                    });
                }
            }
            if c.network_is_expensive {
                out.push(ITEM_NETWORK_EXPENSIVE);
            }
            if c.network_is_constrained {
                out.push(ITEM_NETWORK_CONSTRAINED);
            }
            if !c.wifi_ssid.is_empty() {
                write_string_list(out, ITEM_WIFI_SSID, &c.wifi_ssid);
            }
            if !c.wifi_bssid.is_empty() {
                write_string_list(out, ITEM_WIFI_BSSID, &c.wifi_bssid);
            }
            out.push(ITEM_FINAL);
            out.push(c.invert as u8);
            Ok(())
        }
    }
}

/// Serialize headless rules as SRS binary (common/srs/binary.go
/// Write, version 5).
pub fn write_srs(rules: &[HeadlessRule]) -> Result<Vec<u8>, CoreError> {
    write_srs_version(rules, SRS_VERSION_CURRENT)
}

/// Write with an explicit SRS version (rule-set convert writes
/// version 2, cmd_rule_set_convert.go). Item encoding is the
/// current writer's; callers must only pass rules whose items
/// exist in that version (adguard/domain_regex/logical/invert).
pub fn write_srs_version(rules: &[HeadlessRule], version: u8) -> Result<Vec<u8>, CoreError> {
    let mut plain = Vec::new();
    write_uvarint(&mut plain, rules.len() as u64);
    for rule in rules {
        write_rule(&mut plain, rule)?;
    }
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(version);
    let mut encoder = flate2::write::ZlibEncoder::new(&mut out, flate2::Compression::best());
    use std::io::Write;
    encoder
        .write_all(&plain)
        .map_err(|e| msg(format!("srs: zlib: {e}")))?;
    encoder
        .finish()
        .map_err(|e| msg(format!("srs: zlib: {e}")))?;
    Ok(out)
}
