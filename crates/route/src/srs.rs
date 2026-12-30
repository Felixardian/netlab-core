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
//! `common/domain/adguard_matcher.go` (same set, AdGuard rules).
//! Current version is 5 (`constant/rule.go` RuleSetVersionCurrent);
//! item version gates: adguard>=2, network_type/expensive/
//! constrained>=3, interface address>=4, package_name_regex>=5.
//!
//! Domain and AdGuard matchers stay compact succinct sets
//! matched by walking the trie (official matcher.go /
//! adguard_matcher.go Match); IP sets stay merged ranges
//! split by family. Expansion happens only on
//! decompile/export.

use common::{msg, CoreError};
use common::{AdguardSet, Conditions, DomainSet, HeadlessRule, IpRanges};
use std::collections::BTreeMap;
use std::io::Read;

const MAGIC: &[u8; 3] = b"SRS";
pub const SRS_VERSION_CURRENT: u8 = 5;

/// Boundedness batch 3: cap on decompressed SRS plain
/// text. A small zlib bomb must not expand unbounded
/// into memory; real rule-sets (even country-scale
/// domain/IP lists) sit far below 128MiB of plain text.
/// Oversize input is rejected and the caller keeps the
/// previously installed rules.
pub const MAX_SRS_PLAIN_BYTES: usize = 128 << 20;

/// Preallocation ceiling for count-headed lists: counts
/// are validated against the remaining input, but a
/// forged-but-plausible count must still not force a
/// huge up-front allocation; growth stays amortized.
const MAX_PREALLOC: usize = 1 << 16;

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
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| msg("srs: unexpected EOF"))?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    /// Validate a count header against the bytes that
    /// must follow it (`min_each` encoded bytes per
    /// entry) before allocating for it: a forged count
    /// in a tiny file is rejected here instead of
    /// forcing a giant preallocation.
    fn check_count(&self, count: usize, min_each: usize, what: &str) -> Result<(), CoreError> {
        if count > self.remaining() / min_each.max(1) {
            return Err(msg(format!(
                "srs: {what} count {count} exceeds remaining input"
            )));
        }
        Ok(())
    }
    fn uvarint(&mut self) -> Result<u64, CoreError> {
        let mut result: u64 = 0;
        let mut shift = 0;
        loop {
            let b = self.byte()?;
            if shift == 63 && b > 1 {
                return Err(msg("srs: varint overflow"));
            }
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
    fn count(&mut self, min_each: usize, what: &str) -> Result<usize, CoreError> {
        let count = usize::try_from(self.uvarint()?)
            .map_err(|_| msg(format!("srs: {what} count overflow")))?;
        self.check_count(count, min_each, what)?;
        Ok(count)
    }
    fn string_list(&mut self) -> Result<Vec<String>, CoreError> {
        // Each entry carries at least a length varint.
        let len = self.count(1, "string list")?;
        let mut out = Vec::with_capacity(len.min(MAX_PREALLOC));
        for _ in 0..len {
            let n = self.uvarint()? as usize;
            out.push(String::from_utf8_lossy(self.bytes(n)?).into_owned());
        }
        Ok(out)
    }
    fn u16_list(&mut self) -> Result<Vec<u16>, CoreError> {
        let len = self.count(2, "u16 list")?;
        let mut out = Vec::with_capacity(len.min(MAX_PREALLOC));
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
        if u32::from(bits) > if len == 4 { 32 } else { 128 } {
            return Err(msg("srs: invalid prefix bits"));
        }
        let ip: std::net::IpAddr = if len == 4 {
            std::net::Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]).into()
        } else {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(addr);
            std::net::Ipv6Addr::from(octets).into()
        };
        Ok(format!("{ip}/{bits}"))
    }
    fn ip_set(&mut self) -> Result<IpRanges, CoreError> {
        // common/srs/ip_set.go readIPSet: keep merged ranges.
        let version = self.byte()?;
        if version != 1 {
            return Err(msg("srs: invalid ip set version"));
        }
        let count = u64::from_be_bytes(self.bytes(8)?.try_into().unwrap());
        // Each range encodes two length-prefixed
        // addresses: at least 2*(1+4) bytes.
        let count = usize::try_from(count).map_err(|_| msg("srs: ip set count overflow"))?;
        self.check_count(count, 10, "ip set")?;
        let mut ranges = Vec::with_capacity(count.min(MAX_PREALLOC));
        for _ in 0..count {
            let (from_len, from) = self.ip_set_addr()?;
            let (to_len, to) = self.ip_set_addr()?;
            if from_len != to_len {
                return Err(msg("srs: ip set range family mismatch"));
            }
            if from > to {
                return Err(msg("srs: ip set range inverted"));
            }
            ranges.push((from_len == 16, from, to));
        }
        Ok(IpRanges::from_ranges(ranges))
    }
    /// (address length, value) read in place: no
    /// per-address Vec allocation at IP-set scale.
    fn ip_set_addr(&mut self) -> Result<(usize, u128), CoreError> {
        let len = self.uvarint()? as usize;
        if len != 4 && len != 16 {
            return Err(msg("srs: invalid ip set address length"));
        }
        let bytes = self.bytes(len)?;
        Ok((len, bytes.iter().fold(0u128, |a, b| (a << 8) | *b as u128)))
    }
}

/// Read a succinct set (sagernet/sing common/domain/set.go
/// readSuccinctSet) keeping it compact.
fn read_domain_set(r: &mut Reader) -> Result<DomainSet, CoreError> {
    let _version = r.byte()?;
    let read_u64s = |r: &mut Reader| -> Result<Vec<u64>, CoreError> {
        let len = r.count(8, "succinct set bitmap")?;
        let mut out = Vec::with_capacity(len.min(MAX_PREALLOC));
        for _ in 0..len {
            out.push(u64::from_be_bytes(r.bytes(8)?.try_into().unwrap()));
        }
        Ok(out)
    };
    let leaves = read_u64s(r)?;
    let label_bitmap = read_u64s(r)?;
    let label_len = usize::try_from(r.uvarint()?).map_err(|_| msg("srs: label count overflow"))?;
    let labels = r.bytes(label_len)?.to_vec();
    DomainSet::from_parts(leaves, label_bitmap, labels).map_err(msg)
}

fn reverse_domain(domain: &[u8]) -> Vec<u8> {
    // matcher.go reverseDomain reverses runes; domains are ASCII in
    // practice (punycode), byte reversal is equivalent there.
    domain.iter().rev().copied().collect()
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
            // Each sub-rule encodes at least type+final+invert.
            let len = r.count(3, "logical rule")?;
            let mut rules = Vec::with_capacity(len.min(MAX_PREALLOC));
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
                c.domain_set = Some(read_domain_set(r)?);
            }
            ITEM_DOMAIN_KEYWORD => c.domain_keyword = r.string_list()?,
            ITEM_DOMAIN_REGEX => c.domain_regex = r.string_list()?,
            ITEM_SOURCE_IP_CIDR => c.source_ip_ranges = r.ip_set()?,
            ITEM_IP_CIDR => {
                c.ip_set_present = true;
                c.ip_ranges = r.ip_set()?;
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
                // ReadAdGuardMatcher: keep the succinct set
                // as-is, never expand to rule lines.
                c.adguard_set = Some(AdguardSet::from_domain_set(read_domain_set(r)?));
            }
            ITEM_NETWORK_TYPE => {
                let len = r.count(1, "network type")?;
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
                // Each entry: type byte + count varint.
                let size = r.count(2, "interface address")?;
                let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for _ in 0..size {
                    let key = match r.byte()? {
                        0 => "wifi",
                        1 => "cellular",
                        2 => "ethernet",
                        3 => "other",
                        other => return Err(msg(format!("srs: unknown interface type: {other}"))),
                    };
                    // Each prefix: len varint + 4 addr + bits.
                    let count = r.count(6, "interface prefix")?;
                    let mut prefixes = Vec::with_capacity(count.min(MAX_PREALLOC));
                    for _ in 0..count {
                        prefixes.push(r.prefix()?);
                    }
                    map.insert(key.into(), prefixes);
                }
                c.interface_address = map;
            }
            ITEM_DEFAULT_INTERFACE_ADDRESS => {
                let count = r.count(6, "interface prefix")?;
                let mut prefixes = Vec::with_capacity(count.min(MAX_PREALLOC));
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
    parse_srs_capped(bytes, MAX_SRS_PLAIN_BYTES)
}

fn parse_srs_capped(bytes: &[u8], plain_cap: usize) -> Result<Vec<HeadlessRule>, CoreError> {
    if bytes.len() < 4 || &bytes[..3] != MAGIC {
        return Err(msg("invalid sing-box rule-set file"));
    }
    let version = bytes[3];
    if version > SRS_VERSION_CURRENT {
        return Err(msg(format!("unsupported version: {version}")));
    }
    // Streaming take(cap+1): a zlib bomb is rejected as
    // soon as it crosses the cap instead of expanding
    // unbounded first (boundedness batch 3).
    let decoder = flate2::read::ZlibDecoder::new(&bytes[4..]);
    let mut plain = Vec::new();
    decoder
        .take(plain_cap as u64 + 1)
        .read_to_end(&mut plain)
        .map_err(|e| msg(format!("srs: zlib: {e}")))?;
    if plain.len() > plain_cap {
        return Err(msg(format!(
            "rule-set content too large: srs plain text exceeds {plain_cap} bytes"
        )));
    }
    let mut r = Reader {
        data: &plain,
        pos: 0,
    };
    // Each rule encodes at least type+final+invert.
    let len = r.count(3, "rule")?;
    let mut rules = Vec::with_capacity(len.min(MAX_PREALLOC));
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

fn write_ip_set(out: &mut Vec<u8>, ranges: &IpRanges) {
    // ip_set.go writeIPSet: merged ranges.
    out.push(1);
    out.extend_from_slice(&(ranges.len() as u64).to_be_bytes());
    for (is_v6, from, to) in ranges.ranges() {
        for v in [from, to] {
            if is_v6 {
                write_uvarint(out, 16);
                out.extend_from_slice(&v.to_be_bytes());
            } else {
                write_uvarint(out, 4);
                out.extend_from_slice(&(v as u32).to_be_bytes());
            }
        }
    }
}

fn write_domain_set(out: &mut Vec<u8>, set: &DomainSet) {
    let (leaves, label_bitmap, labels) = set.parts();
    out.push(0);
    write_uvarint(out, leaves.len() as u64);
    for w in leaves {
        out.extend_from_slice(&w.to_be_bytes());
    }
    write_uvarint(out, label_bitmap.len() as u64);
    for w in label_bitmap {
        out.extend_from_slice(&w.to_be_bytes());
    }
    write_uvarint(out, labels.len() as u64);
    out.extend_from_slice(labels);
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
            // common/srs/binary.go writeRule: SRS cannot encode a
            // non-default strategy (including inherited strategies).
            if c.domain_match_strategy
                .as_deref()
                .is_some_and(|s| !matches!(s, "" | "as_is"))
            {
                return Err(msg(
                    "domain_match_strategy is not supported in binary rule-sets; use source format",
                ));
            }
            out.push(0);
            if !c.query_type.is_empty() {
                write_u16_list(out, ITEM_QUERY_TYPE, &c.query_type);
            }
            if !c.network.is_empty() {
                write_string_list(out, ITEM_NETWORK, &c.network);
            }
            if !c.domain.is_empty() || !c.domain_suffix.is_empty() || c.domain_set.is_some() {
                out.push(ITEM_DOMAIN);
                if c.domain.is_empty() && c.domain_suffix.is_empty() {
                    write_domain_set(out, c.domain_set.as_ref().unwrap());
                } else {
                    let (domains, suffixes) = c.domain_lists();
                    write_domain_matcher(out, &domains, &suffixes);
                }
            }
            if !c.domain_keyword.is_empty() {
                write_string_list(out, ITEM_DOMAIN_KEYWORD, &c.domain_keyword);
            }
            if !c.domain_regex.is_empty() {
                write_string_list(out, ITEM_DOMAIN_REGEX, &c.domain_regex);
            }
            if !c.source_ip_cidr.is_empty() || !c.source_ip_ranges.is_empty() {
                out.push(ITEM_SOURCE_IP_CIDR);
                write_ip_set(
                    out,
                    &c.source_ip_ranges
                        .merged_with(&IpRanges::from_cidrs(&c.source_ip_cidr)),
                );
            }
            if !c.ip_cidr.is_empty() || !c.ip_ranges.is_empty() || c.ip_set_present {
                out.push(ITEM_IP_CIDR);
                write_ip_set(
                    out,
                    &c.ip_ranges.merged_with(&IpRanges::from_cidrs(&c.ip_cidr)),
                );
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
            if !c.adguard_domain.is_empty() || c.adguard_set.is_some() {
                out.push(ITEM_ADGUARD);
                // Write the resident succinct set directly;
                // uncompacted lines merge by key.
                match &c.adguard_set {
                    Some(set) if c.adguard_domain.is_empty() => {
                        write_domain_set(out, set.domain_set())
                    }
                    Some(set) => {
                        write_domain_set(out, set.merged_with_lines(&c.adguard_domain).domain_set())
                    }
                    None => write_domain_set(
                        out,
                        AdguardSet::from_lines(&c.adguard_domain).domain_set(),
                    ),
                }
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

#[cfg(test)]
mod bounded_tests {
    use super::*;
    use std::io::Write;

    fn zlib_srs(plain: &[u8]) -> Vec<u8> {
        let mut out = b"SRS".to_vec();
        out.push(SRS_VERSION_CURRENT);
        let mut encoder = flate2::write::ZlibEncoder::new(&mut out, flate2::Compression::best());
        encoder.write_all(plain).unwrap();
        encoder.finish().unwrap();
        out
    }

    #[test]
    fn zlib_bomb_rejected_at_plain_cap() {
        // 1MiB of zeros compresses to ~1KiB; with a 64KiB
        // test cap the stream is cut and rejected.
        let bomb = zlib_srs(&vec![0u8; 1 << 20]);
        assert!(bomb.len() < 8192, "fixture must be a bomb: {}", bomb.len());
        let err = parse_srs_capped(&bomb, 64 << 10).unwrap_err();
        assert!(
            err.to_string().contains("too large"),
            "unexpected error: {err}"
        );
        // Under the cap the same shape parses (rule count
        // 0 + padding is not valid SRS, so use a real
        // empty rule-set through the writer).
        let empty = write_srs(&[]).unwrap();
        assert_eq!(parse_srs(&empty).unwrap().len(), 0);
    }

    #[test]
    fn forged_count_headers_rejected_without_prealloc() {
        // Rule count claiming a billion rules in a tiny file.
        let mut plain = Vec::new();
        write_uvarint(&mut plain, 1_000_000_000);
        plain.extend_from_slice(&[0, 0xFF, 0]);
        let err = parse_srs(&zlib_srs(&plain)).unwrap_err();
        assert!(err.to_string().contains("exceeds remaining"), "{err}");

        // String list count forged inside one rule.
        let mut plain = Vec::new();
        write_uvarint(&mut plain, 1);
        plain.push(0); // default rule
        plain.push(ITEM_DOMAIN_KEYWORD);
        write_uvarint(&mut plain, 1_000_000_000);
        plain.extend_from_slice(&[1, b'a', 0xFF, 0]);
        let err = parse_srs(&zlib_srs(&plain)).unwrap_err();
        assert!(err.to_string().contains("exceeds remaining"), "{err}");

        // IP-set range count forged (u64be header).
        let mut plain = Vec::new();
        write_uvarint(&mut plain, 1);
        plain.push(0);
        plain.push(ITEM_IP_CIDR);
        plain.push(1); // ip set version
        plain.extend_from_slice(&1_000_000_000u64.to_be_bytes());
        plain.extend_from_slice(&[0xFF, 0]);
        let err = parse_srs(&zlib_srs(&plain)).unwrap_err();
        assert!(err.to_string().contains("exceeds remaining"), "{err}");

        // Succinct-set bitmap count forged.
        let mut plain = Vec::new();
        write_uvarint(&mut plain, 1);
        plain.push(0);
        plain.push(ITEM_DOMAIN);
        plain.push(0); // set version
        write_uvarint(&mut plain, 1_000_000_000);
        plain.extend_from_slice(&[0xFF, 0]);
        let err = parse_srs(&zlib_srs(&plain)).unwrap_err();
        assert!(err.to_string().contains("exceeds remaining"), "{err}");
    }
}
