//! Legacy geoip/geosite databases (option/route.go GeoIPOptions /
//! GeositeOptions; route/rule/rule_item_geoip.go,
//! rule_item_geosite.go). GeoIP is a MaxMind DB (sing-geoip
//! geoip.db: country.iso_code), geosite is the v2ray geosite.dat
//! protobuf (sing-geosite geosite.db).

use std::collections::HashMap;
use std::net::IpAddr;

/// One geosite entry, precompiled at load: values are
/// lowercased once and regex entries compiled once
/// (invalid regex = `Other`, never matches — the old
/// per-match `Regex::new(..).is_ok_and(..)` outcome).
/// The pattern is lowercased before compiling, exactly
/// as the old per-match path did.
pub enum GeositeEntry {
    Plain(String),
    Regex(regex::Regex),
    Domain(String),
    Full(String),
    Other,
}

#[derive(Default)]
pub struct GeoDb {
    pub geoip: Option<Mmdb>,
    pub geosite: HashMap<String, Vec<GeositeEntry>>,
}

/// Lowercase + regex-compile parsed geosite entries once.
fn compile_geosite(
    parsed: HashMap<String, Vec<(u32, String)>>,
) -> HashMap<String, Vec<GeositeEntry>> {
    parsed
        .into_iter()
        .map(|(code, domains)| {
            let entries = domains
                .into_iter()
                .map(|(kind, value)| {
                    let value = value.to_ascii_lowercase();
                    match kind {
                        0 => GeositeEntry::Plain(value),
                        1 => regex::Regex::new(&value)
                            .map(GeositeEntry::Regex)
                            .unwrap_or(GeositeEntry::Other),
                        2 => GeositeEntry::Domain(value),
                        3 => GeositeEntry::Full(value),
                        _ => GeositeEntry::Other,
                    }
                })
                .collect();
            (code, entries)
        })
        .collect()
}

impl GeoDb {
    pub fn load(geoip_path: Option<&str>, geosite_path: Option<&str>) -> Self {
        let geoip = geoip_path
            .and_then(|path| std::fs::read(path).ok())
            .and_then(|data| Mmdb::parse(data).ok());
        let geosite = geosite_path
            .and_then(|path| std::fs::read(path).ok())
            .map(|data| compile_geosite(parse_geosite(&data)))
            .unwrap_or_default();
        GeoDb { geoip, geosite }
    }

    pub fn country(&self, ip: IpAddr) -> Option<String> {
        self.geoip.as_ref()?.lookup_country(ip)
    }

    pub fn geosite_match(&self, code: &str, host: &str) -> bool {
        let Some(domains) = self.geosite.get(&code.to_ascii_uppercase()) else {
            return false;
        };
        let host: std::borrow::Cow<'_, str> = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            host.to_ascii_lowercase().into()
        } else {
            host.into()
        };
        domains.iter().any(|entry| match entry {
            GeositeEntry::Plain(value) => host.contains(value.as_str()),
            GeositeEntry::Regex(re) => re.is_match(&host),
            GeositeEntry::Domain(value) => {
                host == value.as_str()
                    || (host.len() > value.len()
                        && host.ends_with(value.as_str())
                        && host.as_bytes()[host.len() - value.len() - 1] == b'.')
            }
            GeositeEntry::Full(value) => host == value.as_str(),
            GeositeEntry::Other => false,
        })
    }
}

/// Minimal MaxMind DB reader (search tree + data section).
pub struct Mmdb {
    data: Vec<u8>,
    node_count: usize,
    record_size: usize,
    ip_version: u32,
    tree_size: usize,
}

impl Mmdb {
    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
        let marker_at = data
            .windows(MARKER.len())
            .rposition(|window| window == MARKER)
            .ok_or("mmdb metadata marker not found")?;
        let (meta, _) = decode_value(&data, marker_at + MARKER.len(), 0)?;
        let get_u32 = |key: &str| -> Option<u32> {
            match meta.get(key) {
                Some(MmdbValue::Uint(n)) => Some(*n as u32),
                _ => None,
            }
        };
        let node_count = get_u32("node_count").ok_or("mmdb node_count")? as usize;
        let record_size = get_u32("record_size").ok_or("mmdb record_size")? as usize;
        let ip_version = get_u32("ip_version").unwrap_or(6);
        let tree_size = node_count * record_size * 2 / 8;
        Ok(Mmdb {
            data,
            node_count,
            record_size,
            ip_version,
            tree_size,
        })
    }

    fn node_record(&self, node: usize, right: bool) -> Option<usize> {
        let bits = node * self.record_size * 2 + if right { self.record_size } else { 0 };
        let mut value = 0usize;
        for i in 0..self.record_size {
            let bit = bits + i;
            let byte = *self.data.get(bit / 8)?;
            value = (value << 1) | usize::from((byte >> (7 - bit % 8)) & 1);
        }
        Some(value)
    }

    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        let bits: Vec<bool> = match (self.ip_version, ip) {
            (6, IpAddr::V4(v4)) => {
                let mut bits = vec![false; 96];
                bits[80..96].copy_from_slice(&[true; 16]);
                for byte in v4.octets() {
                    for i in (0..8).rev() {
                        bits.push((byte >> i) & 1 == 1);
                    }
                }
                bits
            }
            (_, IpAddr::V4(v4)) => v4
                .octets()
                .iter()
                .flat_map(|byte| (0..8).rev().map(move |i| (byte >> i) & 1 == 1))
                .collect(),
            (_, IpAddr::V6(v6)) => v6
                .octets()
                .iter()
                .flat_map(|byte| (0..8).rev().map(move |i| (byte >> i) & 1 == 1))
                .collect(),
        };
        let mut node = 0usize;
        for bit in bits {
            if node >= self.node_count {
                break;
            }
            node = self.node_record(node, bit)?;
        }
        if node <= self.node_count {
            return None;
        }
        let offset = self.tree_size + 16 + (node - self.node_count - 16);
        let (value, _) = decode_value(&self.data, offset, self.tree_size + 16).ok()?;
        match value.get("country").and_then(|c| c.get("iso_code")) {
            Some(MmdbValue::Str(code)) => Some(code.clone()),
            _ => match value
                .get("registered_country")
                .and_then(|c| c.get("iso_code"))
            {
                Some(MmdbValue::Str(code)) => Some(code.clone()),
                _ => None,
            },
        }
    }
}

#[derive(Debug, Clone)]
enum MmdbValue {
    Str(String),
    Uint(u128),
    Map(Vec<(String, MmdbValue)>),
    List(#[allow(dead_code)] Vec<MmdbValue>),
    Other,
}

impl MmdbValue {
    fn get(&self, key: &str) -> Option<&MmdbValue> {
        match self {
            MmdbValue::Map(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }
}

fn decode_value(
    data: &[u8],
    offset: usize,
    data_base: usize,
) -> Result<(MmdbValue, usize), String> {
    let control = *data.get(offset).ok_or("mmdb eof")?;
    let mut kind = control >> 5;
    let mut pos = offset + 1;
    if kind == 0 {
        let ext = *data.get(pos).ok_or("mmdb eof")?;
        kind = ext + 7;
        pos += 1;
    }
    let size_bits = control & 0x1f;
    let size = match size_bits {
        0..=28 => size_bits as usize,
        29 => {
            let extra = *data.get(pos).ok_or("mmdb eof")? as usize;
            pos += 1;
            29 + extra
        }
        30 => {
            let extra = u16::from_be_bytes([
                *data.get(pos).ok_or("mmdb eof")?,
                *data.get(pos + 1).ok_or("mmdb eof")?,
            ]) as usize;
            pos += 2;
            285 + extra
        }
        _ => {
            let extra = u32::from_be_bytes([
                *data.get(pos).ok_or("mmdb eof")?,
                *data.get(pos + 1).ok_or("mmdb eof")?,
                *data.get(pos + 2).ok_or("mmdb eof")?,
                *data.get(pos + 3).ok_or("mmdb eof")?,
            ]) as usize;
            pos += 4;
            65821 + extra
        }
    };
    match kind {
        1 => {
            // Pointer.
            let pointer_size = (control >> 3) & 0x3;
            let base = ((control & 0x07) as usize) << (8 * (pointer_size as usize + 1));
            let mut value = base;
            for i in 0..=pointer_size as usize {
                value |= (*data.get(pos + i).ok_or("mmdb eof")? as usize)
                    << (8 * (pointer_size as usize - i));
            }
            let add = [0usize, 2048, 526336, 0][pointer_size as usize];
            let (resolved, _) = decode_value(data, data_base + value + add, data_base)?;
            Ok((resolved, pos + pointer_size as usize + 1))
        }
        2 => {
            let bytes = data.get(pos..pos + size).ok_or("mmdb eof")?;
            Ok((
                MmdbValue::Str(String::from_utf8_lossy(bytes).into_owned()),
                pos + size,
            ))
        }
        5 | 6 | 9 => {
            let mut value = 0u128;
            for i in 0..size {
                value = (value << 8) | u128::from(*data.get(pos + i).ok_or("mmdb eof")?);
            }
            Ok((MmdbValue::Uint(value), pos + size))
        }
        7 => {
            let mut entries = Vec::new();
            let mut cursor = pos;
            for _ in 0..size {
                let (key, next) = decode_value(data, cursor, data_base)?;
                cursor = next;
                let (value, next) = decode_value(data, cursor, data_base)?;
                cursor = next;
                if let MmdbValue::Str(key) = key {
                    entries.push((key, value));
                }
            }
            Ok((MmdbValue::Map(entries), cursor))
        }
        11 => {
            let mut items = Vec::new();
            let mut cursor = pos;
            for _ in 0..size {
                let (value, next) = decode_value(data, cursor, data_base)?;
                cursor = next;
                items.push(value);
            }
            Ok((MmdbValue::List(items), cursor))
        }
        _ => Ok((MmdbValue::Other, pos + size)),
    }
}

/// geosite.dat protobuf: GeoSiteList{entry=1{country_code=1,
/// domain=2{type=1,value=2}}}.
pub fn parse_geosite(data: &[u8]) -> HashMap<String, Vec<(u32, String)>> {
    fn varint(data: &[u8], pos: &mut usize) -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = *data.get(*pos)?;
            *pos += 1;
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
    fn fields(data: &[u8]) -> Vec<(u64, u64, &[u8])> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            let Some(tag) = varint(data, &mut pos) else {
                break;
            };
            let (field, wire) = (tag >> 3, tag & 7);
            match wire {
                0 => {
                    let Some(value) = varint(data, &mut pos) else {
                        break;
                    };
                    out.push((field, value, &[][..]));
                }
                2 => {
                    let Some(len) = varint(data, &mut pos) else {
                        break;
                    };
                    let Some(bytes) = data.get(pos..pos + len as usize) else {
                        break;
                    };
                    out.push((field, 0, bytes));
                    pos += len as usize;
                }
                1 => pos += 8,
                5 => pos += 4,
                _ => break,
            }
        }
        out
    }
    let mut out: HashMap<String, Vec<(u32, String)>> = HashMap::new();
    for (field, _, entry) in fields(data) {
        if field != 1 {
            continue;
        }
        let mut code = String::new();
        let mut domains = Vec::new();
        for (field, _, bytes) in fields(entry) {
            match field {
                1 => code = String::from_utf8_lossy(bytes).into_owned(),
                2 => {
                    let mut kind = 0u32;
                    let mut value = String::new();
                    for (field, var, bytes) in fields(bytes) {
                        match field {
                            1 => kind = var as u32,
                            2 => value = String::from_utf8_lossy(bytes).into_owned(),
                            _ => {}
                        }
                    }
                    if !value.is_empty() {
                        domains.push((kind, value));
                    }
                }
                _ => {}
            }
        }
        if !code.is_empty() {
            out.insert(code.to_ascii_uppercase(), domains);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value > 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                return out;
            }
        }
    }

    fn field_bytes(number: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = varint(number << 3 | 2);
        out.extend(varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn geosite_dat_parse_and_match() {
        let mut domain = varint(1 << 3);
        domain.extend(varint(2)); // Domain
        domain.extend(field_bytes(2, b"example.com"));
        let mut entry = field_bytes(1, b"CN");
        entry.extend(field_bytes(2, &domain));
        let data = field_bytes(1, &entry);
        let db = GeoDb {
            geoip: None,
            geosite: compile_geosite(parse_geosite(&data)),
        };
        assert!(db.geosite_match("cn", "www.example.com"));
        assert!(db.geosite_match("CN", "example.com"));
        assert!(!db.geosite_match("CN", "notexample.com"));
    }
}
