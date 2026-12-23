// Split from `rule_match.rs` (layout batch6b, pure move);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// miekg/dns IsDuplicate: same name/type/class and rdata,
/// TTL ignored. Name-valued rdata (CNAME/NS/PTR) compares by
/// canonical target.
pub fn record_duplicate(expected: &Record, record: &Record) -> bool {
    if expected.rtype != record.rtype
        || expected.class != record.class
        || !expected
            .name
            .trim_end_matches('.')
            .eq_ignore_ascii_case(record.name.trim_end_matches('.'))
    {
        return false;
    }
    if matches!(expected.rtype, TYPE_CNAME | 2 | 12) {
        let target = |record: &Record| {
            decode_name(&record.rdata, 0)
                .ok()
                .map(|(name, _)| name.trim_end_matches('.').to_ascii_lowercase())
        };
        return target(expected).is_some() && target(expected) == target(record);
    }
    expected.rdata == record.rdata
}

/// Parse a predefined / expected record line, e.g.
/// `example.com. 300 IN A 1.2.3.4` or
/// `example.com. 300 IN CNAME target.example.`
/// (option/dns_record.go DNSRecordOptions string form;
/// subset: A/AAAA/CNAME/NS/PTR/MX/TXT/SRV/SOA/CAA/HTTPS/SVCB
/// plus the base64 wire form miekg/dns accepts there).
/// HTTPS/SVCB SvcParams beyond alpn/port/ipv4hint/ipv6hint/
/// ech/mandatory/no-default-alpn error explicitly.
/// 154: TXT presentation tokenizer — quoted strings keep
/// inner spaces, \" and \\ escapes; bare tokens split.
pub fn tokenize_txt(input: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut chars = input.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let Some(first) = chars.next() else { break };
        let mut token = String::new();
        if first == '"' {
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => token.push(chars.next()?),
                    c => token.push(c),
                }
            }
        } else {
            token.push(first);
            while let Some(c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                token.push(chars.next().unwrap());
            }
        }
        out.push(token);
    }
    Some(out)
}

/// 157: TTL/time token with optional s/m/h/d/w unit,
/// u32 overflow rejected.
pub fn parse_ttl_token(token: &str) -> Option<u32> {
    let (digits, mult) = match token.chars().last()? {
        's' | 'S' => (&token[..token.len() - 1], 1u64),
        'm' | 'M' => (&token[..token.len() - 1], 60),
        'h' | 'H' => (&token[..token.len() - 1], 3600),
        'd' | 'D' => (&token[..token.len() - 1], 86400),
        'w' | 'W' => (&token[..token.len() - 1], 604800),
        _ => (token, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u64 = digits.parse().ok()?;
    u32::try_from(value.checked_mul(mult)?).ok()
}

pub fn parse_record_line(line: &str, default_name: &str) -> Result<Record, CoreError> {
    // Base64 wire form (dns_record.go: a string that is not a
    // zone-file line is tried as base64 of one wire RR).
    let trimmed = line.trim();
    if !trimmed.contains(char::is_whitespace) {
        if let Some(rr) = parse_wire_record(trimmed) {
            return Ok(rr);
        }
    }
    // 158: zone comment (`; ...`) is legal trailing matter.
    let mut parts: Vec<&str> = Vec::new();
    let mut in_quote = false;
    for part in line.split_whitespace() {
        if !in_quote && part.starts_with(';') {
            break;
        }
        if part.matches('"').count() % 2 == 1 {
            in_quote = !in_quote;
        }
        parts.push(part);
    }
    let mut ttl = 3600u32; // 153: miekg/dns default TTL
    for (i, part) in parts.iter().enumerate() {
        let upper = part.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "A" | "AAAA"
                | "CNAME"
                | "NS"
                | "PTR"
                | "MX"
                | "TXT"
                | "SRV"
                | "SOA"
                | "CAA"
                | "HTTPS"
                | "SVCB"
        ) {
            // 156/157: prefix is [name] [ttl] [class] in
            // ttl/class either order. Only IN supported;
            // explicit malformed TTL errors, never defaults.
            let mut name = default_name.trim_end_matches('.').to_string();
            let mut seen_name = false;
            for token in &parts[..i] {
                let token_upper = token.to_ascii_uppercase();
                if matches!(
                    token_upper.as_str(),
                    "IN" | "CH" | "HS" | "CS" | "ANY" | "NONE"
                ) {
                    if token_upper != "IN" {
                        return Err(msg(format!(
                            "unsupported predefined record class {token}: {line}"
                        )));
                    }
                } else if token.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                    ttl = parse_ttl_token(token)
                        .ok_or_else(|| msg(format!("bad predefined record TTL {token}: {line}")))?;
                } else if !seen_name {
                    name = token.trim_end_matches('.').to_string();
                    seen_name = true;
                } else {
                    return Err(msg(format!("bad predefined record: {line}")));
                }
            }
            // 158: fixed-format types reject extra fields.
            let fixed_fields = match upper.as_str() {
                "A" | "AAAA" | "CNAME" | "NS" | "PTR" => Some(1),
                "MX" => Some(2),
                "SRV" => Some(4),
                _ => None,
            };
            if let Some(fields) = fixed_fields {
                if parts.len() != i + 1 + fields {
                    return Err(msg(format!("predefined record extra fields: {line}")));
                }
            }
            let value = parts
                .get(i + 1)
                .ok_or_else(|| msg(format!("bad predefined record: {line}")))?;
            return Ok(match upper.as_str() {
                "A" | "AAAA" => {
                    let ip: IpAddr = value
                        .parse()
                        .map_err(|_| msg(format!("bad predefined record: {line}")))?;
                    // 152: address family must match declared type.
                    match (upper.as_str(), ip) {
                        ("A", IpAddr::V4(v4)) => Record::a(&name, ttl, v4),
                        ("AAAA", IpAddr::V6(v6)) => Record::aaaa(&name, ttl, v6),
                        _ => {
                            return Err(msg(format!(
                                "predefined record address family mismatch: {line}"
                            )))
                        }
                    }
                }
                "CNAME" => Record::cname(&name, ttl, value),
                "NS" | "PTR" => {
                    let mut rdata = Vec::new();
                    encode_name(&mut rdata, value);
                    Record {
                        name,
                        rtype: if upper == "NS" { 2 } else { 12 },
                        class: 1,
                        ttl,
                        rdata,
                    }
                }
                "MX" => {
                    let preference: u16 = value
                        .parse()
                        .map_err(|_| msg(format!("bad predefined record: {line}")))?;
                    let exchange = parts
                        .get(i + 2)
                        .ok_or_else(|| msg(format!("bad predefined record: {line}")))?;
                    let mut rdata = preference.to_be_bytes().to_vec();
                    encode_name(&mut rdata, exchange);
                    Record {
                        name,
                        rtype: 15,
                        class: 1,
                        ttl,
                        rdata,
                    }
                }
                "SRV" => {
                    // priority weight port target
                    let num = |k: usize| -> Result<u16, CoreError> {
                        parts
                            .get(i + k)
                            .and_then(|v| v.parse().ok())
                            .ok_or_else(|| msg(format!("bad predefined record: {line}")))
                    };
                    let target = parts
                        .get(i + 4)
                        .ok_or_else(|| msg(format!("bad predefined record: {line}")))?;
                    let mut rdata = Vec::new();
                    for n in [num(1)?, num(2)?, num(3)?] {
                        rdata.extend_from_slice(&n.to_be_bytes());
                    }
                    encode_name(&mut rdata, target);
                    Record {
                        name,
                        rtype: 33,
                        class: 1,
                        ttl,
                        rdata,
                    }
                }
                "SOA" => {
                    // mname rname serial refresh retry expire minimum
                    // (parenthesised zone form: parens are skipped)
                    let fields: Vec<&str> = parts[i + 1..]
                        .iter()
                        .filter(|v| **v != "(" && **v != ")")
                        .copied()
                        .collect();
                    if fields.len() < 7 {
                        return Err(msg(format!("bad predefined record: {line}")));
                    }
                    let mut rdata = Vec::new();
                    encode_name(&mut rdata, fields[0]);
                    encode_name(&mut rdata, fields[1]);
                    let serial: u32 = fields[2]
                        .parse()
                        .map_err(|_| msg(format!("bad predefined record: {line}")))?;
                    rdata.extend_from_slice(&serial.to_be_bytes());
                    for v in &fields[3..7] {
                        let n = parse_ttl_token(v)
                            .ok_or_else(|| msg(format!("bad predefined SOA time {v}: {line}")))?;
                        rdata.extend_from_slice(&n.to_be_bytes());
                    }
                    Record {
                        name,
                        rtype: 6,
                        class: 1,
                        ttl,
                        rdata,
                    }
                }
                "CAA" => {
                    // flags tag value (value may be quoted)
                    let flags: u8 = value
                        .parse()
                        .map_err(|_| msg(format!("bad predefined record: {line}")))?;
                    let tag = parts
                        .get(i + 2)
                        .ok_or_else(|| msg(format!("bad predefined record: {line}")))?;
                    let val = parts[i + 3..].join(" ");
                    let val = val.trim().trim_matches('"');
                    // 155: CAA tag 1..=255, alphanumeric only.
                    if tag.is_empty()
                        || tag.len() > 255
                        || !tag.bytes().all(|b| b.is_ascii_alphanumeric())
                    {
                        return Err(msg(format!("bad predefined CAA tag: {line}")));
                    }
                    if val.is_empty() {
                        return Err(msg(format!("bad predefined record: {line}")));
                    }
                    let mut rdata = vec![flags, tag.len() as u8];
                    rdata.extend_from_slice(tag.as_bytes());
                    rdata.extend_from_slice(val.as_bytes());
                    Record {
                        name,
                        rtype: 257,
                        class: 1,
                        ttl,
                        rdata,
                    }
                }
                "HTTPS" | "SVCB" => {
                    // priority target [key=value ...] (RFC 9460
                    // presentation subset; unknown keys explicit)
                    let priority: u16 = value
                        .parse()
                        .map_err(|_| msg(format!("bad predefined record: {line}")))?;
                    let target = parts
                        .get(i + 2)
                        .ok_or_else(|| msg(format!("bad predefined record: {line}")))?;
                    let mut rdata = priority.to_be_bytes().to_vec();
                    encode_name(&mut rdata, target);
                    let mut params: Vec<(u16, Vec<u8>)> = Vec::new();
                    for kv in &parts[i + 3..] {
                        let (key, val) = match kv.split_once('=') {
                            Some((k, v)) => (k, v.trim_matches('"')),
                            None => (*kv, ""),
                        };
                        let (code, data): (u16, Vec<u8>) = match key {
                            "mandatory" => (
                                0,
                                val.split(',')
                                    .filter(|x| !x.is_empty())
                                    .map(svc_param_key)
                                    .collect::<Result<Vec<_>, _>>()?
                                    .iter()
                                    .flat_map(|c| c.to_be_bytes())
                                    .collect(),
                            ),
                            "alpn" => {
                                let mut d = Vec::new();
                                for a in val.split(',').filter(|x| !x.is_empty()) {
                                    d.push(a.len() as u8);
                                    d.extend_from_slice(a.as_bytes());
                                }
                                (1, d)
                            }
                            "no-default-alpn" => (2, Vec::new()),
                            "port" => (
                                3,
                                val.parse::<u16>()
                                    .map_err(|_| msg(format!("bad predefined record: {line}")))?
                                    .to_be_bytes()
                                    .to_vec(),
                            ),
                            "ipv4hint" => {
                                let mut d = Vec::new();
                                for a in val.split(',').filter(|x| !x.is_empty()) {
                                    let ip: std::net::Ipv4Addr = a.parse().map_err(|_| {
                                        msg(format!("bad predefined record: {line}"))
                                    })?;
                                    d.extend_from_slice(&ip.octets());
                                }
                                (4, d)
                            }
                            "ech" => (
                                5,
                                base64_decode(val)
                                    .ok_or_else(|| msg(format!("bad predefined record: {line}")))?,
                            ),
                            "ipv6hint" => {
                                let mut d = Vec::new();
                                for a in val.split(',').filter(|x| !x.is_empty()) {
                                    let ip: std::net::Ipv6Addr = a.parse().map_err(|_| {
                                        msg(format!("bad predefined record: {line}"))
                                    })?;
                                    d.extend_from_slice(&ip.octets());
                                }
                                (6, d)
                            }
                            other => {
                                return Err(msg(format!(
                                    "unimplemented predefined SvcParam {other}: {line}"
                                )))
                            }
                        };
                        params.push((code, data));
                    }
                    params.sort_by_key(|(c, _)| *c);
                    for (code, data) in params {
                        rdata.extend_from_slice(&code.to_be_bytes());
                        rdata.extend_from_slice(&(data.len() as u16).to_be_bytes());
                        rdata.extend_from_slice(&data);
                    }
                    Record {
                        name,
                        rtype: if upper == "HTTPS" { 65 } else { 64 },
                        class: 1,
                        ttl,
                        rdata,
                    }
                }
                _ => {
                    // TXT: quoted tokenizer preserves spaces;
                    // each string <= 255, longer rejected (154).
                    let joined = parts[i + 1..].join(" ");
                    let mut rdata = Vec::new();
                    for text in tokenize_txt(&joined)
                        .ok_or_else(|| msg(format!("bad predefined record: {line}")))?
                    {
                        if text.len() > 255 {
                            return Err(msg(format!("predefined TXT string too long: {line}")));
                        }
                        rdata.push(text.len() as u8);
                        rdata.extend_from_slice(text.as_bytes());
                    }
                    if rdata.is_empty() {
                        return Err(msg(format!("bad predefined record: {line}")));
                    }
                    Record {
                        name,
                        rtype: 16,
                        class: 1,
                        ttl,
                        rdata,
                    }
                }
            });
        }
    }
    Err(msg(format!(
        "unimplemented predefined record (only A/AAAA/CNAME/NS/PTR/MX/TXT/SRV/SOA/CAA/HTTPS/SVCB or base64 wire): {line}"
    )))
}

fn svc_param_key(key: &str) -> Result<u16, CoreError> {
    Ok(match key {
        "mandatory" => 0,
        "alpn" => 1,
        "no-default-alpn" => 2,
        "port" => 3,
        "ipv4hint" => 4,
        "ech" => 5,
        "ipv6hint" => 6,
        other => return Err(msg(format!("unimplemented predefined SvcParam {other}"))),
    })
}

/// 159: strict standard base64 — length multiple of 4,
/// padding only as final 1-2 `=`, no URL alphabet, no
/// trailing data after padding, zero pad bits.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|b| **b == b'=').count();
    if padding > 2 {
        return None;
    }
    let body = &bytes[..bytes.len() - padding];
    if body.contains(&b'=') {
        return None;
    }
    let mut vals = Vec::with_capacity(body.len());
    for c in body {
        vals.push(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        });
    }
    // Zero pad bits: xx== -> low 4 bits zero; xxx= -> low 2.
    match padding {
        2 if vals.last().is_some_and(|v| v & 0x0f != 0) => return None,
        1 if vals.last().is_some_and(|v| v & 0x03 != 0) => return None,
        _ => {}
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let n = chunk.iter().fold(0u32, |a, v| (a << 6) | *v as u32) << (6 * (4 - chunk.len()));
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

/// 159: explicit URL-safe no-padding mode, separate from
/// strict standard decoding. Rejects `=`, `+`, `/`.
#[allow(dead_code)] // explicit mode for future callers
pub fn base64_decode_url_nopad(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() % 4 == 1 {
        return None;
    }
    let mut vals = Vec::with_capacity(text.len());
    for c in text.bytes() {
        vals.push(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        });
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let n = chunk.iter().fold(0u32, |a, v| (a << 6) | *v as u32) << (6 * (4 - chunk.len()));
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

/// One wire-format RR from base64 (name type class ttl rdlen
/// rdata), exact length required.
fn parse_wire_record(text: &str) -> Option<Record> {
    let buf = base64_decode(text)?;
    let (name, mut pos) = decode_name(&buf, 0).ok()?;
    if pos + 10 > buf.len() {
        return None;
    }
    let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    let class = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
    let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
    let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
    pos += 10;
    if pos + rdlen != buf.len() {
        return None;
    }
    Some(Record {
        name,
        rtype,
        class,
        ttl,
        rdata: buf[pos..].to_vec(),
    })
}

pub fn base64url(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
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
