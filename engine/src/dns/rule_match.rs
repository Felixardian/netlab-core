// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// How a DNS rule is being matched: the normal walk
/// (match_response bindings / anonymous response), the
/// legacy pre-match (LegacyPreMatch: destination IP items
/// deferred), or the legacy address-limit response check
/// (MatchAddressLimit against the exchange response).
#[derive(Clone, Copy)]
pub(crate) enum DnsMatchMode<'a> {
    Normal,
    LegacyPreMatch,
    AddressLimit(&'a Message),
}

impl Engine {
    pub(crate) fn dns_rule_matches(
        &self,
        rule: &DnsRule,
        question: &Question,
        inbound: &str,
        state: &DnsWalkState,
        anon_override: Option<Option<usize>>,
    ) -> bool {
        self.dns_rule_matches_mode(
            rule,
            question,
            inbound,
            state,
            anon_override,
            DnsMatchMode::Normal,
        )
    }

    pub(crate) fn dns_rule_matches_mode(
        &self,
        rule: &DnsRule,
        question: &Question,
        inbound: &str,
        state: &DnsWalkState,
        anon_override: Option<Option<usize>>,
        match_mode: DnsMatchMode<'_>,
    ) -> bool {
        match rule {
            DnsRule::Default {
                conditions,
                response,
                ..
            } => {
                // route/rule/rule_dns.go matchForMatch: a
                // match_response rule matches against its bound
                // evaluated response; a missing/failed response
                // matches only under invert.
                let bound = if matches!(match_mode, DnsMatchMode::Normal) && response.is_enabled() {
                    let resp = match response.tag() {
                        Some(tag) => state
                            .named_ids
                            .get(tag)
                            .copied()
                            .and_then(|id| state.entry_response(Some(id))),
                        None => state.entry_response(anon_override.unwrap_or(state.anon_id)),
                    };
                    match resp {
                        Some(resp) => Some(resp),
                        None => return conditions.invert,
                    }
                } else {
                    None
                };
                // Address conditions read the bound response's
                // addresses (adapter.DNSResponseAddresses:
                // NOERROR answers only, HTTPS hints included);
                // unbound rules keep the legacy anonymous
                // response as the address source.
                let address_source = match match_mode {
                    DnsMatchMode::AddressLimit(resp) => Some(resp),
                    DnsMatchMode::LegacyPreMatch => None,
                    DnsMatchMode::Normal => bound
                        .or_else(|| state.entry_response(anon_override.unwrap_or(state.anon_id))),
                };
                let response_ips: Vec<IpAddr> = match address_source {
                    Some(resp) if resp.rcode() == 0 => {
                        resp.answers.iter().flat_map(record_addresses).collect()
                    }
                    _ => Vec::new(),
                };
                // ip_version matches the query family
                // (metadata IPVersion from the qtype), not a
                // destination IP the DNS target does not have.
                let ip_version_ok = match conditions.ip_version {
                    Some(4) => question.qtype == TYPE_A,
                    Some(6) => question.qtype == TYPE_AAAA,
                    Some(_) => false,
                    None => true,
                };
                let mut effective = (**conditions).clone();
                effective.ip_version = None;
                // Response fields are rule items too: invert
                // negates the whole conjunction, so evaluate
                // the query conditions without it here.
                effective.invert = false;
                let mut target = Target {
                    host: question.name.trim_end_matches('.').to_string(),
                    port: 53,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                target.meta.query_type = Some(question.qtype);
                target.meta.response_ips = response_ips.clone();
                match match_mode {
                    DnsMatchMode::LegacyPreMatch => {
                        target.meta.ignore_destination_ip_cidr = true;
                    }
                    DnsMatchMode::AddressLimit(_) => {
                        target.meta.destination_ip_or_domain = true;
                        target.meta.ip_accept_any = response.ip_accept_any;
                    }
                    DnsMatchMode::Normal => {}
                }
                let target = self.with_host_environment(&target);
                let mut matched =
                    ip_version_ok && self.conditions_match(&effective, &target, false);
                if let Some(resp) = bound {
                    if response.ip_accept_any {
                        matched &= !response_ips.is_empty();
                    }
                    if let Some(rcode) = response.response_rcode {
                        matched &= i64::from(resp.rcode()) == rcode;
                    }
                    for (expected, records) in [
                        (&response.response_answer, &resp.answers),
                        (&response.response_ns, &resp.authority),
                        (&response.response_extra, &resp.additional),
                    ] {
                        if !expected.is_empty() {
                            matched &= expected.iter().any(|line| {
                                parse_record_line(line, &question.name).is_ok_and(|want| {
                                    records.iter().any(|record| record_duplicate(&want, record))
                                })
                            });
                        }
                    }
                }
                matched ^ conditions.invert
            }
            DnsRule::Logical {
                mode,
                rules,
                invert,
                ..
            } => {
                let matched = if mode == "and" {
                    rules.iter().all(|r| {
                        self.dns_rule_matches_mode(
                            r,
                            question,
                            inbound,
                            state,
                            anon_override,
                            match_mode,
                        )
                    })
                } else {
                    rules.iter().any(|r| {
                        self.dns_rule_matches_mode(
                            r,
                            question,
                            inbound,
                            state,
                            anon_override,
                            match_mode,
                        )
                    })
                };
                matched ^ invert
            }
        }
    }
}

/// miekg/dns IsDuplicate: same name/type/class and rdata,
/// TTL ignored. Name-valued rdata (CNAME/NS/PTR) compares by
/// canonical target.
pub(crate) fn record_duplicate(expected: &Record, record: &Record) -> bool {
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
pub(crate) fn parse_record_line(line: &str, default_name: &str) -> Result<Record, CoreError> {
    // Base64 wire form (dns_record.go: a string that is not a
    // zone-file line is tried as base64 of one wire RR).
    let trimmed = line.trim();
    if !trimmed.contains(char::is_whitespace) {
        if let Some(rr) = parse_wire_record(trimmed) {
            return Ok(rr);
        }
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    let mut ttl = 600u32;
    let mut nums = Vec::new();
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
            let name = if i > 0
                && parts[0].parse::<u32>().is_err()
                && !parts[0].eq_ignore_ascii_case("IN")
            {
                parts[0].trim_end_matches('.').to_string()
            } else {
                default_name.trim_end_matches('.').to_string()
            };
            if let Some(n) = nums.first() {
                ttl = *n;
            }
            let value = parts
                .get(i + 1)
                .ok_or_else(|| msg(format!("bad predefined record: {line}")))?;
            return Ok(match upper.as_str() {
                "A" | "AAAA" => {
                    let ip: IpAddr = value
                        .parse()
                        .map_err(|_| msg(format!("bad predefined record: {line}")))?;
                    match ip {
                        IpAddr::V4(v4) => Record::a(&name, ttl, v4),
                        IpAddr::V6(v6) => Record::aaaa(&name, ttl, v6),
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
                    for v in &fields[2..7] {
                        let n: u32 = v
                            .parse()
                            .map_err(|_| msg(format!("bad predefined record: {line}")))?;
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
                    // TXT: one or more quoted/plain strings,
                    // each length-prefixed.
                    let mut rdata = Vec::new();
                    for text in &parts[i + 1..] {
                        let text = text.trim_matches('"');
                        rdata.push(text.len().min(255) as u8);
                        rdata.extend_from_slice(&text.as_bytes()[..text.len().min(255)]);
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
        if let Ok(n) = part.parse::<u32>() {
            nums.push(n);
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

pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in text.bytes() {
        vals.push(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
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

pub(crate) fn base64url(data: &[u8]) -> String {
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

/// True once `raw` holds a full HTTP response head plus a body
/// satisfying Content-Length, or a terminal chunk. No framing
/// header means read-to-EOF semantics (not complete).
pub(crate) fn http_response_complete(raw: &[u8]) -> bool {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let body = &raw[split + 4..];
    if head.contains("transfer-encoding: chunked") {
        // Terminal 0-chunk (trailers ignored).
        let mut pos = 0;
        loop {
            let Some(nl) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
                return false;
            };
            let size_str = String::from_utf8_lossy(&body[pos..pos + nl]).into_owned();
            let Ok(size) = usize::from_str_radix(size_str.trim(), 16) else {
                return false;
            };
            pos += nl + 2;
            if size == 0 {
                return true;
            }
            if pos + size + 2 > body.len() {
                return false;
            }
            pos += size + 2;
        }
    }
    match head.lines().find_map(|l| {
        l.strip_prefix("content-length:")
            .and_then(|v| v.trim().parse::<usize>().ok())
    }) {
        Some(len) => body.len() >= len,
        None => false,
    }
}

pub(crate) fn decode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        let Some(nl) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&body[pos..pos + nl]).into_owned();
        let Ok(size) = usize::from_str_radix(size_str.trim(), 16) else {
            break;
        };
        pos += nl + 2;
        if size == 0 || pos + size > body.len() {
            break;
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size + 2;
    }
    out
}
