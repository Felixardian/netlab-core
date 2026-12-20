// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) fn dns_rule_matches(
        &self,
        rule: &DnsRule,
        question: &Question,
        inbound: &str,
        state: &DnsWalkState,
        anon_override: Option<Option<usize>>,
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
                let bound = if response.is_enabled() {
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
                let address_source =
                    bound.or_else(|| state.entry_response(anon_override.unwrap_or(state.anon_id)));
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
                    rules
                        .iter()
                        .all(|r| self.dns_rule_matches(r, question, inbound, state, anon_override))
                } else {
                    rules
                        .iter()
                        .any(|r| self.dns_rule_matches(r, question, inbound, state, anon_override))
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
/// subset: A/AAAA/CNAME/NS/PTR/MX/TXT).
pub(crate) fn parse_record_line(line: &str, default_name: &str) -> Result<Record, CoreError> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let mut ttl = 600u32;
    let mut nums = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        let upper = part.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "A" | "AAAA" | "CNAME" | "NS" | "PTR" | "MX" | "TXT"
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
        "unimplemented predefined record (only A/AAAA/CNAME/NS/PTR/MX/TXT): {line}"
    )))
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
