//! Split from `lib.rs` (layout batch6b, pure move).

/// SERVFAIL response for a hijacked DNS query whose exchange
/// failed or timed out (sing-tun flow_dns.go answers with the
/// router error as SERVFAIL instead of dropping silently).
pub fn dns_servfail(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let mut resp = query[..12].to_vec();
    // QR=1, opcode/RD preserved, RA=1, rcode=SERVFAIL(2).
    resp[2] |= 0x80;
    resp[3] = (resp[3] & 0x70) | 0x80 | 2;
    // Keep question count, drop answer/authority/additional.
    resp[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]);
    // Append the question section when it parses cleanly.
    let qd = u16::from_be_bytes([query[4], query[5]]) as usize;
    let mut pos = 12usize;
    let mut ok = qd > 0 && qd <= 16;
    for _ in 0..qd {
        loop {
            if pos >= query.len() {
                ok = false;
                break;
            }
            let len = query[pos] as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            if len > 63 || pos + len > query.len() {
                ok = false;
                break;
            }
            pos += len;
        }
        if !ok || pos + 4 > query.len() {
            ok = false;
            break;
        }
        pos += 4;
    }
    if ok {
        resp.extend_from_slice(&query[12..pos]);
    } else {
        resp[4] = 0;
        resp[5] = 0;
    }
    resp
}

pub fn parse_signed_duration(s: &str) -> Option<std::time::Duration> {
    // Magnitude only; sign handled by caller via the leading '-'.
    parse_duration(s.trim().strip_prefix('-').unwrap_or(s.trim()))
}

/// Standard base64 (RFC 4648, padded). Moved here from the
/// removed MitM processing module; the service ui transforms still need it.
pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// rejected at option parse time.
pub fn parse_signed_timeout(s: &str) -> Option<(bool, std::time::Duration)> {
    let trimmed = s.trim();
    let magnitude = parse_signed_duration(trimmed)?;
    Some((trimmed.starts_with('-') && !magnitude.is_zero(), magnitude))
}

/// Go time.ParseDuration semantics (moved from option Phase 2b).
pub fn parse_duration(s: &str) -> Option<std::time::Duration> {
    // Go time.ParseDuration semantics (badoption.Duration): a bare
    // "0" is valid, every other component needs a unit, and the
    // result must fit. Never panics: negative, non-finite and
    // overflowing inputs return None instead of reaching
    // Duration::from_secs_f64 / `+=`, which panic on those.
    // Extension beyond Go/official units (ns/us/µs/ms/s/m/h):
    // d/w/y are accepted because client-generated configs use
    // them for update_interval ("10d"); d=24h, w=7d, y=365d.
    // Every duration field in the config goes through here.
    let mut rest = s.trim();
    if rest.is_empty() {
        return None;
    }
    if rest == "0" {
        return Some(std::time::Duration::ZERO);
    }
    let mut total = std::time::Duration::ZERO;
    while !rest.is_empty() {
        let split = rest
            .find(|c: char| c.is_ascii_alphabetic() || c == 'µ' || c == 'μ')
            .unwrap_or(rest.len());
        let (num, tail) = rest.split_at(split);
        let value: f64 = num.parse().ok()?;
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        let (unit, next) = ["ms", "us", "µs", "μs", "ns", "s", "m", "h", "d", "w", "y"]
            .iter()
            .find_map(|u| tail.strip_prefix(u).map(|n| (*u, n)))?;
        let secs = match unit {
            "ns" => value / 1e9,
            "us" | "µs" | "μs" => value / 1e6,
            "ms" => value / 1e3,
            "s" => value,
            "m" => value * 60.0,
            "h" => value * 3600.0,
            "d" => value * 86_400.0,
            "w" => value * 604_800.0,
            "y" => value * 31_536_000.0,
            _ => return None,
        };
        if !secs.is_finite() || secs < 0.0 {
            return None;
        }
        total = total.checked_add(std::time::Duration::try_from_secs_f64(secs).ok()?)?;
        rest = next;
    }
    Some(total)
}

/// Lowercase base36 (cache-file bucket names; moved from the
/// engine service layer in Phase 3c so the dns crate's
/// persistent-cache key shares one implementation).
pub fn to_base36(mut value: u64) -> String {
    if value == 0 {
        return "0".to_string();
    }
    let mut digits = Vec::new();
    while value > 0 {
        let digit = (value % 36) as u8;
        digits.push(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        });
        value /= 36;
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

/// Unix seconds now, 0 before the epoch (moved from the
/// engine service layer in Phase 3c).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Error class for desensitized diagnostics: never log raw
/// errors here, they embed node names, domains and
/// addresses. Moved here from the dns crate (Phase 3d) so
/// the group domain's probe diagnostics share it without
/// depending on dns; `dns::error_class` re-exports it.
pub fn error_class(error: &str) -> &'static str {
    let e = error.to_ascii_lowercase();
    if e.contains("egress blocked") {
        // R5 protect gate refusal (stopping / routes not
        // withdrawn / protect failed): must not collapse
        // into "other", or a gate-blocked urltest batch is
        // indistinguishable from node dial failures.
        "egress-blocked"
    } else if e.contains("cannot decrypt") {
        "tls-decrypt"
    } else if e.contains("timeout") || e.contains("timed out") {
        "timeout"
    } else if e.contains("connection refused") {
        "refused"
    } else if e.contains("no route") || e.contains("unreachable") {
        "unreachable"
    } else if e.contains("eof") {
        "eof"
    } else if e.contains("certificate") || e.contains("tls") {
        "tls"
    } else if e.contains("dns") || e.contains("resolve") || e.contains("no such host") {
        "dns"
    } else {
        "other"
    }
}

/// MD5 digest (common/hash; cache_file SavedBinary hash
/// and provider cache-file validation). Moved here from
/// the engine service state (Phase 3d) so the group
/// domain shares it without depending on the engine.
pub fn md5_hash(data: &[u8]) -> [u8; 16] {
    use md5::Digest;
    md5::Md5::digest(data).into()
}

/// SHA-256 digest (provider cache URL hash). Moved here
/// with [`md5_hash`] (Phase 3d).
pub fn sha256_hash(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// Parse `addr/prefix` into (network address as u128,
/// prefix bits, is_v6). Moved from option in Phase 3e so
/// the route and dns domains share it without depending
/// on each other; option re-exports it.
/// D-07: netip.ParsePrefix bits are plain decimal, no
/// sign, no leading zeros, no spaces.
pub fn valid_prefix_bits(bits: &str) -> bool {
    !bits.is_empty()
        && bits.bytes().all(|b| b.is_ascii_digit())
        && !(bits.len() > 1 && bits.starts_with('0'))
}

pub fn parse_cidr(s: &str) -> Option<(u128, u32, bool)> {
    let (addr, prefix) = s.split_once('/')?;
    if !valid_prefix_bits(prefix) {
        return None;
    }
    let prefix: u32 = prefix.parse().ok()?;
    if let Ok(v4) = addr.parse::<std::net::Ipv4Addr>() {
        if prefix > 32 {
            return None;
        }
        Some((u32::from(v4) as u128, prefix, false))
    } else if let Ok(v6) = addr.parse::<std::net::Ipv6Addr>() {
        if prefix > 128 {
            return None;
        }
        Some((u128::from(v6), prefix, true))
    } else {
        None
    }
}

/// CIDR list match (route/rule ip_cidr item; moved from
/// the dns domain in Phase 3e, shared by route matching
/// and fakeip range checks; dns re-exports it).
pub fn cidr_match(cidrs: &[String], ip: std::net::IpAddr) -> bool {
    cidrs.iter().any(|cidr| {
        let normalized = if cidr.contains('/') {
            cidr.clone()
        } else if cidr.contains(':') {
            format!("{cidr}/128")
        } else {
            format!("{cidr}/32")
        };
        match parse_cidr(&normalized) {
            Some((net, prefix, is_v6)) => {
                let (addr, bits) = match ip {
                    std::net::IpAddr::V4(v4) if !is_v6 => (u32::from(v4) as u128, 32),
                    std::net::IpAddr::V6(v6) if is_v6 => (u128::from(v6), 128),
                    _ => return false,
                };
                if prefix == 0 {
                    return true;
                }
                let shift = bits - prefix;
                (addr >> shift) == (net >> shift)
            }
            None => false,
        }
    })
}
