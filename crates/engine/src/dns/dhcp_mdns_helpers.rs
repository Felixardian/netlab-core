// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn validate_question_name(name: &str) -> Result<(), CoreError> {
    // dns/transport/exchange_strategy.go ValidateQuestionName.
    if name.len() > 254
        || name
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .ends_with(".onion")
    {
        return Err(msg(format!("dns: invalid domain: {name}")));
    }
    Ok(())
}

/// dhcp_shared.go nameList: single-label names expand over the
/// search domains first, bare name last.
pub(crate) fn dhcp_name_list(search: &[String], name: &str) -> Vec<String> {
    let bare = name.trim_end_matches('.');
    if bare.contains('.') || bare.is_empty() {
        return vec![bare.to_string()];
    }
    let mut names: Vec<String> = search
        .iter()
        .map(|suffix| format!("{bare}.{}", suffix.trim_matches('.')))
        .filter(|fqdn| validate_question_name(fqdn).is_ok())
        .collect();
    names.push(bare.to_string());
    names
}

/// exchange_strategy.go restoreOriginalQuestion.
pub(crate) fn restore_original_question(response: &mut Message, fqdn: &str, question: &Question) {
    response.questions = vec![question.clone()];
    for record in &mut response.answers {
        if record.name.eq_ignore_ascii_case(fqdn) {
            record.name = question.name.clone();
        }
    }
}

/// 142b: transaction ID from the OS CSPRNG (predictable
/// time/pid XIDs let a LAN peer forge an OFFER).
pub(crate) fn dhcp_xid() -> u32 {
    let mut buf = [0u8; 4];
    getrandom::fill(&mut buf).expect("getrandom for dhcp xid");
    u32::from_be_bytes(buf)
}

/// DHCPDISCOVER (RFC 2131 + insomniacslk/dhcp NewDiscovery with
/// broadcast flag and requested options domain-name (15),
/// domain-name-server (6), domain-search (119)).
pub(crate) fn build_dhcp_discovery(mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut packet = vec![0u8; 236];
    packet[0] = 1; // BOOTREQUEST
    packet[1] = 1; // Ethernet
    packet[2] = 6; // hlen
    packet[4..8].copy_from_slice(&xid.to_be_bytes());
    packet[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast
    packet[28..34].copy_from_slice(&mac);
    packet.extend_from_slice(&[99, 130, 83, 99]); // magic cookie
    packet.extend_from_slice(&[53, 1, 1]); // message type DISCOVER
    packet.extend_from_slice(&[55, 3, 15, 6, 119]); // parameter request list
    packet.extend_from_slice(&[57, 2, 0x05, 0xdc]); // max message size 1500
    packet.push(255); // end
    packet
}

pub(crate) enum DhcpParse {
    Offer {
        servers: Vec<Ipv4Addr>,
        search: Vec<String>,
    },
    Ignore,
    Invalid(String),
}

/// Parse a DHCP reply; only OFFERs for our transaction count
/// (dhcp.go fetchServersResponse + recreateServersLocked:
/// option 119 search list wins over option 15 domain name).
pub(crate) fn parse_dhcp_offer(packet: &[u8], xid: u32, mac: [u8; 6]) -> DhcpParse {
    if packet.len() < 240 {
        return DhcpParse::Ignore;
    }
    if packet[0] != 2 {
        return DhcpParse::Ignore; // not BOOTREPLY
    }
    if packet[236..240] != [99, 130, 83, 99] {
        return DhcpParse::Invalid("invalid magic cookie".into());
    }
    if u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) != xid {
        return DhcpParse::Ignore;
    }
    // 142b: reply must echo our hardware address
    // (htype=Ethernet, hlen=6, chaddr=mac).
    if packet[1] != 1 || packet[2] != 6 || packet[28..34] != mac {
        return DhcpParse::Ignore;
    }
    let mut message_type = None;
    let mut servers = Vec::new();
    let mut domain_name = String::new();
    let mut search_raw: Vec<u8> = Vec::new(); // 163: split 119 segments concatenated
    let mut pos = 240;
    while pos < packet.len() {
        let code = packet[pos];
        pos += 1;
        if code == 0 {
            continue; // pad
        }
        if code == 255 {
            break; // end
        }
        if pos >= packet.len() {
            return DhcpParse::Invalid("truncated option".into());
        }
        let len = packet[pos] as usize;
        pos += 1;
        if pos + len > packet.len() {
            return DhcpParse::Invalid("truncated option value".into());
        }
        let value = &packet[pos..pos + len];
        match code {
            53 if len >= 1 => message_type = Some(value[0]),
            6 => {
                for chunk in value.as_chunks::<4>().0 {
                    servers.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                }
            }
            15 => domain_name = String::from_utf8_lossy(value).trim().to_string(),
            119 => search_raw.extend_from_slice(value),
            _ => {}
        }
        pos += len;
    }
    if message_type != Some(2) {
        return DhcpParse::Ignore; // expected OFFER
    }
    let search = decode_domain_search_list(&search_raw, 0, search_raw.len());
    let search: Vec<String> = if !search.is_empty() {
        search
            .into_iter()
            .map(|s| s.trim_matches('.').to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else if !domain_name.trim_matches('.').is_empty() {
        vec![domain_name.trim_matches('.').to_string()]
    } else {
        Vec::new()
    };
    DhcpParse::Offer { servers, search }
}

/// RFC 3397 domain search list over the concatenated option
/// 119 block (163: split segments joined first; compression
/// pointer offsets are relative to the block start).
pub(crate) fn decode_domain_search_list(packet: &[u8], start: usize, len: usize) -> Vec<String> {
    let mut names = Vec::new();
    let mut pos = start;
    let end = (start + len).min(packet.len());
    while pos < end {
        match decode_name(packet, pos) {
            Ok((name, next)) => {
                if !name.is_empty() {
                    names.push(name);
                }
                if next <= pos {
                    break;
                }
                pos = next;
            }
            Err(_) => break,
        }
    }
    names
}

#[derive(Debug, Clone)]
pub(crate) struct MdnsTarget {
    pub(crate) iface: String,
    pub(crate) family: u8,
    pub(crate) dest: SocketAddr,
    pub(crate) v6_prefixes: Vec<(Ipv6Addr, u8)>,
    pub(crate) v4_prefixes: Vec<(Ipv4Addr, u8)>,
}

/// mdns.go isUsableInterface: up + multicast + not loopback.
pub(crate) fn mdns_usable(iface: &NetInterface) -> bool {
    iface.flags & IFF_UP != 0 && iface.flags & IFF_MULTICAST != 0 && iface.flags & IFF_LOOPBACK == 0
}

/// mdns.go newResponse: authoritative success, original id and
/// question (cache-flush bit stripped).
pub(crate) fn mdns_new_response(query: &Message) -> Message {
    let mut question = query.questions[0].clone();
    question.qclass &= 0x7fff;
    Message {
        id: query.id,
        flags: 0x8400, // QR + AA
        questions: vec![question],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    }
}

/// mdns.go mergeResponse: append records not seen before
/// (dedup key = full record rendering).
pub(crate) fn mdns_merge(
    response: &mut Message,
    partial: Message,
    seen: &mut std::collections::HashSet<String>,
) {
    for (dst, src) in [
        (&mut response.answers, partial.answers),
        (&mut response.authority, partial.authority),
        (&mut response.additional, partial.additional),
    ] {
        for record in src {
            let key = format!(
                "{} {} {} {} {:?}",
                record.name.to_ascii_lowercase(),
                record.rtype,
                record.class,
                record.ttl,
                record.rdata
            );
            if seen.insert(key) {
                dst.push(record);
            }
        }
    }
}

/// One interface/family multicast exchange (mdns.go
/// exchangeTarget): send once, collect valid responses until
/// the 1s timeout.
pub(crate) async fn mdns_exchange_target(
    target: &MdnsTarget,
    raw_query: &[u8],
    question: &Question,
) -> Result<Message, CoreError> {
    let bind_addr: SocketAddr = if target.family == 6 {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let dialer = platform::DialerOptions {
        bind_interface: Some(target.iface.clone()),
        ..Default::default()
    };
    let socket = platform::with_dialer_options(dialer, platform::bind_udp(bind_addr))
        .await
        .map_err(|e| {
            msg(format!(
                "mdns: listen on {} udp{}: {e}",
                target.iface, target.family
            ))
        })?;
    // Multicast TTL/hop limit 255 (mdns.go listenPacket).
    if target.family == 4 {
        let _ = socket.set_multicast_ttl_v4(255);
    } else {
        // 139: IPV6_MULTICAST_HOPS = 255.
        #[cfg(unix)]
        unsafe {
            use std::os::unix::io::AsRawFd;
            let hops: libc::c_int = 255;
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_HOPS,
                &hops as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    socket.send_to(raw_query, target.dest).await.map_err(|e| {
        msg(format!(
            "mdns: write request on {} udp{}: {e}",
            target.iface, target.family
        ))
    })?;
    let mut response = Message {
        id: 0,
        flags: 0x8400,
        questions: vec![{
            let mut q = question.clone();
            q.qclass &= 0x7fff;
            q
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    };
    let mut seen: std::collections::HashSet<String> = Default::default();
    let deadline = Instant::now() + MDNS_TIMEOUT;
    let mut buf = vec![0u8; 65535];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(response);
        }
        let (n, src) = match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                return Err(msg(format!(
                    "mdns: read response on {} udp{}: {e}",
                    target.iface, target.family
                )))
            }
            Err(_) => return Ok(response),
        };
        if !mdns_valid_source(src, target) {
            continue;
        }
        let Ok(mut candidate) = Message::decode(&buf[..n]) else {
            continue;
        };
        if !mdns_valid_response(&candidate, question) {
            continue;
        }
        // normalizeResponse: id 0, our question, strip
        // cache-flush bits from record classes.
        candidate.id = 0;
        candidate.questions = response.questions.clone();
        for record in candidate
            .answers
            .iter_mut()
            .chain(&mut candidate.authority)
            .chain(&mut candidate.additional)
        {
            record.class &= 0x7fff;
        }
        mdns_merge(&mut response, candidate, &mut seen);
    }
}

/// mdns.go validSource: port 5353, family match, and the
/// source inside one of the interface prefixes (138; empty
/// prefix list = enumeration unavailable, accept).
pub(crate) fn mdns_valid_source(src: SocketAddr, target: &MdnsTarget) -> bool {
    if src.port() != MDNS_PORT {
        return false;
    }
    match (target.family, src.ip()) {
        (4, IpAddr::V4(addr)) => {
            target.v4_prefixes.is_empty()
                || target.v4_prefixes.iter().any(|(prefix, len)| {
                    let mask = if *len == 0 {
                        0
                    } else {
                        u32::MAX << (32 - (*len).min(32))
                    };
                    u32::from(addr) & mask == u32::from(*prefix) & mask
                })
        }
        (6, IpAddr::V6(addr)) => {
            target.v6_prefixes.is_empty()
                || target.v6_prefixes.iter().any(|(prefix, len)| {
                    let mask = if *len == 0 {
                        0
                    } else {
                        u128::MAX << (128 - (*len).min(128))
                    };
                    u128::from(addr) & mask == u128::from(*prefix) & mask
                })
        }
        _ => false,
    }
}

/// mdns.go validResponse: QR + opcode query + rcode success and
/// a matching question or record.
pub(crate) fn mdns_valid_response(response: &Message, question: &Question) -> bool {
    if response.flags & 0x8000 == 0 // QR
        || response.flags & 0x7800 != 0 // opcode
        || response.rcode() != 0
    {
        return false;
    }
    let question_matches = response.questions.iter().any(|q| {
        q.qtype == question.qtype
            && q.qclass & 0x7fff == question.qclass & 0x7fff
            && q.name.eq_ignore_ascii_case(&question.name)
    });
    if question_matches {
        return true;
    }
    response
        .answers
        .iter()
        .chain(&response.authority)
        .chain(&response.additional)
        .any(|record| {
            record.name.eq_ignore_ascii_case(&question.name)
                && (question.qtype == 255
                    || record.rtype == question.qtype
                    || record.rtype == TYPE_CNAME)
        })
}

/// SVCB/HTTPS rdata `ech` SvcParam (key 5, RFC 9460): priority,
/// target name (uncompressed), then key/length/value params.
/// AliasMode (priority 0) carries no params.
pub(crate) fn parse_svcb_ech(rdata: &[u8]) -> Option<Vec<u8>> {
    if rdata.len() < 3 {
        return None;
    }
    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
    if priority == 0 {
        return None;
    }
    let (_target, mut pos) = decode_name(rdata, 2).ok()?;
    while pos + 4 <= rdata.len() {
        let key = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        pos += 4;
        if pos + len > rdata.len() {
            return None;
        }
        if key == 5 {
            return Some(rdata[pos..pos + len].to_vec());
        }
        pos += len;
    }
    None
}

pub(crate) fn rcode_name(rcode: u16) -> String {
    // dns/rcode.go RcodeError wording subset.
    match rcode {
        1 => "format error".into(),
        2 => "server failure".into(),
        3 => "non-existent domain".into(),
        4 => "not implemented".into(),
        5 => "refused".into(),
        other => format!("rcode {other}"),
    }
}

/// mdns.go IsLocalDomain: .local and link-local reverse zones.
pub fn mdns_is_local_domain(name: &str) -> bool {
    let canonical = name.trim_end_matches('.').to_ascii_lowercase();
    [
        "local",
        "254.169.in-addr.arpa",
        "8.e.f.ip6.arpa",
        "9.e.f.ip6.arpa",
        "a.e.f.ip6.arpa",
        "b.e.f.ip6.arpa",
    ]
    .iter()
    .any(|zone| canonical == *zone || canonical.ends_with(&format!(".{zone}")))
}

/// dns.FixedResponse: NOERROR with the addresses of the
/// question's family only, at the given TTL.
pub(crate) fn fixed_ip_response(query: &Message, addrs: &[IpAddr], ttl: u32) -> Message {
    let question = &query.questions[0];
    let mut resp = query.response_to(0);
    for ip in addrs {
        match (question.qtype, ip) {
            (TYPE_A, IpAddr::V4(v4)) => resp.answers.push(Record::a(&question.name, ttl, *v4)),
            (TYPE_AAAA, IpAddr::V6(v6)) => {
                resp.answers.push(Record::aaaa(&question.name, ttl, *v6))
            }
            _ => {}
        }
    }
    resp
}

/// Hosts file list (hosts.go NewTransport): no configured
/// path means the system hosts file; configured paths get
/// environment expansion.
pub(crate) fn hosts_paths(path: &[String]) -> Vec<String> {
    if path.is_empty() {
        vec![default_hosts_path()]
    } else {
        path.iter().map(|path| expand_env_path(path)).collect()
    }
}
