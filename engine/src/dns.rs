//! DNS layer: rule pipeline, transports, cache, fakeip.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Router/rule pipeline, final fallback, reject => REFUSED:
//!   `dns/router.go`.
//! - Transports and default ports (udp/tcp 53, tls 853, https 443,
//!   path `/dns-query`, method POST): `dns/transport/udp.go`, `tcp.go`,
//!   `tls.go`, `https.go`; hosts/fakeip/local: `dns/transport/hosts/`,
//!   `dns/transport/fakeip/`, `dns/transport/local/`.
//! - Default TTL 600: `constant/dns.go` (`DefaultDNSTTL`).
//! - Group server is an SBR/reF1nd extension
//!   (`dns/transport/group.go`): members race concurrently,
//!   first success wins, all-fail returns the first error by
//!   completion; a group cannot contain another group or a
//!   fakeip server (validated, and refused at runtime too).
//!
//! Also: quic (DoQ, ALPN doq) and h3 (DoH3) transports
//! (`dns/transport/quic/`), evaluate/respond/route-options
//! actions with `match_response` bindings, `race` armed rules
//! and `speculative` route/evaluate launches
//! (`dns/router.go` walkDNSRules/sweepArmedDNSRules), rule
//! action `strategy` plus the global `dns.strategy` applied
//! to raw exchanges (`dns/client.go`: ipv4_only/ipv6_only
//! reject the opposite qtype with empty success and strip
//! HTTPS ipv6hint/ipv4hint), reverse_mapping (LRU 1024 + per-record TTL,
//! fakeip excluded, recorded on cache hits too),
//! optimistic/disable_expire cache (`dns/client.go`: key =
//! question + transport tag + client subnet + environment,
//! `independent_cache` deprecated no-op, LRU capacity floor
//! 1024, NXDOMAIN/SOA negative caching, TTL normalization
//! across all sections, remaining-TTL rewrite on hits with
//! stale = 1, A/AAAA round-robin on hits only),
//! client_subnet EDNS ECS, EDNS OPT echo + TC-bit TCP retry,
//! dhcp (`dns/transport/dhcp/`: DISCOVER/OFFER discovery of DNS
//! servers + search domains, 1h cache, sequential attempts) and
//! mdns (`dns/transport/mdns/`: per-interface multicast query,
//! merged answers) servers, and query-only ECH config fetch
//! (`common/tls/ech.go`: HTTPS record `ech` SvcParam through the
//! DNS router). Endpoint-bound servers still error explicitly
//! naming the endpoint dependency.
//!
//! Deviations (explicit): local transport with
//! `prefer_go`/detour (or non-IP qtypes) exchanges raw
//! against the resolv.conf servers through the local dialer
//! (dns/transport/local local_shared.go + systemconfig);
//! the default A/AAAA path still synthesizes via the system
//! resolver (official Linux also uses resolv.conf raw, or
//! systemd-resolved over D-Bus when `prefer_go` is off —
//! the D-Bus resolved path is not implemented, its stub
//! address is queried directly on the raw path; Darwin
//! system-resolver selection by `prefer_go` is likewise
//! not modeled, and neighbor_domain is a search-suffix
//! approximation, not the neighbor-table resolver);
//! dhcp/mdns `prefer_go` is a no-op (official only uses it
//! for the local transport) and mdns ignores `detour`
//! exactly like official (multicast dials directly);
//! endpoint-bound servers (tailscale/ikev2/openconnect/
//! openvpn) remain an explicit residual: exchange errors
//! naming the endpoint dependency unless
//! `accept_default_resolvers` selects the local transport.
//! UDP server
//! detour rides the detour outbound's packet connection, QUIC/H3
//! detour only supports direct leaves; concurrent identical
//! remote exchanges are singleflighted (official
//! `dns/client.go` cacheLock dedup covers every cacheable
//! transport; local/fakeip/hosts/group servers are excluded
//! here, and a follower whose leader failed or returned a
//! non-cacheable rcode retries upstream itself — failures
//! and SERVFAIL are not cached, the next query dials again);
//! DNS server detour likewise dials per exchange with only
//! the dialer/DNS timeouts, like official
//! (`dns/transport/*.go`, `common/dialer`); DNS server
//! given as domain requires a domain_resolver or detour; EDNS
//! subset is OPT + ECS only. dhcp/mdns interface enumeration
//! reads /sys/class/net + /proc/net/if_inet6 (Linux/Android);
//! other platforms need an explicit `interface` (mdns) or error
//! explicitly (dhcp, which needs the interface MAC). dhcp
//! discovery is lazy on first exchange (official also prefetches
//! at start) and there is no interface-change monitor: the 1h
//! cache (constant/dhcp.go DHCPTTL) bounds staleness, failures
//! retry after DHCPTimeout (5s). mdns source validation checks
//! port/family and, for IPv6, the interface prefixes; IPv4
//! prefix containment is not checked (no getifaddrs), and
//! multicast egress interface selection relies on
//! SO_BINDTODEVICE via the dialer bind_interface.

use crate::Engine;
use common::{msg, CoreError, Target};
use option::{DnsAction, DnsRule, DnsServerKind, HostsPredefined, RemoteDns};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_CNAME: u16 = 5;

#[derive(Debug, Clone)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl Record {
    pub fn ip(&self) -> Option<IpAddr> {
        match self.rtype {
            TYPE_A if self.rdata.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(
                self.rdata[0],
                self.rdata[1],
                self.rdata[2],
                self.rdata[3],
            ))),
            TYPE_AAAA if self.rdata.len() == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&self.rdata);
                Some(IpAddr::V6(Ipv6Addr::from(b)))
            }
            _ => None,
        }
    }
    pub fn a(name: &str, ttl: u32, ip: Ipv4Addr) -> Self {
        Self {
            name: name.into(),
            rtype: TYPE_A,
            class: 1,
            ttl,
            rdata: ip.octets().to_vec(),
        }
    }
    pub fn aaaa(name: &str, ttl: u32, ip: Ipv6Addr) -> Self {
        Self {
            name: name.into(),
            rtype: TYPE_AAAA,
            class: 1,
            ttl,
            rdata: ip.octets().to_vec(),
        }
    }
    pub fn cname(name: &str, ttl: u32, target: &str) -> Self {
        let mut rdata = Vec::new();
        encode_name(&mut rdata, target);
        Self {
            name: name.into(),
            rtype: TYPE_CNAME,
            class: 1,
            ttl,
            rdata,
        }
    }
    /// CNAME target, when this record is a CNAME. Decode
    /// normalizes compressed targets to plain labels, so the
    /// rdata is a self-contained name.
    pub fn cname_target(&self) -> Option<String> {
        if self.rtype != TYPE_CNAME {
            return None;
        }
        decode_name(&self.rdata, 0)
            .ok()
            .map(|(target, _)| target)
            .filter(|target| !target.is_empty())
    }
}

/// EDNS OPT subset (RFC 6891): udp size, extended rcode
/// (TTL top byte), version, flags (DO bit etc.), options
/// (ECS = 8).
#[derive(Debug, Clone, Default)]
pub struct Edns {
    pub udp_size: u16,
    pub extended_rcode: u8,
    pub version: u8,
    pub flags: u16,
    pub options: Vec<(u16, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
    pub edns: Option<Edns>,
}

impl Message {
    pub fn query(id: u16, name: &str, qtype: u16) -> Self {
        Self {
            id,
            flags: 0x0100, // RD
            questions: vec![Question {
                name: name.trim_end_matches('.').into(),
                qtype,
                qclass: 1,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
    }
    pub fn response_to(&self, rcode: u16) -> Self {
        Self {
            id: self.id,
            flags: 0x8180 | (rcode & 0x000f),
            questions: self.questions.clone(),
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            // Rcodes above 0xF ride the EDNS extended-rcode
            // byte when the query carried OPT (miekg/dns pack);
            // callers downgrade instead when it did not
            // (dns/router.go dnsRejectResponse).
            edns: self.edns.as_ref().map(|e| Edns {
                udp_size: e.udp_size.max(512),
                extended_rcode: (rcode >> 4) as u8,
                version: 0,
                flags: e.flags & 0x8000,
                options: Vec::new(),
            }),
        }
    }
    pub fn rcode(&self) -> u16 {
        let extended = self
            .edns
            .as_ref()
            .map_or(0, |e| u16::from(e.extended_rcode) << 4);
        extended | (self.flags & 0x000f)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        for n in [
            self.questions.len(),
            self.answers.len(),
            self.authority.len(),
            self.additional.len() + usize::from(self.edns.is_some()),
        ] {
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        for q in &self.questions {
            encode_name(&mut out, &q.name);
            out.extend_from_slice(&q.qtype.to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for rr in self
            .answers
            .iter()
            .chain(&self.authority)
            .chain(&self.additional)
        {
            encode_name(&mut out, &rr.name);
            out.extend_from_slice(&rr.rtype.to_be_bytes());
            out.extend_from_slice(&rr.class.to_be_bytes());
            out.extend_from_slice(&rr.ttl.to_be_bytes());
            out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rr.rdata);
        }
        if let Some(edns) = &self.edns {
            out.push(0); // root name
            out.extend_from_slice(&41u16.to_be_bytes()); // OPT
            out.extend_from_slice(&edns.udp_size.max(512).to_be_bytes());
            let ttl = ((edns.extended_rcode as u32) << 24)
                | ((edns.version as u32) << 16)
                | edns.flags as u32;
            out.extend_from_slice(&ttl.to_be_bytes());
            let options_len: usize = edns.options.iter().map(|(_, v)| 4 + v.len()).sum();
            out.extend_from_slice(&(options_len as u16).to_be_bytes());
            for (code, value) in &edns.options {
                out.extend_from_slice(&code.to_be_bytes());
                out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                out.extend_from_slice(value);
            }
        }
        out
    }
    pub fn decode(buf: &[u8]) -> Result<Self, CoreError> {
        if buf.len() < 12 {
            return Err(msg("dns: message too short"));
        }
        let u16at = |i: usize| u16::from_be_bytes([buf[i], buf[i + 1]]);
        let (qd, an, ns, ar) = (
            u16at(4) as usize,
            u16at(6) as usize,
            u16at(8) as usize,
            u16at(10) as usize,
        );
        let mut pos = 12;
        let mut questions = Vec::new();
        for _ in 0..qd {
            let (name, next) = decode_name(buf, pos)?;
            pos = next;
            if pos + 4 > buf.len() {
                return Err(msg("dns: truncated question"));
            }
            questions.push(Question {
                name,
                qtype: u16at(pos),
                qclass: u16at(pos + 2),
            });
            pos += 4;
        }
        let mut sections = Vec::new();
        for count in [an, ns, ar] {
            let mut records = Vec::new();
            for _ in 0..count {
                let (name, next) = decode_name(buf, pos)?;
                pos = next;
                if pos + 10 > buf.len() {
                    return Err(msg("dns: truncated record"));
                }
                let (rtype, class) = (u16at(pos), u16at(pos + 2));
                let ttl =
                    u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
                let rdlen = u16at(pos + 8) as usize;
                pos += 10;
                if pos + rdlen > buf.len() {
                    return Err(msg("dns: truncated rdata"));
                }
                let mut rdata = buf[pos..pos + rdlen].to_vec();
                if matches!(rtype, TYPE_CNAME | 2 | 12) {
                    // Normalize compressed name target (CNAME/NS/
                    // PTR) to plain labels.
                    if let Ok((target, _)) = decode_name(buf, pos) {
                        let mut enc = Vec::new();
                        encode_name(&mut enc, &target);
                        rdata = enc;
                    }
                } else if rtype == 33 && rdlen > 6 {
                    // SRV target after priority/weight/port.
                    if let Ok((target, _)) = decode_name(buf, pos + 6) {
                        let mut enc = rdata[..6].to_vec();
                        encode_name(&mut enc, &target);
                        rdata = enc;
                    }
                }
                records.push(Record {
                    name,
                    rtype,
                    class,
                    ttl,
                    rdata,
                });
                pos += rdlen;
            }
            sections.push(records);
        }
        let mut it = sections.into_iter();
        let answers = it.next().unwrap();
        let authority = it.next().unwrap();
        let mut additional = it.next().unwrap();
        let mut edns = None;
        additional.retain(|rr| {
            if rr.rtype == 41 {
                let mut options = Vec::new();
                let mut pos = 0;
                while pos + 4 <= rr.rdata.len() {
                    let code = u16::from_be_bytes([rr.rdata[pos], rr.rdata[pos + 1]]);
                    let len = u16::from_be_bytes([rr.rdata[pos + 2], rr.rdata[pos + 3]]) as usize;
                    pos += 4;
                    if pos + len > rr.rdata.len() {
                        break;
                    }
                    options.push((code, rr.rdata[pos..pos + len].to_vec()));
                    pos += len;
                }
                edns = Some(Edns {
                    udp_size: rr.class,
                    extended_rcode: (rr.ttl >> 24) as u8,
                    version: (rr.ttl >> 16) as u8,
                    flags: (rr.ttl & 0xffff) as u16,
                    options,
                });
                false
            } else {
                true
            }
        });
        Ok(Self {
            id: u16at(0),
            flags: u16at(2),
            questions,
            answers,
            authority,
            additional,
            edns,
        })
    }
}

fn encode_name(out: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn decode_name(buf: &[u8], mut pos: usize) -> Result<(String, usize), CoreError> {
    let mut labels = Vec::new();
    let mut next = None;
    let mut jumps = 0;
    loop {
        if pos >= buf.len() {
            return Err(msg("dns: name out of bounds"));
        }
        let len = buf[pos] as usize;
        if len == 0 {
            if next.is_none() {
                next = Some(pos + 1);
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= buf.len() {
                return Err(msg("dns: truncated pointer"));
            }
            let ptr = ((len & 0x3f) << 8) | buf[pos + 1] as usize;
            if next.is_none() {
                next = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
            if jumps > 16 {
                return Err(msg("dns: compression loop"));
            }
            continue;
        }
        if pos + 1 + len > buf.len() {
            return Err(msg("dns: label out of bounds"));
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
    Ok((labels.join("."), next.unwrap()))
}

/// Cache key (`dns/client.go` dnsCacheKey): the question
/// (name/qtype/qclass) plus transport tag, effective client
/// subnet and transport environment. The tag is always
/// present: `independent_cache` is deprecated and a no-op
/// upstream (dns/router.go only reports it), so answers never
/// leak across servers by default.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    transport: String,
    name: String,
    qtype: u16,
    qclass: u16,
    client_subnet: Option<String>,
    environment: u64,
}

impl CacheKey {
    /// dns/client.go dnsCacheKey.persistentName: transport
    /// tag, then `\x00` + client subnet and `\x01` +
    /// environment in base36 when present. This is the
    /// dns_cache transport bucket name; qname/qtype are the
    /// entry key inside it. Qclass is not persisted upstream
    /// (restored entries are class IN).
    fn persistent_name(&self) -> String {
        let mut name = self.transport.clone();
        if let Some(subnet) = &self.client_subnet {
            name.push('\x00');
            name.push_str(subnet);
        }
        if self.environment != 0 {
            name.push('\x01');
            name.push_str(&crate::services::to_base36(self.environment));
        }
        name
    }

    fn persistent_qname(&self) -> String {
        // miekg dns.Question.Name is an FQDN with trailing dot.
        if self.name.ends_with('.') {
            self.name.clone()
        } else {
            format!("{}.", self.name)
        }
    }
}

/// Inverse of `CacheKey::persistent_name` plus the entry
/// qname/qtype, for startup restore of the dns_cache bucket.
pub(crate) fn parse_persistent_cache_key(
    bucket: &str,
    qname: &str,
    qtype: u16,
) -> Option<CacheKey> {
    let (transport, rest) = match bucket.split_once('\x00') {
        Some((transport, rest)) => (transport, Some(rest)),
        None => match bucket.split_once('\x01') {
            Some((transport, environment)) => {
                return Some(CacheKey {
                    transport: transport.to_string(),
                    name: qname.trim_end_matches('.').to_string(),
                    qtype,
                    qclass: 1,
                    client_subnet: None,
                    environment: u64::from_str_radix(environment, 36).ok()?,
                });
            }
            None => (bucket, None),
        },
    };
    if transport.is_empty() {
        return None;
    }
    let (client_subnet, environment) = match rest {
        None => (None, 0),
        Some(rest) => match rest.split_once('\x01') {
            Some((subnet, environment)) => (
                Some(subnet.to_string()),
                u64::from_str_radix(environment, 36).ok()?,
            ),
            None => (Some(rest.to_string()), 0),
        },
    };
    Some(CacheKey {
        transport: transport.to_string(),
        name: qname.trim_end_matches('.').to_string(),
        qtype,
        qclass: 1,
        client_subnet,
        environment,
    })
}

/// dns/client.go NewClient: cache capacity floor is 1024,
/// whatever `cache_capacity` says (0/unset included).
pub(crate) fn cache_capacity(configured: Option<u32>) -> usize {
    configured.unwrap_or(0).max(1024) as usize
}

/// Singleflight key: the cache key itself
/// (dns/client.go dnsExchangeKey embeds dnsCacheKey; the
/// timeout component only splits waiters, ours share the
/// leader result bounded by their own deadline).
type FlightKey = CacheKey;
type FlightResult = Result<Message, String>;

/// Bounded LRU map (official: sing/contrab/freelru). Access
/// order is a sequence-numbered queue with stale entries
/// skipped on eviction and periodic compaction, so hits stay
/// O(1) amortized instead of scanning the queue.
struct LruCache<K, V> {
    map: HashMap<K, (V, u64)>,
    order: VecDeque<(K, u64)>,
    seq: u64,
    capacity: usize,
}

impl<K: Clone + Eq + Hash, V> LruCache<K, V> {
    fn new(capacity: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
            capacity: capacity.max(1),
        }
    }
    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
    fn peek(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(value, _)| value)
    }
    fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(value, _)| value)
    }
    fn touch(&mut self, key: &K) {
        self.seq += 1;
        let seq = self.seq;
        if let Some(entry) = self.map.get_mut(key) {
            entry.1 = seq;
            self.order.push_back((key.clone(), seq));
        }
        self.compact();
    }
    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if !self.map.contains_key(key) {
            return None;
        }
        self.touch(key);
        self.map.get_mut(key).map(|(value, _)| value)
    }
    fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(1);
        self.evict_excess();
    }
    fn insert(&mut self, key: K, value: V) {
        self.seq += 1;
        let seq = self.seq;
        self.map.insert(key.clone(), (value, seq));
        self.order.push_back((key, seq));
        self.evict_excess();
        self.compact();
    }
    fn evict_excess(&mut self) {
        while self.map.len() > self.capacity {
            match self.order.pop_front() {
                Some((key, seq)) => {
                    if self
                        .map
                        .get(&key)
                        .is_some_and(|(_, current)| *current == seq)
                    {
                        self.map.remove(&key);
                    }
                }
                None => break,
            }
        }
    }
    fn compact(&mut self) {
        if self.order.len() > self.map.len() * 4 + 1024 {
            let mut entries: Vec<(K, u64)> = self
                .map
                .iter()
                .map(|(key, (_, seq))| (key.clone(), *seq))
                .collect();
            entries.sort_by_key(|(_, seq)| *seq);
            self.order = entries.into();
        }
    }
}

/// One cached response (dns/client.go dnsMsg): the message as
/// stored (TTL-normalized at store time) plus the A/AAAA
/// round-robin counters, which live outside the message so
/// rotation never rewrites the stored answers.
struct CachedEntry {
    expiry: Instant,
    message: Message,
    ipv4_index: u32,
    ipv6_index: u32,
}

struct ReverseEntry {
    domain: String,
    expiry: Instant,
}

/// dns/client.go computeTimeToLive: empty answers take the
/// SOA negative TTL min(soa TTL, SOA minimum); otherwise the
/// smallest positive TTL across answer/authority/additional
/// (OPT excluded — it is not a record here), 0 when there is
/// nothing positive to cache by.
fn compute_time_to_live(response: &Message) -> u32 {
    if response.answers.is_empty() {
        for record in &response.authority {
            if record.rtype == 6 {
                // SOA minimum is the last u32 of the rdata,
                // regardless of name compression inside it.
                if record.rdata.len() >= 4 {
                    let tail = &record.rdata[record.rdata.len() - 4..];
                    let minimum = u32::from_be_bytes([tail[0], tail[1], tail[2], tail[3]]);
                    return record.ttl.min(minimum);
                }
                return record.ttl;
            }
        }
    }
    let mut time_to_live = 0u32;
    for record in response
        .answers
        .iter()
        .chain(&response.authority)
        .chain(&response.additional)
    {
        if time_to_live == 0 || (record.ttl > 0 && record.ttl < time_to_live) {
            time_to_live = record.ttl;
        }
    }
    time_to_live
}

/// dns/client.go normalizeTTL: every record in all three
/// sections gets the same TTL.
fn normalize_ttl(response: &mut Message, time_to_live: u32) {
    for record in response
        .answers
        .iter_mut()
        .chain(&mut response.authority)
        .chain(&mut response.additional)
    {
        record.ttl = time_to_live;
    }
}

/// dns/client.go applyResponseOptions TTL order (plus the
/// NewClient min>max clamp: max is raised to min): computed
/// TTL floored at min_cache_ttl, capped at max_cache_ttl,
/// then rewrite_ttl overrides both. An empty answer computed
/// as 0 is rescued by min_cache_ttl.
fn effective_cache_ttl(
    response: &Message,
    min_cache_ttl: u32,
    max_cache_ttl: u32,
    rewrite_ttl: Option<u32>,
) -> u32 {
    let mut time_to_live = compute_time_to_live(response).max(min_cache_ttl);
    let max_cache_ttl = if max_cache_ttl > 0 && min_cache_ttl > max_cache_ttl {
        min_cache_ttl
    } else {
        max_cache_ttl
    };
    if max_cache_ttl > 0 {
        time_to_live = time_to_live.min(max_cache_ttl);
    }
    if let Some(rewrite_ttl) = rewrite_ttl {
        time_to_live = rewrite_ttl;
    }
    time_to_live
}

/// dns/client.go nextRotation/reverseRotateSlice.
fn next_rotation(index: &mut u32, length: usize) -> usize {
    let next = ((*index as usize) % length + 1) % length;
    *index = next as u32;
    next
}

fn reverse_rotate<T: Clone>(slice: &[T], steps: usize) -> Vec<T> {
    if slice.len() <= 1 {
        return slice.to_vec();
    }
    let steps = steps % slice.len();
    slice[slice.len() - steps..]
        .iter()
        .chain(&slice[..slice.len() - steps])
        .cloned()
        .collect()
}

/// dns/client.go dnsMsg.applyRoundRobin: A and AAAA rotate
/// independently (own counters), each family is moved to the
/// end of the answer section in rotated order. Applied to a
/// clone on cache hits only; the stored message is untouched.
fn apply_round_robin(message: &mut Message, ipv4_index: &mut u32, ipv6_index: &mut u32) {
    for (rtype, index) in [(TYPE_A, ipv4_index), (TYPE_AAAA, ipv6_index)] {
        let family: Vec<Record> = message
            .answers
            .iter()
            .filter(|record| record.rtype == rtype)
            .cloned()
            .collect();
        if family.len() > 1 {
            let steps = next_rotation(index, family.len());
            let rotated = reverse_rotate(&family, steps);
            message.answers.retain(|record| record.rtype != rtype);
            message.answers.extend(rotated);
        }
    }
}

/// Mask host bits off a client subnet and render the
/// canonical `addr/prefix` key form (netip.Prefix). A bare IP
/// is a host prefix (/32, /128). Out-of-range prefixes are
/// invalid, matching netip.Prefix validity.
fn normalize_client_subnet(subnet: &str) -> Option<String> {
    let (addr, prefix) = match subnet.split_once('/') {
        Some((addr, prefix)) => (addr, prefix.parse::<u8>().ok()?),
        None => (subnet, if subnet.contains(':') { 128 } else { 32 }),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let masked = match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    };
    Some(format!("{masked}/{prefix}"))
}

/// dns/extension_edns0_subnet.go clientSubnetFromMessage: the
/// ECS option already on the query, when no configured subnet
/// overrides it.
fn client_subnet_from_message(query: &Message) -> Option<String> {
    let edns = query.edns.as_ref()?;
    let (_, value) = edns.options.iter().find(|(code, _)| *code == 8)?;
    if value.len() < 4 {
        return None;
    }
    let family = u16::from_be_bytes([value[0], value[1]]);
    let prefix = value[2];
    let addr_bytes = &value[4..];
    let ip = match family {
        1 if prefix <= 32 && addr_bytes.len() <= 4 => {
            let mut octets = [0u8; 4];
            octets[..addr_bytes.len()].copy_from_slice(addr_bytes);
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        2 if prefix <= 128 && addr_bytes.len() <= 16 => {
            let mut octets = [0u8; 16];
            octets[..addr_bytes.len()].copy_from_slice(addr_bytes);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    normalize_client_subnet(&format!("{ip}/{prefix}"))
}

/// dns/client.go environmentHash: FNV-1a over each entry
/// plus a NUL, then the network-environment hash as
/// big-endian u64. No entries means just the network
/// environment.
fn environment_hash(entries: &[String], network_environment: u64) -> u64 {
    if entries.is_empty() {
        return network_environment;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut write = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for entry in entries {
        write(entry.as_bytes());
        write(&[0]);
    }
    write(&network_environment.to_be_bytes());
    hash
}

/// Default-route gateways from /proc/net/route (Linux/
/// Android; route/network_environment.go systemGateways).
fn system_gateways() -> Vec<Ipv4Addr> {
    let Ok(table) = std::fs::read_to_string("/proc/net/route") else {
        return Vec::new();
    };
    let mut gateways = Vec::new();
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[1] != "00000000" {
            continue;
        }
        if let Ok(raw) = u32::from_str_radix(fields[2], 16) {
            let gateway = Ipv4Addr::from(raw.to_le_bytes());
            if !gateway.is_unspecified() && !gateways.contains(&gateway) {
                gateways.push(gateway);
            }
        }
    }
    gateways.sort();
    gateways
}

/// Gateway MACs from /proc/net/arp
/// (systemNeighborHardwareAddresses).
fn gateway_macs(gateways: &[Ipv4Addr]) -> Vec<String> {
    let Ok(table) = std::fs::read_to_string("/proc/net/arp") else {
        return Vec::new();
    };
    let mut macs = Vec::new();
    for gateway in gateways {
        for line in table.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 && fields[0] == gateway.to_string() {
                let mac = fields[3].to_ascii_lowercase();
                if mac != "00:00:00:00:00:00" && !macs.contains(&mac) {
                    macs.push(mac);
                }
            }
        }
    }
    macs
}

/// dns/client.go finishCacheKey: a response is only stored
/// when the transport environment did not change under the
/// exchange; an initially-unknown (0) environment adopts the
/// one observed at store time (e.g. DHCP discovery finishing
/// during the first exchange).
fn finish_cache_key(key: &CacheKey, environment: u64) -> Option<CacheKey> {
    if environment == key.environment || key.environment == 0 {
        let mut key = key.clone();
        key.environment = environment;
        Some(key)
    } else {
        None
    }
}

/// dns/client.go beginExchange isSimpleRequest: only a
/// single question with no authority records and at most an
/// ECS-only OPT is cacheable/deduped; anything richer (DO
/// bit, other EDNS options, extra records) bypasses the
/// cache entirely.
fn is_simple_request(query: &Message) -> bool {
    query.questions.len() == 1
        && query.authority.is_empty()
        && query.additional.is_empty()
        && query.edns.as_ref().is_none_or(|edns| {
            edns.udp_size > 0
                && edns.extended_rcode == 0
                && edns.version == 0
                && edns.flags == 0
                && edns.options.iter().all(|(code, _)| *code == 8)
        })
}

/// adapter.AppendDNSRecordAddresses: A/AAAA addresses plus
/// HTTPS ipv4hint/ipv6hint addresses.
fn record_addresses(record: &Record) -> Vec<IpAddr> {
    if let Some(ip) = record.ip() {
        return vec![ip];
    }
    let mut addresses = Vec::new();
    if record.rtype != 65 || record.rdata.len() < 3 {
        return addresses;
    }
    let priority = u16::from_be_bytes([record.rdata[0], record.rdata[1]]);
    if priority == 0 {
        return addresses;
    }
    let Ok((_, mut pos)) = decode_name(&record.rdata, 2) else {
        return addresses;
    };
    while pos + 4 <= record.rdata.len() {
        let key = u16::from_be_bytes([record.rdata[pos], record.rdata[pos + 1]]);
        let len = u16::from_be_bytes([record.rdata[pos + 2], record.rdata[pos + 3]]) as usize;
        pos += 4;
        if pos + len > record.rdata.len() {
            break;
        }
        let value = &record.rdata[pos..pos + len];
        match key {
            4 => {
                for chunk in value.as_chunks::<4>().0 {
                    addresses.push(IpAddr::V4(Ipv4Addr::from(*chunk)));
                }
            }
            6 => {
                for chunk in value.as_chunks::<16>().0 {
                    addresses.push(IpAddr::V6(Ipv6Addr::from(*chunk)));
                }
            }
            _ => {}
        }
        pos += len;
    }
    addresses
}

/// Removes a singleflight leader's inflight entry when the
/// leader future is dropped (probe/dial timeout cancelling the
/// exchange). Without this the entry leaked forever: the dead
/// broadcast sender stayed in the map, every later query for
/// that name/qtype subscribed to a closed channel and failed
/// instantly with "leader dropped" until restart — one timed
/// out speed-test probe permanently broke resolution of that
/// node server domain.
struct FlightGuard {
    engine: std::sync::Arc<crate::Engine>,
    key: FlightKey,
    sender: tokio::sync::broadcast::Sender<FlightResult>,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut inflight = self.engine.dns_state.inflight.lock().unwrap();
        if inflight
            .get(&self.key)
            .is_some_and(|current| current.same_channel(&self.sender))
        {
            inflight.remove(&self.key);
        }
    }
}

/// Removes an optimistic background-refresh dedup entry when
/// the refresh thread ends (dns/client.go backgroundRefresh
/// LoadOrStore/Delete), including on panic.
struct RefreshGuard {
    engine: std::sync::Arc<crate::Engine>,
    key: CacheKey,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.engine
            .dns_state
            .refreshing
            .lock()
            .unwrap()
            .remove(&self.key);
    }
}

/// One resolved-service link (service/resolved
/// TransportLink): SetLinkDNS/DNSEx/Domains/DefaultRoute/
/// DNSOverTLS write here, the resolved DNS transport reads.
#[derive(Default, Clone)]
pub(crate) struct ResolvedLinkState {
    pub dns: Vec<(i32, Vec<u8>)>,
    pub dns_ex: Vec<(i32, Vec<u8>, u16, String)>,
    pub domains: Vec<(String, bool)>,
    pub default_route: bool,
    pub dns_over_tls: bool,
}

#[derive(Default)]
pub(crate) struct ResolvedLinksState {
    pub links: Mutex<HashMap<i32, ResolvedLinkState>>,
    pub default_route_sequence: Mutex<Vec<i32>>,
}

pub struct DnsState {
    cache: Mutex<LruCache<CacheKey, CachedEntry>>,
    /// Optimistic background refreshes in flight, deduped by
    /// cache key (dns/client.go backgroundRefresh).
    refreshing: Mutex<HashSet<CacheKey>>,
    /// In-flight remote exchanges: concurrent identical queries
    /// share one upstream exchange (singleflight).
    inflight: Mutex<HashMap<FlightKey, tokio::sync::broadcast::Sender<FlightResult>>>,
    fakeip: Mutex<FakeIpState>,
    /// Hosts files by expanded path (dns/transport/hosts
    /// File: 5s cache, mtime+size hot reload).
    hosts: Mutex<HashMap<String, HostsFileCache>>,
    /// resolv.conf snapshot for the local transport
    /// (systemconfig.Source: 5s recheck, mtime reload).
    resolv: Mutex<Option<ResolvCache>>,
    /// reverse_mapping table: LRU 1024 with per-record TTL
    /// expiry (dns/router.go dnsReverseMapping).
    reverse: Mutex<LruCache<IpAddr, ReverseEntry>>,
    /// DHCP-discovered servers per interface ("" = auto),
    /// dns/transport/dhcp transportState.
    dhcp: Mutex<HashMap<String, DhcpState>>,
    /// Query-only ECH config lists per query name with expiry
    /// (common/tls/ech.go echClientState).
    ech: Mutex<HashMap<String, (Instant, Vec<u8>)>>,
    /// Idle DoH connections per server identity, reused across
    /// queries (dns/transport/https.go uses an http.Transport
    /// with keep-alive pooling). Dialing a fresh TCP+TLS (often
    /// through a detour proxy node) for every query made each
    /// cold node-domain resolution in a speed test pay two
    /// extra handshakes (A and AAAA), serially before the node
    /// dial itself, and flooded the detour with 20 concurrent
    /// handshakes at probe concurrency 10.
    doh_pool: Mutex<HashMap<String, Vec<(Instant, DohConn)>>>,
    /// route/network_environment.go hash, recomputed at most
    /// once a second (official updates on interface events
    /// with a 1s debounce timer).
    network_env: Mutex<Option<(Instant, u64)>>,
}

/// Error class for desensitized diagnostics: never log raw
/// errors here, they embed node names, domains and addresses.
pub(crate) fn error_class(error: &str) -> &'static str {
    let e = error.to_ascii_lowercase();
    if e.contains("cannot decrypt") {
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

type DohStream = tokio_rustls::client::TlsStream<crate::BoxStream>;

/// Pooled DoH connection: HTTP/2 session (ALPN h2, the
/// https.go default) or HTTP/1.1 keep-alive stream.
enum DohConn {
    H1(Box<DohStream>),
    H2 {
        send: h2::client::SendRequest<bytes::Bytes>,
        task: tokio::task::AbortHandle,
    },
}

impl Drop for DohConn {
    fn drop(&mut self) {
        if let DohConn::H2 { task, .. } = self {
            task.abort();
        }
    }
}

#[derive(Clone)]
struct DhcpState {
    updated_at: Instant,
    servers: Vec<Ipv4Addr>,
    search: Vec<String>,
    error: Option<String>,
}

#[derive(Default)]
struct FakeIpState {
    /// Keyed by (domain, qtype): a domain's A and AAAA fake
    /// addresses coexist (a single slot made each family evict
    /// the other and churn allocations).
    by_domain: HashMap<(String, u16), IpAddr>,
    by_ip: HashMap<IpAddr, String>,
    next4: u32,
    next6: u128,
}

impl FakeIpState {
    fn evict(&mut self, key: &(String, u16)) {
        if let Some(ip) = self.by_domain.remove(key) {
            if self.by_ip.get(&ip).map(|d| d == &key.0).unwrap_or(false) {
                self.by_ip.remove(&ip);
            }
        }
    }

    /// Allocate (or return the existing) fake address for
    /// `domain`/`qtype` inside `base`/`prefix` (`bits` =
    /// 32/128), dns/transport/fakeip store.go addressPool:
    /// the network address and base+1 are reserved and the
    /// broadcast/last address is never allocated, so the
    /// first allocation is network+2 and wrap returns to
    /// network+2 (usable offsets 2..=range_size-2; a range
    /// with < 2 host bits is rejected at parse and yields
    /// no usable offset here). Domain keys and the reverse
    /// table are case-normalized (lowercase, no trailing
    /// dot). Wrap reuse evicts the previous owner; the
    /// table has no size cap (fakeip/store.go keeps every
    /// mapping until Reset or address wrap). Allocation
    /// never leaves the
    /// configured range (the base is masked to the network
    /// address first).
    fn allocate(&mut self, domain: &str, qtype: u16, base: u128, prefix: u32, bits: u32) -> IpAddr {
        let key = (domain.trim_end_matches('.').to_ascii_lowercase(), qtype);
        if let Some(ip) = self.by_domain.get(&key) {
            return *ip;
        }
        let host_bits = bits.saturating_sub(prefix);
        let range_size: u128 = if host_bits >= 128 {
            u128::MAX
        } else {
            1u128 << host_bits
        };
        let network = if host_bits >= 128 {
            0
        } else {
            base & !(range_size - 1)
        };
        // Largest usable offset: broadcast/last minus one.
        let max_offset = range_size.saturating_sub(2).max(2);
        let offset = if bits == 32 {
            self.next4 = self.next4.wrapping_add(1);
            if !(2..=max_offset).contains(&(self.next4 as u128)) {
                self.next4 = 2;
            }
            self.next4 as u128
        } else {
            self.next6 = self.next6.wrapping_add(1);
            if !(2..=max_offset).contains(&self.next6) {
                self.next6 = 2;
            }
            self.next6
        };
        let value = network + offset;
        let ip = if bits == 32 {
            IpAddr::V4(Ipv4Addr::from(value as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(value))
        };
        // Wrapped/reused address: evict its previous owner.
        if let Some(previous) = self.by_ip.get(&ip).cloned() {
            let previous_key = (previous, qtype);
            if previous_key != key {
                self.evict(&previous_key);
            }
        }
        self.by_domain.insert(key.clone(), ip);
        self.by_ip.insert(ip, key.0.clone());
        ip
    }
}

/// Canonical hosts key: lowercase, no trailing dot
/// (miekg/dns CanonicalName, minus the root dot our
/// question names already lack).
fn canonical_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Default hosts file (dns/transport/hosts hosts_unix.go /
/// hosts_windows.go).
fn default_hosts_path() -> String {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        format!("{root}\\System32\\drivers\\etc\\hosts")
    } else {
        "/etc/hosts".to_string()
    }
}

/// os.ExpandEnv subset for hosts paths ($VAR / ${VAR}).
fn expand_env_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        let name: String = if chars.peek() == Some(&'{') {
            chars.next();
            let mut name = String::new();
            for c in chars.by_ref() {
                if c == '}' {
                    break;
                }
                name.push(c);
            }
            name
        } else {
            let mut name = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_alphanumeric() || c == '_' {
                    name.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            name
        };
        if name.is_empty() {
            out.push('$');
        } else if let Ok(value) = std::env::var(&name) {
            out.push_str(&value);
        }
    }
    out
}

/// Parse hosts file content (dns/transport/hosts
/// hosts_file.go update): `#` comments, first field the
/// address, remaining fields names (aliases), unparsable
/// lines skipped.
fn parse_hosts_content(content: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut by_name: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        let Some(addr) = fields.next().and_then(|text| text.parse::<IpAddr>().ok()) else {
            continue;
        };
        for name in fields {
            by_name.entry(canonical_name(name)).or_default().push(addr);
        }
    }
    by_name
}

/// One hosts file cache (hosts_file.go File): 5s cache
/// window, then mtime+size decides a re-read.
struct HostsFileCache {
    by_name: HashMap<String, Vec<IpAddr>>,
    expire: Instant,
    mod_time: Option<SystemTime>,
    size: u64,
    loaded: bool,
}

impl Default for HostsFileCache {
    fn default() -> Self {
        Self {
            by_name: HashMap::new(),
            expire: Instant::now(),
            mod_time: None,
            size: 0,
            loaded: false,
        }
    }
}

/// resolv.conf snapshot (dns/transport/local/systemconfig
/// Config): servers capped at 3, timeout/attempts/rotate/
/// use-vc options, defaults 5s / 2 attempts / loopback
/// servers when the file or its nameservers are missing.
#[derive(Debug)]
struct ResolvConfig {
    servers: Vec<SocketAddr>,
    search: Vec<String>,
    timeout: Duration,
    attempts: usize,
    rotate: bool,
    use_tcp: bool,
    no_reload: bool,
    systemd_resolved: bool,
}

impl Default for ResolvConfig {
    fn default() -> Self {
        Self {
            servers: vec![
                SocketAddr::from(([127, 0, 0, 1], 53)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 53)),
            ],
            search: Vec::new(),
            timeout: Duration::from_secs(5),
            attempts: 2,
            rotate: false,
            use_tcp: false,
            no_reload: false,
            systemd_resolved: false,
        }
    }
}

fn parse_resolv_conf(content: &str) -> ResolvConfig {
    let mut config = ResolvConfig {
        servers: Vec::new(),
        ..ResolvConfig::default()
    };
    for line in content.lines() {
        if line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.first().copied() {
            Some("nameserver") => {
                if config.servers.len() < 3 {
                    if let Some(addr) = fields.get(1).and_then(|text| text.parse::<IpAddr>().ok()) {
                        config.servers.push(SocketAddr::new(addr, 53));
                    }
                }
            }
            Some("domain") => {
                if let Some(domain) = fields.get(1) {
                    config.search = vec![domain.trim_end_matches('.').to_string()];
                }
            }
            Some("search") => {
                config.search = fields[1..]
                    .iter()
                    .map(|domain| domain.trim_end_matches('.').to_string())
                    .filter(|domain| !domain.is_empty())
                    .collect();
            }
            Some("options") => {
                for option in &fields[1..] {
                    if let Some(value) = option.strip_prefix("timeout:") {
                        if let Ok(value) = value.parse::<u64>() {
                            config.timeout = Duration::from_secs(value.max(1));
                        }
                    } else if let Some(value) = option.strip_prefix("attempts:") {
                        if let Ok(value) = value.parse::<usize>() {
                            config.attempts = value.max(1);
                        }
                    } else if *option == "rotate" {
                        config.rotate = true;
                    } else if matches!(*option, "use-vc" | "usevc" | "tcp") {
                        config.use_tcp = true;
                    } else if *option == "no-reload" {
                        config.no_reload = true;
                    }
                }
            }
            _ => {}
        }
    }
    if config.servers.is_empty() {
        config.servers = ResolvConfig::default().servers;
    }
    config.systemd_resolved = config.servers.iter().any(|server| {
        matches!(server.ip(), IpAddr::V4(ip) if ip == Ipv4Addr::new(127, 0, 0, 53) || ip == Ipv4Addr::new(127, 0, 0, 54))
    });
    config
}

struct ResolvCache {
    config: Arc<ResolvConfig>,
    mod_time: Option<SystemTime>,
    checked: Instant,
    rotate_offset: usize,
}

impl DnsState {
    /// Hosts file lookup with hot reload (hosts_file.go
    /// File.Lookup/update): inside the 5s window a
    /// non-empty table is served as-is; past it, unchanged
    /// mtime+size extends the window, a changed file is
    /// re-read; stat/read failures keep the stale table.
    fn hosts_lookup(&self, path: &str, name: &str) -> Vec<IpAddr> {
        let canonical = canonical_name(name);
        let mut table = self.hosts.lock().unwrap();
        let entry = table.entry(path.to_string()).or_default();
        let now = Instant::now();
        if now < entry.expire && !entry.by_name.is_empty() {
            return entry.by_name.get(&canonical).cloned().unwrap_or_default();
        }
        let Ok(metadata) = std::fs::metadata(path) else {
            return entry.by_name.get(&canonical).cloned().unwrap_or_default();
        };
        let mod_time = metadata.modified().ok();
        if entry.loaded && entry.mod_time == mod_time && entry.size == metadata.len() {
            entry.expire = now + Duration::from_secs(5);
            return entry.by_name.get(&canonical).cloned().unwrap_or_default();
        }
        match std::fs::read_to_string(path) {
            Ok(content) => {
                entry.by_name = parse_hosts_content(&content);
                entry.mod_time = mod_time;
                entry.size = metadata.len();
                entry.expire = now + Duration::from_secs(5);
                entry.loaded = true;
                entry.by_name.get(&canonical).cloned().unwrap_or_default()
            }
            Err(_) => entry.by_name.get(&canonical).cloned().unwrap_or_default(),
        }
    }

    /// Current resolv.conf config plus the rotate offset
    /// (systemconfig.Source: recheck at most every 5s,
    /// reload on mtime change, `no-reload` pins it).
    fn resolv_config(&self) -> (Arc<ResolvConfig>, usize) {
        const RESOLV_CONF: &str = "/etc/resolv.conf";
        let mut guard = self.resolv.lock().unwrap();
        let now = Instant::now();
        if let Some(cache) = guard.as_mut() {
            if cache.config.no_reload || now < cache.checked + Duration::from_secs(5) {
                let offset = cache.rotate_offset;
                if cache.config.rotate {
                    cache.rotate_offset = cache.rotate_offset.wrapping_add(1);
                }
                return (cache.config.clone(), offset);
            }
            cache.checked = now;
            let mod_time = std::fs::metadata(RESOLV_CONF)
                .and_then(|metadata| metadata.modified())
                .ok();
            if mod_time == cache.mod_time {
                let offset = cache.rotate_offset;
                if cache.config.rotate {
                    cache.rotate_offset = cache.rotate_offset.wrapping_add(1);
                }
                return (cache.config.clone(), offset);
            }
            let config = std::fs::read_to_string(RESOLV_CONF)
                .map(|content| parse_resolv_conf(&content))
                .unwrap_or_default();
            cache.config = Arc::new(config);
            cache.mod_time = mod_time;
            let offset = cache.rotate_offset;
            if cache.config.rotate {
                cache.rotate_offset = cache.rotate_offset.wrapping_add(1);
            }
            return (cache.config.clone(), offset);
        }
        let mod_time = std::fs::metadata(RESOLV_CONF)
            .and_then(|metadata| metadata.modified())
            .ok();
        let config = std::fs::read_to_string(RESOLV_CONF)
            .map(|content| parse_resolv_conf(&content))
            .unwrap_or_default();
        let rotate = config.rotate;
        let cache = guard.insert(ResolvCache {
            config: Arc::new(config),
            mod_time,
            checked: now,
            rotate_offset: usize::from(rotate),
        });
        (cache.config.clone(), 0)
    }
}

impl Default for DnsState {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsState {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(LruCache::new(1024)),
            refreshing: Mutex::new(HashSet::new()),
            inflight: Mutex::new(HashMap::new()),
            fakeip: Mutex::new(FakeIpState::default()),
            hosts: Mutex::new(HashMap::new()),
            resolv: Mutex::new(None),
            reverse: Mutex::new(LruCache::new(1024)),
            dhcp: Mutex::new(HashMap::new()),
            ech: Mutex::new(HashMap::new()),
            doh_pool: Mutex::new(HashMap::new()),
            network_env: Mutex::new(None),
        }
    }
    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        self.reverse_lookup_at(ip, Instant::now())
    }

    fn reverse_lookup_at(&self, ip: IpAddr, now: Instant) -> Option<String> {
        let mut reverse = self.reverse.lock().unwrap();
        let expired = reverse.peek(&ip).is_some_and(|entry| entry.expiry <= now);
        if expired {
            reverse.remove(&ip);
            return None;
        }
        reverse.get_mut(&ip).map(|entry| entry.domain.clone())
    }

    /// dns/router.go recordReverseMapping store step: an
    /// existing mapping for the same domain with at least as
    /// much lifetime left is kept (not shortened); anything
    /// else replaces it with the record's lifetime.
    fn record_reverse_at(&self, ip: IpAddr, domain: &str, lifetime: Duration, now: Instant) {
        let mut reverse = self.reverse.lock().unwrap();
        let keep = reverse.peek(&ip).is_some_and(|entry| {
            entry.domain == domain && entry.expiry.saturating_duration_since(now) >= lifetime
        });
        if keep {
            reverse.touch(&ip);
            return;
        }
        reverse.insert(
            ip,
            ReverseEntry {
                domain: domain.to_string(),
                expiry: now + lifetime,
            },
        );
    }

    /// dns/client.go loadResponseWithOptions (memory cache):
    /// fresh hits rewrite every TTL to the remaining lifetime,
    /// stale hits inside the optimistic window rewrite to 1
    /// and report `stale` so the caller refreshes in the
    /// background; expired entries past the window are
    /// removed. `serve_stale` is the per-query
    /// disable_optimistic_cache gate: a stale entry inside the
    /// window is kept for later queries but not served.
    /// disable_expire serves the stored TTLs untouched.
    /// Round-robin rotation applies to the returned clone.
    #[allow(clippy::too_many_arguments)]
    fn cache_load(
        &self,
        key: &CacheKey,
        now: Instant,
        disable_expire: bool,
        optimistic_window: Option<Duration>,
        serve_stale: bool,
        round_robin: bool,
    ) -> Option<(Message, bool)> {
        let mut cache = self.cache.lock().unwrap();
        let entry = cache.get_mut(key)?;
        if disable_expire {
            let mut response = entry.message.clone();
            if round_robin {
                apply_round_robin(&mut response, &mut entry.ipv4_index, &mut entry.ipv6_index);
            }
            return Some((response, false));
        }
        if now < entry.expiry {
            let remaining = entry.expiry.saturating_duration_since(now).as_secs();
            let mut response = entry.message.clone();
            if round_robin {
                apply_round_robin(&mut response, &mut entry.ipv4_index, &mut entry.ipv6_index);
            }
            normalize_ttl(&mut response, remaining.min(u64::from(u32::MAX)) as u32);
            return Some((response, false));
        }
        if let Some(window) = optimistic_window {
            if now < entry.expiry + window {
                if !serve_stale {
                    return None;
                }
                let mut response = entry.message.clone();
                if round_robin {
                    apply_round_robin(&mut response, &mut entry.ipv4_index, &mut entry.ipv6_index);
                }
                normalize_ttl(&mut response, 1);
                return Some((response, true));
            }
        }
        cache.remove(key);
        None
    }

    /// dns/client.go storeCache: TTL 0 stores nothing (even
    /// under disable_expire); the LRU bound is the configured
    /// capacity with its 1024 floor.
    fn cache_store(
        &self,
        key: &CacheKey,
        message: Message,
        time_to_live: u32,
        capacity: usize,
        now: Instant,
    ) {
        if time_to_live == 0 {
            return;
        }
        let mut cache = self.cache.lock().unwrap();
        cache.set_capacity(capacity);
        cache.insert(
            key.clone(),
            CachedEntry {
                expiry: now + Duration::from_secs(u64::from(time_to_live)),
                message,
                ipv4_index: 0,
                ipv6_index: 0,
            },
        );
    }

    /// Peek (no LRU touch, no rotation consumed) whether a
    /// cached answer contains an address matching `predicate`
    /// — the skip_fakeip guard against group/restored entries
    /// holding fake addresses.
    fn cache_answers_any(&self, key: &CacheKey, predicate: impl Fn(IpAddr) -> bool) -> bool {
        self.cache.lock().unwrap().peek(key).is_some_and(|entry| {
            entry
                .message
                .answers
                .iter()
                .filter_map(|record| record.ip())
                .any(&predicate)
        })
    }
    pub fn fakeip_reverse(&self, ip: IpAddr) -> Option<String> {
        self.fakeip.lock().unwrap().by_ip.get(&ip).cloned()
    }

    /// clashmode SetMode clears the DNS cache
    /// (experimental/clashmode/manager.go).
    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
        // dns/router.go ClearCache also purges the reverse
        // mapping table.
        self.reverse.lock().unwrap().clear();
        // Also drop singleflight entries: a leader cancelled
        // before the guard existed (or racing clear) must not
        // poison later queries. Live leaders still deliver to
        // their existing followers via the sender itself.
        self.inflight.lock().unwrap().clear();
        // Pooled DoH connections may ride a detour selection
        // that the mode switch just invalidated.
        self.doh_pool.lock().unwrap().clear();
    }

    /// dns/router.go ResetNetwork: transport Reset() drops
    /// pooled connections (DoH pool here) and the cached
    /// network environment is recomputed.
    pub fn reset_network(&self) {
        self.doh_pool.lock().unwrap().clear();
        *self.network_env.lock().unwrap() = None;
    }

    /// clash_api POST /cache/fakeip/flush.
    pub fn flush_fakeip(&self) {
        // dns/transport/fakeip Store.Reset: mappings drop
        // and allocation restarts from the range beginning
        // (first address network+2).
        let mut state = self.fakeip.lock().unwrap();
        state.by_domain.clear();
        state.by_ip.clear();
        state.next4 = 0;
        state.next6 = 0;
    }

    /// Restore persisted fakeip mappings (cache_file store_fakeip,
    /// experimental/cachefile/fakeip.go).
    /// Returns how many mappings were restored.
    pub fn restore_fakeip(&self, map: HashMap<String, String>, next4: u32, next6: u128) -> usize {
        let mut state = self.fakeip.lock().unwrap();
        let mut restored = 0;
        for (key, ip) in map {
            if let Ok(ip) = ip.parse::<IpAddr>() {
                // Snapshot keys are `domain#4` / `domain#6`;
                // plain domains (older cache files) infer the
                // family from the address.
                let (domain, qtype) = match key.rsplit_once('#') {
                    Some((domain, "4")) => (domain.to_string(), TYPE_A),
                    Some((domain, "6")) => (domain.to_string(), TYPE_AAAA),
                    _ => (key, if ip.is_ipv6() { TYPE_AAAA } else { TYPE_A }),
                };
                let key = (domain.trim_end_matches('.').to_ascii_lowercase(), qtype);
                if state.by_domain.insert(key.clone(), ip).is_none() {
                    restored += 1;
                }
                state.by_ip.insert(ip, key.0);
            }
        }
        state.next4 = state.next4.max(next4);
        state.next6 = state.next6.max(next6);
        restored
    }

    pub fn fakeip_snapshot(&self) -> (HashMap<String, String>, u32, u128) {
        let state = self.fakeip.lock().unwrap();
        (
            state
                .by_domain
                .iter()
                .map(|((d, qtype), ip)| {
                    (
                        format!("{d}#{}", if *qtype == TYPE_AAAA { 6 } else { 4 }),
                        ip.to_string(),
                    )
                })
                .collect(),
            state.next4,
            state.next6,
        )
    }

    /// Restore one persisted DNS cache entry (cache_file
    /// store_dns, experimental/cachefile/dns_cache.go).
    pub(crate) fn restore_dns_cache(
        &self,
        key: CacheKey,
        ttl: Duration,
        message: Message,
        capacity: usize,
    ) {
        let mut cache = self.cache.lock().unwrap();
        cache.set_capacity(capacity);
        cache.insert(
            key,
            CachedEntry {
                expiry: Instant::now() + ttl,
                message,
                ipv4_index: 0,
                ipv6_index: 0,
            },
        );
    }
}

pub struct QueryCtx<'a> {
    pub inbound: &'a str,
    /// Force a specific server tag (domain_resolver / route action).
    pub server: Option<&'a str>,
    pub disable_cache: bool,
    pub rewrite_ttl: Option<u32>,
    /// Skip fakeip servers (real resolution for direct dial).
    pub skip_fakeip: bool,
    pub client_subnet: Option<String>,
    pub remove_client_subnet: bool,
    pub disable_optimistic_cache: bool,
    pub timeout: Option<Duration>,
    /// Total exchange deadline (dial/TLS/read/group share it),
    /// set by exchange_via from `timeout`/dns timeout; nested
    /// exchanges inherit it instead of each getting a fresh
    /// per-stage timeout.
    pub deadline: Option<tokio::time::Instant>,
    /// Actual server tag the exchange reached, for failure
    /// logs (rule routing otherwise hides it behind a
    /// placeholder).
    pub used_server: Option<Arc<Mutex<Option<String>>>>,
    /// Lookup path (dns/router.go Lookup): no reverse-mapping
    /// recording, unlike Exchange.
    pub lookup: bool,
    /// Effective rule-action strategy the exchange ran with,
    /// reported back for Lookup family ordering (legacy mode
    /// client.Lookup sortAddresses).
    pub used_strategy: Option<Arc<Mutex<Option<String>>>>,
}

impl<'a> QueryCtx<'a> {
    fn basic(inbound: &'a str) -> Self {
        Self {
            inbound,
            server: None,
            disable_cache: false,
            rewrite_ttl: None,
            skip_fakeip: false,
            client_subnet: None,
            remove_client_subnet: false,
            disable_optimistic_cache: false,
            timeout: None,
            deadline: None,
            used_server: None,
            lookup: false,
            used_strategy: None,
        }
    }
    fn with_deadline(&self, deadline: tokio::time::Instant) -> Self {
        Self {
            inbound: self.inbound,
            server: self.server,
            disable_cache: self.disable_cache,
            rewrite_ttl: self.rewrite_ttl,
            skip_fakeip: self.skip_fakeip,
            client_subnet: self.client_subnet.clone(),
            remove_client_subnet: self.remove_client_subnet,
            disable_optimistic_cache: self.disable_optimistic_cache,
            timeout: self.timeout,
            deadline: Some(deadline),
            used_server: self.used_server.clone(),
            lookup: self.lookup,
            used_strategy: self.used_strategy.clone(),
        }
    }
}

/// Owned form of `QueryCtx` plus the rule-action strategy,
/// for exchanges launched as concurrent futures (evaluate /
/// race / speculative / group members): each future owns its
/// context instead of borrowing the rule walk's stack frame.
/// `QueryCtx` itself cannot grow a strategy field without
/// breaking exhaustive constructions outside this file, so
/// strategy is applied by the launching wrapper
/// (`launch_exchange`) around `exchange_via`.
#[derive(Clone)]
struct OwnedQueryCtx {
    inbound: String,
    server: Option<String>,
    disable_cache: bool,
    rewrite_ttl: Option<u32>,
    skip_fakeip: bool,
    client_subnet: Option<String>,
    remove_client_subnet: bool,
    disable_optimistic_cache: bool,
    timeout: Option<Duration>,
    deadline: Option<tokio::time::Instant>,
    used_server: Option<Arc<Mutex<Option<String>>>>,
    lookup: bool,
    used_strategy: Option<Arc<Mutex<Option<String>>>>,
    /// Rule-action strategy (AbstractDNSRouteActionOptions);
    /// `None` falls back to the global `dns.strategy`
    /// (dns/router.go finalizeExchangeOptions).
    strategy: Option<String>,
}

impl OwnedQueryCtx {
    fn from_ctx(ctx: &QueryCtx<'_>) -> Self {
        Self {
            inbound: ctx.inbound.to_string(),
            server: ctx.server.map(str::to_string),
            disable_cache: ctx.disable_cache,
            rewrite_ttl: ctx.rewrite_ttl,
            skip_fakeip: ctx.skip_fakeip,
            client_subnet: ctx.client_subnet.clone(),
            remove_client_subnet: ctx.remove_client_subnet,
            disable_optimistic_cache: ctx.disable_optimistic_cache,
            timeout: ctx.timeout,
            deadline: ctx.deadline,
            used_server: ctx.used_server.clone(),
            lookup: ctx.lookup,
            used_strategy: ctx.used_strategy.clone(),
            strategy: None,
        }
    }
    fn with_options(&self, options: &option::DnsActionOptions) -> Self {
        Self {
            inbound: self.inbound.clone(),
            server: self.server.clone(),
            disable_cache: self.disable_cache || options.disable_cache,
            rewrite_ttl: options.rewrite_ttl.or(self.rewrite_ttl),
            skip_fakeip: self.skip_fakeip,
            client_subnet: options
                .client_subnet
                .clone()
                .or_else(|| self.client_subnet.clone()),
            // dns/router.go applyDNSRouteOptions: setting a
            // client subnet clears remove_client_subnet and
            // vice versa; the later action wins.
            remove_client_subnet: if options.remove_client_subnet {
                true
            } else if options.client_subnet.is_some() {
                false
            } else {
                self.remove_client_subnet
            },
            disable_optimistic_cache: self.disable_optimistic_cache
                || options.disable_optimistic_cache,
            // An action timeout overrides only when > 0;
            // 0/negative keep the inherited (dns) timeout.
            timeout: options
                .timeout
                .as_deref()
                .and_then(parse_signed_timeout)
                .filter(|(negative, magnitude)| !negative && !magnitude.is_zero())
                .map(|(_, magnitude)| magnitude)
                .or(self.timeout),
            deadline: self.deadline,
            used_server: self.used_server.clone(),
            lookup: self.lookup,
            used_strategy: self.used_strategy.clone(),
            // Action strategy wins over the accumulated one;
            // as_is (None) leaves it unchanged, mirroring
            // matchDNS only assigning a non-AsIS strategy.
            strategy: options.strategy.clone().or_else(|| self.strategy.clone()),
        }
    }
    fn query_ctx(&self) -> QueryCtx<'_> {
        QueryCtx {
            inbound: &self.inbound,
            server: self.server.as_deref(),
            disable_cache: self.disable_cache,
            rewrite_ttl: self.rewrite_ttl,
            skip_fakeip: self.skip_fakeip,
            client_subnet: self.client_subnet.clone(),
            remove_client_subnet: self.remove_client_subnet,
            disable_optimistic_cache: self.disable_optimistic_cache,
            timeout: self.timeout,
            deadline: self.deadline,
            used_server: self.used_server.clone(),
            lookup: self.lookup,
            used_strategy: self.used_strategy.clone(),
        }
    }
}

/// dns/client.go beginExchange: ipv4_only rejects AAAA and
/// ipv6_only rejects A with an empty NOERROR response,
/// before cache or transport.
fn strategy_rejects(strategy: Option<&str>, qtype: u16) -> bool {
    matches!(
        (strategy, qtype),
        (Some("ipv4_only"), TYPE_AAAA) | (Some("ipv6_only"), TYPE_A)
    )
}

/// dns/client.go applyResponseOptions: for HTTPS answers,
/// ipv4_only strips ipv6hint (SvcParam 6) and ipv6_only
/// strips ipv4hint (SvcParam 4).
fn strip_https_hints(response: &mut Message, strategy: Option<&str>) {
    let strip_key: u16 = match strategy {
        Some("ipv4_only") => 6,
        Some("ipv6_only") => 4,
        _ => return,
    };
    for record in &mut response.answers {
        if record.rtype != TYPE_HTTPS || record.rdata.len() < 3 {
            continue;
        }
        let priority = u16::from_be_bytes([record.rdata[0], record.rdata[1]]);
        if priority == 0 {
            continue;
        }
        let Ok((_, mut pos)) = decode_name(&record.rdata, 2) else {
            continue;
        };
        let mut rebuilt = record.rdata[..pos].to_vec();
        let mut changed = false;
        while pos + 4 <= record.rdata.len() {
            let key = u16::from_be_bytes([record.rdata[pos], record.rdata[pos + 1]]);
            let len = u16::from_be_bytes([record.rdata[pos + 2], record.rdata[pos + 3]]) as usize;
            if pos + 4 + len > record.rdata.len() {
                // Malformed tail: keep the record untouched.
                rebuilt = record.rdata.clone();
                changed = false;
                break;
            }
            if key == strip_key {
                changed = true;
            } else {
                rebuilt.extend_from_slice(&record.rdata[pos..pos + 4 + len]);
            }
            pos += 4 + len;
        }
        if changed {
            record.rdata = rebuilt;
        }
    }
}

type ExchangeFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Message, CoreError>> + Send + 'static>,
>;

/// One launched exchange (evaluate / speculative terminal /
/// group member) polled in-task: exchange futures are not
/// `Send` (h3 client), so concurrency is cooperative polling
/// rather than spawning, exactly like the A/AAAA lookup race.
struct PendingExchange {
    fut: Option<ExchangeFuture>,
    result: Option<Result<Message, String>>,
}

impl PendingExchange {
    fn launched(fut: ExchangeFuture) -> Self {
        Self {
            fut: Some(fut),
            result: None,
        }
    }
    fn failed(error: String) -> Self {
        Self {
            fut: None,
            result: Some(Err(error)),
        }
    }
    fn is_ready(&self) -> bool {
        self.result.is_some()
    }
    fn poll_once(&mut self, cx: &mut std::task::Context<'_>) {
        if self.result.is_some() {
            return;
        }
        if let Some(fut) = &mut self.fut {
            if let std::task::Poll::Ready(result) = fut.as_mut().poll(cx) {
                self.result = Some(result.map_err(|error| error.to_string()));
                self.fut = None;
            }
        }
    }
    fn response(&self) -> Option<&Message> {
        match &self.result {
            Some(Ok(response)) => Some(response),
            _ => None,
        }
    }
}

/// Poll every pending exchange once (settles synchronous
/// completions such as cache hits, mirroring the official
/// ExchangeAsync callback firing during launch).
async fn poll_exchanges_once<'a>(exchanges: impl IntoIterator<Item = &'a mut PendingExchange>) {
    let mut exchanges: Vec<&mut PendingExchange> = exchanges.into_iter().collect();
    std::future::poll_fn(|cx| {
        for exchange in exchanges.iter_mut() {
            exchange.poll_once(cx);
        }
        std::task::Poll::Ready(())
    })
    .await;
}

/// Wait until at least one pending exchange completes.
/// Returns immediately when none are pending.
async fn wait_any_exchange<'a>(exchanges: impl IntoIterator<Item = &'a mut PendingExchange>) {
    let mut exchanges: Vec<&mut PendingExchange> = exchanges.into_iter().collect();
    if exchanges.iter().all(|exchange| exchange.is_ready()) {
        return;
    }
    std::future::poll_fn(|cx| {
        let mut any_ready = false;
        for exchange in exchanges.iter_mut() {
            let was_ready = exchange.is_ready();
            exchange.poll_once(cx);
            any_ready |= !was_ready && exchange.is_ready();
        }
        if any_ready || exchanges.iter().all(|exchange| exchange.is_ready()) {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

/// One launched evaluate (or speculative terminal) exchange
/// in a rule walk.
struct EvalEntry {
    #[allow(dead_code)]
    tag: Option<String>,
    exchange: PendingExchange,
    error_logged: bool,
}

/// A race rule waiting for its bound responses
/// (dns/router.go dnsArmedRule): the options snapshot and
/// anonymous evaluate identity are captured at arm time.
struct ArmedDnsRule {
    index: usize,
    options: OwnedQueryCtx,
    anon_id: Option<usize>,
    binding_ids: Vec<usize>,
}

/// Rule-walk state (dns/router.go dnsRuleWalkState).
#[derive(Default)]
struct DnsWalkState {
    entries: Vec<EvalEntry>,
    anon_id: Option<usize>,
    named_ids: HashMap<String, usize>,
    armed: Vec<ArmedDnsRule>,
    /// Speculative terminal route already launched:
    /// (rule index, entry id).
    terminal: Option<(usize, usize)>,
}

impl DnsWalkState {
    fn binding_ids(&self, rule: &DnsRule) -> Vec<usize> {
        let mut ids = Vec::new();
        for tag in rule.match_response_tags() {
            if let Some(id) = self.named_ids.get(&tag) {
                if !ids.contains(id) {
                    ids.push(*id);
                }
            }
        }
        if rule.match_response_anonymous() {
            if let Some(id) = self.anon_id {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        ids
    }
    fn entry_response(&self, id: Option<usize>) -> Option<&Message> {
        id.and_then(|id| self.entries.get(id))
            .and_then(|entry| entry.exchange.response())
    }
}

/// `respond` result: the tagged evaluated response when the
/// rule binds a tag, else the anonymous one (captured at arm
/// time for race rules).
fn respond_response(
    state: &DnsWalkState,
    rule: &DnsRule,
    anon_override: Option<Option<usize>>,
) -> Result<Message, CoreError> {
    let response = match rule {
        DnsRule::Default { response, .. } if response.tag().is_some() => state
            .named_ids
            .get(response.tag().unwrap())
            .copied()
            .and_then(|id| state.entry_response(Some(id))),
        _ => state.entry_response(anon_override.unwrap_or(state.anon_id)),
    };
    response.cloned().ok_or_else(|| {
        msg("dns: respond action requires an evaluated response from a preceding evaluate action")
    })
}

/// Await a launched entry's result (speculative terminal).
async fn await_entry(state: &mut DnsWalkState, entry_id: usize) -> Result<Message, CoreError> {
    if let Some(result) = &state.entries[entry_id].exchange.result {
        return result.clone().map_err(msg);
    }
    let fut = state.entries[entry_id]
        .exchange
        .fut
        .take()
        .expect("pending entry has a future");
    let result = fut.await;
    state.entries[entry_id].exchange.result = Some(
        result
            .as_ref()
            .map(|resp| resp.clone())
            .map_err(|e| e.to_string()),
    );
    result
}

/// Rules that read the anonymous evaluated response without
/// an explicit `match_response` binding: `respond` (implicit
/// anonymous) and legacy address-filter conditions
/// (ip_cidr / ip_is_private / rule_set).
fn rule_needs_anonymous_wait(rule: &DnsRule) -> bool {
    if matches!(rule.action(), DnsAction::Respond) && rule.match_response_tags().is_empty() {
        return true;
    }
    fn legacy_address_fields(rule: &DnsRule) -> bool {
        match rule {
            DnsRule::Default {
                conditions,
                response,
                ..
            } => {
                !response.is_enabled()
                    && (!conditions.ip_cidr.is_empty()
                        || conditions.ip_is_private
                        || !conditions.rule_set.is_empty())
            }
            DnsRule::Logical { rules, .. } => rules.iter().any(legacy_address_fields),
        }
    }
    legacy_address_fields(rule)
}

/// dns/router.go findLastCNAMETarget: walk the CNAME chain
/// from the question name; empty when there is no chain, it
/// loops, or the final name already carries an address
/// record of the query type.
fn find_last_cname_target(name: &str, records: &[Record], qtype: u16) -> Option<String> {
    let canonical = |value: &str| value.trim_end_matches('.').to_ascii_lowercase();
    let mut current = canonical(name);
    let mut visited = HashSet::from([current.clone()]);
    loop {
        let mut found = false;
        for record in records {
            if record.rtype == TYPE_CNAME && canonical(&record.name) == current {
                let target = canonical(&record.cname_target()?);
                if !visited.insert(target.clone()) {
                    return None;
                }
                current = target;
                found = true;
                break;
            }
        }
        if !found {
            break;
        }
    }
    if current == canonical(name) {
        return None;
    }
    for record in records {
        if canonical(&record.name) != current {
            continue;
        }
        if (record.rtype == TYPE_A && qtype == TYPE_A)
            || (record.rtype == TYPE_AAAA && qtype == TYPE_AAAA)
        {
            return None;
        }
    }
    Some(current)
}

impl Engine {
    /// Startup-stage DNS validation (dns/transport_manager.go
    /// Create + dns/router.go buildRules): fakeip default /
    /// multiplicity errors and the non-legacy rule warnings
    /// (speculative without a preceding race, overwritten
    /// anonymous evaluate, unreferenced evaluate tag) surface
    /// here, not at parse time.
    pub(crate) fn validate_dns_startup(&self) -> Result<(), CoreError> {
        let servers = &self.options.dns.servers;
        if servers
            .iter()
            .filter(|s| matches!(s.kind, DnsServerKind::FakeIp { .. }))
            .count()
            > 1
        {
            return Err(msg("multiple fakeip server are not supported"));
        }
        let default_server = match &self.options.dns.final_server {
            Some(final_tag) => servers.iter().find(|s| &s.tag == final_tag),
            None => servers.first(),
        };
        if let Some(server) = default_server {
            if matches!(server.kind, DnsServerKind::FakeIp { .. }) {
                return Err(msg("default server cannot be fakeip"));
            }
        }
        // Legacy mode (resolveLegacyDNSMode): needed by legacy
        // address filters / action strategy, disabled by
        // evaluate/respond/match_response/response fields/
        // ip_version/query_type. Warnings only fire when
        // legacy mode is off (validateLegacyDNSModeDisabledRules).
        fn rule_flags(rule: &DnsRule, disabled: &mut bool, needed: &mut bool) {
            match rule.action() {
                DnsAction::Evaluate { .. } | DnsAction::Respond => *disabled = true,
                DnsAction::Route { options, .. } | DnsAction::RouteOptions { options } => {
                    if options.strategy.is_some() {
                        *needed = true;
                    }
                }
                _ => {}
            }
            match rule {
                DnsRule::Default {
                    conditions,
                    response,
                    ..
                } => {
                    if response.is_enabled()
                        || response.has_response_fields()
                        || conditions.ip_version.is_some()
                        || !conditions.query_type.is_empty()
                    {
                        *disabled = true;
                    }
                    if !response.is_enabled()
                        && (!conditions.ip_cidr.is_empty()
                            || conditions.ip_is_private
                            || response.ip_accept_any)
                    {
                        *needed = true;
                    }
                }
                DnsRule::Logical { rules, .. } => {
                    for sub in rules {
                        rule_flags(sub, disabled, needed);
                    }
                }
            }
        }
        let (mut disabled, mut needed) = (false, false);
        for rule in &self.options.dns.rules {
            rule_flags(rule, &mut disabled, &mut needed);
        }
        if needed && !disabled {
            return Ok(());
        }
        let mut seen_race = false;
        let mut last_anonymous: Option<usize> = None;
        let mut anonymous_read = false;
        let mut defined_tags: Vec<String> = Vec::new();
        let mut referenced_tags: Vec<String> = Vec::new();
        for (i, rule) in self.options.dns.rules.iter().enumerate() {
            let speculative = matches!(
                rule.action(),
                DnsAction::Route {
                    speculative: true,
                    ..
                } | DnsAction::Evaluate {
                    speculative: true,
                    ..
                }
            );
            if speculative && !seen_race {
                self.log_tagged(
                    common::LogLevel::Warn,
                    "dns",
                    format!(
                        "dns rule[{i}]: `speculative` has no effect without a preceding `race` rule"
                    ),
                );
            }
            if rule.race() {
                seen_race = true;
            }
            if rule.match_response_anonymous() {
                anonymous_read = true;
            }
            for tag in rule.match_response_tags() {
                if !referenced_tags.contains(&tag) {
                    referenced_tags.push(tag);
                }
            }
            if let DnsAction::Evaluate { tag, .. } = rule.action() {
                match tag {
                    None => {
                        if let Some(last) = last_anonymous {
                            if !anonymous_read {
                                self.log_tagged(
                                    common::LogLevel::Warn,
                                    "dns",
                                    format!(
                                        "dns rule[{last}]: evaluated response is overwritten by dns rule[{i}] before any use"
                                    ),
                                );
                            }
                        }
                        last_anonymous = Some(i);
                        anonymous_read = false;
                    }
                    Some(tag) => {
                        if !defined_tags.contains(tag) {
                            defined_tags.push(tag.clone());
                        }
                    }
                }
            }
        }
        for tag in &defined_tags {
            if !referenced_tags.contains(tag) {
                self.log_tagged(
                    common::LogLevel::Warn,
                    "dns",
                    format!("evaluate tag is never referenced: {tag}"),
                );
            }
        }
        Ok(())
    }
}

impl Engine {
    pub fn dns_timeout(&self) -> Duration {
        // dns/client.go: timeout 0/unset becomes DNSTimeout
        // (10s, constant/timeout.go); a negative timeout stays
        // negative, so context.WithTimeout expires at once —
        // represented here as ZERO (distinct from the 0->10s
        // default above).
        match self
            .options
            .dns
            .timeout
            .as_deref()
            .and_then(parse_signed_timeout)
        {
            Some((true, _)) => Duration::ZERO,
            Some((false, magnitude)) if !magnitude.is_zero() => magnitude,
            _ => Duration::from_secs(10),
        }
    }

    /// Remaining budget of an exchange: the shared deadline
    /// when set, else the action/dns timeout.
    fn ctx_remaining(&self, ctx: &QueryCtx<'_>) -> Duration {
        match ctx.deadline {
            Some(deadline) => deadline.saturating_duration_since(tokio::time::Instant::now()),
            None => ctx.timeout.unwrap_or_else(|| self.dns_timeout()),
        }
    }

    /// dns/router.go optimistic timeout: 0/unset becomes 3
    /// days; negative disables the stale window (client.go
    /// only serves stale while the timeout is > 0). None when
    /// optimistic is off entirely.
    fn optimistic_window(&self) -> Option<Duration> {
        if !self.options.dns.optimistic {
            return None;
        }
        Some(
            match self
                .options
                .dns
                .optimistic_timeout
                .as_deref()
                .and_then(parse_signed_timeout)
            {
                Some((true, _)) => Duration::ZERO,
                Some((false, magnitude)) if !magnitude.is_zero() => magnitude,
                _ => Duration::from_secs(3 * 24 * 3600),
            },
        )
    }

    /// Effective client subnet for the cache key
    /// (dns/client.go newCacheKey): remove_client_subnet
    /// clears it, the action subnet wins over the global one,
    /// and the ECS already on the query is the fallback.
    fn effective_client_subnet(&self, query: &Message, ctx: &QueryCtx<'_>) -> Option<String> {
        if ctx.remove_client_subnet {
            return None;
        }
        match ctx
            .client_subnet
            .as_deref()
            .or(self.options.dns.client_subnet.as_deref())
        {
            Some(subnet) => normalize_client_subnet(subnet),
            None => client_subnet_from_message(query),
        }
    }

    /// route/network_environment.go NetworkEnvironment:
    /// FNV-1a over "gateway ...", "ssid ..." and
    /// "gateway_mac ..." option strings (SSID from the host
    /// environment, gateways/MACs from /proc on Linux).
    /// Cached for a second like the official debounce.
    fn network_environment(&self) -> u64 {
        {
            let cache = self.dns_state.network_env.lock().unwrap();
            if let Some((at, value)) = *cache {
                if at.elapsed() < Duration::from_secs(1) {
                    return value;
                }
            }
        }
        let gateways = system_gateways();
        let (ssid, bssid) = {
            let env = self.host_environment.lock().unwrap();
            (env.wifi_ssid.clone(), env.wifi_bssid.clone())
        };
        let mut options: Vec<String> = Vec::new();
        if !gateways.is_empty() {
            options.push(format!(
                "gateway {}",
                gateways
                    .iter()
                    .map(|gateway| gateway.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        if let Some(ssid) = ssid.filter(|ssid| !ssid.is_empty()) {
            options.push(format!("ssid {ssid}"));
        } else if let Some(bssid) = bssid.filter(|bssid| !bssid.is_empty()) {
            options.push(format!("gateway_mac {bssid}"));
        } else {
            let macs = gateway_macs(&gateways);
            if !macs.is_empty() {
                options.push(format!("gateway_mac {}", macs.join(",")));
            }
        }
        let value = if options.is_empty() {
            0
        } else {
            environment_hash(&options, 0)
        };
        *self.dns_state.network_env.lock().unwrap() = Some((Instant::now(), value));
        value
    }

    /// resolv.conf signature entries (systemconfig
    /// Configuration.Signature): servers, search domains and
    /// the rotate/tcp options that change answers.
    fn resolv_signature(&self) -> Vec<String> {
        let (config, _) = self.dns_state.resolv_config();
        let mut entries: Vec<String> = config
            .servers
            .iter()
            .map(|server| server.to_string())
            .collect();
        entries.extend(config.search.iter().cloned());
        if config.rotate {
            entries.push("rotate".into());
        }
        if config.use_tcp {
            entries.push("use-vc".into());
        }
        entries
    }

    /// Transport environment for the cache key
    /// (adapter.DNSTransportWithEnvironment: local, dhcp,
    /// mdns and resolved report one; other transports have
    /// no environment and hash to 0). The network
    /// environment term mixes into every reported one
    /// (dns/client.go environmentHash).
    fn transport_environment(&self, kind: &DnsServerKind) -> u64 {
        let entries: Vec<String> = match kind {
            // local.go Environment: resolv.conf signature on
            // Linux (system-resolver interface form is Darwin).
            DnsServerKind::Local { .. } => self.resolv_signature(),
            DnsServerKind::Dhcp { interface, .. } => {
                let key = interface.as_deref().unwrap_or_default();
                match self.dns_state.dhcp.lock().unwrap().get(key) {
                    Some(state) if state.error.is_none() => state
                        .servers
                        .iter()
                        .map(|server| server.to_string())
                        .chain(state.search.iter().cloned())
                        .collect(),
                    _ => Vec::new(),
                }
            }
            // mdns.go Environment: resolv.conf signature.
            DnsServerKind::Mdns { .. } => self.resolv_signature(),
            DnsServerKind::Resolved { .. } => self.resolved_environment(),
            _ => return 0,
        };
        environment_hash(&entries, self.network_environment())
    }

    /// resolved transport Environment (service/resolved/
    /// transport.go): per-link entries sorted by ifindex.
    fn resolved_environment(&self) -> Vec<String> {
        let links = self.resolved_links.links.lock().unwrap();
        let mut indexes: Vec<i32> = links.keys().copied().collect();
        indexes.sort_unstable();
        let mut entries = Vec::new();
        for index in indexes {
            let link = &links[&index];
            let mut entry = format!("link:{index}");
            if link.dns_over_tls {
                entry.push_str(":tls");
            }
            entries.push(entry);
            for (_, address) in &link.dns {
                if let Ok(ip) = <[u8; 16]>::try_from(address.as_slice())
                    .map(Ipv6Addr::from)
                    .map(IpAddr::V6)
                    .or_else(|_| {
                        <[u8; 4]>::try_from(address.as_slice())
                            .map(Ipv4Addr::from)
                            .map(IpAddr::V4)
                    })
                {
                    entries.push(ip.to_string());
                }
            }
            for (_, address, port, name) in &link.dns_ex {
                entries.push(format!("{address:?}:{port}:{name}"));
            }
            for (domain, routing_only) in &link.domains {
                entries.push(if *routing_only {
                    format!("~{domain}")
                } else {
                    domain.clone()
                });
            }
        }
        entries
    }

    /// Resolved DNS transport (service/resolved/transport.go
    /// ExchangeAsync): pick the link whose routing/search
    /// domain longest-matches the question ("." routing-only
    /// only with accept_default_resolvers), else the latest
    /// default-route link with servers when
    /// accept_default_resolvers; no link or no servers is
    /// NXDOMAIN. Servers are tried sequentially, two
    /// attempts, 5s each (UDP, or DoT when the link set
    /// DNSOverTLS). Bind-interface dialing per link is not
    /// modeled (stated deviation).
    async fn exchange_resolved(
        self: &Arc<Self>,
        query: &Message,
        service: &str,
        accept_default_resolvers: bool,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        if !self
            .options
            .services
            .iter()
            .any(|s| s.tag == service && s.service_type == "resolved")
        {
            if accept_default_resolvers {
                return self.exchange_local(query, &[], None, false, ctx).await;
            }
            return Err(msg(format!(
                "dns resolved server: service {service} not found"
            )));
        }
        let question = query
            .questions
            .first()
            .map(|q| q.name.trim_end_matches('.').to_ascii_lowercase())
            .unwrap_or_default();
        let selected: Option<ResolvedLinkState> = {
            let links = self.resolved_links.links.lock().unwrap();
            let mut best: Option<(usize, &ResolvedLinkState)> = None;
            for link in links.values() {
                for (domain, routing_only) in &link.domains {
                    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
                    if domain.is_empty() || domain == "." {
                        if *routing_only && !accept_default_resolvers {
                            continue;
                        }
                        if best.is_none() {
                            best = Some((0, link));
                        }
                        continue;
                    }
                    if question == domain
                        || question
                            .strip_suffix(&domain)
                            .is_some_and(|prefix| prefix.ends_with('.'))
                    {
                        let labels = domain.matches('.').count() + 1;
                        if best.is_none_or(|(best_labels, _)| labels > best_labels) {
                            best = Some((labels, link));
                        }
                    }
                }
            }
            match best {
                Some((_, link)) => Some(link.clone()),
                None if accept_default_resolvers => {
                    let sequence = self
                        .resolved_links
                        .default_route_sequence
                        .lock()
                        .unwrap()
                        .clone();
                    sequence.iter().rev().find_map(|index| {
                        links
                            .get(index)
                            .filter(|link| !link.dns.is_empty() || !link.dns_ex.is_empty())
                            .cloned()
                    })
                }
                None => None,
            }
        };
        let Some(link) = selected else {
            return Ok(query.response_to(3));
        };
        // Server list: plain addresses then Ex addresses,
        // (ip, port, tls server name).
        let mut servers: Vec<(IpAddr, u16, String)> = Vec::new();
        let decode_ip = |bytes: &[u8]| -> Option<IpAddr> {
            match bytes.len() {
                4 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?))),
                16 => Some(IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(bytes).ok()?,
                ))),
                _ => None,
            }
        };
        for (_, address) in &link.dns {
            if let Some(ip) = decode_ip(address) {
                servers.push((ip, if link.dns_over_tls { 853 } else { 53 }, ip.to_string()));
            }
        }
        for (_, address, port, name) in &link.dns_ex {
            if let Some(ip) = decode_ip(address) {
                let port = if *port == 0 {
                    if link.dns_over_tls {
                        853
                    } else {
                        53
                    }
                } else {
                    *port
                };
                servers.push((
                    ip,
                    port,
                    if name.is_empty() {
                        ip.to_string()
                    } else {
                        name.clone()
                    },
                ));
            }
        }
        if servers.is_empty() {
            return Ok(query.response_to(3));
        }
        let mut last_error: Option<CoreError> = None;
        for _attempt in 0..2 {
            for (ip, port, server_name) in &servers {
                let timeout = self.ctx_remaining(ctx).min(Duration::from_secs(5));
                if timeout.is_zero() {
                    break;
                }
                let result = if link.dns_over_tls {
                    let remote = option::RemoteDns {
                        server: ip.to_string(),
                        server_port: Some(*port),
                        detour: None,
                        domain_resolver: None,
                        tls_server_name: Some(server_name.clone()),
                        tls_insecure: false,
                        dialer: common::DialerOptions::default(),
                    };
                    match self.dial_remote(&remote, 853, ctx).await {
                        Ok(stream) => {
                            match tokio::time::timeout(
                                timeout.saturating_sub(Duration::from_millis(50)),
                                tls_connect(stream, &remote, &[]),
                            )
                            .await
                            {
                                Ok(Ok(mut tls)) => tcp_exchange(&mut tls, query, timeout).await,
                                Ok(Err(e)) => Err(e),
                                Err(_) => Err(msg("dns: tls handshake timeout")),
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    common::with_dialer_options(
                        common::DialerOptions::default(),
                        udp_exchange(SocketAddr::new(*ip, *port), query, timeout),
                    )
                    .await
                };
                match result {
                    Ok(response) => return Ok(response),
                    Err(e) => last_error = Some(e),
                }
            }
        }
        Err(last_error.unwrap_or_else(|| msg("dns resolved: no servers")))
    }

    fn cache_key(
        &self,
        tag: &str,
        kind: &DnsServerKind,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> CacheKey {
        let question = &query.questions[0];
        CacheKey {
            transport: tag.to_string(),
            name: question.name.to_ascii_lowercase(),
            qtype: question.qtype,
            qclass: question.qclass,
            client_subnet: self.effective_client_subnet(query, ctx),
            environment: self.transport_environment(kind),
        }
    }

    /// dns/router.go recordReverseMapping: successful
    /// responses only, never from the fakeip transport (and
    /// never a fake-range address, which a group wrapping a
    /// fakeip member would otherwise leak in), A/AAAA plus
    /// HTTPS ipv4/ipv6 hints, lifetime = max(record TTL, 1).
    /// Called for every exchange_via result, cache hits
    /// included, mirroring the router-level recording.
    fn record_reverse_mapping(
        &self,
        query: &Message,
        response: &Message,
        transport_is_fakeip: bool,
    ) {
        if !self.options.dns.reverse_mapping
            || transport_is_fakeip
            || response.rcode() != 0
            || query.questions.is_empty()
        {
            return;
        }
        let question = &query.questions[0];
        let mut domain = question.name.trim_end_matches('.').to_string();
        if question.qtype == TYPE_HTTPS {
            // _443._https.example.com records as example.com.
            let lower = domain.to_ascii_lowercase();
            if let Some(at) = lower.find("._https.") {
                if domain[..at].starts_with('_') {
                    domain = domain[at + "._https.".len()..].to_string();
                }
            }
        }
        let now = Instant::now();
        for record in &response.answers {
            let lifetime = Duration::from_secs(u64::from(record.ttl.max(1)));
            for ip in record_addresses(record) {
                if self.is_fakeip_ip(ip) {
                    continue;
                }
                self.dns_state.record_reverse_at(ip, &domain, lifetime, now);
            }
        }
    }

    /// dns/client.go backgroundRefreshDNS: deduped by cache
    /// key, exchanges directly with the transport (no cache
    /// lookup, no singleflight) and writes the fresh response
    /// back through the normal store path, so the stale entry
    /// actually refreshes. Runs on its own thread with its
    /// own runtime: the exchange future is not Send (h3
    /// client), so it cannot tokio::spawn. The inbound tag is
    /// owned by the thread — no leaked strings.
    fn spawn_optimistic_refresh(
        self: &Arc<Self>,
        key: CacheKey,
        tag: String,
        query: Message,
        ctx: &QueryCtx<'_>,
    ) {
        {
            let mut refreshing = self.dns_state.refreshing.lock().unwrap();
            if !refreshing.insert(key.clone()) {
                return;
            }
        }
        let engine = self.clone();
        let inbound = ctx.inbound.to_string();
        let client_subnet = ctx.client_subnet.clone();
        let remove_client_subnet = ctx.remove_client_subnet;
        let rewrite_ttl = ctx.rewrite_ttl;
        let timeout = ctx.timeout.unwrap_or_else(|| self.dns_timeout());
        let refresh_key = key.clone();
        let spawned = std::thread::Builder::new()
            .name("dns-optimistic-refresh".into())
            .spawn(move || {
                let _guard = RefreshGuard {
                    engine: engine.clone(),
                    key: refresh_key.clone(),
                };
                let Some(server) = engine
                    .options
                    .dns
                    .servers
                    .iter()
                    .find(|server| server.tag == tag)
                else {
                    return;
                };
                let refresh_ctx = QueryCtx {
                    inbound: &inbound,
                    server: None,
                    disable_cache: false,
                    rewrite_ttl,
                    skip_fakeip: false,
                    client_subnet,
                    remove_client_subnet,
                    disable_optimistic_cache: false,
                    timeout: Some(timeout),
                    deadline: None,
                    used_server: None,
                    lookup: false,
                    used_strategy: None,
                };
                let deadline = tokio::time::Instant::now() + timeout;
                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    let result = runtime.block_on(engine.exchange_via_upstream(
                        &query,
                        &tag,
                        server,
                        &refresh_ctx,
                        &refresh_key,
                        true,
                        deadline,
                    ));
                    if let Err(error) = result {
                        engine.log_tagged(
                            common::LogLevel::Debug,
                            "dns",
                            format!(
                                "optimistic refresh failed for {}: {error}",
                                refresh_key.name
                            ),
                        );
                    }
                }
            });
        if spawned.is_err() {
            self.dns_state.refreshing.lock().unwrap().remove(&key);
        }
    }

    /// Worst-case bound for one hijacked exchange: the largest
    /// configured per-exchange timeout (dns timeout or any rule
    /// action timeout) times the pipeline stages that can each
    /// spend it (evaluate actions + the terminal exchange),
    /// plus slack. The tun outer timeout uses this so it never
    /// cuts an exchange the DNS layer is still entitled to run.
    pub fn dns_hijack_timeout(&self) -> Duration {
        fn scan(rule: &DnsRule, base: &mut Duration, evaluates: &mut u32) {
            match rule {
                DnsRule::Default { action, .. } => scan_action(action, base, evaluates),
                DnsRule::Logical { rules, action, .. } => {
                    for rule in rules {
                        scan(rule, base, evaluates);
                    }
                    scan_action(action, base, evaluates);
                }
            }
        }
        fn scan_action(action: &DnsAction, base: &mut Duration, evaluates: &mut u32) {
            let options = match action {
                DnsAction::Route { options, .. } => Some(options),
                DnsAction::Evaluate { options, .. } => {
                    *evaluates += 1;
                    Some(options)
                }
                DnsAction::RouteOptions { options } => Some(options),
                _ => None,
            };
            if let Some((false, timeout)) = options
                .and_then(|o| o.timeout.as_deref())
                .and_then(parse_signed_timeout)
            {
                *base = (*base).max(timeout);
            }
        }
        let mut base = self.dns_timeout();
        let mut evaluates = 0;
        for rule in &self.options.dns.rules {
            scan(rule, &mut base, &mut evaluates);
        }
        base * (evaluates + 1) + Duration::from_secs(2)
    }

    /// Exchange a raw DNS message through the rule pipeline
    /// (`dns/router.go` Exchange).
    pub async fn dns_exchange(
        self: &Arc<Self>,
        query: &Message,
        inbound: &str,
    ) -> Result<Message, CoreError> {
        self.dns_exchange_ctx(query, &QueryCtx::basic(inbound))
            .await
    }

    pub async fn dns_exchange_ctx(
        self: &Arc<Self>,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        Box::pin(self.dns_exchange_ctx_inner(query, ctx, Vec::new(), None)).await
    }

    async fn dns_exchange_ctx_inner(
        self: &Arc<Self>,
        query: &Message,
        ctx: &QueryCtx<'_>,
        alias_chain: Vec<String>,
        // Lookup strategy (domain_resolver / resolve action):
        // wins over the global dns.strategy for the raw
        // exchange, below any rule-action strategy.
        strategy_override: Option<String>,
    ) -> Result<Message, CoreError> {
        let question = query
            .questions
            .first()
            .ok_or_else(|| msg("dns: no question"))?;
        // SBR dns/router.go: resolver discovery (_dns. SVCB)
        // rejected with empty success unless allowed.
        if !self.options.dns.allow_resolver_discovery
            && question.qtype == 64
            && question.name.len() > 5
            && question.name[..5].eq_ignore_ascii_case("_dns.")
        {
            return Ok(query.response_to(0));
        }
        if let Some(tag) = ctx.server {
            // Forced transport (domain_resolver / route
            // resolve): the global strategy still applies to
            // the raw exchange (finalizeExchangeOptions).
            let mut owned = OwnedQueryCtx::from_ctx(ctx);
            owned.strategy = strategy_override;
            return self
                .launch_exchange(query, Some(tag.to_string()), owned)
                .await;
        }
        // dns/router.go walkDNSRules: evaluate launches
        // concurrently and scanning continues; rules binding
        // an evaluated response (match_response) wait for it,
        // race rules arm and commit as soon as their bound
        // response arrives and matches, a matched terminal
        // rule drains pending race rules first (speculative
        // route/evaluate launches ahead of that drain), and
        // route-options accumulates query options.
        let mut state = DnsWalkState::default();
        let mut pending = OwnedQueryCtx::from_ctx(ctx);
        pending.strategy = strategy_override;
        let rules = &self.options.dns.rules;
        let mut idx = 0;
        loop {
            if idx >= rules.len() {
                if !state.armed.is_empty() {
                    if let Some(result) = self.drain_armed(query, &mut state, &alias_chain).await {
                        return result;
                    }
                    continue;
                }
                let tag = self.default_dns_server(ctx.skip_fakeip);
                return self.launch_exchange(query, tag, pending).await;
            }
            if self.dns_rule_disabled(idx) {
                idx += 1;
                continue;
            }
            let rule = &rules[idx];
            if rule.has_response_bindings() {
                poll_exchanges_once(state.entries.iter_mut().map(|entry| &mut entry.exchange))
                    .await;
                if rule.race() {
                    let binding_ids = state.binding_ids(rule);
                    let all_ready = binding_ids
                        .iter()
                        .all(|id| state.entries[*id].exchange.is_ready());
                    state.armed.push(ArmedDnsRule {
                        index: idx,
                        options: pending.clone(),
                        anon_id: state.anon_id,
                        binding_ids,
                    });
                    idx += 1;
                    if all_ready {
                        if let Some(result) =
                            self.sweep_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                    }
                    continue;
                }
                let binding_ids = state.binding_ids(rule);
                if let Some(result) = self
                    .await_bindings_or_race(query, &mut state, &binding_ids, &alias_chain)
                    .await
                {
                    return result;
                }
            } else if rule_needs_anonymous_wait(rule) {
                // respond without a tag binding, and legacy
                // address-filter rules (ip_cidr / ip_is_private
                // / rule_set without match_response), read the
                // anonymous evaluated response.
                if let Some(anon_id) = state.anon_id {
                    if let Some(result) = self
                        .await_bindings_or_race(query, &mut state, &[anon_id], &alias_chain)
                        .await
                    {
                        return result;
                    }
                }
            }
            if !self.dns_rule_matches(rule, question, ctx.inbound, &state, None) {
                idx += 1;
                continue;
            }
            match rule.action() {
                DnsAction::RouteOptions { options } => {
                    pending = pending.with_options(options);
                    idx += 1;
                }
                DnsAction::Evaluate {
                    server,
                    tag,
                    speculative,
                    options,
                } => {
                    if !state.armed.is_empty() && !speculative {
                        if let Some(result) =
                            self.drain_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                        continue;
                    }
                    let sub = pending.with_options(options);
                    let server_tag = server
                        .clone()
                        .or_else(|| self.default_dns_server(ctx.skip_fakeip));
                    let exchange = match &server_tag {
                        Some(tag) if self.is_fakeip_server(tag) => {
                            PendingExchange::failed(format!(
                                "dns rule[{idx}]: evaluate action cannot use fakeip server: {tag}"
                            ))
                        }
                        _ => {
                            PendingExchange::launched(self.launch_exchange(query, server_tag, sub))
                        }
                    };
                    let id = state.entries.len();
                    state.entries.push(EvalEntry {
                        tag: tag.clone(),
                        exchange,
                        error_logged: false,
                    });
                    match tag {
                        Some(tag) => {
                            state.named_ids.insert(tag.clone(), id);
                        }
                        None => state.anon_id = Some(id),
                    }
                    // Settle synchronous completions (cache
                    // hits) before scanning the next rule, and
                    // let earlier evaluates progress.
                    poll_exchanges_once(state.entries.iter_mut().map(|entry| &mut entry.exchange))
                        .await;
                    idx += 1;
                }
                DnsAction::Respond => {
                    if !state.armed.is_empty() {
                        if let Some(result) =
                            self.drain_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                        continue;
                    }
                    return respond_response(&state, rule, None);
                }
                DnsAction::Route {
                    server,
                    speculative,
                    options,
                } => {
                    if let Some(tag) = server {
                        if !self.dns_server_exists(tag) {
                            self.log_tagged(
                                common::LogLevel::Error,
                                "dns",
                                format!("transport not found: {tag}"),
                            );
                            idx += 1;
                            continue;
                        }
                        if ctx.skip_fakeip && self.is_fakeip_server(tag) {
                            // Lookup/follow path: fakeip routes
                            // are skipped, scanning continues
                            // (resolveDNSRoute dnsRouteStatusSkipped).
                            idx += 1;
                            continue;
                        }
                    }
                    if !state.armed.is_empty() {
                        if *speculative && state.terminal.is_none() {
                            let sub = pending.with_options(options);
                            let server_tag = server
                                .clone()
                                .or_else(|| self.default_dns_server(ctx.skip_fakeip));
                            let id = state.entries.len();
                            state.entries.push(EvalEntry {
                                tag: None,
                                exchange: PendingExchange::launched(
                                    self.launch_exchange(query, server_tag, sub),
                                ),
                                error_logged: false,
                            });
                            state.terminal = Some((idx, id));
                            poll_exchanges_once(
                                state.entries.iter_mut().map(|entry| &mut entry.exchange),
                            )
                            .await;
                        }
                        if let Some(result) =
                            self.drain_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                        continue;
                    }
                    if let Some((terminal_idx, entry_id)) = state.terminal {
                        if terminal_idx == idx {
                            return await_entry(&mut state, entry_id).await;
                        }
                    }
                    let sub = pending.with_options(options);
                    let server_tag = server
                        .clone()
                        .or_else(|| self.default_dns_server(ctx.skip_fakeip));
                    return self.launch_exchange(query, server_tag, sub).await;
                }
                DnsAction::Reject {
                    method,
                    no_drop,
                    rcode,
                } => {
                    if !state.armed.is_empty() {
                        if let Some(result) =
                            self.drain_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                        continue;
                    }
                    return self.reject_response(query, idx, *method, *no_drop, *rcode);
                }
                DnsAction::Predefined {
                    rcode,
                    answer,
                    ns,
                    extra,
                } => {
                    if !state.armed.is_empty() {
                        if let Some(result) =
                            self.drain_armed(query, &mut state, &alias_chain).await
                        {
                            return result;
                        }
                        continue;
                    }
                    return self
                        .predefined_response(
                            query,
                            *rcode,
                            answer,
                            ns,
                            extra,
                            &pending,
                            &alias_chain,
                        )
                        .await;
                }
            }
        }
    }

    /// Launch one exchange as an owned future, applying the
    /// effective strategy (rule action, else global
    /// `dns.strategy`) to the raw query/response
    /// (dns/client.go beginExchange + applyResponseOptions).
    /// A `None` server is the no-servers local fallback.
    fn launch_exchange(
        self: &Arc<Self>,
        query: &Message,
        server: Option<String>,
        owned: OwnedQueryCtx,
    ) -> ExchangeFuture {
        let engine = self.clone();
        let query = query.clone();
        let strategy = owned
            .strategy
            .clone()
            .or_else(|| self.options.dns.strategy.clone());
        if let Some(slot) = &owned.used_strategy {
            *slot.lock().unwrap() = strategy.clone();
        }
        Box::pin(async move {
            let qtype = query.questions.first().map_or(0, |question| question.qtype);
            if strategy_rejects(strategy.as_deref(), qtype) {
                return Ok(query.response_to(0));
            }
            let ctx = owned.query_ctx();
            let mut response = match &server {
                Some(tag) => engine.exchange_via(&query, tag, &ctx).await?,
                None => {
                    engine
                        .exchange_local(&query, &[], None, false, &ctx)
                        .await?
                }
            };
            if qtype == TYPE_HTTPS {
                strip_https_hints(&mut response, strategy.as_deref());
            }
            Ok(response)
        })
    }

    /// Group member exchange without strategy re-application
    /// (the group-level exchange already applied it). A
    /// separate fn boundary also breaks the recursive
    /// future Send inference through transport_exchange.
    fn launch_member_exchange(
        self: &Arc<Self>,
        query: &Message,
        tag: String,
        owned: OwnedQueryCtx,
    ) -> ExchangeFuture {
        let engine = self.clone();
        let query = query.clone();
        Box::pin(async move {
            let ctx = owned.query_ctx();
            engine.exchange_via(&query, &tag, &ctx).await
        })
    }

    fn dns_server_exists(&self, tag: &str) -> bool {
        self.options
            .dns
            .servers
            .iter()
            .any(|server| server.tag == tag)
    }

    fn is_fakeip_server(&self, tag: &str) -> bool {
        self.options
            .dns
            .servers
            .iter()
            .any(|server| server.tag == tag && matches!(server.kind, DnsServerKind::FakeIp { .. }))
    }

    /// Sweep armed race rules whose bound responses all
    /// arrived, in arming order; a ready rule that matches
    /// commits immediately even if an earlier armed rule is
    /// still pending (dns/router.go sweepArmedDNSRules).
    /// Returns the committed result, if any.
    async fn sweep_armed(
        self: &Arc<Self>,
        query: &Message,
        state: &mut DnsWalkState,
        alias_chain: &[String],
    ) -> Option<Result<Message, CoreError>> {
        let question = &query.questions[0];
        let mut index = 0;
        while index < state.armed.len() {
            let armed = &state.armed[index];
            if !armed
                .binding_ids
                .iter()
                .all(|id| state.entries[*id].exchange.is_ready())
            {
                index += 1;
                continue;
            }
            let armed = state.armed.remove(index);
            let rule = &self.options.dns.rules[armed.index];
            if !self.dns_rule_matches(
                rule,
                question,
                &armed.options.inbound,
                state,
                Some(armed.anon_id),
            ) {
                continue;
            }
            match rule.action() {
                DnsAction::Respond => {
                    return Some(respond_response(state, rule, Some(armed.anon_id)));
                }
                DnsAction::Route {
                    server, options, ..
                } => {
                    if let Some(tag) = server {
                        if !self.dns_server_exists(tag) {
                            self.log_tagged(
                                common::LogLevel::Error,
                                "dns",
                                format!("transport not found: {tag}"),
                            );
                            continue;
                        }
                        if armed.options.skip_fakeip && self.is_fakeip_server(tag) {
                            continue;
                        }
                    }
                    let sub = armed.options.with_options(options);
                    let server_tag = server
                        .clone()
                        .or_else(|| self.default_dns_server(armed.options.skip_fakeip));
                    return Some(self.launch_exchange(query, server_tag, sub).await);
                }
                DnsAction::Reject {
                    method,
                    no_drop,
                    rcode,
                } => {
                    return Some(self.reject_response(
                        query,
                        armed.index,
                        *method,
                        *no_drop,
                        *rcode,
                    ));
                }
                DnsAction::Predefined {
                    rcode,
                    answer,
                    ns,
                    extra,
                } => {
                    return Some(
                        self.predefined_response(
                            query,
                            *rcode,
                            answer,
                            ns,
                            extra,
                            &armed.options,
                            alias_chain,
                        )
                        .await,
                    );
                }
                // Race requires a final action (validated);
                // anything else disarms without committing.
                _ => continue,
            }
        }
        None
    }

    /// dns/router.go settleDNSFutures: a failed evaluate is
    /// logged, not propagated; bound rules simply do not
    /// match its (missing) response.
    fn log_failed_entries(&self, query: &Message, state: &mut DnsWalkState) {
        for entry in &mut state.entries {
            if entry.error_logged {
                continue;
            }
            if let Some(Err(error)) = &entry.exchange.result {
                entry.error_logged = true;
                self.log_tagged(
                    common::LogLevel::Error,
                    "dns",
                    format!("exchange failed for {}: {error}", query.questions[0].name),
                );
            }
        }
    }

    /// Wait for armed race rules to resolve: sweep as bound
    /// responses arrive, return a committed result, or
    /// `None` once every armed rule missed.
    async fn drain_armed(
        self: &Arc<Self>,
        query: &Message,
        state: &mut DnsWalkState,
        alias_chain: &[String],
    ) -> Option<Result<Message, CoreError>> {
        loop {
            poll_exchanges_once(state.entries.iter_mut().map(|entry| &mut entry.exchange)).await;
            self.log_failed_entries(query, state);
            if let Some(result) = self.sweep_armed(query, state, alias_chain).await {
                return Some(result);
            }
            if state.armed.is_empty() {
                return None;
            }
            if state.entries.iter().all(|entry| entry.exchange.is_ready()) {
                // Armed rules bound to missing evaluates sweep
                // as ready above; never spin if state is
                // inconsistent.
                state.armed.clear();
                return None;
            }
            wait_any_exchange(state.entries.iter_mut().map(|entry| &mut entry.exchange)).await;
        }
    }

    /// Wait for the given bound entries, letting an armed
    /// race rule commit in the meantime. `Some` is that
    /// committed result; `None` means the bindings settled.
    async fn await_bindings_or_race(
        self: &Arc<Self>,
        query: &Message,
        state: &mut DnsWalkState,
        binding_ids: &[usize],
        alias_chain: &[String],
    ) -> Option<Result<Message, CoreError>> {
        loop {
            poll_exchanges_once(state.entries.iter_mut().map(|entry| &mut entry.exchange)).await;
            self.log_failed_entries(query, state);
            if !state.armed.is_empty() {
                if let Some(result) = self.sweep_armed(query, state, alias_chain).await {
                    return Some(result);
                }
            }
            if binding_ids
                .iter()
                .all(|id| state.entries[*id].exchange.is_ready())
            {
                return None;
            }
            wait_any_exchange(state.entries.iter_mut().map(|entry| &mut entry.exchange)).await;
        }
    }

    fn reject_response(
        &self,
        query: &Message,
        rule_index: usize,
        method: option::RejectMethod,
        no_drop: bool,
        rcode: Option<u16>,
    ) -> Result<Message, CoreError> {
        let method = self.reject_effective_method("dns", rule_index, method, no_drop);
        if method == option::RejectMethod::Drop {
            return Err(msg("dns: query dropped by reject rule"));
        }
        // dns/router.go dnsRejectResponse: default reject
        // replies REFUSED (or the configured rcode); without
        // EDNS in the query an extended rcode (> 0xF)
        // downgrades to REFUSED, with EDNS it rides the OPT
        // extended-rcode byte (response_to).
        let mut rcode = rcode.or(self.options.dns.default_reject_rcode).unwrap_or(5);
        if query.edns.is_none() && rcode > 0x0f {
            rcode = 5;
        }
        Ok(query.response_to(rcode))
    }

    /// Predefined action response, following a trailing
    /// CNAME through the rule pipeline for A/AAAA queries
    /// (dns/router.go followPredefinedCNAME, with the alias
    /// chain as loop protection).
    #[allow(clippy::too_many_arguments)]
    async fn predefined_response(
        self: &Arc<Self>,
        query: &Message,
        rcode: Option<u16>,
        answer: &[String],
        ns: &[String],
        extra: &[String],
        pending: &OwnedQueryCtx,
        alias_chain: &[String],
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        let mut resp = query.response_to(rcode.unwrap_or(0));
        for line in answer {
            resp.answers.push(parse_record_line(line, &question.name)?);
        }
        for line in ns {
            resp.authority
                .push(parse_record_line(line, &question.name)?);
        }
        for line in extra {
            resp.additional
                .push(parse_record_line(line, &question.name)?);
        }
        // dns/router.go Exchange records reverse mappings for
        // predefined responses too (transport is nil there,
        // not fakeip); Lookup does not record.
        if !pending.lookup {
            self.record_reverse_mapping(query, &resp, false);
        }
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return Ok(resp);
        }
        let Some(target) = find_last_cname_target(&question.name, &resp.answers, question.qtype)
        else {
            return Ok(resp);
        };
        let source = question.name.trim_end_matches('.').to_ascii_lowercase();
        if alias_chain.contains(&target) || target == source {
            self.log_tagged(
                common::LogLevel::Warn,
                "dns",
                format!("predefined CNAME alias loop detected: {source} -> {target}"),
            );
            return Ok(resp);
        }
        let follow_query = Message::query(rand_id(), &target, question.qtype);
        let mut follow_owned = pending.clone();
        follow_owned.disable_optimistic_cache = true;
        // followPredefinedCNAME exchanges with allowFakeIP
        // false.
        follow_owned.skip_fakeip = true;
        let follow_ctx = follow_owned.query_ctx();
        let mut chain = alias_chain.to_vec();
        chain.push(source);
        chain.push(target.clone());
        let follow = Box::pin(self.dns_exchange_ctx_inner(
            &follow_query,
            &follow_ctx,
            chain,
            pending.strategy.clone(),
        ))
        .await;
        let Ok(follow) = follow else {
            return Ok(resp);
        };
        if follow.rcode() != 0 || follow.answers.is_empty() {
            return Ok(resp);
        }
        for record in follow.answers {
            if record.rtype == question.qtype || record.rtype == TYPE_CNAME {
                resp.answers.push(record);
            }
        }
        Ok(resp)
    }

    fn default_dns_server(&self, skip_fakeip: bool) -> Option<String> {
        let is_fake = |tag: &str| {
            matches!(
                self.options
                    .dns
                    .servers
                    .iter()
                    .find(|s| s.tag == tag)
                    .map(|s| &s.kind),
                Some(DnsServerKind::FakeIp { .. })
            )
        };
        if let Some(final_tag) = &self.options.dns.final_server {
            if !(skip_fakeip && is_fake(final_tag)) {
                return Some(final_tag.clone());
            }
        }
        self.options
            .dns
            .servers
            .iter()
            .find(|s| !(skip_fakeip && matches!(s.kind, DnsServerKind::FakeIp { .. })))
            .map(|s| s.tag.clone())
    }

    async fn exchange_via(
        self: &Arc<Self>,
        query: &Message,
        tag: &str,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let result = crate::with_exchange_dial_guard(
            &format!("dns exchange via {tag}"),
            Box::pin(self.exchange_via_inner(query, tag, ctx)),
        )
        .await?;
        if let Ok(response) = &result {
            if ctx.lookup {
                return result;
            }
            let transport_is_fakeip = self
                .options
                .dns
                .servers
                .iter()
                .find(|server| server.tag == tag)
                .is_some_and(|server| matches!(server.kind, DnsServerKind::FakeIp { .. }));
            self.record_reverse_mapping(query, response, transport_is_fakeip);
        }
        result
    }

    async fn exchange_via_inner(
        self: &Arc<Self>,
        query: &Message,
        tag: &str,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let server = self
            .options
            .dns
            .servers
            .iter()
            .find(|s| s.tag == tag)
            .ok_or_else(|| msg(format!("unknown dns server: {tag}")))?;
        if ctx.skip_fakeip && matches!(server.kind, DnsServerKind::FakeIp { .. }) {
            return match self.default_dns_server(true) {
                Some(other) if other != tag => {
                    Box::pin(self.exchange_via(query, &other, ctx)).await
                }
                _ => Err(msg("dns: only fakeip server available for real resolution")),
            };
        }
        if let Some(slot) = &ctx.used_server {
            *slot.lock().unwrap() = Some(tag.to_string());
        }
        // One total deadline for the whole exchange (resolve +
        // dial + TLS + read; group members share it), instead of
        // a fresh timeout per stage stacking past any outer
        // bound. Nested exchanges inherit the caller's deadline.
        let deadline = ctx.deadline.unwrap_or_else(|| {
            tokio::time::Instant::now() + ctx.timeout.unwrap_or_else(|| self.dns_timeout())
        });
        // FakeIP answers must never enter the DNS cache: the
        // fakeip transport keeps its own mapping table, and a
        // cached fake address served to real resolution
        // (skip_fakeip: direct dial, route resolve,
        // domain_resolver) would be dialed literally and time
        // out. The key always carries the transport tag
        // (independent_cache is a deprecated no-op upstream),
        // so other servers' answers cannot leak across either.
        let cacheable = !self.options.dns.disable_cache
            && !ctx.disable_cache
            && is_simple_request(query)
            && !matches!(server.kind, DnsServerKind::FakeIp { .. });
        let key = self.cache_key(tag, &server.kind, query, ctx);
        if cacheable {
            // A cached fake address (group wrapping a fakeip
            // member, or a store_dns entry restored from an
            // older cache file) must not satisfy real
            // resolution.
            let fake_cached = ctx.skip_fakeip
                && self
                    .dns_state
                    .cache_answers_any(&key, |ip| self.is_fakeip_ip(ip));
            if !fake_cached {
                if let Some((mut resp, stale)) = self.dns_state.cache_load(
                    &key,
                    Instant::now(),
                    self.options.dns.disable_expire,
                    self.optimistic_window(),
                    !ctx.disable_optimistic_cache,
                    self.options.dns.round_robin_cache,
                ) {
                    resp.id = query.id;
                    if stale {
                        self.spawn_optimistic_refresh(
                            key.clone(),
                            tag.to_string(),
                            query.clone(),
                            ctx,
                        );
                    }
                    return Ok(resp);
                }
            }
        }
        // Singleflight for remote servers only (official
        // dns/client.go cacheLock dedup; local/fakeip/hosts/
        // group servers are excluded here — group members are
        // themselves singleflighted). Failures are not cached:
        // the next query exchanges upstream again.
        let remote = matches!(
            server.kind,
            DnsServerKind::Udp(_)
                | DnsServerKind::Tcp(_)
                | DnsServerKind::Tls(_)
                | DnsServerKind::Https { .. }
                | DnsServerKind::Quic(_)
                | DnsServerKind::H3 { .. }
        );
        // The flight key is the cache key, so ECS/qclass/
        // environment split concurrent exchanges exactly like
        // they split cache entries.
        let flight_key: FlightKey = key.clone();
        enum Flight {
            Leader(tokio::sync::broadcast::Sender<FlightResult>),
            Follower(tokio::sync::broadcast::Receiver<FlightResult>),
            Solo,
        }
        // Follower retry, mirroring the official cacheLock
        // loop (dns/client.go beginExchange): waiters wake,
        // re-check the cache, and on a miss become the next
        // leader themselves. So a leader failure, a
        // non-cacheable rcode (SERVFAIL etc. — finishExchange
        // stores only NOERROR/NXDOMAIN), or a cancelled leader
        // (broadcast closed without a result) makes the
        // follower retry upstream instead of inheriting the
        // failure, bounded by its own deadline. A cacheable
        // success is shared directly.
        loop {
            let flight = if remote {
                let mut inflight = self.dns_state.inflight.lock().unwrap();
                match inflight.get(&flight_key) {
                    Some(sender) => Flight::Follower(sender.subscribe()),
                    None => {
                        let (sender, _) = tokio::sync::broadcast::channel(1);
                        inflight.insert(flight_key.clone(), sender.clone());
                        Flight::Leader(sender)
                    }
                }
            } else {
                Flight::Solo
            };
            if let Flight::Follower(mut receiver) = flight {
                // Share the leader's upstream exchange; our own
                // deadline still bounds the wait.
                match tokio::time::timeout_at(deadline, receiver.recv()).await {
                    Ok(Ok(Ok(mut resp))) if matches!(resp.rcode(), 0 | 3) => {
                        resp.id = query.id;
                        return Ok(resp);
                    }
                    // Non-cacheable rcode: retry upstream
                    // ourselves unless our deadline already
                    // passed, in which case surface it as-is.
                    Ok(Ok(Ok(mut resp))) => {
                        if tokio::time::Instant::now() >= deadline {
                            resp.id = query.id;
                            return Ok(resp);
                        }
                        continue;
                    }
                    Ok(Ok(Err(error))) => {
                        if tokio::time::Instant::now() >= deadline {
                            return Err(msg(error));
                        }
                        continue;
                    }
                    // Leader cancelled: loop and retry as / behind
                    // a fresh leader (guard removed its entry).
                    Ok(Err(_)) => continue,
                    Err(_) => return Err(msg(format!("dns: exchange via {tag} timeout"))),
                }
            }
            let _flight_guard = match &flight {
                Flight::Leader(sender) => Some(FlightGuard {
                    engine: self.clone(),
                    key: flight_key.clone(),
                    sender: sender.clone(),
                }),
                _ => None,
            };
            let result = Box::pin(
                self.exchange_via_upstream(query, tag, server, ctx, &key, cacheable, deadline),
            )
            .await;
            if let Flight::Leader(sender) = flight {
                self.dns_state.inflight.lock().unwrap().remove(&flight_key);
                let shared: FlightResult = match &result {
                    Ok(resp) => Ok(resp.clone()),
                    Err(error) => Err(error.to_string()),
                };
                let _ = sender.send(shared);
            }
            return result;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_via_upstream(
        self: &Arc<Self>,
        query: &Message,
        tag: &str,
        server: &option::DnsServer,
        ctx: &QueryCtx<'_>,
        key: &CacheKey,
        cacheable: bool,
        deadline: tokio::time::Instant,
    ) -> Result<Message, CoreError> {
        // client_subnet EDNS ECS injection (option/dns.go
        // DNSClientOptions.client_subnet; action-level wins,
        // remove_client_subnet strips).
        let mut wire_query;
        let query = if ctx.remove_client_subnet {
            wire_query = query.clone();
            if let Some(edns) = &mut wire_query.edns {
                edns.options.retain(|(code, _)| *code != 8);
            }
            &wire_query
        } else if let Some(subnet) =
            ctx.client_subnet
                .as_deref()
                .or(self.options.dns.client_subnet.as_deref())
        {
            wire_query = query.clone();
            let edns = wire_query.edns.get_or_insert_with(|| Edns {
                udp_size: 1232,
                ..Default::default()
            });
            edns.options.retain(|(code, _)| *code != 8);
            // Inject the masked prefix so the wire ECS and
            // the cache-key subnet are the same value.
            let normalized = normalize_client_subnet(subnet);
            if let Some(ecs) = ecs_option(normalized.as_deref().unwrap_or(subnet)) {
                edns.options.push((8, ecs));
            }
            &wire_query
        } else {
            query
        };
        let sub_ctx = ctx.with_deadline(deadline);
        let mut resp = tokio::time::timeout_at(
            deadline,
            self.transport_exchange(query, &server.kind, &sub_ctx),
        )
        .await
        .map_err(|_| msg(format!("dns: exchange via {tag} timeout")))??;
        resp.id = query.id;
        // dns/client.go finishExchange + applyResponseOptions:
        // TTLs are normalized across all sections on every
        // response (rewrite_ttl included), and NOERROR plus
        // NXDOMAIN (SOA negative TTL) are cacheable; other
        // rcodes are not stored. TTL 0 stores nothing.
        let time_to_live = effective_cache_ttl(
            &resp,
            self.options.dns.min_cache_ttl,
            self.options.dns.max_cache_ttl,
            ctx.rewrite_ttl,
        );
        normalize_ttl(&mut resp, time_to_live);
        if cacheable && matches!(resp.rcode(), 0 | 3) && time_to_live > 0 {
            if let Some(store_key) = finish_cache_key(key, self.transport_environment(&server.kind))
            {
                self.dns_state.cache_store(
                    &store_key,
                    resp.clone(),
                    time_to_live,
                    cache_capacity(self.options.dns.cache_capacity),
                    Instant::now(),
                );
                // cache_file store_dns persistence
                // (experimental/cachefile/dns_cache.go).
                if let Some(cache_file) = self.cache_file() {
                    if cache_file.store_dns {
                        cache_file.store_dns_entry(
                            &store_key.persistent_name(),
                            &store_key.persistent_qname(),
                            store_key.qtype,
                            crate::services::unix_now() + u64::from(time_to_live),
                            &resp.encode(),
                        );
                    }
                }
            }
        }
        Ok(resp)
    }
}

impl Engine {
    async fn transport_exchange(
        self: &Arc<Self>,
        query: &Message,
        kind: &DnsServerKind,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = self.ctx_remaining(ctx);
        match kind {
            DnsServerKind::Udp(remote) => {
                let addr = self.remote_addr(remote, 53, ctx).await?;
                // Detour rides the detour outbound's packet
                // connection (previously ignored: the query went
                // direct regardless of the configured detour).
                let resp = match &remote.detour {
                    Some(detour) => self
                        .udp_exchange_detour(detour, addr, query, timeout, ctx.inbound)
                        .await
                        .map_err(|e| {
                            msg(format!(
                                "detour {detour} -> {}:{}: {e}",
                                remote.server,
                                remote.server_port.filter(|port| *port != 0).unwrap_or(53)
                            ))
                        })?,
                    None => {
                        common::with_dialer_options(
                            remote.dialer.clone(),
                            udp_exchange(addr, query, timeout),
                        )
                        .await?
                    }
                };
                if resp.flags & 0x0200 != 0 {
                    // TC bit: retry over TCP (dns/transport/udp.go
                    // truncation handling).
                    let mut stream = self.dial_remote(remote, 53, ctx).await?;
                    return tcp_exchange(&mut stream, query, timeout).await;
                }
                Ok(resp)
            }
            DnsServerKind::Tcp(remote) => {
                let mut stream = self.dial_remote(remote, 53, ctx).await?;
                tcp_exchange(&mut stream, query, timeout).await
            }
            DnsServerKind::Tls(remote) => {
                let stream = self.dial_remote(remote, 853, ctx).await?;
                let mut tls = tokio::time::timeout(
                    self.ctx_remaining(ctx)
                        .saturating_sub(Duration::from_millis(50)),
                    tls_connect(stream, remote, &[]),
                )
                .await
                .map_err(|_| msg("dns: tls handshake timeout"))??;
                tcp_exchange(&mut tls, query, timeout).await
            }
            DnsServerKind::Https {
                remote,
                path,
                method,
                headers,
            } => {
                self.https_exchange(
                    query,
                    remote,
                    path.as_deref(),
                    method.as_deref(),
                    headers,
                    ctx,
                )
                .await
            }
            DnsServerKind::Quic(remote) => self.quic_exchange(query, remote, ctx).await,
            DnsServerKind::H3 {
                remote,
                path,
                method,
                headers,
            } => {
                self.h3_exchange(
                    query,
                    remote,
                    path.as_deref(),
                    method.as_deref(),
                    headers,
                    ctx,
                )
                .await
            }
            DnsServerKind::Local {
                detour,
                prefer_go,
                neighbor_domain,
            } => {
                self.exchange_local(query, neighbor_domain, detour.as_deref(), *prefer_go, ctx)
                    .await
            }
            DnsServerKind::Dhcp {
                interface, detour, ..
            } => {
                // Boxed: dhcp detour re-enters the packet dial
                // graph, which can resolve back through DNS;
                // erasing the future type breaks the opaque
                // Send-inference cycle.
                Box::pin(self.exchange_dhcp(query, interface.as_deref(), detour.as_deref(), ctx))
                    .await
            }
            DnsServerKind::Mdns { interface, .. } => {
                // Official mdns ignores the local dialer
                // entirely (dns/transport/mdns NewTransport
                // never builds one): detour/prefer_go/
                // neighbor_domain are accepted and unused,
                // multicast goes direct per interface.
                Box::pin(self.exchange_mdns(query, interface)).await
            }
            DnsServerKind::Endpoint {
                type_name,
                endpoint,
                accept_default_resolvers,
                ..
            } => {
                if *accept_default_resolvers {
                    // accept_default_resolvers: fall back to the
                    // host default resolvers (local transport).
                    // Residual: the endpoint's own resolvers
                    // (tailscale/ikev2/openconnect/openvpn)
                    // are not implemented; without this flag
                    // the exchange errors explicitly below.
                    self.exchange_local(query, &[], None, false, ctx).await
                } else {
                    Err(msg(format!(
                        "dns {type_name} server: unimplemented (depends on endpoint {}; set accept_default_resolvers for host resolvers)",
                        endpoint.as_deref().unwrap_or("<unset>")
                    )))
                }
            }
            DnsServerKind::Resolved {
                service,
                accept_default_resolvers,
            } => {
                self.exchange_resolved(query, service, *accept_default_resolvers, ctx)
                    .await
            }
            DnsServerKind::Hosts { path, predefined } => {
                self.exchange_hosts(query, path, predefined, ctx, &[]).await
            }
            DnsServerKind::FakeIp {
                inet4_range,
                inet6_range,
            } => self.exchange_fakeip(query, inet4_range.as_deref(), inet6_range.as_deref()),
            DnsServerKind::Group { servers } => {
                // dns/transport/group.go ExchangeAsync: all
                // members race concurrently, the first success
                // wins and the rest are cancelled (dropped);
                // when every member fails the first error by
                // completion order is returned. A group/fakeip
                // member (rejected at validation) fails
                // immediately instead of recursing.
                if servers.is_empty() {
                    return Err(msg("missing servers"));
                }
                let mut members: Vec<(String, PendingExchange)> = Vec::new();
                for member in servers {
                    let kind = self
                        .options
                        .dns
                        .servers
                        .iter()
                        .find(|server| &server.tag == member)
                        .map(|server| &server.kind);
                    let exchange = match kind {
                        None => PendingExchange::failed(format!("DNS server not found: {member}")),
                        Some(DnsServerKind::Group { .. }) => PendingExchange::failed(format!(
                            "group cannot contain another group: {member}"
                        )),
                        Some(DnsServerKind::FakeIp { .. }) => PendingExchange::failed(format!(
                            "group cannot contain fakeip server: {member}"
                        )),
                        Some(_) => PendingExchange::launched(self.launch_member_exchange(
                            query,
                            member.clone(),
                            OwnedQueryCtx::from_ctx(ctx),
                        )),
                    };
                    members.push((member.clone(), exchange));
                }
                let mut first_err: Option<String> = None;
                loop {
                    poll_exchanges_once(members.iter_mut().map(|(_, exchange)| exchange)).await;
                    let mut pending = false;
                    for (tag, exchange) in &members {
                        match &exchange.result {
                            Some(Ok(resp)) => {
                                if let Some(slot) = &ctx.used_server {
                                    *slot.lock().unwrap() = Some(tag.clone());
                                }
                                return Ok(resp.clone());
                            }
                            Some(Err(error)) => {
                                if first_err.is_none() {
                                    first_err = Some(error.clone());
                                }
                            }
                            None => pending = true,
                        }
                    }
                    if !pending {
                        break;
                    }
                    wait_any_exchange(members.iter_mut().map(|(_, exchange)| exchange)).await;
                }
                Err(msg(
                    first_err.unwrap_or_else(|| "all DNS servers failed".to_string())
                ))
            }
        }
    }

    /// Resolve a remote DNS server address. Domain servers need a
    /// domain_resolver (official: DialerOptions.domain_resolver) or detour.
    async fn remote_addr(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        ctx: &QueryCtx<'_>,
    ) -> Result<SocketAddr, CoreError> {
        let port = remote
            .server_port
            .filter(|port| *port != 0)
            .unwrap_or(default_port);
        if let Ok(ip) = remote.server.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        let resolver = remote
            .domain_resolver
            .as_ref()
            .and_then(|r| r.server_tag())
            .or(ctx.server);
        let strategy = remote
            .domain_resolver
            .as_ref()
            .and_then(|r| r.strategy.as_deref());
        let ips = self
            .resolve_domain(&remote.server, resolver, strategy, ctx.inbound, true)
            .await?;
        ips.first()
            .map(|ip| SocketAddr::new(*ip, port))
            .ok_or_else(|| {
                msg(format!(
                    "dns server domain {} did not resolve",
                    remote.server
                ))
            })
    }

    /// Dial a remote DNS server. A detour dials per exchange
    /// with only the dialer/DNS timeouts, like official
    /// (dns/transport/*.go, common/dialer): no circuit
    /// breaker, a dead detour is re-dialed by the next query.
    async fn dial_remote(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        ctx: &QueryCtx<'_>,
    ) -> Result<crate::BoxStream, CoreError> {
        let port = remote
            .server_port
            .filter(|port| *port != 0)
            .unwrap_or(default_port);
        let target = Target {
            host: remote.server.clone(),
            port,
            network: "tcp".into(),
            inbound: ctx.inbound.to_string(),
            meta: Default::default(),
        };
        if let Some(detour) = &remote.detour {
            let leaf = self.resolve_group(detour, 0)?;
            // Inner timeout fires before the exchange deadline
            // so the dial failure surfaces with its cause
            // instead of the outer timeout dropping this
            // future first.
            let result = tokio::time::timeout(
                self.ctx_remaining(ctx)
                    .saturating_sub(Duration::from_millis(50)),
                Box::pin(self.dial_leaf(&leaf, &target, 0)),
            )
            .await
            .map_err(|_| msg("dns connect timeout".to_string()))
            .and_then(|result| result.map_err(|e| msg(e.to_string())));
            return match result {
                Ok(stream) => Ok(stream),
                Err(error) => {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        "dns",
                        format!(
                            "detour dial failed network=tcp class={}",
                            error_class(&error.to_string())
                        ),
                    );
                    Err(msg(format!(
                        "detour {leaf} -> {}:{port}: {error}",
                        remote.server
                    )))
                }
            };
        }
        let addr = self.remote_addr(remote, default_port, ctx).await?;
        let stream = tokio::time::timeout(
            self.ctx_remaining(ctx),
            common::with_dialer_options(remote.dialer.clone(), common::connect_tcp(addr)),
        )
        .await
        .map_err(|_| msg(format!("dns: connect {}:{port} timeout", remote.server)))?
        .map_err(|e| msg(format!("{}:{port}: {e}", remote.server)))?;
        Ok(Box::pin(stream))
    }

    async fn https_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        path: Option<&str>,
        method: Option<&str>,
        headers: &[(String, String)],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        // dns/transport/https.go: empty path/method are unset,
        // defaulting to /dns-query and POST.
        let path = path.filter(|p| !p.is_empty()).unwrap_or("/dns-query");
        let method = method.filter(|m| !m.is_empty()).unwrap_or("POST");
        let host = remote
            .tls_server_name
            .clone()
            .unwrap_or_else(|| remote.server.clone());
        let body = query.encode();
        let mut req = String::new();
        if method == "GET" {
            req.push_str(&format!(
                "GET {path}?dns={} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\n",
                base64url(&body)
            ));
        } else {
            req.push_str(&format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        // Keep-alive + pool (see DnsState::doh_pool): a fresh
        // TCP+TLS per query, often through a detour node, was a
        // serial handshake pair (A + AAAA) before every cold
        // node dial in a speed test.
        req.push_str("Connection: keep-alive\r\n\r\n");
        let mut request = req.into_bytes();
        if method != "GET" {
            request.extend_from_slice(&body);
        }
        // Pool key includes the resolved leaf: a selector
        // switch must not reuse the previous leaf's connection.
        let pool_leaf = remote
            .detour
            .as_deref()
            .and_then(|detour| self.resolve_group(detour, 0).ok())
            .unwrap_or_default();
        let pool_key = format!(
            "{}:{}:{}:{}:{}:{}",
            remote.server,
            remote.server_port.filter(|port| *port != 0).unwrap_or(443),
            remote.detour.as_deref().unwrap_or(""),
            pool_leaf,
            host,
            remote.tls_insecure
        );
        // One retry on a fresh connection when a pooled
        // connection turns out stale (server closed it while
        // idle): the failure must not surface as a DNS error.
        for attempt in 0..2 {
            let pooled = if attempt == 0 {
                let mut pool = self.dns_state.doh_pool.lock().unwrap();
                pool.get_mut(&pool_key).and_then(|idle| {
                    while let Some((since, stream)) = idle.pop() {
                        if since.elapsed() < Duration::from_secs(60) {
                            return Some(stream);
                        }
                    }
                    None
                })
            } else {
                None
            };
            let from_pool = pooled.is_some();
            let mut conn = match pooled {
                Some(conn) => conn,
                None => {
                    let stream = self.dial_remote(remote, 443, ctx).await?;
                    // https.go NewHTTPS: ALPN h2 + http/1.1.
                    let tls = tokio::time::timeout(
                        self.ctx_remaining(ctx)
                            .saturating_sub(Duration::from_millis(50)),
                        tls_connect(stream, remote, &[b"h2", b"http/1.1"]),
                    )
                    .await
                    .map_err(|_| msg("dns: tls handshake timeout"))??;
                    if tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()) {
                        let (send, connection) = tokio::time::timeout(
                            self.ctx_remaining(ctx),
                            h2::client::handshake(tls),
                        )
                        .await
                        .map_err(|_| msg("dns: https h2 handshake timeout"))?
                        .map_err(|e| msg(format!("dns: https h2 handshake: {e}")))?;
                        let task = tokio::spawn(async move {
                            let _ = connection.await;
                        })
                        .abort_handle();
                        DohConn::H2 { send, task }
                    } else {
                        DohConn::H1(Box::new(tls))
                    }
                }
            };
            let result = match &mut conn {
                DohConn::H1(tls) => self.https_round_trip(tls, &request, ctx).await,
                DohConn::H2 { send, .. } => self
                    .https_h2_round_trip(send, method, path, &host, headers, &body, ctx)
                    .await
                    .map(|message| (message, true)),
            };
            match result {
                Ok((message, reusable)) => {
                    // A pooled connection with a leftover response
                    // would otherwise answer this query with
                    // another name's (often empty) result.
                    let question_matches = message.questions.first().is_some_and(|q| {
                        q.qtype == query.questions[0].qtype
                            && q.name
                                .trim_end_matches('.')
                                .eq_ignore_ascii_case(query.questions[0].name.trim_end_matches('.'))
                    });
                    if !question_matches {
                        if from_pool && attempt == 0 {
                            continue;
                        }
                        return Err(msg("dns: https response question does not match query"));
                    }
                    if reusable {
                        let mut pool = self.dns_state.doh_pool.lock().unwrap();
                        let idle = pool.entry(pool_key).or_default();
                        if idle.len() < 4 {
                            idle.push((Instant::now(), conn));
                        }
                    }
                    return Ok(message);
                }
                Err(error) => {
                    if from_pool && attempt == 0 {
                        // A pooled connection that stalls (not a
                        // clean idle close) means the detour
                        // path died: drain the rest of the pool
                        // so each query does not burn one; the
                        // fresh retry dials again.
                        if error_class(&error.to_string()) == "timeout" {
                            self.dns_state.doh_pool.lock().unwrap().remove(&pool_key);
                        }
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        Err(msg("dns: https exchange failed"))
    }

    /// One HTTP/2 request/response on a DoH session
    /// (https.go over the Go transport's h2 path).
    #[allow(clippy::too_many_arguments)]
    async fn https_h2_round_trip(
        self: &Arc<Self>,
        send: &mut h2::client::SendRequest<bytes::Bytes>,
        method: &str,
        path: &str,
        host: &str,
        headers: &[(String, String)],
        body: &[u8],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let uri = if method == "GET" {
            format!("https://{host}{path}?dns={}", base64url(body))
        } else {
            format!("https://{host}{path}")
        };
        let mut builder = http::Request::builder()
            .method(method)
            .uri(uri)
            .header("accept", "application/dns-message");
        if method != "GET" {
            builder = builder.header("content-type", "application/dns-message");
        }
        for (name, value) in headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let request = builder
            .body(())
            .map_err(|e| msg(format!("dns: https request: {e}")))?;
        let exchange = async {
            let mut ready = send
                .clone()
                .ready()
                .await
                .map_err(|e| msg(format!("dns: https h2 ready: {e}")))?;
            let (response, mut send_stream) = ready
                .send_request(request, method == "GET")
                .map_err(|e| msg(format!("dns: https h2 send: {e}")))?;
            if method != "GET" {
                send_stream
                    .send_data(bytes::Bytes::copy_from_slice(body), true)
                    .map_err(|e| msg(format!("dns: https h2 body: {e}")))?;
            }
            let response = response
                .await
                .map_err(|e| msg(format!("dns: https h2 response: {e}")))?;
            if response.status() != http::StatusCode::OK {
                return Err(msg(format!(
                    "dns: https status: {}",
                    response.status().as_u16()
                )));
            }
            let mut body_stream = response.into_body();
            let mut raw = Vec::new();
            while let Some(chunk) = body_stream.data().await {
                let chunk = chunk.map_err(|e| msg(format!("dns: https h2 data: {e}")))?;
                let _ = body_stream.flow_control().release_capacity(chunk.len());
                raw.extend_from_slice(&chunk);
                if raw.len() > 1024 * 1024 {
                    return Err(msg("dns: https response too large"));
                }
            }
            Message::decode(&raw)
        };
        tokio::time::timeout(self.ctx_remaining(ctx), exchange)
            .await
            .map_err(|_| msg("dns: https timeout"))?
    }

    /// One HTTP/1.1 request/response on a DoH connection.
    /// Returns the message and whether the connection may be
    /// pooled (framed response fully consumed, server did not
    /// ask to close).
    async fn https_round_trip(
        self: &Arc<Self>,
        tls: &mut DohStream,
        request: &[u8],
        ctx: &QueryCtx<'_>,
    ) -> Result<(Message, bool), CoreError> {
        tls.write_all(request).await?;
        // Read the HTTP response by framing, not to EOF: DoH
        // servers (e.g. Tencent 1.12.12.12) close without TLS
        // close_notify, and rustls read_to_end then errors with
        // UnexpectedEof discarding a complete response (Go
        // http.Transport tolerates this). Stop once headers +
        // Content-Length / terminal chunk are in; an EOF error
        // with a parseable response is success.
        let mut raw = Vec::new();
        let read_deadline = ctx
            .deadline
            .unwrap_or_else(|| tokio::time::Instant::now() + self.ctx_remaining(ctx));
        let mut eof = false;
        loop {
            if http_response_complete(&raw) {
                break;
            }
            let mut chunk = [0u8; 8192];
            match tokio::time::timeout_at(read_deadline, tls.read(&mut chunk)).await {
                Err(_) => return Err(msg("dns: https timeout")),
                Ok(Ok(0)) => {
                    eof = true;
                    break;
                }
                Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => {
                    if raw.is_empty() {
                        return Err(e.into());
                    }
                    eof = true;
                    break;
                }
            }
            if raw.len() > 1024 * 1024 {
                return Err(msg("dns: https response too large"));
            }
        }
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| msg("dns: bad https response"))?;
        let head = String::from_utf8_lossy(&raw[..split]).into_owned();
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            return Err(msg(format!(
                "dns: https status: {}",
                head.lines().next().unwrap_or("")
            )));
        }
        let lower = head.to_ascii_lowercase();
        // Pool only when the framed body was consumed exactly:
        // trailing bytes would corrupt the next response.
        let exact = match head.lines().find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().ok())
        }) {
            Some(Some(len)) => raw.len() == split + 4 + len,
            _ => lower.contains("transfer-encoding: chunked"),
        };
        let reusable =
            !eof && exact && http_response_complete(&raw) && !lower.contains("connection: close");
        let mut body = &raw[split + 4..];
        if lower.contains("transfer-encoding: chunked") {
            let decoded = decode_chunked(body);
            return Ok((Message::decode(&decoded)?, reusable));
        }
        if let Some(len) = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|v| v.trim().parse::<usize>().ok())
            })
            .flatten()
        {
            body = &body[..len.min(body.len())];
        }
        Ok((Message::decode(body)?, reusable))
    }

    /// DNS over QUIC (dns/transport/quic/quic.go): ALPN "doq",
    /// port 853, length-prefixed message on a bi stream.
    async fn quic_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = self.ctx_remaining(ctx);
        let conn = self.quic_connect(remote, 853, "doq", ctx).await?;
        let exchange = async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| msg(format!("dns quic open stream: {e}")))?;
            let payload = query.encode();
            let mut framed = (payload.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&payload);
            send.write_all(&framed)
                .await
                .map_err(|e| msg(format!("dns quic write: {e}")))?;
            let _ = send.finish();
            let mut len = [0u8; 2];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| msg(format!("dns quic read: {e}")))?;
            let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| msg(format!("dns quic read: {e}")))?;
            Message::decode(&buf)
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| msg("dns: quic timeout"))?
    }

    /// DNS over HTTP/3 (dns/transport/quic/http3.go): ALPN
    /// "h3", port 443, same path/method/headers as https.
    async fn h3_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        path: Option<&str>,
        method: Option<&str>,
        headers: &[(String, String)],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = self.ctx_remaining(ctx);
        let conn = self.quic_connect(remote, 443, "h3", ctx).await?;
        let path = path.filter(|p| !p.is_empty()).unwrap_or("/dns-query");
        let method = method.filter(|m| !m.is_empty()).unwrap_or("POST");
        let host = remote
            .tls_server_name
            .clone()
            .unwrap_or_else(|| remote.server.clone());
        let body = query.encode();
        let exchange = async {
            let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            let uri = if method == "GET" {
                format!("https://{host}{path}?dns={}", base64url(&body))
            } else {
                format!("https://{host}{path}")
            };
            let mut builder = http::Request::builder()
                .method(method)
                .uri(uri)
                .header("accept", "application/dns-message");
            if method != "GET" {
                builder = builder.header("content-type", "application/dns-message");
            }
            for (k, v) in transport::stream::sanitize_h2_headers(headers) {
                builder = builder.header(k.as_str(), v.as_str());
            }
            let request = builder
                .body(())
                .map_err(|e| msg(format!("dns h3 request: {e}")))?;
            let mut stream = send_request
                .send_request(request)
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            if method != "GET" {
                stream
                    .send_data(bytes::Bytes::from(body))
                    .await
                    .map_err(|e| msg(format!("dns h3: {e}")))?;
            }
            stream
                .finish()
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            let response = stream
                .recv_response()
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            if response.status() != http::StatusCode::OK {
                return Err(msg(format!("dns: h3 status: {}", response.status())));
            }
            let mut raw = Vec::new();
            while let Some(chunk) = stream
                .recv_data()
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?
            {
                use bytes::Buf;
                raw.extend_from_slice(chunk.chunk());
            }
            Message::decode(&raw)
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| msg("dns: h3 timeout"))?
    }

    async fn quic_connect(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        alpn: &str,
        ctx: &QueryCtx<'_>,
    ) -> Result<quinn::Connection, CoreError> {
        if let Some(detour) = &remote.detour {
            // QUIC cannot ride a TCP detour stream; only direct
            // leaves work (same deviation as UDP detour).
            let leaf = self.resolve_group(detour, 0)?;
            let kind = self.kind_clone(&leaf);
            if !matches!(kind, Some(option::OutboundKind::Direct { .. })) {
                return Err(msg(format!(
                    "dns quic/h3 detour {detour}: only direct detour supported"
                )));
            }
        }
        let addr = self.remote_addr(remote, default_port, ctx).await?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = if remote.tls_insecure {
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| msg(format!("dns: tls config: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
                .with_no_client_auth()
        } else {
            // Top-level certificate store pool (official
            // RootPoolFromContext), not Mozilla roots.
            let roots =
                transport::cert_store::root_cert_store(&transport::cert_store::default_roots()?);
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| msg(format!("dns: tls config: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        config.enable_early_data = true;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config))
            .map_err(|e| msg(format!("dns quic tls: {e}")))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65_536));
        client_config.transport_config(Arc::new(transport));
        let bind: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        // Self-built socket so fd protection (Android
        // VpnService.protect) and the server's dialer options
        // apply before any packet leaves; Endpoint::client
        // would create an unprotected socket that loops into
        // the tun.
        let socket = common::with_dialer_options(remote.dialer.clone(), async move {
            common::bind_udp_std(bind)
        })
        .await
        .map_err(|e| msg(format!("dns quic socket: {e}")))?;
        let runtime = quinn::default_runtime().ok_or_else(|| msg("dns quic: no async runtime"))?;
        let mut endpoint =
            quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
                .map_err(|e| msg(format!("dns quic endpoint: {e}")))?;
        endpoint.set_default_client_config(client_config);
        let server_name = remote
            .tls_server_name
            .clone()
            .unwrap_or_else(|| remote.server.clone());
        let connecting = endpoint
            .connect(addr, &server_name)
            .map_err(|e| msg(format!("dns quic connect: {e}")))?;
        let conn = tokio::time::timeout(self.ctx_remaining(ctx), connecting)
            .await
            .map_err(|_| msg("dns: quic connect timeout"))?
            .map_err(|e| msg(format!("dns quic: {e}")))?;
        // Keep the endpoint alive for the connection lifetime by
        // leaking it into a background task tied to conn close.
        let conn_clone = conn.clone();
        tokio::spawn(async move {
            let _ = endpoint;
            conn_clone.closed().await;
        });
        Ok(conn)
    }

    async fn exchange_local_platform(
        &self,
        query: &Message,
        transport: &common::LocalDnsTransport,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = self.ctx_remaining(ctx);
        if transport.raw {
            let exchange = transport.exchange.clone().ok_or_else(|| {
                msg("dns local server: LocalDNSTransport raw=true but no exchange callback")
            })?;
            let wire = query.encode();
            let result = tokio::time::timeout(
                timeout,
                tokio::task::spawn_blocking(move || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| exchange(&wire)))
                        .unwrap_or_else(|_| Err("LocalDNSTransport exchange panicked".to_string()))
                }),
            )
            .await;
            let bytes = match result {
                Ok(Ok(Ok(bytes))) => bytes,
                Ok(Ok(Err(e))) => {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        "dns",
                        format!("local transport exchange failed: {e}"),
                    );
                    return Err(msg(format!("local dns: {e}")));
                }
                Ok(Err(e)) => return Err(msg(format!("local dns: exchange task failed: {e}"))),
                Err(_) => {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        "dns",
                        "local transport exchange timeout",
                    );
                    return Err(msg("local dns: exchange timeout"));
                }
            };
            return Message::decode(&bytes)
                .map_err(|e| msg(format!("local dns: parse response: {e}")));
        }
        let question = &query.questions[0];
        let network = match question.qtype {
            TYPE_A => "ip4",
            TYPE_AAAA => "ip6",
            // libbox dns.go platformTransport non-raw branch.
            _ => {
                return Err(msg(
                    "only IP queries are supported by current version of Android",
                ))
            }
        };
        let lookup = transport.lookup.clone().ok_or_else(|| {
            msg("dns local server: LocalDNSTransport raw=false but no lookup callback")
        })?;
        let domain = question.name.clone();
        let result = tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lookup(network, &domain)))
                    .unwrap_or_else(|_| Err("LocalDNSTransport lookup panicked".to_string()))
            }),
        )
        .await;
        let addrs = match result {
            Ok(Ok(Ok(addrs))) => addrs,
            Ok(Ok(Err(e))) => {
                self.log_tagged(
                    common::LogLevel::Warn,
                    "dns",
                    format!("local transport lookup failed: {e}"),
                );
                return Err(msg(format!("local dns: {e}")));
            }
            Ok(Err(e)) => return Err(msg(format!("local dns: lookup task failed: {e}"))),
            Err(_) => {
                self.log_tagged(
                    common::LogLevel::Warn,
                    "dns",
                    "local transport lookup timeout",
                );
                return Err(msg("local dns: lookup timeout"));
            }
        };
        let mut resp = query.response_to(0);
        for ip in addrs {
            match (question.qtype, ip) {
                (TYPE_A, IpAddr::V4(v4)) => resp.answers.push(Record::a(&question.name, 600, v4)),
                (TYPE_AAAA, IpAddr::V6(v6)) => {
                    resp.answers.push(Record::aaaa(&question.name, 600, v6))
                }
                _ => {}
            }
        }
        Ok(resp)
    }

    async fn exchange_local(
        self: &Arc<Self>,
        query: &Message,
        neighbor_domain: &[String],
        detour: Option<&str>,
        prefer_go: bool,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        // libbox platformTransport.Exchange: host
        // LocalDNSTransport wins over the system resolver; on
        // Android the system resolver would loop into the TUN.
        let transport = self.local_dns_transport.lock().unwrap().clone();
        if let Some(transport) = transport {
            return self.exchange_local_platform(query, &transport, ctx).await;
        }
        if self
            .require_local_dns_transport
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let error = "dns local server: host did not register a LocalDNSTransport callback (libbox PlatformInterface.LocalDNSTransport); refusing system resolver to avoid TUN self-loop";
            self.log_tagged(common::LogLevel::Error, "dns", error);
            return Err(msg(error));
        }
        let question = &query.questions[0];
        // PreferredDomainResolver.Lookup (local_preferred.go):
        // the system hosts file answers A/AAAA before any
        // resolver exchange; a hit with only the opposite
        // family is an empty NOERROR (FixedResponse).
        if question.qtype == TYPE_A || question.qtype == TYPE_AAAA {
            let addrs = self
                .dns_state
                .hosts_lookup(&default_hosts_path(), &question.name);
            if !addrs.is_empty() {
                return Ok(fixed_ip_response(query, &addrs, 600));
            }
        }
        // Raw resolv.conf exchange (local_shared.go
        // exchangeAsync) when prefer_go selects the Go-style
        // resolver, a detour must carry the query (the
        // system resolver cannot be detoured), or the qtype
        // is not IP (the system resolver synthesizes only
        // A/AAAA). Residual: official Linux also uses this
        // path by default (or systemd-resolved D-Bus when
        // prefer_go is off); the default A/AAAA path below
        // keeps the OS resolver. See module deviations.
        if prefer_go
            || detour.is_some()
            || (question.qtype != TYPE_A && question.qtype != TYPE_AAAA)
        {
            return self.exchange_local_raw(query, detour, ctx).await;
        }
        let mut resp = query.response_to(0);
        // neighbor_domain: try search-domain suffixes for
        // single-label names (approximation of the official
        // neighbor-table resolver, see module deviations).
        let mut candidates = vec![question.name.clone()];
        if !question.name.contains('.') {
            for suffix in neighbor_domain {
                candidates.push(format!("{}.{}", question.name, suffix.trim_matches('.')));
            }
        }
        let mut addrs = Vec::new();
        let mut last_err = None;
        for candidate in &candidates {
            match tokio::time::timeout(
                self.ctx_remaining(ctx),
                tokio::net::lookup_host((candidate.as_str(), 0)),
            )
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "local dns lookup timeout")
            })
            .and_then(|result| result)
            {
                Ok(found) => {
                    addrs = found.collect();
                    if !addrs.is_empty() {
                        break;
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        if addrs.is_empty() {
            if let Some(e) = last_err {
                return Err(msg(format!("local dns: {e}")));
            }
        }
        for addr in addrs {
            match (question.qtype, addr.ip()) {
                (TYPE_A, IpAddr::V4(ip)) => resp.answers.push(Record::a(&question.name, 600, ip)),
                (TYPE_AAAA, IpAddr::V6(ip)) => {
                    resp.answers.push(Record::aaaa(&question.name, 600, ip))
                }
                _ => {}
            }
        }
        Ok(resp)
    }

    /// Raw local exchange against the resolv.conf servers
    /// (local_shared.go): sequential attempts x servers
    /// (rotate offset applied), per-attempt timeout from
    /// resolv.conf options, use-vc selects TCP, a truncated
    /// UDP answer retries over TCP, first non-error
    /// response wins. The detour, when set, carries both
    /// UDP (packet connection) and TCP (dial_leaf) through
    /// the detour outbound — the local dialer of
    /// dns/transport_dialer.go NewLocalDialer.
    async fn exchange_local_raw(
        self: &Arc<Self>,
        query: &Message,
        detour: Option<&str>,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        // transport.ValidateQuestionName.
        if question.name.len() > 254 || canonical_name(&question.name).ends_with(".onion") {
            return Err(msg(format!("dns: invalid domain: {}", question.name)));
        }
        let (config, offset) = self.dns_state.resolv_config();
        let mut last_err: Option<CoreError> = None;
        for _attempt in 0..config.attempts {
            for index in 0..config.servers.len() {
                let server = config.servers[(offset + index) % config.servers.len()];
                let timeout = config.timeout.min(self.ctx_remaining(ctx));
                if timeout.is_zero() {
                    return Err(msg("local dns: exchange timeout"));
                }
                let result = if config.use_tcp {
                    self.local_tcp_exchange(server, detour, query, ctx).await
                } else {
                    let udp_result = match detour {
                        Some(detour) => {
                            self.udp_exchange_detour(detour, server, query, timeout, ctx.inbound)
                                .await
                        }
                        None => udp_exchange(server, query, timeout).await,
                    };
                    match udp_result {
                        // TC bit: retry over TCP
                        // (dns/transport/udp.go truncation).
                        Ok(resp) if resp.flags & 0x0200 != 0 => {
                            self.local_tcp_exchange(server, detour, query, ctx).await
                        }
                        other => other,
                    }
                };
                match result {
                    Ok(resp) => return Ok(resp),
                    Err(error) => last_err = Some(error),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| msg("local dns: no resolv.conf servers")))
    }

    async fn local_tcp_exchange(
        self: &Arc<Self>,
        server: SocketAddr,
        detour: Option<&str>,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let remote = RemoteDns {
            server: server.ip().to_string(),
            server_port: Some(server.port()),
            detour: detour.map(str::to_string),
            domain_resolver: None,
            tls_server_name: None,
            tls_insecure: false,
            dialer: common::DialerOptions::default(),
        };
        let mut stream = self.dial_remote(&remote, 53, ctx).await?;
        tcp_exchange(&mut stream, query, self.ctx_remaining(ctx)).await
    }

    /// Hosts transport (dns/transport/hosts hosts.go
    /// Exchange): predefined addresses, then predefined
    /// alias domains (recursive), then hosts files (the
    /// system hosts file when no path is configured); a
    /// miss — including non-IP qtypes — is NXDOMAIN, while
    /// a hit with only the opposite family is empty
    /// NOERROR (FixedResponse family filtering).
    async fn exchange_hosts(
        self: &Arc<Self>,
        query: &Message,
        path: &[String],
        predefined: &[(String, HostsPredefined)],
        ctx: &QueryCtx<'_>,
        alias_chain: &[String],
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return Ok(query.response_to(3));
        }
        let domain = canonical_name(&question.name);
        // Predefined is a map upstream: the last entry for a
        // name wins.
        if let Some((_, value)) = predefined
            .iter()
            .rev()
            .find(|(name, _)| canonical_name(name) == domain)
        {
            return match value {
                HostsPredefined::Addresses(list) => {
                    let addrs: Vec<IpAddr> =
                        list.iter().filter_map(|text| text.parse().ok()).collect();
                    Ok(fixed_ip_response(query, &addrs, 600))
                }
                HostsPredefined::Domain(target) => {
                    self.exchange_hosts_alias(
                        query,
                        path,
                        predefined,
                        ctx,
                        alias_chain,
                        &domain,
                        target,
                    )
                    .await
                }
            };
        }
        for file in hosts_paths(path) {
            let addrs = self.dns_state.hosts_lookup(&file, &domain);
            if !addrs.is_empty() {
                return Ok(fixed_ip_response(query, &addrs, 600));
            }
        }
        Ok(query.response_to(3))
    }

    /// Predefined alias resolution (hosts.go
    /// exchangePredefinedDomain): loop detection over the
    /// alias chain (SERVFAIL), local recursion when the
    /// target is itself preferred (predefined or in a
    /// hosts file), otherwise a full DNS-router exchange;
    /// the answer keeps the original question name with
    /// the minimum answer TTL.
    #[allow(clippy::too_many_arguments)]
    async fn exchange_hosts_alias(
        self: &Arc<Self>,
        query: &Message,
        path: &[String],
        predefined: &[(String, HostsPredefined)],
        ctx: &QueryCtx<'_>,
        alias_chain: &[String],
        domain: &str,
        target: &str,
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        let target = canonical_name(target);
        if target == domain || alias_chain.iter().any(|seen| seen == &target) {
            return Ok(query.response_to(2));
        }
        let mut chain = alias_chain.to_vec();
        chain.push(domain.to_string());
        chain.push(target.clone());
        let target_query = Message::query(query.id, &target, question.qtype);
        let preferred = predefined
            .iter()
            .any(|(name, _)| canonical_name(name) == target)
            || hosts_paths(path)
                .iter()
                .any(|file| !self.dns_state.hosts_lookup(file, &target).is_empty());
        let response = if preferred {
            Box::pin(self.exchange_hosts(&target_query, path, predefined, ctx, &chain)).await?
        } else {
            let mut owned = OwnedQueryCtx::from_ctx(ctx);
            owned.server = None;
            owned.disable_optimistic_cache = true;
            let follow_ctx = owned.query_ctx();
            Box::pin(self.dns_exchange_ctx_inner(&target_query, &follow_ctx, chain, None)).await?
        };
        if response.rcode() != 0 {
            return Ok(query.response_to(response.rcode()));
        }
        if response.answers.is_empty() {
            let mut resp = query.response_to(0);
            resp.authority = response.authority;
            resp.additional = response.additional;
            return Ok(resp);
        }
        let ttl = response
            .answers
            .iter()
            .map(|record| record.ttl)
            .min()
            .unwrap_or(600);
        let addrs: Vec<IpAddr> = response
            .answers
            .iter()
            .filter_map(|record| record.ip())
            .collect();
        Ok(fixed_ip_response(query, &addrs, ttl))
    }

    /// FakeIP transport (dns/transport/fakeip fakeip.go
    /// Exchange): non-IP qtypes and over-long domains
    /// error explicitly, a family without a configured
    /// range is empty NOERROR, and a server with no range
    /// at all (rejected at parse) errors here too.
    fn exchange_fakeip(
        &self,
        query: &Message,
        inet4_range: Option<&str>,
        inet6_range: Option<&str>,
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        if inet4_range.is_none() && inet6_range.is_none() {
            return Err(msg(
                "at least one of inet4_range or inet6_range must be set",
            ));
        }
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return Err(msg("only IP queries are supported by fakeip"));
        }
        let (range, want_v6, bits) = if question.qtype == TYPE_A {
            (inet4_range, false, 32)
        } else {
            (inet6_range, true, 128)
        };
        let Some(range) = range else {
            return Ok(query.response_to(0));
        };
        let name = if want_v6 {
            "inet6_range"
        } else {
            "inet4_range"
        };
        let (base, prefix) = match option::parse_cidr(range) {
            Some((base, prefix, is_v6)) if is_v6 == want_v6 => {
                if bits - prefix < 2 {
                    return Err(msg(format!("{name} must have at least 2 host bits")));
                }
                (base, prefix)
            }
            _ => return Err(msg(format!("invalid {name}: {range}"))),
        };
        let domain = question.name.trim_end_matches('.');
        if domain.len() > 255 {
            return Err(msg("domain name too long for fakeip"));
        }
        let mut resp = query.response_to(0);
        {
            let mut state = self.dns_state.fakeip.lock().unwrap();
            let ip = state.allocate(domain, question.qtype, base, prefix, bits);
            match ip {
                IpAddr::V4(ip) => resp.answers.push(Record::a(&question.name, 600, ip)),
                IpAddr::V6(ip) => resp.answers.push(Record::aaaa(&question.name, 600, ip)),
            }
        }
        // cache_file store_fakeip persistence
        // (experimental/cachefile/fakeip.go).
        if let Some(cache_file) = self.cache_file() {
            if cache_file.store_fakeip {
                let (map, next4, next6) = self.dns_state.fakeip_snapshot();
                cache_file.store_fakeip(&map, next4, next6);
            }
        }
        Ok(resp)
    }

    /// Whether `ip` falls in a configured fakeip range
    /// (dns/transport/fakeip inet4_range/inet6_range). Such an
    /// address is only dialable through its reverse domain
    /// mapping; dialing it literally always times out.
    pub(crate) fn is_fakeip_ip(&self, ip: IpAddr) -> bool {
        self.options
            .dns
            .servers
            .iter()
            .any(|server| match &server.kind {
                DnsServerKind::FakeIp {
                    inet4_range,
                    inet6_range,
                } => [inet4_range, inet6_range]
                    .into_iter()
                    .flatten()
                    .any(|range| crate::ruleset::cidr_match(std::slice::from_ref(range), ip)),
                _ => false,
            })
    }

    /// Resolve a domain to IPs through the DNS layer, honoring strategy
    /// (`dns/client.go` Lookup; constant/dns.go DomainStrategy).
    pub async fn resolve_domain(
        self: &Arc<Self>,
        domain: &str,
        server: Option<&str>,
        strategy: Option<&str>,
        inbound: &str,
        skip_fakeip: bool,
    ) -> Result<Vec<IpAddr>, CoreError> {
        Box::pin(self.resolve_domain_inner(
            domain,
            server,
            strategy,
            inbound,
            skip_fakeip,
            &mut Vec::new(),
        ))
        .await
    }

    async fn resolve_domain_inner(
        self: &Arc<Self>,
        domain: &str,
        server: Option<&str>,
        strategy: Option<&str>,
        inbound: &str,
        skip_fakeip: bool,
        cname_chain: &mut Vec<String>,
    ) -> Result<Vec<IpAddr>, CoreError> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let domain = domain.trim_end_matches('.');
        if cname_chain
            .iter()
            .any(|seen| seen.eq_ignore_ascii_case(domain))
        {
            return Err(msg(format!(
                "dns: no addresses for {domain}: CNAME loop ({})",
                cname_chain.join(" -> ")
            )));
        }
        cname_chain.push(domain.to_ascii_lowercase());
        let strategy = strategy
            .or(self.options.dns.strategy.as_deref())
            .unwrap_or("");
        let (want4, want6) = match strategy {
            "ipv4_only" => (true, false),
            "ipv6_only" => (false, true),
            _ => (true, true),
        };
        // A and AAAA concurrently (dns/client.go Lookup): a
        // dead upstream otherwise costs one full timeout per
        // family in series before a dial can even start.
        let lookup = |qtype: u16, want: bool| {
            let engine = self.clone();
            let domain = domain.to_string();
            let server = server.map(str::to_string);
            let inbound = inbound.to_string();
            let strategy_override = (!strategy.is_empty()).then(|| strategy.to_string());
            async move {
                if !want {
                    return (
                        qtype,
                        Ok(Message::query(0, &domain, qtype).response_to(0)),
                        None,
                        None,
                    );
                }
                let query = Message::query(rand_id(), &domain, qtype);
                let used_server = Arc::new(Mutex::new(None));
                let used_strategy = Arc::new(Mutex::new(None));
                let ctx = QueryCtx {
                    server: server.as_deref(),
                    skip_fakeip,
                    used_server: Some(used_server.clone()),
                    lookup: true,
                    used_strategy: Some(used_strategy.clone()),
                    ..QueryCtx::basic(&inbound)
                };
                let result = Box::pin(engine.dns_exchange_ctx_inner(
                    &query,
                    &ctx,
                    Vec::new(),
                    strategy_override,
                ))
                .await;
                let used = used_server.lock().unwrap().clone();
                let reported = used_strategy.lock().unwrap().clone();
                (qtype, result, used, reported)
            }
        };
        type LookupResult = (
            u16,
            Result<Message, CoreError>,
            Option<String>,
            Option<String>,
        );
        let mut a_fut = Box::pin(lookup(TYPE_A, want4));
        let mut aaaa_fut = Box::pin(lookup(TYPE_AAAA, want6));
        // dns/client.go Lookup: both families are awaited
        // (task.Group), however long the slower one takes;
        // a family error is only fatal when neither family
        // produced addresses.
        let (a_result, aaaa_result) = tokio::join!(&mut a_fut, &mut aaaa_fut);
        let results: Vec<LookupResult> = vec![a_result, aaaa_result];
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut last_err: Option<CoreError> = None;
        let mut cname_target: Option<String> = None;
        let mut empty_rcode: Option<u16> = None;
        let mut reported_strategy: Option<String> = None;
        for (qtype, result, used, reported) in results {
            if reported_strategy.is_none() {
                reported_strategy = reported;
            }
            match result {
                Ok(resp) => {
                    if resp.rcode() != 0 {
                        empty_rcode = Some(resp.rcode());
                    }
                    for rr in &resp.answers {
                        if let Some(ip) = rr.ip() {
                            if skip_fakeip && self.is_fakeip_ip(ip) {
                                continue;
                            }
                            match ip {
                                IpAddr::V4(_) => v4.push(ip),
                                IpAddr::V6(_) => v6.push(ip),
                            }
                        } else if cname_target.is_none() {
                            // Some recursive resolvers (observed
                            // with AliDNS DoH on provider node
                            // domains) answer A/AAAA with a bare
                            // CNAME and no address records; the
                            // chain must be chased explicitly or
                            // the dial fails "no addresses".
                            cname_target = rr.cname_target();
                        }
                    }
                }
                Err(e) => {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        "dns",
                        format!(
                            "lookup {domain} type {} via {} failed: {e}",
                            if qtype == TYPE_A { "A" } else { "AAAA" },
                            used.as_deref().or(server).unwrap_or("<no server reached>")
                        ),
                    );
                    last_err = Some(e);
                }
            }
        }
        // sortAddresses: explicit Lookup/global strategy
        // wins; otherwise a rule-action prefer_* reported by
        // the exchange orders the families (legacy mode
        // client.Lookup; action strategy is only legal there).
        let effective_strategy = if strategy.is_empty() {
            reported_strategy.as_deref().unwrap_or("")
        } else {
            strategy
        };
        let ordered = match effective_strategy {
            "prefer_ipv6" => [v6, v4].concat(),
            _ => [v4, v6].concat(),
        };
        if ordered.is_empty() {
            if let Some(target) = cname_target {
                if cname_chain.len() >= 8 {
                    return Err(msg(format!(
                        "dns: no addresses for {domain}: CNAME chain too long ({})",
                        cname_chain.join(" -> ")
                    )));
                }
                return Box::pin(self.resolve_domain_inner(
                    &target,
                    server,
                    Some(strategy),
                    inbound,
                    skip_fakeip,
                    cname_chain,
                ))
                .await
                .map_err(|e| {
                    msg(format!(
                        "dns: no addresses for {domain} (CNAME {target}): {e}"
                    ))
                });
            }
            return Err(match (last_err, empty_rcode) {
                (Some(e), _) => msg(format!("dns: no addresses for {domain}: {e}")),
                (None, Some(rcode)) => {
                    msg(format!("dns: no addresses for {domain}: rcode {rcode}"))
                }
                (None, None) => msg(format!(
                    "dns: no addresses for {domain}: empty answer via {}",
                    server.unwrap_or("<dns rules/final>")
                )),
            });
        }
        Ok(ordered)
    }
}

/// EDNS Client Subnet option value (RFC 7871): family,
/// source prefix, scope 0, truncated address.
fn ecs_option(subnet: &str) -> Option<Vec<u8>> {
    let (addr, prefix) = match subnet.split_once('/') {
        Some((addr, prefix)) => (addr, prefix.parse::<u8>().ok()?),
        // badoption.Prefixable: a bare IP is a host prefix
        // (/32 or /128), not a /24 or /56 network.
        None => (subnet, if subnet.contains(':') { 128 } else { 32 }),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let (family, bytes): (u16, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, v6.octets().to_vec()),
    };
    let prefix = prefix.min((bytes.len() * 8) as u8);
    let keep = (prefix as usize).div_ceil(8);
    let mut out = family.to_be_bytes().to_vec();
    out.push(prefix);
    out.push(0);
    out.extend_from_slice(&bytes[..keep]);
    Some(out)
}

fn rand_id() -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    (nanos ^ (nanos >> 16)) as u16
}

pub fn parse_duration(s: &str) -> Option<Duration> {
    // Single central parser (option): Go units plus d/w/y.
    option::parse_duration(s)
}

/// Signed badoption.Duration for DNS timeout fields: official
/// accepts negative values (Go time.ParseDuration). Returns
/// (is_negative, magnitude); malformed input was already
/// rejected at option parse time.
fn parse_signed_timeout(s: &str) -> Option<(bool, Duration)> {
    let trimmed = s.trim();
    let magnitude = option::parse_signed_duration(trimmed)?;
    Some((trimmed.starts_with('-') && !magnitude.is_zero(), magnitude))
}

/// UDP exchange; destination is the configured server address
/// (`dns/transport/udp.go`).
pub async fn udp_exchange(
    addr: SocketAddr,
    query: &Message,
    timeout: Duration,
) -> Result<Message, CoreError> {
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = common::bind_udp(bind).await?;
    socket.connect(addr).await?;
    socket.send(&query.encode()).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, socket.recv(&mut buf))
        .await
        .map_err(|_| msg("dns: udp timeout"))??;
    Message::decode(&buf[..n])
}

async fn tcp_exchange<S>(
    stream: &mut S,
    query: &Message,
    timeout: Duration,
) -> Result<Message, CoreError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let payload = query.encode();
    let mut framed = Vec::with_capacity(payload.len() + 2);
    framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    framed.extend_from_slice(&payload);
    tokio::time::timeout(timeout, async {
        stream.write_all(&framed).await?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut buf).await?;
        Message::decode(&buf)
    })
    .await
    .map_err(|_| msg("dns: tcp timeout"))?
}

#[allow(deprecated)]
async fn tls_connect(
    stream: crate::BoxStream,
    remote: &RemoteDns,
    alpn_protocols: &[&[u8]],
) -> Result<tokio_rustls::client::TlsStream<crate::BoxStream>, CoreError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = if remote.tls_insecure {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| msg(format!("dns: tls config: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        let roots =
            transport::cert_store::root_cert_store(&transport::cert_store::default_roots()?);
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| msg(format!("dns: tls config: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    // dns/transport/tls.go sets no ALPN for DoT (only a
    // user-configured tls.alpn, not yet modeled — stage-1 D5
    // residual); DoH passes h2+http/1.1 (https.go default).
    config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = remote
        .tls_server_name
        .clone()
        .unwrap_or_else(|| remote.server.clone());
    let name = rustls::pki_types::ServerName::try_from(server_name.as_str())
        .map_err(|_| msg(format!("dns: invalid tls server_name {server_name}")))?
        .to_owned();
    connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("dns: tls handshake: {e}")))
}

#[derive(Debug)]
struct InsecureVerifier;
impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

impl Engine {
    fn dns_rule_matches(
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
fn record_duplicate(expected: &Record, record: &Record) -> bool {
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
fn parse_record_line(line: &str, default_name: &str) -> Result<Record, CoreError> {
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

fn base64url(data: &[u8]) -> String {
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
fn http_response_complete(raw: &[u8]) -> bool {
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

fn decode_chunked(body: &[u8]) -> Vec<u8> {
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

// ---- dhcp / mdns servers + query-only ECH fetch ----
//
// Official reference: dns/transport/dhcp/{dhcp,dhcp_shared}.go,
// dns/transport/mdns/mdns.go, dns/transport/exchange_strategy.go
// (ExchangeNames/ValidateQuestionName/NewFanOutRequest),
// constant/dhcp.go (DHCPTTL 1h, DHCPTimeout 5s),
// common/tls/ech.go (loadECHConfigList), option/dns.go
// (DHCPDNSServerOptions/MDNSDNSServerOptions).

pub const TYPE_HTTPS: u16 = 65;
const DHCP_TTL: Duration = Duration::from_secs(3600);
const DHCP_TIMEOUT: Duration = Duration::from_secs(5);
const MDNS_PORT: u16 = 5353;
const MDNS_TIMEOUT: Duration = Duration::from_secs(1);

/// One host network interface as read from /sys/class/net
/// (Linux/Android). Flags are the kernel IFF_* bits.
#[derive(Debug, Clone)]
struct NetInterface {
    name: String,
    mac: Option<[u8; 6]>,
    flags: u32,
    v6_prefixes: Vec<(Ipv6Addr, u8)>,
}

const IFF_UP: u32 = 0x1;
const IFF_BROADCAST: u32 = 0x2;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_POINTOPOINT: u32 = 0x10;
const IFF_MULTICAST: u32 = 0x1000;

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.trim().split(':');
    for slot in &mut mac {
        *slot = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    if parts.next().is_some() || mac == [0; 6] {
        return None;
    }
    Some(mac)
}

/// IPv6 prefixes per interface from /proc/net/if_inet6:
/// `addr32hex ifindex prefixlen scope flags name` (hex fields).
fn v6_prefixes_by_interface() -> HashMap<String, Vec<(Ipv6Addr, u8)>> {
    let mut out: HashMap<String, Vec<(Ipv6Addr, u8)>> = HashMap::new();
    let Ok(content) = std::fs::read_to_string("/proc/net/if_inet6") else {
        return out;
    };
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 || fields[0].len() != 32 {
            continue;
        }
        let mut bytes = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            match u8::from_str_radix(&fields[0][i * 2..i * 2 + 2], 16) {
                Ok(b) => bytes[i] = b,
                Err(_) => ok = false,
            }
        }
        let prefix_len = u8::from_str_radix(fields[2], 16).unwrap_or(128);
        if ok {
            out.entry(fields[5].to_string())
                .or_default()
                .push((Ipv6Addr::from(bytes), prefix_len));
        }
    }
    out
}

/// Enumerate host interfaces (official: NetworkManager
/// InterfaceFinder). Empty on platforms without /sys/class/net.
fn list_interfaces() -> Vec<NetInterface> {
    let mut v6 = v6_prefixes_by_interface();
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let base = format!("/sys/class/net/{name}");
        let flags = std::fs::read_to_string(format!("{base}/flags"))
            .ok()
            .and_then(|text| u32::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let mac = std::fs::read_to_string(format!("{base}/address"))
            .ok()
            .and_then(|text| parse_mac(&text));
        out.push(NetInterface {
            v6_prefixes: v6.remove(&name).unwrap_or_default(),
            name,
            mac,
            flags,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Default-route interface from /proc/net/route (destination
/// 00000000, lowest metric), the desktop stand-in for official's
/// interface monitor default interface.
fn default_route_interface() -> Option<String> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, String)> = None;
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 7 || fields[1] != "00000000" {
            continue;
        }
        let metric = fields[6].parse::<u32>().unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, fields[0].to_string()));
        }
    }
    best.map(|(_, name)| name)
}

impl Engine {
    // ---- dhcp (dns/transport/dhcp) ----

    async fn exchange_dhcp(
        self: &Arc<Self>,
        query: &Message,
        interface: Option<&str>,
        detour: Option<&str>,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        validate_question_name(&question.name)?;
        let state = self
            .dhcp_state(interface)
            .await
            .map_err(|e| msg(format!("dhcp: fetch DNS servers: {e}")))?;
        if state.servers.is_empty() {
            return Err(msg("dhcp: empty DNS servers from response"));
        }
        let timeout = self.ctx_remaining(ctx);
        // dhcp_shared.go exchangeWithTransports + ExchangeNames:
        // search-domain candidates for single-label names, each
        // tried with attempts=2 sequential rounds over the
        // discovered servers; first non-NXDOMAIN answer wins, a
        // remembered NXDOMAIN beats a transport error.
        let mut name_error: Option<Message> = None;
        let mut last_err: Option<CoreError> = None;
        for fqdn in dhcp_name_list(&state.search, &question.name) {
            let mut fanout = query.clone();
            fanout.flags = 0x0120; // RD + AD (NewFanOutRequest)
            fanout.questions[0].name = fqdn.clone();
            fanout.answers.clear();
            fanout.authority.clear();
            fanout.additional.clear();
            fanout.edns = Some(Edns {
                udp_size: 4096,
                ..Default::default()
            });
            let mut attempt_result: Result<Message, CoreError> = Err(msg("dhcp: no servers"));
            'attempts: for _ in 0..2 {
                for server in &state.servers {
                    let addr = SocketAddr::new(IpAddr::V4(*server), 53);
                    let result = match detour {
                        Some(detour) => {
                            self.udp_exchange_detour(detour, addr, &fanout, timeout, ctx.inbound)
                                .await
                        }
                        None => {
                            common::with_dialer_options(
                                common::DialerOptions::default(),
                                udp_exchange(addr, &fanout, timeout),
                            )
                            .await
                        }
                    };
                    match result {
                        Ok(resp) => {
                            attempt_result = Ok(resp);
                            break 'attempts;
                        }
                        Err(e) => attempt_result = Err(e),
                    }
                }
            }
            match attempt_result {
                Ok(mut resp) => {
                    restore_original_question(&mut resp, &fqdn, question);
                    if resp.rcode() != 3 {
                        return Ok(resp);
                    }
                    if name_error.is_none() || fqdn == question.name {
                        name_error = Some(resp);
                    }
                }
                Err(e) => last_err = Some(msg(format!("{fqdn}: {e}"))),
            }
        }
        match (name_error, last_err) {
            (Some(resp), _) => Ok(resp),
            (None, Some(e)) => Err(e),
            (None, None) => Err(msg("dhcp: missing name candidates")),
        }
    }

    /// Cached DHCP discovery (dhcp.go fetch/shouldRefresh):
    /// success cached DHCPTTL (1h), failure retried after
    /// DHCPTimeout (5s).
    async fn dhcp_state(self: &Arc<Self>, interface: Option<&str>) -> Result<DhcpState, CoreError> {
        let key = interface.unwrap_or_default().to_string();
        if let Some(state) = self.dns_state.dhcp.lock().unwrap().get(&key).cloned() {
            let age = state.updated_at.elapsed();
            match &state.error {
                None if age < DHCP_TTL => return Ok(state),
                Some(error) if age < DHCP_TIMEOUT => return Err(msg(error.clone())),
                _ => {}
            }
        }
        let result = self.dhcp_discover(interface).await;
        let state = match &result {
            Ok(state) => state.clone(),
            Err(e) => DhcpState {
                updated_at: Instant::now(),
                servers: Vec::new(),
                search: Vec::new(),
                error: Some(e.to_string()),
            },
        };
        self.dns_state
            .dhcp
            .lock()
            .unwrap()
            .insert(key, state.clone());
        result.map(|_| state)
    }

    /// One DISCOVER/OFFER round (dhcp.go fetchInterface +
    /// fetchServers0 + recreateServersLocked).
    async fn dhcp_discover(
        self: &Arc<Self>,
        interface: Option<&str>,
    ) -> Result<DhcpState, CoreError> {
        let interfaces = list_interfaces();
        let iface = match interface {
            Some(name) => {
                let found = interfaces.iter().find(|i| i.name == name).ok_or_else(|| {
                    msg(format!(
                        "prepare interface: interface {name} not found (enumeration via /sys/class/net; dhcp needs Linux/Android)"
                    ))
                })?;
                if found.flags & IFF_UP == 0 {
                    return Err(msg(format!("prepare interface: interface {name} is down")));
                }
                found.clone()
            }
            None => {
                // Official auto mode needs the interface monitor
                // (route.auto_detect_interface) and refuses
                // cellular defaults on platform interfaces. Here:
                // host-pushed default interface, else the
                // default-route interface.
                let pushed = common::default_interface().name;
                let name = if !pushed.is_empty() {
                    Some(pushed)
                } else {
                    default_route_interface()
                }
                .ok_or_else(|| {
                    msg("prepare interface: missing monitor for auto DHCP, set route.auto_detect_interface")
                })?;
                if common::host_interfaces()
                    .iter()
                    .any(|i| i.name == name && i.interface_type == "cellular")
                {
                    return Err(msg("prepare interface: interface is cellular"));
                }
                interfaces
                    .iter()
                    .find(|i| i.name == name)
                    .cloned()
                    .ok_or_else(|| {
                        msg(format!(
                            "prepare interface: missing default interface {name}"
                        ))
                    })?
            }
        };
        let mac = iface.mac.ok_or_else(|| {
            msg(format!(
                "dhcp: interface {} has no MAC address for DISCOVER",
                iface.name
            ))
        })?;
        self.log_tagged(
            common::LogLevel::Info,
            "dns",
            format!("dhcp: query DNS servers on {}", iface.name),
        );
        // Bind :68 bound to the interface, SO_REUSEADDR, retry
        // EADDRINUSE 5x1s (dhcp.go fetchServers0). Linux/Android
        // bind the broadcast address.
        let bind_addr: SocketAddr = if cfg!(any(target_os = "linux", target_os = "android")) {
            "255.255.255.255:68".parse().unwrap()
        } else {
            "0.0.0.0:68".parse().unwrap()
        };
        let dialer = common::DialerOptions {
            bind_interface: Some(iface.name.clone()),
            reuse_addr: true,
            ..Default::default()
        };
        let mut socket = None;
        let mut last_err = None;
        for attempt in 0..5 {
            match common::with_dialer_options(dialer.clone(), common::bind_udp(bind_addr)).await {
                Ok(bound) => {
                    socket = Some(bound);
                    break;
                }
                Err(e) => {
                    let in_use = e.kind() == std::io::ErrorKind::AddrInUse;
                    last_err = Some(e);
                    if !in_use || attempt == 4 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
        let socket = socket.ok_or_else(|| {
            msg(format!(
                "dhcp: bind {bind_addr} on {}: {}",
                iface.name,
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown".into())
            ))
        })?;
        socket
            .set_broadcast(true)
            .map_err(|e| msg(format!("dhcp: set broadcast: {e}")))?;
        let xid = dhcp_xid();
        let discovery = build_dhcp_discovery(mac, xid);
        socket
            .send_to(&discovery, "255.255.255.255:67")
            .await
            .map_err(|e| msg(format!("dhcp: send DISCOVER: {e}")))?;
        let deadline = Instant::now() + DHCP_TIMEOUT;
        let mut buf = vec![0u8; 1500];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(msg("dhcp: fetch DNS servers timeout"));
            }
            let (n, _src) = tokio::time::timeout(remaining, socket.recv_from(&mut buf))
                .await
                .map_err(|_| msg("dhcp: fetch DNS servers timeout"))?
                .map_err(|e| msg(format!("dhcp: read response: {e}")))?;
            match parse_dhcp_offer(&buf[..n], xid) {
                DhcpParse::Offer { servers, search } => {
                    if servers.is_empty() {
                        return Err(msg("dhcp: empty DNS servers response"));
                    }
                    self.log_tagged(
                        common::LogLevel::Info,
                        "dns",
                        format!(
                            "dhcp: updated DNS servers from {}: [{}], search: [{}]",
                            iface.name,
                            servers
                                .iter()
                                .map(|s| format!("{s}:53"))
                                .collect::<Vec<_>>()
                                .join(","),
                            search.join(",")
                        ),
                    );
                    return Ok(DhcpState {
                        updated_at: Instant::now(),
                        servers,
                        search,
                        error: None,
                    });
                }
                // Not an OFFER for our transaction: keep waiting
                // (dhcp.go fetchServersResponse).
                DhcpParse::Ignore => continue,
                DhcpParse::Invalid(e) => {
                    return Err(msg(format!("dhcp: parse DHCP response: {e}")))
                }
            }
        }
    }

    /// UDP DNS exchange through a detour outbound (dhcp server
    /// transports use the local dialer, detour included).
    fn udp_exchange_detour<'a>(
        self: &'a Arc<Self>,
        detour: &'a str,
        addr: SocketAddr,
        query: &'a Message,
        timeout: Duration,
        inbound: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Message, CoreError>> + Send + 'a>>
    {
        Box::pin(self.udp_exchange_detour_inner(detour, addr, query, timeout, inbound))
    }

    async fn udp_exchange_detour_inner(
        self: &Arc<Self>,
        detour: &str,
        addr: SocketAddr,
        query: &Message,
        timeout: Duration,
        inbound: &str,
    ) -> Result<Message, CoreError> {
        let leaf = self.resolve_group_network(detour, 0, "udp")?;
        async {
            let dst = common::UdpAddr::new(addr.ip().to_string(), addr.port());
            let conn = Box::pin(self.listen_packet_leaf(&leaf, &dst, inbound, 0)).await?;
            conn.send_to(&query.encode(), &dst).await?;
            let deadline = Instant::now() + timeout.saturating_sub(Duration::from_millis(50));
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(msg("dns: udp timeout"));
                }
                let (_src, payload) = tokio::time::timeout(remaining, conn.recv_from())
                    .await
                    .map_err(|_| msg("dns: udp timeout"))??;
                if let Ok(resp) = Message::decode(&payload) {
                    if resp.id == query.id {
                        return Ok(resp);
                    }
                }
            }
        }
        .await
    }

    // ---- mdns (dns/transport/mdns) ----

    async fn exchange_mdns(
        self: &Arc<Self>,
        query: &Message,
        interface_names: &[String],
    ) -> Result<Message, CoreError> {
        let targets = self
            .mdns_targets(interface_names)
            .map_err(|e| msg(format!("mdns: prepare interfaces: {e}")))?;
        self.mdns_exchange_targets(query, &targets).await
    }

    fn mdns_targets(&self, interface_names: &[String]) -> Result<Vec<MdnsTarget>, CoreError> {
        let interfaces = list_interfaces();
        let mut chosen: Vec<NetInterface> = Vec::new();
        if !interface_names.is_empty() {
            for name in interface_names {
                match interfaces.iter().find(|i| &i.name == name) {
                    Some(iface) if mdns_usable(iface) => chosen.push(iface.clone()),
                    Some(_) => self.log_tagged(
                        common::LogLevel::Warn,
                        "dns",
                        format!("mdns: interface {name} is not usable"),
                    ),
                    None if interfaces.is_empty() => {
                        // No enumeration on this platform: try the
                        // named interface for both families; socket
                        // binding errors explicitly if unsupported.
                        chosen.push(NetInterface {
                            name: name.clone(),
                            mac: None,
                            flags: IFF_UP | IFF_BROADCAST | IFF_MULTICAST,
                            v6_prefixes: Vec::new(),
                        });
                    }
                    None => self.log_tagged(
                        common::LogLevel::Warn,
                        "dns",
                        format!("mdns: interface {name} not found"),
                    ),
                }
            }
        } else {
            // Official: usable, non-point-to-point, excluding the
            // tun interfaces the monitor reports as ours.
            let tun_names: Vec<&str> = self
                .options
                .inbounds
                .iter()
                .filter_map(|inbound| match &inbound.kind {
                    option::InboundKind::Tun(tun) => tun.interface_name.as_deref(),
                    _ => None,
                })
                .collect();
            chosen = interfaces
                .into_iter()
                .filter(|iface| {
                    mdns_usable(iface)
                        && iface.flags & IFF_POINTOPOINT == 0
                        && !tun_names.contains(&iface.name.as_str())
                })
                .collect();
        }
        if chosen.is_empty() {
            return Err(msg("mdns: missing usable interface"));
        }
        let mut targets = Vec::new();
        for iface in chosen {
            // interfaceFamilies: official derives from interface
            // addresses; here IPv4 from the broadcast flag (no
            // getifaddrs), IPv6 from /proc/net/if_inet6. A named
            // interface without enumeration data tries both.
            let supports4 = iface.flags & IFF_BROADCAST != 0;
            let supports6 = !iface.v6_prefixes.is_empty()
                || (iface.mac.is_none() && interface_names.contains(&iface.name));
            if supports4 {
                targets.push(MdnsTarget {
                    iface: iface.name.clone(),
                    family: 4,
                    dest: SocketAddr::new(IpAddr::from([224, 0, 0, 251]), MDNS_PORT),
                    v6_prefixes: Vec::new(),
                });
            }
            if supports6 {
                targets.push(MdnsTarget {
                    iface: iface.name.clone(),
                    family: 6,
                    dest: SocketAddr::new(IpAddr::V6("ff02::fb".parse().unwrap()), MDNS_PORT),
                    v6_prefixes: iface.v6_prefixes.clone(),
                });
            }
        }
        if targets.is_empty() {
            return Err(msg("missing usable mDNS interfaces"));
        }
        Ok(targets)
    }

    /// Fan the query out to all targets in parallel, merge
    /// answers for MDNS_TIMEOUT (mdns.go Exchange).
    async fn mdns_exchange_targets(
        self: &Arc<Self>,
        query: &Message,
        targets: &[MdnsTarget],
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        // makeQueryMessage: bare question, cache-flush bit
        // stripped, id 0, no RD/EDNS.
        let mut request = Message::query(0, &question.name, question.qtype);
        request.flags = 0;
        request.questions[0].qclass = question.qclass & 0x7fff;
        let raw = request.encode();
        let mut handles = Vec::new();
        for target in targets {
            let target = target.clone();
            let raw = raw.clone();
            let question = question.clone();
            handles.push(tokio::spawn(async move {
                mdns_exchange_target(&target, &raw, &question).await
            }));
        }
        let mut response = mdns_new_response(query);
        let mut seen: std::collections::HashSet<String> = Default::default();
        let mut completed = 0usize;
        let mut errors: Vec<String> = Vec::new();
        for handle in handles {
            match handle.await {
                Ok(Ok(partial)) => {
                    completed += 1;
                    mdns_merge(&mut response, partial, &mut seen);
                }
                Ok(Err(e)) => errors.push(e.to_string()),
                Err(e) => errors.push(format!("mdns: exchange task failed: {e}")),
            }
        }
        if !response.answers.is_empty()
            || !response.authority.is_empty()
            || !response.additional.is_empty()
        {
            return Ok(response);
        }
        if completed == 0 {
            return Err(msg(errors.join("; ")));
        }
        Ok(response)
    }

    // ---- query-only ECH (common/tls/ech.go) ----

    /// Fetch the ECHConfigList for `query_name` from its DNS
    /// HTTPS record, cached until the record TTL expires
    /// (ech.go loadECHConfigList + echClientState). Resolver
    /// selection mirrors common/dialer.NewDNSQueryOptions with
    /// newDialer=true: outbound domain_resolver, else
    /// route.default_domain_resolver, else the single/default
    /// transport, else an explicit missing-resolver error.
    pub async fn fetch_ech_config_list(
        self: &Arc<Self>,
        query_name: &str,
        resolver: Option<&option::DomainResolver>,
        inbound: &str,
    ) -> Result<Vec<u8>, CoreError> {
        let name = query_name.trim_end_matches('.').to_string();
        if let Some((expiry, cached)) = self
            .dns_state
            .ech
            .lock()
            .unwrap()
            .get(&name.to_ascii_lowercase())
            .cloned()
        {
            if expiry > Instant::now() {
                return Ok(cached);
            }
        }
        let effective = resolver.filter(|r| r.server_tag().is_some()).or_else(|| {
            self.options
                .route
                .default_domain_resolver
                .as_ref()
                .filter(|r| r.server_tag().is_some())
        });
        if effective.is_none() && self.options.dns.servers.len() >= 2 {
            return Err(msg(format!(
                "fetch ECH config list for {name}: ECH config query requires `domain_resolver` or `route.default_domain_resolver`"
            )));
        }
        let query = Message::query(rand_id(), &name, TYPE_HTTPS);
        let ctx = QueryCtx {
            server: effective.and_then(|r| r.server_tag()),
            disable_cache: effective.is_some_and(|r| r.disable_cache),
            rewrite_ttl: effective.and_then(|r| r.rewrite_ttl),
            client_subnet: effective.and_then(|r| r.client_subnet.clone()),
            disable_optimistic_cache: effective.is_some_and(|r| r.disable_optimistic_cache),
            // DomainResolveOptions timeout: 0 inherits the
            // dns timeout, negative expires immediately
            // (dns/client.go exchange timeout handling).
            timeout: effective
                .and_then(|r| r.timeout.as_deref())
                .and_then(parse_signed_timeout)
                .and_then(|(negative, magnitude)| {
                    if negative {
                        Some(Duration::ZERO)
                    } else if magnitude.is_zero() {
                        None
                    } else {
                        Some(magnitude)
                    }
                }),
            ..QueryCtx::basic(inbound)
        };
        let response = Box::pin(self.dns_exchange_ctx(&query, &ctx))
            .await
            .map_err(|e| msg(format!("fetch ECH config list for {name}: {e}")))?;
        if response.rcode() != 0 {
            return Err(msg(format!(
                "fetch ECH config list for {name}: {}",
                rcode_name(response.rcode())
            )));
        }
        for record in &response.answers {
            if record.rtype != TYPE_HTTPS {
                continue;
            }
            if let Some(ech) = parse_svcb_ech(&record.rdata) {
                if !ech.is_empty() {
                    self.dns_state.ech.lock().unwrap().insert(
                        name.to_ascii_lowercase(),
                        (
                            Instant::now() + Duration::from_secs(record.ttl as u64),
                            ech.clone(),
                        ),
                    );
                    return Ok(ech);
                }
            }
        }
        Err(msg(format!(
            "no ECH config found in DNS records for {name}"
        )))
    }

    /// The outbound's domain_resolver (dialer options), for the
    /// ECH query handler installed around dial_leaf.
    pub(crate) fn domain_resolver_for(&self, tag: &str) -> Option<option::DomainResolver> {
        let mut outbound = self
            .options
            .outbounds
            .iter()
            .find(|o| o.tag == tag)
            .cloned()
            .or_else(|| self.dynamic.lock().unwrap().get(tag).cloned())?;
        option::outbound_domain_resolver_mut(&mut outbound.kind).and_then(|slot| slot.clone())
    }

    /// ECH DNS-HTTPS query handler bound to this engine and the
    /// leaf outbound's domain_resolver (transport::tls hook).
    pub(crate) fn ech_config_query_handler(
        self: &Arc<Self>,
        tag: &str,
    ) -> transport::tls::EchConfigQuery {
        let engine = self.clone();
        let resolver = self.domain_resolver_for(tag);
        Arc::new(move |query_name: String| {
            let engine = engine.clone();
            let resolver = resolver.clone();
            Box::pin(async move {
                engine
                    .fetch_ech_config_list(&query_name, resolver.as_ref(), "")
                    .await
            })
        })
    }
}

fn validate_question_name(name: &str) -> Result<(), CoreError> {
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
fn dhcp_name_list(search: &[String], name: &str) -> Vec<String> {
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
fn restore_original_question(response: &mut Message, fqdn: &str, question: &Question) {
    response.questions = vec![question.clone()];
    for record in &mut response.answers {
        if record.name.eq_ignore_ascii_case(fqdn) {
            record.name = question.name.clone();
        }
    }
}

fn dhcp_xid() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    (nanos ^ (nanos >> 32) ^ std::process::id() as u64) as u32
}

/// DHCPDISCOVER (RFC 2131 + insomniacslk/dhcp NewDiscovery with
/// broadcast flag and requested options domain-name (15),
/// domain-name-server (6), domain-search (119)).
fn build_dhcp_discovery(mac: [u8; 6], xid: u32) -> Vec<u8> {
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

enum DhcpParse {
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
fn parse_dhcp_offer(packet: &[u8], xid: u32) -> DhcpParse {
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
    let mut message_type = None;
    let mut servers = Vec::new();
    let mut domain_name = String::new();
    let mut search: Vec<String> = Vec::new();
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
            119 => search = decode_domain_search_list(packet, pos, len),
            _ => {}
        }
        pos += len;
    }
    if message_type != Some(2) {
        return DhcpParse::Ignore; // expected OFFER
    }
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

/// RFC 3397 domain search list: concatenated compressed domain
/// names inside the option value (pointers are packet offsets).
fn decode_domain_search_list(packet: &[u8], start: usize, len: usize) -> Vec<String> {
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
struct MdnsTarget {
    iface: String,
    family: u8,
    dest: SocketAddr,
    v6_prefixes: Vec<(Ipv6Addr, u8)>,
}

/// mdns.go isUsableInterface: up + multicast + not loopback.
fn mdns_usable(iface: &NetInterface) -> bool {
    iface.flags & IFF_UP != 0 && iface.flags & IFF_MULTICAST != 0 && iface.flags & IFF_LOOPBACK == 0
}

/// mdns.go newResponse: authoritative success, original id and
/// question (cache-flush bit stripped).
fn mdns_new_response(query: &Message) -> Message {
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
fn mdns_merge(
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
async fn mdns_exchange_target(
    target: &MdnsTarget,
    raw_query: &[u8],
    question: &Question,
) -> Result<Message, CoreError> {
    let bind_addr: SocketAddr = if target.family == 6 {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let dialer = common::DialerOptions {
        bind_interface: Some(target.iface.clone()),
        ..Default::default()
    };
    let socket = common::with_dialer_options(dialer, common::bind_udp(bind_addr))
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

/// mdns.go validSource: port 5353, family match, and for IPv6
/// the source inside one of the interface prefixes (IPv4 prefix
/// containment is a stated deviation: no getifaddrs).
fn mdns_valid_source(src: SocketAddr, target: &MdnsTarget) -> bool {
    if src.port() != MDNS_PORT {
        return false;
    }
    match (target.family, src.ip()) {
        (4, IpAddr::V4(_)) => true,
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
fn mdns_valid_response(response: &Message, question: &Question) -> bool {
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
fn parse_svcb_ech(rdata: &[u8]) -> Option<Vec<u8>> {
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

fn rcode_name(rcode: u16) -> String {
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
fn fixed_ip_response(query: &Message, addrs: &[IpAddr], ttl: u32) -> Message {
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
fn hosts_paths(path: &[String]) -> Vec<String> {
    if path.is_empty() {
        vec![default_hosts_path()]
    } else {
        path.iter().map(|path| expand_env_path(path)).collect()
    }
}

impl Engine {
    /// Tags of DNS servers whose PreferredDomain(domain) is
    /// true (adapter.DNSTransportWithPreferredDomain: mdns
    /// local zones, local neighbor_domain suffixes, hosts
    /// predefined names), for the route `preferred_by`
    /// condition (route/rule/rule_item_preferred_by_dns.go).
    pub fn dns_preferred_by(&self, domain: &str) -> Vec<String> {
        let canonical = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut tags = Vec::new();
        for server in &self.options.dns.servers {
            let preferred = match &server.kind {
                DnsServerKind::Mdns { .. } => mdns_is_local_domain(&canonical),
                // local PreferredDomain (local_preferred.go):
                // system hosts hit, neighbor suffix, or an
                // mDNS local zone.
                DnsServerKind::Local {
                    neighbor_domain, ..
                } => {
                    mdns_is_local_domain(&canonical)
                        || !self
                            .dns_state
                            .hosts_lookup(&default_hosts_path(), &canonical)
                            .is_empty()
                        || neighbor_domain.iter().any(|suffix| {
                            let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
                            canonical.ends_with(&suffix)
                                && (suffix.starts_with('.')
                                    || canonical.len() == suffix.len()
                                    || canonical[..canonical.len() - suffix.len()].ends_with('.'))
                        })
                }
                // hosts PreferredDomain (hosts.go): predefined
                // (addresses or alias) or a hosts-file hit.
                DnsServerKind::Hosts { path, predefined } => {
                    predefined.iter().any(|(name, _)| {
                        name.trim_end_matches('.').eq_ignore_ascii_case(&canonical)
                    }) || hosts_paths(path)
                        .iter()
                        .any(|file| !self.dns_state.hosts_lookup(file, &canonical).is_empty())
                }
                _ => false,
            };
            if preferred {
                tags.push(server.tag.clone());
            }
        }
        tags
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakeip_allocation_wraps_inside_range_and_evicts() {
        // Stage-1 D25 (fakeip store.go addressPool + official
        // store_test.go): /29 usable .2-.6 (.0 network, .1
        // reserved, .7 broadcast never allocated), wrap
        // returns to .2 evicting its owner, domains are
        // case-normalized.
        let mut state = FakeIpState::default();
        let base = u32::from(Ipv4Addr::new(198, 18, 0, 0)) as u128;
        let a = state.allocate("a.test", TYPE_A, base, 29, 32);
        let b = state.allocate("B.Test", TYPE_A, base, 29, 32);
        assert_eq!(a, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)));
        assert_eq!(b, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 3)));
        for (domain, last) in [("c.test", 4), ("d.test", 5), ("e.test", 6)] {
            assert_eq!(
                state.allocate(domain, TYPE_A, base, 29, 32),
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, last))
            );
        }
        // Existing mapping is stable across case.
        assert_eq!(state.allocate("b.TEST.", TYPE_A, base, 29, 32), b);
        assert_eq!(state.by_ip.get(&b).map(String::as_str), Some("b.test"));
        let f = state.allocate("f.test", TYPE_A, base, 29, 32);
        assert_eq!(f, a, "wrap returns to network+2, never broadcast");
        assert_eq!(state.by_ip.get(&f).map(String::as_str), Some("f.test"));
        assert!(!state
            .by_domain
            .contains_key(&("a.test".to_string(), TYPE_A)));
    }

    #[test]
    fn fakeip_no_mapping_cap_and_flush_restart() {
        // Stage-1 D25: no mapping cap (fakeip/store.go);
        // flush (store.Reset) restarts allocation at
        // network+2.
        let mut state = FakeIpState::default();
        let base = u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0));
        let first = state.allocate("d0.test", TYPE_AAAA, base, 111, 128);
        for index in 1..=65_536usize {
            state.allocate(&format!("d{index}.test"), TYPE_AAAA, base, 111, 128);
        }
        assert_eq!(state.by_domain.len(), 65_537);
        assert!(state
            .by_domain
            .contains_key(&("d0.test".to_string(), TYPE_AAAA)));
        assert_ne!(first, IpAddr::V6(Ipv6Addr::from(base)));

        let dns_state = DnsState::new();
        let base4 = u32::from(Ipv4Addr::new(198, 18, 0, 0)) as u128;
        {
            let mut fakeip = dns_state.fakeip.lock().unwrap();
            fakeip.allocate("a.test", TYPE_A, base4, 15, 32);
            fakeip.allocate("b.test", TYPE_A, base4, 15, 32);
        }
        dns_state.flush_fakeip();
        let mut fakeip = dns_state.fakeip.lock().unwrap();
        assert_eq!(
            fakeip.allocate("c.test", TYPE_A, base4, 15, 32),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))
        );
    }

    #[test]
    fn hosts_file_parse_and_hot_reload() {
        // Stage-1 D26 (hosts_file.go): comments/aliases,
        // 5s cache window, mtime+size reload after it.
        let dir = std::env::temp_dir().join(format!("netlab-hosts-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts");
        std::fs::write(
            &path,
            "# comment\n192.0.2.1 Example.Test alias.test # inline\n2001:db8::1 example.test\nnot-an-ip ignored.test\n",
        )
        .unwrap();
        let path = path.to_string_lossy().to_string();
        let state = DnsState::new();
        assert_eq!(
            state.hosts_lookup(&path, "EXAMPLE.test."),
            vec![
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(state.hosts_lookup(&path, "alias.test").len(), 1);
        assert!(state.hosts_lookup(&path, "missing.test").is_empty());
        // Inside the cache window the old table is served.
        std::fs::write(&path, "192.0.2.99 example.test\n").unwrap();
        assert_eq!(
            state.hosts_lookup(&path, "example.test"),
            vec![
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap()
            ]
        );
        // Past the window a changed file (size differs) is
        // re-read.
        state.hosts.lock().unwrap().get_mut(&path).unwrap().expire = Instant::now();
        assert_eq!(
            state.hosts_lookup(&path, "example.test"),
            vec!["192.0.2.99".parse::<IpAddr>().unwrap()]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolv_conf_parse() {
        // Stage-1 D27 (systemconfig source_resolv.go).
        let config = parse_resolv_conf(
            "# comment\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nnameserver 198.51.100.53\nnameserver 203.0.113.53\nsearch corp.example example\n options timeout:3 attempts:4 rotate use-vc\n",
        );
        assert_eq!(config.servers.len(), 3, "nameservers cap at 3");
        assert_eq!(config.search, vec!["corp.example", "example"]);
        assert_eq!(config.timeout, Duration::from_secs(3));
        assert_eq!(config.attempts, 4);
        assert!(config.rotate && config.use_tcp && !config.systemd_resolved);
        let resolved = parse_resolv_conf("nameserver 127.0.0.53\n");
        assert!(resolved.systemd_resolved);
        let empty = parse_resolv_conf("");
        assert_eq!(empty.servers.len(), 2, "loopback defaults");
        assert_eq!(empty.timeout, Duration::from_secs(5));
        assert_eq!(empty.attempts, 2);
    }

    #[test]
    fn wire_roundtrip_and_compression() {
        let mut resp = Message::query(0x1234, "example.com", TYPE_A);
        resp.flags = 0x8180;
        resp.answers
            .push(Record::a("example.com", 300, Ipv4Addr::new(1, 2, 3, 4)));
        let decoded = Message::decode(&resp.encode()).unwrap();
        assert_eq!(decoded.id, 0x1234);
        assert_eq!(
            decoded.answers[0].ip(),
            Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
        );
        // Compressed answer name pointer to question.
        let mut raw = resp.encode();
        let qlen = 12 + 13 + 4;
        raw.truncate(qlen);
        raw[6..8].copy_from_slice(&1u16.to_be_bytes());
        raw.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 5, 6, 7, 8]);
        let decoded = Message::decode(&raw).unwrap();
        assert_eq!(decoded.answers[0].name, "example.com");
        assert_eq!(decoded.answers[0].ttl, 300);
    }

    #[test]
    fn predefined_record_parse() {
        let rr = parse_record_line("example.com. 300 IN A 1.2.3.4", "x.test").unwrap();
        assert_eq!(rr.ttl, 300);
        assert_eq!(rr.ip(), Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
    }
    #[test]
    fn dhcp_discovery_and_offer_parse() {
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let discovery = build_dhcp_discovery(mac, 0xdeadbeef);
        assert_eq!(discovery[0], 1);
        assert_eq!(&discovery[28..34], &mac);
        assert_eq!(&discovery[236..240], &[99, 130, 83, 99]);
        // OFFER: dns 192.168.1.1 + 8.8.8.8, domain lan, search
        // list corp.example + lan (second via compression pointer
        // into the first search name is overkill; plain labels).
        let mut offer = vec![0u8; 236];
        offer[0] = 2;
        offer[1] = 1;
        offer[2] = 6;
        offer[4..8].copy_from_slice(&0xdeadbeefu32.to_be_bytes());
        offer[28..34].copy_from_slice(&mac);
        offer.extend_from_slice(&[99, 130, 83, 99]);
        offer.extend_from_slice(&[53, 1, 2]);
        offer.extend_from_slice(&[6, 8, 192, 168, 1, 1, 8, 8, 8, 8]);
        offer.extend_from_slice(&[15, 3]);
        offer.extend_from_slice(b"lan");
        let mut search = Vec::new();
        encode_name(&mut search, "corp.example");
        encode_name(&mut search, "lan");
        offer.push(119);
        offer.push(search.len() as u8);
        offer.extend_from_slice(&search);
        offer.push(255);
        match parse_dhcp_offer(&offer, 0xdeadbeef) {
            DhcpParse::Offer { servers, search } => {
                assert_eq!(
                    servers,
                    vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
                );
                // Option 119 wins over option 15.
                assert_eq!(search, vec!["corp.example", "lan"]);
            }
            _ => panic!("expected offer"),
        }
        // Wrong transaction id and non-OFFER are ignored.
        assert!(matches!(
            parse_dhcp_offer(&offer, 0x1234),
            DhcpParse::Ignore
        ));
        let mut ack = offer.clone();
        ack[242] = 5; // message type ACK
        assert!(matches!(
            parse_dhcp_offer(&ack, 0xdeadbeef),
            DhcpParse::Ignore
        ));
        // Domain-name fallback when no search list.
        let mut bare = offer.clone();
        // strip the 119 option: rebuild without it
        bare.truncate(240);
        bare.extend_from_slice(&[53, 1, 2]);
        bare.extend_from_slice(&[6, 4, 10, 0, 0, 1]);
        bare.extend_from_slice(&[15, 11]);
        bare.extend_from_slice(b"home.lan   ");
        bare.push(255);
        match parse_dhcp_offer(&bare, 0xdeadbeef) {
            DhcpParse::Offer { servers, search } => {
                assert_eq!(servers, vec![Ipv4Addr::new(10, 0, 0, 1)]);
                assert_eq!(search, vec!["home.lan"]);
            }
            _ => panic!("expected offer"),
        }
    }

    #[test]
    fn dhcp_name_list_search_expansion() {
        let search = vec!["corp.example".to_string(), "lan".to_string()];
        assert_eq!(
            dhcp_name_list(&search, "printer"),
            vec!["printer.corp.example", "printer.lan", "printer"]
        );
        assert_eq!(
            dhcp_name_list(&search, "host.example.com"),
            vec!["host.example.com"]
        );
        assert!(validate_question_name("x.onion").is_err());
        assert!(validate_question_name("example.com").is_ok());
    }

    #[test]
    fn mdns_merge_and_validation() {
        let query = Message::query(7, "printer.local", TYPE_A);
        let mut response = mdns_new_response(&query);
        assert_eq!(response.id, 7);
        assert_eq!(response.flags & 0x8400, 0x8400);
        let mut partial = mdns_new_response(&query);
        partial.answers.push(Record::a(
            "printer.local",
            120,
            Ipv4Addr::new(192, 168, 1, 9),
        ));
        let mut seen = std::collections::HashSet::new();
        mdns_merge(&mut response, partial.clone(), &mut seen);
        mdns_merge(&mut response, partial, &mut seen);
        assert_eq!(response.answers.len(), 1);
        assert!(mdns_valid_response(&response, &query.questions[0]));
        let mut wrong = response.clone();
        wrong.flags = 0x0400; // no QR
        assert!(!mdns_valid_response(&wrong, &query.questions[0]));
        let target4 = MdnsTarget {
            iface: "eth0".into(),
            family: 4,
            dest: "224.0.0.251:5353".parse().unwrap(),
            v6_prefixes: Vec::new(),
        };
        assert!(mdns_valid_source(
            "192.168.1.9:5353".parse().unwrap(),
            &target4
        ));
        assert!(!mdns_valid_source(
            "192.168.1.9:53".parse().unwrap(),
            &target4
        ));
        let target6 = MdnsTarget {
            iface: "eth0".into(),
            family: 6,
            dest: "[ff02::fb]:5353".parse().unwrap(),
            v6_prefixes: vec![("fe80::".parse().unwrap(), 64)],
        };
        assert!(mdns_valid_source(
            "[fe80::1]:5353".parse().unwrap(),
            &target6
        ));
        assert!(!mdns_valid_source(
            "[2001:db8::1]:5353".parse().unwrap(),
            &target6
        ));
    }

    #[tokio::test]
    async fn mdns_exchange_target_loopback() {
        // Fake responder on 127.0.0.1:5353 (source port must be
        // 5353 per validSource). Skip if the port is taken.
        let Ok(responder) = tokio::net::UdpSocket::bind("127.0.0.1:5353").await else {
            return;
        };
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let (n, src) = responder.recv_from(&mut buf).await.unwrap();
            let query = Message::decode(&buf[..n]).unwrap();
            assert_eq!(query.id, 0);
            let mut resp = query.response_to(0);
            resp.flags = 0x8400;
            resp.answers.push(Record::a(
                "printer.local",
                120,
                Ipv4Addr::new(192, 168, 1, 9),
            ));
            responder.send_to(&resp.encode(), src).await.unwrap();
        });
        let target = MdnsTarget {
            iface: "lo".into(),
            family: 4,
            dest: "127.0.0.1:5353".parse().unwrap(),
            v6_prefixes: Vec::new(),
        };
        let question = Question {
            name: "printer.local".into(),
            qtype: TYPE_A,
            qclass: 1,
        };
        let mut request = Message::query(0, "printer.local", TYPE_A);
        request.flags = 0;
        let response = mdns_exchange_target(&target, &request.encode(), &question)
            .await
            .unwrap();
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].ip(),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)))
        );
        task.await.unwrap();
    }

    #[test]
    fn mdns_local_domain_zones() {
        assert!(mdns_is_local_domain("printer.local"));
        assert!(mdns_is_local_domain("LOCAL."));
        assert!(mdns_is_local_domain("1.254.169.in-addr.arpa"));
        assert!(mdns_is_local_domain("a.b.e.f.ip6.arpa"));
        assert!(!mdns_is_local_domain("example.com"));
        assert!(!mdns_is_local_domain("notlocal"));
    }

    #[test]
    fn svcb_ech_param_parse() {
        // HTTPS rdata: priority 1, target ".", alpn=h2, ipv4hint,
        // ech=<list>.
        let ech_list = [0u8, 4, 0xfe, 0x0d, 0, 0];
        let mut rdata = vec![0, 1, 0];
        // SvcParams in increasing key order (RFC 9460 §2.2):
        // alpn (1) = "h2", ipv4hint (4), ech (5).
        rdata.extend_from_slice(&[0, 1, 0, 3, 2]);
        rdata.extend_from_slice(b"h2");
        rdata.extend_from_slice(&[0, 4, 0, 4, 192, 0, 2, 1]);
        rdata.extend_from_slice(&[0, 5, 0, ech_list.len() as u8]);
        rdata.extend_from_slice(&ech_list);
        assert_eq!(parse_svcb_ech(&rdata).unwrap(), ech_list.to_vec());
        // AliasMode and missing ech param.
        assert!(parse_svcb_ech(&[0, 0, 0]).is_none());
        assert!(parse_svcb_ech(&[0, 1, 0, 0, 1, 0, 0]).is_none());
        assert!(parse_svcb_ech(&[0, 1]).is_none());
    }

    #[test]
    fn ecs_bare_ip_is_host_prefix() {
        // Stage-1 D21: bare client_subnet IP encodes /32 or
        // /128 (badoption.Prefixable), explicit CIDR unchanged.
        assert_eq!(
            ecs_option("1.2.3.4").unwrap(),
            vec![0, 1, 32, 0, 1, 2, 3, 4]
        );
        let v6 = ecs_option("2001:db8::1").unwrap();
        assert_eq!(&v6[..4], &[0, 2, 128, 0]);
        assert_eq!(v6.len(), 4 + 16);
        assert_eq!(
            ecs_option("1.2.3.0/24").unwrap(),
            vec![0, 1, 24, 0, 1, 2, 3]
        );
    }

    #[test]
    fn extended_rcode_roundtrip_with_edns() {
        // Stage-1 D23: rcode > 0xF rides the OPT extended
        // byte when the query carried EDNS.
        let mut query = Message::query(7, "example.com", TYPE_A);
        query.edns = Some(Edns {
            udp_size: 1232,
            ..Default::default()
        });
        let decoded = Message::decode(&query.response_to(23).encode()).unwrap();
        assert_eq!(decoded.rcode(), 23);
        // Without EDNS only the low 4 bits exist on the wire;
        // the reject path downgrades to REFUSED before this.
        let plain = Message::query(7, "example.com", TYPE_A);
        let decoded = Message::decode(&plain.response_to(5).encode()).unwrap();
        assert_eq!(decoded.rcode(), 5);
        assert!(decoded.edns.is_none());
    }

    #[test]
    fn signed_timeout_parsing() {
        // Stage-1 D10: negative parses as negative, zero is
        // not negative (0 means the 10s default upstream).
        assert_eq!(
            parse_signed_timeout("-5s"),
            Some((true, Duration::from_secs(5)))
        );
        assert_eq!(parse_signed_timeout("0s"), Some((false, Duration::ZERO)));
        assert_eq!(parse_signed_timeout("-0s"), Some((false, Duration::ZERO)));
        assert_eq!(parse_signed_timeout("bogus"), None);
    }

    fn test_key(transport: &str, name: &str) -> CacheKey {
        CacheKey {
            transport: transport.into(),
            name: name.into(),
            qtype: TYPE_A,
            qclass: 1,
            client_subnet: None,
            environment: 0,
        }
    }

    fn a_response(name: &str, ttl: u32, ips: &[(u8, u8, u8, u8)]) -> Message {
        let mut resp = Message::query(1, name, TYPE_A).response_to(0);
        for ip in ips {
            resp.answers
                .push(Record::a(name, ttl, Ipv4Addr::new(ip.0, ip.1, ip.2, ip.3)));
        }
        resp
    }

    #[test]
    fn cache_key_components_and_persistent_form() {
        // Stage-1 D13/D14: transport tag, qclass, ECS and
        // environment all split entries.
        let base = test_key("a", "example.com");
        let mut other = base.clone();
        other.transport = "b".into();
        assert_ne!(base, other);
        let mut other = base.clone();
        other.qclass = 3;
        assert_ne!(base, other);
        let mut other = base.clone();
        other.client_subnet = Some("1.2.3.0/24".into());
        assert_ne!(base, other);
        let mut other = base.clone();
        other.environment = 7;
        assert_ne!(base, other);
        // Persistent roundtrip (dns/client.go
        // persistentName): subnet/environment survive, qclass
        // is not persisted upstream and restores as IN.
        let mut full = base.clone();
        full.qclass = 3;
        full.client_subnet = Some("2001:db8::/32".into());
        full.environment = 42;
        let restored = parse_persistent_cache_key(
            &full.persistent_name(),
            &full.persistent_qname(),
            full.qtype,
        )
        .unwrap();
        assert_eq!(restored.transport, full.transport);
        assert_eq!(restored.name, full.name);
        assert_eq!(restored.qtype, full.qtype);
        assert_eq!(restored.qclass, 1);
        assert_eq!(restored.client_subnet, full.client_subnet);
        assert_eq!(restored.environment, full.environment);
        // Plain bucket name restores with defaults; the
        // empty-transport form drops.
        let plain = parse_persistent_cache_key("a", "example.com.", 28).unwrap();
        assert_eq!(plain.transport, "a");
        assert_eq!(plain.name, "example.com");
        assert_eq!(plain.qtype, 28);
        assert_eq!(parse_persistent_cache_key("", "example.com.", 1), None);
    }

    #[test]
    fn client_subnet_normalization_and_message_ecs() {
        assert_eq!(
            normalize_client_subnet("1.2.3.4").as_deref(),
            Some("1.2.3.4/32")
        );
        assert_eq!(
            normalize_client_subnet("1.2.3.4/24").as_deref(),
            Some("1.2.3.0/24")
        );
        assert_eq!(
            normalize_client_subnet("2001:db8::1/32").as_deref(),
            Some("2001:db8::/32")
        );
        assert_eq!(normalize_client_subnet("1.2.3.4/33"), None);
        // ECS already on the query feeds the key when nothing
        // is configured (clientSubnetFromMessage).
        let mut query = Message::query(1, "example.com", TYPE_A);
        query.edns = Some(Edns {
            udp_size: 1232,
            options: vec![(8, ecs_option("1.2.3.0/24").unwrap())],
            ..Default::default()
        });
        assert_eq!(
            client_subnet_from_message(&query).as_deref(),
            Some("1.2.3.0/24")
        );
        assert_eq!(
            client_subnet_from_message(&Message::query(1, "x.test", TYPE_A)),
            None
        );
        // Only simple requests are cacheable: ECS-only OPT is
        // simple, the DO bit is not.
        assert!(is_simple_request(&query));
        let mut do_query = query.clone();
        do_query.edns.as_mut().unwrap().flags = 0x8000;
        assert!(!is_simple_request(&do_query));
    }

    #[test]
    fn environment_hash_and_finish_key() {
        assert_eq!(environment_hash(&[], 0), 0);
        assert_eq!(environment_hash(&[], 7), 7);
        let one = environment_hash(&["192.168.1.1".into()], 0);
        assert_ne!(one, 0);
        assert_ne!(one, environment_hash(&["192.168.0.1".into()], 0));
        assert_ne!(one, environment_hash(&["192.168.1.1".into()], 9));
        assert_ne!(
            environment_hash(&["a".into(), "b".into()], 0),
            environment_hash(&["ab".into()], 0)
        );
        // Unknown environment adopts the store-time one; a
        // changed known environment refuses the store.
        let key = test_key("dhcp", "example.com");
        assert_eq!(finish_cache_key(&key, 9).unwrap().environment, 9);
        let mut known = key.clone();
        known.environment = 9;
        assert!(finish_cache_key(&known, 9).is_some());
        assert!(finish_cache_key(&known, 10).is_none());
    }

    #[test]
    fn ttl_computation_and_min_max_order() {
        // D15/D17: smallest positive TTL across sections,
        // zero-TTL records do not pin the entry to 0.
        let mut resp = a_response("example.com", 300, &[(1, 2, 3, 4)]);
        resp.authority.push(Record {
            name: "example.com".into(),
            rtype: 2,
            class: 1,
            ttl: 60,
            rdata: vec![0],
        });
        resp.additional.push(Record {
            name: "ns.example.com".into(),
            rtype: TYPE_A,
            class: 1,
            ttl: 0,
            rdata: vec![5, 6, 7, 8],
        });
        assert_eq!(compute_time_to_live(&resp), 60);
        // NXDOMAIN: SOA negative TTL is min(SOA TTL, minimum).
        let mut nx = Message::query(1, "nope.example", TYPE_A).response_to(3);
        let mut soa_rdata = vec![0u8; 20];
        soa_rdata[16..].copy_from_slice(&120u32.to_be_bytes());
        nx.authority.push(Record {
            name: "example".into(),
            rtype: 6,
            class: 1,
            ttl: 3600,
            rdata: soa_rdata,
        });
        assert_eq!(compute_time_to_live(&nx), 120);
        // Empty answer without SOA computes 0, min rescues it.
        let empty = Message::query(1, "example.com", TYPE_A).response_to(0);
        assert_eq!(compute_time_to_live(&empty), 0);
        assert_eq!(effective_cache_ttl(&empty, 30, 0, None), 30);
        // Order: floor at min, cap at max, min>max raises max,
        // rewrite_ttl overrides both.
        assert_eq!(effective_cache_ttl(&resp, 100, 0, None), 100);
        assert_eq!(effective_cache_ttl(&resp, 0, 30, None), 30);
        assert_eq!(effective_cache_ttl(&resp, 100, 30, None), 100);
        assert_eq!(effective_cache_ttl(&resp, 100, 30, Some(7)), 7);
        // Normalization touches every section.
        normalize_ttl(&mut resp, 45);
        assert!(resp.answers.iter().all(|rr| rr.ttl == 45));
        assert!(resp.authority.iter().all(|rr| rr.ttl == 45));
        assert!(resp.additional.iter().all(|rr| rr.ttl == 45));
    }

    #[test]
    fn cache_load_ttl_decrement_stale_and_expire() {
        // D16/D19: remaining-TTL rewrite, stale = 1 inside the
        // optimistic window, removal past it.
        let state = DnsState::new();
        let key = test_key("a", "example.com");
        let now = Instant::now();
        state.cache_store(
            &key,
            a_response("example.com", 300, &[(1, 2, 3, 4)]),
            300,
            1024,
            now,
        );
        let (resp, stale) = state
            .cache_load(
                &key,
                now + Duration::from_secs(61),
                false,
                None,
                true,
                false,
            )
            .unwrap();
        assert!(!stale);
        assert_eq!(resp.answers[0].ttl, 239);
        // Stored message keeps its normalized TTL.
        let (resp, _) = state
            .cache_load(&key, now, false, None, true, false)
            .unwrap();
        assert_eq!(resp.answers[0].ttl, 300);
        // Expired but inside the optimistic window: stale, TTL 1.
        let (resp, stale) = state
            .cache_load(
                &key,
                now + Duration::from_secs(301),
                false,
                Some(Duration::from_secs(3600)),
                true,
                false,
            )
            .unwrap();
        assert!(stale);
        assert_eq!(resp.answers[0].ttl, 1);
        // disable_optimistic_cache: not served, entry kept.
        assert!(state
            .cache_load(
                &key,
                now + Duration::from_secs(301),
                false,
                Some(Duration::from_secs(3600)),
                false,
                false,
            )
            .is_none());
        assert!(state
            .cache_load(
                &key,
                now + Duration::from_secs(302),
                false,
                Some(Duration::from_secs(3600)),
                true,
                false,
            )
            .is_some());
        // Past the window (or no window): removed.
        assert!(state
            .cache_load(
                &key,
                now + Duration::from_secs(300 + 3601),
                false,
                Some(Duration::from_secs(3600)),
                true,
                false,
            )
            .is_none());
        state.cache_store(
            &key,
            a_response("example.com", 10, &[(1, 2, 3, 4)]),
            10,
            1024,
            now,
        );
        assert!(state
            .cache_load(
                &key,
                now + Duration::from_secs(11),
                false,
                None,
                true,
                false,
            )
            .is_none());
        // disable_expire serves stored TTLs forever.
        state.cache_store(
            &key,
            a_response("example.com", 10, &[(1, 2, 3, 4)]),
            10,
            1024,
            now,
        );
        let (resp, stale) = state
            .cache_load(
                &key,
                now + Duration::from_secs(86_400),
                true,
                None,
                true,
                false,
            )
            .unwrap();
        assert!(!stale);
        assert_eq!(resp.answers[0].ttl, 10);
        // TTL 0 stores nothing, even for disable_expire.
        let zero = test_key("a", "zero.example");
        state.cache_store(
            &zero,
            a_response("zero.example", 0, &[(1, 2, 3, 4)]),
            0,
            1024,
            now,
        );
        assert!(state
            .cache_load(&zero, now, true, None, true, false)
            .is_none());
    }

    #[test]
    fn cache_lru_capacity_floor_and_eviction() {
        // D18: capacity floor 1024, LRU (not earliest-expiry)
        // eviction.
        assert_eq!(cache_capacity(None), 1024);
        assert_eq!(cache_capacity(Some(0)), 1024);
        assert_eq!(cache_capacity(Some(10)), 1024);
        assert_eq!(cache_capacity(Some(4096)), 4096);
        let mut lru: LruCache<String, u32> = LruCache::new(3);
        lru.insert("a".into(), 1);
        lru.insert("b".into(), 2);
        lru.insert("c".into(), 3);
        // Touch a: b becomes least recently used.
        assert_eq!(lru.get_mut(&"a".to_string()), Some(&mut 1));
        lru.insert("d".into(), 4);
        assert_eq!(lru.len(), 3);
        assert!(lru.peek(&"b".to_string()).is_none());
        assert!(lru.peek(&"a".to_string()).is_some());
        // Reinserting an existing key refreshes its position.
        lru.insert("c".into(), 30);
        lru.insert("e".into(), 5);
        assert!(lru.peek(&"a".to_string()).is_none());
        assert_eq!(lru.peek(&"c".to_string()), Some(&30));
    }

    #[test]
    fn round_robin_families_rotate_independently() {
        // D20: A and AAAA rotate on their own counters, the
        // stored order never changes.
        let state = DnsState::new();
        let key = test_key("a", "example.com");
        let now = Instant::now();
        let mut resp = Message::query(1, "example.com", TYPE_A).response_to(0);
        for last in [1u8, 2, 3] {
            resp.answers
                .push(Record::a("example.com", 300, Ipv4Addr::new(10, 0, 0, last)));
        }
        for last in [1u8, 2] {
            resp.answers.push(Record::aaaa(
                "example.com",
                300,
                Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]),
            ));
        }
        state.cache_store(&key, resp, 300, 1024, now);
        let order = |resp: &Message| -> Vec<String> {
            resp.answers
                .iter()
                .map(|rr| rr.ip().unwrap().to_string())
                .collect()
        };
        let (first, _) = state
            .cache_load(&key, now, false, None, true, true)
            .unwrap();
        assert_eq!(
            order(&first),
            ["10.0.0.3", "10.0.0.1", "10.0.0.2", "::2", "::1"]
        );
        let (second, _) = state
            .cache_load(&key, now, false, None, true, true)
            .unwrap();
        assert_eq!(
            order(&second),
            ["10.0.0.2", "10.0.0.3", "10.0.0.1", "::1", "::2"]
        );
        let (third, _) = state
            .cache_load(&key, now, false, None, true, true)
            .unwrap();
        assert_eq!(
            order(&third),
            ["10.0.0.1", "10.0.0.2", "10.0.0.3", "::2", "::1"]
        );
        // Without round_robin the stored order comes back as-is
        // (rotation never rewrote storage).
        let (plain, _) = state
            .cache_load(&key, now, false, None, true, false)
            .unwrap();
        assert_eq!(
            order(&plain),
            ["10.0.0.1", "10.0.0.2", "10.0.0.3", "::1", "::2"]
        );
    }

    #[test]
    fn reverse_mapping_ttl_lru_and_no_shorten() {
        // D22: TTL expiry, same-domain lifetime never
        // shortened, LRU bound 1024.
        let state = DnsState::new();
        let now = Instant::now();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        state.record_reverse_at(ip, "example.com", Duration::from_secs(300), now);
        assert_eq!(
            state.reverse_lookup_at(ip, now + Duration::from_secs(10)),
            Some("example.com".into())
        );
        // A later hit with less remaining TTL must not shorten.
        state.record_reverse_at(
            ip,
            "example.com",
            Duration::from_secs(60),
            now + Duration::from_secs(10),
        );
        assert_eq!(
            state.reverse_lookup_at(ip, now + Duration::from_secs(100)),
            Some("example.com".into())
        );
        // Expiry removes it.
        assert_eq!(
            state.reverse_lookup_at(ip, now + Duration::from_secs(301)),
            None
        );
        // A different domain replaces immediately.
        state.record_reverse_at(ip, "other.example", Duration::from_secs(60), now);
        assert_eq!(
            state.reverse_lookup_at(ip, now),
            Some("other.example".into())
        );
        // Capacity: 1025 inserts evict the least recent.
        for i in 0..1025u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            state.record_reverse_at(ip, "bulk.example", Duration::from_secs(300), now);
        }
        assert_eq!(
            state.reverse_lookup_at(IpAddr::V4(Ipv4Addr::from(0x0a00_0000)), now),
            None
        );
        assert_eq!(
            state.reverse_lookup_at(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + 1024)), now),
            Some("bulk.example".into())
        );
    }

    #[test]
    fn https_hint_addresses_for_reverse_mapping() {
        // adapter.AppendDNSRecordAddresses: HTTPS hints count.
        let mut rdata = vec![0, 1, 0];
        rdata.extend_from_slice(&[0, 4, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        rdata.extend_from_slice(&[0, 6, 0, 16]);
        rdata.extend_from_slice(&[0u8; 15]);
        rdata.push(1);
        let record = Record {
            name: "example.com".into(),
            rtype: 65,
            class: 1,
            ttl: 300,
            rdata,
        };
        assert_eq!(
            record_addresses(&record),
            vec![
                "1.2.3.4".parse::<IpAddr>().unwrap(),
                "5.6.7.8".parse::<IpAddr>().unwrap(),
                "::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }
    // ---- stage-1 batch 3+4: group race (D6), action/global
    // strategy on raw exchanges (D7/D8), dual-family Lookup
    // (D9), race/speculative (D12) ----

    struct FakeDns {
        port: u16,
        count: Arc<std::sync::atomic::AtomicUsize>,
        first: Arc<Mutex<Option<Instant>>>,
    }

    impl FakeDns {
        fn count(&self) -> usize {
            self.count.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn first_after(&self, start: Instant) -> Option<Duration> {
            self.first
                .lock()
                .unwrap()
                .map(|first| first.duration_since(start))
        }
    }

    /// Loopback UDP DNS responder: per-qtype delay, fixed
    /// rcode, one A/AAAA answer (or HTTPS hints), or garbage.
    async fn fake_dns(
        delay_ms: u64,
        delay6_ms: u64,
        rcode: u16,
        ip: Option<&str>,
        garbage: bool,
    ) -> FakeDns {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = socket.local_addr().unwrap().port();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first = Arc::new(Mutex::new(None));
        let task_socket = socket.clone();
        let task_count = count.clone();
        let task_first = first.clone();
        let ip = ip.map(str::to_string);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, src)) = task_socket.recv_from(&mut buf).await else {
                    return;
                };
                task_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                {
                    let mut first = task_first.lock().unwrap();
                    if first.is_none() {
                        *first = Some(Instant::now());
                    }
                }
                let Ok(query) = Message::decode(&buf[..n]) else {
                    continue;
                };
                let socket = task_socket.clone();
                let ip = ip.clone();
                tokio::spawn(async move {
                    let qtype = query.questions.first().map_or(0, |q| q.qtype);
                    let delay = if qtype == TYPE_AAAA {
                        delay6_ms
                    } else {
                        delay_ms
                    };
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    if garbage {
                        let _ = socket.send_to(&[0xff, 0xff, 0xff], src).await;
                        return;
                    }
                    let mut resp = query.response_to(rcode);
                    if rcode == 0 {
                        if let Some(question) = query.questions.first() {
                            match (qtype, ip.as_deref()) {
                                (TYPE_A, Some(ip)) => {
                                    if let Ok(IpAddr::V4(v4)) = ip.parse::<IpAddr>() {
                                        resp.answers.push(Record::a(&question.name, 300, v4));
                                    }
                                }
                                (TYPE_AAAA, _) => {
                                    resp.answers.push(Record::aaaa(
                                        &question.name,
                                        300,
                                        Ipv6Addr::LOCALHOST,
                                    ));
                                }
                                (TYPE_HTTPS, _) => {
                                    // priority 1, target ".",
                                    // ipv4hint + ipv6hint.
                                    let mut rdata = vec![0, 1, 0];
                                    rdata.extend_from_slice(&[0, 4, 0, 4, 192, 0, 2, 1]);
                                    rdata.extend_from_slice(&[0, 6, 0, 16]);
                                    rdata.extend_from_slice(&[0u8; 15]);
                                    rdata.push(1);
                                    resp.answers.push(Record {
                                        name: question.name.clone(),
                                        rtype: TYPE_HTTPS,
                                        class: 1,
                                        ttl: 300,
                                        rdata,
                                    });
                                }
                                _ => {}
                            }
                        }
                    }
                    let _ = socket.send_to(&resp.encode(), src).await;
                });
            }
        });
        FakeDns { port, count, first }
    }

    fn udp_server(tag: &str, port: u16) -> String {
        format!(r#"{{"type":"udp","tag":"{tag}","server":"127.0.0.1","server_port":{port}}}"#)
    }

    fn dns_engine(servers: &[String], final_tag: &str, rules: &str, extra: &str) -> Arc<Engine> {
        let config = format!(
            r#"{{"dns":{{"servers":[{}],"final":"{final_tag}","disable_cache":true{extra},"rules":{rules}}}}}"#,
            servers.join(",")
        );
        Engine::new(option::parse(&config).unwrap())
    }

    fn answer_ip(resp: &Message) -> Option<IpAddr> {
        resp.answers.iter().find_map(|record| record.ip())
    }

    #[tokio::test]
    async fn group_races_members_first_success_wins() {
        // D6: concurrent members, fastest success commits
        // without waiting for the slow member.
        let slow = fake_dns(300, 300, 0, Some("192.0.2.1"), false).await;
        let fast = fake_dns(20, 20, 0, Some("192.0.2.2"), false).await;
        let engine = dns_engine(
            &[
                udp_server("slow", slow.port),
                udp_server("fast", fast.port),
                r#"{"type":"group","tag":"g","servers":["slow","fast"]}"#.into(),
            ],
            "g",
            "[]",
            "",
        );
        let start = Instant::now();
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.2".parse().unwrap()));
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(slow.count(), 1);
        assert_eq!(fast.count(), 1);
    }

    #[tokio::test]
    async fn group_all_fail_returns_first_error_and_self_reference_refused() {
        // D6: first error by completion order, and a
        // self-referencing group (bypassing validation) fails
        // instead of recursing forever.
        let bad_fast = fake_dns(10, 10, 0, None, true).await;
        let bad_slow = fake_dns(150, 150, 0, None, true).await;
        let engine = dns_engine(
            &[
                udp_server("bad1", bad_fast.port),
                udp_server("bad2", bad_slow.port),
                r#"{"type":"group","tag":"g","servers":["bad1","bad2"]}"#.into(),
            ],
            "g",
            "[]",
            "",
        );
        let start = Instant::now();
        let err = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap_err()
            .to_string();
        assert!(!err.is_empty());
        assert!(
            start.elapsed() >= Duration::from_millis(140),
            "{:?}",
            start.elapsed()
        );

        let mut options = option::Options::default();
        options.dns.servers = vec![option::DnsServer {
            tag: "g".into(),
            kind: DnsServerKind::Group {
                servers: vec!["g".into()],
            },
        }];
        options.dns.final_server = Some("g".into());
        let engine = Engine::new(options);
        let err = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("group cannot contain another group: g"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn strategy_applies_to_raw_exchange() {
        // D7/D8: global ipv4_only rejects AAAA with empty
        // success before the transport, and strips the HTTPS
        // ipv6hint; a route-options action strategy does the
        // same per-rule.
        let server = fake_dns(0, 0, 0, Some("192.0.2.1"), false).await;
        let engine = dns_engine(
            &[udp_server("x", server.port)],
            "x",
            "[]",
            r#","strategy":"ipv4_only""#,
        );
        let resp = engine
            .dns_exchange(&Message::query(1, "example.org", TYPE_AAAA), "test")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), 0);
        assert!(resp.answers.is_empty());
        assert_eq!(server.count(), 0);
        let resp = engine
            .dns_exchange(&Message::query(1, "example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
        let resp = engine
            .dns_exchange(&Message::query(1, "example.org", TYPE_HTTPS), "test")
            .await
            .unwrap();
        assert_eq!(
            record_addresses(&resp.answers[0]),
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );

        let engine = dns_engine(
            &[udp_server("x", server.port)],
            "x",
            r#"[{"action":"route-options","strategy":"ipv6_only"},{"server":"x"}]"#,
            "",
        );
        let before = server.count();
        let resp = engine
            .dns_exchange(&Message::query(1, "example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert!(resp.answers.is_empty());
        assert_eq!(server.count(), before);
        let resp = engine
            .dns_exchange(&Message::query(1, "example.org", TYPE_HTTPS), "test")
            .await
            .unwrap();
        assert_eq!(
            record_addresses(&resp.answers[0]),
            vec!["::1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn lookup_waits_for_both_families() {
        // D9: no grace window; the slow AAAA family is waited
        // for and prefer_ipv6 orders it first.
        let server = fake_dns(10, 250, 0, Some("192.0.2.1"), false).await;
        let engine = dns_engine(&[udp_server("x", server.port)], "x", "[]", "");
        let start = Instant::now();
        let addrs = engine
            .resolve_domain("example.org", None, Some("prefer_ipv6"), "test", true)
            .await
            .unwrap();
        assert!(
            start.elapsed() >= Duration::from_millis(240),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(
            addrs,
            vec![
                "::1".parse::<IpAddr>().unwrap(),
                "192.0.2.1".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[tokio::test]
    async fn race_fastest_wins_ordered_waits() {
        // D12: race commits the first matching bound
        // response; without race, rule order decides.
        let slow = fake_dns(300, 300, 0, Some("192.0.2.1"), false).await;
        let fast = fake_dns(20, 20, 0, Some("192.0.2.2"), false).await;
        let servers = [udp_server("x", slow.port), udp_server("y", fast.port)];
        let engine = dns_engine(
            &servers,
            "x",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"action":"evaluate","server":"y","tag":"y"},
                {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
                {"match_response":"y","response_rcode":"NOERROR","action":"respond","race":true}]"#,
            "",
        );
        let start = Instant::now();
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.2".parse().unwrap()));
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "{:?}",
            start.elapsed()
        );

        let engine = dns_engine(
            &servers,
            "x",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"action":"evaluate","server":"y","tag":"y"},
                {"match_response":"x","response_rcode":"NOERROR","action":"respond"},
                {"match_response":"y","response_rcode":"NOERROR","action":"respond"}]"#,
            "",
        );
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn evaluate_parallel_and_failed_primary_falls_through() {
        // D12: both evaluates launch in parallel; a failed
        // primary bound response does not match, the
        // secondary respond wins.
        let bad = fake_dns(200, 200, 0, None, true).await;
        let good = fake_dns(20, 20, 0, Some("192.0.2.2"), false).await;
        let engine = dns_engine(
            &[udp_server("x", bad.port), udp_server("y", good.port)],
            "y",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"action":"evaluate","server":"y","tag":"y"},
                {"match_response":"x","response_rcode":"NOERROR","action":"respond"},
                {"match_response":"y","response_rcode":"NOERROR","action":"respond"}]"#,
            "",
        );
        let start = Instant::now();
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.2".parse().unwrap()));
        // y was queried long before x failed at 200ms.
        assert!(
            good.first_after(start).unwrap() < Duration::from_millis(100),
            "{:?}",
            good.first_after(start)
        );
    }

    #[tokio::test]
    async fn race_barrier_and_speculative_route() {
        // D12: a pending race rule holds back the default
        // route; a speculative route launches during the
        // drain but only commits after the race misses.
        let miss = fake_dns(200, 200, 3, None, false).await;
        let fin = fake_dns(10, 10, 0, Some("192.0.2.9"), false).await;
        let servers = [udp_server("x", miss.port), udp_server("final", fin.port)];
        let engine = dns_engine(
            &servers,
            "final",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true}]"#,
            "",
        );
        let start = Instant::now();
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
        assert!(
            fin.first_after(start).unwrap() >= Duration::from_millis(190),
            "{:?}",
            fin.first_after(start)
        );

        let miss = fake_dns(200, 200, 3, None, false).await;
        let fin = fake_dns(10, 10, 0, Some("192.0.2.9"), false).await;
        let servers = [udp_server("x", miss.port), udp_server("final", fin.port)];
        let engine = dns_engine(
            &servers,
            "final",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
                {"server":"final","speculative":true}]"#,
            "",
        );
        let start = Instant::now();
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
        assert!(
            fin.first_after(start).unwrap() < Duration::from_millis(100),
            "{:?}",
            fin.first_after(start)
        );
        assert!(
            start.elapsed() >= Duration::from_millis(190),
            "{:?}",
            start.elapsed()
        );

        // Race hit: the speculative route still launched, but
        // the race response commits.
        let hit = fake_dns(150, 150, 0, Some("192.0.2.1"), false).await;
        let fin = fake_dns(10, 10, 0, Some("192.0.2.9"), false).await;
        let servers = [udp_server("x", hit.port), udp_server("final", fin.port)];
        let engine = dns_engine(
            &servers,
            "final",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
                {"server":"final","speculative":true}]"#,
            "",
        );
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
        assert_eq!(fin.count(), 1);
    }

    #[tokio::test]
    async fn non_race_commit_waits_for_pending_race() {
        // D12: a matched non-race respond must not commit
        // while an earlier race rule is still pending.
        let hit = fake_dns(200, 200, 0, Some("192.0.2.1"), false).await;
        let fast = fake_dns(10, 10, 0, Some("192.0.2.2"), false).await;
        let engine = dns_engine(
            &[udp_server("x", hit.port), udp_server("y", fast.port)],
            "x",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"action":"evaluate","server":"y","tag":"y"},
                {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
                {"match_response":"y","response_rcode":"NOERROR","action":"respond"}]"#,
            "",
        );
        let start = Instant::now();
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
        assert!(
            start.elapsed() >= Duration::from_millis(190),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn match_response_address_conditions() {
        // D12: ip_cidr / ip_accept_any / response_answer
        // match against the bound response.
        let server = fake_dns(0, 0, 0, Some("192.0.2.1"), false).await;
        let fin = fake_dns(0, 0, 0, Some("192.0.2.9"), false).await;
        let servers = [udp_server("x", server.port), udp_server("final", fin.port)];
        let engine = dns_engine(
            &servers,
            "final",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"match_response":"x","ip_cidr":["192.0.2.0/24"],"ip_accept_any":true,
                 "response_answer":["race.example.org. 300 IN A 192.0.2.1"],
                 "server":"final"},
                {"match_response":"x","action":"respond"}]"#,
            "",
        );
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));

        let engine = dns_engine(
            &servers,
            "final",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"match_response":"x","ip_cidr":["10.0.0.0/8"],"server":"final"},
                {"match_response":"x","action":"respond"}]"#,
            "",
        );
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn logical_race_and_predefined_cname_race() {
        // D12: logical race judged once all bound responses
        // arrived; race predefined follows its CNAME. The
        // logical action is predefined, not respond: official
        // validateLegacyDNSModeDisabledRuleTree rejects a
        // logical respond binding a sub-rule match_response
        // tag (the official runtime race test builds rules
        // directly and bypasses that validation).
        let anon = fake_dns(150, 150, 0, Some("192.0.2.1"), false).await;
        let fast = fake_dns(10, 10, 0, Some("192.0.2.2"), false).await;
        let slow = fake_dns(400, 400, 0, Some("192.0.2.3"), false).await;
        let engine = dns_engine(
            &[
                udp_server("x", anon.port),
                udp_server("y", fast.port),
                udp_server("z", slow.port),
            ],
            "x",
            r#"[{"action":"evaluate","server":"x"},
                {"action":"evaluate","server":"y","tag":"y"},
                {"action":"evaluate","server":"z","tag":"z"},
                {"type":"logical","mode":"and",
                 "rules":[{"match_response":true,"response_rcode":0},
                          {"match_response":"y","response_rcode":0}],
                 "action":"predefined","race":true,
                 "answer":["race.example.org. 300 IN A 192.0.2.1"]},
                {"match_response":"z","response_rcode":0,"action":"respond","race":true}]"#,
            "",
        );
        let start = Instant::now();
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
        // Judged only once the anonymous (150ms) bound
        // response arrived, still ahead of z (400ms).
        assert!(
            start.elapsed() >= Duration::from_millis(140),
            "{:?}",
            start.elapsed()
        );
        assert!(
            start.elapsed() < Duration::from_millis(300),
            "{:?}",
            start.elapsed()
        );

        let hit = fake_dns(20, 20, 0, Some("192.0.2.1"), false).await;
        let fin = fake_dns(0, 0, 0, Some("192.0.2.9"), false).await;
        let engine = dns_engine(
            &[udp_server("x", hit.port), udp_server("final", fin.port)],
            "final",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"domain":["race.example.org"],"match_response":"x",
                 "action":"predefined","race":true,
                 "answer":["race.example.org. 300 IN CNAME target.example.org."]},
                {"server":"final"}]"#,
            "",
        );
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(resp.answers.len(), 2, "{resp:?}");
        assert_eq!(resp.answers[0].rtype, TYPE_CNAME);
        assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
    }
    #[tokio::test]
    async fn speculative_evaluate_and_binding_route_launch_during_race() {
        // D12: speculative evaluate launches while a race
        // decision is pending (a plain evaluate would drain
        // first); a speculative route bound to a ready
        // response launches ahead of the drain too.
        let miss = fake_dns(200, 200, 3, None, false).await;
        let fast = fake_dns(10, 10, 0, Some("192.0.2.2"), false).await;
        let engine = dns_engine(
            &[udp_server("x", miss.port), udp_server("y", fast.port)],
            "y",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
                {"action":"evaluate","server":"y","tag":"y","speculative":true},
                {"match_response":"y","response_rcode":"NOERROR","action":"respond"}]"#,
            "",
        );
        let start = Instant::now();
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.2".parse().unwrap()));
        assert!(
            fast.first_after(start).unwrap() < Duration::from_millis(100),
            "{:?}",
            fast.first_after(start)
        );
        assert!(
            start.elapsed() >= Duration::from_millis(190),
            "{:?}",
            start.elapsed()
        );

        let miss = fake_dns(200, 200, 3, None, false).await;
        let fast = fake_dns(10, 10, 0, Some("192.0.2.2"), false).await;
        let fin = fake_dns(10, 10, 0, Some("192.0.2.9"), false).await;
        let engine = dns_engine(
            &[
                udp_server("x", miss.port),
                udp_server("y", fast.port),
                udp_server("final", fin.port),
            ],
            "final",
            r#"[{"action":"evaluate","server":"x","tag":"x"},
                {"action":"evaluate","server":"y","tag":"y"},
                {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
                {"match_response":"y","response_rcode":"NOERROR",
                 "server":"final","speculative":true}]"#,
            "",
        );
        let start = Instant::now();
        let resp = engine
            .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
        assert!(
            fin.first_after(start).unwrap() < Duration::from_millis(100),
            "{:?}",
            fin.first_after(start)
        );
        assert!(
            start.elapsed() >= Duration::from_millis(190),
            "{:?}",
            start.elapsed()
        );
    }
    #[tokio::test]
    async fn hosts_alias_chain_loop_and_nxdomain() {
        // Stage-1 D26 (hosts.go Exchange /
        // exchangePredefinedDomain + official hosts_test.go).
        let engine = dns_engine(
            &[r#"{"type":"hosts","tag":"h","predefined":{"source.test":"middle.test","middle.test":"target.test","target.test":"192.0.2.1","loop-a.test":"loop-b.test","loop-b.test":"loop-a.test","v4only.test":["192.0.2.2"]}}"#.into()],
            "h",
            "[]",
            "",
        );
        let resp = engine
            .dns_exchange(&Message::query(1, "source.test", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), 0);
        assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
        assert_eq!(resp.answers[0].name, "source.test");
        // Alias loop => SERVFAIL.
        let resp = engine
            .dns_exchange(&Message::query(1, "loop-a.test", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), 2);
        // Miss and non-IP qtype => NXDOMAIN.
        let resp = engine
            .dns_exchange(&Message::query(1, "missing.test", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), 3);
        let resp = engine
            .dns_exchange(&Message::query(1, "target.test", 16), "test")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), 3);
        // Hit with only the opposite family => empty NOERROR.
        let resp = engine
            .dns_exchange(&Message::query(1, "v4only.test", TYPE_AAAA), "test")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), 0);
        assert!(resp.answers.is_empty());

        // Alias to a non-preferred target goes through the
        // DNS router (final upstream here).
        let upstream = fake_dns(0, 0, 0, Some("192.0.2.9"), false).await;
        let engine = dns_engine(
            &[
                r#"{"type":"hosts","tag":"h","predefined":{"ext.test":"target.example.org"}}"#
                    .into(),
                udp_server("up", upstream.port),
            ],
            "up",
            r#"[{"domain":["ext.test"],"server":"h"}]"#,
            "",
        );
        let resp = engine
            .dns_exchange(&Message::query(1, "ext.test", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
        assert_eq!(resp.answers[0].name, "ext.test");
    }

    #[tokio::test]
    async fn fakeip_exchange_validation() {
        // Stage-1 D24/D25 (fakeip.go Exchange).
        let engine = dns_engine(
            &[
                udp_server("up", 9),
                r#"{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}"#.into(),
            ],
            "up",
            r#"[{"domain_suffix":["fake.test"],"server":"fake"}]"#,
            "",
        );
        let resp = engine
            .dns_exchange(&Message::query(1, "a.fake.test", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("198.18.0.2".parse().unwrap()));
        let resp = engine
            .dns_exchange(&Message::query(1, "A.FAKE.TEST", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("198.18.0.2".parse().unwrap()));
        // No inet6 range => empty NOERROR for AAAA.
        let resp = engine
            .dns_exchange(&Message::query(1, "a.fake.test", TYPE_AAAA), "test")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), 0);
        assert!(resp.answers.is_empty());
        // Non-IP qtype and over-long domain error explicitly.
        let err = engine
            .exchange_fakeip(
                &Message::query(1, "a.fake.test", 16),
                Some("198.18.0.0/15"),
                None,
            )
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("only IP queries are supported by fakeip"),
            "{err}"
        );
        let long = format!("{}.fake.test", "a".repeat(250));
        let err = engine
            .exchange_fakeip(
                &Message::query(1, &long, TYPE_A),
                Some("198.18.0.0/15"),
                None,
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("domain name too long for fakeip"), "{err}");
        let err = engine
            .exchange_fakeip(&Message::query(1, "a.fake.test", TYPE_A), None, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("at least one of inet4_range"), "{err}");
    }

    #[tokio::test]
    async fn local_prefer_go_and_detour_use_resolv_conf_raw() {
        // Stage-1 D27 (local_shared.go exchangeAsync): both
        // prefer_go and a detour exchange raw against the
        // resolv.conf servers; the detour rides the direct
        // outbound's packet connection here.
        let upstream = fake_dns(0, 0, 0, Some("192.0.2.7"), false).await;
        for local in [
            r#"{"type":"local","tag":"local","prefer_go":true}"#,
            r#"{"type":"local","tag":"local","detour":"direct"}"#,
        ] {
            let config = format!(
                r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],"dns":{{"servers":[{local}],"final":"local","disable_cache":true}}}}"#
            );
            let engine = Engine::new(option::parse(&config).unwrap());
            *engine.dns_state.resolv.lock().unwrap() = Some(ResolvCache {
                config: Arc::new(ResolvConfig {
                    servers: vec![SocketAddr::from(([127, 0, 0, 1], upstream.port))],
                    attempts: 1,
                    ..ResolvConfig::default()
                }),
                mod_time: None,
                checked: Instant::now(),
                rotate_offset: 0,
            });
            let resp = engine
                .dns_exchange(&Message::query(1, "raw.example.org", TYPE_A), "test")
                .await
                .unwrap();
            assert_eq!(answer_ip(&resp), Some("192.0.2.7".parse().unwrap()));
        }
        assert_eq!(upstream.count(), 2);
    }
    #[test]
    fn dns_startup_validation_and_speculative_warning() {
        // transport_manager.go Create errors at startup, not
        // parse; speculative warning in non-legacy mode.
        let engine = Engine::new(
            option::parse(
                r#"{"dns":{"servers":[{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}]}}"#,
            )
            .unwrap(),
        );
        assert_eq!(
            engine.validate_dns_startup().unwrap_err().to_string(),
            "default server cannot be fakeip"
        );
        let engine = Engine::new(
            option::parse(
                r#"{"dns":{"servers":[
                    {"type":"udp","tag":"a","server":"1.1.1.1"},
                    {"type":"fakeip","tag":"f1","inet4_range":"198.18.0.0/15"},
                    {"type":"fakeip","tag":"f2","inet4_range":"198.19.0.0/15"}],
                    "final":"a"}}"#,
            )
            .unwrap(),
        );
        assert_eq!(
            engine.validate_dns_startup().unwrap_err().to_string(),
            "multiple fakeip server are not supported"
        );
        let engine = Engine::new(
            option::parse(
                r#"{"log":{"level":"warn"},"experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}},
                    "dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                    "rules":[{"domain":["example.com"],"action":"route","server":"a","speculative":true}]}}"#,
            )
            .unwrap(),
        );
        engine.logger.start().unwrap();
        engine.validate_dns_startup().unwrap();
        assert!(
            engine
                .logger
                .entries()
                .iter()
                .any(|e| e.payload().contains("`speculative` has no effect")),
            "{:?}",
            engine.logger.entries()
        );
    }

    #[tokio::test]
    async fn resolved_transport_selects_link_by_routing_domain() {
        // service/resolved transport.go: longest routing
        // domain wins; no matching link is NXDOMAIN.
        let upstream = fake_dns(0, 0, 0, Some("192.0.2.9"), false).await;
        let config = r#"{"services":[{"type":"resolved","tag":"resolved","listen":"127.0.0.1","listen_port":0}],
            "dns":{"servers":[{"type":"resolved","tag":"r","service":"resolved"}],
            "final":"r","disable_cache":true}}"#;
        let engine = Engine::new(option::parse(config).unwrap());
        {
            let mut links = engine.resolved_links.links.lock().unwrap();
            links.insert(
                2,
                ResolvedLinkState {
                    dns_ex: vec![(2, vec![127, 0, 0, 1], upstream.port, String::new())],
                    domains: vec![("example.com".into(), true)],
                    ..Default::default()
                },
            );
        }
        let resp = engine
            .dns_exchange(&Message::query(1, "www.example.com", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
        let resp = engine
            .dns_exchange(&Message::query(2, "other.test", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), 3, "no matching link: NXDOMAIN");
    }
}
