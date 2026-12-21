// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Cache key (`dns/client.go` dnsCacheKey): the question
/// (name/qtype/qclass) plus transport tag, effective client
/// subnet and transport environment. The tag is always
/// present: `independent_cache` is deprecated and a no-op
/// upstream (dns/router.go only reports it), so answers never
/// leak across servers by default.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    pub(crate) transport: String,
    pub(crate) name: String,
    pub(crate) qtype: u16,
    pub(crate) qclass: u16,
    pub(crate) client_subnet: Option<String>,
    pub(crate) environment: u64,
}

impl CacheKey {
    /// dns/client.go dnsCacheKey.persistentName: transport
    /// tag, then `\x00` + client subnet and `\x01` +
    /// environment in base36 when present. This is the
    /// dns_cache transport bucket name; qname/qtype are the
    /// entry key inside it. Qclass is not persisted upstream
    /// (restored entries are class IN).
    pub(crate) fn persistent_name(&self) -> String {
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

    pub(crate) fn persistent_qname(&self) -> String {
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
pub(crate) type FlightKey = CacheKey;
pub(crate) type FlightResult = Result<Message, String>;

/// Bounded LRU map (official: sing/contrab/freelru). Access
/// order is a sequence-numbered queue with stale entries
/// skipped on eviction and periodic compaction, so hits stay
/// O(1) amortized instead of scanning the queue.
pub(crate) struct LruCache<K, V> {
    pub(crate) map: HashMap<K, (V, u64)>,
    pub(crate) order: VecDeque<(K, u64)>,
    pub(crate) seq: u64,
    pub(crate) capacity: usize,
}

impl<K: Clone + Eq + Hash, V> LruCache<K, V> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
            capacity: capacity.max(1),
        }
    }
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
    pub(crate) fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
    pub(crate) fn peek(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(value, _)| value)
    }
    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(value, _)| value)
    }
    pub(crate) fn touch(&mut self, key: &K) {
        self.seq += 1;
        let seq = self.seq;
        if let Some(entry) = self.map.get_mut(key) {
            entry.1 = seq;
            self.order.push_back((key.clone(), seq));
        }
        self.compact();
    }
    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if !self.map.contains_key(key) {
            return None;
        }
        self.touch(key);
        self.map.get_mut(key).map(|(value, _)| value)
    }
    pub(crate) fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(1);
        self.evict_excess();
    }
    pub(crate) fn insert(&mut self, key: K, value: V) {
        self.seq += 1;
        let seq = self.seq;
        self.map.insert(key.clone(), (value, seq));
        self.order.push_back((key, seq));
        self.evict_excess();
        self.compact();
    }
    pub(crate) fn evict_excess(&mut self) {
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
    pub(crate) fn compact(&mut self) {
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
pub(crate) struct CachedEntry {
    pub(crate) expiry: Instant,
    pub(crate) message: Message,
    pub(crate) ipv4_index: u32,
    pub(crate) ipv6_index: u32,
}

pub(crate) struct ReverseEntry {
    pub(crate) domain: String,
    pub(crate) expiry: Instant,
}

/// dns/client.go computeTimeToLive: empty answers take the
/// SOA negative TTL min(soa TTL, SOA minimum); otherwise the
/// smallest positive TTL across answer/authority/additional
/// (OPT excluded — it is not a record here), 0 when there is
/// nothing positive to cache by.
pub(crate) fn compute_time_to_live(response: &Message) -> u32 {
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
pub(crate) fn normalize_ttl(response: &mut Message, time_to_live: u32) {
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
pub(crate) fn effective_cache_ttl(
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
pub(crate) fn next_rotation(index: &mut u32, length: usize) -> usize {
    let next = ((*index as usize) % length + 1) % length;
    *index = next as u32;
    next
}

pub(crate) fn reverse_rotate<T: Clone>(slice: &[T], steps: usize) -> Vec<T> {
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
pub(crate) fn apply_round_robin(message: &mut Message, ipv4_index: &mut u32, ipv6_index: &mut u32) {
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
pub(crate) fn normalize_client_subnet(subnet: &str) -> Option<String> {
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
pub(crate) fn client_subnet_from_message(query: &Message) -> Option<String> {
    let edns = query.edns.as_ref()?;
    let (_, value) = edns.options.iter().find(|(code, _)| *code == 8)?;
    if value.len() < 4 {
        return None;
    }
    let family = u16::from_be_bytes([value[0], value[1]]);
    let prefix = value[2];
    let addr_bytes = &value[4..];
    // 133 / RFC 7871 §6: address must carry exactly
    // ceil(prefix/8) bytes with bits beyond the prefix zero;
    // malformed ECS must not share a cache partition.
    let width = match family {
        1 if prefix <= 32 => 4usize,
        2 if prefix <= 128 => 16usize,
        _ => return None,
    };
    if addr_bytes.len() != usize::from(prefix).div_ceil(8) {
        return None;
    }
    let rem = prefix % 8;
    if rem != 0 {
        let last = *addr_bytes.last()?;
        if last & (0xffu8 >> rem) != 0 {
            return None;
        }
    }
    let mut octets = [0u8; 16];
    octets[..addr_bytes.len()].copy_from_slice(addr_bytes);
    let ip = if width == 4 {
        IpAddr::V4(Ipv4Addr::from([octets[0], octets[1], octets[2], octets[3]]))
    } else {
        IpAddr::V6(Ipv6Addr::from(octets))
    };
    normalize_client_subnet(&format!("{ip}/{prefix}"))
}

/// dns/client.go environmentHash: FNV-1a over each entry
/// plus a NUL, then the network-environment hash as
/// big-endian u64. No entries means just the network
/// environment.
pub(crate) fn environment_hash(entries: &[String], network_environment: u64) -> u64 {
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
pub(crate) fn system_gateways() -> Vec<Ipv4Addr> {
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
pub(crate) fn gateway_macs(gateways: &[Ipv4Addr]) -> Vec<String> {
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
pub(crate) fn finish_cache_key(key: &CacheKey, environment: u64) -> Option<CacheKey> {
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
pub(crate) fn is_simple_request(query: &Message) -> bool {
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
pub(crate) fn record_addresses(record: &Record) -> Vec<IpAddr> {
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
