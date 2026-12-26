// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;
pub use common::{cache_capacity, parse_persistent_cache_key, CacheKey};

/// Singleflight key: the cache key itself
/// (dns/client.go dnsExchangeKey embeds dnsCacheKey; the
/// timeout component only splits waiters, ours share the
/// leader result bounded by their own deadline).
pub type FlightKey = CacheKey;
pub type FlightResult = Result<Message, String>;

/// Bounded LRU map (official: sing/contrab/freelru). Access
/// order is a sequence-numbered queue with stale entries
/// skipped on eviction and periodic compaction, so hits stay
/// O(1) amortized instead of scanning the queue.
pub struct LruCache<K, V> {
    pub map: HashMap<K, (V, u64)>,
    pub order: VecDeque<(K, u64)>,
    pub seq: u64,
    pub capacity: usize,
}

impl<K: Clone + Eq + Hash, V> LruCache<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
            capacity: capacity.max(1),
        }
    }
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
    pub fn peek(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(value, _)| value)
    }
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(value, _)| value)
    }
    // Update recency and borrow the value with the same hash table probe.
    #[inline]
    fn promote(&mut self, key: &K) -> Option<&mut V> {
        let (value, stamp) = self.map.get_mut(key)?;
        self.seq += 1;
        match self.order.back_mut() {
            // Sequence numbers are unique. On consecutive hits the last
            // record already belongs to this key, so reuse its owned copy.
            Some((_, last)) if *last == *stamp => *last = self.seq,
            _ => self.order.push_back((key.clone(), self.seq)),
        }
        *stamp = self.seq;
        Some(value)
    }
    pub fn touch(&mut self, key: &K) {
        if self.promote(key).is_none() {
            // Explicit touches advance the sequence even on a miss.
            self.seq += 1;
        }
        self.compact();
    }
    #[inline]
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        // A hit appends at most one record. Only the boundary case needs
        // to release the borrow for compaction and look up the value again.
        if self.order.len() < self.compaction_limit() {
            return self.promote(key);
        }
        self.promote(key)?;
        self.compact();
        self.map.get_mut(key).map(|(value, _)| value)
    }
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(1);
        self.evict_excess();
    }
    pub fn insert(&mut self, key: K, value: V) {
        self.seq += 1;
        let seq = self.seq;
        self.map.insert(key.clone(), (value, seq));
        self.order.push_back((key, seq));
        self.evict_excess();
        self.compact();
    }
    pub fn evict_excess(&mut self) {
        while self.map.len() > self.capacity {
            match self.order.pop_front() {
                Some((key, seq)) => {
                    // Consume the queued key to check the stamp and
                    // remove a live victim with a single map lookup.
                    if let std::collections::hash_map::Entry::Occupied(entry) = self.map.entry(key)
                    {
                        if entry.get().1 == seq {
                            entry.remove();
                        }
                    }
                }
                None => break,
            }
        }
    }
    fn compaction_limit(&self) -> usize {
        self.map.len() * 4 + 1024
    }
    pub fn compact(&mut self) {
        if self.order.len() > self.compaction_limit() {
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
pub struct CachedEntry {
    pub expiry: Instant,
    pub message: Message,
    pub ipv4_index: u32,
    pub ipv6_index: u32,
}

pub struct ReverseEntry {
    pub domain: String,
    pub expiry: Instant,
}

/// dns/client.go computeTimeToLive: empty answers take the
/// SOA negative TTL min(soa TTL, SOA minimum); otherwise the
/// smallest positive TTL across answer/authority/additional
/// (OPT excluded — it is not a record here), 0 when there is
/// nothing positive to cache by.
pub fn compute_time_to_live(response: &Message) -> u32 {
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
pub fn normalize_ttl(response: &mut Message, time_to_live: u32) {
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
pub fn effective_cache_ttl(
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
pub fn next_rotation(index: &mut u32, length: usize) -> usize {
    let next = ((*index as usize) % length + 1) % length;
    *index = next as u32;
    next
}

pub fn reverse_rotate<T: Clone>(slice: &[T], steps: usize) -> Vec<T> {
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
pub fn apply_round_robin(message: &mut Message, ipv4_index: &mut u32, ipv6_index: &mut u32) {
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
pub fn normalize_client_subnet(subnet: &str) -> Option<String> {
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
pub fn client_subnet_from_message(query: &Message) -> Option<String> {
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
pub fn environment_hash(entries: &[String], network_environment: u64) -> u64 {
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
pub fn system_gateways() -> Vec<Ipv4Addr> {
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
pub fn gateway_macs(gateways: &[Ipv4Addr]) -> Vec<String> {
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
pub fn finish_cache_key(key: &CacheKey, environment: u64) -> Option<CacheKey> {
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
/// EDNS0 TCP keepalive option code (RFC 7828).
pub const EDNS0_TCP_KEEPALIVE: u16 = 11;

/// dns/extension_edns0_tcp_keepalive.go StripTCPKeepalive
/// (official d649db1): remove the keepalive option from a
/// TCP DNS query before it reaches the router, so the
/// option does not make the request non-simple and bypass
/// the cache / singleflight. Returns whether one was
/// present (the caller re-adds it to the response).
pub fn strip_tcp_keepalive(message: &mut Message) -> bool {
    let Some(edns) = &mut message.edns else {
        return false;
    };
    let before = edns.options.len();
    edns.options
        .retain(|(code, _)| *code != EDNS0_TCP_KEEPALIVE);
    edns.options.len() != before
}

/// dns/extension_edns0_tcp_keepalive.go SetTCPKeepalive:
/// set/replace the keepalive option (timeout in 100ms
/// units), creating a default OPT when absent.
pub fn set_tcp_keepalive(message: &mut Message, timeout: Duration) {
    let edns = message.edns.get_or_insert_with(|| Edns {
        udp_size: 512,
        ..Default::default()
    });
    let value = (timeout.as_millis() / 100).min(u16::MAX as u128) as u16;
    edns.options
        .retain(|(code, _)| *code != EDNS0_TCP_KEEPALIVE);
    edns.options
        .push((EDNS0_TCP_KEEPALIVE, value.to_be_bytes().to_vec()));
}

pub fn is_simple_request(query: &Message) -> bool {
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
pub fn record_addresses(record: &Record) -> Vec<IpAddr> {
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
