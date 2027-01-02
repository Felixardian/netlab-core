//! Split from `tun.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

/// Fields whose side effects belong to the host platform
/// (official: `experimental/libbox` `PlatformInterface.OpenTun`
/// receives `TunOptions` and the host applies them, e.g. Android
/// `VpnService.Builder` addRoute/addAllowedApplication/
/// setHttpProxy; `protocol/tun/inbound.go` Start hands them over
/// instead of applying them in-kernel when a platform interface is
/// present). Without a host platform these still error explicitly.
pub(crate) fn host_applied_fields(options: &TunOptions) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |cond: bool, name: &str| {
        if cond {
            out.push(name.to_string());
        }
    };
    push(options.auto_route, "auto_route");
    push(options.strict_route, "strict_route");
    push(!options.route_address.is_empty(), "route_address");
    push(
        !options.route_exclude_address.is_empty(),
        "route_exclude_address",
    );
    push(!options.include_package.is_empty(), "include_package");
    push(!options.exclude_package.is_empty(), "exclude_package");
    push(
        options
            .platform
            .as_ref()
            .and_then(|p| p.http_proxy.as_ref())
            .is_some_and(|p| p.enabled),
        "platform.http_proxy",
    );
    push(options.dns_mode == "native", "dns_mode=native");
    // Linux platform applies these in sing-tun rules()
    // (tun_linux.go); other hosts own them likewise.
    push(options.iproute2_table_index != 0, "iproute2_table_index");
    push(options.iproute2_rule_index != 0, "iproute2_rule_index");
    push(!options.include_interface.is_empty(), "include_interface");
    push(!options.exclude_interface.is_empty(), "exclude_interface");
    push(!options.include_uid.is_empty(), "include_uid");
    push(!options.include_uid_range.is_empty(), "include_uid_range");
    push(!options.exclude_uid.is_empty(), "exclude_uid");
    push(!options.exclude_uid_range.is_empty(), "exclude_uid_range");
    out
}

/// Fields the kernel itself cannot honor yet even with a host
/// platform; setting any of them is a start-time error listing all
/// of them (never silently ignored).
pub(crate) fn unimplemented_platform_fields(options: &TunOptions) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |cond: bool, name: &str| {
        if cond {
            out.push(name.to_string());
        }
    };
    push(options.auto_redirect, "auto_redirect");
    // Sub-fields are inert without auto_redirect (official
    // protocol/tun/inbound.go only consumes marks/nfqueue/
    // fallback index inside the AutoRedirect branch), so they
    // only error together with it.
    if options.auto_redirect {
        push(
            options.auto_redirect_disable_mark_mode,
            "auto_redirect_disable_mark_mode",
        );
        push(
            options.auto_redirect_input_mark != 0,
            "auto_redirect_input_mark",
        );
        push(
            options.auto_redirect_output_mark != 0,
            "auto_redirect_output_mark",
        );
        push(
            options.auto_redirect_reset_mark != 0,
            "auto_redirect_reset_mark",
        );
        push(options.auto_redirect_nfqueue != 0, "auto_redirect_nfqueue");
        push(
            options.auto_redirect_iproute2_fallback_rule_index != 0,
            "auto_redirect_iproute2_fallback_rule_index",
        );
    }
    push(options.netns.is_some(), "netns");
    push(options.multi_queue, "multi_queue");
    push(options.exclude_mptcp, "exclude_mptcp");
    push(!options.route_address_set.is_empty(), "route_address_set");
    push(
        !options.route_exclude_address_set.is_empty(),
        "route_exclude_address_set",
    );
    push(
        !options.include_android_user.is_empty(),
        "include_android_user",
    );
    push(
        !options.include_mac_address.is_empty(),
        "include_mac_address",
    );
    push(
        !options.exclude_mac_address.is_empty(),
        "exclude_mac_address",
    );
    out
}

pub use common::dns_servfail;

/// `name type N` label of the first question, for hijack logs.
pub(crate) fn dns_question_label(query: &[u8]) -> String {
    if query.len() < 12 || u16::from_be_bytes([query[4], query[5]]) == 0 {
        return "<no question>".to_string();
    }
    let mut labels = Vec::new();
    let mut pos = 12usize;
    loop {
        if pos >= query.len() {
            return "<bad question>".to_string();
        }
        let len = query[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > query.len() {
            return "<bad question>".to_string();
        }
        labels.push(String::from_utf8_lossy(&query[pos..pos + len]).into_owned());
        pos += len;
    }
    if pos + 2 > query.len() {
        return "<bad question>".to_string();
    }
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    let qtype = match qtype {
        1 => "A".to_string(),
        28 => "AAAA".to_string(),
        5 => "CNAME".to_string(),
        16 => "TXT".to_string(),
        33 => "SRV".to_string(),
        64 => "SVCB".to_string(),
        65 => "HTTPS".to_string(),
        other => format!("type{other}"),
    };
    format!("{} {qtype}", labels.join("."))
}

/// Whether a UDP payload looks like a DNS query (common/sniff
/// dns packet sniffer shape): header + one question name.
#[cfg(test)]
pub(crate) fn looks_like_dns_query(payload: &[u8]) -> bool {
    if payload.len() < 17 {
        return false;
    }
    // QR=0 query, qdcount 1..=16.
    if payload[2] & 0x80 != 0 {
        return false;
    }
    let qd = u16::from_be_bytes([payload[4], payload[5]]);
    if qd == 0 || qd > 16 {
        return false;
    }
    let mut pos = 12usize;
    loop {
        if pos >= payload.len() {
            return false;
        }
        let len = payload[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > payload.len() {
            return false;
        }
        pos += len;
    }
    pos + 4 <= payload.len()
}

/// RFC 1071 checksum; a buffer carrying a valid checksum
/// field folds to 0.
pub(crate) fn packet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(crate) fn transport_checksum_valid(
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    segment: &[u8],
) -> bool {
    // Sum pseudo-header and segment in place; building a
    // concatenated Vec copied every ingress payload.
    let mut pseudo = [0u8; 40];
    let pseudo_len = match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            pseudo[..4].copy_from_slice(&src.octets());
            pseudo[4..8].copy_from_slice(&dst.octets());
            pseudo[9] = protocol;
            pseudo[10..12].copy_from_slice(&(segment.len() as u16).to_be_bytes());
            12
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            pseudo[..16].copy_from_slice(&src.octets());
            pseudo[16..32].copy_from_slice(&dst.octets());
            pseudo[32..36].copy_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo[39] = protocol;
            40
        }
        _ => return false,
    };
    checksum_sum(&pseudo[..pseudo_len], segment) == 0xffff
}

/// Ones-complement sum over two slices without copying
/// (pseudo-header length is always even).
pub(crate) fn checksum_sum(a: &[u8], b: &[u8]) -> u16 {
    fn add(sum: &mut u32, data: &[u8]) {
        let (chunks, remainder) = data.as_chunks::<2>();
        if data.len() >= 128 {
            *sum += netstack::stack::ip_word_sum(data);
        } else {
            for chunk in chunks {
                *sum += u16::from_be_bytes(*chunk) as u32;
            }
        }
        if let Some(&last) = remainder.first() {
            *sum += (last as u32) << 8;
        }
    }
    let mut sum: u32 = 0;
    add(&mut sum, a);
    add(&mut sum, b);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Validate one ingress packet before dispatch and trim it to
/// its IP total/payload length (and UDP length). `None` drops
/// the packet. Fragments are reassembled before reaching this
/// point, so transport checksums cover a complete segment.
pub(crate) fn validate_ingress_packet(
    packet: Vec<u8>,
    parsed: &netstack::stack::ParsedPacket,
    stats: &Arc<StatsInner>,
) -> Option<Vec<u8>> {
    let protocol = parsed.protocol;
    let result = validated_datagram(packet, parsed);
    if result.is_none() && protocol == PROTO_UDP {
        stats.udp_dropped.fetch_add(1, Ordering::Relaxed);
    }
    result
}

/// Also used after reassembly on a FlowPort, before accepting a reverse
/// mapping. In particular a corrupt UDP datagram cannot be repaired by NAT.
pub(crate) fn validated_datagram(
    mut packet: Vec<u8>,
    parsed: &netstack::stack::ParsedPacket,
) -> Option<Vec<u8>> {
    if parsed.fragmented {
        return None;
    }
    let header_len = parsed.payload_offset;
    let total_len = match parsed.src {
        IpAddr::V4(_) => {
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < header_len
                || total > packet.len()
                || packet_checksum(&packet[..header_len]) != 0
            {
                return None;
            }
            total
        }
        IpAddr::V6(_) => {
            // Payload length counts extension headers too, so it
            // is relative to the fixed 40-byte header, not to
            // the upper-layer offset.
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let total = parsed.ip_header_len + payload_len;
            if total < header_len || total > packet.len() {
                return None;
            }
            total
        }
    };
    packet.truncate(total_len);
    let payload = &packet[header_len..];
    let valid = match parsed.protocol {
        PROTO_TCP => {
            payload.len() >= 20
                && {
                    let data_offset = (payload[12] >> 4) as usize * 4;
                    (20..=payload.len()).contains(&data_offset)
                }
                // Port 0 is reserved (RFC 6335): never create a
                // flow dialing or answering port 0.
                && u16::from_be_bytes([payload[0], payload[1]]) != 0
                && u16::from_be_bytes([payload[2], payload[3]]) != 0
                && transport_checksum_valid(parsed.src, parsed.dst, PROTO_TCP, payload)
        }
        PROTO_UDP => {
            let udp_len = if payload.len() >= 8 {
                u16::from_be_bytes([payload[4], payload[5]]) as usize
            } else {
                0
            };
            let ports_ok = payload.len() >= 8
                && u16::from_be_bytes([payload[0], payload[1]]) != 0
                && u16::from_be_bytes([payload[2], payload[3]]) != 0;
            let checksum_ok = if ports_ok && (8..=payload.len()).contains(&udp_len) {
                let segment = &payload[..udp_len];
                let stored = u16::from_be_bytes([segment[6], segment[7]]);
                // Zero checksum: legal for IPv4 (RFC 768),
                // invalid for IPv6 (RFC 8200 section 8.1).
                if stored == 0 {
                    parsed.src.is_ipv4()
                } else {
                    transport_checksum_valid(parsed.src, parsed.dst, PROTO_UDP, segment)
                }
            } else {
                false
            };
            if checksum_ok && header_len + udp_len < packet.len() {
                // Trim in-IP padding as well as link padding. Relays must
                // not forward an IP length larger than the resulting buffer.
                let len = header_len + udp_len;
                packet.truncate(len);
                if parsed.src.is_ipv4() {
                    packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                    packet[10..12].fill(0);
                    let sum = packet_checksum(&packet[..header_len]);
                    packet[10..12].copy_from_slice(&sum.to_be_bytes());
                } else {
                    packet[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
                }
            }
            checksum_ok
        }
        // Echo and error types both require the complete eight-byte
        // header. Echo replies and requests must use code zero.
        PROTO_ICMPV4 => {
            parsed.src.is_ipv4()
                && payload.len() >= 8
                && (!matches!(payload[0], 0 | 8) || payload[1] == 0)
                && packet_checksum(payload) == 0
        }
        PROTO_ICMPV6 => {
            parsed.src.is_ipv6()
                && payload.len() >= 8
                && (!matches!(payload[0], 128 | 129) || payload[1] == 0)
                && transport_checksum_valid(parsed.src, parsed.dst, PROTO_ICMPV6, payload)
        }
        _ => true,
    };
    valid.then_some(packet)
}

/// Bounded IP fragment reassembly (sing-tun
/// `flow_fragment.go`). IPv4 fragments always; IPv6 with the
/// Fragment header anywhere in the extension chain (the
/// unfragmentable part is preserved, RFC 8200 section 4.5).
/// Overlap discards the whole set (RFC 8200 section
/// 4.5); incomplete sets expire after 3s. Caps bound
/// memory under fragment floods and follow the official
/// sing-tun sizing: 8 reassembly entries (the buffer
/// profile's `reassembly_entries`: full 8, compact 4),
/// 64KiB reassembled payload each. The previous
/// 256 sets / 30s held up to ~16MiB of fragments.
pub(crate) struct FragmentCache {
    pub(crate) sets: HashMap<FragKey, FragSet>,
    max_sets: usize,
    pub(crate) expired: u64,
}

impl Default for FragmentCache {
    fn default() -> Self {
        Self::with_max_sets(FRAG_MAX_SETS)
    }
}

pub(crate) type FragKey = (IpAddr, IpAddr, u32, u8);

pub(crate) struct FragSet {
    pub(crate) created: Instant,
    /// First fragment's IP header (v4) / unfragmentable part
    /// (v6 fixed header + extension headers before the
    /// Fragment header, next-header already relinked),
    /// patched on completion.
    pub(crate) header: Vec<u8>,
    /// Whole offset-0 fragment packet, for the ICMP
    /// time-exceeded quote when the set times out.
    pub(crate) first_fragment: Option<Vec<u8>>,
    /// (offset, data) pieces, non-overlapping.
    pub(crate) pieces: Vec<(usize, Vec<u8>)>,
    pub(crate) total: Option<usize>,
    pub(crate) bytes: usize,
}

pub(crate) const FRAG_MAX_SETS: usize = 8;
pub(crate) const FRAG_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

impl FragmentCache {
    pub(crate) fn with_max_sets(max_sets: usize) -> Self {
        Self {
            sets: HashMap::new(),
            max_sets: max_sets.max(1),
            expired: 0,
        }
    }

    /// Expire incomplete sets; returns the held first
    /// fragments of expired sets so the caller can answer
    /// ICMP time-exceeded (fragment reassembly, RFC 8200
    /// section 4.5 / RFC 792 type 11 code 1). Sets without
    /// their first fragment expire silently.
    pub(crate) fn sweep(&mut self) -> Vec<Vec<u8>> {
        let mut expired_first = Vec::new();
        let before = self.sets.len();
        self.sets.retain(|_, set| {
            if set.created.elapsed() < FRAG_TIMEOUT {
                true
            } else {
                if let Some(first) = set.first_fragment.take() {
                    expired_first.push(first);
                }
                false
            }
        });
        self.expired += (before - self.sets.len()) as u64;
        expired_first
    }

    #[cfg(test)]
    pub(crate) fn push(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        self.ingest(packet, |_| {}).ok().flatten()
    }

    /// Ok(None) holds a valid fragment, Err rejects a piece or set.
    pub(crate) fn ingest(
        &mut self,
        packet: &[u8],
        mut on_expiry: impl FnMut(Vec<u8>),
    ) -> Result<Option<Vec<u8>>, ()> {
        let (key, header, offset, more, data) = parse_fragment(packet).ok_or(())?;
        if data.is_empty() || offset + data.len() > 65535 {
            return Err(());
        }
        // Non-final fragments carry a multiple of 8 bytes
        // (RFC 791 / RFC 8200 section 4.5).
        if more && data.len() % 8 != 0 {
            return Err(());
        }
        // Atomic fragments are independent datagrams, never pieces
        // of a concurrent set that happens to reuse their identifier.
        if offset == 0 && !more {
            return Err(());
        }
        if key.0.is_ipv6() && offset == 0 {
            // RFC 7112: the complete upper-layer header must fit in the
            // first fragment, even behind fragmentable extensions.
            if !complete_first_v6_header(key.3, data) {
                self.sets.remove(&key);
                return Err(());
            }
        }
        // An expired set under this key must not merge
        // with a new datagram reusing the identification.
        if self
            .sets
            .get(&key)
            .is_some_and(|set| set.created.elapsed() >= FRAG_TIMEOUT)
        {
            if let Some(first) = self.sets.remove(&key).and_then(|set| set.first_fragment) {
                on_expiry(first);
            }
            self.expired += 1;
        }
        if !self.sets.contains_key(&key) && self.sets.len() >= self.max_sets {
            for first in self.sweep() {
                on_expiry(first);
            }
            if self.sets.len() >= self.max_sets {
                // Every deadline is created + FRAG_TIMEOUT. Reuse the
                // earliest slot without reporting a timeout or quoting it.
                if let Some((&oldest, _)) = self.sets.iter().min_by_key(|(_, set)| set.created) {
                    self.sets.remove(&oldest);
                }
            }
        }
        let end = offset + data.len();
        let set = self.sets.entry(key).or_insert_with(|| FragSet {
            created: Instant::now(),
            header: Vec::new(),
            first_fragment: None,
            pieces: Vec::new(),
            total: None,
            bytes: 0,
        });
        // A piece beyond the declared final length, or a final
        // fragment that contradicts an earlier total / leaves
        // already-held pieces beyond it, poisons the set. Byte
        // count alone is not coverage: pieces [0..16, 24..32,
        // 32..40] sum to a declared total of 32 but would write
        // past the reassembly buffer.
        let declared_total = if more {
            set.total
        } else {
            match set.total {
                Some(existing) if existing != end => {
                    self.sets.remove(&key);
                    return Err(());
                }
                _ => Some(end),
            }
        };
        if declared_total.is_some_and(|total| {
            end > total
                || set
                    .pieces
                    .iter()
                    .any(|(piece_offset, piece)| piece_offset + piece.len() > total)
        }) {
            self.sets.remove(&key);
            return Err(());
        }
        // Overlap (including exact retransmit of a piece with
        // different bytes) discards the set.
        for (piece_offset, piece) in &set.pieces {
            if offset < piece_offset + piece.len() && *piece_offset < offset + data.len() {
                if *piece_offset == offset
                    && piece.as_slice() == data
                    && more == (set.total != Some(end))
                {
                    return Ok(None); // exact duplicate: keep waiting
                }
                self.sets.remove(&key);
                return Err(());
            }
        }
        if offset == 0 {
            set.header = header;
            set.first_fragment = Some(packet.to_vec());
        }
        if !more {
            set.total = Some(end);
        }
        set.bytes += data.len();
        if set.bytes > 65535 {
            self.sets.remove(&key);
            return Err(());
        }
        set.pieces.push((offset, data.to_vec()));
        let Some(total) = set.total else {
            return Ok(None);
        };
        if set.bytes != total || set.header.is_empty() {
            return Ok(None);
        }
        // Reassembly requires exact continuous coverage of
        // [0, total), not merely a matching byte sum, and the
        // patched length fields must not truncate.
        let mut ranges: Vec<(usize, usize)> = set
            .pieces
            .iter()
            .map(|(piece_offset, piece)| (*piece_offset, piece_offset + piece.len()))
            .collect();
        ranges.sort_unstable();
        let mut covered = 0usize;
        for (start, end) in ranges {
            if start != covered || end > total {
                self.sets.remove(&key);
                return Err(());
            }
            covered = end;
        }
        if covered != total {
            return Err(());
        }
        let header_len = set.header.len();
        let length_fits = match key.0 {
            IpAddr::V4(_) => header_len.checked_add(total).is_some_and(|n| n <= 65535),
            IpAddr::V6(_) => (header_len - 40) + total <= 65535,
        };
        if !length_fits {
            self.sets.remove(&key);
            return Err(());
        }
        let set = self.sets.remove(&key).ok_or(())?;
        let mut payload = vec![0u8; total];
        for (piece_offset, piece) in &set.pieces {
            payload[*piece_offset..*piece_offset + piece.len()].copy_from_slice(piece);
        }
        let mut out = set.header;
        match key.0 {
            IpAddr::V4(_) => {
                let total_len = out.len() + total;
                out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                // Clear MF + fragment offset, keep DF/reserved.
                let field = u16::from_be_bytes([out[6], out[7]]) & 0x8000;
                out[6..8].copy_from_slice(&field.to_be_bytes());
                out[10..12].copy_from_slice(&[0, 0]);
                let header_len = out.len();
                let sum = packet_checksum(&out[..header_len]);
                out[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            IpAddr::V6(_) => {
                // Payload length covers the unfragmentable
                // extension headers kept in the template plus
                // the reassembled fragmentable part; the
                // next-header chain was relinked at parse time.
                let payload_len = (out.len() - 40) + total;
                out[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            }
        }
        out.extend_from_slice(&payload);
        Ok(Some(out))
    }
}

fn complete_first_v6_header(mut next: u8, mut data: &[u8]) -> bool {
    for _ in 0..16 {
        let len = match next {
            0 | 44 => return false,
            43 | 60 if data.len() >= 2 => (usize::from(data[1]) + 1) * 8,
            51 if data.len() >= 2 => (usize::from(data[1]) + 2) * 4,
            43 | 51 | 60 => return false,
            PROTO_TCP => {
                return data.len() >= 20
                    && (20..=data.len()).contains(&(usize::from(data[12] >> 4) * 4))
            }
            PROTO_UDP | PROTO_ICMPV6 => return data.len() >= 8,
            _ => return !data.is_empty(),
        };
        if len > data.len() {
            return false;
        }
        next = data[0];
        data = &data[len..];
    }
    false
}

/// (key, header template, offset, more-fragments, data)
#[allow(clippy::type_complexity)]
pub(crate) fn parse_fragment(packet: &[u8]) -> Option<(FragKey, Vec<u8>, usize, bool, &[u8])> {
    match packet.first()? >> 4 {
        4 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < ihl || total > packet.len() || packet_checksum(&packet[..ihl]) != 0 {
                return None;
            }
            let field = u16::from_be_bytes([packet[6], packet[7]]);
            // DF and reserved bits cannot describe a fragmented datagram.
            if field & 0xc000 != 0 {
                return None;
            }
            let more = field & 0x2000 != 0;
            let offset = (field & 0x1fff) as usize * 8;
            let src = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let dst = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            let id = u16::from_be_bytes([packet[4], packet[5]]) as u32;
            Some((
                (src, dst, id, packet[9]),
                packet[..ihl].to_vec(),
                offset,
                more,
                &packet[ihl..total],
            ))
        }
        6 => {
            // Walk the extension chain to the Fragment header
            // (RFC 8200 section 4.5): the unfragmentable part
            // is the fixed header plus every extension header
            // before it (Hop-by-Hop, Destination Options,
            // Routing, AH); the fragmentable part follows the
            // Fragment header. The header template keeps the
            // unfragmentable part with the preceding
            // next-header field relinked to the Fragment
            // header's next-header, so reassembly is template
            // + concatenated fragmentable parts.
            if packet.len() < 48 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let total = 40 + payload_len;
            if total > packet.len() {
                return None;
            }
            let mut protocol = packet[6];
            let mut offset = 40usize;
            // Offset of the next-header field naming `protocol`.
            let mut next_header_field = 6usize;
            let (frag_offset, frag_next) = loop {
                if protocol == 44 {
                    break (offset, *packet.get(offset)?);
                }
                let header_len = match protocol {
                    0 | 43 | 60 => ((*packet.get(offset + 1)? as usize) + 1) * 8,
                    51 => ((*packet.get(offset + 1)? as usize) + 2) * 4,
                    _ => return None,
                };
                let next = *packet.get(offset)?;
                next_header_field = offset;
                offset = offset.checked_add(header_len)?;
                if offset + 8 > total {
                    return None;
                }
                protocol = next;
            };
            if frag_offset + 8 > total {
                return None;
            }
            let field = u16::from_be_bytes([packet[frag_offset + 2], packet[frag_offset + 3]]);
            let more = field & 0x0001 != 0;
            let offset = ((field >> 3) & 0x1fff) as usize * 8;
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            let id = u32::from_be_bytes([
                packet[frag_offset + 4],
                packet[frag_offset + 5],
                packet[frag_offset + 6],
                packet[frag_offset + 7],
            ]);
            if matches!(frag_next, 0 | 44) {
                return None;
            }
            let mut header = packet[..frag_offset].to_vec();
            header[next_header_field] = frag_next;
            Some((
                (
                    IpAddr::V6(Ipv6Addr::from(src)),
                    IpAddr::V6(Ipv6Addr::from(dst)),
                    id,
                    frag_next,
                ),
                header,
                offset,
                more,
                &packet[frag_offset + 8..total],
            ))
        }
        _ => None,
    }
}
