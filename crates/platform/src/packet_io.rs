//! Packet-IO batching and offload primitives (sing-tun 1:1
//! batch 4).
//!
//! Reference semantics (compared, not copied): sing-tun
//! `tun_offload.go` (`GSOOptions`, `GSOSplit`: segment a
//! TSO/USO aggregate into MTU packets, FIN/PSH only on the
//! last segment, IPv4 ID increments, per-segment checksums,
//! `NeedsCsum` completes a pseudo-header partial checksum),
//! `tun_offload_linux.go` (virtio_net_hdr layout, GRO
//! coalescing of consecutive same-flow TCP/UDP packets into
//! one GSO aggregate for the TUN fd, `gsoMaxSize` 65536),
//! `stack_go_profile.go` (readBatch / slabPoolLowWater /
//! readBufferIdle profile values), `stack_go_ring.go`
//! (slab pool: reuse down to a low-water mark, discard
//! instead of pooling under memory pressure),
//! `stack_go_io_linux.go` (burst reads up to the batch size,
//! writev frames with a virtio header prefix when
//! IFF_VNET_HDR is on, UDP segment runs coalesced, transmit
//! offload probed and disabled on EINVAL/EIO/EOPNOTSUPP).
//!
//! This module is platform-neutral and pure: the Linux TUN
//! pump in `platform::linux_tun` owns the fd syscalls
//! (IFF_VNET_HDR, TUNSETOFFLOAD), the TUN stack task owns
//! batching and per-queue engines. Android/host fd paths do
//! not use virtio headers (the host fd has no IFF_VNET_HDR),
//! exactly as upstream only enables GSO on Linux without a
//! platform interface (`protocol/tun/inbound.go`:
//! `enableGSO = tunMTU < 49152` for stack ""/"go"/"gvisor").

use std::net::IpAddr;

/// sing-tun `goPacketBatchSize` (stack_go_udp.go): frames per
/// read burst / write batch on the platform IO.
pub const PACKET_BATCH_SIZE: usize = 32;
/// sing-tun `gsoMaxSize` (tun_offload_linux.go): largest
/// aggregate the kernel hands to / accepts from a vnet-hdr
/// TUN fd.
pub const GSO_MAX_SIZE: usize = 65536;
/// sizeof(struct virtio_net_hdr) without the mergeable-rx
/// num_buffers field (kernel include/uapi/linux/virtio_net.h).
pub const VIRTIO_NET_HDR_LEN: usize = 10;

pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
pub const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;

/// virtio_net_hdr, native endian on the wire to the kernel
/// (the fd ABI is host-endian, unlike the packet itself).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VirtioNetHdr {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < VIRTIO_NET_HDR_LEN {
            return None;
        }
        Some(VirtioNetHdr {
            flags: bytes[0],
            gso_type: bytes[1],
            hdr_len: u16::from_ne_bytes([bytes[2], bytes[3]]),
            gso_size: u16::from_ne_bytes([bytes[4], bytes[5]]),
            csum_start: u16::from_ne_bytes([bytes[6], bytes[7]]),
            csum_offset: u16::from_ne_bytes([bytes[8], bytes[9]]),
        })
    }

    pub fn encode(&self, out: &mut [u8; VIRTIO_NET_HDR_LEN]) {
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
    }

    pub fn needs_csum(&self) -> bool {
        self.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0
    }
}

/// One's-complement sum (not negated) over `data` seeded with
/// `initial`, folded to 16 bits.
fn csum_fold(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
        if sum >> 31 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Pseudo-header partial sum for a TCP/UDP segment: the value
/// a NEEDS_CSUM virtio header expects pre-filled in the
/// transport checksum field.
fn pseudo_header_sum(src: &[u8], dst: &[u8], protocol: u8, segment_len: usize) -> u16 {
    let mut sum: u32 = protocol as u32 + segment_len as u32;
    for addr in [src, dst] {
        let (chunks, _) = addr.as_chunks::<2>();
        for chunk in chunks {
            sum += u16::from_be_bytes(*chunk) as u32;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Complete a NEEDS_CSUM packet in place: the checksum field
/// carries the pseudo-header partial sum, the final checksum
/// covers the transport segment seeded with it (sing-tun
/// GSOSplit GSONone+NeedsCsum path). Returns false when the
/// header offsets fall outside the packet.
fn complete_partial_checksum(packet: &mut [u8], hdr: &VirtioNetHdr) -> bool {
    let start = hdr.csum_start as usize;
    let at = start + hdr.csum_offset as usize;
    if at + 2 > packet.len() || start > packet.len() {
        return false;
    }
    let initial = u16::from_be_bytes([packet[at], packet[at + 1]]) as u32;
    packet[at] = 0;
    packet[at + 1] = 0;
    let mut sum = !csum_fold(&packet[start..], initial);
    if sum == 0 {
        sum = 0xffff;
    }
    packet[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    true
}

/// Split one kernel aggregate (virtio header already parsed)
/// into MTU-sized packets with full checksums — the ingress
/// half of GSO (sing-tun `GSOSplit`). A GSONone packet passes
/// through (completing a partial checksum when asked).
/// Malformed aggregates return an empty vec; the caller
/// counts and drops them, as upstream skips unparseable
/// virtio reads.
pub fn gso_split(packet: &[u8], hdr: &VirtioNetHdr) -> Vec<Vec<u8>> {
    if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
        let mut packet = packet.to_vec();
        if hdr.needs_csum() && !complete_partial_checksum(&mut packet, hdr) {
            return Vec::new();
        }
        return vec![packet];
    }
    let protocol = match hdr.gso_type {
        VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6 => 6u8,
        VIRTIO_NET_HDR_GSO_UDP_L4 => 17u8,
        _ => return Vec::new(),
    };
    let hdr_len = hdr.hdr_len as usize;
    let csum_start = hdr.csum_start as usize;
    let gso_size = hdr.gso_size as usize;
    if gso_size == 0 || hdr_len > packet.len() || csum_start > hdr_len {
        return Vec::new();
    }
    let version = packet.first().map(|b| b >> 4).unwrap_or(0);
    let (src_range, addr_len) = match version {
        4 if hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV6 => (12..16, 4),
        6 if hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV4 => (8..24, 16),
        _ => return Vec::new(),
    };
    if packet.len() < src_range.end + addr_len {
        return Vec::new();
    }
    let payload = &packet[hdr_len..];
    if payload.len() <= gso_size {
        // Single segment: still normalize lengths/checksum,
        // the aggregate header fields may describe the whole
        // pre-segmentation packet.
        let mut single = packet.to_vec();
        if !fix_segment(&mut single, hdr, protocol, version, csum_start, 0) {
            return Vec::new();
        }
        return vec![single];
    }
    let first_seq = if protocol == 6 {
        if csum_start + 8 > packet.len() {
            return Vec::new();
        }
        u32::from_be_bytes([
            packet[csum_start + 4],
            packet[csum_start + 5],
            packet[csum_start + 6],
            packet[csum_start + 7],
        ])
    } else {
        0
    };
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut index = 0usize;
    while offset < payload.len() {
        let end = (offset + gso_size).min(payload.len());
        let last = end == payload.len();
        let mut segment = Vec::with_capacity(hdr_len + (end - offset));
        segment.extend_from_slice(&packet[..hdr_len]);
        segment.extend_from_slice(&payload[offset..end]);
        if protocol == 6 {
            let seq = first_seq.wrapping_add((index * gso_size) as u32);
            segment[csum_start + 4..csum_start + 8].copy_from_slice(&seq.to_be_bytes());
            if !last {
                // FIN/PSH belong to the final segment only.
                segment[csum_start + 13] &= !(0x01 | 0x08);
            }
        }
        if !fix_segment(&mut segment, hdr, protocol, version, csum_start, index) {
            return Vec::new();
        }
        out.push(segment);
        offset = end;
        index += 1;
    }
    out
}

/// Rewrite IP/transport length fields and checksums of one
/// segment produced by [`gso_split`].
fn fix_segment(
    segment: &mut [u8],
    hdr: &VirtioNetHdr,
    protocol: u8,
    version: u8,
    csum_start: usize,
    index: usize,
) -> bool {
    let total = segment.len();
    if total > u16::MAX as usize {
        return false;
    }
    match version {
        4 => {
            if total < 20 {
                return false;
            }
            if index > 0 {
                let id = u16::from_be_bytes([segment[4], segment[5]]);
                segment[4..6].copy_from_slice(&id.wrapping_add(index as u16).to_be_bytes());
            }
            segment[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            segment[10..12].copy_from_slice(&[0, 0]);
            let ihl = (segment[0] & 0x0f) as usize * 4;
            if ihl < 20 || ihl > total {
                return false;
            }
            let sum = !csum_fold(&segment[..ihl], 0);
            segment[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        6 => {
            if total < 40 || total - csum_start > u16::MAX as usize {
                return false;
            }
            let payload_len = (total - 40) as u16;
            segment[4..6].copy_from_slice(&payload_len.to_be_bytes());
        }
        _ => return false,
    }
    if protocol == 17 {
        // UDP length covers header + payload of this segment.
        let udp_len = (total - csum_start) as u16;
        if csum_start + 6 > total {
            return false;
        }
        segment[csum_start + 4..csum_start + 6].copy_from_slice(&udp_len.to_be_bytes());
    }
    let at = csum_start + hdr.csum_offset as usize;
    if at + 2 > total {
        return false;
    }
    let (src, dst) = if version == 4 {
        (&segment[12..16], &segment[16..20])
    } else {
        (&segment[8..24], &segment[24..40])
    };
    let pseudo = pseudo_header_sum(src, dst, protocol, total - csum_start);
    segment[at..at + 2].copy_from_slice(&[0, 0]);
    let mut sum = !csum_fold(&segment[csum_start..], pseudo as u32);
    if sum == 0 {
        sum = 0xffff;
    }
    segment[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    true
}

/// One egress packet ready for a vnet-hdr TUN fd: either a
/// plain packet (zero virtio header) or a GRO-coalesced
/// aggregate carrying GSO metadata.
#[derive(Debug, Clone)]
pub struct GroPacket {
    pub packet: Vec<u8>,
    /// Virtio header to prefix; `None` = zero header.
    pub hdr: Option<VirtioNetHdr>,
    /// How many input packets this aggregate replaces.
    pub coalesced: usize,
}

struct Parsed {
    version: u8,
    protocol: u8,
    ip_hdr_len: usize,
    transport_hdr_len: usize,
    payload_len: usize,
    seq: u32,
    flags: u8,
}

fn parse_gro_candidate(packet: &[u8]) -> Option<Parsed> {
    let version = packet.first()? >> 4;
    let (protocol, ip_hdr_len) = match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            // Fragmented packets never coalesce.
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if ihl < 20 || ihl > packet.len() || frag & 0x3fff != 0 {
                return None;
            }
            (packet[9], ihl)
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            // Only a bare next-header TCP/UDP coalesces; any
            // extension header opts out.
            (packet[6], 40)
        }
        _ => return None,
    };
    let rest = &packet[ip_hdr_len..];
    match protocol {
        6 => {
            if rest.len() < 20 {
                return None;
            }
            let data_offset = (rest[12] >> 4) as usize * 4;
            let flags = rest[13];
            // SYN/FIN/RST/URG/ECE/CWR segments stay single:
            // handshake and teardown must reach the kernel
            // exactly as the engine emitted them.
            if data_offset < 20 || data_offset > rest.len() || flags & 0xf7 != 0x10 {
                return None;
            }
            let payload = &rest[data_offset..];
            if payload.is_empty() {
                return None;
            }
            Some(Parsed {
                version,
                protocol,
                ip_hdr_len,
                transport_hdr_len: data_offset,
                payload_len: payload.len(),
                seq: u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]),
                flags,
            })
        }
        17 => {
            if rest.len() < 8 {
                return None;
            }
            let udp_len = u16::from_be_bytes([rest[4], rest[5]]) as usize;
            if udp_len < 8 || ip_hdr_len + udp_len != packet.len() {
                return None;
            }
            let payload = &rest[8..udp_len];
            if payload.is_empty() {
                return None;
            }
            Some(Parsed {
                version,
                protocol,
                ip_hdr_len,
                transport_hdr_len: 8,
                payload_len: payload.len(),
                seq: 0,
                flags: 0,
            })
        }
        _ => None,
    }
}

/// Can `next` extend the aggregate started by `first` whose
/// payload so far is `aggregate_payload` bytes in segments of
/// `gso_size`? Headers must match except the fields GSO
/// rewrites (lengths, IDs, checksums, TCP seq/PSH).
fn can_coalesce(
    first: &[u8],
    first_parsed: &Parsed,
    next: &[u8],
    next_parsed: &Parsed,
    aggregate_payload: usize,
    gso_size: usize,
) -> bool {
    if first_parsed.version != next_parsed.version
        || first_parsed.protocol != next_parsed.protocol
        || first_parsed.ip_hdr_len != next_parsed.ip_hdr_len
        || first_parsed.transport_hdr_len != next_parsed.transport_hdr_len
    {
        return false;
    }
    // Segment size uniform except a short final segment.
    if next_parsed.payload_len > gso_size {
        return false;
    }
    let hdr_len = first_parsed.ip_hdr_len + first_parsed.transport_hdr_len;
    if hdr_len + aggregate_payload + next_parsed.payload_len > GSO_MAX_SIZE {
        return false;
    }
    // IP header: identical except total/payload length, ID
    // and header checksum (v4 bytes 2..6 and 10..12; v6 bytes
    // 4..6). TOS/traffic class, TTL/hop limit, addresses and
    // DF must match.
    let ip = first_parsed.ip_hdr_len;
    for i in 0..ip {
        if matches!(i, 2..=5 | 10 | 11) && first_parsed.version == 4 {
            continue;
        }
        if matches!(i, 4 | 5) && first_parsed.version == 6 {
            continue;
        }
        if first[i] != next[i] {
            return false;
        }
    }
    // Transport header: identical except seq (TCP), length
    // (UDP), checksum, and the PSH bit.
    let start = ip;
    let end = ip + first_parsed.transport_hdr_len;
    for i in start..end {
        let rel = i - start;
        if first_parsed.protocol == 6 && matches!(rel, 4..=7 | 16 | 17) {
            continue;
        }
        if first_parsed.protocol == 17 && matches!(rel, 4..=7) {
            continue;
        }
        let (a, b) = if first_parsed.protocol == 6 && rel == 13 {
            (first[i] & !0x08, next[i] & !0x08)
        } else {
            (first[i], next[i])
        };
        if a != b {
            return false;
        }
    }
    if first_parsed.protocol == 6 {
        // Sequence must continue exactly where the aggregate
        // payload ends.
        let expected = first_parsed.seq.wrapping_add(aggregate_payload as u32);
        if next_parsed.seq != expected {
            return false;
        }
    }
    true
}

/// GRO-coalesce a batch of egress packets for a vnet-hdr TUN
/// fd (sing-tun `handleGRO` semantics): consecutive same-flow
/// TCP data segments / same-tuple UDP datagrams merge into
/// one GSO aggregate; everything else passes through plain.
/// Order is preserved. The aggregate checksum field carries
/// the pseudo-header partial sum and the header asks the
/// kernel to complete it (NEEDS_CSUM).
pub fn gro_coalesce(packets: Vec<Vec<u8>>) -> Vec<GroPacket> {
    let mut out: Vec<GroPacket> = Vec::with_capacity(packets.len());
    let mut iter = packets.into_iter().peekable();
    while let Some(first) = iter.next() {
        let Some(first_parsed) = parse_gro_candidate(&first) else {
            out.push(GroPacket {
                packet: first,
                hdr: None,
                coalesced: 1,
            });
            continue;
        };
        let gso_size = first_parsed.payload_len;
        let hdr_len = first_parsed.ip_hdr_len + first_parsed.transport_hdr_len;
        // Keep the original header intact until the run ends. Only payload
        // bytes are appended, so the owned head can also serve as the buffer.
        let mut aggregate = first;
        let mut payload_total = gso_size;
        let mut count = 1usize;
        let mut last_flags = first_parsed.flags;
        while let Some(next) = iter.peek() {
            // A short segment or a PSH ends the run after
            // itself; nothing may be appended behind it.
            if payload_total % gso_size != 0 || last_flags & 0x08 != 0 {
                break;
            }
            let Some(next_parsed) = parse_gro_candidate(next) else {
                break;
            };
            if !can_coalesce(
                &aggregate[..hdr_len],
                &first_parsed,
                next,
                &next_parsed,
                payload_total,
                gso_size,
            ) {
                break;
            }
            // can_coalesce checked that the two header lengths match.
            aggregate.extend_from_slice(&next[hdr_len..]);
            payload_total += next_parsed.payload_len;
            last_flags = next_parsed.flags;
            iter.next();
            count += 1;
        }
        if count == 1 {
            out.push(GroPacket {
                packet: aggregate,
                hdr: None,
                coalesced: 1,
            });
            continue;
        }
        // Rewrite aggregate header: lengths, PSH from the
        // final segment, partial checksum.
        let total = hdr_len + payload_total;
        match first_parsed.version {
            4 => {
                aggregate[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                aggregate[10..12].copy_from_slice(&[0, 0]);
                let sum = !csum_fold(&aggregate[..first_parsed.ip_hdr_len], 0);
                aggregate[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            _ => {
                let payload_len = (total - 40) as u16;
                aggregate[4..6].copy_from_slice(&payload_len.to_be_bytes());
            }
        }
        let csum_start = first_parsed.ip_hdr_len;
        let csum_offset = if first_parsed.protocol == 6 { 16 } else { 6 };
        if first_parsed.protocol == 6 {
            aggregate[csum_start + 13] = (aggregate[csum_start + 13] & !0x08) | (last_flags & 0x08);
        } else {
            let udp_len = (total - csum_start) as u16;
            aggregate[csum_start + 4..csum_start + 6].copy_from_slice(&udp_len.to_be_bytes());
        }
        let (src, dst) = if first_parsed.version == 4 {
            (&aggregate[12..16], &aggregate[16..20])
        } else {
            (&aggregate[8..24], &aggregate[24..40])
        };
        let pseudo = pseudo_header_sum(src, dst, first_parsed.protocol, total - csum_start);
        let at = csum_start + csum_offset;
        aggregate[at..at + 2].copy_from_slice(&pseudo.to_be_bytes());
        let gso_type = match (first_parsed.protocol, first_parsed.version) {
            (6, 4) => VIRTIO_NET_HDR_GSO_TCPV4,
            (6, _) => VIRTIO_NET_HDR_GSO_TCPV6,
            _ => VIRTIO_NET_HDR_GSO_UDP_L4,
        };
        out.push(GroPacket {
            packet: aggregate,
            hdr: Some(VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type,
                hdr_len: hdr_len as u16,
                gso_size: gso_size as u16,
                csum_start: csum_start as u16,
                csum_offset: csum_offset as u16,
            }),
            coalesced: count,
        });
    }
    out
}

/// Symmetric flow hash for multi-queue engine assignment:
/// both directions of a 4-tuple land on the same engine
/// (sing-tun per-queue engines with inject handover for
/// packets the kernel steered elsewhere; here the stack task
/// hashes before dispatch, so a flow never splits).
/// FNV-1a over the canonical (sorted) endpoints + protocol.
pub fn flow_hash(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, protocol: u8) -> u64 {
    let a = (src, src_port);
    let b = (dst, dst_port);
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for &byte in bytes {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for (addr, port) in [lo, hi] {
        match addr {
            IpAddr::V4(v4) => mix(&v4.octets()),
            IpAddr::V6(v6) => mix(&v6.octets()),
        }
        mix(&port.to_be_bytes());
    }
    mix(&[protocol]);
    hash
}

/// Reusable packet buffer pool (sing-tun slab pool,
/// `stack_go_ring.go`): buffers recycle down to the profile
/// low-water mark; under memory pressure releases discard
/// instead of pooling and idle trims shrink to the mark, so
/// a burst does not pin its peak footprint.
#[derive(Debug, Default)]
pub struct SlabPool {
    free: Vec<Vec<u8>>,
    low_water: usize,
    pub acquired: u64,
    pub reused: u64,
    pub discarded_pressure: u64,
}

impl SlabPool {
    pub fn new(low_water: usize) -> Self {
        SlabPool {
            free: Vec::new(),
            low_water,
            acquired: 0,
            reused: 0,
            discarded_pressure: 0,
        }
    }

    /// Take a buffer with at least `capacity` spare capacity,
    /// cleared and ready to fill.
    pub fn acquire(&mut self, capacity: usize) -> Vec<u8> {
        self.acquired += 1;
        if let Some(mut buffer) = self.free.pop() {
            self.reused += 1;
            buffer.clear();
            if buffer.capacity() < capacity {
                buffer.reserve(capacity - buffer.capacity());
            }
            buffer
        } else {
            Vec::with_capacity(capacity)
        }
    }

    /// Return a buffer. `pressure` mirrors sing-tun: any
    /// pressure level discards instead of pooling
    /// (`stack_go_ring.go` release).
    pub fn release(&mut self, mut buffer: Vec<u8>, pressure: bool) {
        if pressure {
            self.discarded_pressure += 1;
            return;
        }
        // Only pool buffers worth reusing; tiny or huge
        // outliers go back to the allocator.
        if buffer.capacity() < 512 || buffer.capacity() > 2 * GSO_MAX_SIZE {
            return;
        }
        buffer.clear();
        if self.free.len() < self.low_water.max(1) * 4 {
            self.free.push(buffer);
        }
    }

    /// Buffers currently pooled. Pump threads use this to
    /// decide whether an idle-trim timer is needed at all:
    /// at or below the low-water mark there is nothing to
    /// release, so the pump can sleep indefinitely.
    pub fn pooled(&self) -> usize {
        self.free.len()
    }

    pub fn low_water(&self) -> usize {
        self.low_water
    }

    /// Idle trim: shrink the pool to the low-water mark
    /// (sing-tun readBufferIdle release; zero under
    /// pressure).
    pub fn trim_idle(&mut self, pressure: bool) {
        let keep = if pressure { 0 } else { self.low_water };
        self.free.truncate(keep);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn tcp4(src_port: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        tcp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            443,
            seq,
            flags,
            payload,
        )
    }

    fn tcp_packet(
        src: IpAddr,
        src_port: u16,
        dst: IpAddr,
        dst_port: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut segment = Vec::new();
        segment.extend_from_slice(&src_port.to_be_bytes());
        segment.extend_from_slice(&dst_port.to_be_bytes());
        segment.extend_from_slice(&seq.to_be_bytes());
        segment.extend_from_slice(&777u32.to_be_bytes());
        segment.push(5 << 4);
        segment.push(flags);
        segment.extend_from_slice(&65535u16.to_be_bytes());
        segment.extend_from_slice(&[0, 0, 0, 0]);
        segment.extend_from_slice(payload);
        let (mut packet, src_bytes, dst_bytes) = match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let mut packet = vec![0x45, 0];
                packet.extend_from_slice(&((20 + segment.len()) as u16).to_be_bytes());
                packet.extend_from_slice(&[0, 9, 0x40, 0, 64, 6, 0, 0]);
                packet.extend_from_slice(&s.octets());
                packet.extend_from_slice(&d.octets());
                let sum = !csum_fold(&packet, 0);
                packet[10..12].copy_from_slice(&sum.to_be_bytes());
                (packet, s.octets().to_vec(), d.octets().to_vec())
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let mut packet = vec![0x60, 0, 0, 0];
                packet.extend_from_slice(&(segment.len() as u16).to_be_bytes());
                packet.extend_from_slice(&[6, 64]);
                packet.extend_from_slice(&s.octets());
                packet.extend_from_slice(&d.octets());
                (packet, s.octets().to_vec(), d.octets().to_vec())
            }
            _ => unreachable!(),
        };
        let pseudo = pseudo_header_sum(&src_bytes, &dst_bytes, 6, segment.len());
        let sum = !csum_fold(&segment, pseudo as u32);
        segment[16..18].copy_from_slice(&sum.to_be_bytes());
        packet.extend_from_slice(&segment);
        packet
    }

    fn udp4(src_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut segment = Vec::new();
        segment.extend_from_slice(&src_port.to_be_bytes());
        segment.extend_from_slice(&53u16.to_be_bytes());
        segment.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        segment.extend_from_slice(&[0, 0]);
        segment.extend_from_slice(payload);
        let src = [10, 0, 0, 2];
        let dst = [10, 0, 0, 1];
        let pseudo = pseudo_header_sum(&src, &dst, 17, segment.len());
        let mut sum = !csum_fold(&segment, pseudo as u32);
        if sum == 0 {
            sum = 0xffff;
        }
        segment[6..8].copy_from_slice(&sum.to_be_bytes());
        let mut packet = vec![0x45, 0];
        packet.extend_from_slice(&((20 + segment.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 3, 0x40, 0, 64, 17, 0, 0]);
        packet.extend_from_slice(&src);
        packet.extend_from_slice(&dst);
        let ip_sum = !csum_fold(&packet, 0);
        packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        packet.extend_from_slice(&segment);
        packet
    }

    fn transport_checksum_valid(packet: &[u8]) -> bool {
        let version = packet[0] >> 4;
        let (ip_hdr, src, dst, protocol) = if version == 4 {
            (
                (packet[0] & 0x0f) as usize * 4,
                &packet[12..16],
                &packet[16..20],
                packet[9],
            )
        } else {
            (40, &packet[8..24], &packet[24..40], packet[6])
        };
        let segment = &packet[ip_hdr..];
        let pseudo = pseudo_header_sum(src, dst, protocol, segment.len());
        csum_fold(segment, pseudo as u32) == 0xffff
    }

    #[test]
    fn virtio_hdr_roundtrip() {
        let hdr = VirtioNetHdr {
            flags: 1,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1460,
            csum_start: 20,
            csum_offset: 16,
        };
        let mut bytes = [0u8; VIRTIO_NET_HDR_LEN];
        hdr.encode(&mut bytes);
        assert_eq!(VirtioNetHdr::decode(&bytes), Some(hdr));
        assert_eq!(VirtioNetHdr::decode(&bytes[..5]), None);
    }

    #[test]
    fn gro_then_gso_split_roundtrips_tcp() {
        let payload = vec![7u8; 1460];
        let packets = vec![
            tcp4(1234, 1000, 0x10, &payload),
            tcp4(1234, 1000 + 1460, 0x10, &payload),
            tcp4(1234, 1000 + 2920, 0x18, &payload[..500]),
        ];
        let gro = gro_coalesce(packets.clone());
        assert_eq!(gro.len(), 1);
        assert_eq!(gro[0].coalesced, 3);
        let hdr = gro[0].hdr.expect("aggregate carries virtio hdr");
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(hdr.gso_size, 1460);
        assert!(hdr.needs_csum());
        // Kernel side: split back; segments must equal the
        // originals except IPv4 ID increments.
        let split = gso_split(&gro[0].packet, &hdr);
        assert_eq!(split.len(), 3);
        for (index, (got, want)) in split.iter().zip(&packets).enumerate() {
            assert_eq!(got.len(), want.len());
            assert_eq!(&got[40..], &want[40..], "payload segment {index}");
            assert!(transport_checksum_valid(got), "segment {index} csum");
            let id = u16::from_be_bytes([got[4], got[5]]);
            assert_eq!(id, 9 + index as u16);
            // PSH only on the last segment.
            assert_eq!(got[33] & 0x08 != 0, index == 2);
        }
    }

    #[test]
    fn gro_udp_and_gso_split() {
        let packets = vec![udp4(5353, &[1u8; 1200]), udp4(5353, &[2u8; 1200])];
        let gro = gro_coalesce(packets.clone());
        assert_eq!(gro.len(), 1);
        let hdr = gro[0].hdr.unwrap();
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_UDP_L4);
        let split = gso_split(&gro[0].packet, &hdr);
        assert_eq!(split.len(), 2);
        for (got, want) in split.iter().zip(&packets) {
            assert_eq!(&got[28..], &want[28..]);
            assert!(transport_checksum_valid(got));
        }
    }

    #[test]
    fn gro_respects_flow_boundaries_and_flags() {
        let payload = vec![3u8; 1000];
        // Different flow, SYN, and a sequence gap all break
        // the run; order is preserved.
        let packets = vec![
            tcp4(1111, 0, 0x10, &payload),
            tcp4(2222, 0, 0x10, &payload),
            tcp4(1111, 1000, 0x12, &payload),
            tcp4(1111, 5000, 0x10, &payload),
            tcp4(1111, 6000, 0x10, &payload),
        ];
        let gro = gro_coalesce(packets);
        let counts: Vec<usize> = gro.iter().map(|p| p.coalesced).collect();
        assert_eq!(counts, vec![1, 1, 1, 2]);
    }

    #[test]
    fn gso_split_needs_csum_single_and_malformed() {
        // Kernel hands a GSONone packet with a partial
        // checksum: completing it yields a valid checksum.
        let mut packet = tcp4(1234, 42, 0x10, b"hello");
        let pseudo = pseudo_header_sum(&packet[12..16], &packet[16..20], 6, packet.len() - 20);
        packet[36..38].copy_from_slice(&pseudo.to_be_bytes());
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            csum_start: 20,
            csum_offset: 16,
            ..Default::default()
        };
        let out = gso_split(&packet, &hdr);
        assert_eq!(out.len(), 1);
        assert!(transport_checksum_valid(&out[0]));
        // Unknown GSO type and truncated aggregates drop.
        let bad = VirtioNetHdr {
            gso_type: 99,
            ..hdr
        };
        assert!(gso_split(&packet, &bad).is_empty());
        let truncated = VirtioNetHdr {
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 60,
            gso_size: 100,
            csum_start: 20,
            csum_offset: 16,
            ..Default::default()
        };
        assert!(gso_split(&packet, &truncated).is_empty());
    }

    #[test]
    fn gro_ipv6_tcp() {
        let src = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
        let dst = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
        let payload = vec![9u8; 1400];
        let packets = vec![
            tcp_packet(src, 1234, dst, 443, 0, 0x10, &payload),
            tcp_packet(src, 1234, dst, 443, 1400, 0x18, &payload),
        ];
        let gro = gro_coalesce(packets);
        assert_eq!(gro.len(), 1);
        assert_eq!(gro[0].hdr.unwrap().gso_type, VIRTIO_NET_HDR_GSO_TCPV6);
        let split = gso_split(&gro[0].packet, &gro[0].hdr.unwrap());
        assert_eq!(split.len(), 2);
        assert!(split.iter().all(|p| transport_checksum_valid(p)));
    }

    #[test]
    fn flow_hash_symmetric_and_spreads() {
        let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let b = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(flow_hash(a, 1234, b, 443, 6), flow_hash(b, 443, a, 1234, 6));
        let mut buckets = [0usize; 4];
        for port in 1024..2024u16 {
            buckets[(flow_hash(a, port, b, 443, 6) % 4) as usize] += 1;
        }
        assert!(buckets.iter().all(|&n| n > 100), "{buckets:?}");
    }

    #[test]
    fn slab_pool_reuse_pressure_and_idle_trim() {
        let mut pool = SlabPool::new(2);
        let buffer = pool.acquire(2048);
        pool.release(buffer, false);
        assert_eq!(pool.pooled(), 1);
        let buffer = pool.acquire(1024);
        assert_eq!(pool.reused, 1);
        pool.release(buffer, true);
        assert_eq!(pool.pooled(), 0);
        assert_eq!(pool.discarded_pressure, 1);
        let held: Vec<Vec<u8>> = (0..6).map(|_| pool.acquire(2048)).collect();
        for buffer in held {
            pool.release(buffer, false);
        }
        pool.trim_idle(false);
        assert_eq!(pool.pooled(), 2);
        pool.trim_idle(true);
        assert_eq!(pool.pooled(), 0);
    }

    #[test]
    fn gro_reuses_reserved_head_across_sequence_wrap() {
        let mut head = tcp4(1234, u32::MAX - 3, 0x10, b"abcd");
        head.reserve(6);
        let storage = head.as_ptr();
        let gro = gro_coalesce(vec![
            head,
            tcp4(1234, 0, 0x10, b"efgh"),
            tcp4(1234, 4, 0x18, b"ij"),
        ]);
        assert_eq!(gro.len(), 1);
        assert_eq!(gro[0].coalesced, 3);
        assert_eq!(gro[0].packet.as_ptr(), storage);
        assert_eq!(&gro[0].packet[40..], b"abcdefghij");
        let parts = gso_split(&gro[0].packet, &gro[0].hdr.unwrap());
        assert_eq!(parts.len(), 3);
        for (i, seq) in [u32::MAX - 3, 0, 4].into_iter().enumerate() {
            assert_eq!(&parts[i][24..28], &seq.to_be_bytes());
            assert_eq!(parts[i][33] & 0x08 != 0, i == 2);
            assert!(transport_checksum_valid(&parts[i]));
        }
    }

    #[test]
    fn gro_preserves_unmatched_head_and_restarts_after_short_tail() {
        let first = udp4(1000, b"one");
        let expected = first.clone();
        let storage = first.as_ptr();
        let gro = gro_coalesce(vec![
            first,
            udp4(1001, b"abcd"),
            udp4(1001, b"ef"),
            udp4(1001, b"ghij"),
            udp4(1001, b"klmn"),
        ]);
        assert_eq!(gro.len(), 3);
        assert_eq!(gro[0].packet, expected);
        assert_eq!(gro[0].packet.as_ptr(), storage);
        assert_eq!(gro[0].coalesced, 1);
        assert!(gro[0].hdr.is_none());
        for (frame, payload) in gro[1..].iter().zip([&b"abcdef"[..], &b"ghijklmn"[..]]) {
            assert_eq!(frame.coalesced, 2);
            assert_eq!(frame.hdr.unwrap().gso_size, 4);
            assert_eq!(&frame.packet[28..], payload);
        }
    }
}
