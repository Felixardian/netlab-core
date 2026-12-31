//! Split from `tun_dispatch.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

/// Parsed view of one packet for dispatch purposes.
#[derive(Clone, Copy)]
pub(crate) struct PacketInfo {
    pub(crate) protocol: u8,
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
    pub(crate) payload_offset: usize,
    pub(crate) tcp_flags: u8,
    pub(crate) icmp_type: u8,
}

pub(crate) fn packet_info(packet: &[u8]) -> Option<PacketInfo> {
    let parsed = parse_ip(packet)?;
    if parsed.fragmented {
        return None;
    }
    let payload = packet.get(parsed.payload_offset..)?;
    let (src_port, dst_port, tcp_flags, icmp_type) = match parsed.protocol {
        PROTO_TCP
            if payload.len() >= 20
                && (20..=payload.len()).contains(&((payload[12] >> 4) as usize * 4)) =>
        {
            (
                u16::from_be_bytes([payload[0], payload[1]]),
                u16::from_be_bytes([payload[2], payload[3]]),
                payload[13],
                0,
            )
        }
        PROTO_UDP if payload.len() >= 8 => (
            u16::from_be_bytes([payload[0], payload[1]]),
            u16::from_be_bytes([payload[2], payload[3]]),
            0,
            0,
        ),
        // ICMP identifier is the selector on both sides
        // (sing-tun flow_nat.go) for echo and the other
        // identifier-carrying informational types; the rest
        // key by type/code so distinct non-echo flows do not
        // collide on a zero identifier.
        PROTO_ICMPV4 | PROTO_ICMPV6 if payload.len() >= 8 => {
            let selector = if icmp_has_identifier(parsed.protocol, payload[0]) {
                u16::from_be_bytes([payload[4], payload[5]])
            } else {
                ((payload[0] as u16) << 8) | payload[1] as u16
            };
            (selector, selector, 0, payload[0])
        }
        _ => return None,
    };
    Some(PacketInfo {
        protocol: parsed.protocol,
        source: SocketAddr::new(parsed.src, src_port),
        destination: SocketAddr::new(parsed.dst, dst_port),
        payload_offset: parsed.payload_offset,
        tcp_flags,
        icmp_type,
    })
}

pub(crate) fn is_icmp(protocol: u8) -> bool {
    protocol == PROTO_ICMPV4 || protocol == PROTO_ICMPV6
}

pub(crate) fn icmp_has_identifier(protocol: u8, icmp_type: u8) -> bool {
    match protocol {
        // echo, timestamp, information, address mask.
        PROTO_ICMPV4 => matches!(icmp_type, 0 | 8 | 13 | 14 | 15 | 16 | 17 | 18),
        // echo only; ND/MLD carry no identifier.
        _ => matches!(icmp_type, 128 | 129),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IcmpKind {
    Echo,
    EchoReply,
    Error,
    /// Informational non-echo (timestamp, traceroute, ...):
    /// judged and packet-forwarded through flow ports.
    Info,
    /// Link-local control (ND/MLD/router discovery): never
    /// forwarded, dropped counted.
    LocalLink,
}

pub(crate) fn icmp_kind(protocol: u8, icmp_type: u8) -> IcmpKind {
    match protocol {
        PROTO_ICMPV4 => match icmp_type {
            8 => IcmpKind::Echo,
            0 => IcmpKind::EchoReply,
            3 | 4 | 5 | 11 | 12 => IcmpKind::Error,
            9 | 10 => IcmpKind::LocalLink,
            _ => IcmpKind::Info,
        },
        _ => match icmp_type {
            128 => IcmpKind::Echo,
            129 => IcmpKind::EchoReply,
            1..=4 => IcmpKind::Error,
            130 | 131 | 132 | 133 | 134 | 135 | 136 | 137 | 143 => IcmpKind::LocalLink,
            _ => IcmpKind::Info,
        },
    }
}

/// Embedded packet of an ICMP error (header + 8 bytes quote
/// may truncate the transport header; selectors still parse).
pub(crate) fn embedded_info(packet: &[u8]) -> Option<(PacketInfo, usize)> {
    let parsed = parse_ip(packet)?;
    if !is_icmp(parsed.protocol)
        || parsed.fragmented
        || icmp_kind(parsed.protocol, *packet.get(parsed.payload_offset)?) != IcmpKind::Error
    {
        return None;
    }
    let offset = parsed.payload_offset + 8;
    let embedded = packet.get(offset..)?;
    let info = packet_info(embedded).or_else(|| {
        let inner = parse_ip(embedded)?;
        // A truncated quote can carry ports. A non-initial fragment
        // cannot: its first bytes are arbitrary payload, not selectors.
        if inner.fragmented {
            let field = if inner.src.is_ipv4() {
                u16::from_be_bytes([embedded[6], embedded[7]]) & 0x1fff
            } else {
                let at = inner.payload_offset.checked_sub(8)?;
                u16::from_be_bytes([embedded[at + 2], embedded[at + 3]]) & 0xfff8
            };
            if field != 0 {
                return None;
            }
        }
        let payload = embedded.get(inner.payload_offset..)?;
        let (src_port, dst_port) = match inner.protocol {
            PROTO_TCP | PROTO_UDP if payload.len() >= 4 => (
                u16::from_be_bytes([payload[0], payload[1]]),
                u16::from_be_bytes([payload[2], payload[3]]),
            ),
            PROTO_ICMPV4 | PROTO_ICMPV6 if payload.len() >= 8 => {
                let id = u16::from_be_bytes([payload[4], payload[5]]);
                (id, id)
            }
            _ => return None,
        };
        Some(PacketInfo {
            protocol: inner.protocol,
            source: SocketAddr::new(inner.src, src_port),
            destination: SocketAddr::new(inner.dst, dst_port),
            payload_offset: inner.payload_offset,
            tcp_flags: 0,
            icmp_type: 0,
        })
    })?;
    Some((info, offset))
}

pub(crate) fn checksum(data: &[u8]) -> u16 {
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

pub(crate) fn fix_checksums(packet: &mut [u8], info: &PacketInfo, preserve_zero_udp: bool) {
    let src = info.source.ip();
    let dst = info.destination.ip();
    // Re-read addresses from the packet: callers patch them
    // before calling.
    let (src, dst) = match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => (
            IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )),
            IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
        ),
        Some(6) if packet.len() >= 40 => {
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&packet[8..24]);
            d.copy_from_slice(&packet[24..40]);
            (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)))
        }
        _ => (src, dst),
    };
    if packet.first().map(|b| b >> 4) == Some(4) {
        let ihl = (packet[0] & 0x0f) as usize * 4;
        if ihl >= 20 && packet.len() >= ihl {
            packet[10..12].copy_from_slice(&[0, 0]);
            let sum = checksum(&packet[..ihl]);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
        }
    }
    let offset = info.payload_offset;
    if packet.len() <= offset {
        return;
    }
    let segment_len = packet.len() - offset;
    let checksum_offset = match info.protocol {
        PROTO_TCP => offset + 16,
        PROTO_UDP => offset + 6,
        PROTO_ICMPV4 | PROTO_ICMPV6 => offset + 2,
        _ => return,
    };
    if packet.len() < checksum_offset + 2 {
        return;
    }
    if info.protocol == PROTO_UDP && preserve_zero_udp {
        packet[checksum_offset..checksum_offset + 2].copy_from_slice(&[0, 0]);
        return;
    }
    packet[checksum_offset..checksum_offset + 2].copy_from_slice(&[0, 0]);
    let mut pseudo = Vec::with_capacity(40 + segment_len);
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            if info.protocol != PROTO_ICMPV4 {
                pseudo.extend_from_slice(&s.octets());
                pseudo.extend_from_slice(&d.octets());
                pseudo.extend_from_slice(&[0, info.protocol]);
                pseudo.extend_from_slice(&(segment_len as u16).to_be_bytes());
            }
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.extend_from_slice(&(segment_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, info.protocol]);
        }
        _ => return,
    }
    pseudo.extend_from_slice(&packet[offset..]);
    let mut sum = checksum(&pseudo);
    if info.protocol == PROTO_UDP && sum == 0 {
        sum = 0xffff;
    }
    packet[checksum_offset..checksum_offset + 2].copy_from_slice(&sum.to_be_bytes());
}

pub(crate) fn patch_address(packet: &mut [u8], source: bool, addr: IpAddr) {
    match (packet.first().map(|b| b >> 4), addr) {
        (Some(4), IpAddr::V4(v4)) => {
            let offset = if source { 12 } else { 16 };
            packet[offset..offset + 4].copy_from_slice(&v4.octets());
        }
        (Some(6), IpAddr::V6(v6)) => {
            let offset = if source { 8 } else { 24 };
            packet[offset..offset + 16].copy_from_slice(&v6.octets());
        }
        _ => {}
    }
}

pub(crate) fn patch_selector(packet: &mut [u8], info: &PacketInfo, source: bool, selector: u16) {
    let offset = match info.protocol {
        PROTO_TCP | PROTO_UDP => info.payload_offset + if source { 0 } else { 2 },
        PROTO_ICMPV4 | PROTO_ICMPV6 if source => info.payload_offset + 4,
        _ => return,
    };
    if packet.len() >= offset + 2 {
        packet[offset..offset + 2].copy_from_slice(&selector.to_be_bytes());
    }
}

/// Clamp the TCP MSS option on SYN packets (only ever lowers).
pub(crate) fn clamp_mss(packet: &mut [u8], info: &PacketInfo, mtu: u32) {
    if info.protocol != PROTO_TCP || info.tcp_flags & 0x02 == 0 || mtu == 0 {
        return;
    }
    let header_size = if info.source.is_ipv6() { 60 } else { 40 };
    if mtu <= header_size {
        return;
    }
    let clamp = (mtu - header_size) as u16;
    let offset = info.payload_offset;
    if packet.len() < offset + 20 {
        return;
    }
    let data_offset = (packet[offset + 12] >> 4) as usize * 4;
    if data_offset < 20 || packet.len() < offset + data_offset {
        return;
    }
    let mut pos = offset + 20;
    let end = offset + data_offset;
    while pos < end {
        match packet[pos] {
            0 => break,
            1 => pos += 1,
            kind => {
                if pos + 1 >= end {
                    break;
                }
                let len = packet[pos + 1] as usize;
                if len < 2 || pos + len > end {
                    break;
                }
                if kind == 2 && len == 4 {
                    let mss = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
                    if mss > clamp {
                        packet[pos + 2..pos + 4].copy_from_slice(&clamp.to_be_bytes());
                    }
                }
                pos += len;
            }
        }
    }
}

/// Rewrite one packet per the flow's forward/reverse rule.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rewrite_packet(
    packet: &[u8],
    info: &PacketInfo,
    src_addr: Option<IpAddr>,
    src_selector: Option<u16>,
    dst_addr: Option<IpAddr>,
    dst_selector: Option<u16>,
    mtu: u32,
) -> Vec<u8> {
    let mut out = packet.to_vec();
    let preserve_zero_udp = info.protocol == PROTO_UDP
        && info.source.is_ipv4()
        && packet
            .get(info.payload_offset + 6..info.payload_offset + 8)
            .is_some_and(|bytes| bytes == [0, 0]);
    if let Some(addr) = src_addr {
        patch_address(&mut out, true, addr);
    }
    if let Some(addr) = dst_addr {
        patch_address(&mut out, false, addr);
    }
    if let Some(selector) = src_selector {
        patch_selector(&mut out, info, true, selector);
    }
    if let Some(selector) = dst_selector {
        patch_selector(&mut out, info, false, selector);
    }
    clamp_mss(&mut out, info, mtu);
    fix_checksums(&mut out, info, preserve_zero_udp);
    out
}

pub(crate) enum Relay {
    Packets(Vec<Vec<u8>>),
    /// ICMP Packet Too Big / Fragmentation Needed to send back
    /// towards the original sender.
    TooBig,
    Drop,
}

/// Split an oversized packet for an MTU-limited port/host:
/// TCP segmentation, IPv4 fragmentation (non-DF), else PTB.
pub(crate) fn relay_packets(packet: Vec<u8>, info: &PacketInfo, mtu: u32) -> Relay {
    if mtu == 0 || packet.len() <= mtu as usize {
        return Relay::Packets(vec![packet]);
    }
    let mtu = mtu as usize;
    if info.protocol == PROTO_TCP {
        let offset = info.payload_offset;
        if packet.len() < offset + 20 {
            return Relay::Drop;
        }
        let data_offset = (packet[offset + 12] >> 4) as usize * 4;
        if !(20..=packet.len() - offset).contains(&data_offset) {
            return Relay::Drop;
        }
        let header_len = offset + data_offset;
        if header_len >= mtu || packet.len() <= header_len {
            return Relay::TooBig;
        }
        let payload = &packet[header_len..];
        let chunk = mtu - header_len;
        let base_seq = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let syn = packet[offset + 13] & 0x02 != 0;
        let mut out = Vec::with_capacity(payload.len().div_ceil(chunk));
        let mut sent = 0usize;
        while sent < payload.len() {
            let end = (sent + chunk).min(payload.len());
            let last = end == payload.len();
            let first = sent == 0;
            let mut segment = packet[..header_len].to_vec();
            segment.extend_from_slice(&payload[sent..end]);
            // Length fields.
            match packet.first().map(|b| b >> 4) {
                Some(4) => {
                    let total = segment.len() as u16;
                    segment[2..4].copy_from_slice(&total.to_be_bytes());
                }
                Some(6) => {
                    let payload_len = (segment.len() - 40) as u16;
                    segment[4..6].copy_from_slice(&payload_len.to_be_bytes());
                }
                _ => return Relay::Drop,
            }
            // SYN occupies one byte of sequence space before the first
            // payload byte. CWR, like SYN, is only sent on the first segment.
            let seq = base_seq
                .wrapping_add(sent as u32)
                .wrapping_add(u32::from(syn && !first));
            segment[offset + 4..offset + 8].copy_from_slice(&seq.to_be_bytes());
            if !first {
                segment[offset + 13] &= !(0x02 | 0x80);
            }
            if !last {
                // FIN/PSH only on the final segment.
                segment[offset + 13] &= !(0x01 | 0x08);
            }
            fix_checksums(&mut segment, info, false);
            out.push(segment);
            sent = end;
        }
        return Relay::Packets(out);
    }
    // IPv4 fragmentation when DF is clear.
    if packet.first().map(|b| b >> 4) == Some(4) && packet.len() >= 20 {
        let field = u16::from_be_bytes([packet[6], packet[7]]);
        if field & 0x4000 == 0 {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl >= 20 && ihl < packet.len() && mtu >= ihl + 8 {
                let payload = &packet[ihl..];
                let chunk = (mtu - ihl) / 8 * 8;
                let mut out = Vec::new();
                let mut sent = 0usize;
                while sent < payload.len() {
                    let end = (sent + chunk).min(payload.len());
                    let more = end < payload.len();
                    let mut fragment = packet[..ihl].to_vec();
                    fragment.extend_from_slice(&payload[sent..end]);
                    let total = fragment.len() as u16;
                    fragment[2..4].copy_from_slice(&total.to_be_bytes());
                    let frag_field = ((more as u16) << 13) | ((sent / 8) as u16);
                    fragment[6..8].copy_from_slice(&frag_field.to_be_bytes());
                    fragment[10..12].copy_from_slice(&[0, 0]);
                    let sum = checksum(&fragment[..ihl]);
                    fragment[10..12].copy_from_slice(&sum.to_be_bytes());
                    out.push(fragment);
                    sent = end;
                }
                return Relay::Packets(out);
            }
        }
    }
    Relay::TooBig
}

/// Source fragmentation for locally synthesized UDP only (sing-tun
/// stack_go_io.go writeDeviceDatagram and flow_mtu.go). The transport
/// checksum already covers the complete datagram before it is split.
pub(super) fn local_udp_fragments(
    mut packet: Vec<u8>,
    mtu: usize,
    id: u32,
) -> Option<Vec<Vec<u8>>> {
    match packet.first().copied()? {
        0x45 if packet.len() >= 28 && packet[9] == PROTO_UDP => {
            let info = packet_info(&packet)?;
            packet[4..6].copy_from_slice(&(id as u16).to_be_bytes());
            packet[6..8].fill(0);
            match relay_packets(packet, &info, mtu as u32) {
                Relay::Packets(packets) => Some(packets),
                _ => None,
            }
        }
        0x60..=0x6f if packet.len() >= 48 && packet[6] == PROTO_UDP => {
            let chunk = mtu.checked_sub(48)? & !7;
            if chunk == 0 {
                return None;
            }
            let bytes = &packet[40..];
            let mut parts = Vec::with_capacity(bytes.len().div_ceil(chunk));
            for (index, part) in bytes.chunks(chunk).enumerate() {
                let offset = index * chunk;
                let more = offset + part.len() < bytes.len();
                let mut frame = Vec::with_capacity(48 + part.len());
                frame.extend(&packet[..40]);
                frame[4..6].copy_from_slice(&((8 + part.len()) as u16).to_be_bytes());
                frame[6] = 44;
                frame.extend([PROTO_UDP, 0]);
                frame.extend(((offset as u16) | u16::from(more)).to_be_bytes());
                frame.extend(id.to_be_bytes());
                frame.extend(part);
                parts.push(frame);
            }
            Some(parts)
        }
        _ => None,
    }
}
