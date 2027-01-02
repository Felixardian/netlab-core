use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub struct ParsedPacket {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    /// Offset of the upper-layer (TCP/UDP/ICMP/...) header:
    /// IHL for IPv4, 40 + extension headers for IPv6.
    pub payload_offset: usize,
    /// Fixed IP header length (IHL / 40); total-length fields
    /// are relative to this, not to `payload_offset`.
    pub ip_header_len: usize,
    pub fragmented: bool,
}

pub fn parse_ip(packet: &[u8]) -> Option<ParsedPacket> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            Some(ParsedPacket {
                src: IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                dst: IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                protocol: packet[9],
                payload_offset: ihl,
                ip_header_len: ihl,
                fragmented: frag & 0x3fff != 0,
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            // Walk extension headers (RFC 8200 section 4) so
            // classification, NAT/DNS/reject judging and fragment
            // detection see the real upper layer; previously a
            // Hop-by-Hop/Destination-Options header hid UDP/TCP
            // from NAT and a Fragment header behind one evaded
            // the fragment drop. Truncated/overlong chains are
            // unparseable (dropped by callers). ESP (50) and
            // No Next Header (59) are terminal.
            let mut protocol = packet[6];
            let mut offset = 40usize;
            let mut fragmented = false;
            for _ in 0..16 {
                let header_len = match protocol {
                    // Hop-by-Hop, Routing, Destination Options:
                    // (Hdr Ext Len + 1) * 8.
                    0 | 43 | 60 => {
                        let len_byte = *packet.get(offset + 1)?;
                        ((len_byte as usize) + 1) * 8
                    }
                    // Fragment: fixed 8 bytes; fragmented when
                    // offset or M flag set (atomic fragments with
                    // both clear are complete packets, RFC 6946).
                    44 => {
                        let field = u16::from_be_bytes([
                            *packet.get(offset + 2)?,
                            *packet.get(offset + 3)?,
                        ]);
                        fragmented = field & 0xfff9 != 0;
                        8
                    }
                    // AH: (Payload Len + 2) * 4.
                    51 => {
                        let len_byte = *packet.get(offset + 1)?;
                        ((len_byte as usize) + 2) * 4
                    }
                    _ => break,
                };
                let next = *packet.get(offset)?;
                offset = offset.checked_add(header_len)?;
                if offset > packet.len() {
                    return None;
                }
                protocol = next;
                if fragmented {
                    // Upper layer is incomplete; report the
                    // fragment's next-header for classification
                    // but callers must drop on `fragmented`.
                    break;
                }
            }
            if matches!(protocol, 0 | 43 | 44 | 51 | 60) && !fragmented {
                // Extension chain longer than the walk cap.
                return None;
            }
            Some(ParsedPacket {
                src: IpAddr::V6(Ipv6Addr::from(src)),
                dst: IpAddr::V6(Ipv6Addr::from(dst)),
                protocol,
                payload_offset: offset,
                ip_header_len: 40,
                fragmented,
            })
        }
        _ => None,
    }
}

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV4: u8 = 1;
pub const PROTO_ICMPV6: u8 = 58;

/// Internet checksum contribution of the even prefix of an IP packet.
/// Sum native 32-bit lanes into a 64-bit accumulator. Both halves have
/// the same weight modulo 65535. On little-endian machines every 16-bit
/// word is byte-swapped, so undo that once after all end-around carries.
/// The caller adds the odd trailing byte, if present, in network order.
#[inline]
pub fn ip_word_sum(data: &[u8]) -> u32 {
    let (words, rest) = data.as_chunks::<4>();
    let sum: u64 = words
        .iter()
        .map(|w| u64::from(u32::from_ne_bytes(*w)))
        .sum();
    let last = match rest {
        [a, b, ..] => u32::from(u16::from_ne_bytes([*a, *b])),
        _ => 0,
    };
    let partial = (sum as u32 & 65535) + ((sum >> 16) as u32 & 65535) + (sum >> 32) as u32 + last;
    // At most 16,384 complete lanes per 64 KiB block, so two folds suffice.
    let folded = (partial & 65535) + (partial >> 16);
    u32::from((((folded & 65535) + (folded >> 16)) as u16).to_be())
}

#[cfg(test)]
mod word_sum_tests {
    #[test]
    fn wide_lanes_preserve_carries_alignment_and_odd_tail() {
        fn fold(mut x: u32) -> u32 {
            while x > 65535 {
                x = (x & 65535) + (x >> 16);
            }
            x
        }
        let mut bytes = vec![255u8; 65540];
        for pass in 0..2 {
            for start in 0..4 {
                for len in (0..=257).chain([511, 512, 1459, 1460, 8192, 65534, 65535, 65536]) {
                    let input = &bytes[start..start + len];
                    let reference = input
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|x| u32::from(u16::from_be_bytes(*x)))
                        .sum();
                    assert_eq!(
                        fold(super::ip_word_sum(input)),
                        fold(reference),
                        "{pass}/{start}/{len}"
                    );
                }
            }
            for (i, x) in bytes.iter_mut().enumerate() {
                *x = (i.wrapping_mul(131) ^ (i >> 3)) as u8;
            }
        }
    }
}
