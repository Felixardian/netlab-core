//! Split from `tcp_engine.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

pub(crate) fn seq_diff(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

pub(crate) struct Segment {
    pub(crate) src: (IpAddr, u16),
    pub(crate) dst: (IpAddr, u16),
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    pub(crate) flags: u8,
    pub(crate) window: u16,
    pub(crate) mss: Option<u16>,
    pub(crate) ws_shift: Option<u8>,
    pub(crate) sack_permitted: bool,
    pub(crate) ts: Option<(u32, u32)>,
    pub(crate) sack_blocks: Vec<(u32, u32)>,
    pub(crate) ecn: u8, // IP ECN bits
    /// Byte range in the ingress packet. Trim this before deciding
    /// whether to keep the owned packet or copy a compact payload.
    pub(crate) payload_range: std::ops::Range<usize>,
}

impl Segment {
    pub(crate) fn payload_len(&self) -> usize {
        self.payload_range.len()
    }
    pub(crate) fn payload<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        &packet[self.payload_range.clone()]
    }
}

pub(crate) fn parse_segment(packet: &[u8]) -> Option<Segment> {
    let parsed = parse_ip(packet)?;
    parse_tcp(packet, &parsed)
}

pub(super) fn parse_tcp(packet: &[u8], parsed: &crate::stack::ParsedPacket) -> Option<Segment> {
    if parsed.protocol != PROTO_TCP {
        return None;
    }
    let seg = packet.get(parsed.payload_offset..)?;
    if seg.len() < 20 {
        return None;
    }
    let data_offset = (seg[12] >> 4) as usize * 4;
    if !(20..=seg.len()).contains(&data_offset) {
        return None;
    }
    let ecn = match parsed.src {
        IpAddr::V4(_) => packet[1] & 0x03,
        IpAddr::V6(_) => ((packet[1] & 0x0f) << 2 | packet[2] >> 6) & 0x03,
    };
    let mut out = Segment {
        src: (parsed.src, u16::from_be_bytes([seg[0], seg[1]])),
        dst: (parsed.dst, u16::from_be_bytes([seg[2], seg[3]])),
        seq: u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]),
        ack: u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]),
        flags: seg[13],
        window: u16::from_be_bytes([seg[14], seg[15]]),
        mss: None,
        ws_shift: None,
        sack_permitted: false,
        ts: None,
        sack_blocks: Vec::new(),
        ecn,
        payload_range: parsed.payload_offset + data_offset..packet.len(),
    };
    let mut pos = 20usize;
    while pos < data_offset {
        match seg[pos] {
            0 => break,
            1 => pos += 1,
            kind => {
                if pos + 1 >= data_offset {
                    break;
                }
                let len = seg[pos + 1] as usize;
                if len < 2 || pos + len > data_offset {
                    break;
                }
                let body = &seg[pos + 2..pos + len];
                match (kind, body.len()) {
                    (2, 2) => out.mss = Some(u16::from_be_bytes([body[0], body[1]])),
                    (3, 1) => out.ws_shift = Some(body[0].min(14)),
                    (4, 0) => out.sack_permitted = true,
                    (8, 8) => {
                        out.ts = Some((
                            u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                            u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                        ))
                    }
                    (5, n) if n % 8 == 0 => {
                        for block in body.as_chunks::<8>().0 {
                            out.sack_blocks.push((
                                u32::from_be_bytes([block[0], block[1], block[2], block[3]]),
                                u32::from_be_bytes([block[4], block[5], block[6], block[7]]),
                            ));
                        }
                    }
                    _ => {}
                }
                pos += len;
            }
        }
    }
    Some(out)
}

pub(crate) fn checksum(data: &[u8]) -> u16 {
    checksum_parts(&[data])
}

/// One's-complement checksum over concatenated parts
/// without materialising the concatenation. `build_packet`
/// previously allocated a pseudo-header Vec and copied the
/// whole segment into it just to checksum, then copied the
/// segment again into the IP packet: three payload copies
/// and two allocations per emitted segment. An odd trailing
/// byte of one part pairs with the first byte of the next,
/// exactly as if the parts were contiguous.
pub(crate) fn checksum_parts(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut pending: Option<u8> = None;
    for part in parts {
        let mut data = *part;
        if let Some(high) = pending.take() {
            match data.split_first() {
                Some((&low, rest)) => {
                    sum += u16::from_be_bytes([high, low]) as u32;
                    data = rest;
                }
                None => pending = Some(high),
            }
        }
        // At most 32768 words per block plus a folded carry. This
        // leaves the inner loop a vectorizable reduction, with no
        // carry-dependent branch per word. Only the final block can
        // have an unpaired byte, which may belong to the next slice.
        for block in data.chunks(64 * 1024) {
            let (words, remainder) = block.as_chunks::<2>();
            sum += if block.len() >= 128 {
                crate::stack::ip_word_sum(block)
            } else {
                words
                    .iter()
                    .map(|w| u32::from(u16::from_be_bytes(*w)))
                    .sum::<u32>()
            };
            sum = (sum & 0xffff) + (sum >> 16);
            pending = remainder.first().copied();
        }
    }
    if let Some(last) = pending {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
