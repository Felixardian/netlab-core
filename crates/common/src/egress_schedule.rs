//! Egress packet scheduling for the TUN data plane.
//!
//! The stack egress path used to be a single FIFO at every
//! hop (engine output queue -> host packet channel -> fd
//! writer batch), so a pure ACK / SYN / FIN / RST or an ICMP
//! reply queued behind a bulk data burst waited for the whole
//! burst to drain before it reached the wire. Delayed ACKs
//! clock the peer's congestion window, so that head-of-line
//! delay directly throttles the reverse direction too.
//!
//! This module classifies egress packets into two classes
//! and drains a queue with weighted round-robin between
//! them:
//!
//! - [`EgressClass::Control`]: TCP segments with no payload
//!   (pure ACK, SYN, FIN, RST, window updates) and ICMP.
//!   Small, latency-critical, and they carry no user data.
//! - [`EgressClass::Bulk`]: everything carrying payload
//!   (TCP data, UDP datagrams, fragments, unparseable
//!   packets — an unparseable packet must not jump the
//!   queue).
//!
//! Scheduling is work-conserving (an empty class never
//! wastes a slot) and preserves FIFO order inside each
//! class. Reordering a control segment ahead of data of the
//! same flow is safe: a cumulative ACK, SYN or RST is
//! independent of our data segments, and a FIN that arrives
//! before the data it follows is held by the receiver as
//! out-of-order until the gap fills. The control quantum is
//! bounded so an ACK flood cannot starve bulk data of the
//! packet-count budget (host channel capacity) either.

const PROTO_TCP: u8 = 6;
#[allow(dead_code)]
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV4: u8 = 1;
const PROTO_ICMPV6: u8 = 58;

struct ParsedPacket {
    protocol: u8,
    payload_offset: usize,
    fragmented: bool,
}

/// Minimal IP header walk for egress classification only
/// (mirrors netstack::stack::parse_ip semantics for the
/// fields classification needs; lives in common so
/// platform/proto can schedule without a netstack dep).
fn parse_ip(packet: &[u8]) -> Option<ParsedPacket> {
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
                protocol: packet[9],
                payload_offset: ihl,
                fragmented: frag & 0x3fff != 0,
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let mut protocol = packet[6];
            let mut offset = 40usize;
            let mut fragmented = false;
            for _ in 0..16 {
                let header_len = match protocol {
                    0 | 43 | 60 => ((*packet.get(offset + 1)? as usize) + 1) * 8,
                    44 => {
                        let field = u16::from_be_bytes([
                            *packet.get(offset + 2)?,
                            *packet.get(offset + 3)?,
                        ]);
                        fragmented = field & 0xfff9 != 0;
                        8
                    }
                    51 => ((*packet.get(offset + 1)? as usize) + 2) * 4,
                    _ => break,
                };
                let next = *packet.get(offset)?;
                offset = offset.checked_add(header_len)?;
                if offset > packet.len() {
                    return None;
                }
                protocol = next;
                if fragmented {
                    break;
                }
            }
            if matches!(protocol, 0 | 43 | 44 | 51 | 60) && !fragmented {
                return None;
            }
            Some(ParsedPacket {
                protocol,
                payload_offset: offset,
                fragmented,
            })
        }
        _ => None,
    }
}
use std::collections::VecDeque;

/// Control packets emitted per scheduling round before bulk
/// gets its quantum. An ACK queued behind an arbitrarily
/// long bulk burst reaches the wire within the first round.
pub const CONTROL_QUANTUM: usize = 8;
/// Bulk packets emitted per scheduling round. Bounds the
/// control share of a packet-count budget to
/// `CONTROL_QUANTUM / (CONTROL_QUANTUM + BULK_QUANTUM)`
/// (1/5) while both classes are backlogged.
pub const BULK_QUANTUM: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressClass {
    Control,
    Bulk,
}

/// Classify one egress IP packet. Only the IP/TCP headers
/// are inspected; no checksum validation (egress packets are
/// locally generated or already validated on ingress).
pub fn classify(packet: &[u8]) -> EgressClass {
    let Some(parsed) = parse_ip(packet) else {
        return EgressClass::Bulk;
    };
    if parsed.fragmented {
        return EgressClass::Bulk;
    }
    match parsed.protocol {
        PROTO_ICMPV4 | PROTO_ICMPV6 => EgressClass::Control,
        PROTO_TCP => {
            let segment = &packet[parsed.payload_offset.min(packet.len())..];
            if segment.len() < 20 {
                return EgressClass::Bulk;
            }
            let header_len = (segment[12] >> 4) as usize * 4;
            if header_len < 20 || header_len > segment.len() {
                return EgressClass::Bulk;
            }
            if segment.len() == header_len {
                EgressClass::Control
            } else {
                EgressClass::Bulk
            }
        }
        _ => EgressClass::Bulk,
    }
}

fn uniform_class(batch: &[Vec<u8>]) -> bool {
    batch.len() < 2 || {
        let first = classify(&batch[0]);
        batch[1..].iter().all(|frame| classify(frame) == first)
    }
}

/// Drain up to `max` packets from `queue` in scheduled
/// order (control/bulk weighted round-robin, FIFO inside a
/// class). Packets beyond `max` stay in `queue`; their
/// relative order may change (the next call re-partitions),
/// which is fine because every drain of this queue goes
/// through the scheduler.
pub fn schedule(queue: &mut Vec<Vec<u8>>, max: usize) -> Vec<Vec<u8>> {
    if max == 0 || queue.is_empty() {
        return Vec::new();
    }
    // If every packet has the same class, both a full drain
    // and a capacity-limited prefix are already in scheduler order.
    if uniform_class(queue) {
        return if max >= queue.len() {
            std::mem::take(queue)
        } else {
            queue.drain(..max).collect()
        };
    }
    let mut control: VecDeque<Vec<u8>> = VecDeque::new();
    let mut bulk: VecDeque<Vec<u8>> = VecDeque::new();
    for packet in queue.drain(..) {
        match classify(&packet) {
            EgressClass::Control => control.push_back(packet),
            EgressClass::Bulk => bulk.push_back(packet),
        }
    }
    let mut out = Vec::with_capacity(max.min(control.len() + bulk.len()));
    while out.len() < max && (!control.is_empty() || !bulk.is_empty()) {
        for _ in 0..CONTROL_QUANTUM {
            if out.len() >= max {
                break;
            }
            match control.pop_front() {
                Some(packet) => out.push(packet),
                None => break,
            }
        }
        for _ in 0..BULK_QUANTUM {
            if out.len() >= max {
                break;
            }
            match bulk.pop_front() {
                Some(packet) => out.push(packet),
                None => break,
            }
        }
    }
    // Leftovers go back for the next drain. Bulk first so a
    // later unscheduled peek still sees data before the
    // control tail; the scheduler re-partitions anyway.
    queue.extend(bulk);
    queue.extend(control);
    out
}

/// Reorder one already-drained batch (fd writer) into
/// scheduled order without dropping anything.
pub fn reorder_batch(batch: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut queue = batch;
    schedule(&mut queue, usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(protocol: u8, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        packet[20..].copy_from_slice(payload);
        packet
    }

    fn tcp(flags: u8, data: &[u8], marker: u8) -> Vec<u8> {
        let mut segment = vec![0u8; 20 + data.len()];
        segment[0..2].copy_from_slice(&443u16.to_be_bytes());
        segment[2..4].copy_from_slice(&12345u16.to_be_bytes());
        segment[12] = 5 << 4;
        segment[13] = flags;
        segment[20..].copy_from_slice(data);
        let mut packet = ipv4(PROTO_TCP, &segment);
        // Marker in the IP ID so tests can track identity.
        packet[4] = marker;
        packet
    }

    fn ack(marker: u8) -> Vec<u8> {
        tcp(0x10, &[], marker)
    }

    fn data(marker: u8) -> Vec<u8> {
        tcp(0x18, &[0xAB; 100], marker)
    }

    fn markers(packets: &[Vec<u8>]) -> Vec<u8> {
        packets.iter().map(|packet| packet[4]).collect()
    }

    #[test]
    fn uniform_prefix_and_full_drain_preserve_fifo() {
        for packet in [ack as fn(u8) -> Vec<u8>, data] {
            let mut batch = vec![packet(1), packet(2), packet(3)];
            assert!(schedule(&mut batch, 0).is_empty());
            assert_eq!(schedule(&mut batch, 1), vec![packet(1)]);
            let storage = batch.as_ptr();
            let tail = schedule(&mut batch, 7);
            assert!(batch.is_empty());
            assert_eq!(tail.as_ptr(), storage);
            assert_eq!(tail, vec![packet(2), packet(3)]);
        }
    }

    #[test]
    fn classify_control_and_bulk() {
        assert_eq!(classify(&ack(1)), EgressClass::Control, "pure ACK");
        assert_eq!(classify(&tcp(0x02, &[], 2)), EgressClass::Control, "SYN");
        assert_eq!(
            classify(&tcp(0x11, &[], 3)),
            EgressClass::Control,
            "FIN+ACK"
        );
        assert_eq!(classify(&tcp(0x04, &[], 4)), EgressClass::Control, "RST");
        assert_eq!(classify(&data(5)), EgressClass::Bulk, "TCP data");
        // TCP options extend the header; still no payload.
        let mut segment = vec![0u8; 32];
        segment[12] = 8 << 4;
        segment[13] = 0x10;
        assert_eq!(
            classify(&ipv4(PROTO_TCP, &segment)),
            EgressClass::Control,
            "ACK with options"
        );
        assert_eq!(
            classify(&ipv4(PROTO_UDP, &[0u8; 40])),
            EgressClass::Bulk,
            "UDP datagram"
        );
        assert_eq!(
            classify(&ipv4(PROTO_ICMPV4, &[0u8; 8])),
            EgressClass::Control,
            "ICMP"
        );
        assert_eq!(classify(&[0u8; 4]), EgressClass::Bulk, "unparseable");
        // Fragmented TCP must not jump the queue.
        let mut fragment = ack(6);
        fragment[6] |= 0x20; // MF
        assert_eq!(classify(&fragment), EgressClass::Bulk, "fragment");
        // IPv6 pure ACK.
        let mut v6 = vec![0u8; 40 + 20];
        v6[0] = 0x60;
        v6[6] = PROTO_TCP;
        v6[40 + 12] = 5 << 4;
        v6[40 + 13] = 0x10;
        assert_eq!(classify(&v6), EgressClass::Control, "IPv6 ACK");
    }

    #[test]
    fn ack_behind_bulk_burst_is_not_head_of_line_blocked() {
        // 100 bulk packets, then one ACK at the tail; a
        // small drain window (host channel nearly full)
        // must still include the ACK.
        let mut queue: Vec<Vec<u8>> = (0..100).map(data).collect();
        queue.push(ack(200));
        let out = schedule(&mut queue, 16);
        assert_eq!(out.len(), 16);
        assert_eq!(markers(&out)[0], 200, "ACK leaves first");
        assert_eq!(queue.len(), 101 - 16, "rest stays queued");
    }

    #[test]
    fn control_flood_does_not_starve_bulk() {
        let mut queue: Vec<Vec<u8>> = Vec::new();
        for i in 0..1000 {
            queue.push(ack((i % 251) as u8));
        }
        for i in 0..1000 {
            queue.push(data((i % 251) as u8));
        }
        let out = schedule(&mut queue, 100);
        let bulk = out
            .iter()
            .filter(|packet| classify(packet) == EgressClass::Bulk)
            .count();
        let control = out.len() - bulk;
        assert!(bulk >= 70, "bulk keeps its share, got {bulk}");
        assert!(control >= 10, "control still progresses, got {control}");
    }

    #[test]
    fn fifo_inside_each_class_and_work_conserving() {
        let mut queue = vec![data(1), ack(2), data(3), ack(4), data(5)];
        let out = schedule(&mut queue, usize::MAX);
        assert_eq!(markers(&out), vec![2, 4, 1, 3, 5]);
        assert!(queue.is_empty());

        // Single class: no slots wasted on the empty class.
        let mut queue: Vec<Vec<u8>> = (0..50).map(data).collect();
        let out = schedule(&mut queue, 10);
        assert_eq!(markers(&out), (0..10).collect::<Vec<u8>>());
        assert_eq!(queue.len(), 40);

        let mut queue: Vec<Vec<u8>> = (0..50).map(ack).collect();
        let out = schedule(&mut queue, 10);
        assert_eq!(out.len(), 10);
        assert_eq!(queue.len(), 40);

        // max = 0 drains nothing.
        let mut queue = vec![ack(1)];
        assert!(schedule(&mut queue, 0).is_empty());
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn reorder_batch_keeps_every_packet() {
        let batch: Vec<Vec<u8>> = (0..40).map(data).chain([ack(99)]).collect();
        let out = reorder_batch(batch);
        assert_eq!(out.len(), 41);
        assert_eq!(out[0][4], 99);
    }
}
