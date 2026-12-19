use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
};
use smoltcp::time::Instant as SmolInstant;
use std::collections::VecDeque;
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

// ---- smoltcp device over queues ----

pub struct QueueDevice {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
    pub mtu: usize,
}

pub struct QueueRxToken(Vec<u8>);
pub struct QueueTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for QueueRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl TxToken for QueueTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for QueueDevice {
    type RxToken<'a> = QueueRxToken;
    type TxToken<'a> = QueueTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((QueueRxToken(packet), QueueTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps.checksum.icmpv4 = Checksum::Tx;
        caps.checksum.icmpv6 = Checksum::Tx;
        caps
    }
}
