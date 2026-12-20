// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ----------------------------------------------------------------
// nfqueue handler (nfqueue_linux.go)
// ----------------------------------------------------------------

#[derive(Clone, Default)]
pub struct AddressFilter {
    pub(crate) include: Vec<(IpAddr, u8)>,
    pub(crate) exclude: Vec<(IpAddr, u8)>,
    pub(crate) has_include: bool,
    pub(crate) has_exclude: bool,
}

impl AddressFilter {
    pub(crate) fn build(addresses: &RouteAddresses) -> Self {
        let parse = |list: &[String]| -> Vec<(IpAddr, u8)> {
            list.iter()
                .filter_map(|text| {
                    let (addr, bits) = text.split_once('/')?;
                    Some((addr.parse().ok()?, bits.parse().ok()?))
                })
                .collect()
        };
        AddressFilter {
            include: parse(&addresses.include),
            exclude: parse(&addresses.exclude),
            has_include: addresses.has_include,
            has_exclude: addresses.has_exclude,
        }
    }
    pub(crate) fn allow(&self, destination: IpAddr) -> bool {
        let contains = |list: &[(IpAddr, u8)]| {
            list.iter().any(|(addr, bits)| {
                addr.is_ipv6() == destination.is_ipv6()
                    && prefix_contains(*addr, *bits, destination)
            })
        };
        if self.has_include
            && !self
                .include
                .iter()
                .any(|(addr, _)| addr.is_ipv6() == destination.is_ipv6())
        {
            return false;
        }
        if self.has_include && !contains(&self.include) {
            return false;
        }
        if self.has_exclude && contains(&self.exclude) {
            return false;
        }
        true
    }
}

pub(crate) fn prefix_contains(network: IpAddr, bits: u8, addr: IpAddr) -> bool {
    match (network, addr) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            bits == 0 || (u32::from(n) ^ u32::from(a)) >> (32 - bits.min(32)) == 0
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            bits == 0 || (u128::from(n) ^ u128::from(a)) >> (128 - bits.min(128)) == 0
        }
        _ => false,
    }
}

pub(crate) struct ParsedPacket {
    pub(crate) protocol: u8,
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
    pub(crate) first_payload: Vec<u8>,
}

/// `parsePreMatchPacket`: TCP/UDP/ICMP-echo only.
pub(crate) fn parse_packet(packet: &[u8]) -> Option<ParsedPacket> {
    let version = packet.first()? >> 4;
    let (protocol, offset, source, destination) = match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            let frag = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
            if ihl < 20 || ihl > packet.len() || total < ihl || frag != 0 {
                return None;
            }
            (
                packet[9],
                ihl,
                IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&packet[12..16]).ok()?,
                )),
                IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&packet[16..20]).ok()?,
                )),
            )
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let source = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).ok()?,
            ));
            let destination = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).ok()?,
            ));
            let mut next = packet[6];
            let mut offset = 40usize;
            loop {
                match next {
                    0 | 43 | 60 => {
                        if packet.len() < offset + 2 {
                            return None;
                        }
                        next = packet[offset];
                        offset += (packet[offset + 1] as usize + 1) * 8;
                        if offset > packet.len() {
                            return None;
                        }
                    }
                    44 => {
                        if packet.len() < offset + 8 {
                            return None;
                        }
                        let frag = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                        if frag >> 3 != 0 {
                            return None;
                        }
                        next = packet[offset];
                        offset += 8;
                    }
                    51 => {
                        if packet.len() < offset + 2 {
                            return None;
                        }
                        next = packet[offset];
                        offset += (packet[offset + 1] as usize + 2) * 4;
                        if offset > packet.len() {
                            return None;
                        }
                    }
                    59 => return None,
                    _ => break,
                }
            }
            (next, offset, source, destination)
        }
        _ => return None,
    };
    let transport = &packet[offset..];
    match protocol {
        6 => {
            if transport.len() < 20 {
                return None;
            }
            Some(ParsedPacket {
                protocol,
                source: SocketAddr::new(source, u16::from_be_bytes([transport[0], transport[1]])),
                destination: SocketAddr::new(
                    destination,
                    u16::from_be_bytes([transport[2], transport[3]]),
                ),
                first_payload: Vec::new(),
            })
        }
        17 => {
            if transport.len() < 8 {
                return None;
            }
            let length = u16::from_be_bytes([transport[4], transport[5]]) as usize;
            if length < 8 {
                return None;
            }
            let end = length.min(transport.len());
            Some(ParsedPacket {
                protocol,
                source: SocketAddr::new(source, u16::from_be_bytes([transport[0], transport[1]])),
                destination: SocketAddr::new(
                    destination,
                    u16::from_be_bytes([transport[2], transport[3]]),
                ),
                first_payload: transport[8..end].to_vec(),
            })
        }
        1 | 58 => {
            if transport.len() < 8 {
                return None;
            }
            let echo = if protocol == 1 { 8 } else { 128 };
            if transport[0] != echo || transport[1] != 0 {
                return None;
            }
            if (protocol == 1) != source.is_ipv4() {
                return None;
            }
            let identifier = u16::from_be_bytes([transport[4], transport[5]]);
            Some(ParsedPacket {
                protocol,
                source: SocketAddr::new(source, identifier),
                destination: SocketAddr::new(destination, identifier),
                first_payload: Vec::new(),
            })
        }
        _ => None,
    }
}
