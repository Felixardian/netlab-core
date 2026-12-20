//! System/mixed stack NAT (sing-tun `stack_system.go`,
//! `stack_system_nat.go`, `stack_system_packet.go` semantics,
//! self-written): accepted TCP is not terminated in userspace.
//! Each packet is rewritten to `next-address:nat-port ->
//! interface-address:listener-port` and written back to the
//! TUN, so the kernel TCP stack terminates it at a local
//! listener; the accept loop maps the NAT port (the accepted
//! socket's remote port) back to the original source and
//! destination and hands the kernel socket to the router.
//! Return packets (`interface-address:listener-port ->
//! next-address:nat-port`) are rewritten back to
//! `destination -> source` and written to the TUN again.
//! UDP in the system stack goes through the same UDP NAT
//! session path as the go stack (sing-tun `UDPNat`); mixed
//! injects UDP into a gVisor stack whose UDP forwarder uses
//! that same NAT, so both share the dispatcher UDP sessions
//! here (deviation: no netstack-generated ICMP errors for
//! UDP). ICMP echo accepted by routing is answered locally
//! with a synthesized echo reply in system/mixed/gvisor
//! (`rewriteEchoReplyIPv4/6`, gVisor ICMP forwarder), unlike
//! the go stack's ping-port forwarding for direct leaves —
//! flow/bypass verdicts still packet-forward first.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// sing-tun `flow_dispatch.go` timeouts, shared by the TCP NAT.
const TCP_ESTABLISHED_TIMEOUT: Duration = Duration::from_secs(2 * 3600 + 4 * 60);
const TCP_TRANSITORY_TIMEOUT: Duration = Duration::from_secs(4 * 60);
const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(10);
/// NAT ports are allocated from 10000 upward, wrapping
/// (`stack_system_nat.go` allocatePortLocked).
const NAT_PORT_FIRST: u16 = 10000;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Interface/next address pair per family (`NewSystem`):
/// the listener binds the first prefix address of each
/// family and NAT sources use the next address in that
/// prefix, which must exist.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemAddresses {
    pub v4: Option<(Ipv4Addr, Ipv4Addr)>,
    pub v6: Option<(Ipv6Addr, Ipv6Addr)>,
}

impl SystemAddresses {
    pub fn pair(&self, dst: IpAddr) -> Option<(IpAddr, IpAddr)> {
        match dst {
            IpAddr::V4(_) => self.v4.map(|(a, n)| (IpAddr::V4(a), IpAddr::V4(n))),
            IpAddr::V6(_) => self.v6.map(|(a, n)| (IpAddr::V6(a), IpAddr::V6(n))),
        }
    }
}

/// `NewSystem` address validation, error strings included.
pub fn system_addresses(addresses: &[String]) -> Result<SystemAddresses, String> {
    let mut out = SystemAddresses::default();
    for prefix in addresses {
        let Some((addr, bits)) = prefix.split_once('/') else {
            continue;
        };
        let Ok(bits) = bits.parse::<u32>() else {
            continue;
        };
        match addr.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) if out.v4.is_none() => {
                let next = u32::from(v4).checked_add(1).filter(|next| {
                    bits < 32 && {
                        let mask = u32::MAX << (32 - bits);
                        next & mask == u32::from(v4) & mask
                    }
                });
                match next {
                    Some(next) => out.v4 = Some((v4, Ipv4Addr::from(next))),
                    None => {
                        return Err(
                            "need one more IPv4 address in first prefix for system stack"
                                .to_string(),
                        )
                    }
                }
            }
            Ok(IpAddr::V6(v6)) if out.v6.is_none() => {
                let next = u128::from(v6).checked_add(1).filter(|next| {
                    bits < 128 && {
                        let mask = u128::MAX << (128 - bits);
                        next & mask == u128::from(v6) & mask
                    }
                });
                match next {
                    Some(next) => out.v6 = Some((v6, Ipv6Addr::from(next))),
                    None => {
                        return Err(
                            "need one more IPv6 address in first prefix for system stack"
                                .to_string(),
                        )
                    }
                }
            }
            _ => {}
        }
    }
    if out.v4.is_none() && out.v6.is_none() {
        return Err("missing interface address".to_string());
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct TcpSession {
    source: (IpAddr, u16),
    destination: (IpAddr, u16),
    last_active: Instant,
    established: bool,
    fin_forward: bool,
    fin_reverse: bool,
    closed: bool,
}

impl TcpSession {
    /// `TCPSession.observe`: a closed session refuses a new
    /// pure SYN in the forward direction (the caller then
    /// allocates a fresh NAT port); forward ACK without SYN
    /// marks established; RST or both FINs close. Activity
    /// inside one second does not refresh the timestamp
    /// unless flags changed state (upstream throttle).
    fn observe(&mut self, flags: u8, reverse: bool, now: Instant) -> bool {
        if self.closed && !reverse && flags & TCP_FLAG_SYN != 0 && flags & TCP_FLAG_ACK == 0 {
            return false;
        }
        if !reverse && flags & TCP_FLAG_SYN == 0 && flags & TCP_FLAG_ACK != 0 {
            self.established = true;
        }
        if flags & TCP_FLAG_RST != 0 {
            self.closed = true;
        } else if flags & TCP_FLAG_FIN != 0 {
            if reverse {
                self.fin_reverse = true;
            } else {
                self.fin_forward = true;
            }
            if self.fin_forward && self.fin_reverse {
                self.closed = true;
            }
        } else if now.duration_since(self.last_active) <= Duration::from_secs(1) {
            return true;
        }
        self.last_active = now;
        true
    }

    fn expired(&self, now: Instant) -> bool {
        let timeout = if self.closed {
            TCP_CLOSING_TIMEOUT
        } else if self.established && !self.fin_forward && !self.fin_reverse {
            TCP_ESTABLISHED_TIMEOUT
        } else {
            TCP_TRANSITORY_TIMEOUT
        };
        now.duration_since(self.last_active) > timeout
    }
}

/// One NAT table per family (`TCPNat`): forward lookup by
/// 4-tuple, reverse lookup by NAT port.
type TcpTuple = ((IpAddr, u16), (IpAddr, u16));

#[derive(Debug)]
pub struct TcpNat {
    port_index: u16,
    by_key: HashMap<TcpTuple, u16>,
    by_port: HashMap<u16, TcpSession>,
}

impl Default for TcpNat {
    fn default() -> Self {
        TcpNat {
            port_index: NAT_PORT_FIRST,
            by_key: HashMap::new(),
            by_port: HashMap::new(),
        }
    }
}

impl TcpNat {
    /// Forward lookup (`TCPNat.Lookup`): existing session is
    /// reused unless it refuses the packet (closed + new
    /// SYN), in which case a fresh port replaces it. `None`
    /// is port-space exhaustion.
    pub fn lookup(
        &mut self,
        source: (IpAddr, u16),
        destination: (IpAddr, u16),
        flags: u8,
        now: Instant,
    ) -> Option<u16> {
        if let Some(&port) = self.by_key.get(&(source, destination)) {
            if let Some(session) = self.by_port.get_mut(&port) {
                if session.observe(flags, false, now) {
                    return Some(port);
                }
            }
        }
        let next_port = self.allocate_port()?;
        if let Some(old) = self.by_key.insert((source, destination), next_port) {
            self.by_port.remove(&old);
        }
        self.by_port.insert(
            next_port,
            TcpSession {
                source,
                destination,
                last_active: now,
                established: false,
                fin_forward: false,
                fin_reverse: false,
                closed: false,
            },
        );
        Some(next_port)
    }

    /// Reverse lookup (`TCPNat.LookupBack`) for return
    /// packets and the accept loop (flags 0 there).
    pub fn lookup_back(&mut self, port: u16, flags: u8) -> Option<((IpAddr, u16), (IpAddr, u16))> {
        let now = Instant::now();
        let session = self.by_port.get_mut(&port)?;
        session.observe(flags, true, now);
        Some((session.source, session.destination))
    }

    pub fn mark_established(&mut self, port: u16) {
        if let Some(session) = self.by_port.get_mut(&port) {
            session.established = true;
        }
    }

    fn allocate_port(&mut self) -> Option<u16> {
        for _ in 0..=(u16::MAX - NAT_PORT_FIRST) {
            let next = self.port_index;
            self.port_index = if next == u16::MAX {
                NAT_PORT_FIRST
            } else {
                next + 1
            };
            if !self.by_port.contains_key(&next) {
                return Some(next);
            }
        }
        None
    }

    /// Periodic expiry (`loopCheckTimeout`, 30s sweep
    /// upstream; the stack loop sweeps on its own cadence).
    pub fn sweep(&mut self, now: Instant) {
        let expired: Vec<u16> = self
            .by_port
            .iter()
            .filter(|(_, session)| session.expired(now))
            .map(|(port, _)| *port)
            .collect();
        for port in expired {
            if let Some(session) = self.by_port.remove(&port) {
                self.by_key.remove(&(session.source, session.destination));
            }
        }
    }

    pub fn contains(&self, source: (IpAddr, u16), destination: (IpAddr, u16)) -> bool {
        self.by_key.contains_key(&(source, destination))
    }

    pub fn len(&self) -> usize {
        self.by_port.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_port.is_empty()
    }
}

fn checksum(data: &[u8]) -> u16 {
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

fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + segment.len());
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&[0, protocol]);
            pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, protocol]);
        }
        _ => return 0,
    }
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

/// Rewrite a TCP packet's addresses (and optionally ports),
/// recomputing the IPv4 header and TCP checksums in full.
/// Upstream updates checksums incrementally and zeroes the
/// TCP checksum under TX checksum offload; the packet on
/// the wire is the same either way once the kernel fills
/// the offload field, and full recompute keeps the host
/// packet-channel path correct without offload state.
/// Returns false for non-TCP / truncated packets.
pub fn rewrite_tcp(
    packet: &mut [u8],
    payload_offset: usize,
    new_source: IpAddr,
    new_source_port: Option<u16>,
    new_destination: IpAddr,
    new_destination_port: Option<u16>,
) -> bool {
    if packet.len() < payload_offset + 20 {
        return false;
    }
    match (new_source, new_destination) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            if packet.len() < 20 || packet[0] >> 4 != 4 {
                return false;
            }
            packet[12..16].copy_from_slice(&src.octets());
            packet[16..20].copy_from_slice(&dst.octets());
            packet[10] = 0;
            packet[11] = 0;
            let header_len = (packet[0] & 0x0f) as usize * 4;
            if header_len < 20 || header_len > packet.len() {
                return false;
            }
            let sum = checksum(&packet[..header_len]);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            if packet.len() < 40 || packet[0] >> 4 != 6 {
                return false;
            }
            packet[8..24].copy_from_slice(&src.octets());
            packet[24..40].copy_from_slice(&dst.octets());
        }
        _ => return false,
    }
    if let Some(port) = new_source_port {
        packet[payload_offset..payload_offset + 2].copy_from_slice(&port.to_be_bytes());
    }
    if let Some(port) = new_destination_port {
        packet[payload_offset + 2..payload_offset + 4].copy_from_slice(&port.to_be_bytes());
    }
    packet[payload_offset + 16] = 0;
    packet[payload_offset + 17] = 0;
    let sum = transport_checksum(new_source, new_destination, 6, &packet[payload_offset..]);
    packet[payload_offset + 16..payload_offset + 18].copy_from_slice(&sum.to_be_bytes());
    true
}

/// Synthesized RST for a rejected SYN in the system stack
/// (the go/gVisor stacks answer RST from their TCP state
/// machine; the kernel listener must never see a rejected
/// flow, so the stack answers itself, sing-tun
/// `flow_reject.go` reject semantics).
pub fn build_tcp_rst(packet: &[u8], payload_offset: usize) -> Vec<u8> {
    if packet.len() < payload_offset + 20 {
        return Vec::new();
    }
    let seg = &packet[payload_offset..];
    let seq = u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]);
    let ack = u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]);
    let flags = seg[13];
    let data_offset = (seg[12] >> 4) as usize * 4;
    let payload_len = seg.len().saturating_sub(data_offset) as u32;
    let (rst_seq, rst_ack, rst_flags) = if flags & TCP_FLAG_ACK != 0 {
        (ack, 0, TCP_FLAG_RST)
    } else {
        let consumed = payload_len
            + u32::from(flags & TCP_FLAG_SYN != 0)
            + u32::from(flags & TCP_FLAG_FIN != 0);
        (0, seq.wrapping_add(consumed), TCP_FLAG_RST | TCP_FLAG_ACK)
    };
    // Swap addresses in a copy of the IP header, then a bare
    // 20-byte RST segment with swapped ports.
    let mut out = packet[..payload_offset].to_vec();
    match packet[0] >> 4 {
        4 => {
            let src: [u8; 4] = packet[12..16].try_into().unwrap();
            let dst: [u8; 4] = packet[16..20].try_into().unwrap();
            out[12..16].copy_from_slice(&dst);
            out[16..20].copy_from_slice(&src);
            let total = (payload_offset + 20) as u16;
            out[2..4].copy_from_slice(&total.to_be_bytes());
            out[10] = 0;
            out[11] = 0;
            let sum = checksum(&out[..payload_offset]);
            out[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        6 => {
            let src: [u8; 16] = packet[8..24].try_into().unwrap();
            let dst: [u8; 16] = packet[24..40].try_into().unwrap();
            out[8..24].copy_from_slice(&dst);
            out[24..40].copy_from_slice(&src);
            out[4..6].copy_from_slice(&20u16.to_be_bytes());
            out[6] = 6;
        }
        _ => return Vec::new(),
    }
    let mut rst = [0u8; 20];
    rst[0..2].copy_from_slice(&seg[2..4]);
    rst[2..4].copy_from_slice(&seg[0..2]);
    rst[4..8].copy_from_slice(&rst_seq.to_be_bytes());
    rst[8..12].copy_from_slice(&rst_ack.to_be_bytes());
    rst[12] = 5 << 4;
    rst[13] = rst_flags;
    out.extend_from_slice(&rst);
    let (src, dst) = match packet[0] >> 4 {
        4 => (
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&out[12..16]).unwrap())),
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&out[16..20]).unwrap())),
        ),
        _ => (
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&out[8..24]).unwrap())),
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&out[24..40]).unwrap())),
        ),
    };
    let sum = transport_checksum(src, dst, 6, &out[payload_offset..]);
    out[payload_offset + 16..payload_offset + 18].copy_from_slice(&sum.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn system_address_validation_matches_new_system() {
        // First prefix per family; next address must be inside.
        let addrs = system_addresses(&[
            "172.19.0.1/24".into(),
            "fdfe:dcba:9876::1/126".into(),
            "10.0.0.1/24".into(),
        ])
        .unwrap();
        assert_eq!(
            addrs.v4,
            Some((Ipv4Addr::new(172, 19, 0, 1), Ipv4Addr::new(172, 19, 0, 2)))
        );
        assert_eq!(addrs.v6.unwrap().1.to_string(), "fdfe:dcba:9876::2");
        assert_eq!(
            system_addresses(&[]).unwrap_err(),
            "missing interface address"
        );
        assert_eq!(
            system_addresses(&["172.19.0.1/32".into()]).unwrap_err(),
            "need one more IPv4 address in first prefix for system stack"
        );
        // /31 first address .0: next .1 is inside the prefix.
        assert!(system_addresses(&["172.19.0.0/31".into()]).is_ok());
        assert_eq!(
            system_addresses(&["fd00::1/128".into()]).unwrap_err(),
            "need one more IPv6 address in first prefix for system stack"
        );
    }

    #[test]
    fn nat_port_allocation_and_session_lifecycle() {
        let now = Instant::now();
        let mut nat = TcpNat::default();
        let src = (v4(172, 19, 0, 1), 12345);
        let dst = (v4(10, 99, 0, 2), 18080);
        // Ports start at 10000 and increment; same tuple reuses.
        assert_eq!(nat.lookup(src, dst, TCP_FLAG_SYN, now), Some(10000));
        assert_eq!(
            nat.lookup(src, dst, TCP_FLAG_ACK, now + Duration::from_secs(2)),
            Some(10000)
        );
        assert_eq!(
            nat.lookup((src.0, 12346), dst, TCP_FLAG_SYN, now),
            Some(10001)
        );
        // Reverse lookup returns the original tuple.
        assert_eq!(
            nat.lookup_back(10000, TCP_FLAG_SYN | TCP_FLAG_ACK),
            Some((src, dst))
        );
        // RST closes; a fresh pure SYN on the same tuple gets a
        // new port instead of reusing the closed session.
        nat.lookup(src, dst, TCP_FLAG_RST, now + Duration::from_secs(3));
        assert_eq!(
            nat.lookup(src, dst, TCP_FLAG_SYN, now + Duration::from_secs(4)),
            Some(10002)
        );
        assert_eq!(nat.lookup_back(10000, 0), None);
        // Transitory (never established) expiry after 4m;
        // established survives past it.
        let later = now + Duration::from_secs(5 * 60);
        nat.sweep(later);
        assert_eq!(nat.len(), 0);
        let port = nat.lookup(src, dst, TCP_FLAG_SYN, later).unwrap();
        nat.mark_established(port);
        nat.sweep(later + Duration::from_secs(60 * 60));
        assert_eq!(nat.len(), 1);
        nat.sweep(later + TCP_ESTABLISHED_TIMEOUT + Duration::from_secs(1));
        assert_eq!(nat.len(), 0);
    }

    #[test]
    fn rewrite_tcp_golden() {
        // SYN 172.19.0.1:12345 -> 10.99.0.2:18080, seq 1.
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[172, 19, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 99, 0, 2]);
        let sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet[20..22].copy_from_slice(&12345u16.to_be_bytes());
        packet[22..24].copy_from_slice(&18080u16.to_be_bytes());
        packet[24..28].copy_from_slice(&1u32.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = TCP_FLAG_SYN;
        packet[34..36].copy_from_slice(&65535u16.to_be_bytes());
        let sum = transport_checksum(v4(172, 19, 0, 1), v4(10, 99, 0, 2), 6, &packet[20..]);
        packet[36..38].copy_from_slice(&sum.to_be_bytes());

        // Forward: src next:nat, dst interface:listener.
        let mut forward = packet.clone();
        assert!(rewrite_tcp(
            &mut forward,
            20,
            v4(172, 19, 0, 2),
            Some(10000),
            v4(172, 19, 0, 1),
            Some(40000),
        ));
        assert_eq!(&forward[12..16], &[172, 19, 0, 2]);
        assert_eq!(&forward[16..20], &[172, 19, 0, 1]);
        assert_eq!(u16::from_be_bytes([forward[20], forward[21]]), 10000);
        assert_eq!(u16::from_be_bytes([forward[22], forward[23]]), 40000);
        assert_eq!(checksum(&forward[..20]), 0);
        assert_eq!(
            transport_checksum(v4(172, 19, 0, 2), v4(172, 19, 0, 1), 6, &forward[20..]),
            0
        );
        // Payload/seq/flags untouched.
        assert_eq!(&forward[24..36], &packet[24..36]);

        // Back: listener reply rewritten to destination->source.
        let mut back = forward.clone();
        assert!(rewrite_tcp(
            &mut back,
            20,
            v4(10, 99, 0, 2),
            Some(18080),
            v4(172, 19, 0, 1),
            Some(12345),
        ));
        assert_eq!(&back[12..16], &[10, 99, 0, 2]);
        assert_eq!(checksum(&back[..20]), 0);
        assert_eq!(
            transport_checksum(v4(10, 99, 0, 2), v4(172, 19, 0, 1), 6, &back[20..]),
            0
        );
    }
}
