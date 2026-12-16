use crate::error::{msg, CoreError};
use std::net::{IpAddr, SocketAddr};

const PROTO_UDP: u8 = 17;

#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub network: String, // "tcp" or "udp"
    pub inbound: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UdpAddr {
    pub host: String,
    pub port: u16,
}

impl UdpAddr {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
    pub fn is_ip(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
    }
    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }
}

impl From<SocketAddr> for UdpAddr {
    fn from(addr: SocketAddr) -> Self {
        Self {
            host: addr.ip().to_string(),
            port: addr.port(),
        }
    }
}

impl std::fmt::Display for UdpAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') && !self.host.starts_with('[') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// Parse a socksaddr (ATYP + addr + port, sing metadata
/// SocksaddrSerializer) from the front of `buf`.
pub fn parse_socksaddr(buf: &[u8]) -> Result<(UdpAddr, usize), CoreError> {
    let Some(&atyp) = buf.first() else {
        return Err(msg("socksaddr: empty"));
    };
    let (host, used) = match atyp {
        0x01 => {
            if buf.len() < 5 {
                return Err(msg("socksaddr: short ipv4"));
            }
            (
                std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]).to_string(),
                5,
            )
        }
        0x04 => {
            if buf.len() < 17 {
                return Err(msg("socksaddr: short ipv6"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            (std::net::Ipv6Addr::from(octets).to_string(), 17)
        }
        0x03 => {
            if buf.len() < 2 {
                return Err(msg("socksaddr: short domain"));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len {
                return Err(msg("socksaddr: short domain"));
            }
            (
                String::from_utf8_lossy(&buf[2..2 + len]).into_owned(),
                2 + len,
            )
        }
        other => return Err(msg(format!("socksaddr: unknown address type {other}"))),
    };
    if buf.len() < used + 2 {
        return Err(msg("socksaddr: short port"));
    }
    let port = u16::from_be_bytes([buf[used], buf[used + 1]]);
    Ok((UdpAddr { host, port }, used + 2))
}

/// SOCKS5 UDP datagram header (sing protocol/socks/packet.go):
/// RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA. Upstream skips the
/// first 3 bytes without validating RSV/FRAG; so do we.
pub fn socks_udp_encode(dst: &UdpAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8, 0, 0];
    out.extend_from_slice(&socksaddr(&dst.host, dst.port));
    out.extend_from_slice(payload);
    out
}

pub fn socks_udp_decode(packet: &[u8]) -> Result<(UdpAddr, Vec<u8>), CoreError> {
    if packet.len() < 3 {
        return Err(msg("socks5: invalid packet"));
    }
    let (dst, used) = parse_socksaddr(&packet[3..])?;
    Ok((dst, packet[3 + used..].to_vec()))
}

/// packetaddr prefix (sing-vmess packetaddr/conn.go): family byte
/// 1=ipv4 / 2=ipv6 + IP + port; fqdn is unsupported.
pub fn socksaddr(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(0x03);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

pub fn is_ip(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}
pub fn split_host_port(s: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match s.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => {
            (host.to_string(), port.parse().unwrap_or(default_port))
        }
        _ => (s.to_string(), default_port),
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

pub fn build_udp_packet(
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    match (src, dst) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&src4.octets());
            pseudo.extend_from_slice(&dst4.octets());
            pseudo.extend_from_slice(&[0, PROTO_UDP]);
            pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pseudo.extend_from_slice(&udp);
            let sum = checksum(&pseudo);
            udp[6..8].copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
            let total = 20 + udp_len;
            let mut packet = Vec::with_capacity(total);
            packet.extend_from_slice(&[0x45, 0]);
            packet.extend_from_slice(&(total as u16).to_be_bytes());
            packet.extend_from_slice(&[0, 0, 0x40, 0, 64, PROTO_UDP, 0, 0]);
            packet.extend_from_slice(&src4.octets());
            packet.extend_from_slice(&dst4.octets());
            let ip_sum = checksum(&packet);
            packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
            packet.extend_from_slice(&udp);
            packet
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&src6.octets());
            pseudo.extend_from_slice(&dst6.octets());
            pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, PROTO_UDP]);
            pseudo.extend_from_slice(&udp);
            let sum = checksum(&pseudo);
            udp[6..8].copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
            let mut packet = Vec::with_capacity(40 + udp_len);
            packet.extend_from_slice(&[0x60, 0, 0, 0]);
            packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
            packet.extend_from_slice(&[PROTO_UDP, 64]);
            packet.extend_from_slice(&src6.octets());
            packet.extend_from_slice(&dst6.octets());
            packet.extend_from_slice(&udp);
            packet
        }
        _ => Vec::new(),
    }
}
