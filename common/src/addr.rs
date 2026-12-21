use crate::error::{msg, CoreError};
use std::net::{IpAddr, SocketAddr};

const PROTO_UDP: u8 = 17;

#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub network: String, // "tcp" or "udp"
    pub inbound: String,
    pub meta: TargetMeta,
}

/// Per-connection metadata for route/DNS rule matching (official:
/// `adapter.InboundContext` fields consumed by `route/rule/rule_item_*.go`).
/// Platform values (process/package/user/network/wifi/clash mode) are
/// host-injected: the host fills them per connection or via
/// `HostEnvironment`; absent values simply never match a condition
/// that requires them (official behavior when find_process/platform
/// search yields nothing).
#[derive(Debug, Clone, Default)]
pub struct TargetMeta {
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub auth_user: Option<String>,
    pub protocol: Option<String>,
    pub client: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub package_name: Option<String>,
    pub user: Option<String>,
    pub user_id: Option<i32>,
    pub clash_mode: Option<String>,
    /// "wifi" | "cellular" | "ethernet" | "other"
    /// (constant/network.go InterfaceType).
    pub network_type: Option<String>,
    pub network_is_expensive: Option<bool>,
    pub network_is_constrained: Option<bool>,
    pub wifi_ssid: Option<String>,
    pub wifi_bssid: Option<String>,
    pub source_mac_address: Option<String>,
    pub source_hostname: Option<String>,
    /// DNS query type when matching DNS/headless rules.
    pub query_type: Option<u16>,
    /// SBR `domain_is_ech`: destination was sniffed as ECH.
    pub domain_is_ech: bool,
    /// Domain from sniffing (adapter.InboundContext.Domain);
    /// domain conditions match it while dialing keeps `host`.
    pub sniffed_domain: Option<String>,
    /// Inbound domain_resolver (server tag, strategy): resolve
    /// the destination domain at the inbound before routing
    /// (option/inbound.go DomainResolver).
    pub domain_resolver: Option<(Option<String>, Option<String>)>,
    /// IPs from a DNS evaluate response, for response-based
    /// ip_cidr/ip_is_private matching (dns/router.go).
    pub response_ips: Vec<IpAddr>,
    /// Resolve action (non-match_only) destination addresses:
    /// direct dialing uses these instead of re-resolving `host`
    /// (adapter.InboundContext.DestinationAddresses).
    pub destination_ips: Vec<IpAddr>,
    /// Route rule indexes whose resolve action already ran for
    /// this connection (avoid re-resolving on re-walk).
    pub resolved_rules: Vec<usize>,
    pub interface_addresses: Vec<IpAddr>,
    /// (name, type, addresses) host interfaces.
    pub host_interfaces: Vec<(String, String, Vec<IpAddr>)>,
    pub dns_servers: Vec<IpAddr>,
    pub dns_search_domains: Vec<String>,
    pub preferred_by: Vec<String>,
    /// Route-options metadata (adapter.InboundContext
    /// NetworkStrategy/FallbackDelay/UDP*/TLSFragment*), set by
    /// route/route-options/bypass actions during the rule walk
    /// and consumed by the dialer, UDP session and TLS layers.
    pub route_network_strategy: Option<String>,
    pub route_fallback_delay: Option<std::time::Duration>,
    pub udp_disable_domain_unmapping: bool,
    pub udp_connect: bool,
    /// Legacy DNS address-limit pre-match
    /// (adapter.InboundContext.IgnoreDestinationIPCIDRMatch):
    /// destination ip_cidr/ip_is_private items (including
    /// inside rule-sets) are deferred to the response check
    /// instead of failing the pre-match.
    pub ignore_destination_ip_cidr: bool,
    /// Legacy DNS address-limit response check
    /// (route/rule/rule_abstract.go evaluateGroups): the
    /// destination-address group is one OR alternative set —
    /// domain items, ip_cidr, ip_is_private and
    /// ip_accept_any satisfy it interchangeably.
    pub destination_ip_or_domain: bool,
    /// `ip_accept_any` as a destination-address group item
    /// (only set together with `destination_ip_or_domain`).
    pub ip_accept_any: bool,
    /// rule_set_ip_cidr_accept_empty while matching inside
    /// the referenced rule-set (route/rule/
    /// rule_item_cidr.go): destination ip_cidr items match
    /// when no destination/response address is available.
    pub ip_cidr_accept_empty: bool,
    pub udp_timeout: Option<std::time::Duration>,
    pub tls_fragment: bool,
    pub tls_fragment_fallback_delay: Option<std::time::Duration>,
    pub tls_record_fragment: bool,
}

/// Host-injected environment values applied to every connection whose
/// metadata does not already carry them (official: platform interface
/// state / clash mode from `experimental.clash_api`, Android package
/// and wifi state from the platform layer).
#[derive(Debug, Clone, Default)]
pub struct HostEnvironment {
    pub clash_mode: Option<String>,
    pub network_type: Option<String>,
    pub network_is_expensive: Option<bool>,
    pub network_is_constrained: Option<bool>,
    pub wifi_ssid: Option<String>,
    pub wifi_bssid: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub package_name: Option<String>,
    pub user: Option<String>,
    pub user_id: Option<i32>,
    /// Host interface addresses for interface_address conditions.
    pub interface_addresses: Vec<IpAddr>,
    pub host_interfaces: Vec<(String, String, Vec<IpAddr>)>,
    pub dns_servers: Vec<IpAddr>,
    pub dns_search_domains: Vec<String>,
}

impl TargetMeta {
    pub fn apply_host_environment(&mut self, env: &HostEnvironment) {
        if self.clash_mode.is_none() {
            self.clash_mode = env.clash_mode.clone();
        }
        if self.network_type.is_none() {
            self.network_type = env.network_type.clone();
        }
        if self.network_is_expensive.is_none() {
            self.network_is_expensive = env.network_is_expensive;
        }
        if self.network_is_constrained.is_none() {
            self.network_is_constrained = env.network_is_constrained;
        }
        if self.wifi_ssid.is_none() {
            self.wifi_ssid = env.wifi_ssid.clone();
        }
        if self.wifi_bssid.is_none() {
            self.wifi_bssid = env.wifi_bssid.clone();
        }
        if self.process_name.is_none() {
            self.process_name = env.process_name.clone();
        }
        if self.process_path.is_none() {
            self.process_path = env.process_path.clone();
        }
        if self.package_name.is_none() {
            self.package_name = env.package_name.clone();
        }
        if self.user.is_none() {
            self.user = env.user.clone();
        }
        if self.user_id.is_none() {
            self.user_id = env.user_id;
        }
        if self.interface_addresses.is_empty() {
            self.interface_addresses = env.interface_addresses.clone();
        }
        if self.host_interfaces.is_empty() {
            self.host_interfaces = env.host_interfaces.clone();
        }
        if self.dns_servers.is_empty() {
            self.dns_servers = env.dns_servers.clone();
        }
        if self.dns_search_domains.is_empty() {
            self.dns_search_domains = env.dns_search_domains.clone();
        }
    }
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
    // Length fields are 16-bit; an oversize payload would wrap
    // them and emit a corrupt packet. Callers treat empty as
    // "cannot build" (same as address-family mismatch).
    if payload.len() > u16::MAX as usize - 40 {
        return Vec::new();
    }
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

const PROTO_ICMPV4: u8 = 1;
const PROTO_ICMPV6: u8 = 58;

/// Wrap an ICMP(v6) message in an IP packet src -> dst.
pub fn build_icmp_packet(src: IpAddr, dst: IpAddr, message: &[u8]) -> Vec<u8> {
    if message.len() < 4 {
        // No room for type/code/checksum; never panic on a
        // malformed original packet.
        return Vec::new();
    }
    match (src, dst) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            let total = 20 + message.len();
            let mut packet = Vec::with_capacity(total);
            packet.extend_from_slice(&[0x45, 0]);
            packet.extend_from_slice(&(total as u16).to_be_bytes());
            packet.extend_from_slice(&[0, 0, 0x40, 0, 64, PROTO_ICMPV4, 0, 0]);
            packet.extend_from_slice(&src4.octets());
            packet.extend_from_slice(&dst4.octets());
            let ip_sum = checksum(&packet);
            packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
            let mut message = message.to_vec();
            message[2..4].copy_from_slice(&[0, 0]);
            let sum = checksum(&message);
            message[2..4].copy_from_slice(&sum.to_be_bytes());
            packet.extend_from_slice(&message);
            packet
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            let mut packet = Vec::with_capacity(40 + message.len());
            packet.extend_from_slice(&[0x60, 0, 0, 0]);
            packet.extend_from_slice(&(message.len() as u16).to_be_bytes());
            packet.extend_from_slice(&[PROTO_ICMPV6, 64]);
            packet.extend_from_slice(&src6.octets());
            packet.extend_from_slice(&dst6.octets());
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&src6.octets());
            pseudo.extend_from_slice(&dst6.octets());
            pseudo.extend_from_slice(&(message.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, PROTO_ICMPV6]);
            let mut message = message.to_vec();
            message[2..4].copy_from_slice(&[0, 0]);
            pseudo.extend_from_slice(&message);
            let sum = checksum(&pseudo);
            message[2..4].copy_from_slice(&sum.to_be_bytes());
            packet.extend_from_slice(&message);
            packet
        }
        _ => Vec::new(),
    }
}

/// ICMP echo request/reply packet (RFC 792 / RFC 4443 section
/// 4.1/4.2), checksums computed. Empty on family mismatch or
/// an oversize payload (16-bit length fields must not wrap).
pub fn build_icmp_echo_packet(
    src: IpAddr,
    dst: IpAddr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
    reply: bool,
) -> Vec<u8> {
    if payload.len() > u16::MAX as usize - 48 {
        return Vec::new();
    }
    let kind = match (dst, reply) {
        (IpAddr::V4(_), false) => 8,
        (IpAddr::V4(_), true) => 0,
        (IpAddr::V6(_), false) => 128,
        (IpAddr::V6(_), true) => 129,
    };
    let mut message = Vec::with_capacity(8 + payload.len());
    message.extend_from_slice(&[kind, 0, 0, 0]);
    message.extend_from_slice(&identifier.to_be_bytes());
    message.extend_from_slice(&sequence.to_be_bytes());
    message.extend_from_slice(payload);
    build_icmp_packet(src, dst, &message)
}

/// Source/destination and header length of an IP packet.
fn ip_endpoints(packet: &[u8]) -> Option<(IpAddr, IpAddr, usize)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            Some((
                IpAddr::V4(std::net::Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                IpAddr::V4(std::net::Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                ihl,
            ))
        }
        6 if packet.len() >= 40 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            // Walk extension headers (RFC 8200 section 4) to the
            // upper layer, mirroring transport::stack::parse_ip;
            // truncated/overlong chains are unparseable.
            let mut protocol = packet[6];
            let mut offset = 40usize;
            for _ in 0..16 {
                let header_len = match protocol {
                    0 | 43 | 60 => ((*packet.get(offset + 1)? as usize) + 1) * 8,
                    44 => 8,
                    51 => ((*packet.get(offset + 1)? as usize) + 2) * 4,
                    _ => break,
                };
                let next = *packet.get(offset)?;
                offset = offset.checked_add(header_len)?;
                if offset > packet.len() {
                    return None;
                }
                protocol = next;
            }
            if matches!(protocol, 0 | 43 | 44 | 51 | 60) {
                return None;
            }
            Some((
                IpAddr::V6(std::net::Ipv6Addr::from(src)),
                IpAddr::V6(std::net::Ipv6Addr::from(dst)),
                offset,
            ))
        }
        _ => None,
    }
}

/// ICMP destination-unreachable answering `original` (route reject
/// method `default`: port-unreachable for UDP, host-unreachable
/// for ICMP echo; sing-tun stack reject replies). Empty when the
/// packet cannot be parsed.
pub fn build_icmp_unreachable(original: &[u8], port: bool) -> Vec<u8> {
    let Some((src, dst, header_len)) = ip_endpoints(original) else {
        return Vec::new();
    };
    // RFC 792: IPv4 header + 64 bits. RFC 4443 section 3.1:
    // as much of the invoking packet as fits a 1280-byte MTU.
    let quote_len = match dst {
        IpAddr::V4(_) => (header_len + 8).min(original.len()),
        IpAddr::V6(_) => original.len().min(1280 - 40 - 8),
    };
    let (kind, code) = match (dst, port) {
        (IpAddr::V4(_), true) => (3, 3),
        (IpAddr::V4(_), false) => (3, 1),
        (IpAddr::V6(_), true) => (1, 4),
        (IpAddr::V6(_), false) => (1, 3),
    };
    let mut message = vec![kind, code, 0, 0, 0, 0, 0, 0];
    message.extend_from_slice(&original[..quote_len]);
    build_icmp_packet(dst, src, &message)
}

/// ICMP echo reply answering an echo request packet (route reject
/// method `reply`). Empty when not an echo request.
pub fn build_icmp_echo_reply(original: &[u8]) -> Vec<u8> {
    let Some((src, dst, header_len)) = ip_endpoints(original) else {
        return Vec::new();
    };
    let payload = &original[header_len.min(original.len())..];
    if payload.len() < 8 {
        // Echo header is type/code/checksum/id/sequence.
        return Vec::new();
    }
    let reply_type = match (dst, payload.first()) {
        (IpAddr::V4(_), Some(8)) => 0,
        (IpAddr::V6(_), Some(128)) => 129,
        _ => return Vec::new(),
    };
    let mut message = payload.to_vec();
    message[0] = reply_type;
    message[1] = 0;
    build_icmp_packet(dst, src, &message)
}
