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
    /// Family captured before route actions rewrite the destination.
    pub original_ip_version: Option<u8>,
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
    /// Default-route gateway MACs, normalized lowercase colon
    /// form (adapter.NetworkManager.GatewayMACAddresses,
    /// route/network_environment.go): neighbor-table hardware
    /// addresses of the default interface's gateways. Empty
    /// when the platform cannot resolve them (official stub
    /// platforms / no neighbor entry), which simply never
    /// matches `gateway_mac_address`.
    pub gateway_mac_addresses: Vec<String>,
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
    /// Resolve action (non-route_only) destination addresses:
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
    /// Matching a DNS rule: `preferred_by` names DNS
    /// transports (rule_item_preferred_by_dns.go), not
    /// outbounds (rule_item_preferred_by.go).
    pub preferred_by_dns_context: bool,
    /// TUN pre-match walk (adapter.InboundContext.PreMatch).
    pub pre_match: bool,
    /// Resolve action `route_only` addresses
    /// (adapter.InboundContext.DestinationAddresses with
    /// DestinationAddressesRouteOnly): kept for rule
    /// matching, promoted to `destination_ips` only for
    /// IPOnly outbounds (reF1nd resolveOutbound; direct/
    /// bridge/flow outbounds drop them and re-resolve).
    pub route_only_destination_ips: Vec<IpAddr>,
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
    pub tls_disorder_fragment: bool,
    /// Route-action tls_spoof/tls_spoof_method
    /// (adapter.InboundContext TLSSpoof/TLSSpoofMethod):
    /// decoy SNI injected as a raw fake ClientHello before
    /// the real one (transport tls_spoof.rs).
    pub tls_spoof: Option<String>,
    pub tls_spoof_method: Option<String>,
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
    /// Host-pushed gateway MACs (Android/platform layer);
    /// the engine also fills them from the system neighbor
    /// table on Linux when empty.
    pub gateway_mac_addresses: Vec<String>,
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

/// Canonical interface-type name for route/DNS
/// `network_type` conditions (constant/network.go
/// InterfaceType: exactly `wifi` / `cellular` /
/// `ethernet` / `other`, matched case-sensitively by
/// rule_item_network_type). Host pushes arrive in host
/// vocabulary (`Wi-Fi`, `WLAN`, `mobile`, `wired`, the
/// libbox numeric codes as strings, ...); normalize at
/// every host entrance so a pushed type can actually
/// match a rule. Empty / `none` means no default
/// network (`None`); any other unrecognized value is
/// `other`, mirroring the interface-list derivation.
pub fn normalize_network_type(value: &str) -> Option<String> {
    let normalized = match value.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "null" => return None,
        "wifi" | "wi-fi" | "wlan" | "0" => "wifi",
        "cellular" | "cell" | "mobile" | "wwan" | "1" => "cellular",
        "ethernet" | "wired" | "lan" | "2" => "ethernet",
        _ => "other",
    };
    Some(normalized.to_string())
}

impl HostEnvironment {
    /// Normalize the network-type fields in place (the
    /// environment's own type and each host interface's
    /// type) to the canonical rule-matching values.
    pub fn normalize_network_types(&mut self) {
        self.network_type = self
            .network_type
            .as_deref()
            .and_then(normalize_network_type);
        for (_, interface_type, _) in &mut self.host_interfaces {
            *interface_type =
                normalize_network_type(interface_type).unwrap_or_else(|| "other".to_string());
        }
    }

    /// Whether the default-network identity differs:
    /// type / wifi SSID+BSSID / expensive / constrained.
    /// Every host entrance (default-interface push,
    /// host-environment push, platform-state refresh)
    /// uses this one matrix to decide ResetNetwork, so a
    /// same-name network switch (new SSID, metered flip,
    /// type flip under one interface name) resets pooled
    /// sessions instead of riding the old network.
    pub fn network_identity_changed(&self, other: &HostEnvironment) -> bool {
        self.network_type != other.network_type
            || self.wifi_ssid != other.wifi_ssid
            || self.wifi_bssid != other.wifi_bssid
            || self.network_is_expensive != other.network_is_expensive
            || self.network_is_constrained != other.network_is_constrained
    }

    /// Drop every network-derived field (service stop):
    /// the next start must re-derive them from the host
    /// instead of matching rules against the previous
    /// run's network. Process/package/user/clash-mode
    /// identity fields are not network state and stay.
    pub fn clear_network_fields(&mut self) {
        self.network_type = None;
        self.network_is_expensive = None;
        self.network_is_constrained = None;
        self.wifi_ssid = None;
        self.wifi_bssid = None;
        self.gateway_mac_addresses.clear();
        self.interface_addresses.clear();
        self.host_interfaces.clear();
        self.dns_servers.clear();
        self.dns_search_domains.clear();
    }
}

impl Target {
    /// route/route.go matchRule records IPVersion once, even when
    /// subsequent actions replace an IP destination with a domain.
    pub fn remember_ip_version(&mut self) {
        if self.meta.original_ip_version.is_none() {
            self.meta.original_ip_version = Some(match self.host.parse::<std::net::IpAddr>() {
                Ok(ip) if ip.is_ipv4() => 4,
                Ok(_) => 6,
                Err(_) => 0,
            });
        }
    }

    pub fn override_host(&mut self, address: &str) {
        self.remember_ip_version();
        self.host.clear();
        self.host.push_str(address);
        self.meta.response_ips.clear();
        self.meta.destination_ips.clear();
        self.meta.route_only_destination_ips.clear();
    }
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
        if self.gateway_mac_addresses.is_empty() {
            self.gateway_mac_addresses = env.gateway_mac_addresses.clone();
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

/// Validate before generating a one-octet domain length, including when
/// the address follows a protocol-specific authentication prefix.
pub fn check_socks_host(host: &str) -> Result<(), CoreError> {
    if host.len() > u8::MAX as usize {
        return Err(msg("fqdn too long"));
    }
    Ok(())
}

/// Serialize a SOCKS address and port. Validate untrusted domain lengths first.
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

/// common/badhttp FormatHost (official b4ea548): a bare
/// IPv6 literal is bracketed; anything else (domain, IPv4,
/// already-bracketed) passes through. Callers pass bare
/// hosts (SNI / server), so a plain IPv6 parse decides.
pub fn format_host(host: &str) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// common/badhttp FormatHostPort: `host:port`, omitting
/// the port when it is 0 or the scheme default; IPv6
/// literals bracketed.
pub fn format_host_port(host: &str, port: u16, default_port: u16) -> String {
    if port != 0 && port != default_port {
        format!("{}:{port}", format_host(host))
    } else {
        format_host(host)
    }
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
            // upper layer, mirroring netstack::stack::parse_ip;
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
    if port {
        build_icmp_error(original, (3, 3), (1, 4), 0)
    } else {
        build_icmp_error(original, (3, 1), (1, 3), 0)
    }
}

/// Reply to the sender using its original, pre-NAT packet as the quote.
pub fn build_icmp_packet_too_big(original: &[u8], mtu: u32) -> Vec<u8> {
    let field = if original.first().is_some_and(|byte| byte >> 4 == 6) {
        mtu.max(1280)
    } else {
        mtu.clamp(68, u16::MAX as u32)
    };
    build_icmp_error(original, (3, 4), (2, 0), field)
}

/// Generic ICMP error answering `original`, quoting it per
/// RFC 792 (header + 64 bits) / RFC 4443 section 2.4 (as
/// much as fits a 1280-byte MTU). `pointer` fills the
/// parameter-problem pointer field (RFC 4443 section 3.4);
/// other errors carry zero there. Empty when unparseable,
/// when `original` is itself an ICMP error (RFC 1122
/// section 3.2.2: never answer an error with an error), or
/// when it is multicast/broadcast sourced.
fn build_icmp_error(original: &[u8], v4: (u8, u8), v6: (u8, u8), pointer: u32) -> Vec<u8> {
    let Some((src, dst, header_len)) = ip_endpoints(original) else {
        return Vec::new();
    };
    // sing-tun icmp_error.go: suppress errors about errors and
    // non-initial fragments. Only IPv6 PTB may answer multicast.
    let ptb = v6 == (2, 0);
    let broadcast = IpAddr::V4(std::net::Ipv4Addr::BROADCAST);
    if src.is_unspecified()
        || src.is_multicast()
        || src == broadcast
        || dst == broadcast
        || (dst.is_multicast() && !(dst.is_ipv6() && ptb))
    {
        return Vec::new();
    }
    let (total, protocol) = if dst.is_ipv4() {
        if u16::from_be_bytes([original[6], original[7]]) & 0x1fff != 0 {
            return Vec::new();
        }
        (
            u16::from_be_bytes([original[2], original[3]]) as usize,
            original[9],
        )
    } else {
        let Some(protocol) = upper_protocol_v6(original) else {
            return Vec::new();
        };
        (
            40 + u16::from_be_bytes([original[4], original[5]]) as usize,
            protocol,
        )
    };
    if total < header_len || total > original.len() {
        return Vec::new();
    }
    let payload = &original[header_len..total];
    if (dst.is_ipv4()
        && protocol == 1
        && (payload.len() < 8 || matches!(payload[0], 3 | 4 | 5 | 11 | 12)))
        || (dst.is_ipv6()
            && protocol == 58
            && (payload.len() < 8 || payload[0] < 128 || payload[0] == 137))
    {
        return Vec::new();
    }
    let quote_len = total.min(match dst {
        IpAddr::V4(_) if ptb => 576 - 20 - 8,
        IpAddr::V4(_) => header_len + 8,
        IpAddr::V6(_) => 1280 - 40 - 8,
    });
    let (kind, code) = match dst {
        IpAddr::V4(_) => v4,
        IpAddr::V6(_) => v6,
    };
    let mut message = vec![kind, code, 0, 0];
    message.extend_from_slice(&pointer.to_be_bytes());
    message.extend_from_slice(&original[..quote_len]);
    build_icmp_packet(dst, src, &message)
}

/// Upper-layer protocol of an IPv6 packet after walking the
/// extension chain; None on a truncated/overlong chain.
fn upper_protocol_v6(packet: &[u8]) -> Option<u8> {
    let mut protocol = *packet.get(6)?;
    let mut offset = 40usize;
    for _ in 0..16 {
        let header_len = match protocol {
            0 | 43 | 60 => ((*packet.get(offset + 1)? as usize) + 1) * 8,
            44 => {
                let field =
                    u16::from_be_bytes([*packet.get(offset + 2)?, *packet.get(offset + 3)?]);
                if field & 0xfff8 != 0 {
                    return None;
                }
                8
            }
            51 => ((*packet.get(offset + 1)? as usize) + 2) * 4,
            _ => return Some(protocol),
        };
        let next = *packet.get(offset)?;
        offset = offset.checked_add(header_len)?;
        if offset > packet.len() {
            return None;
        }
        protocol = next;
    }
    None
}

/// ICMP protocol-unreachable (IPv4 type 3 code 2, RFC 792)
/// / parameter-problem unrecognized-next-header (IPv6 type
/// 4 code 1, RFC 4443 section 3.4, pointer at the offending
/// next-header field) for a packet whose upper protocol the
/// stack does not implement (anything but TCP/UDP/ICMP).
/// This is the error a host stack (gVisor netstack, Linux)
/// generates instead of silently dropping e.g. GRE/ESP/SCTP
/// addressed through the tun/endpoint.
pub fn build_icmp_protocol_unreachable(original: &[u8]) -> Vec<u8> {
    // Pointer: offset of the next-header field naming the
    // unrecognized protocol (fixed header, or the last
    // extension header before it).
    let mut pointer = 6u32;
    if original.first().map(|b| b >> 4) == Some(6) {
        let mut protocol = match original.get(6) {
            Some(p) => *p,
            None => return Vec::new(),
        };
        let mut offset = 40usize;
        for _ in 0..16 {
            let header_len = match protocol {
                0 | 43 | 60 => match original.get(offset + 1) {
                    Some(len) => ((*len as usize) + 1) * 8,
                    None => return Vec::new(),
                },
                44 => 8,
                51 => match original.get(offset + 1) {
                    Some(len) => ((*len as usize) + 2) * 4,
                    None => return Vec::new(),
                },
                _ => break,
            };
            let next = match original.get(offset) {
                Some(n) => *n,
                None => return Vec::new(),
            };
            pointer = offset as u32;
            offset += header_len;
            if offset > original.len() {
                return Vec::new();
            }
            protocol = next;
        }
    }
    build_icmp_error(original, (3, 2), (4, 1), pointer)
}

/// ICMP time-exceeded, fragment-reassembly-time-exceeded
/// (IPv4 type 11 code 1, RFC 792; IPv6 type 3 code 1,
/// RFC 4443 section 3.3) answering the first fragment of a
/// reassembly set that timed out incomplete. Callers pass
/// the offset-0 fragment; without one no error is generated
/// (RFC 8200 section 4.5: only when the first fragment was
/// received).
pub fn build_icmp_fragment_time_exceeded(first_fragment: &[u8]) -> Vec<u8> {
    build_icmp_error(first_fragment, (11, 1), (3, 1), 0)
}

/// ICMP informational reply answering a request addressed
/// to the stack itself: timestamp request (13 -> 14,
/// RFC 792; originate copied, receive/transmit stamped
/// milliseconds since midnight UTC) and information
/// request (15 -> 16). Address-mask (17) is not answered
/// (Linux default `icmp_echo_ignore_broadcasts`-style
/// posture: mask replies disabled) and ICMPv6 node-info
/// (139) needs a node name the stack does not own; both
/// return empty, as do non-requests.
pub fn build_icmp_info_reply(original: &[u8]) -> Vec<u8> {
    let Some((src, dst, header_len)) = ip_endpoints(original) else {
        return Vec::new();
    };
    if !matches!(dst, IpAddr::V4(_)) {
        return Vec::new();
    }
    let payload = &original[header_len.min(original.len())..];
    if payload.len() < 8 || payload[1] != 0 {
        return Vec::new();
    }
    let mut message = payload.to_vec();
    match payload[0] {
        13 => {
            if payload.len() < 20 {
                return Vec::new();
            }
            message.truncate(20);
            message[0] = 14;
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| (d.as_millis() % 86_400_000) as u32)
                .unwrap_or(0);
            // Originate timestamp (bytes 8..12) is copied
            // from the request; receive/transmit are ours.
            message[12..16].copy_from_slice(&now_ms.to_be_bytes());
            message[16..20].copy_from_slice(&now_ms.to_be_bytes());
        }
        15 => {
            message.truncate(8);
            message[0] = 16;
        }
        _ => return Vec::new(),
    }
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

/// Go `net.ParseMAC` + `HardwareAddr.String()` normalization
/// (route/rule/rule_item_source_mac_address.go
/// newMACAddressMap, shared by gateway/source MAC items):
/// colon-, hyphen- and dot-separated forms of 6/8/20 bytes
/// parse; the canonical form is lowercase colon-separated.
/// Unparseable input returns None — upstream keeps the raw
/// string in the match map, so it simply never matches
/// (no config error).
pub fn normalize_mac_address(text: &str) -> Option<String> {
    let bytes: Vec<u8> = if text.contains(':') || text.contains('-') {
        let sep = if text.contains(':') { ':' } else { '-' };
        let parts: Vec<&str> = text.split(sep).collect();
        if !matches!(parts.len(), 6 | 8 | 20) {
            return None;
        }
        let mut out = Vec::with_capacity(parts.len());
        for part in parts {
            if part.len() != 2 {
                return None;
            }
            out.push(u8::from_str_radix(part, 16).ok()?);
        }
        out
    } else if text.contains('.') {
        // Cisco dotted form: 3/4/10 groups of 4 hex digits.
        let parts: Vec<&str> = text.split('.').collect();
        if !matches!(parts.len(), 3 | 4 | 10) {
            return None;
        }
        let mut out = Vec::with_capacity(parts.len() * 2);
        for part in parts {
            if part.len() != 4 {
                return None;
            }
            out.push(u8::from_str_radix(&part[..2], 16).ok()?);
            out.push(u8::from_str_radix(&part[2..], 16).ok()?);
        }
        out
    } else {
        return None;
    };
    Some(
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

#[cfg(test)]
mod mac_tests {
    use super::normalize_mac_address;

    #[test]
    fn normalize_mac_address_go_forms() {
        assert_eq!(
            normalize_mac_address("AA:BB:CC:DD:EE:FF").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(
            normalize_mac_address("aa-bb-cc-dd-ee-ff").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(
            normalize_mac_address("aabb.ccdd.eeff").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(normalize_mac_address("not-a-mac"), None);
        assert_eq!(normalize_mac_address("aa:bb:cc:dd:ee"), None);
        assert_eq!(normalize_mac_address("aa:bb:cc:dd:ee:gg"), None);
        assert_eq!(normalize_mac_address("a:b:c:d:e:f"), None);
    }
}

#[cfg(test)]
mod network_type_tests {
    use super::*;

    #[test]
    fn normalize_network_type_canonicalizes_host_vocabulary() {
        for (input, expected) in [
            ("wifi", Some("wifi")),
            ("Wi-Fi", Some("wifi")),
            (" WLAN ", Some("wifi")),
            ("0", Some("wifi")),
            ("CELLULAR", Some("cellular")),
            ("mobile", Some("cellular")),
            ("wwan", Some("cellular")),
            ("1", Some("cellular")),
            ("Ethernet", Some("ethernet")),
            ("wired", Some("ethernet")),
            ("2", Some("ethernet")),
            ("other", Some("other")),
            ("vpn", Some("other")),
            ("3", Some("other")),
            ("", None),
            ("none", None),
        ] {
            assert_eq!(
                normalize_network_type(input).as_deref(),
                expected,
                "{input:?}"
            );
        }
    }

    #[test]
    fn network_identity_matrix_and_clear() {
        let base = HostEnvironment {
            network_type: Some("wifi".into()),
            network_is_expensive: Some(false),
            network_is_constrained: Some(false),
            wifi_ssid: Some("home".into()),
            wifi_bssid: Some("aa:bb".into()),
            process_name: Some("app".into()),
            ..Default::default()
        };
        assert!(!base.network_identity_changed(&base.clone()));
        // Each key field alone flips the identity.
        for mutate in [
            |env: &mut HostEnvironment| env.network_type = Some("cellular".into()),
            |env: &mut HostEnvironment| env.network_type = None,
            |env: &mut HostEnvironment| env.wifi_ssid = Some("cafe".into()),
            |env: &mut HostEnvironment| env.wifi_bssid = Some("cc:dd".into()),
            |env: &mut HostEnvironment| env.network_is_expensive = Some(true),
            |env: &mut HostEnvironment| env.network_is_constrained = Some(true),
        ] {
            let mut changed = base.clone();
            mutate(&mut changed);
            assert!(base.network_identity_changed(&changed));
        }
        // Non-network fields do not.
        let mut renamed = base.clone();
        renamed.process_name = Some("other-app".into());
        assert!(!base.network_identity_changed(&renamed));

        let mut cleared = base.clone();
        cleared.interface_addresses = vec!["192.0.2.1".parse().unwrap()];
        cleared.host_interfaces = vec![("wlan0".into(), "Wi-Fi".into(), Vec::new())];
        cleared.normalize_network_types();
        assert_eq!(cleared.host_interfaces[0].1, "wifi");
        cleared.clear_network_fields();
        assert!(cleared.network_type.is_none());
        assert!(cleared.wifi_ssid.is_none());
        assert!(cleared.interface_addresses.is_empty());
        assert!(cleared.host_interfaces.is_empty());
        assert_eq!(cleared.process_name.as_deref(), Some("app"));
    }
}

#[cfg(test)]
mod icmp_generation_tests {
    use super::*;

    fn v4_packet(protocol: u8, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![0x45, 0];
        packet.extend_from_slice(&(total as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0x40, 0, 64, protocol, 0, 0]);
        packet.extend_from_slice(&[10, 0, 0, 2]);
        packet.extend_from_slice(&[93, 184, 216, 34]);
        packet.extend_from_slice(payload);
        packet
    }

    fn v6_packet(next_header: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x60, 0, 0, 0];
        packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        packet.extend_from_slice(&[next_header, 64]);
        packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn protocol_unreachable_v4_and_v6_pointer() {
        // GRE (47) through the stack: type 3 code 2, quoted.
        let gre = v4_packet(47, &[0u8; 16]);
        let reply = build_icmp_protocol_unreachable(&gre);
        assert_eq!(&reply[12..16], &[93, 184, 216, 34], "src is original dst");
        assert_eq!(&reply[16..20], &[10, 0, 0, 2]);
        assert_eq!(reply[20], 3);
        assert_eq!(reply[21], 2);
        assert_eq!(&reply[28..28 + 28], &gre[..28], "header + 64 bits quoted");
        // IPv6 SCTP (132) behind a Destination Options header:
        // parameter problem, pointer at the ext header's
        // next-header field (offset 40).
        let mut payload = vec![132, 0]; // dest-opts: next=132, len 0 -> 8 bytes
        payload.extend_from_slice(&[0u8; 6]);
        payload.extend_from_slice(&[0u8; 12]);
        let sctp = v6_packet(60, &payload);
        let reply = build_icmp_protocol_unreachable(&sctp);
        assert_eq!(reply[40], 4, "parameter problem");
        assert_eq!(reply[41], 1, "unrecognized next header");
        assert_eq!(
            u32::from_be_bytes(reply[44..48].try_into().unwrap()),
            40,
            "pointer at dest-opts next-header field"
        );
        // No error about an ICMP error.
        let error = v4_packet(1, &[3, 3, 0, 0, 0, 0, 0, 0]);
        assert!(build_icmp_protocol_unreachable(&error).is_empty());
    }

    #[test]
    fn icmp_error_suppression_and_mtu_bounds() {
        let mut invalid = vec![
            v4_packet(1, &[3, 3, 0, 0, 0, 0, 0, 0]),
            v6_packet(58, &[2, 0, 0, 0, 0, 0, 5, 0]),
            v6_packet(58, &[137, 0, 0, 0, 0, 0, 0, 0]),
            v6_packet(44, &[17, 0, 0, 8, 0, 0, 0, 1, 1, 2, 3, 4]),
        ];
        for (at, data) in [(12, [0; 4]), (16, [255; 4]), (16, [224, 0, 0, 1])] {
            let mut pkt = v4_packet(17, &[0; 8]);
            pkt[at..at + 4].copy_from_slice(&data);
            invalid.push(pkt);
        }
        let mut noninitial = v4_packet(17, &[0; 8]);
        noninitial[7] = 1;
        invalid.push(noninitial);
        for pkt in invalid {
            assert!(build_icmp_unreachable(&pkt, true).is_empty());
            assert!(build_icmp_fragment_time_exceeded(&pkt).is_empty());
            assert!(build_icmp_packet_too_big(&pkt, 576).is_empty());
        }
        let v4 = v4_packet(17, &[0; 900]);
        let ptb = build_icmp_packet_too_big(&v4, 12);
        assert_eq!(ptb.len(), 576);
        assert_eq!(&ptb[24..28], &68u32.to_be_bytes());
        assert_eq!(checksum(&ptb[20..]), 0);
        let v6 = v6_packet(17, &[0; 1500]);
        let ptb = build_icmp_packet_too_big(&v6, 576);
        assert_eq!(ptb.len(), 1280);
        assert_eq!(&ptb[40..42], &[2, 0]);
        assert_eq!(&ptb[44..48], &1280u32.to_be_bytes());
        assert_eq!(&ptb[48..], &v6[..1232]);
    }

    #[test]
    fn fragment_time_exceeded_and_info_reply() {
        let fragment = v4_packet(17, &[0u8; 16]);
        let reply = build_icmp_fragment_time_exceeded(&fragment);
        assert_eq!((reply[20], reply[21]), (11, 1));
        let fragment6 = v6_packet(17, &[0u8; 16]);
        let reply = build_icmp_fragment_time_exceeded(&fragment6);
        assert_eq!((reply[40], reply[41]), (3, 1));
        // Timestamp request: originate copied, receive and
        // transmit stamped, id/sequence preserved.
        let mut request = vec![13, 0, 0, 0, 0x12, 0x34, 0, 7];
        request.extend_from_slice(&123_456u32.to_be_bytes());
        request.extend_from_slice(&[0u8; 8]);
        let reply = build_icmp_info_reply(&v4_packet(1, &request));
        assert_eq!(reply[20], 14);
        assert_eq!(&reply[24..28], &[0x12, 0x34, 0, 7]);
        assert_eq!(
            u32::from_be_bytes(reply[28..32].try_into().unwrap()),
            123_456,
            "originate copied"
        );
        assert_eq!(&reply[32..36], &reply[36..40], "receive == transmit stamp");
        // Information request and non-answers.
        let info = build_icmp_info_reply(&v4_packet(1, &[15, 0, 0, 0, 0, 1, 0, 2]));
        assert_eq!(info[20], 16);
        assert!(build_icmp_info_reply(&v4_packet(1, &[17, 0, 0, 0, 0, 1, 0, 2])).is_empty());
        assert!(build_icmp_info_reply(&v4_packet(1, &[8, 0, 0, 0, 0, 1, 0, 2])).is_empty());
    }
}
