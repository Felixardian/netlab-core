//! Split from `masque.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

pub(super) fn prefix_range(ip: IpAddr, bits: u8) -> (IpAddr, IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            let addr = u32::from(v4);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits.min(32))
            };
            (
                IpAddr::V4((addr & mask).into()),
                IpAddr::V4((addr | !mask).into()),
            )
        }
        IpAddr::V6(v6) => {
            let addr = u128::from(v6);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits.min(128))
            };
            (
                IpAddr::V6((addr & mask).into()),
                IpAddr::V6((addr | !mask).into()),
            )
        }
    }
}

/// One ROUTE_ADVERTISEMENT address range (RFC 9484 §4.7.3):
/// inclusive start/end plus an IP protocol number (0 = all;
/// ICMP is always allowed inside the range).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RouteRange {
    pub(super) start: IpAddr,
    pub(super) end: IpAddr,
    pub(super) protocol: u8,
}

impl RouteRange {
    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        match (self.start, self.end, ip) {
            (IpAddr::V4(start), IpAddr::V4(end), IpAddr::V4(ip)) => {
                u32::from(start) <= u32::from(ip) && u32::from(ip) <= u32::from(end)
            }
            (IpAddr::V6(start), IpAddr::V6(end), IpAddr::V6(ip)) => {
                u128::from(start) <= u128::from(ip) && u128::from(ip) <= u128::from(end)
            }
            _ => false,
        }
    }

    pub(super) fn allows(&self, ip: IpAddr, protocol: u8) -> bool {
        self.contains(ip)
            && (self.protocol == 0
                || self.protocol == protocol
                || protocol == netstack::stack::PROTO_ICMPV4
                || protocol == netstack::stack::PROTO_ICMPV6)
    }

    /// Range width for most-specific-match dispatch.
    pub(super) fn width(&self) -> u128 {
        match (self.start, self.end) {
            (IpAddr::V4(start), IpAddr::V4(end)) => (u32::from(end) - u32::from(start)) as u128,
            (IpAddr::V6(start), IpAddr::V6(end)) => u128::from(end) - u128::from(start),
            _ => u128::MAX,
        }
    }
}

pub(super) fn ip_version(ip: IpAddr) -> u8 {
    if ip.is_ipv6() {
        6
    } else {
        4
    }
}

/// reF1nd protocol/masque/endpoint.go preferredProtocol:
/// tcp=6, udp=17, icmp=1 (IPv4) / 58 (IPv6); nil metadata
/// or an unknown network maps to 0, which only
/// protocol-0 ranges match (RoutesContain).
pub(super) fn preferred_protocol(network: &str, address: IpAddr) -> u8 {
    match network {
        "tcp" => 6,
        "udp" => 17,
        "icmp" => {
            if address.is_ipv6() {
                58
            } else {
                1
            }
        }
        _ => 0,
    }
}

pub(super) fn routes_allow(routes: &[RouteRange], ip: IpAddr, protocol: u8) -> bool {
    routes.iter().any(|route| route.allows(ip, protocol))
}

/// Parse + validate a ROUTE_ADVERTISEMENT payload. Ordering
/// violations (version, then protocol, then non-overlapping
/// ranges) and protocol-0/non-zero overlaps are malformed:
/// RFC 9484 §4.7.3 requires aborting the request stream.
pub(super) fn parse_route_capsule(payload: &[u8]) -> Result<Vec<RouteRange>, CoreError> {
    let mut routes = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let version = rest[0];
        let addr_len = match version {
            4 => 4,
            6 => 16,
            other => {
                return Err(msg(format!(
                    "masque: invalid route advertisement IP version: {other}"
                )))
            }
        };
        if rest.len() < 1 + addr_len * 2 + 1 {
            return Err(msg("masque: truncated route advertisement"));
        }
        let read_ip = |bytes: &[u8]| -> IpAddr {
            if addr_len == 4 {
                IpAddr::V4(std::net::Ipv4Addr::new(
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ))
            } else {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                IpAddr::V6(std::net::Ipv6Addr::from(octets))
            }
        };
        let start = read_ip(&rest[1..1 + addr_len]);
        let end = read_ip(&rest[1 + addr_len..1 + addr_len * 2]);
        let protocol = rest[1 + addr_len * 2];
        rest = &rest[1 + addr_len * 2 + 1..];
        if start > end {
            return Err(msg("masque: route advertisement start after end"));
        }
        routes.push(RouteRange {
            start,
            end,
            protocol,
        });
    }
    for pair in routes.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        let ordered = ip_version(a.start) < ip_version(b.start)
            || (ip_version(a.start) == ip_version(b.start)
                && (a.protocol < b.protocol || (a.protocol == b.protocol && a.end < b.start)));
        if !ordered {
            return Err(msg("masque: route advertisement ranges out of order"));
        }
    }
    for (i, a) in routes.iter().enumerate() {
        for b in &routes[i + 1..] {
            let overlap =
                ip_version(a.start) == ip_version(b.start) && a.start <= b.end && b.start <= a.end;
            if overlap && (a.protocol == 0) != (b.protocol == 0) {
                return Err(msg(
                    "masque: route advertisement protocol-0 range overlaps a protocol range",
                ));
            }
        }
    }
    Ok(routes)
}

pub(super) fn route_capsule_ranges(routes: &[RouteRange]) -> Vec<u8> {
    let tuples: Vec<(IpAddr, IpAddr, u8)> = routes
        .iter()
        .map(|route| (route.start, route.end, route.protocol))
        .collect();
    route_capsule(&tuples)
}

/// Configured `advertise_routes` as normalized ranges: sorted
/// in capsule order with overlapping/adjacent prefixes merged
/// (a sender must not advertise overlapping ranges). `None`
/// when unconfigured (unrestricted); `Some(vec![])` when
/// configured but nothing parseable (advertises nothing).
pub(super) fn advertised_route_ranges(values: &[String]) -> Option<Vec<RouteRange>> {
    if values.is_empty() {
        return None;
    }
    let mut routes: Vec<RouteRange> = parse_addresses(values)
        .iter()
        .map(|(ip, bits)| {
            let (start, end) = prefix_range(*ip, *bits);
            RouteRange {
                start,
                end,
                protocol: 0,
            }
        })
        .collect();
    routes.sort_by_key(|route| (ip_version(route.start), route.start));
    let mut merged: Vec<RouteRange> = Vec::new();
    for route in routes {
        if let Some(last) = merged.last_mut() {
            let adjacent = ip_version(last.start) == ip_version(route.start)
                && match (last.end, route.start) {
                    (IpAddr::V4(end), IpAddr::V4(start)) => {
                        (u32::from(end) as u64) + 1 >= u32::from(start) as u64
                    }
                    (IpAddr::V6(end), IpAddr::V6(start)) => {
                        u128::from(end).saturating_add(1) >= u128::from(start)
                    }
                    _ => false,
                };
            if adjacent {
                if route.end > last.end {
                    last.end = route.end;
                }
                continue;
            }
        }
        merged.push(route);
    }
    Some(merged)
}

/// transport/masque/capsule.go intersectRoutes: the part of
/// each advertised range that lies inside the user's
/// allowed routes, keeping the advertised protocol. A user
/// with no allowed_routes entry intersects to nothing, so
/// every advertised route is ignored (official default:
/// peer routes are opt-in per user).
pub(super) fn intersect_route_ranges(
    routes: &[RouteRange],
    allowed: &[RouteRange],
) -> Vec<RouteRange> {
    let mut accepted = Vec::new();
    for route in routes {
        for allowed_route in allowed {
            if ip_version(route.start) != ip_version(allowed_route.start) {
                continue;
            }
            let start = route.start.max(allowed_route.start);
            let end = route.end.min(allowed_route.end);
            if start <= end {
                accepted.push(RouteRange {
                    start,
                    end,
                    protocol: route.protocol,
                });
            }
        }
    }
    accepted
}

fn ip_to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) as u128,
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn ip_from_u128(version: u8, value: u128) -> IpAddr {
    if version == 4 {
        IpAddr::V4(std::net::Ipv4Addr::from(value as u32))
    } else {
        IpAddr::V6(std::net::Ipv6Addr::from(value))
    }
}

/// `range` minus `cut` (same family), for stripping the
/// server address pools out of a user's allowed routes
/// (transport/masque/server.go NewServer RemovePrefix).
fn subtract_route_range(range: &RouteRange, cut: &RouteRange) -> Vec<RouteRange> {
    if ip_version(range.start) != ip_version(cut.start)
        || cut.end < range.start
        || range.end < cut.start
    {
        return vec![range.clone()];
    }
    let version = ip_version(range.start);
    let mut out = Vec::new();
    if range.start < cut.start {
        out.push(RouteRange {
            start: range.start,
            end: ip_from_u128(version, ip_to_u128(cut.start) - 1),
            protocol: range.protocol,
        });
    }
    if cut.end < range.end {
        out.push(RouteRange {
            start: ip_from_u128(version, ip_to_u128(cut.end) + 1),
            end: range.end,
            protocol: range.protocol,
        });
    }
    out
}

/// One user's authorized advertised-route set
/// (users[].allowed_routes), normalized/merged with the
/// server address pools stripped out. Empty when the user
/// has no entry (advertises nothing) or the config is
/// invalid (start_server rejects invalid configs first).
pub(super) fn allowed_route_ranges(
    options: &MasqueServerOptions,
    username: &str,
) -> Vec<RouteRange> {
    let Ok(map) = common::build_masque_allowed_routes(&options.users, &options.address) else {
        return Vec::new();
    };
    let Some(prefixes) = map.get(username) else {
        return Vec::new();
    };
    let Some(mut ranges) = advertised_route_ranges(prefixes) else {
        return Vec::new();
    };
    for (pool_ip, pool_bits) in parse_addresses(&options.address) {
        let (start, end) = prefix_range(pool_ip, pool_bits);
        let cut = RouteRange {
            start,
            end,
            protocol: 0,
        };
        ranges = ranges
            .iter()
            .flat_map(|range| subtract_route_range(range, &cut))
            .collect();
    }
    ranges
}

pub(super) fn ip_in_prefix(ip: IpAddr, network: IpAddr, bits: u8) -> bool {
    let (start, end) = prefix_range(network, bits);
    RouteRange {
        start,
        end,
        protocol: 0,
    }
    .contains(ip)
}

pub(super) fn ip_in_prefixes(ip: IpAddr, prefixes: &[(IpAddr, u8)]) -> bool {
    prefixes
        .iter()
        .any(|(network, bits)| ip_in_prefix(ip, *network, *bits))
}

/// Why a packet was dropped by enforcement; maps to an ICMP
/// error kind for synthesis (RFC 9484 §7.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IcmpErrorKind {
    NoRoute,
    AdminProhibited,
    InvalidSource,
    PacketTooBig(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PacketVerdict {
    Forward,
    /// Malformed packet: drop without an ICMP error.
    Drop,
    Reject(IcmpErrorKind),
}

/// Client outbound (inner stack -> peer): source must be an
/// assigned prefix or a locally advertised route, destination
/// must be inside the peer's advertised routes once the peer
/// has advertised any (`None` = never advertised, unrestricted).
pub(super) fn client_outbound_verdict(
    packet: &[u8],
    local_addresses: &[(IpAddr, u8)],
    local_routes: &Option<Vec<RouteRange>>,
    peer_routes: &Option<Vec<RouteRange>>,
    mtu: usize,
) -> PacketVerdict {
    let Some(parsed) = netstack::stack::parse_ip(packet) else {
        return PacketVerdict::Drop;
    };
    if packet.len() > mtu {
        return PacketVerdict::Reject(IcmpErrorKind::PacketTooBig(mtu));
    }
    let source_ok = ip_in_prefixes(parsed.src, local_addresses)
        || local_routes
            .as_ref()
            .is_some_and(|routes| routes_allow(routes, parsed.src, parsed.protocol));
    if !source_ok {
        return PacketVerdict::Reject(IcmpErrorKind::InvalidSource);
    }
    if let Some(routes) = peer_routes {
        if !routes_allow(routes, parsed.dst, parsed.protocol) {
            return PacketVerdict::Reject(IcmpErrorKind::AdminProhibited);
        }
    }
    PacketVerdict::Forward
}

/// Client inbound (peer -> inner stack): destination must be
/// an assigned prefix or a locally advertised route (when
/// configured); anything else is not ours to route.
pub(super) fn client_inbound_verdict(
    packet: &[u8],
    local_addresses: &[(IpAddr, u8)],
    local_routes: &Option<Vec<RouteRange>>,
    mtu: usize,
) -> PacketVerdict {
    let Some(parsed) = netstack::stack::parse_ip(packet) else {
        return PacketVerdict::Drop;
    };
    if packet.len() > mtu {
        return PacketVerdict::Reject(IcmpErrorKind::PacketTooBig(mtu));
    }
    if parsed.src.is_unspecified() || parsed.src.is_multicast() {
        return PacketVerdict::Reject(IcmpErrorKind::InvalidSource);
    }
    let destination_ok = ip_in_prefixes(parsed.dst, local_addresses)
        || local_routes
            .as_ref()
            .is_some_and(|routes| routes_allow(routes, parsed.dst, parsed.protocol));
    if !destination_ok {
        return PacketVerdict::Reject(IcmpErrorKind::AdminProhibited);
    }
    PacketVerdict::Forward
}

/// Server inbound (client -> inner stack/forwarder): source
/// must be the client's assigned prefix or inside the routes
/// the client advertised; destination must be the gateway
/// prefix or inside the server's advertised routes (when
/// configured, otherwise unrestricted).
pub(super) fn server_inbound_verdict(
    packet: &[u8],
    client_addresses: &[(IpAddr, u8)],
    peer_routes: &Option<Vec<RouteRange>>,
    local_routes: &Option<Vec<RouteRange>>,
    gateway_addresses: &[(IpAddr, u8)],
    mtu: usize,
) -> PacketVerdict {
    let Some(parsed) = netstack::stack::parse_ip(packet) else {
        return PacketVerdict::Drop;
    };
    if packet.len() > mtu {
        return PacketVerdict::Reject(IcmpErrorKind::PacketTooBig(mtu));
    }
    let source_ok = ip_in_prefixes(parsed.src, client_addresses)
        || peer_routes
            .as_ref()
            .is_some_and(|routes| routes_allow(routes, parsed.src, parsed.protocol));
    if !source_ok {
        return PacketVerdict::Reject(IcmpErrorKind::InvalidSource);
    }
    let destination_ok = ip_in_prefixes(parsed.dst, gateway_addresses)
        || match local_routes {
            None => true,
            Some(routes) => routes_allow(routes, parsed.dst, parsed.protocol),
        };
    if !destination_ok {
        return PacketVerdict::Reject(IcmpErrorKind::AdminProhibited);
    }
    PacketVerdict::Forward
}

/// Synthesize an ICMP error answering `original`
/// (transport/masque/icmp.go). `error_src` is the reporting
/// interface address when known (gateway/assigned); otherwise
/// the original destination, matching reject-style replies.
/// Returns `None` when no error may be sent: unparseable,
/// fragmented, multicast/unspecified endpoints, or the
/// original is itself an ICMP error (never error-on-error).
pub(super) fn synthesize_icmp_error(
    original: &[u8],
    error_src: Option<IpAddr>,
    kind: IcmpErrorKind,
) -> Option<Vec<u8>> {
    let parsed = netstack::stack::parse_ip(original)?;
    if parsed.fragmented
        || parsed.src.is_unspecified()
        || parsed.src.is_multicast()
        || parsed.dst.is_multicast()
        || parsed.dst == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
    {
        return None;
    }
    let payload = &original[parsed.payload_offset.min(original.len())..];
    let is_icmp_error = match parsed.protocol {
        netstack::stack::PROTO_ICMPV4 => {
            matches!(payload.first(), Some(3 | 4 | 5 | 11 | 12))
        }
        netstack::stack::PROTO_ICMPV6 => payload.first().is_some_and(|kind| *kind < 128),
        _ => false,
    };
    if is_icmp_error {
        return None;
    }
    let (icmp_type, code) = match (parsed.dst, kind) {
        (IpAddr::V4(_), IcmpErrorKind::NoRoute) => (3, 0),
        (IpAddr::V4(_), IcmpErrorKind::AdminProhibited) => (3, 13),
        (IpAddr::V4(_), IcmpErrorKind::InvalidSource) => (3, 13),
        (IpAddr::V4(_), IcmpErrorKind::PacketTooBig(_)) => (3, 4),
        (IpAddr::V6(_), IcmpErrorKind::NoRoute) => (1, 0),
        (IpAddr::V6(_), IcmpErrorKind::AdminProhibited) => (1, 1),
        (IpAddr::V6(_), IcmpErrorKind::InvalidSource) => (1, 5),
        (IpAddr::V6(_), IcmpErrorKind::PacketTooBig(_)) => (2, 0),
    };
    // RFC 792: IPv4 header + 64 bits. RFC 4443: as much of
    // the invoking packet as fits a 1280-byte MTU.
    let quote_len = match parsed.dst {
        IpAddr::V4(_) => (parsed.ip_header_len + 8).min(original.len()),
        IpAddr::V6(_) => original.len().min(1280 - 40 - 8),
    };
    let mut message = vec![icmp_type, code, 0, 0, 0, 0, 0, 0];
    if let IcmpErrorKind::PacketTooBig(mtu) = kind {
        match parsed.dst {
            IpAddr::V4(_) => {
                message[6..8].copy_from_slice(&(mtu.min(u16::MAX as usize) as u16).to_be_bytes());
            }
            IpAddr::V6(_) => {
                message[4..8].copy_from_slice(&(mtu as u32).to_be_bytes());
            }
        }
    }
    message.extend_from_slice(&original[..quote_len]);
    let src = error_src
        .filter(|src| src.is_ipv6() == parsed.src.is_ipv6() && !src.is_unspecified())
        .unwrap_or(parsed.dst);
    let packet = common::build_icmp_packet(src, parsed.src, &message);
    if packet.is_empty() {
        None
    } else {
        Some(packet)
    }
}

/// ICMP error rate limit (RFC 4443 §2.4): at most 20 errors
/// per second per session/direction, so enforcement drops
/// cannot be turned into an error flood.
pub(super) struct IcmpRateLimiter {
    pub(super) window_start: Instant,
    pub(super) count: u32,
}

impl IcmpRateLimiter {
    pub(super) fn new() -> Self {
        Self {
            window_start: Instant::now(),
            count: 0,
        }
    }

    pub(super) fn allow(&mut self, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.count = 0;
        }
        if self.count >= 20 {
            return false;
        }
        self.count += 1;
        true
    }

    pub(super) fn synthesize(
        &mut self,
        original: &[u8],
        error_src: Option<IpAddr>,
        kind: IcmpErrorKind,
    ) -> Option<Vec<u8>> {
        let packet = synthesize_icmp_error(original, error_src, kind)?;
        if self.allow(Instant::now()) {
            Some(packet)
        } else {
            None
        }
    }
}
