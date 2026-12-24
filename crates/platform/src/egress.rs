//! Egress-interface classification for UDP NAT sessions
//! (sing-tun `udp_nat.go` classify/updateInterfaces semantics,
//! written independently): the endpoint-independent NAT key
//! carries the index of the interface whose global-unicast
//! prefix contains the destination (longest prefix wins), so
//! sessions do not survive across egress interfaces; when an
//! interface disappears its sessions are closed.
//!
//! Interface enumeration is `getifaddrs` on Unix (up,
//! broadcast, non-loopback, non-point-to-point interfaces with
//! a global-unicast address, mirroring sing-tun's filter);
//! other platforms classify everything as class 0 (no
//! interface), which keeps the pre-existing session key.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// One egress prefix: (network address, prefix bits, ifindex).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressPrefix {
    pub network: IpAddr,
    pub bits: u32,
    pub interface_index: u32,
}

/// Go `netip.Addr.IsGlobalUnicast`: not unspecified, loopback,
/// multicast, link-local or broadcast; private/ULA/CGNAT count.
pub fn is_global_unicast(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && v4.octets()[0] != 0
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unicast_link_local()
        }
    }
}

fn prefix_contains(network: IpAddr, bits: u32, addr: IpAddr) -> bool {
    match (network, addr) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            bits == 0
                || (bits <= 32
                    && (u32::from(net) >> (32 - bits)) == (u32::from(addr) >> (32 - bits)))
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            bits == 0
                || (bits <= 128
                    && (u128::from(net) >> (128 - bits)) == (u128::from(addr) >> (128 - bits)))
        }
        _ => false,
    }
}

/// Longest-prefix classify against an explicit table
/// (sing-tun udpNatEgressTable.lookup).
pub fn classify_in(prefixes: &[EgressPrefix], dst: IpAddr) -> u32 {
    let mut best: Option<(u32, u32)> = None;
    for prefix in prefixes {
        if prefix_contains(prefix.network, prefix.bits, dst)
            && best.is_none_or(|(bits, _)| prefix.bits >= bits)
        {
            best = Some((prefix.bits, prefix.interface_index));
        }
    }
    best.map(|(_, index)| index).unwrap_or(0)
}

struct Cached {
    prefixes: Arc<Vec<EgressPrefix>>,
    refreshed: Instant,
}

fn cache() -> &'static Mutex<Option<Cached>> {
    static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Refresh cadence for the interface table. sing-tun gets
/// interface-update callbacks; polling at session creation
/// (throttled) is the portable equivalent here.
const REFRESH: Duration = Duration::from_secs(5);

/// Current egress prefixes, refreshed at most every 5s.
/// `force` bypasses the throttle (session-close checks).
pub fn egress_prefixes(force: bool) -> Arc<Vec<EgressPrefix>> {
    let mut guard = cache().lock().unwrap();
    let stale = guard
        .as_ref()
        .is_none_or(|cached| cached.refreshed.elapsed() >= REFRESH);
    if force || stale {
        *guard = Some(Cached {
            prefixes: Arc::new(enumerate()),
            refreshed: Instant::now(),
        });
    }
    guard.as_ref().unwrap().prefixes.clone()
}

/// sing-tun `UDPNat.classify`: interface index for a
/// destination, 0 when no egress prefix contains it (domain
/// destinations classify 0 upstream; callers pass IPs only).
pub fn classify_egress(dst: IpAddr) -> u32 {
    let prefixes = egress_prefixes(false);
    classify_in(&prefixes, dst)
}

/// Classify and snapshot the live class set in one table read
/// (session tables close vanished-class sessions on forward).
pub fn egress_snapshot(dst: IpAddr) -> (u32, Vec<u32>) {
    let prefixes = egress_prefixes(false);
    let mut classes: Vec<u32> = prefixes.iter().map(|p| p.interface_index).collect();
    classes.sort_unstable();
    classes.dedup();
    (classify_in(&prefixes, dst), classes)
}

/// Whether an interface index still exists in the current
/// table (sing-tun updateInterfaces closes sessions whose
/// class vanished). Class 0 always exists.
pub fn egress_class_alive(index: u32) -> bool {
    index == 0
        || egress_prefixes(false)
            .iter()
            .any(|prefix| prefix.interface_index == index)
}

#[cfg(unix)]
fn enumerate() -> Vec<EgressPrefix> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates the list; freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return out;
    }
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: cursor walks the getifaddrs list.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        let flags = entry.ifa_flags as i32;
        // sing-tun updateInterfaces filter: up, broadcast,
        // not loopback, not point-to-point.
        if flags & libc::IFF_UP == 0
            || flags & libc::IFF_BROADCAST == 0
            || flags & libc::IFF_LOOPBACK != 0
            || flags & libc::IFF_POINTOPOINT != 0
        {
            continue;
        }
        if entry.ifa_addr.is_null() || entry.ifa_netmask.is_null() || entry.ifa_name.is_null() {
            continue;
        }
        // SAFETY: ifa_addr/ifa_netmask are sockaddr pointers
        // owned by the list; family checked before casting.
        let (addr, bits) = unsafe {
            let family = (*entry.ifa_addr).sa_family as i32;
            match family {
                libc::AF_INET => {
                    let sin = &*(entry.ifa_addr as *const libc::sockaddr_in);
                    let mask = &*(entry.ifa_netmask as *const libc::sockaddr_in);
                    let addr =
                        IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
                    let bits = u32::from_be(mask.sin_addr.s_addr).count_ones();
                    (addr, bits)
                }
                libc::AF_INET6 => {
                    let sin = &*(entry.ifa_addr as *const libc::sockaddr_in6);
                    let mask = &*(entry.ifa_netmask as *const libc::sockaddr_in6);
                    let addr = IpAddr::V6(std::net::Ipv6Addr::from(sin.sin6_addr.s6_addr));
                    let bits = mask
                        .sin6_addr
                        .s6_addr
                        .iter()
                        .map(|byte| byte.count_ones())
                        .sum();
                    (addr, bits)
                }
                _ => continue,
            }
        };
        if !is_global_unicast(addr) {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated string in the list.
        let index = unsafe { libc::if_nametoindex(entry.ifa_name) };
        if index == 0 {
            continue;
        }
        // Masked network address (sing-tun prefix.Masked()).
        let network = match addr {
            IpAddr::V4(v4) => {
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits.min(32))
                };
                IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits.min(128))
                };
                IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
            }
        };
        out.push(EgressPrefix {
            network,
            bits,
            interface_index: index,
        });
    }
    // SAFETY: head came from getifaddrs.
    unsafe { libc::freeifaddrs(head) };
    out
}

#[cfg(not(unix))]
fn enumerate() -> Vec<EgressPrefix> {
    Vec::new()
}

/// One interface address for bind-prefix source selection
/// (common/sourceaddr address): interface name, address, and
/// the preferred flag (non-secondary / non-temporary where
/// the platform exposes it; getifaddrs does not, so Unix
/// enumeration marks every address preferred and lifetime
/// ordering is unavailable — a recorded deviation from the
/// Linux netlink / darwin / windows tables upstream).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceAddress {
    pub interface_name: String,
    pub addr: IpAddr,
    pub preferred: bool,
}

/// common/sourceaddr Table.Lookup: among addresses inside
/// `prefix` (masked network + bits), optionally restricted
/// to `interface_name`, keep global-unicast / link-local /
/// loopback candidates and pick by preferOver (global
/// unicast first, then preferred). None = upstream's
/// "no source address matching ..." error.
pub fn select_source_address(
    addresses: &[InterfaceAddress],
    network: IpAddr,
    bits: u8,
    interface_name: Option<&str>,
) -> Option<InterfaceAddress> {
    let mut best: Option<&InterfaceAddress> = None;
    for candidate in addresses {
        if interface_name.is_some_and(|name| candidate.interface_name != name) {
            continue;
        }
        if !prefix_contains(network, bits as u32, candidate.addr) {
            continue;
        }
        let eligible = is_global_unicast(candidate.addr)
            || candidate.addr.is_loopback()
            || match candidate.addr {
                IpAddr::V4(v4) => v4.is_link_local(),
                IpAddr::V6(v6) => v6.is_unicast_link_local(),
            };
        if !eligible {
            continue;
        }
        let better = match best {
            None => true,
            Some(current) => {
                let candidate_global = is_global_unicast(candidate.addr);
                let current_global = is_global_unicast(current.addr);
                if candidate_global != current_global {
                    candidate_global
                } else {
                    candidate.preferred && !current.preferred
                }
            }
        };
        if better {
            best = Some(candidate);
        }
    }
    best.cloned()
}

/// Up-interface addresses via getifaddrs (Unix). Unlike the
/// egress classification table this keeps loopback and
/// point-to-point interfaces: sourceaddr's snapshot only
/// filters on the up flag. Non-Unix returns empty, so a
/// bind prefix there errors like an unmatched lookup.
#[cfg(unix)]
pub fn interface_addresses() -> Vec<InterfaceAddress> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates the list; freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return out;
    }
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: cursor walks the getifaddrs list.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_flags as i32 & libc::IFF_UP == 0
            || entry.ifa_addr.is_null()
            || entry.ifa_name.is_null()
        {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated string.
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: family checked before casting sockaddr.
        let addr = unsafe {
            match (*entry.ifa_addr).sa_family as i32 {
                libc::AF_INET => {
                    let sin = &*(entry.ifa_addr as *const libc::sockaddr_in);
                    Some(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                        sin.sin_addr.s_addr,
                    ))))
                }
                libc::AF_INET6 => {
                    let sin = &*(entry.ifa_addr as *const libc::sockaddr_in6);
                    Some(IpAddr::V6(std::net::Ipv6Addr::from(sin.sin6_addr.s6_addr)))
                }
                _ => None,
            }
        };
        if let Some(addr) = addr {
            out.push(InterfaceAddress {
                interface_name: name,
                addr,
                preferred: true,
            });
        }
    }
    // SAFETY: head came from getifaddrs.
    unsafe { libc::freeifaddrs(head) };
    out
}

#[cfg(not(unix))]
pub fn interface_addresses() -> Vec<InterfaceAddress> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(network: &str, bits: u32, index: u32) -> EgressPrefix {
        EgressPrefix {
            network: network.parse().unwrap(),
            bits,
            interface_index: index,
        }
    }

    #[test]
    fn classify_longest_prefix_and_family() {
        let table = vec![
            prefix("192.168.0.0", 16, 2),
            prefix("192.168.1.0", 24, 3),
            prefix("2001:db8::", 32, 4),
        ];
        assert_eq!(classify_in(&table, "192.168.1.9".parse().unwrap()), 3);
        assert_eq!(classify_in(&table, "192.168.2.9".parse().unwrap()), 2);
        assert_eq!(classify_in(&table, "8.8.8.8".parse().unwrap()), 0);
        assert_eq!(classify_in(&table, "2001:db8::1".parse().unwrap()), 4);
        assert_eq!(classify_in(&table, "2001:db9::1".parse().unwrap()), 0);
        assert!(is_global_unicast("192.168.1.2".parse().unwrap()));
        assert!(is_global_unicast("fd00::1".parse().unwrap()));
        assert!(!is_global_unicast("127.0.0.1".parse().unwrap()));
        assert!(!is_global_unicast("224.0.0.1".parse().unwrap()));
        assert!(!is_global_unicast("169.254.1.1".parse().unwrap()));
        assert!(!is_global_unicast("fe80::1".parse().unwrap()));
    }

    #[test]
    fn select_source_address_prefix_lookup() {
        let addr = |name: &str, ip: &str, preferred: bool| InterfaceAddress {
            interface_name: name.into(),
            addr: ip.parse().unwrap(),
            preferred,
        };
        let table = vec![
            addr("eth0", "192.168.1.10", false),
            addr("eth0", "192.168.1.11", true),
            addr("wlan0", "192.168.1.12", true),
            addr("eth0", "10.0.0.5", true),
            addr("eth0", "224.0.0.1", true),
        ];
        // Preferred wins inside the prefix.
        let picked =
            select_source_address(&table, "192.168.1.0".parse().unwrap(), 24, None).unwrap();
        assert_eq!(picked.addr.to_string(), "192.168.1.11");
        // bind_interface restricts the candidates.
        let picked =
            select_source_address(&table, "192.168.1.0".parse().unwrap(), 24, Some("wlan0"))
                .unwrap();
        assert_eq!(picked.addr.to_string(), "192.168.1.12");
        // No candidate in prefix / on interface.
        assert!(select_source_address(&table, "172.16.0.0".parse().unwrap(), 12, None).is_none());
        assert!(
            select_source_address(&table, "192.168.1.0".parse().unwrap(), 24, Some("eth1"))
                .is_none()
        );
        // Multicast is not an eligible source.
        assert!(select_source_address(&table, "224.0.0.0".parse().unwrap(), 4, None).is_none());
    }
}
