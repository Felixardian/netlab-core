//! A default route alone may select a tunnel, a public next hop or the
//! wrong Wi-Fi interface. Require a single connected IPv4 source as well.
use std::net::Ipv4Addr;

#[derive(PartialEq, Eq)]
pub(super) struct Route {
    interface: String,
    pub(super) gateway: Ipv4Addr,
    pub(super) source: Ipv4Addr,
}

#[cfg(any(test, target_os = "macos"))]
fn darwin(text: &str) -> Option<(String, Ipv4Addr)> {
    let field = |key: &str| {
        text.lines()
            .find_map(|s| s.trim().strip_prefix(key).map(str::trim))
    };
    let name = field("interface:")?;
    let index = name.strip_prefix("en")?;
    if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((name.to_owned(), field("gateway:")?.parse().ok()?))
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn proc_routes(text: &str) -> Option<(String, Ipv4Addr)> {
    let mut routes: Vec<_> = text
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
                return None;
            }
            let flags = u32::from_str_radix(fields[3], 16).ok()?;
            if flags & 1 == 0 {
                return None;
            }
            let ip = Ipv4Addr::from(u32::from_str_radix(fields[2], 16).ok()?.to_ne_bytes());
            Some((fields[6].parse::<u32>().ok()?, fields[0], ip, flags))
        })
        .collect();
    routes.sort_unstable();
    let &(metric, name, ip, flags) = routes.first()?;
    if flags & 0x202 != 2
        || routes.get(1).is_some_and(|r| r.0 == metric)
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    Some((name.to_owned(), ip))
}

#[cfg(any(test, target_os = "linux", target_os = "android", target_os = "macos"))]
fn connected(gateway: Ipv4Addr, source: Ipv4Addr, mask: Ipv4Addr) -> bool {
    let (gw, src, mask) = (u32::from(gateway), u32::from(source), u32::from(mask));
    gateway.is_private()
        && source.is_private()
        && source != gateway
        && mask.leading_ones() == mask.count_ones()
        && (1..=30).contains(&mask.count_ones())
        && gw & mask == src & mask
        && gw & !mask != 0
        && gw & !mask != !mask
        && src & !mask != 0
        && src & !mask != !mask
}

#[cfg(any(target_os = "macos", target_os = "android", target_os = "linux"))]
pub(super) fn discover() -> Option<Route> {
    use nix::net::if_::InterfaceFlags as Flags;
    #[cfg(target_os = "macos")]
    let (interface, gateway) = {
        let result = std::process::Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        if !result.status.success() {
            return None;
        }
        darwin(std::str::from_utf8(&result.stdout).ok()?)?
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (interface, gateway) = {
        let route = proc_routes(&std::fs::read_to_string("/proc/net/route").ok()?)?;
        // Reject virtual adapters, including bridges with private addresses.
        if !std::path::Path::new("/sys/class/net")
            .join(&route.0)
            .join("device")
            .exists()
        {
            return None;
        }
        route
    };
    let mut source = None;
    for entry in nix::ifaddrs::getifaddrs().ok()? {
        if entry.interface_name != interface
            || !entry.flags.contains(Flags::IFF_UP | Flags::IFF_BROADCAST)
            || entry
                .flags
                .intersects(Flags::IFF_LOOPBACK | Flags::IFF_POINTOPOINT)
        {
            continue;
        }
        let Some(ip) = entry.address.as_ref().and_then(|s| s.as_sockaddr_in()) else {
            continue;
        };
        let mask = entry.netmask.as_ref()?.as_sockaddr_in()?.ip();
        if connected(gateway, ip.ip(), mask) && source.replace(ip.ip()).is_some() {
            return None;
        }
    }
    Some(Route {
        gateway,
        interface,
        source: source?,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
pub(super) fn discover() -> Option<Route> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_virtual_ambiguous_off_link_or_public_gateway() {
        assert!(darwin("gateway: 192.168.1.1\ninterface: utun5").is_none());
        assert!(darwin("gateway: 192.168.1.1\ninterface: en0").is_some());
        let single = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0101A8C0 0003 0 0 5 00000000\n";
        assert_eq!(
            proc_routes(single).unwrap().1,
            Ipv4Addr::new(192, 168, 1, 1)
        );
        for other in [
            "tun0 00000000 00000000 0001 0 0 0 00000000",
            "eth1 00000000 0102A8C0 0003 0 0 5 00000000",
        ] {
            assert!(proc_routes(&format!("{single}{other}")).is_none());
        }
        let check = |g: &str, m: &str| {
            connected(
                g.parse().unwrap(),
                Ipv4Addr::new(192, 168, 1, 7),
                m.parse().unwrap(),
            )
        };
        for address in [
            "192.168.1.7",
            "192.168.1.255",
            "192.168.2.1",
            "192.168.1.0",
            "203.0.113.1",
            "127.0.0.1",
        ] {
            assert!(!check(address, "255.255.255.0"));
        }
        assert!(check("192.168.1.1", "255.255.255.0"));
        assert!(!check("192.168.1.1", "255.0.255.0"));
    }
}
