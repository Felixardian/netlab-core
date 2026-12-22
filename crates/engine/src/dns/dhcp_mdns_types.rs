// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- dhcp / mdns servers + query-only ECH fetch ----
//
// Official reference: dns/transport/dhcp/{dhcp,dhcp_shared}.go,
// dns/transport/mdns/mdns.go, dns/transport/exchange_strategy.go
// (ExchangeNames/ValidateQuestionName/NewFanOutRequest),
// constant/dhcp.go (DHCPTTL 1h, DHCPTimeout 5s),
// common/tls/ech.go (loadECHConfigList), option/dns.go
// (DHCPDNSServerOptions/MDNSDNSServerOptions).

pub const TYPE_HTTPS: u16 = 65;
pub(crate) const DHCP_TTL: Duration = Duration::from_secs(3600);
pub(crate) const DHCP_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const MDNS_PORT: u16 = 5353;
pub(crate) const MDNS_TIMEOUT: Duration = Duration::from_secs(1);

/// One host network interface as read from /sys/class/net
/// (Linux/Android). Flags are the kernel IFF_* bits.
#[derive(Debug, Clone)]
pub(crate) struct NetInterface {
    pub(crate) name: String,
    pub(crate) mac: Option<[u8; 6]>,
    pub(crate) flags: u32,
    pub(crate) v6_prefixes: Vec<(Ipv6Addr, u8)>,
    pub(crate) v4_prefixes: Vec<(Ipv4Addr, u8)>,
}

pub(crate) const IFF_UP: u32 = 0x1;
pub(crate) const IFF_BROADCAST: u32 = 0x2;
pub(crate) const IFF_LOOPBACK: u32 = 0x8;
pub(crate) const IFF_POINTOPOINT: u32 = 0x10;
pub(crate) const IFF_MULTICAST: u32 = 0x1000;

pub(crate) fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.trim().split(':');
    for slot in &mut mac {
        *slot = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    if parts.next().is_some() || mac == [0; 6] {
        return None;
    }
    Some(mac)
}

/// IPv6 prefixes per interface from /proc/net/if_inet6:
/// `addr32hex ifindex prefixlen scope flags name` (hex fields).
pub(crate) fn v6_prefixes_by_interface() -> HashMap<String, Vec<(Ipv6Addr, u8)>> {
    let mut out: HashMap<String, Vec<(Ipv6Addr, u8)>> = HashMap::new();
    let Ok(content) = std::fs::read_to_string("/proc/net/if_inet6") else {
        return out;
    };
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 || fields[0].len() != 32 {
            continue;
        }
        let mut bytes = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            match u8::from_str_radix(&fields[0][i * 2..i * 2 + 2], 16) {
                Ok(b) => bytes[i] = b,
                Err(_) => ok = false,
            }
        }
        let prefix_len = u8::from_str_radix(fields[2], 16).unwrap_or(128);
        if ok {
            out.entry(fields[5].to_string())
                .or_default()
                .push((Ipv6Addr::from(bytes), prefix_len));
        }
    }
    out
}

/// Enumerate host interfaces (official: NetworkManager
/// InterfaceFinder). Empty on platforms without /sys/class/net.
/// IPv4 prefixes per interface via getifaddrs (138:
/// mdns.go validSource checks the source inside one of the
/// interface prefixes). Empty where unavailable.
#[cfg(unix)]
pub(crate) fn v4_prefixes_by_interface() -> HashMap<String, Vec<(Ipv4Addr, u8)>> {
    let mut out: HashMap<String, Vec<(Ipv4Addr, u8)>> = HashMap::new();
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 || head.is_null() {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null()
                && i32::from((*ifa.ifa_addr).sa_family) == libc::AF_INET
                && !ifa.ifa_netmask.is_null()
            {
                let addr = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let mask = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
                let prefix = u32::from_be(mask.sin_addr.s_addr).count_ones() as u8;
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name)
                    .to_string_lossy()
                    .into_owned();
                out.entry(name).or_default().push((ip, prefix));
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    out
}

#[cfg(not(unix))]
pub(crate) fn v4_prefixes_by_interface() -> HashMap<String, Vec<(Ipv4Addr, u8)>> {
    HashMap::new()
}

pub(crate) fn list_interfaces() -> Vec<NetInterface> {
    let mut v6 = v6_prefixes_by_interface();
    let mut v4 = v4_prefixes_by_interface();
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let base = format!("/sys/class/net/{name}");
        let flags = std::fs::read_to_string(format!("{base}/flags"))
            .ok()
            .and_then(|text| u32::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let mac = std::fs::read_to_string(format!("{base}/address"))
            .ok()
            .and_then(|text| parse_mac(&text));
        out.push(NetInterface {
            v4_prefixes: v4.remove(&name).unwrap_or_default(),
            v6_prefixes: v6.remove(&name).unwrap_or_default(),
            name,
            mac,
            flags,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Interface name for an ifindex (official
/// InterfaceFinder.ByIndex), from /sys/class/net/*/ifindex.
/// None for index <= 0 or an unknown index.
pub(crate) fn interface_name_by_index(index: i32) -> Option<String> {
    if index <= 0 {
        return None;
    }
    let entries = std::fs::read_dir("/sys/class/net").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let found = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .ok()
            .and_then(|text| text.trim().parse::<i32>().ok());
        if found == Some(index) {
            return Some(name);
        }
    }
    None
}

/// Default-route interface from /proc/net/route (destination
/// 00000000, lowest metric), the desktop stand-in for official's
/// interface monitor default interface.
pub(crate) fn default_route_interface() -> Option<String> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, String)> = None;
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 7 || fields[1] != "00000000" {
            continue;
        }
        let metric = fields[6].parse::<u32>().unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, fields[0].to_string()));
        }
    }
    best.map(|(_, name)| name)
}
