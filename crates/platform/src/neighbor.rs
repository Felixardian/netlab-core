//! Neighbor lookup platform operation (Phase 3h: moved
//! from engine; route.find_neighbor orchestration — when
//! to look up and where the result lands — stays in
//! engine_construct).

use std::net::IpAddr;

/// Neighbor lookup for route.find_neighbor: MAC from the kernel
/// ARP table (`/proc/net/arp`, Linux/Android), MAC/hostname from
/// DHCP lease files (dnsmasq `timestamp mac ip hostname id` and
/// ISC dhcpd.leases `lease ip { hardware ethernet mac;
/// client-hostname "name"; }`).
pub fn neighbor_lookup(
    source_ip: IpAddr,
    dhcp_lease_files: &[String],
) -> (Option<String>, Option<String>) {
    let mut mac = None;
    let mut hostname = None;
    if let Ok(arp) = std::fs::read_to_string("/proc/net/arp") {
        for line in arp.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 && fields[0] == source_ip.to_string() {
                let candidate = fields[3].to_ascii_lowercase();
                if candidate != "00:00:00:00:00:00" {
                    mac = Some(candidate);
                }
            }
        }
    }
    for path in dhcp_lease_files {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        // dnsmasq lease lines.
        for line in content.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 && fields[2] == source_ip.to_string() {
                if mac.is_none() {
                    mac = Some(fields[1].to_ascii_lowercase());
                }
                if fields[3] != "*" {
                    hostname = Some(fields[3].to_string());
                }
            }
        }
        // ISC dhcpd.leases blocks; last block for the IP wins.
        let mut current_ip: Option<String> = None;
        for line in content.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("lease ") {
                current_ip = rest
                    .trim_end_matches('{')
                    .split_whitespace()
                    .next()
                    .map(str::to_string);
            } else if current_ip.as_deref() == Some(source_ip.to_string().as_str()) {
                if let Some(rest) = line.strip_prefix("hardware ethernet ") {
                    mac = Some(rest.trim_end_matches(';').trim().to_ascii_lowercase());
                } else if let Some(rest) = line.strip_prefix("client-hostname ") {
                    hostname = Some(
                        rest.trim_end_matches(';')
                            .trim()
                            .trim_matches('"')
                            .to_string(),
                    );
                }
            }
        }
    }
    (mac, hostname.filter(|h| !h.is_empty()))
}

/// Interface name for an ifindex (official
/// InterfaceFinder.ByIndex), from /sys/class/net/*/ifindex.
/// None for index <= 0 or an unknown index.
pub fn interface_name_by_index(index: i32) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use super::neighbor_lookup;
    use std::net::IpAddr;

    #[test]
    fn dhcp_lease_files_dnsmasq_and_isc() {
        let dir = std::env::temp_dir().join(format!("sb-neighbor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dnsmasq = dir.join("dnsmasq.leases");
        std::fs::write(
            &dnsmasq,
            "1893456000 AA:BB:CC:DD:EE:FF 192.168.1.50 phone-1 01:aa\n\
             1893456000 11:22:33:44:55:66 192.168.1.51 * *\n",
        )
        .unwrap();
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let (mac, hostname) = neighbor_lookup(ip, &[dnsmasq.to_string_lossy().into_owned()]);
        assert_eq!(mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(hostname.as_deref(), Some("phone-1"));

        let isc = dir.join("dhcpd.leases");
        std::fs::write(
            &isc,
            "lease 192.168.1.60 {\n  hardware ethernet 00:11:22:33:44:55;\n  client-hostname \"laptop\";\n}\n",
        )
        .unwrap();
        let ip: IpAddr = "192.168.1.60".parse().unwrap();
        let (mac, hostname) = neighbor_lookup(ip, &[isc.to_string_lossy().into_owned()]);
        assert_eq!(mac.as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(hostname.as_deref(), Some("laptop"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
