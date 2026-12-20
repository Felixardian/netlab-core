// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// sing-quic hysteria ParsePorts: "20000:30000" ranges (official
/// server_ports format, option/hysteria.go); "-" ranges and single
/// ports are also accepted for compatibility. An empty bound means
/// the full range edge, matching ParsePorts.
pub(crate) fn expand_server_ports(server_ports: &[String]) -> Result<Vec<u16>, CoreError> {
    // Bound the expansion: at most every distinct port once.
    // Overlapping/huge ranges in a hostile or fat-fingered config
    // must error, not allocate unboundedly (each entry alone can
    // name 65535 ports, and entries are unbounded).
    const MAX_EXPANDED_PORTS: usize = u16::MAX as usize;
    let mut ports: Vec<u16> = Vec::new();
    for entry in server_ports {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(msg("invalid server_ports: empty entry"));
        }
        if let Some((start, end)) = entry.split_once(':').or_else(|| entry.split_once('-')) {
            let parse_bound = |bound: &str, default: u16| -> Result<u16, CoreError> {
                let bound = bound.trim();
                if bound.is_empty() {
                    Ok(default)
                } else {
                    bound
                        .parse()
                        .map_err(|_| msg(format!("invalid server_ports: {entry}")))
                }
            };
            let start = parse_bound(start, 1)?;
            let end = parse_bound(end, u16::MAX)?;
            // Port 0 is not a hop target (sing-quic ParsePorts
            // rejects it via the range check on the dial side;
            // explicit here so it cannot silently hop to :0).
            if start == 0 || end == 0 {
                return Err(msg(format!("invalid server_ports range: {entry}")));
            }
            if end < start {
                return Err(msg(format!("invalid server_ports range: {entry}")));
            }
            let count = (end - start) as usize + 1;
            if ports.len() + count > MAX_EXPANDED_PORTS {
                return Err(msg(format!(
                    "server_ports expands to more than {MAX_EXPANDED_PORTS} ports"
                )));
            }
            ports.extend(start..=end);
        } else {
            let port: u16 = entry
                .parse()
                .map_err(|_| msg(format!("invalid server_ports: {entry}")))?;
            if port == 0 {
                return Err(msg(format!("invalid server_ports: {entry}")));
            }
            if ports.len() + 1 > MAX_EXPANDED_PORTS {
                return Err(msg(format!(
                    "server_ports expands to more than {MAX_EXPANDED_PORTS} ports"
                )));
            }
            ports.push(port);
        }
    }
    Ok(ports)
}

/// hop_interval / hop_interval_max at dial time. Config parsing
/// already validates these (option outbound hysteria/hysteria2);
/// this is the second line of defence so an illegal value can
/// never silently fall back to the 30s default.
pub(crate) fn parse_hop_interval(
    value: Option<&str>,
    field: &str,
) -> Result<Option<std::time::Duration>, CoreError> {
    match value {
        None => Ok(None),
        Some(v) => option::parse_duration(v)
            .filter(|d| !d.is_zero())
            .map(Some)
            .ok_or_else(|| msg(format!("invalid {field}: {v}"))),
    }
}

/// Neighbor lookup for route.find_neighbor: MAC from the kernel
/// ARP table (`/proc/net/arp`, Linux/Android), MAC/hostname from
/// DHCP lease files (dnsmasq `timestamp mac ip hostname id` and
/// ISC dhcpd.leases `lease ip { hardware ethernet mac;
/// client-hostname "name"; }`).
pub(crate) fn neighbor_lookup(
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
