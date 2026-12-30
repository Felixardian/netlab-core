//! Pure routing plan shared by the device backends and libbox callback.
//! sing-tun tun_rules.go BuildAutoRouteRanges, tun_linux.go routes,
//! tun_windows.go updateRoutes and tun_darwin.go updateRoutes.
use common::{msg, CoreError, TunOptions};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteTarget {
    Linux,
    Darwin,
    Windows,
    Android,
    AppleExtension,
}

type Span = (u128, u128);

fn host_mask(bits: u32) -> u128 {
    if bits == 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

fn spans(prefixes: &[String], v6: bool) -> Result<Vec<Span>, CoreError> {
    prefixes
        .iter()
        .filter(|s| s.contains(':') == v6)
        .map(|s| {
            let (ip, length, _) =
                common::parse_cidr(s).ok_or_else(|| msg("invalid TUN route prefix"))?;
            let mask = host_mask(if v6 { 128 - length } else { 32 - length });
            Ok((ip & !mask, ip | mask))
        })
        .collect()
}

fn union(mut values: Vec<Span>) -> Vec<Span> {
    values.sort_unstable();
    let mut merged: Vec<Span> = Vec::new();
    for (lo, hi) in values {
        if let Some(last) = merged.last_mut() {
            if lo <= last.1.saturating_add(1) {
                last.1 = last.1.max(hi);
                continue;
            }
        }
        merged.push((lo, hi));
    }
    merged
}

// Walk the two sorted sets once. One exclusion may span multiple
// disjoint includes. Neither IPv6 endpoint needs an out-of-range sentinel.
fn difference(includes: Vec<Span>, excludes: Vec<Span>) -> Vec<Span> {
    if excludes.is_empty() {
        let mut seen = std::collections::HashSet::new();
        return includes.into_iter().filter(|x| seen.insert(*x)).collect();
    }
    let mut out = Vec::new();
    let mut omit = union(excludes).into_iter().peekable();
    'next: for (mut lo, hi) in union(includes) {
        while let Some(&(a, b)) = omit.peek() {
            if a > hi {
                break;
            }
            if a > lo {
                out.push((lo, a - 1));
            }
            if b >= hi {
                continue 'next;
            }
            lo = lo.max(b + 1);
            omit.next();
        }
        out.push((lo, hi));
    }
    out
}

fn to_prefixes((mut lo, hi): Span, v6: bool, out: &mut Vec<(IpAddr, u8)>) {
    let width = if v6 { 128 } else { 32 };
    loop {
        let mut bits = lo.trailing_zeros().min(width);
        while (lo | host_mask(bits)) > hi {
            bits -= 1;
        }
        let ip = if v6 {
            IpAddr::V6(Ipv6Addr::from(lo))
        } else {
            IpAddr::V4(Ipv4Addr::from(lo as u32))
        };
        out.push((ip, (width - bits) as u8));
        let end = lo | host_mask(bits);
        if end == hi {
            break;
        }
        lo = end + 1;
    }
}

pub fn route_ranges(
    options: &TunOptions,
    target: RouteTarget,
) -> Result<Vec<(IpAddr, u8)>, CoreError> {
    collect_ranges(options, target, false)
}

/// Native Linux installs the direct routes of both families before any
/// synthetic DNS host route (sing-tun tun_linux.go Options.routes).
pub fn linux_device_ranges(options: &TunOptions) -> Result<Vec<(IpAddr, u8)>, CoreError> {
    collect_ranges(options, RouteTarget::Linux, true)
}

fn collect_ranges(
    options: &TunOptions,
    target: RouteTarget,
    defer_dns: bool,
) -> Result<Vec<(IpAddr, u8)>, CoreError> {
    let mut out = Vec::new();
    let mut dns_routes = Vec::new();
    if target == RouteTarget::Windows && !options.auto_route {
        return Ok(out);
    }
    for v6 in [false, true] {
        let networks = spans(&options.address, v6)?;
        if networks.is_empty() {
            continue;
        }
        let width = if v6 { 128 } else { 32 };
        let mut include = spans(&options.route_address, v6)?;
        let exclude = spans(&options.route_exclude_address, v6)?;
        let custom = !include.is_empty() || !exclude.is_empty();
        let default = include.is_empty();
        if default && options.auto_route {
            if target == RouteTarget::Darwin {
                // 1/8, 2/7, ... 128/1, leaving the leading zero octet alone.
                include.push((1u128 << (width - 8), host_mask(width)));
            } else {
                include.push((0, host_mask(width)));
            }
        } else if matches!(target, RouteTarget::Darwin | RouteTarget::AppleExtension) {
            include.extend(networks.into_iter().filter(|(start, end)| start != end));
        }
        // Windows keeps /0 and adds both /1s to avoid a last-SYN
        // retransmit escaping through an equal-prefix foreign interface.
        // Any explicit include disables splitting for both families.
        let split_windows = target == RouteTarget::Windows
            && options.route_address.is_empty()
            && exclude.is_empty();
        let mut result = difference(include, exclude);
        if target == RouteTarget::Linux {
            if v6 && !options.auto_route && default {
                result.push((0, u128::MAX));
            }
            if custom
                && options.auto_redirect
                && !options.auto_redirect_disable_mark_mode
                && options.effective_dns_mode() == "hijack"
            {
                if let Some(addr) = options
                    .dns_servers()?
                    .into_iter()
                    .find(|a| a.is_ipv6() == v6)
                {
                    let n = match addr {
                        IpAddr::V4(a) => u32::from(a) as u128,
                        IpAddr::V6(a) => u128::from(a),
                    };
                    if !result.iter().any(|&(lo, hi)| lo <= n && n <= hi) {
                        if defer_dns {
                            dns_routes.push((addr, width as u8));
                        } else {
                            result.push((n, n));
                        }
                    }
                }
            }
        }
        for span in result {
            to_prefixes(span, v6, &mut out);
        }
        if split_windows {
            let midpoint = 1u128 << (width - 1);
            to_prefixes((0, midpoint - 1), v6, &mut out);
            to_prefixes((midpoint, host_mask(width)), v6, &mut out);
        }
    }
    out.extend(dns_routes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dual() -> TunOptions {
        TunOptions {
            address: vec!["192.0.2.1/30".into(), "2001:db8::1/126".into()],
            auto_route: true,
            ..Default::default()
        }
    }

    fn ranges(o: &TunOptions, target: RouteTarget) -> Vec<String> {
        route_ranges(o, target)
            .unwrap()
            .into_iter()
            .map(|(addr, bits)| format!("{addr}/{bits}"))
            .collect()
    }

    #[test]
    fn explicit_ranges_do_not_drop_the_other_family() {
        let mut options = dual();
        options.route_address = vec!["198.51.100.0/24".into(), "198.51.100.0/25".into()];
        options.route_exclude_address = vec!["198.51.100.0/25".into()];
        assert_eq!(
            ranges(&options, RouteTarget::Android),
            ["198.51.100.128/25", "::/0"]
        );
        assert_eq!(
            ranges(&options, RouteTarget::Windows),
            ["198.51.100.128/25", "::/0"]
        );
        options.address.truncate(1);
        options.route_exclude_address = vec!["0.0.0.0/0".into()];
        assert!(ranges(&options, RouteTarget::Android).is_empty());
    }

    #[test]
    fn host_and_native_defaults_are_distinct() {
        let mut options = dual();
        assert_eq!(ranges(&options, RouteTarget::Darwin).len(), 16);
        assert_eq!(
            ranges(&options, RouteTarget::AppleExtension),
            ["0.0.0.0/0", "::/0"]
        );
        options.auto_route = false;
        assert_eq!(ranges(&options, RouteTarget::Linux), ["::/0"]);
        assert_eq!(
            ranges(&options, RouteTarget::Darwin),
            ["192.0.2.0/30", "2001:db8::/126"]
        );
        assert!(ranges(&options, RouteTarget::Android).is_empty());
    }

    #[test]
    fn mark_mode_keeps_the_first_dns_server_reachable() {
        let mut options = dual();
        options.auto_redirect = true;
        options.route_address = vec!["198.51.100.0/24".into()];
        assert_eq!(
            ranges(&options, RouteTarget::Linux),
            ["198.51.100.0/24", "192.0.2.2/32", "::/0"]
        );
        options.dns_mode = "disabled".into();
        assert_eq!(
            ranges(&options, RouteTarget::Linux),
            ["198.51.100.0/24", "::/0"]
        );
    }
}

#[cfg(test)]
mod batch115 {
    use super::*;
    #[test]
    fn windows_split_only_on_unqualified_default_routes() {
        let mut t = TunOptions {
            auto_route: true,
            address: vec!["192.0.2.1/30".into(), "2001:db8::1/126".into()],
            ..Default::default()
        };
        let ranges = |t: &TunOptions| {
            route_ranges(t, RouteTarget::Windows)
                .unwrap()
                .into_iter()
                .map(|(ip, bits)| format!("{ip}/{bits}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ranges(&t),
            [
                "0.0.0.0/0",
                "0.0.0.0/1",
                "128.0.0.0/1",
                "::/0",
                "::/1",
                "8000::/1"
            ]
        );
        t.route_exclude_address.push("0.0.0.0/0".into());
        assert_eq!(ranges(&t), ["::/0", "::/1", "8000::/1"]);
        t.route_address.push("198.51.100.0/24".into());
        assert_eq!(ranges(&t), ["::/0"]);
        t.auto_route = false;
        assert!(ranges(&t).is_empty());
    }
    #[test]
    fn linux_device_defers_extra_dns_routes() {
        let t = TunOptions {
            auto_route: true,
            auto_redirect: true,
            address: vec!["192.0.2.1/30".into(), "2001:db8::1/126".into()],
            route_address: vec!["198.51.100.0/24".into()],
            ..Default::default()
        };
        assert_eq!(
            linux_device_ranges(&t).unwrap(),
            [
                ("198.51.100.0".parse().unwrap(), 24),
                ("::".parse().unwrap(), 0),
                ("192.0.2.2".parse().unwrap(), 32)
            ]
        );
    }
    #[test]
    fn preserve_explicit_prefixes_without_subtraction() {
        let t = TunOptions {
            auto_route: true,
            address: vec!["192.0.2.1/30".into()],
            route_address: vec!["198.51.100.128/25".into(), "198.51.100.0/25".into()],
            ..Default::default()
        };
        for target in [
            RouteTarget::Windows,
            RouteTarget::Linux,
            RouteTarget::Android,
        ] {
            assert_eq!(
                route_ranges(&t, target).unwrap(),
                [
                    ("198.51.100.128".parse().unwrap(), 25),
                    ("198.51.100.0".parse().unwrap(), 25)
                ]
            );
        }
    }
}
