use crate::*;
use serde_json::{Map, Value};

/// TUN inbound: `option/tun.go` + `protocol/tun/inbound.go` NewInbound
/// validation. All problems are collected and reported at once.
pub(crate) fn parse_tun(obj: &Map<String, Value>) -> Result<TunOptions, ConfigError> {
    const KEYS: &[&str] = &[
        "type",
        "tag",
        "interface_name",
        "netns",
        "mtu",
        "address",
        "dns_mode",
        "dns_address",
        "auto_route",
        "iproute2_table_index",
        "iproute2_rule_index",
        "auto_redirect",
        "auto_redirect_disable_mark_mode",
        "auto_redirect_input_mark",
        "auto_redirect_output_mark",
        "auto_redirect_reset_mark",
        "auto_redirect_nfqueue",
        "auto_redirect_iproute2_fallback_rule_index",
        "exclude_mptcp",
        "loopback_address",
        "strict_route",
        "route_address",
        "route_address_set",
        "route_exclude_address",
        "route_exclude_address_set",
        "include_interface",
        "exclude_interface",
        "include_uid",
        "include_uid_range",
        "exclude_uid",
        "exclude_uid_range",
        "include_android_user",
        "include_package",
        "exclude_package",
        "include_mac_address",
        "exclude_mac_address",
        "udp_timeout",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "multi_queue",
        "platform",
        "stack",
        // Deprecated/removed upstream fields: recognized so the official
        // rejection messages can be produced instead of "unknown field".
        "gso",
        "inet4_address",
        "inet6_address",
        "inet4_route_address",
        "inet6_route_address",
        "inet4_route_exclude_address",
        "inet6_route_exclude_address",
        "endpoint_independent_nat",
        "sniff",
        "sniff_override_destination",
        "sniff_timeout",
        "domain_strategy",
        "udp_disable_domain_unmapping",
    ];
    let mut problems: Vec<String> = Vec::new();
    // GEN-01: unknown tun fields are a decode error upstream
    // (DisallowUnknownFields); collected with the rest.
    for key in obj.keys() {
        if !KEYS.contains(&key.as_str()) {
            problems.push(format!("tun inbound: unknown/unimplemented field: {key}"));
        }
    }
    // protocol/tun/inbound.go NewInbound legacy rejections (verbatim).
    if [
        "inet4_address",
        "inet6_address",
        "inet4_route_address",
        "inet6_route_address",
        "inet4_route_exclude_address",
        "inet6_route_exclude_address",
    ]
    .iter()
    .any(|k| !get_str_list(obj, k).is_empty())
    {
        problems.push(
            "legacy tun address fields are deprecated in sing-box 1.10.0 and removed in sing-box 1.12.0"
                .into(),
        );
    }
    if get_bool(obj, "gso") {
        problems.push(
            "GSO option in tun is deprecated in sing-box 1.11.0 and removed in sing-box 1.12.0"
                .into(),
        );
    }
    if get_bool(obj, "sniff")
        || get_bool(obj, "sniff_override_destination")
        || legacy_sniff_timeout_set(obj)
        || get_str(obj, "domain_strategy").is_some_and(|s| !s.is_empty())
        || get_bool(obj, "udp_disable_domain_unmapping")
    {
        problems.push(
            "legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, checkout migration: https://sing-box.sagernet.org/en/docs/migration/#migrate-legacy-inbound-fields-to-rule-actions"
                .into(),
        );
    }
    // endpoint_independent_nat is still a decoded boolean, but
    // protocol/tun.NewInbound no longer consumes it.

    let mut tun = TunOptions {
        interface_name: get_str(obj, "interface_name").filter(|s| !s.is_empty()),
        netns: get_str(obj, "netns").filter(|s| !s.is_empty()),
        dns_mode: get_str(obj, "dns_mode").unwrap_or_default(),
        dns_address: get_str_list(obj, "dns_address"),
        auto_route: get_bool(obj, "auto_route"),
        auto_redirect: get_bool(obj, "auto_redirect"),
        auto_redirect_disable_mark_mode: get_bool(obj, "auto_redirect_disable_mark_mode"),
        exclude_mptcp: get_bool(obj, "exclude_mptcp"),
        loopback_address: get_str_list(obj, "loopback_address"),
        strict_route: get_bool(obj, "strict_route"),
        route_address: get_str_list(obj, "route_address"),
        route_address_set: get_str_list(obj, "route_address_set"),
        route_exclude_address: get_str_list(obj, "route_exclude_address"),
        route_exclude_address_set: get_str_list(obj, "route_exclude_address_set"),
        include_interface: get_str_list(obj, "include_interface"),
        exclude_interface: get_str_list(obj, "exclude_interface"),
        include_uid_range: get_str_list(obj, "include_uid_range"),
        exclude_uid_range: get_str_list(obj, "exclude_uid_range"),
        include_package: get_str_list(obj, "include_package"),
        exclude_package: get_str_list(obj, "exclude_package"),
        include_mac_address: get_str_list(obj, "include_mac_address"),
        exclude_mac_address: get_str_list(obj, "exclude_mac_address"),
        udp_mapping: get_str(obj, "udp_mapping").unwrap_or_default(),
        udp_filtering: get_str(obj, "udp_filtering").unwrap_or_default(),
        multi_queue: get_bool(obj, "multi_queue"),
        stack: get_str(obj, "stack").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        ..Default::default()
    };

    // Wrong-typed scalar fields must not silently default.
    let mut check_str = |key: &str| {
        if let Some(v) = obj.get(key) {
            if !v.is_null() && !v.is_string() {
                problems.push(format!("tun inbound: {key} must be a string"));
            }
        }
    };
    for key in [
        "interface_name",
        "netns",
        "dns_mode",
        "udp_mapping",
        "udp_filtering",
        "stack",
    ] {
        check_str(key);
    }
    let mut get_u32 = |key: &str| -> u32 {
        match obj.get(key) {
            None | Some(Value::Null) => 0,
            Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key} must be an unsigned integer"));
                    0
                }
            },
        }
    };
    tun.mtu = get_u32("mtu");
    tun.udp_nat_max = get_u32("udp_nat_max");
    let mut get_i64 = |key: &str| -> i64 {
        match obj.get(key) {
            None | Some(Value::Null) => 0,
            Some(v) => match v.as_i64() {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key} must be an integer"));
                    0
                }
            },
        }
    };
    tun.iproute2_table_index = get_i64("iproute2_table_index");
    tun.iproute2_rule_index = get_i64("iproute2_rule_index");
    tun.auto_redirect_iproute2_fallback_rule_index =
        get_i64("auto_redirect_iproute2_fallback_rule_index");
    tun.auto_redirect_nfqueue = match obj.get("auto_redirect_nfqueue") {
        None | Some(Value::Null) => 0,
        Some(v) => match v.as_u64().and_then(|n| u16::try_from(n).ok()) {
            Some(n) => n,
            None => {
                problems.push("tun inbound: auto_redirect_nfqueue must be 0-65535".into());
                0
            }
        },
    };
    // FwMark (option/tun.go): number, or string parsed base-0 ("0x...").
    let mut get_mark = |key: &str| -> u32 {
        match obj.get(key) {
            None => 0,
            Some(Value::Number(n)) => match n.as_u64().and_then(|n| u32::try_from(n).ok()) {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key}: invalid number or string mark"));
                    0
                }
            },
            Some(Value::String(s)) => match tun_uint(s) {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key}: invalid number or string mark"));
                    0
                }
            },
            Some(_) => {
                problems.push(format!("tun inbound: {key}: invalid number or string mark"));
                0
            }
        }
    };
    tun.auto_redirect_input_mark = get_mark("auto_redirect_input_mark");
    tun.auto_redirect_output_mark = get_mark("auto_redirect_output_mark");
    tun.auto_redirect_reset_mark = get_mark("auto_redirect_reset_mark");

    let mut get_u32_list = |key: &str| -> Vec<u32> {
        match obj.get(key) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Number(n)) => match n.as_u64().and_then(|n| u32::try_from(n).ok()) {
                Some(n) => vec![n],
                None => {
                    problems.push(format!("tun inbound: {key} must be unsigned integers"));
                    Vec::new()
                }
            },
            Some(Value::Array(a)) => {
                let mut out = Vec::new();
                for v in a {
                    match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                        Some(n) => out.push(n),
                        None => {
                            problems.push(format!("tun inbound: {key} must be unsigned integers"))
                        }
                    }
                }
                out
            }
            Some(_) => {
                problems.push(format!("tun inbound: {key} must be unsigned integers"));
                Vec::new()
            }
        }
    };
    tun.include_uid = get_u32_list("include_uid");
    tun.exclude_uid = get_u32_list("exclude_uid");
    if let Some(users) = obj.get("include_android_user").filter(|v| !v.is_null()) {
        let items = users
            .as_array()
            .map_or(std::slice::from_ref(users), Vec::as_slice);
        for item in items {
            if let Some(user) = item.as_i64() {
                tun.include_android_user.push(user);
            } else {
                problems.push("tun inbound: include_android_user must be integers".into());
            }
        }
    }

    // Prefix/address validation (netip.Prefix / netip.Addr upstream).
    for (key, list) in [
        ("address", &tun.address),
        ("route_address", &tun.route_address),
        ("route_exclude_address", &tun.route_exclude_address),
    ] {
        for prefix in list {
            if parse_cidr(prefix).is_none() {
                problems.push(format!("tun inbound: invalid {key} prefix: {prefix}"));
            }
        }
    }
    for (key, list) in [
        ("dns_address", &tun.dns_address),
        ("loopback_address", &tun.loopback_address),
    ] {
        for addr in list {
            if addr.parse::<std::net::IpAddr>().is_err() {
                problems.push(format!("tun inbound: invalid {key} address: {addr}"));
            }
        }
    }
    if !matches!(tun.dns_mode.as_str(), "" | "disabled" | "native" | "hijack") {
        problems.push(format!("tun inbound: unknown dns_mode: {}", tun.dns_mode));
    }
    for (key, value) in [
        ("udp_mapping", &tun.udp_mapping),
        ("udp_filtering", &tun.udp_filtering),
    ] {
        if !matches!(
            value.as_str(),
            "" | "endpoint_independent" | "address_dependent" | "address_and_port_dependent"
        ) {
            problems.push(format!(
                "tun inbound: {key}: unknown UDP NAT behavior: {value}"
            ));
        }
    }
    // sing-tun stack.go NewStack names; unknown stack is an error there.
    if !matches!(
        tun.stack.as_str(),
        "" | "go" | "system" | "gvisor" | "mixed"
    ) {
        problems.push(format!("unknown stack: {}", tun.stack));
    }
    // protocol/tun/inbound.go: multi_queue requires the
    // sing-tun own stack ("" / "go").
    if tun.multi_queue && !matches!(tun.stack.as_str(), "" | "go") {
        problems.push(
            "`multi_queue` requires sing-tun's own TCP/IP stack, remove `stack` to use it".into(),
        );
    }
    // protocol/tun/inbound.go: auto_redirect requires auto_route.
    if tun.auto_redirect && !tun.auto_route {
        problems.push("`auto_route` is required by `auto_redirect`".into());
    }
    // Canonicalize once: ip rules, nft and iptables all consume decimal UIDs.
    for (key, list) in [
        ("include_uid_range", &mut tun.include_uid_range),
        ("exclude_uid_range", &mut tun.exclude_uid_range),
    ] {
        for range in list {
            match range
                .split_once(':')
                .and_then(|(a, b)| Some((tun_uint(a)?, tun_uint(b)?)))
            {
                Some((first, last)) => *range = format!("{first}:{last}"),
                None => problems.push(format!("tun inbound: parse {key}: invalid range: {range}")),
            }
        }
    }
    for (key, list) in [
        ("include_mac_address", &mut tun.include_mac_address),
        ("exclude_mac_address", &mut tun.exclude_mac_address),
    ] {
        for mac in list {
            if let Some(canonical) = tun_mac(mac) {
                *mac = canonical;
            } else {
                problems.push(format!(
                    "tun inbound: parse {key}: invalid MAC address: {mac}"
                ));
            }
        }
    }
    // UDPTimeoutCompat: number = seconds, else Go duration string.
    tun.udp_timeout = match obj.get("udp_timeout") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(secs) if secs >= 0 => Some(format!("{secs}s")),
            Some(_) => None,
            _ => {
                problems.push("tun inbound: invalid udp_timeout".into());
                None
            }
        },
        Some(Value::String(s)) => {
            if s.starts_with('-') {
                None
            } else if parse_duration(s).is_some() {
                Some(s.clone())
            } else {
                problems.push(format!("tun inbound: invalid udp_timeout: {s}"));
                None
            }
        }
        Some(_) => {
            problems.push("tun inbound: invalid udp_timeout".into());
            None
        }
    };
    // platform.http_proxy (option/tun_platform.go).
    if let Some(platform) = obj.get("platform").filter(|v| !v.is_null()) {
        match platform.as_object() {
            None => problems.push("tun inbound: platform must be an object".into()),
            Some(platform) => {
                for key in platform.keys().filter(|k| k.as_str() != "http_proxy") {
                    problems.push(format!("tun inbound: platform: unknown field: {key}"));
                }
                if let Some(proxy) = platform.get("http_proxy").filter(|v| !v.is_null()) {
                    match proxy.as_object() {
                        None => problems
                            .push("tun inbound: platform.http_proxy must be an object".into()),
                        Some(proxy) => {
                            for key in proxy.keys() {
                                if !matches!(
                                    key.as_str(),
                                    "enabled"
                                        | "server"
                                        | "server_port"
                                        | "bypass_domain"
                                        | "match_domain"
                                ) {
                                    problems.push(format!(
                                        "tun inbound: platform.http_proxy: unknown field: {key}"
                                    ));
                                }
                            }
                            tun.platform = Some(TunPlatformOptions {
                                http_proxy: Some(TunHttpProxyOptions {
                                    enabled: get_bool(proxy, "enabled"),
                                    server: get_str(proxy, "server"),
                                    server_port: get_u16(proxy, "server_port"),
                                    bypass_domain: get_str_list(proxy, "bypass_domain"),
                                    match_domain: get_str_list(proxy, "match_domain"),
                                }),
                            });
                        }
                    }
                } else {
                    tun.platform = Some(TunPlatformOptions::default());
                }
            }
        }
    }

    if problems.is_empty() {
        Ok(tun)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

// option/tun.go FwMark and protocol/tun/inbound.go parseRange use
// strconv.ParseUint(base=0, bitSize=32), which accepts neither sign.
fn tun_uint(text: &str) -> Option<u32> {
    if text.contains(['+', '-']) {
        return None;
    }
    parse_fwmark(text)
}

// net.ParseMAC accepts 6, 8 or 20 bytes, with consistent separators.
// Only the six-byte form can be installed as a Linux Ethernet filter.
fn tun_mac(text: &str) -> Option<String> {
    let (sep, width) = if text.contains('.') {
        ('.', 4)
    } else if text.contains('-') {
        ('-', 2)
    } else {
        (':', 2)
    };
    if !text
        .split(sep)
        .all(|x| x.len() == width && x.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let hex = text.replace(sep, "").to_ascii_lowercase();
    if !matches!(hex.len(), 12 | 16 | 40) {
        return None;
    }
    Some(
        (0..hex.len())
            .step_by(2)
            .map(|i| &hex[i..i + 2])
            .collect::<Vec<_>>()
            .join(":"),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn tun_numbers_and_addresses_are_canonical_before_install() {
        let parsed=crate::parse(r#"{"inbounds":[{"type":"tun","include_uid_range":["010:0x10","1_000:0b10000000000"],"include_mac_address":"0200.0000.0001"}]}"#).unwrap();
        let crate::InboundKind::Tun(tun) = &parsed.inbounds[0].kind else {
            panic!("TUN required")
        };
        assert_eq!(tun.include_uid_range, ["8:16", "1000:1024"]);
        assert_eq!(tun.include_mac_address, ["02:00:00:00:00:01"]);
        for invalid in [
            r#"{"type":"tun","include_uid_range":"08:09"}"#,
            r#"{"type":"tun","auto_redirect_input_mark":"+1"}"#,
            r#"{"type":"tun","auto_redirect_output_mark":null}"#,
            r#"{"type":"tun","include_mac_address":"02:00-00:00:00:01"}"#,
            r#"{"type":"tun","platform":{"http_proxy":{"bad":true}}}"#,
        ] {
            assert!(crate::parse(&format!(r#"{{"inbounds":[{invalid}]}}"#)).is_err());
        }
    }
}

#[test]
fn batch115_tun_four_check_boundaries() {
    // reF1nd option/tun.go exposes this flag as a regular bool.
    for enabled in [false, true] {
        let parsed = crate::parse(&format!(
            r#"{{"inbounds":[{{"type":"tun","auto_redirect_disable_mark_mode":{enabled}}}]}}"#
        ))
        .unwrap();
        let crate::InboundKind::Tun(tun) = &parsed.inbounds[0].kind else {
            panic!("TUN required")
        };
        assert_eq!(tun.auto_redirect_disable_mark_mode, enabled);
    }
    // These two reF1nd check successes are intentionally rejected here:
    // the runtime must not silently pick a different stack or DNS mode.
    for (field, value) in [("dns_mode", "unknown"), ("stack", "invalid")] {
        let err = crate::parse(&format!(
            r#"{{"inbounds":[{{"type":"tun","{field}":"{value}"}}]}}"#
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains(field) && err.contains(value), "{err}");
    }
}
