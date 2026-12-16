use crate::*;
use serde_json::{Map, Value};

#[derive(Debug, Clone)]
pub struct Inbound {
    pub tag: String,
    pub kind: InboundKind,
}

#[derive(Debug, Clone)]
pub enum InboundKind {
    Mixed {
        listen: String,
        listen_port: u16,
        users: Vec<User>,
        /// ListenOptions.udp_timeout (option/inbound.go
        /// UDPTimeoutCompat: bare number = seconds); None = 5m
        /// default (constant/timeout.go UDPTimeout).
        udp_timeout: Option<String>,
    },
    Tun(Box<TunOptions>),
}

/// `option/tun.go` TunInboundOptions (all fields; SBR branch adds
/// `auto_redirect_disable_mark_mode`). Platform side-effect fields
/// (auto_route/strict_route/include_*/...) are modeled and validated
/// here; the runtime errors explicitly when they are set without a
/// platform implementation (see singbox-core `tun.rs`).
#[derive(Debug, Clone, Default)]
pub struct TunOptions {
    pub interface_name: Option<String>,
    pub netns: Option<String>,
    /// 0 = official default (protocol/tun/inbound.go: Android 9000,
    /// NetworkExtension 4064, otherwise 65535; host may override).
    pub mtu: u32,
    pub address: Vec<String>,
    /// "", "disabled", "native" or "hijack" (sing-tun tun.go).
    pub dns_mode: String,
    pub dns_address: Vec<String>,
    pub auto_route: bool,
    pub iproute2_table_index: i64,
    pub iproute2_rule_index: i64,
    pub auto_redirect: bool,
    /// SBR/reF1nd extension (not in official sing-box).
    pub auto_redirect_disable_mark_mode: bool,
    pub auto_redirect_input_mark: u32,
    pub auto_redirect_output_mark: u32,
    pub auto_redirect_reset_mark: u32,
    pub auto_redirect_nfqueue: u16,
    pub auto_redirect_iproute2_fallback_rule_index: i64,
    pub exclude_mptcp: bool,
    pub loopback_address: Vec<String>,
    pub strict_route: bool,
    pub route_address: Vec<String>,
    pub route_address_set: Vec<String>,
    pub route_exclude_address: Vec<String>,
    pub route_exclude_address_set: Vec<String>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_uid: Vec<u32>,
    pub include_uid_range: Vec<String>,
    pub exclude_uid: Vec<u32>,
    pub exclude_uid_range: Vec<String>,
    pub include_android_user: Vec<i64>,
    pub include_package: Vec<String>,
    pub exclude_package: Vec<String>,
    pub include_mac_address: Vec<String>,
    pub exclude_mac_address: Vec<String>,
    /// Normalized Go duration string; a bare number means seconds
    /// (`UDPTimeoutCompat`, option/inbound.go). None = 5m default
    /// (constant/timeout.go UDPTimeout).
    pub udp_timeout: Option<String>,
    /// "", "endpoint_independent", "address_dependent" or
    /// "address_and_port_dependent" (`UDPNATBehavior`).
    pub udp_mapping: String,
    pub udp_filtering: String,
    pub udp_nat_max: u32,
    pub multi_queue: bool,
    pub platform: Option<TunPlatformOptions>,
    /// Deprecated upstream but still parsed: "", "go", "system",
    /// "gvisor" or "mixed" (sing-tun stack.go NewStack).
    pub stack: String,
}

/// `option/tun_platform.go` TunPlatformOptions.
#[derive(Debug, Clone, Default)]
pub struct TunPlatformOptions {
    pub http_proxy: Option<TunHttpProxyOptions>,
}

#[derive(Debug, Clone, Default)]
pub struct TunHttpProxyOptions {
    pub enabled: bool,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub bypass_domain: Vec<String>,
    pub match_domain: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub username: String,
    #[serde(default)]
    pub password: String,
}

pub(crate) fn parse_inbound(v: &Value, index: usize) -> Result<Inbound, ConfigError> {
    let obj = obj_of(v, "inbound")?;
    let ty = get_str(obj, "type").ok_or_else(|| invalid("inbound missing type"))?;
    let tag = tag_of(obj, index);
    match ty.as_str() {
        "mixed" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "users",
                    "set_system_proxy",
                    "udp_timeout",
                ],
                "mixed inbound",
            )?;
            if get_bool(obj, "set_system_proxy") {
                return Err(invalid("mixed inbound: set_system_proxy is unimplemented"));
            }
            let users: Vec<User> = match obj.get("users") {
                Some(u) => serde_json::from_value(u.clone())
                    .map_err(|e| invalid(format!("mixed inbound users: {e}")))?,
                None => Vec::new(),
            };
            // ListenOptions.udp_timeout (UDPTimeoutCompat).
            let udp_timeout = match obj.get("udp_timeout") {
                None => None,
                Some(Value::Number(n)) => match n.as_i64() {
                    Some(secs) if secs >= 0 => Some(format!("{secs}s")),
                    _ => return Err(invalid("mixed inbound: invalid udp_timeout")),
                },
                Some(Value::String(v)) if parse_duration(v).is_some() => Some(v.clone()),
                Some(_) => return Err(invalid("mixed inbound: invalid udp_timeout")),
            };
            Ok(Inbound {
                tag,
                kind: InboundKind::Mixed {
                    listen: get_str(obj, "listen").unwrap_or_else(|| "127.0.0.1".into()),
                    listen_port: get_u16(obj, "listen_port").unwrap_or(0),
                    users,
                    udp_timeout,
                },
            })
        }
        "tun" => Ok(Inbound {
            tag,
            kind: InboundKind::Tun(Box::new(parse_tun(obj)?)),
        }),
        other => Err(invalid(format!("unimplemented inbound type: {other}"))),
    }
}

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
        || obj.get("sniff_timeout").is_some_and(|v| !v.is_null())
        || get_str(obj, "domain_strategy").is_some_and(|s| !s.is_empty())
        || get_bool(obj, "udp_disable_domain_unmapping")
    {
        problems.push(
            "legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, checkout migration: https://sing-box.sagernet.org/en/docs/migration/#migrate-legacy-inbound-fields-to-rule-actions"
                .into(),
        );
    }
    if get_bool(obj, "endpoint_independent_nat") {
        // Removed upstream (merged into udp_mapping/udp_filtering);
        // official silently ignores it, we error explicitly per policy.
        problems.push(
            "tun inbound: endpoint_independent_nat is removed upstream, use udp_mapping/udp_filtering"
                .into(),
        );
    }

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
            if !v.is_string() {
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
            None => 0,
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
            None => 0,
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
        None => 0,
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
            Some(Value::String(s)) => {
                let parsed = s
                    .strip_prefix("0x")
                    .or_else(|| s.strip_prefix("0X"))
                    .map(|h| u32::from_str_radix(h, 16))
                    .unwrap_or_else(|| s.parse::<u32>());
                match parsed {
                    Ok(n) => n,
                    Err(_) => {
                        problems.push(format!("tun inbound: {key}: invalid number or string mark"));
                        0
                    }
                }
            }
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
            None => Vec::new(),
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
    tun.include_android_user = match obj.get("include_android_user") {
        None => Vec::new(),
        Some(Value::Number(n)) => n.as_i64().into_iter().collect(),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_i64).collect(),
        Some(_) => {
            problems.push("tun inbound: include_android_user must be integers".into());
            Vec::new()
        }
    };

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
    // protocol/tun/inbound.go: auto_redirect requires auto_route.
    if tun.auto_redirect && !tun.auto_route {
        problems.push("`auto_route` is required by `auto_redirect`".into());
    }
    // uid ranges "start:end" (protocol/tun/inbound.go parseRange).
    for (key, list) in [
        ("include_uid_range", &tun.include_uid_range),
        ("exclude_uid_range", &tun.exclude_uid_range),
    ] {
        for range in list {
            let valid = range
                .split_once(':')
                .is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok());
            if !valid {
                problems.push(format!("tun inbound: parse {key}: invalid range: {range}"));
            }
        }
    }
    // MAC addresses (net.ParseMAC upstream).
    for (key, list) in [
        ("include_mac_address", &tun.include_mac_address),
        ("exclude_mac_address", &tun.exclude_mac_address),
    ] {
        for mac in list {
            let parts: Vec<&str> = mac.split([':', '-']).collect();
            let valid = parts.len() == 6
                && parts
                    .iter()
                    .all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok());
            if !valid {
                problems.push(format!(
                    "tun inbound: parse {key}: invalid MAC address: {mac}"
                ));
            }
        }
    }
    // UDPTimeoutCompat: number = seconds, else Go duration string.
    tun.udp_timeout = match obj.get("udp_timeout") {
        None => None,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(secs) if secs >= 0 => Some(format!("{secs}s")),
            _ => {
                problems.push("tun inbound: invalid udp_timeout".into());
                None
            }
        },
        Some(Value::String(s)) => {
            if parse_duration(s).is_some() {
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
    if let Some(platform) = obj.get("platform") {
        match platform.as_object() {
            None => problems.push("tun inbound: platform must be an object".into()),
            Some(platform) => {
                for key in platform.keys() {
                    if key != "http_proxy" {
                        problems.push(format!(
                            "tun inbound: platform: unknown/unimplemented field: {key}"
                        ));
                    }
                }
                if let Some(proxy) = platform.get("http_proxy") {
                    match proxy.as_object() {
                        None => problems
                            .push("tun inbound: platform.http_proxy must be an object".into()),
                        Some(proxy) => {
                            for key in proxy.keys() {
                                if ![
                                    "enabled",
                                    "server",
                                    "server_port",
                                    "bypass_domain",
                                    "match_domain",
                                ]
                                .contains(&key.as_str())
                                {
                                    problems.push(format!(
                                        "tun inbound: platform.http_proxy: unknown/unimplemented field: {key}"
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
