use super::*;

// ---- VPN endpoints (masque/openvpn/openconnect/ikev2/tailscale) ----
//
// Reference (official sing-box): `option/masque.go`,
// `option/openvpn.go`, `option/openconnect.go`, `option/ikev2.go`,
// `option/tailscale.go`, `option/endpoint.go`; registration in
// `include/registry.go` EndpointRegistry. Runtime subsets and
// deviations are documented in the `endpoint` crate modules;
// fields outside the implemented subset error at parse time,
// listed all at once (never silently accepted).

/// Validate one server's users against its address pools,
/// recording the BuildVPNAddressPools error as a problem.
pub(super) fn vpn_user_pools(
    problems: &mut Vec<String>,
    what: &str,
    users: &[VpnUser],
    server_addresses: &[String],
) {
    if let Err(error) = build_vpn_address_pools(users, server_addresses) {
        problems.push(format!("{what} endpoint: {error}"));
    }
}

pub(super) fn vpn_problems(
    obj: &Map<String, Value>,
    what: &str,
    allowed: &[&str],
    unimpl: &[&str],
) -> Vec<String> {
    crate::wire::check_scalars(obj, what);
    let mut problems = Vec::new();
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            problems.push(format!("{what} endpoint: unknown field: {key}"));
        }
    }
    for key in unimpl.iter().chain(DIALER_UNIMPL.iter()) {
        // Only the zero value of the declared type is inert. For
        // example, an empty string is not a disabled boolean.
        if let Some(value) = obj.get(*key).filter(|v| !v.is_null()) {
            let valid = match *key {
                "http_keepalive_disabled"
                | "xml_post_disabled"
                | "pfs"
                | "allow_insecure_crypto"
                | "mss_fix_disabled"
                | "redirect_gateway"
                | "redirect_private"
                | "block_ipv6"
                | "duplicate_cn"
                | "ping_restart_disabled" => value.is_boolean(),
                "remote_port" => value.as_u64().is_some_and(|n| u16::try_from(n).is_ok()),
                "queue_length"
                | "mss_fix"
                | "fragment"
                | "replay_window"
                | "explicit_exit_notify" => {
                    value.as_u64().is_some_and(|n| u32::try_from(n).is_ok())
                }
                "route_metric" | "max_clients" => value.as_i64().is_some(),
                "pull_filters" => value.is_array(),
                "route_gateway" | "peer_address_ipv6" => value
                    .as_str()
                    .is_some_and(|v| v.parse::<std::net::IpAddr>().is_ok()),
                _ => true,
            };
            if !valid {
                problems.push(format!("{what} endpoint: invalid {key}"));
                continue;
            }
        }
        if obj.get(*key).is_some_and(|v| {
            !v.is_null()
                && v != &Value::Bool(false)
                && v != &Value::String(String::new())
                && v != &Value::Array(Vec::new())
                && v != &Value::Object(Map::new())
                && v.as_u64() != Some(0)
        }) {
            problems.push(format!("{what} endpoint: unimplemented field: {key}"));
        }
    }
    problems
}

pub(super) fn vpn_enum(
    problems: &mut Vec<String>,
    what: &str,
    key: &str,
    value: &str,
    allowed: &[&str],
) {
    if !allowed.contains(&value) {
        problems.push(format!("{what} endpoint: {key}: unknown value: {value}"));
    }
}

pub(super) fn vpn_prefixes(problems: &mut Vec<String>, what: &str, key: &str, values: &[String]) {
    for value in values {
        if parse_cidr(value).is_none() {
            problems.push(format!("{what} endpoint: invalid {key} prefix: {value}"));
        }
    }
}

pub(super) fn vpn_duration(
    obj: &Map<String, Value>,
    problems: &mut Vec<String>,
    what: &str,
    key: &str,
) -> Option<String> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if parse_duration(s).is_some() => Some(s.clone()),
        Some(Value::Number(n)) if n.as_i64().is_some_and(|s| s >= 0) => {
            Some(format!("{}s", n.as_i64().unwrap()))
        }
        Some(_) => {
            problems.push(format!("{what} endpoint: invalid {key}"));
            None
        }
    }
}

/// Device fields shared by client and server endpoints
/// (MASQUE/OpenVPN/IKEv2EndpointOptions in option/*.go).
pub(super) const VPN_DEVICE_KEYS: &[&str] = &[
    "tcp_congestion_control",
    "gso",
    "inner_domain_resolver",
    "system",
    "name",
    "mtu",
    "udp_mapping",
    "udp_filtering",
    "udp_nat_max",
];

/// Client-only common fields: DialerOptions detour/
/// domain_resolver plus udp_timeout/on_demand. Server endpoints
/// embed ListenOptions instead (its udp_timeout/detour are
/// listen fields) and must not accept these (EP3).
pub(super) const VPN_CLIENT_KEYS: &[&str] =
    &["udp_timeout", "on_demand", "detour", "domain_resolver"];

/// option/tcp_congestion.go + device gso/inner_domain_resolver
/// parsing shared by wireguard and the VPN endpoints. Explicit
/// empty tcp_congestion_control is an error upstream
/// (UnmarshalJSON), as is a non-bool gso.
#[allow(clippy::too_many_arguments)]
pub(super) fn parse_device_common(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
    tcp_congestion_control: &mut String,
    gso: &mut Option<bool>,
    inner_domain_resolver: &mut Option<DomainResolver>,
) {
    if let Some(value) = obj.get("tcp_congestion_control").filter(|v| !v.is_null()) {
        match value.as_str() {
            Some("") => {
                problems.push("tcp_congestion_control must be a nonempty algorithm name".into())
            }
            Some(v @ ("reno" | "cubic" | "bbr")) => {
                *tcp_congestion_control = v.to_string();
            }
            Some(other) => problems.push(format!("unknown tcp_congestion_control: \"{other}\"")),
            None => problems.push(format!(
                "{what} endpoint: tcp_congestion_control must be a string"
            )),
        }
    }
    if let Some(value) = obj.get("gso").filter(|v| !v.is_null()) {
        match value.as_bool() {
            Some(v) => *gso = Some(v),
            None => problems.push(format!("{what} endpoint: gso must be a bool")),
        }
    }
    if let Some(value) = obj.get("inner_domain_resolver") {
        if !value.is_null() {
            let wrapper: Map<String, Value> = [("domain_resolver".to_string(), value.clone())]
                .into_iter()
                .collect();
            match opt_resolver(&wrapper) {
                Ok(resolver) => *inner_domain_resolver = resolver,
                Err(e) => problems.push(format!("inner domain resolver: {e}")),
            }
        }
    }
}

/// option/h3_congestion.go validation: explicit values must be
/// nonempty, known, and require HTTP/3 among `versions`.
pub(super) fn validate_h3_congestion(
    obj: &Map<String, Value>,
    what: &str,
    versions: &[i64],
    problems: &mut Vec<String>,
) -> String {
    let Some(value) = obj.get("h3_congestion_control").filter(|v| !v.is_null()) else {
        return String::new();
    };
    match value.as_str() {
        Some("") => {
            problems.push("h3_congestion_control must be a nonempty algorithm name".into());
            String::new()
        }
        Some(v @ ("new_reno" | "cubic" | "bbr" | "none")) => {
            if !versions.contains(&3) {
                problems.push("h3_congestion_control requires HTTP version 3".into());
            }
            v.to_string()
        }
        Some(other) => {
            problems.push(format!("unknown h3_congestion_control: \"{other}\""));
            String::new()
        }
        None => {
            problems.push(format!(
                "{what} endpoint: h3_congestion_control must be a string"
            ));
            String::new()
        }
    }
}

pub(super) fn parse_vpn_common(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
    server: bool,
) -> VpnCommon {
    let mut common = VpnCommon {
        system: get_bool(obj, "system"),
        name: get_str(obj, "name").unwrap_or_default(),
        udp_mapping: get_str(obj, "udp_mapping").unwrap_or_default(),
        udp_filtering: get_str(obj, "udp_filtering").unwrap_or_default(),
        // Server endpoints have no on_demand/detour/
        // domain_resolver of their own (ListenOptions detour is
        // parsed separately); those keys are unknown fields
        // there and rejected by the allowed-key check.
        on_demand: !server && get_bool(obj, "on_demand"),
        detour: if server {
            None
        } else {
            get_ref(obj, "detour").filter(|d| !d.is_empty())
        },
        ..Default::default()
    };
    parse_device_common(
        obj,
        what,
        problems,
        &mut common.tcp_congestion_control,
        &mut common.gso,
        &mut common.inner_domain_resolver,
    );
    common.mtu = match obj.get("mtu") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| {
                problems.push(format!("{what} endpoint: mtu must be an unsigned integer"));
                0
            }),
    };
    common.udp_nat_max = match obj.get("udp_nat_max") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| {
                problems.push(format!(
                    "{what} endpoint: udp_nat_max must be an unsigned integer"
                ));
                0
            }),
    };
    for (key, value) in [
        ("udp_mapping", &common.udp_mapping),
        ("udp_filtering", &common.udp_filtering),
    ] {
        vpn_enum(
            problems,
            what,
            key,
            value,
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        );
    }
    // udp_timeout: client field, or ListenOptions field on
    // servers (same JSON key, same NAT semantics).
    common.udp_timeout = vpn_duration(obj, problems, what, "udp_timeout");
    if !server {
        common.domain_resolver = match opt_resolver(obj) {
            Ok(r) => r,
            Err(e) => {
                problems.push(e.to_string());
                None
            }
        };
    }
    common
}

/// `allow_allowed_routes`: only masque-server users carry
/// allowed_routes (option/masque.go MASQUEServerUser); the
/// shared VPNServerUser of the other servers rejects it as
/// an unknown field.
pub(super) fn parse_vpn_users(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
    allow_allowed_routes: bool,
) -> Vec<VpnUser> {
    let mut users = Vec::new();
    if let Some(values) = obj.get("users").filter(|v| !v.is_null()) {
        match values.as_array() {
            None => problems.push(format!("{what} endpoint: users must be an array")),
            Some(values) => {
                for (i, value) in values.iter().enumerate() {
                    match value.as_object() {
                        None => {
                            problems.push(format!("{what} endpoint: users[{i}] must be an object"))
                        }
                        Some(user) => {
                            for key in user.keys() {
                                if !matches!(key.as_str(), "username" | "password" | "address")
                                    && !(allow_allowed_routes && key == "allowed_routes")
                                {
                                    problems.push(format!(
                                        "{what} endpoint: users[{i}]: unknown field: {key}"
                                    ));
                                }
                            }
                            // option/vpn.go VPNServerUser.address:
                            // Listable[netip.Prefix]. A bare IP is
                            // also accepted as a host prefix (the
                            // pre-beta.4 masque/sstp extension
                            // form); stored normalized "ip/bits",
                            // unmasked prefixes kept as written so
                            // BuildVPNAddressPools reports them.
                            let mut address = Vec::new();
                            for value in get_str_list(user, "address") {
                                match value.split_once('/') {
                                    Some((addr, bits)) => {
                                        let parsed = if common::valid_prefix_bits(bits) {
                                            addr.parse::<std::net::IpAddr>()
                                                .ok()
                                                .zip(bits.parse::<u8>().ok())
                                        } else {
                                            None
                                        };
                                        match parsed {
                                            Some((ip, bits))
                                                if bits
                                                    <= if ip.is_ipv4() { 32 } else { 128 } =>
                                            {
                                                address.push(format!("{ip}/{bits}"))
                                            }
                                            _ => problems.push(format!(
                                                "{what} endpoint: users[{i}]: invalid address prefix: {value}"
                                            )),
                                        }
                                    }
                                    None => match value.parse::<std::net::IpAddr>() {
                                        Ok(ip) => address.push(format!(
                                            "{ip}/{}",
                                            if ip.is_ipv4() { 32 } else { 128 }
                                        )),
                                        Err(_) => problems.push(format!(
                                            "{what} endpoint: users[{i}]: invalid address: {value}"
                                        )),
                                    },
                                }
                            }
                            // option/masque.go MASQUEServerUser
                            // .allowed_routes: Listable[netip.Prefix]
                            // (a bare IP is not a prefix upstream);
                            // stored normalized "ip/bits", unmasked
                            // prefixes kept so buildAllowedRoutes
                            // reports them.
                            let mut allowed_routes = Vec::new();
                            if allow_allowed_routes {
                                for value in get_str_list(user, "allowed_routes") {
                                    let parsed = value.split_once('/').and_then(|(addr, bits)| {
                                        if !common::valid_prefix_bits(bits) {
                                            return None;
                                        }
                                        addr.parse::<std::net::IpAddr>()
                                            .ok()
                                            .zip(bits.parse::<u8>().ok())
                                    });
                                    match parsed {
                                        Some((ip, bits))
                                            if bits
                                                <= if ip.is_ipv4() { 32 } else { 128 } =>
                                        {
                                            allowed_routes.push(format!("{ip}/{bits}"))
                                        }
                                        _ => problems.push(format!(
                                            "{what} endpoint: users[{i}]: invalid allowed_routes prefix: {value}"
                                        )),
                                    }
                                }
                            }
                            users.push(VpnUser {
                                username: get_str(user, "username").unwrap_or_default(),
                                password: get_str(user, "password").unwrap_or_default(),
                                address,
                                allowed_routes,
                            });
                        }
                    }
                }
            }
        }
    }
    users
}

/// 128: nested endpoint objects/arrays of the wrong JSON type
/// are decode errors, never silently skipped. JSON null is
/// the unset pointer/slice value (126).
pub(super) fn nested_obj<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<&'a Map<String, Value>> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => Some(map),
        Some(_) => {
            problems.push(format!("{what} endpoint: {key} must be an object"));
            None
        }
    }
}

pub(super) fn nested_arr<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<&'a Vec<Value>> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => Some(items),
        Some(_) => {
            problems.push(format!("{what} endpoint: {key} must be an array"));
            None
        }
    }
}

pub(super) fn strict_u64(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
    problems: &mut Vec<String>,
) -> u64 {
    match get_u64_opt(obj, key, what) {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            problems.push(e.to_string());
            0
        }
    }
}

pub(super) fn strict_u32(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
    problems: &mut Vec<String>,
) -> u32 {
    match get_u32_opt(obj, key, what) {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            problems.push(e.to_string());
            0
        }
    }
}

pub(super) fn finish<T>(problems: Vec<String>, value: T) -> Result<T, ConfigError> {
    if problems.is_empty() {
        Ok(value)
    } else {
        Err(invalid(problems.join("; ")))
    }
}
