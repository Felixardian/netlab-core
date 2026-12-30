//! Route options (official: `option/route.go` RouteOptions,
//! `option/rule.go` Rule/DefaultRule/LogicalRule,
//! `option/rule_action.go`).
//!
//! Field coverage (option/route.go RouteOptions, all fields):
//! rules/rule_set/final/find_process/auto_detect_interface/
//! default_interface/default_mark/default_domain_resolver/
//! default_http_client/find_neighbor/dhcp_lease_files are
//! implemented (egress control in common::platform, neighbor
//! lookup in engine). Route actions route/route-options/bypass/
//! reject/hijack-dns/sniff/sniff-override-destination/resolve are
//! all parsed (option/rule_action.go); the RawRouteOptions fields
//! network_strategy/fallback_delay/udp_*/tls_fragment/
//! tls_record_fragment are carried to the dialer/UDP/TLS layers.
//! tls_spoof (raw-packet ClientHello injection,
//! common/tlsspoof) is carried to the TLS/dial layers and
//! injected on Linux/Android (transport tls_spoof.rs);
//! other platforms error explicitly at dial time.
//! Deviations (explicit errors): platform-gated
//! fields on unsupported platforms (route/network.go
//! NewNetworkManager checks). find_process: process/package/user
//! conditions are filled by the host find_connection_owner
//! callback only when a process condition (or find_process)
//! requires it (route/router.go findProcessLevel).

use crate::*;
pub use common::{
    parse_port_range, Conditions, DnsAction, DnsActionOptions, DnsOptions, DnsResponseMatch,
    DnsRule, DnsServer, DnsServerKind, GeoDbOptions, HeadlessRule, HostsPredefined, RemoteDns,
    Route, Rule, RuleAction, RuleSet, RuleSetKind, DNS_CONDITION_KEYS, HEADLESS_CONDITION_KEYS,
    ROUTE_CONDITION_KEYS, UNMATCHABLE_KEYS,
};
pub use common::{RejectMethod, RouteOptionsFields};
use serde_json::Value;

pub(crate) fn parse_route(v: &Value, problems: &mut Vec<String>) -> Route {
    // Preserve valid siblings for cross-reference checks, even if another
    // item fails. The enclosing parse rejects any accumulated problems.
    let mut route = parse_route_fields(v).unwrap_or_else(|error| {
        problems.push(error.to_string());
        Route::default()
    });
    route.rules = parse_items(
        v.get("rules"),
        "route.rules",
        problems,
        |item, path, errors| parse_rule(item, false, None, path, errors),
    );
    route.rule_sets = parse_items(
        v.get("rule_set"),
        "route.rule_set",
        problems,
        |item, _, _| parse_rule_set(item),
    );
    route
}

fn parse_items<T>(
    value: Option<&Value>,
    name: &str,
    problems: &mut Vec<String>,
    parse: impl Fn(&Value, &str, &mut Vec<String>) -> Result<T, ConfigError>,
) -> Vec<T> {
    let Some(value) = value else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for (index, item) in as_array(value, name, problems).into_iter().enumerate() {
        let path = format!("{name}[{index}]");
        let (parsed, errors) = with_type_error_scope(|| parse(item, &path, problems));
        match merge_type_errors(parsed, errors) {
            Ok(item) => result.push(item),
            Err(error) => problems.push(format!("{path}: {error}")),
        }
    }
    result
}

fn parse_route_fields(v: &Value) -> Result<Route, ConfigError> {
    let obj = obj_of(v, "route")?;
    check_keys(
        obj,
        &[
            "geoip",
            "geosite",
            "rules",
            "rule_set",
            "final",
            "find_process",
            "find_neighbor",
            "dhcp_lease_files",
            "auto_detect_interface",
            "override_android_vpn",
            "default_interface",
            "default_mark",
            "default_domain_resolver",
            "default_network_strategy",
            "default_network_type",
            "default_fallback_network_type",
            "default_fallback_delay",
            "default_http_client",
            "default_domain_match_strategy",
        ],
        "route",
    )?;
    let unimplemented: Vec<String> = Vec::new();
    let parse_geo = |key: &str| -> Result<Option<GeoDbOptions>, ConfigError> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => {
                let geo = obj_of(v, key)?;
                check_keys(geo, &["path", "download_url", "download_detour"], key)?;
                Ok(Some(GeoDbOptions {
                    path: get_str(geo, "path").filter(|v| !v.is_empty()),
                    download_url: get_str(geo, "download_url").filter(|v| !v.is_empty()),
                    download_detour: get_ref(geo, "download_detour").filter(|v| !v.is_empty()),
                }))
            }
        }
    };
    let geoip = parse_geo("geoip")?;
    let geosite = parse_geo("geosite")?;
    // Network strategy/type selection (constant/network.go):
    // "default" strategy with no type restriction is the no-op
    // default; anything else needs interface-type inventory.
    let default_network_strategy = get_str(obj, "default_network_strategy");
    if let Some(strategy) = &default_network_strategy {
        if !matches!(strategy.as_str(), "default" | "fallback" | "hybrid") {
            return Err(invalid(format!("unknown network strategy: {strategy}")));
        }
    }
    let default_network_type = get_str_list(obj, "default_network_type");
    let default_fallback_network_type = get_str_list(obj, "default_fallback_network_type");
    for value in default_network_type
        .iter()
        .chain(default_fallback_network_type.iter())
    {
        if !["wifi", "cellular", "ethernet", "other"].contains(&value.as_str()) {
            return Err(invalid(format!("unknown interface type: {value}")));
        }
    }
    let default_fallback_delay =
        match get_str(obj, "default_fallback_delay").filter(|v| !v.is_empty()) {
            Some(delay) => Some(parse_duration(&delay).ok_or_else(|| {
                invalid(format!("route: invalid default_fallback_delay: {delay}"))
            })?),
            None => None,
        };
    match get_str(obj, "default_domain_match_strategy").as_deref() {
        None | Some("" | "as_is" | "prefer_fqdn" | "prefer_sniffhost") => {}
        // route/router.go Initialize.
        Some("fqdn_only" | "sniffhost_only") => {
            return Err(invalid(
                "default_domain_match_strategy cannot be fqdn_only or sniffhost_only",
            ));
        }
        Some(other) => {
            return Err(invalid(format!("unknown domain match strategy: {other}")));
        }
    }
    // route/network.go NewNetworkManager platform gates and
    // default_network_strategy conflicts. Go C.IsLinux covers
    // Android; C.IsDarwin covers macOS/iOS.
    let is_linux = cfg!(any(target_os = "linux", target_os = "android"));
    let is_darwin = cfg!(any(target_os = "macos", target_os = "ios"));
    let is_windows = cfg!(target_os = "windows");
    if get_bool(obj, "auto_detect_interface") && !(is_linux || is_darwin || is_windows) {
        return Err(invalid(
            "`auto_detect_interface` is only supported on Linux, Windows and macOS",
        ));
    }
    if get_bool(obj, "override_android_vpn") && !cfg!(target_os = "android") {
        return Err(invalid(
            "`override_android_vpn` is only supported on Android",
        ));
    }
    if get_str(obj, "default_interface").is_some_and(|v| !v.is_empty())
        && !(is_linux || is_darwin || is_windows)
    {
        return Err(invalid(
            "`default_interface` is only supported on Linux, Windows and macOS",
        ));
    }
    // option/tun.go FwMark: number or base-0 string ("0x...").
    let default_mark = match obj.get("default_mark") {
        None => 0,
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| invalid("route: invalid default_mark"))?,
        Some(Value::String(text)) => crate::parse_fwmark(text)
            .ok_or_else(|| invalid(format!("route: invalid default_mark: {text}")))?,
        Some(_) => return Err(invalid("route: invalid default_mark")),
    };
    if default_mark != 0 && !is_linux {
        return Err(invalid("`default_mark` is only supported on linux"));
    }
    if default_network_strategy.is_some() {
        if get_str(obj, "default_interface").is_some_and(|v| !v.is_empty()) {
            return Err(invalid(
                "`default_network_strategy` is conflict with `default_interface`",
            ));
        }
        if !get_bool(obj, "auto_detect_interface") {
            return Err(invalid(
                "`auto_detect_interface` is required by `default_network_strategy`",
            ));
        }
    }
    if !unimplemented.is_empty() {
        return Err(invalid(format!(
            "route: unimplemented fields: {}",
            unimplemented.join(", ")
        )));
    }
    Ok(Route {
        final_outbound: get_ref(obj, "final").filter(|v| !v.is_empty()),
        find_process: get_bool(obj, "find_process"),
        auto_detect_interface: get_bool(obj, "auto_detect_interface"),
        default_interface: get_str(obj, "default_interface").filter(|s| !s.is_empty()),
        default_mark,
        default_http_client: get_str(obj, "default_http_client").filter(|s| !s.is_empty()),
        find_neighbor: get_bool(obj, "find_neighbor"),
        dhcp_lease_files: get_str_list(obj, "dhcp_lease_files"),
        default_network_strategy,
        default_network_type,
        default_fallback_network_type,
        default_fallback_delay,
        default_domain_match_strategy: get_str(obj, "default_domain_match_strategy")
            .filter(|v| !v.is_empty() && v != "as_is"),
        geoip,
        geosite,
        override_android_vpn: get_bool(obj, "override_android_vpn"),
        default_domain_resolver: match obj.get("default_domain_resolver") {
            Some(v) if !v.is_null() => Some(parse_domain_resolver(v)?),
            _ => None,
        },
        ..Default::default()
    })
}

pub(crate) const ROUTE_ACTION_KEYS: &[&str] = &[
    "action",
    "outbound",
    "override_address",
    "override_port",
    "network_strategy",
    "fallback_delay",
    "udp_disable_domain_unmapping",
    "udp_connect",
    "udp_timeout",
    "tls_fragment",
    "tls_fragment_fallback_delay",
    "tls_spoof",
    "tls_spoof_method",
    "tls_record_fragment",
    "method",
    "no_drop",
    "sniffer",
    "timeout",
    "server",
    "strategy",
    "disable_cache",
    "disable_optimistic_cache",
    "rewrite_ttl",
    "client_subnet",
    "route_only",
];

fn parse_action(obj: &serde_json::Map<String, Value>) -> Result<RuleAction, ConfigError> {
    let action_name = get_str(obj, "action").filter(|s| !s.is_empty());
    // option/rule_action.go decodes only the fields of the chosen
    // variant. Reject mismatches even for false/zero field values.
    let action = action_name.as_deref().unwrap_or("route");
    for &key in ROUTE_ACTION_KEYS {
        if key == "action" || !obj.contains_key(key) {
            continue;
        }
        let allowed = match key {
            "outbound" => matches!(action, "route" | "bypass"),
            "method" | "no_drop" => action == "reject",
            "sniffer" => action == "sniff",
            "timeout" => matches!(action, "sniff" | "resolve"),
            "server"
            | "strategy"
            | "disable_cache"
            | "disable_optimistic_cache"
            | "rewrite_ttl"
            | "client_subnet"
            | "route_only" => action == "resolve",
            _ => matches!(action, "route" | "route-options" | "bypass"),
        };
        if !allowed {
            return Err(invalid(format!(
                "route rule action {action}: unknown field {key}"
            )));
        }
    }
    // RawRouteOptionsActionOptions (option/rule_action.go):
    // parsed for route/route-options/bypass, tls_spoof
    // included (injected by transport tls_spoof.rs).
    let parse_fields =
        |obj: &serde_json::Map<String, Value>| -> Result<RouteOptionsFields, ConfigError> {
            let duration = |key: &str| -> Result<Option<std::time::Duration>, ConfigError> {
                match obj.get(key) {
                    None => Ok(None),
                    Some(Value::Null) if key == "fallback_delay" => Ok(None),
                    Some(Value::String(text)) => parse_duration(text).map(Some).ok_or_else(|| {
                        invalid(format!("route rule action: invalid {key}: {text}"))
                    }),
                    // Only FallbackDelayCompat accepts legacy numeric
                    // nanoseconds (option/rule_action.go).
                    Some(Value::Number(number)) if key == "fallback_delay" => {
                        let nanos = number.as_u64().ok_or_else(|| {
                            invalid(format!("route rule action: invalid {key}: {number}"))
                        })?;
                        if nanos > i64::MAX as u64 {
                            return Err(invalid(format!("{key} overflow")));
                        }
                        Ok(Some(std::time::Duration::from_nanos(nanos)))
                    }
                    Some(_) => Err(invalid(format!("route rule action: invalid {key}"))),
                }
            };
            let network_strategy = get_str(obj, "network_strategy");
            if let Some(strategy) = &network_strategy {
                if !matches!(strategy.as_str(), "default" | "fallback" | "hybrid") {
                    return Err(invalid(format!("unknown network strategy: {strategy}")));
                }
            }
            let tls_spoof = get_str(obj, "tls_spoof").filter(|v| !v.is_empty());
            let tls_spoof_method = get_str(obj, "tls_spoof_method").filter(|v| !v.is_empty());
            // common/tlsspoof ParseOptions validation order.
            if tls_spoof.is_none() && tls_spoof_method.is_some() {
                return Err(invalid("spoof_method requires spoof"));
            }
            if let Some(method) = &tls_spoof_method {
                if !matches!(
                    method.as_str(),
                    "wrong-sequence"
                        | "wrong-checksum"
                        | "wrong-ack"
                        | "wrong-md5"
                        | "wrong-timestamp"
                ) {
                    return Err(invalid(format!("tls_spoof: unknown method: {method}")));
                }
            }
            // option/rule_action.go: tls_fragment is a
            // TLSFragment (bool legacy true = segment, or
            // segment/disorder/record), tls_record_fragment
            // merges into record and is mutually exclusive
            // with a non-empty method (mergeRecordFragment).
            let mut fragment_method = "";
            match obj.get("tls_fragment") {
                Some(Value::Bool(true)) => fragment_method = "segment",
                Some(Value::Bool(false)) | Some(Value::Null) | None => {}
                Some(Value::String(method)) => match method.as_str() {
                    "" => {}
                    "segment" => fragment_method = "segment",
                    "disorder" => fragment_method = "disorder",
                    "record" => fragment_method = "record",
                    other => {
                        return Err(invalid(format!(
                            "route rule action: unknown TLS fragment method: {other}"
                        )))
                    }
                },
                Some(_) => {
                    return Err(invalid(
                        "route rule action: tls_fragment must be a boolean or method string",
                    ))
                }
            }
            if get_bool(obj, "tls_record_fragment") {
                if !fragment_method.is_empty() {
                    return Err(invalid(
                        "`tls_fragment` and `tls_record_fragment` are mutually exclusive",
                    ));
                }
                fragment_method = "record";
            }
            Ok(RouteOptionsFields {
                override_address: get_str(obj, "override_address").filter(|v| !v.is_empty()),
                override_port: get_u16(obj, "override_port").unwrap_or(0),
                network_strategy,
                fallback_delay: duration("fallback_delay")?,
                udp_disable_domain_unmapping: get_bool(obj, "udp_disable_domain_unmapping"),
                udp_connect: get_bool(obj, "udp_connect"),
                udp_timeout: duration("udp_timeout")?,
                tls_fragment: fragment_method == "segment",
                tls_fragment_fallback_delay: duration("tls_fragment_fallback_delay")?,
                tls_record_fragment: fragment_method == "record",
                tls_disorder_fragment: fragment_method == "disorder",
                tls_spoof,
                tls_spoof_method,
            })
        };
    match action_name.as_deref() {
        None | Some("route") => Ok(RuleAction::Route {
            outbound: get_ref(obj, "outbound")
                .ok_or_else(|| invalid("route rule missing outbound"))?,
            options: parse_fields(obj)?,
        }),
        Some("route-options") => {
            let options = parse_fields(obj)?;
            if options.is_empty() {
                return Err(invalid("empty route option action"));
            }
            // RouteOptionsActionOptions.UnmarshalJSONContext.
            if options.tls_fragment && options.tls_record_fragment {
                return Err(invalid(
                    "`tls_fragment` and `tls_record_fragment` are mutually exclusive",
                ));
            }
            Ok(RuleAction::RouteOptions { options })
        }
        Some("bypass") => Ok(RuleAction::Bypass {
            outbound: get_ref(obj, "outbound").filter(|v| !v.is_empty()),
            options: parse_fields(obj)?,
        }),
        Some("sniff-override-destination") => Ok(RuleAction::SniffOverrideDestination),
        Some("sniff") => {
            let sniffers = get_str_list(obj, "sniffer");
            for sniffer in &sniffers {
                if !matches!(
                    sniffer.as_str(),
                    "tls"
                        | "http"
                        | "quic"
                        | "dns"
                        | "stun"
                        | "wireguard"
                        | "tailscale-disco"
                        | "bittorrent"
                        | "dtls"
                        | "ssh"
                        | "rdp"
                        | "ntp"
                ) {
                    return Err(invalid(format!("unknown sniffer: {sniffer}")));
                }
            }
            let timeout = get_str(obj, "timeout");
            if let Some(v) = &timeout {
                if parse_duration(v).is_none() {
                    return Err(invalid(format!("sniff action: invalid timeout: {v}")));
                }
            }
            Ok(RuleAction::Sniff { sniffers, timeout })
        }
        Some("reject") => {
            // option/rule_action.go RejectActionOptions.
            let method = match get_str(obj, "method").as_deref() {
                None | Some("" | "default") => RejectMethod::Default,
                Some("drop") => RejectMethod::Drop,
                Some("reply") => RejectMethod::Reply,
                Some(other) => {
                    return Err(invalid(format!("unknown reject method: {other}")));
                }
            };
            let no_drop = get_bool(obj, "no_drop");
            if method == RejectMethod::Drop && no_drop {
                return Err(invalid("no_drop is not available in current context"));
            }
            Ok(RuleAction::Reject { method, no_drop })
        }
        Some("hijack-dns") => Ok(RuleAction::HijackDns),
        Some("resolve") => {
            let timeout = get_str(obj, "timeout");
            if let Some(v) = &timeout {
                if parse_duration(v).is_none() {
                    return Err(invalid(format!("resolve action: invalid timeout: {v}")));
                }
            }
            let strategy = get_str(obj, "strategy").filter(|s| !s.is_empty());
            if let Some(v) = &strategy {
                if !matches!(
                    v.as_str(),
                    "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only"
                ) {
                    return Err(invalid(format!("resolve action: unknown strategy: {v}")));
                }
            }
            Ok(RuleAction::Resolve {
                route_only: get_bool(obj, "route_only"),
                server: get_str(obj, "server").filter(|s| !s.is_empty()),
                timeout,
                strategy,
                disable_cache: get_bool(obj, "disable_cache"),
                disable_optimistic_cache: get_bool(obj, "disable_optimistic_cache"),
                rewrite_ttl: get_u32_opt(obj, "rewrite_ttl", "resolve action")?,
                client_subnet: parse_client_subnet(obj, "resolve action")?,
            })
        }
        Some(other) => Err(invalid(format!("unknown rule action: {other}"))),
    }
}

fn parse_rule(
    v: &Value,
    nested: bool,
    inherited: Option<&str>,
    path: &str,
    problems: &mut Vec<String>,
) -> Result<Rule, ConfigError> {
    let obj = obj_of(v, "route rule")?;
    if nested && ROUTE_ACTION_KEYS.iter().any(|k| obj.contains_key(*k)) {
        return Err(invalid("rule action is not supported in nested rules"));
    }
    let ty = get_str(obj, "type").unwrap_or_default();
    let logical = match ty.as_str() {
        "logical" => true,
        "" | "default" => false,
        other => return Err(invalid(format!("unknown rule type: {other}"))),
    };
    let mut allowed = if logical {
        vec!["type", "mode", "rules", "invert", "domain_match_strategy"]
    } else {
        let mut keys = ROUTE_CONDITION_KEYS.to_vec();
        keys.push("type");
        keys
    };
    allowed.extend_from_slice(ROUTE_ACTION_KEYS);
    let what = if logical {
        "logical route rule"
    } else {
        "route rule"
    };
    check_keys(obj, &allowed, what)?;

    // Validate actions independently of match fields. Never manufacture
    // a usable action for a failed parse. Children are match-only.
    let action = if nested {
        Ok(RuleAction::default())
    } else {
        parse_action(obj)
    };
    if logical {
        // route/rule/rule_default.go NewLogicalRule: pass the nearest
        // non-zero strategy down to the leaves, not across siblings.
        let strategy = parse_domain_match_strategy(obj, what)?;
        let inherited = strategy.as_deref().or(inherited);
        let items = obj.get("rules");
        let rules = parse_items(
            items,
            &format!("{path}.rules"),
            problems,
            |item, path, errors| parse_rule(item, true, inherited, path, errors),
        );
        let mode = get_str(obj, "mode").ok_or_else(|| invalid("logical rule missing mode"))?;
        if mode != "and" && mode != "or" {
            return Err(invalid(format!("unknown logical mode: {mode}")));
        }
        // When every child failed, its indexed errors already explain why.
        if items.is_none_or(|v| v.is_null() || v.as_array().is_some_and(Vec::is_empty)) {
            return Err(invalid("logical rule has no rules"));
        }
        Ok(Rule::Logical {
            mode,
            rules,
            invert: get_bool(obj, "invert"),
            action: action?,
        })
    } else {
        let (mut conditions, action) = match (parse_conditions(obj, what), action) {
            (Ok(conditions), Ok(action)) => (conditions, action),
            (Err(conditions), Err(action)) => {
                return Err(invalid(format!("{action}; {conditions}")))
            }
            (Err(error), _) | (_, Err(error)) => return Err(error),
        };
        // option/rule.go DefaultRule.IsValid ignores invert. An action
        // makes a top-level rule valid, but children are match-only.
        if nested && conditions.is_empty() {
            return Err(invalid("nested route rule: missing conditions"));
        }
        if conditions.domain_match_strategy.is_none() {
            conditions.domain_match_strategy = inherited.map(str::to_owned);
        }
        Ok(Rule::Default {
            conditions: Box::new(conditions),
            action,
        })
    }
}
