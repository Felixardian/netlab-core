//! Rule-set options and shared rule conditions.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `option/rule_set.go`: `RuleSet` (type inline/local/remote, tag
//!   listable with `{tag}` placeholder for multi-tag local/remote,
//!   format source/binary defaulted from `.json`/`.srs` extension,
//!   "missing tag"/"missing format"/"unknown rule-set type/format"
//!   errors), `LocalRuleSet{path}`, `RemoteRuleSet{url, initial_path,
//!   http_client, update_interval, download_detour}` (deprecated),
//!   `HeadlessRule`/`DefaultHeadlessRule`/`LogicalHeadlessRule`,
//!   `PlainRuleSetCompat` source version 1..=5.
//! - SBR branch `option/rule_set.go`: remote rule-sets additionally
//!   accept `path` (local cache file); `path` and `initial_path` are
//!   mutually exclusive ("rule-set path and initial_path are mutually
//!   exclusive").
//! - `option/rule.go` `RawDefaultRule`: the full route condition set.
//! - `option/rule_dns.go` `RawDefaultDNSRule`: DNS conditions (a
//!   superset sharing most fields).
//! - `constant/network.go`: InterfaceType wifi=0/cellular=1/
//!   ethernet=2/other=3.
//!
//! Deviations (explicit): `interface_address`,
//! `network_interface_address`, `dns_server_address`,
//! `dns_search_domain`, `preferred_by`, geosite/geoip and DNS
//! `match_response`/`response_*`/`query_client_subnet`/`query_dnssec`
//! are modeled for validation but matching them errors at parse time
//! listing the fields (host interface/DNS-response state is not wired
//! yet) instead of silently never matching. `default_interface_address`
//! is parsed and matched against host-injected values only via
//! rule-sets (see engine); in route/DNS rules it errors likewise.

use crate::*;
pub use common::{
    default_format, parse_port_range, Conditions, DnsAction, DnsActionOptions, DnsOptions,
    DnsResponseMatch, DnsRule, DnsServer, DnsServerKind, GeoDbOptions, HeadlessRule,
    HostsPredefined, RemoteDns, Route, Rule, RuleAction, RuleSet, RuleSetKind, DNS_CONDITION_KEYS,
    HEADLESS_CONDITION_KEYS, ROUTE_CONDITION_KEYS, UNMATCHABLE_KEYS,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

fn get_u16_list(obj: &Map<String, Value>, key: &str) -> Result<Vec<u16>, ConfigError> {
    let mut out = Vec::new();
    match obj.get(key) {
        Some(Value::Number(n)) => out.push(
            n.as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| invalid(format!("{key} out of range")))?,
        ),
        Some(Value::Array(a)) => {
            for item in a {
                out.push(
                    item.as_u64()
                        .and_then(|n| u16::try_from(n).ok())
                        .ok_or_else(|| invalid(format!("{key} out of range")))?,
                );
            }
        }
        None | Some(Value::Null) => {}
        Some(_) => return Err(invalid(format!("{key} must be a number or array"))),
    }
    Ok(out)
}

fn get_i32_list(obj: &Map<String, Value>, key: &str) -> Result<Vec<i32>, ConfigError> {
    let mut out = Vec::new();
    match obj.get(key) {
        Some(Value::Number(n)) => out.push(
            n.as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| invalid(format!("{key} out of range")))?,
        ),
        Some(Value::Array(a)) => {
            for item in a {
                out.push(
                    item.as_i64()
                        .and_then(|n| i32::try_from(n).ok())
                        .ok_or_else(|| invalid(format!("{key} out of range")))?,
                );
            }
        }
        None | Some(Value::Null) => {}
        Some(_) => return Err(invalid(format!("{key} must be a number or array"))),
    }
    Ok(out)
}

// option/rule.go uses Listable[Prefixable] for address items.
// An invalid prefix must never silently disappear from the matcher.
fn check_prefixes(key: &str, items: &[String]) -> Result<(), ConfigError> {
    for value in items {
        if value.parse::<std::net::IpAddr>().is_err() && parse_cidr(value).is_none() {
            return Err(invalid(format!(
                "{key}: invalid IP address or prefix: {value}"
            )));
        }
    }
    Ok(())
}

fn parse_typed_map(
    obj: &Map<String, Value>,
    key: &str,
) -> Result<BTreeMap<String, Vec<String>>, ConfigError> {
    let mut out = BTreeMap::new();
    let map = match obj.get(key) {
        None | Some(Value::Null) => return Ok(out),
        Some(Value::Object(map)) => map,
        _ => return Err(invalid(format!("{key}: expected object"))),
    };
    for name in map.keys() {
        if key == "network_interface_address"
            && !matches!(name.as_str(), "wifi" | "cellular" | "ethernet" | "other")
        {
            return Err(invalid(format!("{key}: unknown interface type: {name}")));
        }
        let values = get_str_list(map, name);
        if key != "dns_search_domain" {
            check_prefixes(&format!("{key}.{name}"), &values)?;
        }
        out.insert(name.clone(), values);
    }
    Ok(out)
}

pub(crate) fn parse_domain_match_strategy(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<String>, ConfigError> {
    // option/types.go: explicit as_is is the zero value, like omission.
    let domain_match_strategy =
        get_str(obj, "domain_match_strategy").filter(|v| !v.is_empty() && v != "as_is");
    if let Some(strategy) = &domain_match_strategy {
        if !matches!(
            strategy.as_str(),
            "prefer_fqdn" | "prefer_sniffhost" | "fqdn_only" | "sniffhost_only"
        ) {
            return Err(invalid(format!(
                "{what}: unknown domain_match_strategy: {strategy}"
            )));
        }
    }
    Ok(domain_match_strategy)
}

pub(crate) fn parse_conditions(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Conditions, ConfigError> {
    let unmatchable: Vec<&str> = UNMATCHABLE_KEYS
        .iter()
        .copied()
        .filter(|k| match obj.get(*k) {
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::Object(o)) => !o.is_empty(),
            Some(Value::Bool(b)) => *b,
            Some(Value::Null) | None => false,
            Some(_) => true,
        })
        .collect();
    // DNS-only `outbound` condition (option/rule_dns.go) is not
    // wired; route rules use `outbound` as the action field.
    let mut unmatchable = unmatchable;
    if what != "dns rule" && get_bool(obj, "rule_set_ip_cidr_accept_empty") {
        unmatchable.push("rule_set_ip_cidr_accept_empty");
    }
    if what == "dns rule" && obj.contains_key("outbound") {
        unmatchable.push("outbound");
    }
    if !unmatchable.is_empty() {
        return Err(invalid(format!(
            "{what}: unimplemented rule conditions: {}",
            unmatchable.join(", ")
        )));
    }
    let domain_match_strategy = parse_domain_match_strategy(obj, what)?;
    // route/rule/rule_item_domain.go NewDomainItem: empty
    // domain/domain_suffix items are a construction error
    // (an empty suffix would match every host).
    if get_str_list(obj, "domain").iter().any(|d| d.is_empty()) {
        return Err(invalid(format!(
            "{what}: domain: empty item is not allowed"
        )));
    }
    if get_str_list(obj, "domain_suffix")
        .iter()
        .any(|d| d.is_empty())
    {
        return Err(invalid(format!(
            "{what}: domain_suffix: empty item is not allowed"
        )));
    }
    let network = get_str_list(obj, "network");
    for n in &network {
        if !["tcp", "udp", "icmp"].contains(&n.as_str()) {
            return Err(invalid(format!("{what}: unknown network: {n}")));
        }
    }
    let protocol = get_str_list(obj, "protocol");
    for p in &protocol {
        if ![
            "tls",
            "http",
            "quic",
            "dns",
            "stun",
            "wireguard",
            "tailscale-disco",
            "bittorrent",
            "dtls",
            "ssh",
            "rdp",
            "ntp",
        ]
        .contains(&p.as_str())
        {
            return Err(invalid(format!("{what}: unknown protocol: {p}")));
        }
    }
    let network_type = get_str_list(obj, "network_type");
    for t in &network_type {
        if !["wifi", "cellular", "ethernet", "other"].contains(&t.as_str()) {
            return Err(invalid(format!("{what}: unknown interface type: {t}")));
        }
    }
    let ip_version = match obj.get("ip_version") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| invalid(format!("{what}: ip_version must be 4 or 6")))?;
            // ip_version 0 is the unset zero value
            // (option/rule.go IPVersion); only >0 disables
            // legacy DNS mode.
            match n {
                0 => None,
                4 | 6 => Some(n as u8),
                _ => return Err(invalid(format!("{what}: ip_version must be 4 or 6"))),
            }
        }
    };
    for key in ["domain_regex", "process_path_regex", "package_name_regex"] {
        for pattern in get_str_list(obj, key) {
            regex::Regex::new(&pattern)
                .map_err(|e| invalid(format!("{what}: invalid {key} {pattern}: {e}")))?;
        }
    }
    for key in ["source_port_range", "port_range"] {
        for range in get_str_list(obj, key) {
            if parse_port_range(&range).is_none() {
                return Err(invalid(format!("{what}: invalid {key}: {range}")));
            }
        }
    }
    for key in ["source_ip_cidr", "ip_cidr"] {
        for cidr in get_str_list(obj, key) {
            // Prefixable accepts bare IPs as host prefixes.
            let normalized = if cidr.contains('/') {
                cidr.clone()
            } else if cidr.contains(':') {
                format!("{cidr}/128")
            } else {
                format!("{cidr}/32")
            };
            if parse_cidr(&normalized).is_none() {
                return Err(invalid(format!("{what}: invalid {key}: {cidr}")));
            }
        }
    }
    let mut query_type = Vec::new();
    match obj.get("query_type") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) => {
            for item in a {
                query_type.push(query_type_code(item)?);
            }
        }
        Some(single) => query_type.push(query_type_code(single)?),
    }
    let rule_set = get_str_list(obj, "rule_set");
    // route/rule/rule_default.go NewDefaultRule only consults the
    // removed spelling when the route rule actually references a set.
    if what == "route rule" && !rule_set.is_empty() && get_bool(obj, "rule_set_ipcidr_match_source")
    {
        return Err(invalid("rule_set_ipcidr_match_source is deprecated in sing-box 1.10.0 and removed in sing-box 1.11.0"));
    }
    let mut conditions = Conditions {
        inbound: get_str_list(obj, "inbound"),
        ip_version,
        network,
        auth_user: get_str_list(obj, "auth_user"),
        protocol,
        client: get_str_list(obj, "client"),
        domain: get_str_list(obj, "domain"),
        domain_suffix: get_str_list(obj, "domain_suffix"),
        domain_keyword: get_str_list(obj, "domain_keyword"),
        domain_regex: get_str_list(obj, "domain_regex"),
        domain_is_ech: get_bool(obj, "domain_is_ech"),
        source_ip_cidr: get_str_list(obj, "source_ip_cidr"),
        source_ip_is_private: get_bool(obj, "source_ip_is_private"),
        ip_cidr: get_str_list(obj, "ip_cidr"),
        ip_is_private: get_bool(obj, "ip_is_private"),
        source_port: get_u16_list(obj, "source_port")?,
        source_port_range: get_str_list(obj, "source_port_range"),
        port: get_u16_list(obj, "port")?,
        port_range: get_str_list(obj, "port_range"),
        process_name: get_str_list(obj, "process_name"),
        process_path: get_str_list(obj, "process_path"),
        process_path_regex: get_str_list(obj, "process_path_regex"),
        package_name: get_str_list(obj, "package_name"),
        package_name_regex: get_str_list(obj, "package_name_regex"),
        user: get_str_list(obj, "user"),
        user_id: get_i32_list(obj, "user_id")?,
        clash_mode: get_str_list(obj, "clash_mode"),
        network_type,
        network_is_expensive: get_bool(obj, "network_is_expensive"),
        network_is_constrained: get_bool(obj, "network_is_constrained"),
        wifi_ssid: get_str_list(obj, "wifi_ssid"),
        wifi_bssid: get_str_list(obj, "wifi_bssid"),
        gateway_mac_address: get_str_list(obj, "gateway_mac_address"),
        source_mac_address: get_str_list(obj, "source_mac_address"),
        source_hostname: get_str_list(obj, "source_hostname"),
        rule_set,
        rule_set_ip_cidr_match_source: get_bool(obj, "rule_set_ip_cidr_match_source")
            || get_bool(obj, "rule_set_ipcidr_match_source"),
        rule_set_ip_cidr_accept_empty: what == "dns rule"
            && get_bool(obj, "rule_set_ip_cidr_accept_empty"),
        ip_set_present: false,
        query_type,
        invert: get_bool(obj, "invert"),
        adguard_domain: Vec::new(),
        interface_address: parse_typed_map(obj, "interface_address")?,
        network_interface_address: parse_typed_map(obj, "network_interface_address")?,
        default_interface_address: {
            let values = get_str_list(obj, "default_interface_address");
            check_prefixes("default_interface_address", &values)?;
            values
        },
        preferred_by: get_str_list(obj, "preferred_by"),
        dns_server_address: parse_typed_map(obj, "dns_server_address")?,
        dns_search_domain: parse_typed_map(obj, "dns_search_domain")?,
        domain_match_strategy,
        geoip: get_str_list(obj, "geoip"),
        geosite: get_str_list(obj, "geosite"),
        source_geoip: get_str_list(obj, "source_geoip"),
        domain_set: None,
        adguard_set: None,
        ip_ranges: Default::default(),
        source_ip_ranges: Default::default(),
        precompiled: false,
        domain_regex_compiled: Default::default(),
        process_path_regex_compiled: Default::default(),
        package_name_regex_compiled: Default::default(),
        domain_matcher: Default::default(),
        adguard_compiled: None,
        source_port_ranges: Default::default(),
        port_ranges: Default::default(),
        interface_address_ranges: Default::default(),
        network_interface_address_ranges: Default::default(),
        default_interface_address_ranges: Default::default(),
        dns_server_address_ranges: Default::default(),
        dns_search_domain_canonical: Default::default(),
        gateway_mac_normalized: Default::default(),
    };
    // Compile regex/CIDR/port-range match forms once at
    // construction (official rule items build their
    // matchers in NewRule), never per match.
    conditions.precompile();
    Ok(conditions)
}

/// Headless rule (option/rule_set.go HeadlessRule): match-only, no
/// action, no inbound/rule_set nesting.
pub fn parse_headless_rule(v: &Value) -> Result<HeadlessRule, ConfigError> {
    // Also called independently for source rule sets and binary rule
    // conversion. Without a local scope, typed getter errors disappear.
    let (result, errors) = with_type_error_scope(|| parse_headless_rule_depth(v, 0, None));
    merge_type_errors(result, errors)
}

fn parse_headless_rule_depth(
    v: &Value,
    depth: usize,
    inherited: Option<&str>,
) -> Result<HeadlessRule, ConfigError> {
    // P0 recursion guard: unbounded logical nesting in
    // JSON recursed in parse/match/compact until stack
    // overflow. Official SRS reader caps at 100; JSON
    // gets the same cap, explicit error.
    if depth > 100 {
        return Err(invalid("logical rule nested too deep"));
    }
    let obj = obj_of(v, "headless rule")?;
    let ty = get_str(obj, "type")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "default".into());
    match ty.as_str() {
        "logical" => {
            check_keys(
                obj,
                &["type", "mode", "rules", "invert", "domain_match_strategy"],
                "logical headless rule",
            )?;
            let mode = get_str(obj, "mode").ok_or_else(|| invalid("logical rule missing mode"))?;
            if mode != "and" && mode != "or" {
                return Err(invalid(format!("unknown logical mode: {mode}")));
            }
            // route/rule/rule_headless.go NewLogicalHeadlessRule.
            let strategy = parse_domain_match_strategy(obj, "logical headless rule")?;
            let inherited = strategy.as_deref().or(inherited);
            let mut rules = Vec::new();
            match obj.get("rules") {
                None | Some(Value::Null) => {}
                Some(Value::Array(items)) => {
                    for item in items {
                        rules.push(parse_headless_rule_depth(item, depth + 1, inherited)?);
                    }
                }
                // 125: wrong-typed `rules` is a decode error,
                // never an empty rule-set.
                Some(_) => return Err(invalid("logical headless rule: rules must be an array")),
            }
            if rules.is_empty() {
                return Err(invalid("logical headless rule: missing conditions"));
            }
            Ok(HeadlessRule::Logical {
                mode,
                rules,
                invert: get_bool(obj, "invert"),
            })
        }
        "default" => {
            let mut allowed: Vec<&str> = HEADLESS_CONDITION_KEYS.to_vec();
            allowed.push("type");
            check_keys(obj, &allowed, "headless rule")?;
            let mut conditions = parse_conditions(obj, "headless rule")?;
            if conditions.is_empty() {
                return Err(invalid("headless rule: missing conditions"));
            }
            if conditions.domain_match_strategy.is_none() {
                conditions.domain_match_strategy = inherited.map(str::to_owned);
            }
            Ok(HeadlessRule::Default(Box::new(conditions)))
        }
        other => Err(invalid(format!("unknown rule type: {other}"))),
    }
}

/// Parse a source-format rule-set document
/// (option/rule_set.go PlainRuleSetCompat: `{version, rules}`).
pub fn parse_plain_rule_set(bytes: &[u8]) -> Result<Vec<HeadlessRule>, ConfigError> {
    let v: Value = serde_json::from_slice(bytes)?;
    let obj = obj_of(&v, "rule-set")?;
    check_keys(obj, &["version", "rules"], "rule-set")?;
    let version = obj
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("missing rule-set version"))?;
    if !(1..=5).contains(&version) {
        return Err(invalid(format!("unknown rule-set version: {version}")));
    }
    let mut rules = Vec::new();
    match obj.get("rules") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for item in items {
                rules.push(parse_headless_rule(item)?);
            }
        }
        Some(_) => return Err(invalid("rule-set: rules must be an array")),
    }
    Ok(rules)
}

pub(crate) fn parse_rule_set(v: &Value) -> Result<RuleSet, ConfigError> {
    let obj = obj_of(v, "rule_set")?;
    let ty = get_str(obj, "type")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "inline".into());
    let tags = get_str_list(obj, "tag");
    if tags.is_empty() || tags.iter().any(|t| t.is_empty()) {
        return Err(invalid("missing tag"));
    }
    let format = get_str(obj, "format").filter(|v| !v.is_empty());
    let kind = match ty.as_str() {
        "inline" => {
            // option/rule_set.go: inline clears format, but path belongs to local.
            check_keys(obj, &["type", "tag", "format", "rules"], "inline rule_set")?;
            if tags.len() > 1 {
                return Err(invalid("inline rule-set does not support multiple tags"));
            }
            let mut rules = Vec::new();
            match obj.get("rules") {
                None | Some(Value::Null) => {}
                Some(Value::Array(items)) => {
                    for item in items {
                        rules.push(parse_headless_rule(item)?);
                    }
                }
                Some(_) => return Err(invalid("inline rule_set: rules must be an array")),
            }
            // route/rule/rule_set_local.go NewLocalRuleSet. An empty
            // source document is distinct from an empty inline definition.
            if rules.is_empty() {
                return Err(invalid("empty inline rule-set"));
            }
            // Boundedness batch 3: compact once at parse
            // time and share one Arc between the options
            // snapshot and the installed state, instead of
            // retaining raw lists in the snapshot plus a
            // compact clone in the router.
            for rule in &mut rules {
                rule.compact();
            }
            rules.shrink_to_fit();
            RuleSetKind::Inline {
                rules: rules.into(),
            }
        }
        "local" => {
            check_keys(obj, &["type", "tag", "format", "path"], "local rule_set")?;
            let path = get_str(obj, "path").unwrap_or_default();
            if tags.len() > 1 && !path.contains("{tag}") {
                return Err(invalid("missing {tag} placeholder in path"));
            }
            let format = resolve_format(format, &path)?;
            RuleSetKind::Local { path, format }
        }
        "remote" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "format",
                    "url",
                    "path",
                    "initial_path",
                    "http_client",
                    "update_interval",
                    "download_detour",
                ],
                "remote rule_set",
            )?;
            let url = get_str(obj, "url").unwrap_or_default();
            let path = get_str(obj, "path");
            let initial_path = get_str(obj, "initial_path");
            // SBR branch option/rule_set.go.
            if path.is_some() && initial_path.is_some() {
                return Err(invalid(
                    "rule-set path and initial_path are mutually exclusive",
                ));
            }
            if tags.len() > 1 {
                if !url.contains("{tag}") {
                    return Err(invalid("missing {tag} placeholder in url"));
                }
                if let Some(p) = &path {
                    if !p.contains("{tag}") {
                        return Err(invalid("missing {tag} placeholder in path"));
                    }
                }
                if let Some(p) = &initial_path {
                    if !p.contains("{tag}") {
                        return Err(invalid("missing {tag} placeholder in initial_path"));
                    }
                }
            }
            let download_detour = get_ref(obj, "download_detour").filter(|s| !s.is_empty());
            let http_client = match obj.get("http_client") {
                Some(v) => parse_http_client_ref(v, "remote rule_set http_client")?,
                None => None,
            };
            if http_client.as_ref().is_some_and(|c| !c.is_empty()) && download_detour.is_some() {
                // route/rule/rule_set_remote.go httpClient().
                return Err(invalid(
                    "http_client is conflict with deprecated download_detour field",
                ));
            }
            let update_interval = match obj.get("update_interval") {
                Some(Value::String(s)) => Some(
                    parse_duration(s)
                        .ok_or_else(|| invalid(format!("invalid update_interval: {s}")))?,
                ),
                Some(Value::Number(n)) => Some(
                    n.as_f64()
                        .and_then(|v| std::time::Duration::try_from_secs_f64(v).ok())
                        .ok_or_else(|| invalid(format!("invalid update_interval: {n}")))?,
                ),
                _ => None,
            };
            let format = resolve_format(format, &url)?;
            RuleSetKind::Remote {
                url,
                path,
                initial_path,
                download_detour,
                http_client,
                update_interval,
                format,
            }
        }
        other => return Err(invalid(format!("unknown rule-set type: {other}"))),
    };
    Ok(RuleSet { tags, kind })
}

fn resolve_format(format: Option<String>, path: &str) -> Result<String, ConfigError> {
    match format.as_deref() {
        Some("source") | Some("binary") => Ok(format.unwrap()),
        Some(other) => Err(invalid(format!("unknown rule-set format: {other}"))),
        None => default_format(path)
            .map(str::to_string)
            .ok_or_else(|| invalid("missing format")),
    }
}
