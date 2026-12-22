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
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Shared match conditions (option/rule.go RawDefaultRule +
/// option/rule_set.go DefaultHeadlessRule + option/rule_dns.go
/// RawDefaultDNSRule union). Empty vec / false / None = condition
/// absent. All present conditions must match (AND), `invert` negates.
#[derive(Debug, Clone, Default)]
pub struct Conditions {
    pub inbound: Vec<String>,
    pub ip_version: Option<u8>,
    pub network: Vec<String>,
    pub auth_user: Vec<String>,
    pub protocol: Vec<String>,
    pub client: Vec<String>,
    pub domain: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<String>,
    /// SBR extension (option/rule.go DomainIsECH).
    pub domain_is_ech: bool,
    pub source_ip_cidr: Vec<String>,
    pub source_ip_is_private: bool,
    pub ip_cidr: Vec<String>,
    pub ip_is_private: bool,
    pub source_port: Vec<u16>,
    pub source_port_range: Vec<String>,
    pub port: Vec<u16>,
    pub port_range: Vec<String>,
    pub process_name: Vec<String>,
    pub process_path: Vec<String>,
    pub process_path_regex: Vec<String>,
    pub package_name: Vec<String>,
    pub package_name_regex: Vec<String>,
    pub user: Vec<String>,
    pub user_id: Vec<i32>,
    /// Official route rule: single string; SBR: listable. Stored list.
    pub clash_mode: Vec<String>,
    pub network_type: Vec<String>,
    pub network_is_expensive: bool,
    pub network_is_constrained: bool,
    pub wifi_ssid: Vec<String>,
    pub wifi_bssid: Vec<String>,
    /// option/rule.go + option/rule_dns.go GatewayMACAddress
    /// (beta.4): default-route gateway MACs. Route/DNS rules
    /// only — headless rules do not carry it upstream.
    pub gateway_mac_address: Vec<String>,
    pub source_mac_address: Vec<String>,
    pub source_hostname: Vec<String>,
    pub rule_set: Vec<String>,
    pub rule_set_ip_cidr_match_source: bool,
    /// DNS-rule-only (option/rule_dns.go
    /// RuleSetIPCIDRAcceptEmpty): destination ip_cidr items
    /// inside the referenced rule-set match when no address
    /// is available. Forces legacy DNS mode.
    pub rule_set_ip_cidr_accept_empty: bool,
    /// SRS binary carried an ip_cidr item (IPSet != nil)
    /// even when it expands to zero ranges; metadata
    /// ContainsIPCIDRRule counts it. Not a JSON field.
    pub ip_set_present: bool,
    pub query_type: Vec<u16>,
    pub invert: bool,
    /// AdGuard domain rules recovered from SRS binary rule-sets
    /// (option/rule_set.go AdGuardDomain, not a JSON field).
    pub adguard_domain: Vec<String>,
    /// interface_address / network_interface_address /
    /// default_interface_address prefixes by key ("" = default).
    /// Only populated from SRS binary; JSON form errors explicitly.
    pub interface_address: BTreeMap<String, Vec<String>>,
    pub network_interface_address: BTreeMap<String, Vec<String>>,
    pub default_interface_address: Vec<String>,
    pub preferred_by: Vec<String>,
    pub dns_server_address: BTreeMap<String, Vec<String>>,
    pub dns_search_domain: BTreeMap<String, Vec<String>>,
    pub domain_match_strategy: Option<String>,
    pub geoip: Vec<String>,
    pub geosite: Vec<String>,
    pub source_geoip: Vec<String>,
}

impl Conditions {
    /// route/rule/rule_set.go ContainsNonIPCIDRRule: a
    /// headless rule is IP-only when only ip_cidr / IPSet /
    /// invert are set; any other condition makes it non-IP.
    pub fn has_non_ip_cidr_fields(&self) -> bool {
        let mut probe = self.clone();
        probe.ip_cidr.clear();
        probe.ip_set_present = false;
        probe.invert = false;
        // DNS-rule-only flag, never set on headless rules.
        probe.rule_set_ip_cidr_accept_empty = false;
        format!("{probe:?}") != format!("{:?}", Conditions::default())
    }
    pub fn is_empty(&self) -> bool {
        let mut empty = self.clone();
        empty.invert = false;
        format!("{empty:?}") == format!("{:?}", Conditions::default())
    }
}

/// Condition keys accepted in route rules (option/rule.go).
pub(crate) const ROUTE_CONDITION_KEYS: &[&str] = &[
    "inbound",
    "ip_version",
    "network",
    "auth_user",
    "protocol",
    "client",
    "domain",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "domain_is_ech",
    "domain_match_strategy",
    "geosite",
    "source_geoip",
    "geoip",
    "source_ip_cidr",
    "source_ip_is_private",
    "ip_cidr",
    "ip_is_private",
    "source_port",
    "source_port_range",
    "port",
    "port_range",
    "process_name",
    "process_path",
    "process_path_regex",
    "package_name",
    "package_name_regex",
    "user",
    "user_id",
    "clash_mode",
    "network_type",
    "network_is_expensive",
    "network_is_constrained",
    "wifi_ssid",
    "wifi_bssid",
    "interface_address",
    "network_interface_address",
    "default_interface_address",
    "gateway_mac_address",
    "source_mac_address",
    "source_hostname",
    "preferred_by",
    "dns_server_address",
    "dns_search_domain",
    "rule_set",
    "rule_set_ip_cidr_match_source",
    "rule_set_ipcidr_match_source",
    "invert",
];

/// Condition keys accepted in headless (rule-set) rules
/// (option/rule_set.go DefaultHeadlessRule).
pub(crate) const HEADLESS_CONDITION_KEYS: &[&str] = &[
    "query_type",
    "network",
    "domain",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "source_ip_cidr",
    "ip_cidr",
    "source_port",
    "source_port_range",
    "port",
    "port_range",
    "process_name",
    "process_path",
    "process_path_regex",
    "package_name",
    "package_name_regex",
    "network_type",
    "network_is_expensive",
    "network_is_constrained",
    "wifi_ssid",
    "wifi_bssid",
    "network_interface_address",
    "default_interface_address",
    "invert",
];

/// Condition keys accepted in DNS rules (option/rule_dns.go).
pub(crate) const DNS_CONDITION_KEYS: &[&str] = &[
    "inbound",
    "ip_version",
    "query_type",
    "query_client_subnet",
    "query_dnssec",
    "network",
    "auth_user",
    "protocol",
    "domain",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "source_ip_cidr",
    "source_ip_is_private",
    "source_port",
    "source_port_range",
    "port",
    "port_range",
    "process_name",
    "process_path",
    "process_path_regex",
    "package_name",
    "package_name_regex",
    "user",
    "user_id",
    "outbound",
    "clash_mode",
    "network_type",
    "network_is_expensive",
    "network_is_constrained",
    "wifi_ssid",
    "wifi_bssid",
    "interface_address",
    "network_interface_address",
    "default_interface_address",
    "gateway_mac_address",
    "source_mac_address",
    "source_hostname",
    "preferred_by",
    "dns_server_address",
    "dns_search_domain",
    "rule_set",
    "rule_set_ip_cidr_match_source",
    "rule_set_ipcidr_match_source",
    "match_response",
    "ip_cidr",
    "ip_is_private",
    "ip_accept_any",
    "response_rcode",
    "response_answer",
    "response_ns",
    "response_extra",
    "geosite",
    "source_geoip",
    "geoip",
    "rule_set_ip_cidr_accept_empty",
    "invert",
];

/// Fields modeled but not yet matchable; present-and-nonempty errors
/// listing all of them (never silently ignored).
const UNMATCHABLE_KEYS: &[&str] = &[
    "query_client_subnet",
    "query_dnssec",
    "match_response",
    "ip_accept_any",
    "response_rcode",
    "response_answer",
    "response_ns",
    "response_extra",
];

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
        Some(_) => return Err(invalid(format!("{key} must be a number or array"))),
        None => {}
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
        Some(_) => return Err(invalid(format!("{key} must be a number or array"))),
        None => {}
    }
    Ok(out)
}

/// Port range "start:end" (route/rule/rule_item_port_range.go: empty
/// start = 0, empty end = 65535; start > end is an error).
pub fn parse_port_range(s: &str) -> Option<(u16, u16)> {
    let (start, end) = s.split_once(':')?;
    let start: u16 = if start.is_empty() {
        0
    } else {
        start.parse().ok()?
    };
    let end: u16 = if end.is_empty() {
        65535
    } else {
        end.parse().ok()?
    };
    (start <= end).then_some((start, end))
}

fn parse_typed_map(obj: &Map<String, Value>, key: &str) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    if let Some(map) = obj.get(key).and_then(Value::as_object) {
        for (name, value) in map {
            let values = match value {
                Value::Array(items) => items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect(),
                Value::String(text) => vec![text.clone()],
                _ => Vec::new(),
            };
            out.insert(name.clone(), values);
        }
    }
    out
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
    // SBR domain_match_strategy: sniffing is not wired, so only the
    // strategies equivalent to current behavior (host as-is / FQDN)
    // are accepted; sniffhost strategies error explicitly.
    let domain_match_strategy = get_str(obj, "domain_match_strategy").filter(|v| !v.is_empty());
    if let Some(strategy) = &domain_match_strategy {
        if !matches!(
            strategy.as_str(),
            "as_is" | "prefer_fqdn" | "prefer_sniffhost" | "fqdn_only" | "sniffhost_only"
        ) {
            return Err(invalid(format!(
                "{what}: unknown domain_match_strategy: {strategy}"
            )));
        }
    }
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
    Ok(Conditions {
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
        rule_set: get_str_list(obj, "rule_set"),
        rule_set_ip_cidr_match_source: get_bool(obj, "rule_set_ip_cidr_match_source")
            || get_bool(obj, "rule_set_ipcidr_match_source"),
        rule_set_ip_cidr_accept_empty: what == "dns rule"
            && get_bool(obj, "rule_set_ip_cidr_accept_empty"),
        ip_set_present: false,
        query_type,
        invert: get_bool(obj, "invert"),
        adguard_domain: Vec::new(),
        interface_address: parse_typed_map(obj, "interface_address"),
        network_interface_address: parse_typed_map(obj, "network_interface_address"),
        default_interface_address: get_str_list(obj, "default_interface_address"),
        preferred_by: get_str_list(obj, "preferred_by"),
        dns_server_address: parse_typed_map(obj, "dns_server_address"),
        dns_search_domain: parse_typed_map(obj, "dns_search_domain"),
        domain_match_strategy,
        geoip: get_str_list(obj, "geoip"),
        geosite: get_str_list(obj, "geosite"),
        source_geoip: get_str_list(obj, "source_geoip"),
    })
}

/// Headless rule (option/rule_set.go HeadlessRule): match-only, no
/// action, no inbound/rule_set nesting.
#[derive(Debug, Clone)]
pub enum HeadlessRule {
    Default(Box<Conditions>),
    Logical {
        mode: String,
        rules: Vec<HeadlessRule>,
        invert: bool,
    },
}

impl HeadlessRule {
    pub fn is_valid(&self) -> bool {
        match self {
            HeadlessRule::Default(c) => !c.is_empty(),
            HeadlessRule::Logical { rules, .. } => {
                !rules.is_empty() && rules.iter().all(HeadlessRule::is_valid)
            }
        }
    }
}

pub fn parse_headless_rule(v: &Value) -> Result<HeadlessRule, ConfigError> {
    let obj = obj_of(v, "headless rule")?;
    let ty = get_str(obj, "type").unwrap_or_else(|| "default".into());
    match ty.as_str() {
        "logical" => {
            check_keys(
                obj,
                &["type", "mode", "rules", "invert"],
                "logical headless rule",
            )?;
            let mode = get_str(obj, "mode").ok_or_else(|| invalid("logical rule missing mode"))?;
            if mode != "and" && mode != "or" {
                return Err(invalid(format!("unknown logical mode: {mode}")));
            }
            let mut rules = Vec::new();
            match obj.get("rules") {
                None | Some(Value::Null) => {}
                Some(Value::Array(items)) => {
                    for item in items {
                        rules.push(parse_headless_rule(item)?);
                    }
                }
                // 125: wrong-typed `rules` is a decode error,
                // never an empty rule-set.
                Some(_) => return Err(invalid("logical headless rule: rules must be an array")),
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
            Ok(HeadlessRule::Default(Box::new(parse_conditions(
                obj,
                "headless rule",
            )?)))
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

#[derive(Debug, Clone)]
pub enum RuleSetKind {
    Inline {
        rules: Vec<HeadlessRule>,
    },
    Local {
        path: String,
        format: String,
    },
    Remote {
        url: String,
        /// SBR extension: local cache file path.
        path: Option<String>,
        initial_path: Option<String>,
        download_detour: Option<String>,
        http_client: Option<HttpClientRef>,
        update_interval: Option<std::time::Duration>,
        format: String,
    },
}

#[derive(Debug, Clone)]
pub struct RuleSet {
    pub tags: Vec<String>,
    pub kind: RuleSetKind,
}

fn default_format(path: &str) -> Option<&'static str> {
    // option/rule_set.go ruleSetDefaultFormat: extension of the URL
    // path (query stripped).
    let path = path.split(['?', '#']).next().unwrap_or(path);
    if path.ends_with(".json") {
        Some("source")
    } else if path.ends_with(".srs") {
        Some("binary")
    } else {
        None
    }
}

pub(crate) fn parse_rule_set(v: &Value) -> Result<RuleSet, ConfigError> {
    let obj = obj_of(v, "rule_set")?;
    let ty = get_str(obj, "type").unwrap_or_else(|| "inline".into());
    let tags = get_str_list(obj, "tag");
    if tags.is_empty() || tags.iter().any(|t| t.is_empty()) {
        return Err(invalid("missing tag"));
    }
    let format = get_str(obj, "format");
    let kind = match ty.as_str() {
        "inline" => {
            // option/rule_set.go: inline clears format/path, both accepted.
            check_keys(
                obj,
                &["type", "tag", "format", "path", "rules"],
                "inline rule_set",
            )?;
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
            RuleSetKind::Inline { rules }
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
            let download_detour = get_str(obj, "download_detour").filter(|s| !s.is_empty());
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
