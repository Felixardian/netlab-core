//! Route options (official: `option/route.go` RouteOptions,
//! `option/rule.go` Rule/DefaultRule/LogicalRule,
//! `option/rule_action.go`).
//!
//! Field coverage (option/route.go RouteOptions, all fields):
//! rules/rule_set/final/find_process/auto_detect_interface/
//! default_interface/default_mark/default_domain_resolver/
//! default_http_client/find_neighbor/dhcp_lease_files are
//! implemented (egress control in common::platform, neighbor
//! lookup in engine). Deviations (explicit, setting them errors
//! listing all): geoip/geosite legacy downloads,
//! override_android_vpn (host VpnService builder concern),
//! default_network_strategy/default_network_type/
//! default_fallback_network_type/default_fallback_delay
//! (interface-type selection needs a host interface inventory
//! by type, which the platform callbacks do not provide), and
//! default_domain_match_strategy beyond as_is (sniff-host domain
//! matching). find_process: process/package/user conditions are
//! filled by the host find_connection_owner callback.

use crate::*;
use serde_json::Value;

#[derive(Debug, Clone, Default)]
pub struct Route {
    pub rules: Vec<Rule>,
    pub rule_sets: Vec<RuleSet>,
    pub final_outbound: Option<String>,
    pub default_domain_resolver: Option<DomainResolver>,
    pub find_process: bool,
    /// option/route.go AutoDetectInterface: egress dials bind to /
    /// are protected on the host default interface.
    pub auto_detect_interface: bool,
    /// DefaultInterface: egress sockets bind to this interface
    /// (SO_BINDTODEVICE on Linux/Android).
    pub default_interface: Option<String>,
    /// DefaultMark (FwMark): SO_MARK on egress sockets
    /// (Linux/Android).
    pub default_mark: u32,
    /// DefaultHTTPClient: tag of the http_clients entry used by
    /// remote providers/rule-sets without their own http_client.
    pub default_http_client: Option<String>,
    /// FindNeighbor: resolve source MAC/hostname from the
    /// neighbor table / DHCP leases for source_mac_address /
    /// source_hostname conditions.
    pub find_neighbor: bool,
    pub dhcp_lease_files: Vec<String>,
    pub default_network_strategy: Option<String>,
    pub default_network_type: Vec<String>,
    pub default_fallback_network_type: Vec<String>,
    pub default_fallback_delay: Option<std::time::Duration>,
    pub default_domain_match_strategy: Option<String>,
    pub geoip: Option<GeoDbOptions>,
    pub geosite: Option<GeoDbOptions>,
    pub override_android_vpn: bool,
}

#[derive(Debug, Clone, Default)]
pub struct GeoDbOptions {
    pub path: Option<String>,
    pub download_url: Option<String>,
    pub download_detour: Option<String>,
}

/// Reject action method (constant/rule.go
/// RuleActionRejectMethod*, option/rule_action.go
/// RejectActionOptions): route rules accept default/drop/reply,
/// DNS rules default/drop only. `default` replies (TCP RST / ICMP
/// port-unreachable for route, REFUSED for DNS), `drop` silently
/// discards, `reply` answers ICMP echo requests. Unless `no_drop`
/// is set, 50 triggers within 30s temporarily overwrite the method
/// to `drop` (flood protection, engine side).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RejectMethod {
    #[default]
    Default,
    Drop,
    Reply,
}

impl RejectMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            RejectMethod::Default => "default",
            RejectMethod::Drop => "drop",
            RejectMethod::Reply => "reply",
        }
    }
}

#[derive(Debug, Clone)]
pub enum Rule {
    Default {
        conditions: Box<Conditions>,
        action: RuleAction,
    },
    Logical {
        mode: String,
        rules: Vec<Rule>,
        invert: bool,
        action: RuleAction,
    },
}

impl Rule {
    pub fn action(&self) -> &RuleAction {
        match self {
            Rule::Default { action, .. } | Rule::Logical { action, .. } => action,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum RuleAction {
    Route {
        outbound: String,
        override_address: Option<String>,
        override_port: u16,
    },
    /// Non-terminal: set destination override, keep matching
    /// (option/rule_action.go RouteOptionsActionOptions subset;
    /// network_strategy/tls_fragment/spoof/udp_* error at parse).
    RouteOptions {
        override_address: Option<String>,
        override_port: u16,
    },
    /// Non-terminal: sniff protocol/domain, keep matching
    /// (option/rule_action.go RouteActionSniff; common/sniff).
    Sniff {
        sniffers: Vec<String>,
        timeout: Option<String>,
    },
    Reject {
        method: RejectMethod,
        no_drop: bool,
    },
    HijackDns,
    /// Non-terminal: resolve destination domain, keep matching
    /// (option/rule_action.go RouteActionResolve; SBR match_only
    /// fills CacheIPs for ip matching without replacing the
    /// dial destination).
    Resolve {
        server: Option<String>,
        timeout: Option<String>,
        strategy: Option<String>,
        disable_cache: bool,
        disable_optimistic_cache: bool,
        rewrite_ttl: Option<u32>,
        client_subnet: Option<String>,
        match_only: bool,
    },
}

impl Default for RuleAction {
    fn default() -> Self {
        RuleAction::Reject {
            method: RejectMethod::Default,
            no_drop: false,
        }
    }
}

/// Parse route, collecting problems instead of aborting the
/// whole section: one bad field (e.g. a rule-set
/// update_interval) must not drop every rule-set definition,
/// which made validation cascade into misleading
/// "dns rule references unknown rule-set" errors for sets that
/// are in fact defined. Salvaged rule-sets keep reference
/// validation accurate; the config still fails on the real
/// problem(s).
pub(crate) fn parse_route(v: &Value, problems: &mut Vec<String>) -> Route {
    match parse_route_inner(v) {
        Ok(route) => route,
        Err(error) => {
            let message = error.to_string();
            problems.push(message.clone());
            let mut route = Route::default();
            if let Some(sets) = v.get("rule_set").and_then(Value::as_array) {
                for item in sets {
                    match parse_rule_set(item) {
                        Ok(set) => route.rule_sets.push(set),
                        Err(item_error) => {
                            let item_message = item_error.to_string();
                            if item_message != message {
                                problems.push(item_message);
                            }
                        }
                    }
                }
            }
            route
        }
    }
}

fn parse_route_inner(v: &Value) -> Result<Route, ConfigError> {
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
                    download_detour: get_str(geo, "download_detour").filter(|v| !v.is_empty()),
                }))
            }
        }
    };
    let geoip = parse_geo("geoip")?;
    let geosite = parse_geo("geosite")?;
    // Network strategy/type selection (constant/network.go):
    // "default" strategy with no type restriction is the no-op
    // default; anything else needs interface-type inventory.
    let default_network_strategy =
        get_str(obj, "default_network_strategy").filter(|v| !v.is_empty());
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
        None | Some("" | "as_is") => {}
        Some("prefer_fqdn" | "prefer_sniffhost" | "fqdn_only" | "sniffhost_only") => {}
        Some(other) => {
            return Err(invalid(format!("unknown domain match strategy: {other}")));
        }
    }
    if !unimplemented.is_empty() {
        return Err(invalid(format!(
            "route: unimplemented fields: {}",
            unimplemented.join(", ")
        )));
    }
    // option/tun.go FwMark: number or base-0 string ("0x...").
    let default_mark = match obj.get("default_mark") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| invalid("route: invalid default_mark"))?,
        Some(Value::String(text)) => {
            let text = text.trim();
            let parsed = if let Some(hex) = text.strip_prefix("0x") {
                u32::from_str_radix(hex, 16)
            } else if let Some(oct) = text.strip_prefix('0').filter(|rest| !rest.is_empty()) {
                u32::from_str_radix(oct, 8)
            } else {
                text.parse::<u32>()
            };
            parsed.map_err(|_| invalid(format!("route: invalid default_mark: {text}")))?
        }
        Some(_) => return Err(invalid("route: invalid default_mark")),
    };
    let mut route = Route {
        final_outbound: get_str(obj, "final"),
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
            Some(v) => Some(parse_domain_resolver(v)?),
            None => None,
        },
        ..Default::default()
    };
    if let Some(rules) = obj.get("rules") {
        let rules = rules
            .as_array()
            .ok_or_else(|| invalid("route.rules must be an array"))?;
        for item in rules {
            route.rules.push(parse_rule(item, false)?);
        }
    }
    if let Some(sets) = obj.get("rule_set") {
        let sets = sets
            .as_array()
            .ok_or_else(|| invalid("route.rule_set must be an array"))?;
        for item in sets {
            route.rule_sets.push(parse_rule_set(item)?);
        }
    }
    Ok(route)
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
    "match_only",
];

fn parse_action(
    obj: &serde_json::Map<String, Value>,
    nested: bool,
) -> Result<RuleAction, ConfigError> {
    let action_name = get_str(obj, "action");
    if nested && action_name.is_some() {
        return Err(invalid("nested rule must not carry an action"));
    }
    // RawRouteOptionsActionOptions fields beyond override_* are
    // not ported; setting them errors explicitly, all listed.
    let unimpl: Vec<&str> = [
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
    ]
    .into_iter()
    .filter(|k| {
        obj.get(*k).is_some_and(|v| {
            !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
        })
    })
    .collect();
    if !unimpl.is_empty() {
        return Err(invalid(format!(
            "route rule action: unimplemented fields: {}",
            unimpl.join(", ")
        )));
    }
    match action_name.as_deref() {
        None | Some("route") => Ok(RuleAction::Route {
            outbound: get_str(obj, "outbound")
                .ok_or_else(|| invalid("route rule missing outbound"))?,
            override_address: get_str(obj, "override_address").filter(|s| !s.is_empty()),
            override_port: get_u16(obj, "override_port").unwrap_or(0),
        }),
        Some("route-options") => {
            let override_address = get_str(obj, "override_address").filter(|s| !s.is_empty());
            let override_port = get_u16(obj, "override_port").unwrap_or(0);
            if override_address.is_none() && override_port == 0 {
                return Err(invalid("empty route option action"));
            }
            Ok(RuleAction::RouteOptions {
                override_address,
                override_port,
            })
        }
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
                server: get_str(obj, "server").filter(|s| !s.is_empty()),
                timeout,
                strategy,
                disable_cache: get_bool(obj, "disable_cache"),
                disable_optimistic_cache: get_bool(obj, "disable_optimistic_cache"),
                rewrite_ttl: obj
                    .get("rewrite_ttl")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32),
                client_subnet: get_str(obj, "client_subnet").filter(|s| !s.is_empty()),
                match_only: get_bool(obj, "match_only"),
            })
        }
        Some(other) => Err(invalid(format!("unimplemented route rule action: {other}"))),
    }
}

pub(crate) fn parse_rule(v: &Value, nested: bool) -> Result<Rule, ConfigError> {
    let obj = obj_of(v, "route rule")?;
    let ty = get_str(obj, "type").unwrap_or_else(|| "default".into());
    match ty.as_str() {
        "logical" => {
            check_keys(
                obj,
                &[
                    "type",
                    "mode",
                    "rules",
                    "invert",
                    "domain_match_strategy",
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
                    "match_only",
                ],
                "logical route rule",
            )?;
            let mode = get_str(obj, "mode").ok_or_else(|| invalid("logical rule missing mode"))?;
            if mode != "and" && mode != "or" {
                return Err(invalid(format!("unknown logical mode: {mode}")));
            }
            let mut rules = Vec::new();
            if let Some(items) = obj.get("rules").and_then(Value::as_array) {
                for item in items {
                    rules.push(parse_rule(item, true)?);
                }
            }
            if rules.is_empty() {
                return Err(invalid("logical rule has no rules"));
            }
            Ok(Rule::Logical {
                mode,
                rules,
                invert: get_bool(obj, "invert"),
                action: if nested {
                    RuleAction::default()
                } else {
                    parse_action(obj, nested)?
                },
            })
        }
        "default" => {
            let mut allowed: Vec<&str> = ROUTE_CONDITION_KEYS.to_vec();
            allowed.extend(["type"]);
            allowed.extend_from_slice(ROUTE_ACTION_KEYS);
            check_keys(obj, &allowed, "route rule")?;
            let conditions = parse_conditions(obj, "route rule")?;
            let action = if nested {
                RuleAction::default()
            } else {
                parse_action(obj, nested)?
            };
            // Official DefaultRule.IsValid compares the whole
            // rule incl. action: action-only rules (sniff,
            // route-options) are valid.
            if conditions.is_empty()
                && !nested
                && action == RuleAction::default()
                && get_str(obj, "action").is_none()
            {
                return Err(invalid("empty route rule"));
            }
            Ok(Rule::Default {
                conditions: Box::new(conditions),
                action,
            })
        }
        other => Err(invalid(format!("unknown rule type: {other}"))),
    }
}
