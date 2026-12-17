//! Route options (official: `option/route.go` RouteOptions,
//! `option/rule.go` Rule/DefaultRule/LogicalRule,
//! `option/rule_action.go`).
//!
//! Deviations (explicit): geoip/geosite legacy fields, find_neighbor,
//! dhcp_lease_files, override_android_vpn,
//! default_interface/mark/network_strategy/network_type/http_client
//! are accepted only when absent/false/empty; setting them errors
//! listing all (platform interface layer not wired for those).
//! auto_detect_interface is implemented: egress sockets go through
//! the host platform control (libbox AutoDetectInterfaceControl /
//! default-interface binding, see common::platform). find_process is
//! accepted: process conditions match host-injected metadata only.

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
}

impl Default for RuleAction {
    fn default() -> Self {
        RuleAction::Reject {
            method: RejectMethod::Default,
            no_drop: false,
        }
    }
}

pub(crate) fn parse_route(v: &Value) -> Result<Route, ConfigError> {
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
        ],
        "route",
    )?;
    let unimplemented: Vec<&str> = [
        "geoip",
        "geosite",
        "find_neighbor",
        "dhcp_lease_files",
        "override_android_vpn",
        "default_interface",
        "default_mark",
        "default_network_strategy",
        "default_network_type",
        "default_fallback_network_type",
        "default_fallback_delay",
        "default_http_client",
    ]
    .into_iter()
    .filter(|k| match obj.get(*k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Null) | None => false,
        Some(_) => true,
    })
    .collect();
    if !unimplemented.is_empty() {
        return Err(invalid(format!(
            "route: unimplemented fields: {}",
            unimplemented.join(", ")
        )));
    }
    let mut route = Route {
        final_outbound: get_str(obj, "final"),
        find_process: get_bool(obj, "find_process"),
        auto_detect_interface: get_bool(obj, "auto_detect_interface"),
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
