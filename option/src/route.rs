//! Route options (official: `option/route.go` RouteOptions,
//! `option/rule.go` Rule/DefaultRule/LogicalRule,
//! `option/rule_action.go`).
//!
//! Deviations (explicit): geoip/geosite legacy fields, find_neighbor,
//! dhcp_lease_files, auto_detect_interface, override_android_vpn,
//! default_interface/mark/network_strategy/network_type/http_client
//! are accepted only when absent/false/empty; setting them errors
//! listing all (platform interface layer not wired). find_process is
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

#[derive(Debug, Clone, PartialEq, Default)]
pub enum RuleAction {
    Route {
        outbound: String,
    },
    #[default]
    Reject,
    HijackDns,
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
        "auto_detect_interface",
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

fn parse_action(
    obj: &serde_json::Map<String, Value>,
    nested: bool,
) -> Result<RuleAction, ConfigError> {
    let action_name = get_str(obj, "action");
    if nested && action_name.is_some() {
        return Err(invalid("nested rule must not carry an action"));
    }
    match action_name.as_deref() {
        None | Some("route") => Ok(RuleAction::Route {
            outbound: get_str(obj, "outbound")
                .ok_or_else(|| invalid("route rule missing outbound"))?,
        }),
        Some("reject") => Ok(RuleAction::Reject),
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
                    RuleAction::Reject
                } else {
                    parse_action(obj, nested)?
                },
            })
        }
        "default" => {
            let mut allowed: Vec<&str> = ROUTE_CONDITION_KEYS.to_vec();
            allowed.extend(["type", "action", "outbound"]);
            check_keys(obj, &allowed, "route rule")?;
            let conditions = parse_conditions(obj, "route rule")?;
            if conditions.is_empty() && !nested {
                return Err(invalid("empty route rule"));
            }
            Ok(Rule::Default {
                conditions: Box::new(conditions),
                action: if nested {
                    RuleAction::Reject
                } else {
                    parse_action(obj, nested)?
                },
            })
        }
        other => Err(invalid(format!("unknown rule type: {other}"))),
    }
}
