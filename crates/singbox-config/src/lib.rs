//! sing-box configuration parsing and strict validation.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Top-level structure and `DisallowUnknownFields`: `option/options.go`
//!   (`_Options`, `Options.UnmarshalJSONContext`, `checkOptions`).
//! - Outbound/inbound type names: `constant/proxy.go`.
//! - Selector/urltest fields: `option/group.go`.
//! - Socks outbound / mixed inbound fields: `option/simple.go`
//!   (`SOCKSOutboundOptions`, `HTTPMixedInboundOptions`).
//! - Direct outbound deprecated override rejection: `option/direct.go`.
//! - Listen fields: `option/inbound.go` (`ListenOptions`).
//! - Dialer/server fields: `option/outbound.go`
//!   (`DialerOptions`, `ServerOptions`).
//! - Route fields: `option/route.go` (`RouteOptions`); rule conditions and
//!   actions: `option/rule.go`, `option/rule_action.go`.
//!
//! Deviation policy: known-but-unimplemented sections/types/fields are
//! collected and reported as errors, never silently accepted. Official
//! sing-box would accept them; this is intentional until each is ported.

use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(String),
}

fn invalid(msg: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(msg.into())
}

/// Top-level keys from `option/options.go` `_Options`, plus `providers`
/// which is an SBR/reF1nd extension (not in official sing-box).
const TOP_KEYS: &[&str] = &[
    "$schema",
    "log",
    "dns",
    "ntp",
    "certificate",
    "certificate_providers",
    "http_clients",
    "network_namespaces",
    "endpoints",
    "inbounds",
    "outbounds",
    "providers",
    "route",
    "services",
    "experimental",
];

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub route: Route,
}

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
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct Outbound {
    pub tag: String,
    pub kind: OutboundKind,
}

#[derive(Debug, Clone)]
pub enum OutboundKind {
    Direct {
        detour: Option<String>,
    },
    Block,
    /// SBR extension (not in official sing-box): continue to next rule.
    Pass,
    Socks {
        server: String,
        server_port: u16,
        version: String,
        username: Option<String>,
        password: Option<String>,
        detour: Option<String>,
    },
    Selector {
        outbounds: Vec<String>,
        default: Option<String>,
        interrupt_exist_connections: bool,
    },
    UrlTest {
        outbounds: Vec<String>,
        url: Option<String>,
        interval: Option<String>,
        tolerance: Option<u16>,
        idle_timeout: Option<String>,
        interrupt_exist_connections: bool,
    },
    /// SBR extension (not in official sing-box).
    LoadBalance {
        outbounds: Vec<String>,
        strategy: Option<String>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct Route {
    pub rules: Vec<Rule>,
    pub final_outbound: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Rule {
    pub inbound: Vec<String>,
    pub network: Vec<String>,
    pub domain: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub ip_cidr: Vec<String>,
    pub port: Vec<u16>,
    pub invert: bool,
    pub action: RuleAction,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub enum RuleAction {
    Route {
        outbound: String,
    },
    #[default]
    Reject,
}

pub fn parse(input: &str) -> Result<Options, ConfigError> {
    let value: Value = serde_json::from_str(input)?;
    let obj = value
        .as_object()
        .ok_or_else(|| invalid("top level must be a JSON object"))?;
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if !TOP_KEYS.contains(&key.as_str()) {
            problems.push(format!("unknown top-level field: {key}"));
        }
    }
    // Sections known to sing-box but not yet ported: explicit error.
    for section in [
        "dns",
        "ntp",
        "certificate",
        "certificate_providers",
        "http_clients",
        "network_namespaces",
        "endpoints",
        "providers",
        "services",
        "experimental",
    ] {
        if obj.contains_key(section) {
            problems.push(format!("unimplemented top-level section: {section}"));
        }
    }
    let mut options = Options::default();
    if let Some(inbounds) = obj.get("inbounds") {
        for (i, item) in as_array(inbounds, "inbounds", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_inbound(item, i) {
                Ok(v) => options.inbounds.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(outbounds) = obj.get("outbounds") {
        for (i, item) in as_array(outbounds, "outbounds", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_outbound(item, i) {
                Ok(v) => options.outbounds.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(route) = obj.get("route") {
        match parse_route(route) {
            Ok(v) => options.route = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    validate(&options, &mut problems);
    if problems.is_empty() {
        Ok(options)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

fn as_array<'a>(v: &'a Value, name: &str, problems: &mut Vec<String>) -> Vec<&'a Value> {
    match v.as_array() {
        Some(a) => a.iter().collect(),
        None => {
            problems.push(format!("{name} must be an array"));
            Vec::new()
        }
    }
}

fn obj_of<'a>(v: &'a Value, what: &str) -> Result<&'a Map<String, Value>, ConfigError> {
    v.as_object()
        .ok_or_else(|| invalid(format!("{what} must be an object")))
}

fn check_keys(obj: &Map<String, Value>, allowed: &[&str], what: &str) -> Result<(), ConfigError> {
    let unknown: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what}: unknown/unimplemented fields: {}",
            unknown.join(", ")
        )))
    }
}

fn get_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_string)
}

fn get_u16(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    obj.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
}

fn get_bool(obj: &Map<String, Value>, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn get_str_list(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    match obj.get(key) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

fn tag_of(obj: &Map<String, Value>, index: usize) -> String {
    // Official sing-box defaults an empty tag to the index
    // (`option/options.go` checkInbounds/checkOutbounds).
    get_str(obj, "tag").unwrap_or_else(|| index.to_string())
}

fn parse_inbound(v: &Value, index: usize) -> Result<Inbound, ConfigError> {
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
            Ok(Inbound {
                tag,
                kind: InboundKind::Mixed {
                    listen: get_str(obj, "listen").unwrap_or_else(|| "127.0.0.1".into()),
                    listen_port: get_u16(obj, "listen_port").unwrap_or(0),
                    users,
                },
            })
        }
        other => Err(invalid(format!("unimplemented inbound type: {other}"))),
    }
}

fn parse_outbound(v: &Value, index: usize) -> Result<Outbound, ConfigError> {
    let obj = obj_of(v, "outbound")?;
    let ty = get_str(obj, "type").ok_or_else(|| invalid("outbound missing type"))?;
    let tag = tag_of(obj, index);
    let kind = match ty.as_str() {
        "direct" => {
            check_keys(
                obj,
                &["type", "tag", "detour", "override_address", "override_port"],
                "direct outbound",
            )?;
            // option/direct.go: deprecated override fields are rejected.
            if obj.contains_key("override_address") || obj.contains_key("override_port") {
                return Err(invalid(
                    "destination override fields in direct outbound are deprecated, use route options instead",
                ));
            }
            OutboundKind::Direct {
                detour: get_str(obj, "detour"),
            }
        }
        "block" => {
            check_keys(obj, &["type", "tag"], "block outbound")?;
            OutboundKind::Block
        }
        "pass" => {
            check_keys(obj, &["type", "tag"], "pass outbound")?;
            OutboundKind::Pass
        }
        "socks" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "detour",
                    "server",
                    "server_port",
                    "version",
                    "username",
                    "password",
                    "network",
                ],
                "socks outbound",
            )?;
            let version = get_str(obj, "version").unwrap_or_else(|| "5".into());
            if version != "5" {
                return Err(invalid(format!(
                    "socks outbound version {version} is unimplemented (only 5)"
                )));
            }
            OutboundKind::Socks {
                server: get_str(obj, "server")
                    .ok_or_else(|| invalid("socks outbound missing server"))?,
                server_port: get_u16(obj, "server_port")
                    .ok_or_else(|| invalid("socks outbound missing server_port"))?,
                version,
                username: get_str(obj, "username"),
                password: get_str(obj, "password"),
                detour: get_str(obj, "detour"),
            }
        }
        "selector" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "outbounds",
                    "default",
                    "interrupt_exist_connections",
                ],
                "selector outbound",
            )?;
            OutboundKind::Selector {
                outbounds: get_str_list(obj, "outbounds"),
                default: get_str(obj, "default"),
                interrupt_exist_connections: get_bool(obj, "interrupt_exist_connections"),
            }
        }
        "urltest" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "outbounds",
                    "url",
                    "interval",
                    "tolerance",
                    "idle_timeout",
                    "interrupt_exist_connections",
                ],
                "urltest outbound",
            )?;
            OutboundKind::UrlTest {
                outbounds: get_str_list(obj, "outbounds"),
                url: get_str(obj, "url"),
                interval: get_str(obj, "interval"),
                tolerance: get_u16(obj, "tolerance"),
                idle_timeout: get_str(obj, "idle_timeout"),
                interrupt_exist_connections: get_bool(obj, "interrupt_exist_connections"),
            }
        }
        "loadbalance" => {
            check_keys(
                obj,
                &["type", "tag", "outbounds", "strategy"],
                "loadbalance outbound",
            )?;
            OutboundKind::LoadBalance {
                outbounds: get_str_list(obj, "outbounds"),
                strategy: get_str(obj, "strategy"),
            }
        }
        other => return Err(invalid(format!("unimplemented outbound type: {other}"))),
    };
    Ok(Outbound { tag, kind })
}

fn parse_route(v: &Value) -> Result<Route, ConfigError> {
    let obj = obj_of(v, "route")?;
    check_keys(obj, &["rules", "final"], "route")?;
    let mut route = Route {
        final_outbound: get_str(obj, "final"),
        ..Default::default()
    };
    if let Some(rules) = obj.get("rules") {
        let rules = rules
            .as_array()
            .ok_or_else(|| invalid("route.rules must be an array"))?;
        for item in rules {
            route.rules.push(parse_rule(item)?);
        }
    }
    Ok(route)
}

fn parse_rule(v: &Value) -> Result<Rule, ConfigError> {
    let obj = obj_of(v, "route rule")?;
    check_keys(
        obj,
        &[
            "inbound",
            "network",
            "domain",
            "domain_suffix",
            "ip_cidr",
            "port",
            "invert",
            "action",
            "outbound",
        ],
        "route rule",
    )?;
    // option/rule_action.go: default action is "route" when outbound is set.
    let action_name = get_str(obj, "action");
    let action = match action_name.as_deref() {
        None | Some("route") => RuleAction::Route {
            outbound: get_str(obj, "outbound")
                .ok_or_else(|| invalid("route rule missing outbound"))?,
        },
        Some("reject") => RuleAction::Reject,
        Some(other) => return Err(invalid(format!("unimplemented route rule action: {other}"))),
    };
    let port = match obj.get("port") {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .into_iter()
            .collect(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|n| n.as_u64().and_then(|n| u16::try_from(n).ok()))
            .collect(),
        _ => Vec::new(),
    };
    Ok(Rule {
        inbound: get_str_list(obj, "inbound"),
        network: get_str_list(obj, "network"),
        domain: get_str_list(obj, "domain"),
        domain_suffix: get_str_list(obj, "domain_suffix"),
        ip_cidr: get_str_list(obj, "ip_cidr"),
        port,
        invert: get_bool(obj, "invert"),
        action,
    })
}

fn validate(options: &Options, problems: &mut Vec<String>) {
    let mut inbound_tags = HashSet::new();
    for inbound in &options.inbounds {
        if !inbound_tags.insert(inbound.tag.clone()) {
            problems.push(format!("duplicate inbound tag: {}", inbound.tag));
        }
    }
    let mut outbound_tags = HashSet::new();
    for outbound in &options.outbounds {
        if !outbound_tags.insert(outbound.tag.clone()) {
            problems.push(format!("duplicate outbound tag: {}", outbound.tag));
        }
    }
    let check_ref = |tag: &str, what: &str, problems: &mut Vec<String>| {
        if !outbound_tags.contains(tag) {
            problems.push(format!("{what} references unknown outbound: {tag}"));
        }
    };
    for outbound in &options.outbounds {
        match &outbound.kind {
            OutboundKind::Direct { detour } | OutboundKind::Socks { detour, .. } => {
                if let Some(d) = detour {
                    check_ref(d, "detour", problems);
                }
            }
            OutboundKind::Selector {
                outbounds, default, ..
            } => {
                if outbounds.is_empty() {
                    problems.push(format!("selector {} has no outbounds", outbound.tag));
                }
                for member in outbounds {
                    check_ref(member, "selector member", problems);
                }
                if let Some(d) = default {
                    if !outbounds.contains(d) {
                        problems.push(format!(
                            "selector {} default {d} is not a member",
                            outbound.tag
                        ));
                    }
                }
            }
            OutboundKind::UrlTest { outbounds, .. }
            | OutboundKind::LoadBalance { outbounds, .. } => {
                if outbounds.is_empty() {
                    problems.push(format!("group {} has no outbounds", outbound.tag));
                }
                for member in outbounds {
                    check_ref(member, "group member", problems);
                }
            }
            OutboundKind::Block | OutboundKind::Pass => {}
        }
    }
    if let Some(final_tag) = &options.route.final_outbound {
        check_ref(final_tag, "route final", problems);
    }
    for rule in &options.route.rules {
        for tag in &rule.inbound {
            if !inbound_tags.contains(tag) {
                problems.push(format!("rule references unknown inbound: {tag}"));
            }
        }
        if let RuleAction::Route { outbound } = &rule.action {
            check_ref(outbound, "rule outbound", problems);
        }
        for cidr in &rule.ip_cidr {
            if parse_cidr(cidr).is_none() {
                problems.push(format!("invalid ip_cidr: {cidr}"));
            }
        }
    }
}

/// Parse `addr/prefix` into (network address as u128, prefix bits, is_v6).
pub fn parse_cidr(s: &str) -> Option<(u128, u32, bool)> {
    let (addr, prefix) = s.split_once('/')?;
    let prefix: u32 = prefix.parse().ok()?;
    if let Ok(v4) = addr.parse::<std::net::Ipv4Addr>() {
        if prefix > 32 {
            return None;
        }
        Some((u32::from(v4) as u128, prefix, false))
    } else if let Ok(v6) = addr.parse::<std::net::Ipv6Addr>() {
        if prefix > 128 {
            return None;
        }
        Some((u128::from(v6), prefix, true))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_and_unimplemented_reported() {
        let err = parse(r#"{"outbounds":[{"type":"vless","tag":"a"}],"bogus":1}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unimplemented outbound type: vless"), "{err}");
        assert!(err.contains("unknown top-level field: bogus"), "{err}");
    }

    #[test]
    fn duplicate_and_dangling_refs() {
        let err = parse(
            r#"{"outbounds":[{"type":"direct","tag":"a"},{"type":"direct","tag":"a"}],
                "route":{"final":"nope"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("duplicate outbound tag: a"), "{err}");
        assert!(err.contains("unknown outbound: nope"), "{err}");
    }
}
