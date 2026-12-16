use crate::*;
use serde_json::Value;

#[derive(Debug, Clone, Default)]
pub struct Route {
    pub rules: Vec<Rule>,
    pub final_outbound: Option<String>,
    pub default_domain_resolver: Option<DomainResolver>,
}

#[derive(Debug, Clone, Default)]
pub struct Rule {
    pub inbound: Vec<String>,
    pub network: Vec<String>,
    pub domain: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub domain_keyword: Vec<String>,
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
    HijackDns,
}

pub(crate) fn parse_route(v: &Value) -> Result<Route, ConfigError> {
    let obj = obj_of(v, "route")?;
    check_keys(obj, &["rules", "final", "default_domain_resolver"], "route")?;
    let mut route = Route {
        final_outbound: get_str(obj, "final"),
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
            route.rules.push(parse_rule(item)?);
        }
    }
    Ok(route)
}

pub(crate) fn parse_rule(v: &Value) -> Result<Rule, ConfigError> {
    let obj = obj_of(v, "route rule")?;
    check_keys(
        obj,
        &[
            "inbound",
            "network",
            "domain",
            "domain_suffix",
            "domain_keyword",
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
        Some("hijack-dns") => RuleAction::HijackDns,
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
        domain_keyword: get_str_list(obj, "domain_keyword"),
        ip_cidr: get_str_list(obj, "ip_cidr"),
        port,
        invert: get_bool(obj, "invert"),
        action,
    })
}
