use crate::*;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Default)]
pub struct DnsOptions {
    pub servers: Vec<DnsServer>,
    pub rules: Vec<DnsRule>,
    pub final_server: Option<String>,
    pub strategy: Option<String>,
    pub timeout: Option<String>,
    pub disable_cache: bool,
    pub independent_cache: bool,
    pub cache_capacity: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct DnsServer {
    pub tag: String,
    pub kind: DnsServerKind,
}

#[derive(Debug, Clone)]
pub enum DnsServerKind {
    Udp(RemoteDns),
    Tcp(RemoteDns),
    Tls(RemoteDns),
    Https {
        remote: RemoteDns,
        path: Option<String>,
        method: Option<String>,
        headers: Vec<(String, String)>,
    },
    Local {
        detour: Option<String>,
    },
    Hosts {
        path: Vec<String>,
        predefined: Vec<(String, Vec<String>)>,
    },
    FakeIp {
        inet4_range: Option<String>,
        inet6_range: Option<String>,
    },
    /// SBR/reF1nd extension (not in official sing-box).
    Group {
        servers: Vec<String>,
    },
}

#[derive(Debug, Clone)]
pub struct RemoteDns {
    pub server: String,
    pub server_port: Option<u16>,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub tls_server_name: Option<String>,
    pub tls_insecure: bool,
}

#[derive(Debug, Clone)]
pub struct DomainResolver {
    pub server: String,
    pub strategy: Option<String>,
    pub disable_cache: bool,
    pub rewrite_ttl: Option<u32>,
}

#[derive(Debug, Clone)]
pub enum DnsRule {
    Default {
        inbound: Vec<String>,
        domain: Vec<String>,
        domain_suffix: Vec<String>,
        domain_keyword: Vec<String>,
        query_type: Vec<u16>,
        invert: bool,
        action: DnsAction,
    },
    Logical {
        mode: String,
        rules: Vec<DnsRule>,
        invert: bool,
        action: DnsAction,
    },
}

#[derive(Debug, Clone)]
pub enum DnsAction {
    Route {
        server: Option<String>,
        disable_cache: bool,
        rewrite_ttl: Option<u32>,
    },
    Reject {
        method: String,
    },
    Predefined {
        rcode: Option<u16>,
        answer: Vec<String>,
    },
}

pub(crate) fn parse_domain_resolver(v: &Value) -> Result<DomainResolver, ConfigError> {
    // option/outbound.go DomainResolveOptions: string or object form.
    if let Some(s) = v.as_str() {
        return Ok(DomainResolver {
            server: s.to_string(),
            strategy: None,
            disable_cache: false,
            rewrite_ttl: None,
        });
    }
    let obj = obj_of(v, "domain_resolver")?;
    check_keys(
        obj,
        &[
            "server",
            "timeout",
            "strategy",
            "disable_cache",
            "disable_optimistic_cache",
            "rewrite_ttl",
            "client_subnet",
        ],
        "domain_resolver",
    )?;
    if obj.contains_key("client_subnet") || get_bool(obj, "disable_optimistic_cache") {
        return Err(invalid(
            "domain_resolver: client_subnet/disable_optimistic_cache unimplemented",
        ));
    }
    Ok(DomainResolver {
        server: get_str(obj, "server").ok_or_else(|| invalid("domain_resolver missing server"))?,
        strategy: check_strategy(get_str(obj, "strategy"))?,
        disable_cache: get_bool(obj, "disable_cache"),
        rewrite_ttl: obj
            .get("rewrite_ttl")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
    })
}

pub(crate) fn check_strategy(s: Option<String>) -> Result<Option<String>, ConfigError> {
    // option/types.go DomainStrategy names.
    match s.as_deref() {
        None | Some("" | "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only") => Ok(s),
        Some(other) => Err(invalid(format!("unknown domain strategy: {other}"))),
    }
}

pub(crate) fn opt_resolver(
    obj: &Map<String, Value>,
) -> Result<Option<DomainResolver>, ConfigError> {
    match obj.get("domain_resolver") {
        Some(v) => Ok(Some(parse_domain_resolver(v)?)),
        None => Ok(None),
    }
}

pub(crate) fn parse_dns(v: &Value) -> Result<DnsOptions, ConfigError> {
    let obj = obj_of(v, "dns")?;
    check_keys(
        obj,
        &[
            "servers",
            "rules",
            "final",
            "reverse_mapping",
            "strategy",
            "timeout",
            "disable_cache",
            "disable_expire",
            "independent_cache",
            "cache_capacity",
            "optimistic",
            "client_subnet",
            "fakeip",
        ],
        "dns",
    )?;
    // option/dns.go: legacy fakeip section removed in 1.14.0.
    if obj.contains_key("fakeip") {
        return Err(invalid(
            "legacy DNS fakeip options are deprecated in sing-box 1.12.0 and removed in sing-box 1.14.0",
        ));
    }
    let mut unimpl = Vec::new();
    if get_bool(obj, "reverse_mapping") {
        unimpl.push("reverse_mapping");
    }
    if get_bool(obj, "disable_expire") {
        unimpl.push("disable_expire");
    }
    if obj.contains_key("optimistic") {
        unimpl.push("optimistic");
    }
    if obj.contains_key("client_subnet") {
        unimpl.push("client_subnet");
    }
    if !unimpl.is_empty() {
        return Err(invalid(format!(
            "dns: unimplemented fields: {}",
            unimpl.join(", ")
        )));
    }
    let mut dns = DnsOptions {
        final_server: get_str(obj, "final"),
        strategy: check_strategy(get_str(obj, "strategy"))?,
        timeout: get_str(obj, "timeout"),
        disable_cache: get_bool(obj, "disable_cache"),
        independent_cache: get_bool(obj, "independent_cache"),
        cache_capacity: obj
            .get("cache_capacity")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
        ..Default::default()
    };
    if let Some(servers) = obj.get("servers") {
        let servers = servers
            .as_array()
            .ok_or_else(|| invalid("dns.servers must be an array"))?;
        for (i, item) in servers.iter().enumerate() {
            dns.servers.push(parse_dns_server(item, i)?);
        }
    }
    if let Some(rules) = obj.get("rules") {
        let rules = rules
            .as_array()
            .ok_or_else(|| invalid("dns.rules must be an array"))?;
        for item in rules {
            dns.rules.push(parse_dns_rule(item, false)?);
        }
    }
    Ok(dns)
}

pub(crate) fn parse_remote_dns(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<RemoteDns, ConfigError> {
    let (mut tls_server_name, mut tls_insecure) = (None, false);
    if let Some(tls) = obj.get("tls") {
        let tls = obj_of(tls, "dns server tls")?;
        check_keys(
            tls,
            &["enabled", "server_name", "insecure"],
            "dns server tls",
        )
        .map_err(|e| invalid(format!("{what}: {e}")))?;
        tls_server_name = get_str(tls, "server_name");
        tls_insecure = get_bool(tls, "insecure");
    }
    Ok(RemoteDns {
        server: get_str(obj, "server").ok_or_else(|| invalid(format!("{what} missing server")))?,
        server_port: get_u16(obj, "server_port"),
        detour: get_str(obj, "detour"),
        domain_resolver: opt_resolver(obj)?,
        tls_server_name,
        tls_insecure,
    })
}

pub(crate) fn parse_dns_server(v: &Value, index: usize) -> Result<DnsServer, ConfigError> {
    let obj = obj_of(v, "dns server")?;
    let ty = get_str(obj, "type").unwrap_or_default();
    let tag = tag_of(obj, index);
    let remote_keys = [
        "type",
        "tag",
        "server",
        "server_port",
        "detour",
        "domain_resolver",
        "tls",
    ];
    let kind = match ty.as_str() {
        "" | "legacy" => {
            return Err(invalid(
                "legacy DNS server formats are deprecated in sing-box 1.12.0 and removed in sing-box 1.14.0",
            ))
        }
        "udp" => {
            check_keys(obj, &remote_keys, "udp dns server")?;
            DnsServerKind::Udp(parse_remote_dns(obj, "udp dns server")?)
        }
        "tcp" => {
            check_keys(obj, &remote_keys, "tcp dns server")?;
            DnsServerKind::Tcp(parse_remote_dns(obj, "tcp dns server")?)
        }
        "tls" => {
            check_keys(obj, &remote_keys, "tls dns server")?;
            DnsServerKind::Tls(parse_remote_dns(obj, "tls dns server")?)
        }
        "https" => {
            let mut keys = remote_keys.to_vec();
            keys.extend(["path", "method", "headers"]);
            check_keys(obj, &keys, "https dns server")?;
            let method = get_str(obj, "method");
            if let Some(m) = &method {
                if m != "POST" && m != "GET" {
                    return Err(invalid(format!("https dns server method {m} unimplemented")));
                }
            }
            let mut headers = Vec::new();
            if let Some(h) = obj.get("headers") {
                let h = obj_of(h, "https dns server headers")?;
                for (k, val) in h {
                    match val {
                        Value::String(s) => headers.push((k.clone(), s.clone())),
                        Value::Array(a) => {
                            for item in a {
                                if let Some(s) = item.as_str() {
                                    headers.push((k.clone(), s.to_string()));
                                }
                            }
                        }
                        _ => return Err(invalid("https dns server headers must be strings")),
                    }
                }
            }
            DnsServerKind::Https {
                remote: parse_remote_dns(obj, "https dns server")?,
                path: get_str(obj, "path"),
                method,
                headers,
            }
        }
        "local" => {
            check_keys(
                obj,
                &["type", "tag", "detour", "domain_resolver", "prefer_go", "neighbor_domain"],
                "local dns server",
            )?;
            if get_bool(obj, "prefer_go") || obj.contains_key("neighbor_domain") {
                return Err(invalid(
                    "local dns server: prefer_go/neighbor_domain unimplemented",
                ));
            }
            DnsServerKind::Local {
                detour: get_str(obj, "detour"),
            }
        }
        "hosts" => {
            check_keys(obj, &["type", "tag", "path", "predefined"], "hosts dns server")?;
            let mut predefined = Vec::new();
            if let Some(p) = obj.get("predefined") {
                let p = obj_of(p, "hosts predefined")?;
                for (name, addrs) in p {
                    predefined.push((name.clone(), get_str_list(
                        &serde_json::json!({"v": addrs}).as_object().unwrap().clone(),
                        "v",
                    )));
                }
            }
            DnsServerKind::Hosts {
                path: get_str_list(obj, "path"),
                predefined,
            }
        }
        "fakeip" => {
            check_keys(
                obj,
                &["type", "tag", "inet4_range", "inet6_range"],
                "fakeip dns server",
            )?;
            DnsServerKind::FakeIp {
                inet4_range: get_str(obj, "inet4_range"),
                inet6_range: get_str(obj, "inet6_range"),
            }
        }
        "group" => {
            check_keys(obj, &["type", "tag", "servers"], "group dns server")?;
            DnsServerKind::Group {
                servers: get_str_list(obj, "servers"),
            }
        }
        other => return Err(invalid(format!("unimplemented dns server type: {other}"))),
    };
    Ok(DnsServer { tag, kind })
}

pub(crate) fn query_type_code(v: &Value) -> Result<u16, ConfigError> {
    if let Some(n) = v.as_u64() {
        return u16::try_from(n).map_err(|_| invalid("query_type out of range"));
    }
    match v.as_str().unwrap_or("").to_ascii_uppercase().as_str() {
        "A" => Ok(1),
        "NS" => Ok(2),
        "CNAME" => Ok(5),
        "SOA" => Ok(6),
        "PTR" => Ok(12),
        "MX" => Ok(15),
        "TXT" => Ok(16),
        "AAAA" => Ok(28),
        "SRV" => Ok(33),
        "HTTPS" => Ok(65),
        "SVCB" => Ok(64),
        other => Err(invalid(format!("unknown query_type: {other}"))),
    }
}

pub(crate) fn rcode_code(v: &Value) -> Result<u16, ConfigError> {
    if let Some(n) = v.as_u64() {
        return u16::try_from(n).map_err(|_| invalid("rcode out of range"));
    }
    // dns/rcode.go names.
    match v.as_str().unwrap_or("").to_ascii_uppercase().as_str() {
        "NOERROR" => Ok(0),
        "FORMERR" => Ok(1),
        "SERVFAIL" => Ok(2),
        "NXDOMAIN" => Ok(3),
        "NOTIMP" => Ok(4),
        "REFUSED" => Ok(5),
        other => Err(invalid(format!("unknown rcode: {other}"))),
    }
}

pub(crate) fn parse_dns_action(
    obj: &Map<String, Value>,
    nested: bool,
) -> Result<DnsAction, ConfigError> {
    let action = get_str(obj, "action");
    if nested && action.is_some() {
        return Err(invalid("nested dns rule must not carry an action"));
    }
    match action.as_deref() {
        None | Some("route") => Ok(DnsAction::Route {
            server: get_str(obj, "server"),
            disable_cache: get_bool(obj, "disable_cache"),
            rewrite_ttl: obj
                .get("rewrite_ttl")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok()),
        }),
        Some("reject") => {
            let method = get_str(obj, "method").unwrap_or_else(|| "default".into());
            if !["default", "drop", "reply"].contains(&method.as_str()) {
                return Err(invalid(format!("unknown reject method: {method}")));
            }
            Ok(DnsAction::Reject { method })
        }
        Some("predefined") => Ok(DnsAction::Predefined {
            rcode: match obj.get("rcode") {
                Some(v) => Some(rcode_code(v)?),
                None => None,
            },
            answer: get_str_list(obj, "answer"),
        }),
        Some(other) => Err(invalid(format!("unimplemented dns rule action: {other}"))),
    }
}

pub(crate) fn parse_dns_rule(v: &Value, nested: bool) -> Result<DnsRule, ConfigError> {
    let obj = obj_of(v, "dns rule")?;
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
                    "action",
                    "server",
                    "method",
                    "rcode",
                    "answer",
                    "disable_cache",
                    "rewrite_ttl",
                ],
                "logical dns rule",
            )?;
            let mode =
                get_str(obj, "mode").ok_or_else(|| invalid("logical dns rule missing mode"))?;
            if mode != "and" && mode != "or" {
                return Err(invalid(format!("unknown logical mode: {mode}")));
            }
            let mut rules = Vec::new();
            if let Some(items) = obj.get("rules").and_then(Value::as_array) {
                for item in items {
                    rules.push(parse_dns_rule(item, true)?);
                }
            }
            if rules.is_empty() {
                return Err(invalid("logical dns rule has no rules"));
            }
            Ok(DnsRule::Logical {
                mode,
                rules,
                invert: get_bool(obj, "invert"),
                action: parse_dns_action(obj, nested)?,
            })
        }
        "default" => {
            check_keys(
                obj,
                &[
                    "type",
                    "inbound",
                    "domain",
                    "domain_suffix",
                    "domain_keyword",
                    "query_type",
                    "invert",
                    "action",
                    "server",
                    "method",
                    "rcode",
                    "answer",
                    "disable_cache",
                    "rewrite_ttl",
                ],
                "dns rule",
            )?;
            let mut query_type = Vec::new();
            match obj.get("query_type") {
                Some(Value::Array(a)) => {
                    for item in a {
                        query_type.push(query_type_code(item)?);
                    }
                }
                Some(single) => query_type.push(query_type_code(single)?),
                None => {}
            }
            let rule = DnsRule::Default {
                inbound: get_str_list(obj, "inbound"),
                domain: get_str_list(obj, "domain"),
                domain_suffix: get_str_list(obj, "domain_suffix"),
                domain_keyword: get_str_list(obj, "domain_keyword"),
                query_type,
                invert: get_bool(obj, "invert"),
                action: parse_dns_action(obj, nested)?,
            };
            if let DnsRule::Default {
                inbound,
                domain,
                domain_suffix,
                domain_keyword,
                query_type,
                ..
            } = &rule
            {
                if inbound.is_empty()
                    && domain.is_empty()
                    && domain_suffix.is_empty()
                    && domain_keyword.is_empty()
                    && query_type.is_empty()
                    && !nested
                {
                    // Official IsValid: empty default rule is invalid
                    // (option/rule_dns.go DefaultDNSRule.IsValid).
                    return Err(invalid("empty dns rule"));
                }
            }
            Ok(rule)
        }
        other => Err(invalid(format!("unknown dns rule type: {other}"))),
    }
}
