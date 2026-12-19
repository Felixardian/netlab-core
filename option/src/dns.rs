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
    /// Deprecated upstream (dns/router.go only reports it):
    /// the cache key always contains the transport tag, so
    /// this is parsed and ignored.
    pub independent_cache: bool,
    pub cache_capacity: Option<u32>,
    /// option/dns.go RawDNSOptions.reverse_mapping.
    pub reverse_mapping: bool,
    /// DNSClientOptions.disable_expire: cache entries never expire.
    pub disable_expire: bool,
    /// DNSClientOptions.optimistic (bool or {enabled, timeout}).
    pub optimistic: bool,
    pub optimistic_timeout: Option<String>,
    /// DNSClientOptions.client_subnet (EDNS ECS prefix).
    pub client_subnet: Option<String>,
    pub default_reject_rcode: Option<u16>,
    pub allow_resolver_discovery: bool,
    pub round_robin_cache: bool,
    pub min_cache_ttl: u32,
    pub max_cache_ttl: u32,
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
    /// DNS over QUIC (constant/dns.go DNSTypeQUIC, ALPN "doq",
    /// default port 853; dns/transport/quic/quic.go).
    Quic(RemoteDns),
    /// DNS over HTTP/3 (DNSTypeHTTP3, ALPN "h3", port 443;
    /// dns/transport/quic/http3.go).
    H3 {
        remote: RemoteDns,
        path: Option<String>,
        method: Option<String>,
        headers: Vec<(String, String)>,
    },
    Local {
        detour: Option<String>,
        prefer_go: bool,
        neighbor_domain: Vec<String>,
    },
    /// DHCP-discovered servers (option/dns.go
    /// DHCPDNSServerOptions: LocalDNSServerOptions + interface).
    /// Runtime: dns/transport/dhcp (DISCOVER -> OFFER DNS/search
    /// options, then UDP exchange to the discovered servers).
    Dhcp {
        interface: Option<String>,
        detour: Option<String>,
        prefer_go: bool,
        neighbor_domain: Vec<String>,
    },
    /// mDNS (MDNSDNSServerOptions: LocalDNSServerOptions +
    /// listable interface). Runtime: dns/transport/mdns
    /// (multicast query to 224.0.0.251/ff02::fb:5353 per usable
    /// interface, merged answers).
    Mdns {
        interface: Vec<String>,
        detour: Option<String>,
        prefer_go: bool,
        neighbor_domain: Vec<String>,
    },
    /// Endpoint-bound servers (tailscale/ikev2/openconnect/
    /// openvpn): modeled, exchange errors explicitly naming the
    /// endpoint dependency.
    Endpoint {
        type_name: String,
        endpoint: Option<String>,
        accept_default_resolvers: bool,
        accept_search_domain: bool,
    },
    /// systemd-resolved service (option/resolved.go
    /// ResolvedDNSServerOptions).
    Resolved {
        service: String,
        accept_default_resolvers: bool,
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

impl DnsServerKind {
    /// Official type name (`constant/dns.go`).
    pub fn type_name(&self) -> &str {
        match self {
            DnsServerKind::Udp(_) => "udp",
            DnsServerKind::Tcp(_) => "tcp",
            DnsServerKind::Tls(_) => "tls",
            DnsServerKind::Https { .. } => "https",
            DnsServerKind::Quic(_) => "quic",
            DnsServerKind::H3 { .. } => "h3",
            DnsServerKind::Local { .. } => "local",
            DnsServerKind::Dhcp { .. } => "dhcp",
            DnsServerKind::Mdns { .. } => "mdns",
            DnsServerKind::Endpoint { type_name, .. } => type_name,
            DnsServerKind::Hosts { .. } => "hosts",
            DnsServerKind::FakeIp { .. } => "fakeip",
            DnsServerKind::Group { .. } => "group",
            DnsServerKind::Resolved { .. } => "resolved",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RemoteDns {
    pub server: String,
    pub server_port: Option<u16>,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub tls_server_name: Option<String>,
    pub tls_insecure: bool,
    pub dialer: common::DialerOptions,
}

#[derive(Debug, Clone)]
pub struct DomainResolver {
    /// DNS server tag; `None` when only a strategy was given
    /// (legacy dialer `domain_strategy`, option/outbound.go:
    /// deprecated, migrated to domain resolver) — resolution then
    /// uses `route.default_domain_resolver`'s server, else the
    /// DNS final/rules.
    pub server: Option<String>,
    pub strategy: Option<String>,
    pub disable_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub timeout: Option<String>,
    pub disable_optimistic_cache: bool,
    pub client_subnet: Option<String>,
}

#[derive(Debug, Clone)]
pub enum DnsRule {
    Default {
        conditions: Box<Conditions>,
        action: DnsAction,
    },
    Logical {
        mode: String,
        rules: Vec<DnsRule>,
        invert: bool,
        action: DnsAction,
    },
}

/// AbstractDNSRouteActionOptions (option/rule_action.go).
#[derive(Debug, Clone, Default)]
pub struct DnsActionOptions {
    pub timeout: Option<String>,
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub client_subnet: Option<String>,
    pub remove_client_subnet: bool,
}

#[derive(Debug, Clone)]
pub enum DnsAction {
    Route {
        server: Option<String>,
        speculative: bool,
        options: DnsActionOptions,
    },
    /// Evaluate via a server and continue matching; the response
    /// feeds later response-based conditions and `respond`
    /// (dns/router.go launchDNSEvaluate).
    Evaluate {
        server: Option<String>,
        tag: Option<String>,
        speculative: bool,
        options: DnsActionOptions,
    },
    /// Return the evaluated response (dns/router.go).
    Respond,
    /// Non-terminal query options for later actions.
    RouteOptions { options: DnsActionOptions },
    /// option/rule_action.go DNSRejectActionOptions: method
    /// default (REFUSED reply, or `rcode` when set) / drop; the
    /// route-only `reply` method is unknown here.
    Reject {
        method: RejectMethod,
        no_drop: bool,
        rcode: Option<u16>,
    },
    Predefined {
        rcode: Option<u16>,
        answer: Vec<String>,
        ns: Vec<String>,
        extra: Vec<String>,
    },
}

pub(crate) fn parse_domain_resolver(v: &Value) -> Result<DomainResolver, ConfigError> {
    // option/outbound.go DomainResolveOptions: string or object form.
    if let Some(s) = v.as_str() {
        return Ok(DomainResolver {
            server: (!s.is_empty()).then(|| s.to_string()),
            strategy: None,
            disable_cache: false,
            rewrite_ttl: None,
            timeout: None,
            disable_optimistic_cache: false,
            client_subnet: None,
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
    let client_subnet = parse_client_subnet(obj, "domain_resolver")?;
    let timeout = get_str(obj, "timeout");
    if let Some(v) = &timeout {
        // badoption.Duration (Go time.ParseDuration): negative
        // values parse; only malformed input errors.
        if parse_signed_duration(v).is_none() {
            return Err(invalid(format!("domain_resolver: invalid timeout: {v}")));
        }
    }
    Ok(DomainResolver {
        server: Some(
            get_str(obj, "server")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| invalid("empty domain_resolver.server"))?,
        ),
        strategy: check_strategy(get_str(obj, "strategy"))?,
        disable_cache: get_bool(obj, "disable_cache"),
        rewrite_ttl: obj
            .get("rewrite_ttl")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
        timeout,
        disable_optimistic_cache: get_bool(obj, "disable_optimistic_cache"),
        client_subnet,
    })
}

pub(crate) fn check_strategy(s: Option<String>) -> Result<Option<String>, ConfigError> {
    // option/types.go DomainStrategy names; "" and "as_is" are
    // DomainStrategyAsIS (no preference).
    match s.as_deref() {
        None | Some("" | "as_is") => Ok(None),
        Some("prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only") => Ok(s),
        Some(other) => Err(invalid(format!("unknown domain strategy: {other}"))),
    }
}

/// Legacy dialer `domain_strategy` (option/outbound.go
/// AbstractDialerOptions, deprecated in 1.12: migrated to domain
/// resolver). Validated against the DomainStrategy enum even when
/// a domain_resolver is present.
pub(crate) fn legacy_domain_strategy(
    obj: &Map<String, Value>,
) -> Result<Option<String>, ConfigError> {
    check_strategy(get_str(obj, "domain_strategy"))
}

pub(crate) fn opt_resolver(
    obj: &Map<String, Value>,
) -> Result<Option<DomainResolver>, ConfigError> {
    // option/outbound.go: `domain_strategy` is the deprecated
    // predecessor of `domain_resolver.strategy`. Migration: the
    // strategy fills a resolver without one (server stays unset,
    // so the default resolver / DNS final still picks the
    // server); an explicit domain_resolver.strategy wins over
    // the legacy field.
    let legacy = legacy_domain_strategy(obj)?;
    let mut resolver = match obj.get("domain_resolver") {
        Some(v) => Some(parse_domain_resolver(v)?),
        None => None,
    };
    if let Some(strategy) = legacy {
        match &mut resolver {
            Some(resolver) => {
                if resolver.strategy.is_none() {
                    resolver.strategy = Some(strategy);
                }
            }
            None => {
                resolver = Some(DomainResolver {
                    server: None,
                    strategy: Some(strategy),
                    disable_cache: false,
                    rewrite_ttl: None,
                    timeout: None,
                    disable_optimistic_cache: false,
                    client_subnet: None,
                });
            }
        }
    }
    Ok(resolver)
}

impl DomainResolver {
    pub fn server_tag(&self) -> Option<&str> {
        self.server.as_deref().filter(|s| !s.is_empty())
    }
}

/// badoption.Prefixable client_subnet: "1.2.3.0/24" or a bare IP
/// (treated as /32 or /128 host prefix).
pub(crate) fn parse_client_subnet(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<String>, ConfigError> {
    match obj.get("client_subnet") {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => {
            let valid = if s.contains('/') {
                parse_cidr(s).is_some()
            } else {
                s.parse::<std::net::IpAddr>().is_ok()
            };
            if valid {
                Ok(Some(s.clone()))
            } else {
                Err(invalid(format!("{what}: invalid client_subnet: {s}")))
            }
        }
        Some(_) => Err(invalid(format!("{what}: invalid client_subnet"))),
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
            "default_reject_rcode",
            "allow_resolver_discovery",
            "round_robin_cache",
            "min_cache_ttl",
            "max_cache_ttl",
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
    // OptimisticDNSOptions: bool or {enabled, timeout}.
    let (optimistic, optimistic_timeout) = match obj.get("optimistic") {
        None => (false, None),
        Some(Value::Bool(enabled)) => (*enabled, None),
        Some(v) => {
            let optimistic = obj_of(v, "dns.optimistic")?;
            check_keys(optimistic, &["enabled", "timeout"], "dns.optimistic")?;
            let timeout = get_str(optimistic, "timeout");
            if let Some(t) = &timeout {
                if parse_signed_duration(t).is_none() {
                    return Err(invalid(format!("dns.optimistic: invalid timeout: {t}")));
                }
            }
            (get_bool(optimistic, "enabled"), timeout)
        }
    };
    // dns.timeout is badoption.Duration: malformed input is a
    // parse error (official unmarshal), negative parses and
    // expires immediately at exchange time; 0/unset means the
    // 10s default (constant/timeout.go DNSTimeout, applied in
    // engine dns_timeout).
    let timeout = get_str(obj, "timeout");
    if let Some(t) = &timeout {
        if parse_signed_duration(t).is_none() {
            return Err(invalid(format!("dns: invalid timeout: {t}")));
        }
    }
    // dns/router.go NewRouter: optimistic conflicts with
    // disable_cache / disable_expire are startup errors.
    if optimistic && get_bool(obj, "disable_cache") {
        return Err(invalid("`optimistic` is conflict with `disable_cache`"));
    }
    if optimistic && get_bool(obj, "disable_expire") {
        return Err(invalid("`optimistic` is conflict with `disable_expire`"));
    }
    let mut dns = DnsOptions {
        // RawDNSOptions.Final "" is unset: the first server is
        // the default (dns/transport_manager.go Create).
        final_server: get_str(obj, "final").filter(|s| !s.is_empty()),
        strategy: check_strategy(get_str(obj, "strategy"))?,
        timeout,
        disable_cache: get_bool(obj, "disable_cache"),
        independent_cache: get_bool(obj, "independent_cache"),
        cache_capacity: obj
            .get("cache_capacity")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
        reverse_mapping: get_bool(obj, "reverse_mapping"),
        disable_expire: get_bool(obj, "disable_expire"),
        optimistic,
        optimistic_timeout,
        client_subnet: parse_client_subnet(obj, "dns")?,
        default_reject_rcode: match obj.get("default_reject_rcode") {
            Some(v) => reject_rcode_code(v)?,
            None => None,
        },
        allow_resolver_discovery: get_bool(obj, "allow_resolver_discovery"),
        round_robin_cache: get_bool(obj, "round_robin_cache"),
        min_cache_ttl: obj
            .get("min_cache_ttl")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32,
        max_cache_ttl: obj
            .get("max_cache_ttl")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32,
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
        // RESIDUAL (stage-1 D5): official tls/https/quic/h3
        // servers take the full option.OutboundTLSOptions
        // (alpn, certificate*, ech, utls, reality, ...); only
        // enabled/server_name/insecure are modeled here, every
        // other sub-field errors explicitly instead of being
        // silently dropped. Full TLS sub-field support is a
        // later batch.
        check_keys(
            tls,
            &["enabled", "server_name", "insecure"],
            "dns server tls",
        )
        .map_err(|e| invalid(format!("{what}: {e}")))?;
        tls_server_name = get_str(tls, "server_name").filter(|s| !s.is_empty());
        tls_insecure = get_bool(tls, "insecure");
    }
    collect_unimpl(obj, what, &[])?;
    Ok(RemoteDns {
        // Official transports reject an empty server address at
        // startup ("invalid server address", dns/transport/*.go).
        server: get_str(obj, "server")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid(format!("{what} missing server")))?,
        // server_port 0 is unset: each transport substitutes
        // its default port (53/853/443, dns/transport/*.go).
        server_port: get_u16(obj, "server_port").filter(|port| *port != 0),
        detour: get_str(obj, "detour"),
        domain_resolver: opt_resolver(obj)?,
        tls_server_name,
        tls_insecure,
        dialer: parse_dialer_options(obj, what)?,
    })
}

/// LocalDNSServerOptions keys (option/dns.go): DialerOptions +
/// prefer_go + neighbor_domain, plus type/tag.
const LOCAL_DNS_KEYS: &[&str] = &[
    "type",
    "tag",
    "detour",
    "domain_resolver",
    "prefer_go",
    "neighbor_domain",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "bind_address_no_port",
    "protect_path",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "udp_fragment",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
    "domain_strategy",
];

/// DHCP/MDNS options add `interface` to the local keys.
const LOCAL_DNS_KEYS_WITH_INTERFACE: &[&str] = &[
    "type",
    "tag",
    "interface",
    "detour",
    "domain_resolver",
    "prefer_go",
    "neighbor_domain",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "bind_address_no_port",
    "protect_path",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "udp_fragment",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
    "domain_strategy",
];

/// Dialer socket fields embedded in LocalDNSServerOptions that
/// the dhcp/mdns transports do not honor (detour and interface
/// are modeled; the rest must error explicitly, never drop).
fn local_dialer_unimpl(obj: &Map<String, Value>) -> Result<Vec<&'static str>, ConfigError> {
    let mut extra: Vec<&'static str> = vec![
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
    ];
    if legacy_domain_strategy(obj)?.is_some() {
        extra.push("domain_strategy");
    }
    Ok(extra)
}

pub(crate) fn parse_dns_server(v: &Value, index: usize) -> Result<DnsServer, ConfigError> {
    let obj = obj_of(v, "dns server")?;
    let ty = get_str(obj, "type").unwrap_or_default();
    let tag = tag_of(obj, index);
    // Remote DNS servers embed DialerOptions (option/dns.go):
    // detour/domain_resolver plus the dialer socket fields
    // (bind_interface, network_type, routing_mark, ...) are
    // honored via parse_dialer_options into RemoteDns.dialer,
    // same keys as an outbound's dialer.
    let mut remote_keys = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "detour",
        "domain_resolver",
        "tls",
    ];
    remote_keys.extend(DIALER_EXTRA_KEYS);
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
            // Empty method/path are unset: POST and /dns-query
            // (dns/transport/https.go, quic/http3.go).
            let method = get_str(obj, "method").filter(|m| !m.is_empty());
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
                path: get_str(obj, "path").filter(|p| !p.is_empty()),
                method,
                headers,
            }
        }
        "quic" => {
            check_keys(obj, &remote_keys, "quic dns server")?;
            DnsServerKind::Quic(parse_remote_dns(obj, "quic dns server")?)
        }
        "h3" => {
            let mut keys = remote_keys.to_vec();
            keys.extend(["path", "method", "headers"]);
            check_keys(obj, &keys, "h3 dns server")?;
            // Empty method/path are unset: POST and /dns-query
            // (dns/transport/https.go, quic/http3.go).
            let method = get_str(obj, "method").filter(|m| !m.is_empty());
            if let Some(m) = &method {
                if m != "POST" && m != "GET" {
                    return Err(invalid(format!("h3 dns server method {m} unimplemented")));
                }
            }
            let mut headers = Vec::new();
            if let Some(h) = obj.get("headers") {
                let h = obj_of(h, "h3 dns server headers")?;
                for (k, val) in h {
                    match val {
                        Value::String(v) => headers.push((k.clone(), v.clone())),
                        Value::Array(a) => {
                            for item in a {
                                if let Some(v) = item.as_str() {
                                    headers.push((k.clone(), v.to_string()));
                                }
                            }
                        }
                        _ => return Err(invalid("h3 dns server headers must be strings")),
                    }
                }
            }
            DnsServerKind::H3 {
                remote: parse_remote_dns(obj, "h3 dns server")?,
                path: get_str(obj, "path").filter(|p| !p.is_empty()),
                method,
                headers,
            }
        }
        "local" => {
            check_keys(obj, LOCAL_DNS_KEYS, "local dns server")?;
            // Local server has no server address to resolve, so a
            // legacy domain_strategy cannot be honored here.
            let local_extra: &[&str] = if legacy_domain_strategy(obj)?.is_some() {
                &["domain_strategy"]
            } else {
                &[]
            };
            collect_unimpl(obj, "local dns server", local_extra)?;
            DnsServerKind::Local {
                detour: get_str(obj, "detour"),
                prefer_go: get_bool(obj, "prefer_go"),
                neighbor_domain: get_str_list(obj, "neighbor_domain"),
            }
        }
        // DHCPDNSServerOptions / MDNSDNSServerOptions embed
        // LocalDNSServerOptions (DialerOptions + prefer_go +
        // neighbor_domain) plus `interface` (single for dhcp,
        // listable for mdns). Dialer socket fields other than
        // detour error explicitly via collect_unimpl, as local.
        "dhcp" => {
            check_keys(obj, LOCAL_DNS_KEYS_WITH_INTERFACE, "dhcp dns server")?;
            collect_unimpl(obj, "dhcp dns server", &local_dialer_unimpl(obj)?)?;
            DnsServerKind::Dhcp {
                interface: get_str(obj, "interface").filter(|s| !s.is_empty()),
                detour: get_str(obj, "detour"),
                prefer_go: get_bool(obj, "prefer_go"),
                neighbor_domain: get_str_list(obj, "neighbor_domain"),
            }
        }
        "mdns" => {
            check_keys(obj, LOCAL_DNS_KEYS_WITH_INTERFACE, "mdns dns server")?;
            collect_unimpl(obj, "mdns dns server", &local_dialer_unimpl(obj)?)?;
            DnsServerKind::Mdns {
                interface: get_str_list(obj, "interface"),
                detour: get_str(obj, "detour"),
                prefer_go: get_bool(obj, "prefer_go"),
                neighbor_domain: get_str_list(obj, "neighbor_domain"),
            }
        }
        "tailscale" | "ikev2" | "openconnect" | "openvpn" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "endpoint",
                    "accept_default_resolvers",
                    "accept_search_domain",
                ],
                "endpoint dns server",
            )?;
            DnsServerKind::Endpoint {
                type_name: ty.clone(),
                endpoint: get_str(obj, "endpoint").filter(|s| !s.is_empty()),
                accept_default_resolvers: get_bool(obj, "accept_default_resolvers"),
                accept_search_domain: get_bool(obj, "accept_search_domain"),
            }
        }
        "resolved" => {
            check_keys(
                obj,
                &["type", "tag", "service", "accept_default_resolvers"],
                "resolved dns server",
            )?;
            DnsServerKind::Resolved {
                service: get_str(obj, "service").unwrap_or_default(),
                accept_default_resolvers: get_bool(obj, "accept_default_resolvers"),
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
        other => return Err(invalid(format!("unknown dns server type: {other}"))),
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

/// miekg/dns StringToRcode (RcodeToString reversed, plus the
/// NOTIMPL alias): the full name surface official accepts in
/// option/dns_record.go. Names are matched case-insensitively
/// here (official map lookup is exact-case).
fn rcode_name_code(name: &str) -> Option<u16> {
    Some(match name.to_ascii_uppercase().as_str() {
        "NOERROR" => 0,
        "FORMERR" => 1,
        "SERVFAIL" => 2,
        "NXDOMAIN" => 3,
        "NOTIMP" | "NOTIMPL" => 4,
        "REFUSED" => 5,
        "YXDOMAIN" => 6,
        "YXRRSET" => 7,
        "NXRRSET" => 8,
        "NOTAUTH" => 9,
        "NOTZONE" => 10,
        "DSOTYPENI" => 11,
        "BADSIG" => 16,
        "BADKEY" => 17,
        "BADTIME" => 18,
        "BADMODE" => 19,
        "BADNAME" => 20,
        "BADALG" => 21,
        "BADTRUNC" => 22,
        "BADCOOKIE" => 23,
        _ => return None,
    })
}

/// option/dns_record.go DNSRCode (predefined action): a name
/// or an integer. Official parses any int and the wire format
/// carries 12 bits (header low 4 + EDNS extended 8), so values
/// outside 0..=0xFFF error here instead of truncating.
pub(crate) fn rcode_code(v: &Value) -> Result<u16, ConfigError> {
    if let Some(n) = v.as_i64() {
        return u16::try_from(n)
            .ok()
            .filter(|n| *n <= 0x0fff)
            .ok_or_else(|| invalid(format!("invalid rcode: {n}")));
    }
    let name = v.as_str().unwrap_or("");
    rcode_name_code(name).ok_or_else(|| invalid(format!("unknown rcode: {name}")))
}

/// option/dns_record.go DNSRejectRCode (reject action rcode,
/// dns.default_reject_rcode): -1 and "" mean unset (fall back
/// to default_reject_rcode, then REFUSED); integers are
/// bounded to -1..=0xFFF.
pub(crate) fn reject_rcode_code(v: &Value) -> Result<Option<u16>, ConfigError> {
    if let Some(n) = v.as_i64() {
        return match n {
            -1 => Ok(None),
            0..=0x0fff => Ok(Some(n as u16)),
            _ => Err(invalid(format!("invalid rcode: {n}"))),
        };
    }
    let name = v.as_str().unwrap_or("");
    if name.is_empty() {
        return Ok(None);
    }
    rcode_name_code(name)
        .map(Some)
        .ok_or_else(|| invalid(format!("unknown rcode: {name}")))
}

fn parse_dns_action_options(obj: &Map<String, Value>) -> Result<DnsActionOptions, ConfigError> {
    let timeout = get_str(obj, "timeout");
    if let Some(v) = &timeout {
        if parse_signed_duration(v).is_none() {
            return Err(invalid(format!("dns rule action: invalid timeout: {v}")));
        }
    }
    Ok(DnsActionOptions {
        timeout,
        disable_cache: get_bool(obj, "disable_cache"),
        disable_optimistic_cache: get_bool(obj, "disable_optimistic_cache"),
        rewrite_ttl: obj
            .get("rewrite_ttl")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
        client_subnet: parse_client_subnet(obj, "dns rule action")?,
        remove_client_subnet: get_bool(obj, "remove_client_subnet"),
    })
}

pub(crate) const DNS_ACTION_KEYS: &[&str] = &[
    "action",
    "race",
    "server",
    "tag",
    "speculative",
    "timeout",
    "strategy",
    "disable_cache",
    "disable_optimistic_cache",
    "rewrite_ttl",
    "client_subnet",
    "remove_client_subnet",
    "method",
    "no_drop",
    "rcode",
    "answer",
    "ns",
    "extra",
];

pub(crate) fn parse_dns_action(
    obj: &Map<String, Value>,
    nested: bool,
) -> Result<DnsAction, ConfigError> {
    let action = get_str(obj, "action");
    if nested && action.is_some() {
        return Err(invalid("nested dns rule must not carry an action"));
    }
    if get_bool(obj, "race") {
        return Err(invalid("dns rule action: race unimplemented"));
    }
    match action.as_deref() {
        None | Some("route") => Ok(DnsAction::Route {
            // Empty server is unset: the default server answers
            // (dns/router.go validateRuleActionServers skips "").
            server: get_str(obj, "server").filter(|s| !s.is_empty()),
            speculative: get_bool(obj, "speculative"),
            options: parse_dns_action_options(obj)?,
        }),
        Some("evaluate") => Ok(DnsAction::Evaluate {
            server: get_str(obj, "server").filter(|s| !s.is_empty()),
            tag: get_str(obj, "tag").filter(|s| !s.is_empty()),
            speculative: get_bool(obj, "speculative"),
            options: parse_dns_action_options(obj)?,
        }),
        Some("respond") => Ok(DnsAction::Respond),
        Some("route-options") => {
            let options = parse_dns_action_options(obj)?;
            if options.timeout.is_none()
                && !options.disable_cache
                && !options.disable_optimistic_cache
                && options.rewrite_ttl.is_none()
                && options.client_subnet.is_none()
                && !options.remove_client_subnet
            {
                return Err(invalid("empty DNS route option action"));
            }
            Ok(DnsAction::RouteOptions { options })
        }
        Some("reject") => {
            // option/rule_action.go DNSRejectActionOptions.
            let method = match get_str(obj, "method").as_deref() {
                None | Some("" | "default") => RejectMethod::Default,
                Some("drop") => RejectMethod::Drop,
                Some(other) => {
                    return Err(invalid(format!("unknown reject method: {other}")));
                }
            };
            let no_drop = get_bool(obj, "no_drop");
            if method == RejectMethod::Drop && no_drop {
                return Err(invalid("no_drop is not available in current context"));
            }
            Ok(DnsAction::Reject {
                method,
                no_drop,
                rcode: match obj.get("rcode") {
                    Some(v) => reject_rcode_code(v)?,
                    None => None,
                },
            })
        }
        Some("predefined") => Ok(DnsAction::Predefined {
            rcode: match obj.get("rcode") {
                Some(v) => Some(rcode_code(v)?),
                None => None,
            },
            answer: get_str_list(obj, "answer"),
            ns: get_str_list(obj, "ns"),
            extra: get_str_list(obj, "extra"),
        }),
        Some(other) => Err(invalid(format!("unknown dns rule action: {other}"))),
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
                    "race",
                    "server",
                    "tag",
                    "speculative",
                    "timeout",
                    "strategy",
                    "disable_cache",
                    "disable_optimistic_cache",
                    "rewrite_ttl",
                    "client_subnet",
                    "remove_client_subnet",
                    "method",
                    "no_drop",
                    "rcode",
                    "answer",
                    "ns",
                    "extra",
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
            let mut allowed: Vec<&str> = DNS_CONDITION_KEYS.to_vec();
            allowed.extend(["type"]);
            allowed.extend_from_slice(DNS_ACTION_KEYS);
            check_keys(obj, &allowed, "dns rule")?;
            let conditions = parse_conditions(obj, "dns rule")?;
            // Official DefaultDNSRule.IsValid compares the whole
            // rule incl. action: action-only rules (evaluate,
            // route-options, respond) are valid.
            if conditions.is_empty() && !nested && get_str(obj, "action").is_none() {
                return Err(invalid("empty dns rule"));
            }
            Ok(DnsRule::Default {
                conditions: Box::new(conditions),
                action: parse_dns_action(obj, nested)?,
            })
        }
        other => Err(invalid(format!("unknown dns rule type: {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use crate::{parse, DnsAction, DnsRule, DnsServerKind};

    fn dns_of(config: &str) -> crate::DnsOptions {
        parse(config).unwrap().dns
    }

    #[test]
    fn empty_final_and_rule_server_are_unset() {
        // Stage-1 D1: "" final/server mean default, not an
        // unknown-reference error.
        let dns = dns_of(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "final":"",
                "rules":[{"domain":["example.com"],"server":""}]}}"#,
        );
        assert_eq!(dns.final_server, None);
        match &dns.rules[0] {
            DnsRule::Default { action, .. } => match action {
                DnsAction::Route { server, .. } => assert_eq!(*server, None),
                other => panic!("unexpected action {other:?}"),
            },
            other => panic!("unexpected rule {other:?}"),
        }
    }

    #[test]
    fn fakeip_default_and_multiple_fakeip_rejected() {
        // Stage-1 D2 (dns/transport_manager.go Create).
        let err = parse(
            r#"{"dns":{"servers":[{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}]}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("default server cannot be fakeip"), "{err}");
        let err = parse(
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}],
                "final":"fake"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("default server cannot be fakeip"), "{err}");
        let err = parse(
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"fakeip","tag":"f1","inet4_range":"198.18.0.0/15"},
                {"type":"fakeip","tag":"f2","inet4_range":"198.19.0.0/15"}],
                "final":"a"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("multiple fakeip server are not supported"),
            "{err}"
        );
        // One non-default fakeip server is fine.
        dns_of(
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}],
                "final":"a"}}"#,
        );
    }

    #[test]
    fn server_port_zero_is_unset() {
        // Stage-1 D3: 0 selects the transport default port.
        let dns = dns_of(
            r#"{"dns":{"servers":[
                {"type":"tls","tag":"a","server":"1.1.1.1","server_port":0},
                {"type":"udp","tag":"b","server":"1.1.1.1","server_port":5353}]}}"#,
        );
        match &dns.servers[0].kind {
            DnsServerKind::Tls(remote) => assert_eq!(remote.server_port, None),
            other => panic!("unexpected kind {other:?}"),
        }
        match &dns.servers[1].kind {
            DnsServerKind::Udp(remote) => assert_eq!(remote.server_port, Some(5353)),
            other => panic!("unexpected kind {other:?}"),
        }
    }

    #[test]
    fn https_empty_method_and_path_are_unset() {
        // Stage-1 D4: defaults POST /dns-query apply.
        let dns = dns_of(
            r#"{"dns":{"servers":[{"type":"https","tag":"a","server":"1.1.1.1",
                "method":"","path":""}]}}"#,
        );
        match &dns.servers[0].kind {
            DnsServerKind::Https { path, method, .. } => {
                assert_eq!(*path, None);
                assert_eq!(*method, None);
            }
            other => panic!("unexpected kind {other:?}"),
        }
    }

    #[test]
    fn dns_timeout_validation() {
        // Stage-1 D10: malformed errors, negative and 0 parse.
        let err = parse(r#"{"dns":{"timeout":"bogus"}}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid timeout"), "{err}");
        assert_eq!(
            dns_of(r#"{"dns":{"timeout":"-5s"}}"#).timeout.as_deref(),
            Some("-5s")
        );
        assert_eq!(
            dns_of(r#"{"dns":{"timeout":"0s"}}"#).timeout.as_deref(),
            Some("0s")
        );
        // Action timeouts follow the same duration rules.
        dns_of(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[{"domain":["example.com"],"server":"a","timeout":"-1s"}]}}"#,
        );
        assert!(parse(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[{"domain":["example.com"],"server":"a","timeout":"bogus"}]}}"#
        )
        .is_err());
    }

    #[test]
    fn optimistic_conflicts_rejected() {
        // Stage-1 D19 (dns/router.go NewRouter): optimistic
        // conflicts with disable_cache / disable_expire.
        let err = parse(r#"{"dns":{"optimistic":true,"disable_cache":true}}"#)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("`optimistic` is conflict with `disable_cache`"),
            "{err}"
        );
        let err = parse(
            r#"{"dns":{"optimistic":{"enabled":true,"timeout":"1h"},"disable_expire":true}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("`optimistic` is conflict with `disable_expire`"),
            "{err}"
        );
        // Disabled optimistic does not conflict; timeout 0 is
        // the 3-day default applied in the engine.
        dns_of(r#"{"dns":{"optimistic":false,"disable_cache":true}}"#);
        dns_of(r#"{"dns":{"optimistic":{"enabled":true,"timeout":"0s"}}}"#);
    }

    #[test]
    fn reject_rcode_surface() {
        // Stage-1 D23 (option/dns_record.go DNSRejectRCode).
        assert_eq!(
            dns_of(r#"{"dns":{"default_reject_rcode":""}}"#).default_reject_rcode,
            None
        );
        assert_eq!(
            dns_of(r#"{"dns":{"default_reject_rcode":-1}}"#).default_reject_rcode,
            None
        );
        assert_eq!(
            dns_of(r#"{"dns":{"default_reject_rcode":"BADCOOKIE"}}"#).default_reject_rcode,
            Some(23)
        );
        assert_eq!(
            dns_of(r#"{"dns":{"default_reject_rcode":4095}}"#).default_reject_rcode,
            Some(4095)
        );
        assert!(parse(r#"{"dns":{"default_reject_rcode":4096}}"#).is_err());
        assert!(parse(r#"{"dns":{"default_reject_rcode":-2}}"#).is_err());
        assert!(parse(r#"{"dns":{"default_reject_rcode":"NO_SUCH_RCODE"}}"#).is_err());
        // Full name surface on the reject action and predefined.
        let dns = dns_of(
            r#"{"dns":{"rules":[{"domain":["a.example"],"action":"reject","rcode":"YXDOMAIN"}]}}"#,
        );
        match &dns.rules[0] {
            DnsRule::Default { action, .. } => match action {
                DnsAction::Reject { rcode, .. } => assert_eq!(*rcode, Some(6)),
                other => panic!("unexpected action {other:?}"),
            },
            other => panic!("unexpected rule {other:?}"),
        }
        let dns = dns_of(
            r#"{"dns":{"rules":[{"domain":["a.example"],"action":"predefined","rcode":"NOTZONE"}]}}"#,
        );
        match &dns.rules[0] {
            DnsRule::Default { action, .. } => match action {
                DnsAction::Predefined { rcode, .. } => assert_eq!(*rcode, Some(10)),
                other => panic!("unexpected action {other:?}"),
            },
            other => panic!("unexpected rule {other:?}"),
        }
    }
}
