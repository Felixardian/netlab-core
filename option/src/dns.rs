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
    /// openvpn/sstp): queries go through the endpoint to the
    /// resolvers pushed by the VPN server. SSTP endpoint is
    /// pending a user decision, so its exchange errors
    /// explicitly naming that dependency.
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
        predefined: Vec<(String, HostsPredefined)>,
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

/// Hosts predefined value (option/dns.go
/// HostsDNSPredefinedValue): a string is either one IP
/// address or an alias domain resolved recursively; an
/// array is IP addresses only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostsPredefined {
    Addresses(Vec<String>),
    Domain(String),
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
    /// Full option.OutboundTLSOptions (option/dns.go
    /// RemoteTLSDNSServerOptions embeds
    /// OutboundTLSOptionsContainer; D5). Only the
    /// tls/https/quic/h3 transports carry it; udp/tcp have
    /// no `tls` field upstream and reject it at parse.
    pub tls: Option<TlsOptions>,
    pub dialer: common::DialerOptions,
}

impl RemoteDns {
    /// Configured `tls.server_name`, if non-empty (the DoH
    /// Host fallback in dns/transport/https.go NewHTTPS /
    /// quic/http3.go NewHTTP3 uses the TLS server name, not
    /// certificate_server_name).
    pub fn tls_server_name(&self) -> Option<&str> {
        self.tls
            .as_ref()
            .and_then(|tls| tls.server_name.as_deref())
            .filter(|name| !name.is_empty())
    }

    /// Effective client TLS options for one DNS transport
    /// (dns/transport/tls.go NewTLS, https.go NewHTTPS,
    /// quic/quic.go NewQUIC, quic/http3.go NewHTTP3):
    /// `enabled` is forced true even when the config omits
    /// `tls` or sets `enabled:false`; ALPN defaults apply
    /// only when the user configured none (https:
    /// h2+http/1.1, quic: doq, tls: none), except h3 which
    /// forces `h3` over any user ALPN (`force_alpn`).
    pub fn effective_tls(&self, default_alpn: &[&str], force_alpn: bool) -> TlsOptions {
        let mut tls = self.tls.clone().unwrap_or_default();
        tls.enabled = true;
        // common/tls std_client.go: empty server_name falls
        // back to the server address.
        if tls.server_name.as_deref() == Some("") {
            tls.server_name = None;
        }
        if force_alpn || tls.alpn.is_empty() {
            tls.alpn = default_alpn.iter().map(|proto| proto.to_string()).collect();
        }
        tls
    }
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
        /// Response-binding conditions (option/rule_dns.go
        /// RawDefaultDNSRule match_response / ip_accept_any /
        /// response_*), kept out of the shared `Conditions`
        /// because they match against an evaluated response,
        /// not the query metadata.
        response: DnsResponseMatch,
        /// DNSRuleAction.race (option/rule_action.go): a final
        /// action that commits as soon as its bound response
        /// arrives and matches, ahead of earlier armed rules.
        race: bool,
        action: DnsAction,
    },
    Logical {
        mode: String,
        rules: Vec<DnsRule>,
        invert: bool,
        race: bool,
        action: DnsAction,
    },
}

impl DnsRule {
    pub fn action(&self) -> &DnsAction {
        match self {
            DnsRule::Default { action, .. } | DnsRule::Logical { action, .. } => action,
        }
    }
    pub fn race(&self) -> bool {
        match self {
            DnsRule::Default { race, .. } | DnsRule::Logical { race, .. } => *race,
        }
    }
    /// Evaluate tags this rule binds via `match_response`
    /// (route/rule/rule_dns.go MatchResponseTags; logical rules
    /// collect their sub-rules', deduplicated).
    pub fn match_response_tags(&self) -> Vec<String> {
        let mut tags = Vec::new();
        self.collect_response_tags(&mut tags);
        tags
    }
    fn collect_response_tags(&self, tags: &mut Vec<String>) {
        match self {
            DnsRule::Default { response, .. } => {
                if let Some(Some(tag)) = &response.match_response {
                    if !tags.contains(tag) {
                        tags.push(tag.clone());
                    }
                }
            }
            DnsRule::Logical { rules, .. } => {
                for rule in rules {
                    rule.collect_response_tags(tags);
                }
            }
        }
    }
    /// Whether this rule binds the anonymous evaluated
    /// response (`match_response: true`, MatchResponseAnonymous).
    pub fn match_response_anonymous(&self) -> bool {
        match self {
            DnsRule::Default { response, .. } => {
                matches!(response.match_response, Some(None))
            }
            DnsRule::Logical { rules, .. } => rules.iter().any(DnsRule::match_response_anonymous),
        }
    }
    pub fn has_response_bindings(&self) -> bool {
        self.match_response_anonymous() || !self.match_response_tags().is_empty()
    }
}

/// Response-match fields of a default DNS rule
/// (option/rule_dns.go RawDefaultDNSRule).
#[derive(Debug, Clone, Default)]
pub struct DnsResponseMatch {
    /// `match_response`: `None` = disabled, `Some(None)` =
    /// anonymous evaluated response, `Some(Some(tag))` = the
    /// tagged evaluate result (DNSRuleMatchResponse).
    pub match_response: Option<Option<String>>,
    /// `ip_accept_any`: the bound response carries at least
    /// one address (rule_item_ip_accept_any.go).
    pub ip_accept_any: bool,
    /// option/dns_record.go DNSRCode: unbounded int, compared
    /// directly (out-of-range values simply never match).
    pub response_rcode: Option<i64>,
    /// Expected records in zone-file string form
    /// (DNSRecordOptions), matched with IsDuplicate semantics.
    pub response_answer: Vec<String>,
    pub response_ns: Vec<String>,
    pub response_extra: Vec<String>,
}

impl DnsResponseMatch {
    pub fn is_enabled(&self) -> bool {
        self.match_response.is_some()
    }
    pub fn tag(&self) -> Option<&str> {
        self.match_response.as_ref().and_then(|tag| tag.as_deref())
    }
    /// dns/router.go hasResponseMatchFields: response
    /// records only; ip_accept_any is an address-filter
    /// field (legacy-needed without match_response).
    pub fn has_response_fields(&self) -> bool {
        self.response_rcode.is_some()
            || !self.response_answer.is_empty()
            || !self.response_ns.is_empty()
            || !self.response_extra.is_empty()
    }
}

/// AbstractDNSRouteActionOptions (option/rule_action.go).
#[derive(Debug, Clone, Default)]
pub struct DnsActionOptions {
    /// AbstractDNSRouteActionOptions.strategy: applied to the
    /// raw exchange (dns/client.go strategy rejection + HTTPS
    /// hint stripping) and, in legacy mode, to Lookup family
    /// selection. `None` = as_is.
    pub strategy: Option<String>,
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
    // D5: tls/https/quic/h3 servers take the full
    // option.OutboundTLSOptions (alpn, certificate*, ech,
    // utls, reality, fragment, ...), parsed and validated by
    // the same parse_tls as outbounds; `enabled` is forced
    // true by the transports (RemoteDns::effective_tls).
    // udp/tcp reject the `tls` key in check_keys below
    // (option/dns.go RemoteDNSServerOptions has no TLS
    // container), so parse_tls never sees it for them.
    let tls = parse_tls(obj, what)?;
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
        tls,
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
    ];
    remote_keys.extend(DIALER_EXTRA_KEYS);
    // option/dns.go: only RemoteTLSDNSServerOptions
    // (tls/quic) and RemoteHTTPSDNSServerOptions
    // (https/h3) embed OutboundTLSOptionsContainer; the
    // udp/tcp RemoteDNSServerOptions has no `tls` field,
    // so it is an unknown-field decode error there.
    let mut remote_tls_keys = remote_keys.clone();
    remote_tls_keys.push("tls");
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
            check_keys(obj, &remote_tls_keys, "tls dns server")?;
            DnsServerKind::Tls(parse_remote_dns(obj, "tls dns server")?)
        }
        "https" => {
            let mut keys = remote_tls_keys.clone();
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
            check_keys(obj, &remote_tls_keys, "quic dns server")?;
            DnsServerKind::Quic(parse_remote_dns(obj, "quic dns server")?)
        }
        "h3" => {
            let mut keys = remote_tls_keys.clone();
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
        "tailscale" | "ikev2" | "openconnect" | "openvpn" | "sstp" => {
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
                for (name, value) in p {
                    // option/dns.go HostsDNSPredefinedValue
                    // UnmarshalJSON: a string is one IP or an
                    // alias domain; an array is IPs only.
                    let parsed = match value {
                        Value::String(text) => {
                            if text.parse::<std::net::IpAddr>().is_ok() {
                                HostsPredefined::Addresses(vec![text.clone()])
                            } else {
                                HostsPredefined::Domain(text.clone())
                            }
                        }
                        Value::Array(items) => {
                            let mut addresses = Vec::new();
                            for item in items {
                                match item.as_str() {
                                    Some(text)
                                        if text.parse::<std::net::IpAddr>().is_ok() =>
                                    {
                                        addresses.push(text.to_string());
                                    }
                                    _ => {
                                        return Err(invalid(
                                            "invalid predefined value: expected IP address(es) or domain name",
                                        ));
                                    }
                                }
                            }
                            HostsPredefined::Addresses(addresses)
                        }
                        _ => {
                            return Err(invalid(
                                "invalid predefined value: expected IP address(es) or domain name",
                            ));
                        }
                    };
                    predefined.push((name.clone(), parsed));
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
            let inet4_range = get_str(obj, "inet4_range").filter(|range| !range.is_empty());
            let inet6_range = get_str(obj, "inet6_range").filter(|range| !range.is_empty());
            // dns/transport/fakeip NewTransport + NewStore:
            // at least one range, each with >= 2 host bits
            // (network + reserved +1 + broadcast excluded
            // leaves at least one allocatable address).
            // Official fails at transport creation; failing
            // at parse keeps the same explicit error.
            if inet4_range.is_none() && inet6_range.is_none() {
                return Err(invalid(
                    "at least one of inet4_range or inet6_range must be set",
                ));
            }
            for (name, range, want_v6, bits) in [
                ("inet4_range", &inet4_range, false, 32u32),
                ("inet6_range", &inet6_range, true, 128u32),
            ] {
                if let Some(range) = range {
                    match parse_cidr(range) {
                        Some((_, prefix, is_v6)) if is_v6 == want_v6 => {
                            if bits - prefix < 2 {
                                return Err(invalid(format!(
                                    "{name} must have at least 2 host bits"
                                )));
                            }
                        }
                        _ => {
                            return Err(invalid(format!(
                                "invalid {name}: {range}"
                            )));
                        }
                    }
                }
            }
            DnsServerKind::FakeIp {
                inet4_range,
                inet6_range,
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
/// option/dns_record.go. The official map lookup is exact-case,
/// so a non-canonical casing ("nxdomain", "NxDomain") is an
/// unknown rcode, not a match (D23).
fn rcode_name_code(name: &str) -> Option<u16> {
    Some(match name {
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
/// Predefined action rcode (option/dns_record.go DNSRCode):
/// any int is accepted; the wire form truncates like
/// miekg/dns packing (header low 4 bits, EDNS extended byte
/// above that, so >= 0 keeps the low 12 bits and a negative
/// value keeps only the low 4).
pub(crate) fn rcode_code(v: &Value) -> Result<u16, ConfigError> {
    if let Some(n) = v.as_i64() {
        return Ok(if n >= 0 {
            (n & 0x0fff) as u16
        } else {
            (n & 0x000f) as u16
        });
    }
    let name = v.as_str().unwrap_or("");
    rcode_name_code(name).ok_or_else(|| invalid(format!("unknown rcode: {name}")))
}

/// response_rcode (DNSRCode): unbounded int kept as-is for
/// direct comparison with the response rcode.
pub(crate) fn response_rcode_code(v: &Value) -> Result<i64, ConfigError> {
    if let Some(n) = v.as_i64() {
        return Ok(n);
    }
    let name = v.as_str().unwrap_or("");
    rcode_name_code(name)
        .map(i64::from)
        .ok_or_else(|| invalid(format!("unknown rcode: {name}")))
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
    let client_subnet = parse_client_subnet(obj, "dns rule action")?;
    let remove_client_subnet = get_bool(obj, "remove_client_subnet");
    // route/rule/rule_dns.go validateDNSRuleAction.
    if remove_client_subnet && client_subnet.is_some() {
        return Err(invalid(
            "`client_subnet` and `remove_client_subnet` are mutually exclusive",
        ));
    }
    Ok(DnsActionOptions {
        strategy: check_strategy(get_str(obj, "strategy"))?,
        timeout,
        disable_cache: get_bool(obj, "disable_cache"),
        disable_optimistic_cache: get_bool(obj, "disable_optimistic_cache"),
        rewrite_ttl: obj
            .get("rewrite_ttl")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
        client_subnet,
        remove_client_subnet,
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
    // option/rule_nested.go rejectNestedDNSRuleAction:
    // key-presence based over _DNSRuleAction +
    // DNSRouteActionOptions + DNSEvaluateActionOptions
    // fields (reject/predefined-only keys excluded).
    if nested
        && [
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
        ]
        .iter()
        .any(|key| obj.contains_key(*key))
    {
        return Err(invalid("DNS rule action is not supported in nested rules"));
    }
    // Fields that only exist on route/evaluate(/route-options)
    // actions must not be silently dropped on the others
    // (option/rule_action.go action variants).
    let route_like = matches!(
        action.as_deref(),
        None | Some("route" | "evaluate" | "route-options")
    );
    if !route_like && get_bool(obj, "speculative") {
        return Err(invalid(
            "dns rule action: speculative is only available on route/evaluate actions",
        ));
    }
    if !route_like && obj.contains_key("strategy") {
        return Err(invalid(
            "dns rule action: strategy is only available on route/evaluate/route-options actions",
        ));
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
            if options.strategy.is_none()
                && options.timeout.is_none()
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

/// Parse the response-binding fields of a default DNS rule
/// (option/rule_dns.go DNSRuleMatchResponse + RawDefaultDNSRule
/// response fields). The caller strips these keys before
/// `parse_conditions`, whose shared condition set has no
/// evaluated-response state.
fn parse_dns_response_match(obj: &Map<String, Value>) -> Result<DnsResponseMatch, ConfigError> {
    let match_response = match obj.get("match_response") {
        None | Some(Value::Bool(false)) => None,
        Some(Value::Bool(true)) => Some(None),
        Some(Value::String(tag)) if !tag.is_empty() => Some(Some(tag.clone())),
        Some(Value::String(_)) => return Err(invalid("empty match_response tag")),
        Some(_) => return Err(invalid("invalid match_response value")),
    };
    let response = DnsResponseMatch {
        match_response,
        ip_accept_any: get_bool(obj, "ip_accept_any"),
        response_rcode: match obj.get("response_rcode") {
            Some(v) => Some(response_rcode_code(v)?),
            None => None,
        },
        response_answer: get_str_list(obj, "response_answer"),
        response_ns: get_str_list(obj, "response_ns"),
        response_extra: get_str_list(obj, "response_extra"),
    };
    // Unbound response/address fields are rejected by
    // dns/router.go validateLegacyDNSModeDisabledDefaultRule
    // at engine startup (validate.rs), not parse: while
    // legacy mode is on, ip_cidr/ip_is_private/ip_accept_any
    // keep their legacy address-filter meaning.
    Ok(response)
}

/// route/rule/rule_dns.go NewDNSRule + validateDNSRuleAction:
/// race needs a final action and a bound response, and cannot
/// combine with speculative on the same rule.
fn validate_dns_race(rule: &DnsRule) -> Result<(), ConfigError> {
    if !rule.race() {
        return Ok(());
    }
    match rule.action() {
        DnsAction::Route { speculative, .. } => {
            if *speculative {
                return Err(invalid(
                    "`race` and `speculative` cannot be combined on the same rule",
                ));
            }
        }
        DnsAction::Respond | DnsAction::Reject { .. } | DnsAction::Predefined { .. } => {}
        _ => return Err(invalid("`race` requires a final action")),
    }
    match rule {
        DnsRule::Default { response, .. } => {
            if !response.is_enabled() {
                return Err(invalid("`race` requires `match_response`"));
            }
        }
        DnsRule::Logical { .. } => {
            if !rule.has_response_bindings() {
                return Err(invalid("`race` requires `match_response` in sub-rules"));
            }
        }
    }
    Ok(())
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
            let rule = DnsRule::Logical {
                mode,
                rules,
                invert: get_bool(obj, "invert"),
                race: get_bool(obj, "race"),
                action: parse_dns_action(obj, nested)?,
            };
            if !nested {
                validate_dns_race(&rule)?;
            }
            Ok(rule)
        }
        "default" => {
            let mut allowed: Vec<&str> = DNS_CONDITION_KEYS.to_vec();
            allowed.extend(["type"]);
            allowed.extend_from_slice(DNS_ACTION_KEYS);
            check_keys(obj, &allowed, "dns rule")?;
            let response = parse_dns_response_match(obj)?;
            // Strip response-binding keys: parse_conditions
            // rejects them as unmatchable query conditions.
            let mut condition_obj = obj.clone();
            for key in [
                "match_response",
                "ip_accept_any",
                "response_rcode",
                "response_answer",
                "response_ns",
                "response_extra",
            ] {
                condition_obj.remove(key);
            }
            let conditions = parse_conditions(&condition_obj, "dns rule")?;
            let action = parse_dns_action(obj, nested)?;
            // Official DefaultDNSRule.IsValid (option/rule_dns.go)
            // compares the whole rule incl. action against the
            // zero value (invert exempt): a condition-less rule
            // carrying only route fields (`server`, `strategy`,
            // `speculative`, ...) is valid and matches every
            // query; only a fully default rule is "missing
            // conditions". `server: ""` / `strategy: "as_is"`
            // are zero values and do not count.
            let action_is_default = match &action {
                DnsAction::Route {
                    server,
                    speculative,
                    options,
                } => {
                    server.is_none()
                        && !speculative
                        && options.strategy.is_none()
                        && options.timeout.is_none()
                        && !options.disable_cache
                        && !options.disable_optimistic_cache
                        && options.rewrite_ttl.is_none()
                        && options.client_subnet.is_none()
                        && !options.remove_client_subnet
                }
                _ => false,
            };
            if conditions.is_empty()
                && !response.is_enabled()
                && !nested
                && action_is_default
                && !get_bool(obj, "race")
            {
                return Err(invalid("empty dns rule"));
            }
            let rule = DnsRule::Default {
                conditions: Box::new(conditions),
                response,
                race: get_bool(obj, "race"),
                action,
            };
            if !nested {
                validate_dns_race(&rule)?;
            }
            Ok(rule)
        }
        other => Err(invalid(format!("unknown dns rule type: {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use crate::{parse, DnsAction, DnsRule, DnsServerKind, HostsPredefined};

    fn dns_of(config: &str) -> crate::DnsOptions {
        parse(config).unwrap().dns
    }

    #[test]
    fn endpoint_dns_servers_parse_and_validate_refs() {
        // D27: ikev2/openconnect/openvpn/sstp endpoint-bound
        // servers parse with endpoint/accept_* fields.
        for ty in ["ikev2", "openconnect", "openvpn", "sstp"] {
            let endpoint_ty = match ty {
                "ikev2" => "ikev2-client",
                "openvpn" => "openvpn-client",
                other => other,
            };
            let extra = if ty == "ikev2" {
                r#","pre_shared_key":"k""#
            } else {
                r#","username":"u","password":"p""#
            };
            let config = format!(
                r#"{{"endpoints":[{{"type":"{endpoint_ty}","tag":"ep","server":"127.0.0.1"{extra},"on_demand":true}}],
                   "dns":{{"servers":[{{"type":"{ty}","tag":"d","endpoint":"ep",
                    "accept_default_resolvers":true,"accept_search_domain":true}}]}}}}"#
            );
            if ty == "sstp" {
                // No sstp endpoint type yet (pending decision):
                // explicit error, never silent.
                assert!(parse(&config).is_err());
                continue;
            }
            let dns = dns_of(&config);
            match &dns.servers[0].kind {
                DnsServerKind::Endpoint {
                    type_name,
                    endpoint,
                    accept_default_resolvers,
                    accept_search_domain,
                } => {
                    assert_eq!(type_name, ty);
                    assert_eq!(endpoint.as_deref(), Some("ep"));
                    assert!(*accept_default_resolvers && *accept_search_domain);
                }
                other => panic!("unexpected kind {other:?}"),
            }
        }
        // Missing/wrong-type endpoint and duplicate IKEv2 DNS
        // server per endpoint are explicit validation errors.
        let err = parse(r#"{"dns":{"servers":[{"type":"openvpn","tag":"d"}]}}"#)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("missing endpoint"), "{err}");
        let err = parse(
            r#"{"endpoints":[{"type":"openvpn-client","tag":"ep","server":"127.0.0.1"}],
                "dns":{"servers":[{"type":"ikev2","tag":"a","endpoint":"ep"},
                                  {"type":"ikev2","tag":"b","endpoint":"ep"}]}}"#,
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("not a ikev2 client endpoint"), "{err}");
        assert!(err.contains("only one ikev2 dns server"), "{err}");
        // EP2: on_demand is no longer a start problem.
        let options = parse(
            r#"{"endpoints":[{"type":"openvpn-client","tag":"ep","server":"127.0.0.1",
                "on_demand":true}]}"#,
        )
        .unwrap();
        match &options.endpoints[0].kind {
            crate::EndpointKind::OpenVpnClient(client) => {
                assert!(client.common.on_demand);
                assert!(client.common.start_problems("openvpn-client").is_empty());
            }
            other => panic!("unexpected endpoint {other:?}"),
        }
    }

    #[test]
    fn dns_server_tls_full_subfields_and_alpn_defaults() {
        // D5 (option/dns.go RemoteTLSDNSServerOptions /
        // RemoteHTTPSDNSServerOptions + dns/transport
        // tls.go/https.go/quic/quic.go/quic/http3.go): the
        // full OutboundTLSOptions parses on tls/https/quic/
        // h3, enabled is forced true, ALPN defaults apply
        // only when unset (DoT none, https h2+http/1.1,
        // quic doq) except h3 forcing h3.
        let tls_json = r#""tls":{"enabled":false,"server_name":"dns.example",
            "certificate_server_name":"cert.example","insecure":true,
            "alpn":["dot"],"min_version":"1.3","max_version":"1.3",
            "cipher_suites":["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
            "curve_preferences":["X25519"],"certificate_path":"/tmp/ca.pem",
            "client_certificate_path":"/tmp/client.pem",
            "client_key_path":"/tmp/client.key","fragment":"segment",
            "fragment_fallback_delay":"300ms","handshake_timeout":"5s",
            "ech":{"enabled":true,"query_server_name":"ech.example"},
            "utls":{"enabled":true,"fingerprint":"chrome"}}"#;
        for ty in ["tls", "https", "quic", "h3"] {
            let dns = dns_of(&format!(
                r#"{{"dns":{{"servers":[{{"type":"{ty}","tag":"a",
                    "server":"1.1.1.1",{tls_json}}}]}}}}"#
            ));
            let remote = match &dns.servers[0].kind {
                DnsServerKind::Tls(remote)
                | DnsServerKind::Https { remote, .. }
                | DnsServerKind::Quic(remote)
                | DnsServerKind::H3 { remote, .. } => remote,
                other => panic!("unexpected kind {other:?}"),
            };
            let tls = remote.tls.as_ref().expect("tls modeled");
            assert!(!tls.enabled, "{ty}: raw enabled kept at parse");
            assert_eq!(tls.server_name.as_deref(), Some("dns.example"));
            assert_eq!(tls.certificate_server_name, "cert.example");
            assert!(tls.insecure && tls.fragment && !tls.record_fragment);
            assert_eq!(tls.alpn, ["dot"]);
            assert_eq!(remote.tls_server_name(), Some("dns.example"));
            // User ALPN wins for tls/https/quic; h3 forces.
            let (default, force) = match ty {
                "tls" => (&[][..], false),
                "https" => (&["h2", "http/1.1"][..], false),
                "quic" => (&["doq"][..], false),
                _ => (&["h3"][..], true),
            };
            let effective = remote.effective_tls(default, force);
            assert!(effective.enabled, "{ty}: enabled forced");
            assert_eq!(
                effective.alpn,
                if ty == "h3" { vec!["h3"] } else { vec!["dot"] },
                "{ty} alpn"
            );
        }
        // No tls block at all: defaults per transport.
        for (ty, default, force, want) in [
            ("tls", &[][..], false, Vec::<&str>::new()),
            (
                "https",
                &["h2", "http/1.1"][..],
                false,
                vec!["h2", "http/1.1"],
            ),
            ("quic", &["doq"][..], false, vec!["doq"]),
            ("h3", &["h3"][..], true, vec!["h3"]),
        ] {
            let dns = dns_of(&format!(
                r#"{{"dns":{{"servers":[{{"type":"{ty}","tag":"a","server":"1.1.1.1"}}]}}}}"#
            ));
            let remote = match &dns.servers[0].kind {
                DnsServerKind::Tls(remote)
                | DnsServerKind::Https { remote, .. }
                | DnsServerKind::Quic(remote)
                | DnsServerKind::H3 { remote, .. } => remote,
                other => panic!("unexpected kind {other:?}"),
            };
            assert!(remote.tls.is_none());
            let effective = remote.effective_tls(default, force);
            assert!(effective.enabled, "{ty}");
            assert_eq!(effective.alpn, want, "{ty} default alpn");
        }
        // udp/tcp have no tls field upstream: explicit
        // unknown-field error, never silently dropped.
        for ty in ["udp", "tcp"] {
            let err = parse(&format!(
                r#"{{"dns":{{"servers":[{{"type":"{ty}","tag":"a","server":"1.1.1.1",
                    "tls":{{"insecure":true}}}}]}}}}"#
            ))
            .unwrap_err()
            .to_string();
            assert!(err.contains("tls"), "{ty}: {err}");
        }
        // Invalid sub-fields error through the shared
        // parse_tls validation (unknown fragment method,
        // fragment+record_fragment mutual exclusion,
        // disorder unimplemented, bad fingerprint).
        for tls in [
            r#"{"fragment":"bogus"}"#,
            r#"{"fragment":"segment","record_fragment":true}"#,
            r#"{"fragment":"disorder"}"#,
            r#"{"utls":{"enabled":true,"fingerprint":"bogus"}}"#,
            r#"{"min_version":"9.9"}"#,
        ] {
            assert!(
                parse(&format!(
                    r#"{{"dns":{{"servers":[{{"type":"tls","tag":"a",
                        "server":"1.1.1.1","tls":{tls}}}]}}}}"#
                ))
                .is_err(),
                "must reject tls {tls}"
            );
        }
        // fragment record form maps to record_fragment.
        let dns = dns_of(
            r#"{"dns":{"servers":[{"type":"https","tag":"a","server":"1.1.1.1",
                "tls":{"fragment":"record"}}]}}"#,
        );
        match &dns.servers[0].kind {
            DnsServerKind::Https { remote, .. } => {
                let tls = remote.tls.as_ref().unwrap();
                assert!(tls.record_fragment && !tls.fragment);
            }
            other => panic!("unexpected kind {other:?}"),
        }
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
    fn fakeip_default_and_multiple_fakeip_parse_ok() {
        // Stage-1 D2 (dns/transport_manager.go Create): the
        // default-server / multiple-fakeip checks run at
        // transport creation (engine startup), so parse
        // accepts these; Engine::validate_dns_startup
        // rejects them with the official texts.
        for config in [
            r#"{"dns":{"servers":[{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}]}}"#,
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}],
                "final":"fake"}}"#,
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"fakeip","tag":"f1","inet4_range":"198.18.0.0/15"},
                {"type":"fakeip","tag":"f2","inet4_range":"198.19.0.0/15"}],
                "final":"a"}}"#,
            // One non-default fakeip server is fine.
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}],
                "final":"a"}}"#,
        ] {
            parse(config).unwrap();
        }
    }

    #[test]
    fn predefined_rcode_truncates_response_rcode_unbounded() {
        // DNSRCode wire truncation (predefined) vs direct
        // comparison (response_rcode): out-of-range values
        // truncate for the former, never match for the latter.
        use super::{rcode_code, response_rcode_code};
        use serde_json::json;
        assert_eq!(rcode_code(&json!(3)).unwrap(), 3);
        assert_eq!(rcode_code(&json!(0x1003)).unwrap(), 3);
        assert_eq!(rcode_code(&json!(-1)).unwrap(), 15);
        assert_eq!(rcode_code(&json!("NXDOMAIN")).unwrap(), 3);
        assert_eq!(response_rcode_code(&json!(0x1003)).unwrap(), 0x1003);
        assert_eq!(response_rcode_code(&json!(-5)).unwrap(), -5);
    }

    #[test]
    fn rcode_names_are_case_sensitive() {
        // D23: option/dns_record.go looks names up in
        // miekg/dns StringToRcode exactly; only the canonical
        // casing (plus the NOTIMPL alias) resolves.
        use super::{rcode_code, reject_rcode_code, response_rcode_code};
        use serde_json::json;
        assert_eq!(rcode_code(&json!("NXDOMAIN")).unwrap(), 3);
        assert_eq!(rcode_code(&json!("NOTIMP")).unwrap(), 4);
        assert_eq!(rcode_code(&json!("NOTIMPL")).unwrap(), 4);
        assert_eq!(rcode_code(&json!("BADCOOKIE")).unwrap(), 23);
        for name in ["nxdomain", "NxDomain", "notimpl", "badcookie", " NXDOMAIN"] {
            let err = rcode_code(&json!(name)).unwrap_err().to_string();
            assert!(err.contains(&format!("unknown rcode: {name}")), "{err}");
            assert!(response_rcode_code(&json!(name)).is_err(), "{name}");
            assert!(reject_rcode_code(&json!(name)).is_err(), "{name}");
        }
        // Through full config parse (reject + predefined +
        // default_reject_rcode share the lookup).
        for config in [
            r#"{"dns":{"default_reject_rcode":"refused"}}"#,
            r#"{"dns":{"rules":[{"domain":["a.example"],"action":"reject","rcode":"NxDomain"}]}}"#,
            r#"{"dns":{"rules":[{"domain":["a.example"],"action":"predefined","rcode":"noerror"}]}}"#,
        ] {
            assert!(parse(config).is_err(), "{config}");
        }
        parse(r#"{"dns":{"default_reject_rcode":"REFUSED"}}"#).unwrap();
    }

    #[test]
    fn fakeip_range_validation_and_hosts_predefined_alias() {
        // Stage-1 D24 (dns/transport/fakeip NewTransport /
        // NewStore) and D26 (option/dns.go
        // HostsDNSPredefinedValue).
        let base = |server: &str| {
            format!(
                r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}},{server}],"final":"a"}}}}"#
            )
        };
        let err = parse(&base(r#"{"type":"fakeip","tag":"fake"}"#))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("at least one of inet4_range or inet6_range must be set"),
            "{err}"
        );
        for (range, want) in [
            (
                r#""inet4_range":"198.18.0.0/31""#,
                "inet4_range must have at least 2 host bits",
            ),
            (
                r#""inet6_range":"fc00::/127""#,
                "inet6_range must have at least 2 host bits",
            ),
            (r#""inet4_range":"fc00::/18""#, "invalid inet4_range"),
            (r#""inet4_range":"not-a-cidr""#, "invalid inet4_range"),
        ] {
            let err = parse(&base(&format!(
                r#"{{"type":"fakeip","tag":"fake",{range}}}"#
            )))
            .unwrap_err()
            .to_string();
            assert!(err.contains(want), "{err}");
        }
        let dns = dns_of(&base(
            r#"{"type":"hosts","tag":"h","predefined":{"alias.test":"target.test","one.test":"192.0.2.1","many.test":["192.0.2.2","2001:db8::1"]}}"#,
        ));
        match &dns.servers[1].kind {
            DnsServerKind::Hosts { predefined, .. } => {
                assert!(predefined.contains(&(
                    "alias.test".to_string(),
                    HostsPredefined::Domain("target.test".to_string())
                )));
                assert!(predefined.contains(&(
                    "one.test".to_string(),
                    HostsPredefined::Addresses(vec!["192.0.2.1".to_string()])
                )));
            }
            other => panic!("unexpected kind {other:?}"),
        }
        let err = parse(&base(
            r#"{"type":"hosts","tag":"h","predefined":{"x.test":["target.test"]}}"#,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("invalid predefined value"), "{err}");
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
    #[test]
    fn group_cannot_contain_group_or_fakeip() {
        // Stage-1 D6 (dns/transport/group.go Start).
        let err = parse(
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"group","tag":"g1","servers":["a"]},
                {"type":"group","tag":"g2","servers":["g1"]}],
                "final":"a"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("group cannot contain another group: g1"),
            "{err}"
        );
        // Self-reference is a group containing a group.
        let err = parse(
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"group","tag":"g","servers":["g"]}],
                "final":"a"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("group cannot contain another group: g"),
            "{err}"
        );
        let err = parse(
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"},
                {"type":"group","tag":"g","servers":["fake"]}],
                "final":"a"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("group cannot contain fakeip server: fake"),
            "{err}"
        );
        dns_of(
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"group","tag":"g","servers":["a"]}],
                "final":"g"}}"#,
        );
    }

    #[test]
    fn action_strategy_parsed_and_validated() {
        // Stage-1 D7 (option/rule_action.go
        // AbstractDNSRouteActionOptions.strategy).
        let dns = dns_of(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[
                    {"domain":["example.com"],"action":"route-options","strategy":"ipv4_only"},
                    {"server":"a","strategy":"prefer_ipv6"}]}}"#,
        );
        match &dns.rules[0] {
            DnsRule::Default { action, .. } => match action {
                DnsAction::RouteOptions { options } => {
                    assert_eq!(options.strategy.as_deref(), Some("ipv4_only"));
                }
                other => panic!("unexpected action {other:?}"),
            },
            other => panic!("unexpected rule {other:?}"),
        }
        match &dns.rules[1] {
            DnsRule::Default { action, .. } => match action {
                DnsAction::Route { options, .. } => {
                    assert_eq!(options.strategy.as_deref(), Some("prefer_ipv6"));
                }
                other => panic!("unexpected action {other:?}"),
            },
            other => panic!("unexpected rule {other:?}"),
        }
        // as_is is the unset strategy.
        let dns = dns_of(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[{"server":"a","strategy":"as_is"}]}}"#,
        );
        match &dns.rules[0] {
            DnsRule::Default { action, .. } => match action {
                DnsAction::Route { options, .. } => assert_eq!(options.strategy, None),
                other => panic!("unexpected action {other:?}"),
            },
            other => panic!("unexpected rule {other:?}"),
        }
        assert!(parse(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[{"server":"a","strategy":"ipv5_only"}]}}"#
        )
        .is_err());
        // Strategy/speculative on actions that do not carry
        // them error instead of being silently dropped.
        assert!(parse(
            r#"{"dns":{"rules":[{"domain":["a.example"],"action":"reject","strategy":"ipv4_only"}]}}"#
        )
        .is_err());
        assert!(parse(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[
                    {"action":"evaluate","server":"a"},
                    {"action":"respond","speculative":true}]}}"#
        )
        .is_err());
        // Condition-less route rules match everything and are
        // valid (DefaultDNSRule.IsValid compares the whole
        // rule); a fully default rule is not.
        dns_of(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[{"server":"a","speculative":true}]}}"#,
        );
        for rules in [r#"[{}]"#, r#"[{"invert":true}]"#, r#"[{"server":""}]"#] {
            let config = format!(
                r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}}],
                    "rules":{rules}}}}}"#
            );
            assert!(parse(&config).is_err(), "rules {rules}");
        }
    }

    #[test]
    fn race_and_match_response_validation() {
        // Stage-1 D12 (route/rule/rule_dns.go +
        // dns/router.go validateLegacyDNSModeDisabledRules).
        let dns = dns_of(
            r#"{"dns":{"servers":[
                    {"type":"udp","tag":"a","server":"1.1.1.1"},
                    {"type":"udp","tag":"b","server":"1.0.0.1"}],
                "final":"a",
                "rules":[
                    {"action":"evaluate","server":"a","tag":"x"},
                    {"action":"evaluate","server":"b","tag":"y","speculative":true},
                    {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
                    {"match_response":"y","action":"respond","race":true}]}}"#,
        );
        assert!(dns.rules[2].race());
        assert_eq!(dns.rules[2].match_response_tags(), vec!["x".to_string()]);
        // race without match_response / on evaluate / combined
        // with speculative.
        for rules in [
            r#"[{"action":"respond","race":true}]"#,
            r#"[{"action":"evaluate","server":"a","race":true}]"#,
            r#"[{"action":"evaluate","server":"a","tag":"x"},
                {"match_response":"x","server":"a","race":true,"speculative":true}]"#,
            r#"[{"type":"logical","mode":"and","rules":[{"domain":["a.example"]}],
                "action":"respond","race":true}]"#,
        ] {
            let config = format!(
                r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}}],
                    "final":"a","rules":{rules}}}}}"#
            );
            assert!(parse(&config).is_err(), "rules {rules}");
        }
        // Logical race binds through sub-rules.
        dns_of(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "final":"a",
                "rules":[
                    {"action":"evaluate","server":"a"},
                    {"type":"logical","mode":"and",
                     "rules":[{"match_response":true,"response_rcode":0}],
                     "action":"respond","race":true}]}}"#,
        );
        // match_response value surface.
        for bad in [r#""""#, "123", "[]"] {
            let config = format!(
                r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}}],
                    "rules":[{{"action":"evaluate","server":"a"}},
                             {{"match_response":{bad},"action":"respond"}}]}}}}"#
            );
            assert!(parse(&config).is_err(), "match_response {bad}");
        }
        // Response fields require match_response.
        assert!(parse(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[{"response_rcode":0,"action":"respond"}]}}"#
        )
        .is_err());
        // Evaluate tag integrity.
        for rules in [
            // duplicate tag
            r#"[{"action":"evaluate","server":"a","tag":"x"},
                {"action":"evaluate","server":"a","tag":"x"}]"#,
            // undefined tag
            r#"[{"match_response":"x","action":"respond"}]"#,
            // anonymous respond without evaluate
            r#"[{"action":"respond"}]"#,
            // anonymous binding with only a tagged evaluate
            r#"[{"action":"evaluate","server":"a","tag":"x"},
                {"match_response":true,"action":"respond"}]"#,
        ] {
            let config = format!(
                r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}}],
                    "final":"a","rules":{rules}}}}}"#
            );
            assert!(parse(&config).is_err(), "rules {rules}");
        }
        // Logical respond cannot bind a sub-rule tag
        // (validateLegacyDNSModeDisabledRuleTree), even though
        // the runtime could answer with the anonymous result.
        assert!(parse(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "final":"a",
                "rules":[
                    {"action":"evaluate","server":"a"},
                    {"action":"evaluate","server":"a","tag":"y"},
                    {"type":"logical","mode":"and",
                     "rules":[{"match_response":true,"response_rcode":0},
                              {"match_response":"y","response_rcode":0}],
                     "action":"respond","race":true}]}}"#
        )
        .is_err());
        // Legacy ip_cidr keeps its address-filter meaning only
        // while legacy mode is on; evaluate/respond disable it,
        // after which ip_cidr requires match_response.
        dns_of(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "final":"a",
                "rules":[{"ip_cidr":["192.0.2.0/24"],"server":"a"}]}}"#,
        );
        assert!(parse(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "final":"a",
                "rules":[
                    {"action":"evaluate","server":"a"},
                    {"ip_cidr":["192.0.2.0/24"],"action":"respond"}]}}"#
        )
        .is_err());
        // Evaluate cannot use a fakeip server.
        assert!(parse(
            r#"{"dns":{"servers":[
                    {"type":"udp","tag":"a","server":"1.1.1.1"},
                    {"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}],
                "final":"a",
                "rules":[{"action":"evaluate","server":"fake"}]}}"#
        )
        .is_err());
    }
    #[test]
    fn nested_dns_action_keys_and_ip_version_zero() {
        // D12: option/rule_nested.go key-presence rejection
        // with the exact upstream message; ip_version 0 is
        // the unset zero value.
        for key in [
            r#""action":"route""#,
            r#""race":false"#,
            r#""server":"a""#,
            r#""tag":"x""#,
            r#""speculative":false"#,
            r#""timeout":"1s""#,
            r#""strategy":"ipv4_only""#,
            r#""disable_cache":false"#,
            r#""disable_optimistic_cache":false"#,
            r#""rewrite_ttl":60"#,
            r#""client_subnet":"1.2.3.0/24""#,
            r#""remove_client_subnet":false"#,
        ] {
            let config = format!(
                r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}}],
                    "final":"a","rules":[{{"type":"logical","mode":"and",
                      "rules":[{{"domain":["x.com"],{key}}}]}}]}}}}"#
            );
            let error = parse(&config).unwrap_err().to_string();
            assert!(
                error.contains("DNS rule action is not supported in nested rules"),
                "{key}: {error}"
            );
        }
        let dns = dns_of(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "final":"a",
                "rules":[{"ip_cidr":["10.0.0.0/8"],"ip_version":0,"server":"a"}]}}"#,
        );
        let DnsRule::Default { conditions, .. } = &dns.rules[0] else {
            panic!("default rule");
        };
        assert_eq!(conditions.ip_version, None);
        assert!(parse(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[{"domain":["x.com"],"ip_version":5,"server":"a"}]}}"#
        )
        .is_err());
        // ip_accept_any alone is a legacy address filter,
        // not a parse error.
        dns_of(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "final":"a","rules":[{"ip_accept_any":true,"server":"a"}]}}"#,
        );
    }
}
