//! Route/DNS rule + rule-set declarations
//! (option/route.go, option/rule.go, option/rule_dns.go,
//! option/rule_set.go, option/dns.go). Sunk from option
//! (Builder convergence B7): dns/route domains consume
//! the stable types from common; option parses JSON into
//! them and re-exports the old paths. Headless-rule
//! parsing returns message text; callers wrap it.

use crate::domain_set::{AdguardSet, DomainSet, IpRanges};
use crate::{DomainResolver, HttpClientRef, RejectMethod, RouteOptionsFields, TlsOptions};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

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
    /// resolvers pushed by the VPN server (SSTP: IPCP DNS).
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
    pub fn remote_options(&self) -> Option<&RemoteDns> {
        match self {
            Self::Udp(r)
            | Self::Tcp(r)
            | Self::Tls(r)
            | Self::Quic(r)
            | Self::Https { remote: r, .. }
            | Self::H3 { remote: r, .. } => Some(r),
            _ => None,
        }
    }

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
    pub dialer: crate::DialerOptions,
}

impl RemoteDns {
    /// dns/transport_dialer.go sets DirectResolver. A route default
    /// filled in during legacy strategy migration is not explicit.
    pub fn bootstrap_resolver(&self) -> Option<&DomainResolver> {
        self.domain_resolver
            .as_ref()
            .filter(|r| r.explicit_for_detour())
    }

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
pub enum DnsRule {
    Default {
        conditions: Box<Conditions>,
        /// Original query metadata, before route-options or upstream ECS.
        query_dnssec: bool,
        query_client_subnet: Vec<QuerySubnet>,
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
        options: RouteOptionsFields,
    },
    /// Non-terminal: set route options, keep matching
    /// (option/rule_action.go RouteOptionsActionOptions).
    RouteOptions {
        options: RouteOptionsFields,
    },
    /// Bypass (option/rule_action.go BypassOptions =
    /// RouteActionOptions): with an outbound it is terminal and
    /// routes there (in TUN pre-match the flow bypasses the stack
    /// toward that outbound/endpoint); without one, normal
    /// matching continues (route/route.go matchRule) and only
    /// TUN pre-match returns PreMatchBypass.
    Bypass {
        outbound: Option<String>,
        options: RouteOptionsFields,
    },
    /// Non-terminal: sniff protocol/domain, keep matching
    /// (option/rule_action.go RouteActionSniff; common/sniff).
    Sniff {
        sniffers: Vec<String>,
        timeout: Option<String>,
    },
    /// Non-terminal: replace an IP destination with the sniffed
    /// domain, keep matching (route/route.go
    /// actionSniffOverrideDestination).
    SniffOverrideDestination,
    Reject {
        method: RejectMethod,
        no_drop: bool,
    },
    HijackDns,
    /// Non-terminal: resolve destination domain, keep matching
    /// (option/rule_action.go RouteActionResolve). route_only
    /// follows reF1nd semantics (intentional deviation from
    /// official): resolved IPs only feed later ip matching;
    /// domain proxies forward the domain, direct/bridge/flow
    /// outbounds drop the IPs and re-resolve via their own
    /// domain_resolver/inner resolver, only IPOnly outbounds
    /// dial the resolved IPs. The legacy match_only field is
    /// removed and rejected as unknown.
    Resolve {
        route_only: bool,
        server: Option<String>,
        timeout: Option<String>,
        strategy: Option<String>,
        disable_cache: bool,
        disable_optimistic_cache: bool,
        rewrite_ttl: Option<u32>,
        client_subnet: Option<String>,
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

// Parse route, collecting problems instead of aborting the
// whole section: one bad field (e.g. a rule-set
// update_interval) must not drop every rule-set definition,
// which made validation cascade into misleading
// "dns rule references unknown rule-set" errors for sets that
// are in fact defined. Salvaged rule-sets keep reference
// validation accurate; the config still fails on the real
// problem(s).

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
    /// Compact domain matcher (official succinct set) from
    /// SRS binary / compacted headless rules; matched in
    /// addition to `domain`/`domain_suffix` lists. Not a
    /// JSON field.
    pub domain_set: Option<DomainSet>,
    /// Compact AdGuard matcher (official succinct set).
    /// Not a JSON field.
    pub adguard_set: Option<AdguardSet>,
    /// Compact destination IP ranges (official IPSet).
    pub ip_ranges: IpRanges,
    /// Compact source IP ranges (official IPSet).
    pub source_ip_ranges: IpRanges,
    /// Precompiled match forms, built once by
    /// [`Conditions::precompile`] at rule construction
    /// (official rule items compile regex/CIDR/port-range
    /// at build time: rule_item_domain_regex.go,
    /// rule_item_cidr.go, rule_item_port_range.go) instead
    /// of re-parsing on every match. Derived from the list
    /// fields above, which stay the source of truth for
    /// export/metadata; `precompiled` tells the matcher
    /// the derived forms cover the lists. Not JSON fields.
    pub precompiled: bool,
    /// Compiled `domain_regex`; `None` = invalid pattern,
    /// never matches (JSON parse rejects it earlier; SRS /
    /// hand-built conditions keep the old never-match).
    pub domain_regex_compiled: Arc<[Option<regex::Regex>]>,
    pub process_path_regex_compiled: Arc<[Option<regex::Regex>]>,
    pub package_name_regex_compiled: Arc<[Option<regex::Regex>]>,
    /// Route/DNS list matcher. Preserve the configured case and leading
    /// dots. The original lists remain available for export and inspection.
    pub domain_matcher: Option<DomainSet>,
    /// `adguard_domain` lines compiled to the succinct
    /// matcher (route/DNS rules keep the list form;
    /// headless rules fold it into `adguard_set`).
    pub adguard_compiled: Option<AdguardSet>,
    pub source_port_ranges: Arc<[(u16, u16)]>,
    pub port_ranges: Arc<[(u16, u16)]>,
    /// CIDR maps folded to ranges, key order preserved.
    pub interface_address_ranges: Arc<[(String, IpRanges)]>,
    pub network_interface_address_ranges: Arc<[(String, IpRanges)]>,
    pub default_interface_address_ranges: IpRanges,
    pub dns_server_address_ranges: Arc<[(String, IpRanges)]>,
    /// `dns_search_domain` canonicalized (lowercase,
    /// trailing dot).
    pub dns_search_domain_canonical: Arc<[(String, Vec<String>)]>,
    /// `gateway_mac_address` normalized; unparseable
    /// entries dropped (they never matched).
    pub gateway_mac_normalized: Arc<[String]>,
}

impl Conditions {
    /// route/rule/rule_set.go ContainsNonIPCIDRRule: a
    /// headless rule is IP-only when only ip_cidr / IPSet /
    /// invert are set; any other condition makes it non-IP.
    /// Reset every derived precompiled form to default
    /// (the Debug-format emptiness probes below must not
    /// see derived state as a configured condition).
    fn clear_precompiled(&mut self) {
        self.precompiled = false;
        self.domain_regex_compiled = Arc::from([]);
        self.process_path_regex_compiled = Arc::from([]);
        self.package_name_regex_compiled = Arc::from([]);
        self.domain_matcher = None;
        self.adguard_compiled = None;
        self.source_port_ranges = Arc::from([]);
        self.port_ranges = Arc::from([]);
        self.interface_address_ranges = Arc::from([]);
        self.network_interface_address_ranges = Arc::from([]);
        self.default_interface_address_ranges = IpRanges::default();
        self.dns_server_address_ranges = Arc::from([]);
        self.dns_search_domain_canonical = Arc::from([]);
        self.gateway_mac_normalized = Arc::from([]);
    }

    /// Build the derived match forms from the list fields
    /// once, at rule construction. Idempotent; the list
    /// fields are kept (export/metadata read them), the
    /// matcher uses the derived forms when `precompiled`.
    /// `ip_cidr` / `source_ip_cidr` fold into the range
    /// sets here too, so route/DNS rules get the same
    /// no-parse-per-match path headless rules already had
    /// via `compact()`.
    pub fn precompile(&mut self) {
        fn compile(patterns: &[String]) -> Arc<[Option<regex::Regex>]> {
            patterns
                .iter()
                .map(|pattern| regex::Regex::new(pattern).ok())
                .collect()
        }
        fn ranges_map(map: &BTreeMap<String, Vec<String>>) -> Arc<[(String, IpRanges)]> {
            map.iter()
                .map(|(key, cidrs)| (key.clone(), IpRanges::from_cidrs(cidrs)))
                .collect()
        }
        self.domain_regex_compiled = compile(&self.domain_regex);
        self.process_path_regex_compiled = compile(&self.process_path_regex);
        self.package_name_regex_compiled = compile(&self.package_name_regex);
        self.domain_matcher = (!self.domain.is_empty() || !self.domain_suffix.is_empty())
            .then(|| DomainSet::from_domains(&self.domain, &self.domain_suffix));
        self.source_port_ranges = self
            .source_port_range
            .iter()
            .filter_map(|range| parse_port_range(range))
            .collect();
        self.port_ranges = self
            .port_range
            .iter()
            .filter_map(|range| parse_port_range(range))
            .collect();
        self.interface_address_ranges = ranges_map(&self.interface_address);
        self.network_interface_address_ranges = ranges_map(&self.network_interface_address);
        self.default_interface_address_ranges =
            IpRanges::from_cidrs(&self.default_interface_address);
        self.dns_server_address_ranges = ranges_map(&self.dns_server_address);
        self.dns_search_domain_canonical = self
            .dns_search_domain
            .iter()
            .map(|(tag, domains)| {
                (
                    tag.clone(),
                    domains
                        .iter()
                        .map(|domain| {
                            format!("{}.", domain.trim_end_matches('.').to_ascii_lowercase())
                        })
                        .collect(),
                )
            })
            .collect();
        self.adguard_compiled = if self.adguard_domain.is_empty() {
            None
        } else {
            Some(AdguardSet::from_lines(&self.adguard_domain))
        };
        self.gateway_mac_normalized = self
            .gateway_mac_address
            .iter()
            .filter_map(|mac| crate::normalize_mac_address(mac))
            .collect();
        if !self.ip_cidr.is_empty() {
            let ranges = IpRanges::from_cidrs(&self.ip_cidr);
            self.ip_ranges = self.ip_ranges.merged_with(&ranges);
        }
        if !self.source_ip_cidr.is_empty() {
            let ranges = IpRanges::from_cidrs(&self.source_ip_cidr);
            self.source_ip_ranges = self.source_ip_ranges.merged_with(&ranges);
        }
        self.precompiled = true;
    }

    pub fn has_non_ip_cidr_fields(&self) -> bool {
        let mut probe = self.clone();
        probe.ip_cidr.clear();
        probe.ip_ranges = IpRanges::default();
        probe.ip_set_present = false;
        probe.invert = false;
        // DNS-rule-only flag, never set on headless rules.
        probe.rule_set_ip_cidr_accept_empty = false;
        probe.clear_precompiled();
        format!("{probe:?}") != format!("{:?}", Conditions::default())
    }
    pub fn is_empty(&self) -> bool {
        // Avoid cloning large configured lists and rendering their Debug
        // representation merely to tell whether a condition is present.
        if !self.domain.is_empty()
            || !self.domain_suffix.is_empty()
            || !self.domain_keyword.is_empty()
            || !self.domain_regex.is_empty()
            || !self.ip_cidr.is_empty()
            || !self.source_ip_cidr.is_empty()
            || self.domain_set.is_some()
            || self.adguard_set.is_some()
        {
            return false;
        }
        let mut empty = self.clone();
        empty.invert = false;
        empty.clear_precompiled();
        format!("{empty:?}") == format!("{:?}", Conditions::default())
    }

    /// Fold list forms into compact storage (official:
    /// domain Matcher succinct set, IPSet ranges). Headless
    /// rules only; route/DNS rules keep list semantics.
    ///
    /// Boundedness batch 3: folded lists are replaced with
    /// empty vecs (`mem::take`), not `clear()`ed — a cleared
    /// inline domain list kept its whole slot allocation
    /// resident next to the succinct set it folded into.
    /// Remaining lists shrink to fit, and an already-compact
    /// precompiled rule (inline sets now compact at parse
    /// time and share one Arc with the installed copy)
    /// skips the derived-form rebuild entirely.
    pub fn compact(&mut self) {
        let foldable = !self.domain.is_empty()
            || !self.domain_suffix.is_empty()
            || !self.adguard_domain.is_empty()
            || !self.ip_cidr.is_empty()
            || !self.source_ip_cidr.is_empty();
        if !foldable && self.precompiled {
            self.shrink_lists();
            return;
        }
        if !self.domain.is_empty() || !self.domain_suffix.is_empty() {
            let mut keys = self
                .domain_set
                .as_ref()
                .map(|set| set.dump_keys())
                .unwrap_or_default();
            keys.reserve(self.domain.len() + self.domain_suffix.len());
            for suffix in &self.domain_suffix {
                if suffix.starts_with('.') {
                    keys.push(crate::domain_set::reverse_bytes(
                        format!("\r{suffix}").as_bytes(),
                    ));
                } else {
                    keys.push(crate::domain_set::reverse_bytes(
                        format!("\n{suffix}").as_bytes(),
                    ));
                }
            }
            for domain in &self.domain {
                keys.push(crate::domain_set::reverse_bytes(domain.as_bytes()));
            }
            self.domain_set = Some(DomainSet::from_keys(keys));
            drop(std::mem::take(&mut self.domain));
            drop(std::mem::take(&mut self.domain_suffix));
        }
        if !self.adguard_domain.is_empty() {
            let lines = std::mem::take(&mut self.adguard_domain);
            self.adguard_set = Some(match self.adguard_set.take() {
                Some(set) => set.merged_with_lines(&lines),
                None => AdguardSet::from_lines(&lines),
            });
        }
        if !self.ip_cidr.is_empty() {
            let cidrs = std::mem::take(&mut self.ip_cidr);
            let ranges = IpRanges::from_cidrs(&cidrs);
            self.ip_ranges = self.ip_ranges.merged_with(&ranges);
        }
        if !self.source_ip_cidr.is_empty() {
            let cidrs = std::mem::take(&mut self.source_ip_cidr);
            let ranges = IpRanges::from_cidrs(&cidrs);
            self.source_ip_ranges = self.source_ip_ranges.merged_with(&ranges);
        }
        // Rebuild derived forms from what remains (folded
        // lists are empty now, so no stale suffix/regex
        // form survives the fold).
        self.precompile();
        self.shrink_lists();
    }

    /// Return list growth slack on a resident rule
    /// (push-built SRS/JSON lists sit at up to ~2x).
    fn shrink_lists(&mut self) {
        for values in [
            &mut self.inbound,
            &mut self.network,
            &mut self.auth_user,
            &mut self.protocol,
            &mut self.client,
            &mut self.domain,
            &mut self.domain_suffix,
            &mut self.domain_keyword,
            &mut self.domain_regex,
            &mut self.source_ip_cidr,
            &mut self.ip_cidr,
            &mut self.source_port_range,
            &mut self.port_range,
            &mut self.process_name,
            &mut self.process_path,
            &mut self.process_path_regex,
            &mut self.package_name,
            &mut self.package_name_regex,
            &mut self.user,
            &mut self.clash_mode,
            &mut self.network_type,
            &mut self.wifi_ssid,
            &mut self.wifi_bssid,
            &mut self.gateway_mac_address,
            &mut self.source_mac_address,
            &mut self.source_hostname,
            &mut self.rule_set,
            &mut self.adguard_domain,
            &mut self.default_interface_address,
            &mut self.preferred_by,
            &mut self.geoip,
            &mut self.geosite,
            &mut self.source_geoip,
        ] {
            values.shrink_to_fit();
            for value in values.iter_mut() {
                value.shrink_to_fit();
            }
        }
        self.source_port.shrink_to_fit();
        self.port.shrink_to_fit();
        self.user_id.shrink_to_fit();
        self.query_type.shrink_to_fit();
    }

    /// True when `compact()` would change anything (a
    /// foldable list remains, or derived forms are not
    /// built yet). Lets install share an already-compact
    /// Arc instead of cloning it to compact the copy.
    pub fn needs_compact(&self) -> bool {
        !self.precompiled
            || !self.domain.is_empty()
            || !self.domain_suffix.is_empty()
            || !self.adguard_domain.is_empty()
            || !self.ip_cidr.is_empty()
            || !self.source_ip_cidr.is_empty()
    }

    /// (domain, domain_suffix) including compact set
    /// (decompile/export only).
    pub fn domain_lists(&self) -> (Vec<String>, Vec<String>) {
        let (mut domains, mut suffixes) = self
            .domain_set
            .as_ref()
            .map(|set| set.dump_domains())
            .unwrap_or_default();
        domains.extend(self.domain.iter().cloned());
        suffixes.extend(self.domain_suffix.iter().cloned());
        domains.sort();
        domains.dedup();
        suffixes.sort();
        suffixes.dedup();
        (domains, suffixes)
    }

    pub fn ip_cidr_list(&self) -> Vec<String> {
        let mut out = self.ip_ranges.to_cidrs();
        out.extend(self.ip_cidr.iter().cloned());
        out.sort();
        out.dedup();
        out
    }

    pub fn source_ip_cidr_list(&self) -> Vec<String> {
        let mut out = self.source_ip_ranges.to_cidrs();
        out.extend(self.source_ip_cidr.iter().cloned());
        out.sort();
        out.dedup();
        out
    }

    /// AdGuard rule lines including compact set
    /// (decompile/export only).
    pub fn adguard_lines(&self) -> Vec<String> {
        let mut out = self
            .adguard_set
            .as_ref()
            .map(|set| set.dump_lines())
            .unwrap_or_default();
        out.extend(self.adguard_domain.iter().cloned());
        out
    }
}

// -- Resident-memory estimates (service.memoryStats) --
//
// Methodology, shared by every `*Estimate` figure the
// kernel reports: heap payload capacities (string/vec
// capacities, compact-set bitmap capacities, Arc slice
// payloads + headers) plus inline struct and vec-slot
// sizes. Compiled-regex programs are estimated by the
// calibrated per-pattern allowance in
// `regex_program_estimate` (the regex crate exposes no
// program size). Allocator rounding and hash/BTree node
// overhead are excluded, so the figures are lower-bound
// estimates of the named structures, not process RSS.
// They are computed from the live structures on each
// call; no counters are maintained. Compact sets shared
// between rule-sets (interned Arcs) are counted once via
// the dedup estimate entry points.

fn string_heap(value: &String) -> usize {
    value.capacity()
}

fn opt_string_heap(value: &Option<String>) -> usize {
    value.as_ref().map_or(0, string_heap)
}

fn string_vec_estimate(values: &Vec<String>) -> usize {
    values.capacity() * std::mem::size_of::<String>()
        + values.iter().map(string_heap).sum::<usize>()
}

fn vec_estimate<T>(values: &Vec<T>) -> usize {
    values.capacity() * std::mem::size_of::<T>()
}

fn string_map_estimate(map: &BTreeMap<String, Vec<String>>) -> usize {
    map.iter()
        .map(|(key, values)| {
            std::mem::size_of::<(String, Vec<String>)>()
                + string_heap(key)
                + string_vec_estimate(values)
        })
        .sum()
}

fn arc_string_slice_estimate(values: &Arc<[String]>) -> usize {
    // Arc header + exact-length slice payload + strings.
    16 + values.len() * std::mem::size_of::<String>()
        + values.iter().map(string_heap).sum::<usize>()
}

/// Calibrated compiled-regex allowance: the regex crate
/// does not expose its program size, and counting only
/// the pattern text understated a compiled pattern by an
/// order of magnitude. A compiled `Regex` holds the
/// pattern copy plus Thompson NFA / lazy DFA structures
/// that grow with pattern complexity; 512 bytes base +
/// 16 bytes per pattern byte tracks typical rule-set
/// patterns (short anchored domain regexes compile to
/// roughly 0.5-2KiB) as a lower-bound allowance.
fn regex_program_estimate(pattern_len: usize) -> usize {
    512 + pattern_len * 16
}

fn arc_regex_slice_estimate(values: &Arc<[Option<regex::Regex>]>) -> usize {
    16 + values.len() * std::mem::size_of::<Option<regex::Regex>>()
        + values
            .iter()
            .flatten()
            .map(|regex| regex_program_estimate(regex.as_str().len()))
            .sum::<usize>()
}

fn arc_ranges_map_estimate(values: &Arc<[(String, IpRanges)]>) -> usize {
    values.len() * std::mem::size_of::<(String, IpRanges)>()
        + values
            .iter()
            .map(|(key, ranges)| string_heap(key) + ranges.memory_bytes())
            .sum::<usize>()
}

impl Conditions {
    /// Compact matcher storage only (official succinct
    /// domain set + AdGuard set + IP range sets, including
    /// the precompiled interface/DNS-server range maps):
    /// the `ruleSetBytesEstimate` component for headless
    /// rules. List forms folded into these by `compact()`
    /// are empty and counted in the program estimate.
    pub fn compact_memory_bytes_estimate(&self) -> usize {
        self.compact_memory_bytes_estimate_dedup(&mut HashSet::new())
    }

    /// Compact estimate counting each shared (interned)
    /// allocation once across a whole rule-set table:
    /// `seen` carries allocation identities between
    /// calls, so identical sets under several tags report
    /// their one resident copy, not one per tag.
    pub fn compact_memory_bytes_estimate_dedup(&self, seen: &mut HashSet<usize>) -> usize {
        fn once(seen: &mut HashSet<usize>, id: usize, bytes: usize) -> usize {
            if seen.insert(id) {
                bytes
            } else {
                0
            }
        }
        fn ranges_once(seen: &mut HashSet<usize>, ranges: &IpRanges) -> usize {
            let (v4, v6) = ranges.allocation_ids();
            once(seen, v4, ranges.v4_memory_bytes()) + once(seen, v6, ranges.v6_memory_bytes())
        }
        self.domain_set
            .as_ref()
            .map_or(0, |set| once(seen, set.allocation_id(), set.memory_bytes()))
            + self
                .adguard_set
                .as_ref()
                .map_or(0, |set| once(seen, set.allocation_id(), set.memory_bytes()))
            + ranges_once(seen, &self.ip_ranges)
            + ranges_once(seen, &self.source_ip_ranges)
            + arc_ranges_map_estimate(&self.interface_address_ranges)
            + arc_ranges_map_estimate(&self.network_interface_address_ranges)
            + ranges_once(seen, &self.default_interface_address_ranges)
            + arc_ranges_map_estimate(&self.dns_server_address_ranges)
    }

    /// Everything except the compact storage above: the
    /// struct itself, condition list heap and the derived
    /// precompiled forms (domain matchers, port ranges,
    /// canonical search domains, regex patterns). With
    /// `include_compact`, the compact storage is added
    /// (route/DNS rules, whose compact forms are not
    /// reported separately).
    pub fn program_memory_bytes_estimate(&self, include_compact: bool) -> usize {
        let mut total = std::mem::size_of::<Conditions>();
        for values in [
            &self.inbound,
            &self.network,
            &self.auth_user,
            &self.protocol,
            &self.client,
            &self.domain,
            &self.domain_suffix,
            &self.domain_keyword,
            &self.domain_regex,
            &self.source_ip_cidr,
            &self.ip_cidr,
            &self.source_port_range,
            &self.port_range,
            &self.process_name,
            &self.process_path,
            &self.process_path_regex,
            &self.package_name,
            &self.package_name_regex,
            &self.user,
            &self.clash_mode,
            &self.network_type,
            &self.wifi_ssid,
            &self.wifi_bssid,
            &self.gateway_mac_address,
            &self.source_mac_address,
            &self.source_hostname,
            &self.rule_set,
            &self.adguard_domain,
            &self.default_interface_address,
            &self.preferred_by,
            &self.geoip,
            &self.geosite,
            &self.source_geoip,
        ] {
            total += string_vec_estimate(values);
        }
        total += vec_estimate(&self.source_port)
            + vec_estimate(&self.port)
            + vec_estimate(&self.user_id)
            + vec_estimate(&self.query_type)
            + opt_string_heap(&self.domain_match_strategy)
            + string_map_estimate(&self.interface_address)
            + string_map_estimate(&self.network_interface_address)
            + string_map_estimate(&self.dns_server_address)
            + string_map_estimate(&self.dns_search_domain)
            + arc_regex_slice_estimate(&self.domain_regex_compiled)
            + arc_regex_slice_estimate(&self.process_path_regex_compiled)
            + arc_regex_slice_estimate(&self.package_name_regex_compiled)
            + self
                .domain_matcher
                .as_ref()
                .map_or(0, DomainSet::memory_bytes)
            + self
                .adguard_compiled
                .as_ref()
                .map_or(0, |set| set.memory_bytes())
            + arc_string_slice_estimate(&self.gateway_mac_normalized)
            + self.source_port_ranges.len() * std::mem::size_of::<(u16, u16)>()
            + self.port_ranges.len() * std::mem::size_of::<(u16, u16)>()
            + self.dns_search_domain_canonical.len() * std::mem::size_of::<(String, Vec<String>)>()
            + self
                .dns_search_domain_canonical
                .iter()
                .map(|(key, values)| string_heap(key) + string_vec_estimate(values))
                .sum::<usize>();
        if include_compact {
            total += self.compact_memory_bytes_estimate();
        }
        total
    }
}

fn route_options_heap(options: &RouteOptionsFields) -> usize {
    opt_string_heap(&options.override_address)
        + opt_string_heap(&options.network_strategy)
        + opt_string_heap(&options.tls_spoof)
        + opt_string_heap(&options.tls_spoof_method)
}

fn rule_action_estimate(action: &RuleAction) -> usize {
    let heap = match action {
        RuleAction::Route { outbound, options } => {
            string_heap(outbound) + route_options_heap(options)
        }
        RuleAction::RouteOptions { options } => route_options_heap(options),
        RuleAction::Bypass { outbound, options } => {
            opt_string_heap(outbound) + route_options_heap(options)
        }
        RuleAction::Sniff { sniffers, timeout } => {
            string_vec_estimate(sniffers) + opt_string_heap(timeout)
        }
        RuleAction::Resolve {
            server,
            timeout,
            strategy,
            client_subnet,
            ..
        } => {
            opt_string_heap(server)
                + opt_string_heap(timeout)
                + opt_string_heap(strategy)
                + opt_string_heap(client_subnet)
        }
        RuleAction::SniffOverrideDestination
        | RuleAction::Reject { .. }
        | RuleAction::HijackDns => 0,
    };
    std::mem::size_of::<RuleAction>() + heap
}

impl Rule {
    /// Program estimate including compact forms (route
    /// rules have no separate compact figure).
    pub fn program_memory_bytes_estimate(&self) -> usize {
        match self {
            Rule::Default { conditions, action } => {
                conditions.program_memory_bytes_estimate(true) + rule_action_estimate(action)
            }
            Rule::Logical {
                mode,
                rules,
                action,
                ..
            } => {
                string_heap(mode)
                    + rules.capacity() * std::mem::size_of::<Rule>()
                    + rules
                        .iter()
                        .map(Rule::program_memory_bytes_estimate)
                        .sum::<usize>()
                    + rule_action_estimate(action)
            }
        }
    }
}

fn dns_action_options_heap(options: &DnsActionOptions) -> usize {
    opt_string_heap(&options.strategy)
        + opt_string_heap(&options.timeout)
        + opt_string_heap(&options.client_subnet)
}

fn dns_action_estimate(action: &DnsAction) -> usize {
    let heap = match action {
        DnsAction::Route {
            server, options, ..
        } => opt_string_heap(server) + dns_action_options_heap(options),
        DnsAction::Evaluate {
            server,
            tag,
            options,
            ..
        } => opt_string_heap(server) + opt_string_heap(tag) + dns_action_options_heap(options),
        DnsAction::RouteOptions { options } => dns_action_options_heap(options),
        DnsAction::Predefined {
            answer, ns, extra, ..
        } => string_vec_estimate(answer) + string_vec_estimate(ns) + string_vec_estimate(extra),
        DnsAction::Respond | DnsAction::Reject { .. } => 0,
    };
    std::mem::size_of::<DnsAction>() + heap
}

/// A DNS ECS match compares whole prefixes, including the source
/// prefix length. An address-only rule denotes a host prefix.
#[derive(Debug, Clone, Copy)]
pub struct QuerySubnet {
    address: u128,
    prefix: u32,
    v6: bool,
}

impl QuerySubnet {
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix, v6) = if text.contains('/') {
            crate::parse_cidr(text)?
        } else {
            match text.parse().ok()? {
                std::net::IpAddr::V4(ip) => (u128::from(u32::from(ip)), 32, false),
                std::net::IpAddr::V6(ip) => (u128::from(ip), 128, true),
            }
        };
        Some(Self {
            address,
            prefix,
            v6,
        })
    }

    pub fn contains(self, query: Self) -> bool {
        if self.v6 != query.v6 || self.prefix > query.prefix {
            return false;
        }
        let bits = if self.v6 { 128 } else { 32 };
        self.prefix == 0 || (self.address ^ query.address) >> (bits - self.prefix) == 0
    }
}

impl DnsRule {
    /// Program estimate including compact forms (DNS rules
    /// have no separate compact figure).
    pub fn program_memory_bytes_estimate(&self) -> usize {
        match self {
            DnsRule::Default {
                conditions,
                query_client_subnet,
                response,
                action,
                ..
            } => {
                conditions.program_memory_bytes_estimate(true)
                    + vec_estimate(query_client_subnet)
                    + std::mem::size_of::<DnsResponseMatch>()
                    + response
                        .match_response
                        .as_ref()
                        .and_then(|tag| tag.as_ref())
                        .map_or(0, string_heap)
                    + string_vec_estimate(&response.response_answer)
                    + string_vec_estimate(&response.response_ns)
                    + string_vec_estimate(&response.response_extra)
                    + dns_action_estimate(action)
            }
            DnsRule::Logical {
                mode,
                rules,
                action,
                ..
            } => {
                string_heap(mode)
                    + rules.capacity() * std::mem::size_of::<DnsRule>()
                    + rules
                        .iter()
                        .map(DnsRule::program_memory_bytes_estimate)
                        .sum::<usize>()
                    + dns_action_estimate(action)
            }
        }
    }
}

impl HeadlessRule {
    /// Compact matcher storage of this headless rule tree
    /// (the `ruleSetBytesEstimate` component).
    pub fn compact_memory_bytes_estimate(&self) -> usize {
        self.compact_memory_bytes_estimate_dedup(&mut HashSet::new())
    }

    pub fn compact_memory_bytes_estimate_dedup(&self, seen: &mut HashSet<usize>) -> usize {
        match self {
            HeadlessRule::Default(conditions) => {
                conditions.compact_memory_bytes_estimate_dedup(seen)
            }
            HeadlessRule::Logical { rules, .. } => rules
                .iter()
                .map(|rule| rule.compact_memory_bytes_estimate_dedup(seen))
                .sum(),
        }
    }

    /// Non-compact program estimate of this headless rule
    /// tree (struct/list/derived heap; compact storage is
    /// reported separately and not double-counted).
    pub fn program_memory_bytes_estimate(&self) -> usize {
        match self {
            HeadlessRule::Default(conditions) => conditions.program_memory_bytes_estimate(false),
            HeadlessRule::Logical { mode, rules, .. } => {
                string_heap(mode)
                    + rules.capacity() * std::mem::size_of::<HeadlessRule>()
                    + rules
                        .iter()
                        .map(HeadlessRule::program_memory_bytes_estimate)
                        .sum::<usize>()
            }
        }
    }
}

/// Condition keys accepted in route rules (option/rule.go).
pub const ROUTE_CONDITION_KEYS: &[&str] = &[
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
pub const HEADLESS_CONDITION_KEYS: &[&str] = &[
    "domain_match_strategy",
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
pub const DNS_CONDITION_KEYS: &[&str] = &[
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
pub const UNMATCHABLE_KEYS: &[&str] = &[
    "query_client_subnet",
    "query_dnssec",
    "match_response",
    "ip_accept_any",
    "response_rcode",
    "response_answer",
    "response_ns",
    "response_extra",
];

// route/rule/rule_item_port_range.go: ParseUint(base 10, 16 bits)
// does not accept a leading plus. A reversed interval matches no ports.
pub fn parse_port_range(s: &str) -> Option<(u16, u16)> {
    let (start, end) = s.split_once(':')?;
    let endpoint = |text: &str, default| {
        if text.is_empty() {
            Some(default)
        } else if text.bytes().all(|b| b.is_ascii_digit()) {
            text.parse::<u16>().ok()
        } else {
            None
        }
    };
    Some((endpoint(start, 0)?, endpoint(end, u16::MAX)?))
}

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
    /// Compact every default rule in the tree (inline
    /// sets compact once at parse time; install then
    /// shares the Arc instead of cloning raw lists).
    pub fn compact(&mut self) {
        match self {
            HeadlessRule::Default(conditions) => conditions.compact(),
            HeadlessRule::Logical { rules, .. } => {
                for rule in rules.iter_mut() {
                    rule.compact();
                }
                rules.shrink_to_fit();
            }
        }
    }

    pub fn needs_compact(&self) -> bool {
        match self {
            HeadlessRule::Default(conditions) => conditions.needs_compact(),
            HeadlessRule::Logical { rules, .. } => rules.iter().any(HeadlessRule::needs_compact),
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            HeadlessRule::Default(c) => !c.is_empty(),
            HeadlessRule::Logical { rules, .. } => {
                !rules.is_empty() && rules.iter().all(HeadlessRule::is_valid)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum RuleSetKind {
    Inline {
        /// Compacted at parse time and shared as one Arc
        /// with the installed rule-set state: the options
        /// snapshot no longer retains a second raw-list
        /// copy next to the resident compact form
        /// (boundedness batch 3).
        rules: Arc<[HeadlessRule]>,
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

pub fn default_format(path: &str) -> Option<&'static str> {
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

#[cfg(test)]
mod precompile_tests {
    use super::*;

    #[test]
    fn precompile_builds_match_forms_once() {
        let mut c = Conditions {
            domain_suffix: vec![".Example.COM".into(), ".".into()],
            domain_keyword: vec!["Ads".into()],
            domain_regex: vec![r"^www\..*".into(), "(".into()],
            ip_cidr: vec!["10.0.0.0/8".into()],
            source_ip_cidr: vec!["192.168.0.1".into()],
            port_range: vec!["8000:9000".into()],
            gateway_mac_address: vec!["AA:BB:CC:DD:EE:FF".into(), "junk".into()],
            ..Default::default()
        };
        c.precompile();
        assert!(c.precompiled);
        let matcher = c.domain_matcher.as_ref().unwrap();
        // Only the input host is case-folded upstream.
        assert!(!matcher.matches("www.example.com"));
        assert_eq!(c.domain_keyword, ["Ads"]);
        assert!(c.domain_regex_compiled[0]
            .as_ref()
            .is_some_and(|re| re.is_match("www.example.com")));
        // Invalid pattern compiles to never-match.
        assert!(c.domain_regex_compiled[1].is_none());
        assert!(c.ip_ranges.contains("10.1.2.3".parse().unwrap()));
        assert!(c.source_ip_ranges.contains("192.168.0.1".parse().unwrap()));
        assert_eq!(&*c.port_ranges, [(8000, 9000)]);
        assert_eq!(c.gateway_mac_normalized.len(), 1);
        // List fields stay for export/metadata.
        assert_eq!(c.ip_cidr_list(), ["10.0.0.0/8"]);
        // Idempotent: ranges do not double-count.
        c.precompile();
        assert_eq!(c.ip_cidr_list(), ["10.0.0.0/8"]);
    }

    #[test]
    fn precompiled_ip_only_is_not_non_ip() {
        let mut c = Conditions {
            ip_cidr: vec!["10.0.0.0/8".into()],
            invert: true,
            ..Default::default()
        };
        c.precompile();
        assert!(!c.has_non_ip_cidr_fields());
        assert!(!c.is_empty());
        assert!(Conditions::default().is_empty());
    }

    #[test]
    fn compact_clears_stale_suffix_form() {
        let mut c = Conditions {
            domain_suffix: vec![".example.com".into()],
            ..Default::default()
        };
        c.precompile();
        assert!(c.domain_matcher.is_some());
        c.compact();
        // Suffix folded into the domain set (subdomains
        // only); the list-form lower cache must not keep
        // matching the root.
        assert!(c.domain_suffix.is_empty());
        assert!(c.domain_matcher.is_none());
        let set = c.domain_set.as_ref().unwrap();
        assert!(set.matches("www.example.com"));
        assert!(!set.matches("example.com"));
    }

    #[test]
    fn compact_releases_folded_list_capacity() {
        // Boundedness batch 3: folded inline lists must
        // not keep their slot allocations resident.
        let mut domain: Vec<String> = (0..1000).map(|i| format!("d{i}.example")).collect();
        domain.reserve(4000);
        let mut c = Conditions {
            domain,
            domain_suffix: vec!["suffix.example".into()],
            ip_cidr: vec!["10.0.0.0/8".into()],
            source_ip_cidr: vec!["192.168.0.0/16".into()],
            adguard_domain: vec!["||ads.example^".into()],
            ..Default::default()
        };
        c.compact();
        assert_eq!(c.domain.capacity(), 0);
        assert_eq!(c.domain_suffix.capacity(), 0);
        assert_eq!(c.ip_cidr.capacity(), 0);
        assert_eq!(c.source_ip_cidr.capacity(), 0);
        assert_eq!(c.adguard_domain.capacity(), 0);
        assert!(!c.needs_compact());
        // Second compact is a no-op rebuild-wise and
        // keeps matching.
        c.compact();
        assert!(c.domain_set.as_ref().unwrap().matches("d42.example"));
        assert!(c.ip_ranges.contains("10.1.2.3".parse().unwrap()));
    }

    #[test]
    fn estimate_counts_regex_program_and_dedups_shared_sets() {
        let mut c = Conditions {
            domain: vec!["estimate.example".into()],
            domain_regex: vec![r"^www\.estimate\.example$".into()],
            ip_cidr: vec!["198.51.100.0/24".into()],
            ..Default::default()
        };
        c.compact();
        // Compiled-regex allowance exceeds the pattern
        // text alone and grows with pattern length.
        assert!(regex_program_estimate(24) > 512);
        assert!(regex_program_estimate(48) > regex_program_estimate(24));
        let program = c.program_memory_bytes_estimate(false);
        assert!(
            program > regex_program_estimate(24),
            "program estimate {program} must include the regex program"
        );
        // Same content compacted twice shares allocations;
        // the dedup estimate counts them once.
        let mut other = Conditions {
            domain: vec!["estimate.example".into()],
            ip_cidr: vec!["198.51.100.0/24".into()],
            ..Default::default()
        };
        other.compact();
        assert!(c
            .domain_set
            .as_ref()
            .unwrap()
            .ptr_eq(other.domain_set.as_ref().unwrap()));
        assert!(c.ip_ranges.ptr_eq(&other.ip_ranges));
        let mut seen = HashSet::new();
        let first = c.compact_memory_bytes_estimate_dedup(&mut seen);
        let second = other.compact_memory_bytes_estimate_dedup(&mut seen);
        assert!(first > 0);
        // Only the non-shared range-map allowances (empty
        // Arc headers counted per rule) may remain.
        assert!(
            second < first,
            "shared compact sets counted twice: {first} then {second}"
        );
    }
}
