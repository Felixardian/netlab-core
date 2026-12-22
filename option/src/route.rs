//! Route options (official: `option/route.go` RouteOptions,
//! `option/rule.go` Rule/DefaultRule/LogicalRule,
//! `option/rule_action.go`).
//!
//! Field coverage (option/route.go RouteOptions, all fields):
//! rules/rule_set/final/find_process/auto_detect_interface/
//! default_interface/default_mark/default_domain_resolver/
//! default_http_client/find_neighbor/dhcp_lease_files are
//! implemented (egress control in common::platform, neighbor
//! lookup in engine). Route actions route/route-options/bypass/
//! reject/hijack-dns/sniff/sniff-override-destination/resolve are
//! all parsed (option/rule_action.go); the RawRouteOptions fields
//! network_strategy/fallback_delay/udp_*/tls_fragment/
//! tls_record_fragment are carried to the dialer/UDP/TLS layers.
//! tls_spoof (raw-packet ClientHello injection,
//! common/tlsspoof) is carried to the TLS/dial layers and
//! injected on Linux/Android (transport tls_spoof.rs);
//! other platforms error explicitly at dial time.
//! Deviations (explicit errors): platform-gated
//! fields on unsupported platforms (route/network.go
//! NewNetworkManager checks). find_process: process/package/user
//! conditions are filled by the host find_connection_owner
//! callback only when a process condition (or find_process)
//! requires it (route/router.go findProcessLevel).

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

/// RawRouteOptionsActionOptions (option/rule_action.go), shared
/// by the route, route-options and bypass actions. Zero values =
/// unset, exactly as upstream: a later action only overwrites a
/// field it actually sets (route/route.go matchRule).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RouteOptionsFields {
    pub override_address: Option<String>,
    pub override_port: u16,
    pub network_strategy: Option<String>,
    pub fallback_delay: Option<std::time::Duration>,
    pub udp_disable_domain_unmapping: bool,
    pub udp_connect: bool,
    pub udp_timeout: Option<std::time::Duration>,
    /// option/rule_action.go TLSFragment method split into
    /// mutually exclusive flags (segment/record/disorder),
    /// legacy tls_record_fragment merged into record.
    pub tls_fragment: bool,
    pub tls_fragment_fallback_delay: Option<std::time::Duration>,
    pub tls_record_fragment: bool,
    pub tls_disorder_fragment: bool,
    pub tls_spoof: Option<String>,
    pub tls_spoof_method: Option<String>,
}

impl RouteOptionsFields {
    pub fn is_empty(&self) -> bool {
        *self == RouteOptionsFields::default()
    }

    /// Merge a later action's fields over earlier ones
    /// (route/route.go matchRule applyRouteOptionsOverride plus
    /// the metadata assignments): only set fields overwrite.
    pub fn merge(&mut self, other: &RouteOptionsFields) {
        if other.override_address.is_some() {
            self.override_address = other.override_address.clone();
        }
        if other.override_port != 0 {
            self.override_port = other.override_port;
        }
        if other.network_strategy.is_some() {
            self.network_strategy = other.network_strategy.clone();
        }
        if other.fallback_delay.is_some() {
            self.fallback_delay = other.fallback_delay;
        }
        self.udp_disable_domain_unmapping |= other.udp_disable_domain_unmapping;
        self.udp_connect |= other.udp_connect;
        if other.udp_timeout.is_some() {
            self.udp_timeout = other.udp_timeout;
        }
        // route/route.go: a set TLSFragment replaces the
        // earlier method wholesale (not OR-ed per flag).
        if other.tls_fragment || other.tls_record_fragment || other.tls_disorder_fragment {
            self.tls_fragment = other.tls_fragment;
            self.tls_record_fragment = other.tls_record_fragment;
            self.tls_disorder_fragment = other.tls_disorder_fragment;
            self.tls_fragment_fallback_delay = other.tls_fragment_fallback_delay;
        }
        if other.tls_spoof.is_some() {
            self.tls_spoof = other.tls_spoof.clone();
            self.tls_spoof_method = other.tls_spoof_method.clone();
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
    /// (option/rule_action.go RouteActionResolve; official
    /// route_only routes by the resolved IPs while forwarding
    /// the destination domain to proxies that support it;
    /// SBR match_only fills CacheIPs for ip matching without
    /// replacing the dial destination).
    Resolve {
        route_only: bool,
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
        None | Some("" | "as_is" | "prefer_fqdn" | "prefer_sniffhost") => {}
        // route/router.go Initialize.
        Some("fqdn_only" | "sniffhost_only") => {
            return Err(invalid(
                "default_domain_match_strategy cannot be fqdn_only or sniffhost_only",
            ));
        }
        Some(other) => {
            return Err(invalid(format!("unknown domain match strategy: {other}")));
        }
    }
    // route/network.go NewNetworkManager platform gates and
    // default_network_strategy conflicts. Go C.IsLinux covers
    // Android; C.IsDarwin covers macOS/iOS.
    let is_linux = cfg!(any(target_os = "linux", target_os = "android"));
    let is_darwin = cfg!(any(target_os = "macos", target_os = "ios"));
    let is_windows = cfg!(target_os = "windows");
    if get_bool(obj, "auto_detect_interface") && !(is_linux || is_darwin || is_windows) {
        return Err(invalid(
            "`auto_detect_interface` is only supported on Linux, Windows and macOS",
        ));
    }
    if get_bool(obj, "override_android_vpn") && !cfg!(target_os = "android") {
        return Err(invalid(
            "`override_android_vpn` is only supported on Android",
        ));
    }
    if get_str(obj, "default_interface").is_some_and(|v| !v.is_empty())
        && !(is_linux || is_darwin || is_windows)
    {
        return Err(invalid(
            "`default_interface` is only supported on Linux, Windows and macOS",
        ));
    }
    if obj
        .get("default_mark")
        .is_some_and(|v| !v.is_null() && v != &Value::from(0) && v != &Value::String("0".into()))
        && !is_linux
    {
        return Err(invalid("`default_mark` is only supported on linux"));
    }
    if default_network_strategy.is_some() {
        if get_str(obj, "default_interface").is_some_and(|v| !v.is_empty()) {
            return Err(invalid(
                "`default_network_strategy` is conflict with `default_interface`",
            ));
        }
        if !get_bool(obj, "auto_detect_interface") {
            return Err(invalid(
                "`auto_detect_interface` is required by `default_network_strategy`",
            ));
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
        Some(Value::String(text)) => crate::parse_fwmark(text)
            .ok_or_else(|| invalid(format!("route: invalid default_mark: {text}")))?,
        Some(_) => return Err(invalid("route: invalid default_mark")),
    };
    let mut route = Route {
        final_outbound: get_str(obj, "final").filter(|v| !v.is_empty()),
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
            Some(v) if !v.is_null() => Some(parse_domain_resolver(v)?),
            _ => None,
        },
        ..Default::default()
    };
    if let Some(rules) = obj.get("rules").filter(|v| !v.is_null()) {
        let rules = rules
            .as_array()
            .ok_or_else(|| invalid("route.rules must be an array"))?;
        for item in rules {
            route.rules.push(parse_rule(item, false)?);
        }
    }
    if let Some(sets) = obj.get("rule_set").filter(|v| !v.is_null()) {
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
    "route_only",
];

fn parse_action(
    obj: &serde_json::Map<String, Value>,
    nested: bool,
) -> Result<RuleAction, ConfigError> {
    let action_name = get_str(obj, "action");
    if nested && action_name.is_some() {
        return Err(invalid("nested rule must not carry an action"));
    }
    // RawRouteOptionsActionOptions (option/rule_action.go):
    // parsed for route/route-options/bypass, tls_spoof
    // included (injected by transport tls_spoof.rs).
    let parse_fields =
        |obj: &serde_json::Map<String, Value>| -> Result<RouteOptionsFields, ConfigError> {
            let duration = |key: &str| -> Result<Option<std::time::Duration>, ConfigError> {
                match obj.get(key) {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::String(text)) if text.is_empty() => Ok(None),
                    Some(Value::String(text)) => parse_duration(text).map(Some).ok_or_else(|| {
                        invalid(format!("route rule action: invalid {key}: {text}"))
                    }),
                    // badoption.Duration / FallbackDelayCompat numeric
                    // form is nanoseconds (option/rule_action.go).
                    Some(Value::Number(number)) => {
                        let nanos = number.as_u64().ok_or_else(|| {
                            invalid(format!("route rule action: invalid {key}: {number}"))
                        })?;
                        if nanos > i64::MAX as u64 {
                            return Err(invalid(format!("{key} overflow")));
                        }
                        Ok(Some(std::time::Duration::from_nanos(nanos)))
                    }
                    Some(_) => Err(invalid(format!("route rule action: invalid {key}"))),
                }
            };
            let network_strategy = get_str(obj, "network_strategy").filter(|v| !v.is_empty());
            if let Some(strategy) = &network_strategy {
                if !matches!(strategy.as_str(), "default" | "fallback" | "hybrid") {
                    return Err(invalid(format!("unknown network strategy: {strategy}")));
                }
            }
            let tls_spoof = get_str(obj, "tls_spoof").filter(|v| !v.is_empty());
            let tls_spoof_method = get_str(obj, "tls_spoof_method").filter(|v| !v.is_empty());
            // common/tlsspoof ParseOptions validation order.
            if tls_spoof.is_none() && tls_spoof_method.is_some() {
                return Err(invalid("spoof_method requires spoof"));
            }
            if let Some(method) = &tls_spoof_method {
                if !matches!(
                    method.as_str(),
                    "wrong-sequence"
                        | "wrong-checksum"
                        | "wrong-ack"
                        | "wrong-md5"
                        | "wrong-timestamp"
                ) {
                    return Err(invalid(format!("tls_spoof: unknown method: {method}")));
                }
            }
            // option/rule_action.go: tls_fragment is a
            // TLSFragment (bool legacy true = segment, or
            // segment/disorder/record), tls_record_fragment
            // merges into record and is mutually exclusive
            // with a non-empty method (mergeRecordFragment).
            let mut fragment_method = "";
            match obj.get("tls_fragment") {
                Some(Value::Bool(true)) => fragment_method = "segment",
                Some(Value::Bool(false)) | Some(Value::Null) | None => {}
                Some(Value::String(method)) => match method.as_str() {
                    "" => {}
                    "segment" => fragment_method = "segment",
                    "disorder" => fragment_method = "disorder",
                    "record" => fragment_method = "record",
                    other => {
                        return Err(invalid(format!(
                            "route rule action: unknown TLS fragment method: {other}"
                        )))
                    }
                },
                Some(_) => {
                    return Err(invalid(
                        "route rule action: tls_fragment must be a boolean or method string",
                    ))
                }
            }
            if get_bool(obj, "tls_record_fragment") {
                if !fragment_method.is_empty() {
                    return Err(invalid(
                        "`tls_fragment` and `tls_record_fragment` are mutually exclusive",
                    ));
                }
                fragment_method = "record";
            }
            Ok(RouteOptionsFields {
                override_address: get_str(obj, "override_address").filter(|v| !v.is_empty()),
                override_port: get_u16(obj, "override_port").unwrap_or(0),
                network_strategy,
                fallback_delay: duration("fallback_delay")?,
                udp_disable_domain_unmapping: get_bool(obj, "udp_disable_domain_unmapping"),
                udp_connect: get_bool(obj, "udp_connect"),
                udp_timeout: duration("udp_timeout")?,
                tls_fragment: fragment_method == "segment",
                tls_fragment_fallback_delay: duration("tls_fragment_fallback_delay")?,
                tls_record_fragment: fragment_method == "record",
                tls_disorder_fragment: fragment_method == "disorder",
                tls_spoof,
                tls_spoof_method,
            })
        };
    match action_name.as_deref() {
        None | Some("route") => Ok(RuleAction::Route {
            outbound: get_str(obj, "outbound")
                .ok_or_else(|| invalid("route rule missing outbound"))?,
            options: parse_fields(obj)?,
        }),
        Some("route-options") => {
            let options = parse_fields(obj)?;
            if options.is_empty() {
                return Err(invalid("empty route option action"));
            }
            // RouteOptionsActionOptions.UnmarshalJSONContext.
            if options.tls_fragment && options.tls_record_fragment {
                return Err(invalid(
                    "`tls_fragment` and `tls_record_fragment` are mutually exclusive",
                ));
            }
            Ok(RuleAction::RouteOptions { options })
        }
        Some("bypass") => Ok(RuleAction::Bypass {
            outbound: get_str(obj, "outbound").filter(|v| !v.is_empty()),
            options: parse_fields(obj)?,
        }),
        Some("sniff-override-destination") => Ok(RuleAction::SniffOverrideDestination),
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
                        | "wireguard"
                        | "tailscale-disco"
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
                route_only: get_bool(obj, "route_only"),
                server: get_str(obj, "server").filter(|s| !s.is_empty()),
                timeout,
                strategy,
                disable_cache: get_bool(obj, "disable_cache"),
                disable_optimistic_cache: get_bool(obj, "disable_optimistic_cache"),
                rewrite_ttl: get_u32_opt(obj, "rewrite_ttl", "resolve action")?,
                client_subnet: get_str(obj, "client_subnet").filter(|s| !s.is_empty()),
                match_only: get_bool(obj, "match_only"),
            })
        }
        Some(other) => Err(invalid(format!("unknown rule action: {other}"))),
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
                    "route_only",
                ],
                "logical route rule",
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
                        rules.push(parse_rule(item, true)?);
                    }
                }
                Some(_) => return Err(invalid("logical route rule: rules must be an array")),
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
