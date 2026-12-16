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
//! - DNS options/servers: `option/dns.go` (`RawDNSOptions`,
//!   `DNSClientOptions`, typed server options; group server is an
//!   SBR/reF1nd extension, `GroupDNSServerOptions` in the SBR branch).
//! - DNS rules: `option/rule_dns.go` (`RawDefaultDNSRule`,
//!   `RawLogicalDNSRule`); DNS actions: `option/rule_action.go`
//!   (`DNSRouteActionOptions`, `DNSRouteActionPredefined`).
//! - Shadowsocks/VLESS/Trojan/VMess outbound fields:
//!   `option/shadowsocks.go`, `option/vless.go` (plus SBR `encryption`
//!   extension), `option/trojan.go`, `option/vmess.go`.
//! - AnyTLS/ShadowTLS outbound fields: `option/anytls.go`
//!   (`AnyTLSOutboundOptions`), `option/shadowtls.go`
//!   (`ShadowTLSOutboundOptions`; note: official outbound has no
//!   `handshake` field, that is inbound-only).
//! - Outbound TLS fields: `option/tls.go` (`OutboundTLSOptions`);
//!   transport fields: `option/v2ray_transport.go`; multiplex:
//!   `option/multiplex.go`.
//! - Domain resolver: `option/outbound.go` (`DomainResolveOptions`,
//!   string-or-object form), `option/route.go` (`default_domain_resolver`).
//! - Strategy names: `option/types.go` (`DomainStrategy`); server type
//!   names: `constant/dns.go`.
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
    pub dns: DnsOptions,
}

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

#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    pub enabled: bool,
    pub server_name: Option<String>,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub disable_sni: bool,
}

/// QUICOptions (option/http.go, embedding HTTP2Options): flattened into
/// hysteria2/tuic outbounds. Windows are byte counts
/// (byteformats.MemoryBytes: number or "8MB"-style string).
#[derive(Debug, Clone, Default)]
pub struct QuicOptions {
    pub idle_timeout: Option<String>,
    pub keep_alive_period: Option<String>,
    pub stream_receive_window: Option<u64>,
    pub connection_receive_window: Option<u64>,
    pub max_concurrent_streams: i64,
    pub initial_packet_size: i64,
    pub disable_path_mtu_discovery: bool,
}

#[derive(Debug, Clone)]
pub enum Transport {
    WebSocket {
        path: Option<String>,
        headers: Vec<(String, String)>,
    },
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
        domain_resolver: Option<DomainResolver>,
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
        domain_resolver: Option<DomainResolver>,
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
    Shadowsocks {
        server: String,
        server_port: u16,
        method: String,
        password: String,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    Vless {
        server: String,
        server_port: u16,
        uuid: String,
        flow: Option<String>,
        /// SBR/reF1nd extension (not in official sing-box).
        encryption: Option<String>,
        tls: Option<TlsOptions>,
        transport: Option<Transport>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    Vmess {
        server: String,
        server_port: u16,
        uuid: String,
        security: String,
        alter_id: i64,
        global_padding: bool,
        authenticated_length: bool,
        tls: Option<TlsOptions>,
        transport: Option<Transport>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    Trojan {
        server: String,
        server_port: u16,
        password: String,
        tls: Option<TlsOptions>,
        transport: Option<Transport>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    AnyTls {
        server: String,
        server_port: u16,
        password: String,
        idle_session_check_interval: Option<String>,
        idle_session_timeout: Option<String>,
        min_idle_session: i64,
        client_metadata: String,
        tls: Option<TlsOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    ShadowTls {
        server: String,
        server_port: u16,
        version: u8,
        password: String,
        tls: Option<TlsOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/hysteria2.go Hysteria2OutboundOptions.
    Hysteria2 {
        server: String,
        server_port: u16,
        up_mbps: i64,
        down_mbps: i64,
        /// Salamander obfs password (only obfs type implemented).
        obfs_password: Option<String>,
        password: String,
        tls: Option<TlsOptions>,
        quic: QuicOptions,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/tuic.go TUICOutboundOptions.
    Tuic {
        server: String,
        server_port: u16,
        uuid: String,
        password: String,
        congestion_control: String,
        udp_relay_mode: String,
        udp_over_stream: bool,
        zero_rtt_handshake: bool,
        heartbeat: Option<String>,
        tls: Option<TlsOptions>,
        quic: QuicOptions,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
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
    if let Some(dns) = obj.get("dns") {
        match parse_dns(dns) {
            Ok(v) => options.dns = v,
            Err(e) => problems.push(e.to_string()),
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
                &[
                    "type",
                    "tag",
                    "detour",
                    "domain_resolver",
                    "override_address",
                    "override_port",
                ],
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
                domain_resolver: opt_resolver(obj)?,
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
                    "domain_resolver",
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
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "shadowsocks" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "method",
                "password",
                "plugin",
                "plugin_opts",
                "network",
                "udp_over_tcp",
                "multiplex",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "shadowsocks outbound")?;
            let mut extra = Vec::new();
            if get_str(obj, "plugin").is_some_and(|p| !p.is_empty()) {
                extra.push("plugin");
            }
            if obj.get("udp_over_tcp").is_some_and(|v| {
                v == &Value::Bool(true) || v.get("enabled").and_then(Value::as_bool) == Some(true)
            }) {
                extra.push("udp_over_tcp");
            }
            collect_unimpl(obj, "shadowsocks outbound", &extra)?;
            let method = get_str(obj, "method")
                .ok_or_else(|| invalid("shadowsocks outbound missing method"))?;
            if !SS_METHODS.contains(&method.as_str()) {
                return Err(invalid(format!("unknown shadowsocks method: {method}")));
            }
            let (server, server_port) = server_of(obj, "shadowsocks outbound")?;
            OutboundKind::Shadowsocks {
                server,
                server_port,
                method,
                password: get_str(obj, "password").unwrap_or_default(),
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "vless" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "uuid",
                "flow",
                "encryption",
                "network",
                "tls",
                "multiplex",
                "transport",
                "packet_encoding",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "vless outbound")?;
            collect_unimpl(obj, "vless outbound", &[])?;
            // protocol/vless/outbound.go packet_encoding switch.
            if let Some(pe) = get_str(obj, "packet_encoding") {
                if !["", "packetaddr", "xudp"].contains(&pe.as_str()) {
                    return Err(invalid(format!("unknown packet encoding: {pe}")));
                }
            }
            // sing-vmess/vless/client.go NewClient flow switch.
            let flow = get_str(obj, "flow");
            if let Some(f) = &flow {
                if !f.is_empty() && f != "xtls-rprx-vision" {
                    return Err(invalid(format!("unsupported flow: {f}")));
                }
            }
            if get_str(obj, "encryption").is_some_and(|e| !e.is_empty() && e != "none") {
                return Err(invalid(
                    "vless outbound: encryption (SBR extension) unimplemented",
                ));
            }
            let (server, server_port) = server_of(obj, "vless outbound")?;
            let (tls, transport) = parse_tls_transport(obj, "vless outbound")?;
            OutboundKind::Vless {
                server,
                server_port,
                uuid: get_str(obj, "uuid").ok_or_else(|| invalid("vless outbound missing uuid"))?,
                flow: flow.filter(|f| !f.is_empty()),
                encryption: None,
                tls,
                transport,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "vmess" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "uuid",
                "security",
                "alter_id",
                "global_padding",
                "authenticated_length",
                "network",
                "tls",
                "packet_encoding",
                "multiplex",
                "transport",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "vmess outbound")?;
            collect_unimpl(obj, "vmess outbound", &[])?;
            // option/vmess.go security enum; sing-vmess client.go NewClient
            // rejects anything else ("unsupported security type").
            let security = get_str(obj, "security").unwrap_or_default();
            if ![
                "",
                "auto",
                "none",
                "zero",
                "aes-128-cfb",
                "aes-128-gcm",
                "chacha20-poly1305",
            ]
            .contains(&security.as_str())
            {
                return Err(invalid(format!(
                    "vmess: unsupported security type {security}"
                )));
            }
            // protocol/vmess/outbound.go packet_encoding switch; the UDP
            // data plane is not ported yet, so non-empty is unimplemented.
            match get_str(obj, "packet_encoding").as_deref() {
                None | Some("") => {}
                Some("packetaddr" | "xudp") => {
                    return Err(invalid(
                        "vmess outbound: packet_encoding unimplemented (no UDP data plane)",
                    ))
                }
                Some(pe) => return Err(invalid(format!("unknown packet encoding: {pe}"))),
            }
            let alter_id = obj.get("alter_id").and_then(Value::as_i64).unwrap_or(0);
            if alter_id < 0 {
                return Err(invalid("vmess outbound: alter_id must not be negative"));
            }
            let (server, server_port) = server_of(obj, "vmess outbound")?;
            let (tls, transport) = parse_tls_transport(obj, "vmess outbound")?;
            OutboundKind::Vmess {
                server,
                server_port,
                uuid: get_str(obj, "uuid").ok_or_else(|| invalid("vmess outbound missing uuid"))?,
                security,
                alter_id,
                global_padding: get_bool(obj, "global_padding"),
                authenticated_length: get_bool(obj, "authenticated_length"),
                tls,
                transport,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "trojan" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "password",
                "network",
                "tls",
                "multiplex",
                "transport",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "trojan outbound")?;
            collect_unimpl(obj, "trojan outbound", &[])?;
            let (server, server_port) = server_of(obj, "trojan outbound")?;
            let (tls, transport) = parse_tls_transport(obj, "trojan outbound")?;
            OutboundKind::Trojan {
                server,
                server_port,
                password: get_str(obj, "password")
                    .ok_or_else(|| invalid("trojan outbound missing password"))?,
                tls,
                transport,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "anytls" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "password",
                "idle_session_check_interval",
                "idle_session_timeout",
                "min_idle_session",
                "client_metadata",
                "network",
                "tls",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "anytls outbound")?;
            // protocol/anytls/outbound.go NewOutbound.
            if get_bool(obj, "tcp_fast_open") {
                return Err(invalid(
                    "tcp_fast_open is not supported with anytls outbound",
                ));
            }
            collect_unimpl(obj, "anytls outbound", &[])?;
            for field in ["idle_session_check_interval", "idle_session_timeout"] {
                if let Some(v) = get_str(obj, field) {
                    if parse_duration(&v).is_none() {
                        return Err(invalid(format!("anytls outbound: invalid {field}: {v}")));
                    }
                }
            }
            let (server, server_port) = server_of(obj, "anytls outbound")?;
            let tls = parse_tls(obj, "anytls outbound")?;
            if !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("anytls outbound: tls required"));
            }
            OutboundKind::AnyTls {
                server,
                server_port,
                password: get_str(obj, "password").unwrap_or_default(),
                idle_session_check_interval: get_str(obj, "idle_session_check_interval"),
                idle_session_timeout: get_str(obj, "idle_session_timeout"),
                min_idle_session: obj
                    .get("min_idle_session")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                client_metadata: get_str(obj, "client_metadata").unwrap_or_default(),
                tls,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "shadowtls" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "version",
                "password",
                "network",
                "tls",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "shadowtls outbound")?;
            collect_unimpl(obj, "shadowtls outbound", &[])?;
            // protocol/shadowtls/outbound.go: version 0 defaults to 1;
            // sing-shadowtls client.go NewClient rejects others.
            let version = obj.get("version").and_then(Value::as_i64).unwrap_or(0);
            let version = match version {
                0 | 1 => 1u8,
                2 => 2,
                3 => 3,
                other => {
                    return Err(invalid(format!(
                        "shadowtls outbound: unknown protocol version: {other}"
                    )))
                }
            };
            let (server, server_port) = server_of(obj, "shadowtls outbound")?;
            let tls = parse_tls(obj, "shadowtls outbound")?;
            if !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("shadowtls outbound: tls required"));
            }
            OutboundKind::ShadowTls {
                server,
                server_port,
                version,
                password: get_str(obj, "password").unwrap_or_default(),
                tls,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "hysteria2" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "server_ports",
                "hop_interval",
                "hop_interval_max",
                "up_mbps",
                "down_mbps",
                "obfs",
                "password",
                "network",
                "tls",
                "bbr_profile",
                "brutal_debug",
                "disable_chrome_parrot",
                "realm",
            ];
            keys.extend(QUIC_KEYS);
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "hysteria2 outbound")?;
            // protocol/hysteria2/outbound.go NewOutbound: obfs password
            // required, unknown obfs type rejected. Gecko/realm/port
            // hopping/brutal-debug are unimplemented here; detour needs
            // a UDP data plane through another outbound (not ported).
            let mut extra = vec!["detour", "hop_interval", "hop_interval_max", "realm"];
            if !get_str_list(obj, "server_ports").is_empty() {
                extra.push("server_ports");
            }
            if get_bool(obj, "brutal_debug") {
                extra.push("brutal_debug");
            }
            match get_str(obj, "bbr_profile").as_deref() {
                None | Some("" | "standard") => {}
                Some("conservative" | "aggressive") => extra.push("bbr_profile"),
                Some(other) => {
                    return Err(invalid(format!("unknown bbr_profile: {other}")));
                }
            }
            let mut obfs_password = None;
            if let Some(obfs) = obj.get("obfs") {
                let obfs = obj_of(obfs, "hysteria2 obfs")?;
                check_keys(
                    obfs,
                    &["type", "password", "min_packet_size", "max_packet_size"],
                    "hysteria2 obfs",
                )?;
                if get_str(obfs, "password").is_none_or(|p| p.is_empty()) {
                    return Err(invalid("missing obfs password"));
                }
                match get_str(obfs, "type").as_deref() {
                    Some("salamander") => obfs_password = get_str(obfs, "password"),
                    Some("gecko") => extra.push("obfs(gecko)"),
                    other => {
                        return Err(invalid(format!(
                            "unknown obfs type: {}",
                            other.unwrap_or_default()
                        )));
                    }
                }
            }
            collect_unimpl(obj, "hysteria2 outbound", &extra)?;
            let up_mbps = obj.get("up_mbps").and_then(Value::as_i64).unwrap_or(0);
            let down_mbps = obj.get("down_mbps").and_then(Value::as_i64).unwrap_or(0);
            if up_mbps < 0 || down_mbps < 0 {
                return Err(invalid(
                    "hysteria2 outbound: up_mbps/down_mbps must not be negative",
                ));
            }
            let (server, server_port) = server_of(obj, "hysteria2 outbound")?;
            let tls = parse_tls(obj, "hysteria2 outbound")?;
            if !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("hysteria2 outbound: tls required"));
            }
            OutboundKind::Hysteria2 {
                server,
                server_port,
                up_mbps,
                down_mbps,
                obfs_password,
                password: get_str(obj, "password").unwrap_or_default(),
                tls,
                quic: parse_quic(obj, "hysteria2 outbound")?,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "tuic" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "uuid",
                "password",
                "congestion_control",
                "udp_relay_mode",
                "udp_over_stream",
                "zero_rtt_handshake",
                "heartbeat",
                "network",
                "tls",
            ];
            keys.extend(QUIC_KEYS);
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "tuic outbound")?;
            collect_unimpl(obj, "tuic outbound", &["detour"])?;
            // protocol/tuic/outbound.go NewOutbound.
            let uuid = get_str(obj, "uuid").unwrap_or_default();
            if parse_uuid(&uuid).is_none() {
                return Err(invalid("invalid uuid"));
            }
            let udp_relay_mode = get_str(obj, "udp_relay_mode").unwrap_or_default();
            if !["", "native", "quic"].contains(&udp_relay_mode.as_str()) {
                return Err(invalid(format!("unknown udp_relay_mode: {udp_relay_mode}")));
            }
            let udp_over_stream = get_bool(obj, "udp_over_stream");
            if udp_over_stream && !udp_relay_mode.is_empty() {
                return Err(invalid("udp_over_stream is conflict with udp_relay_mode"));
            }
            // sing-quic tuic/client.go NewClient congestion switch;
            // new_reno has no quinn equivalent (cubic/bbr only).
            let congestion_control = get_str(obj, "congestion_control").unwrap_or_default();
            match congestion_control.as_str() {
                "" | "cubic" | "bbr" => {}
                "new_reno" => {
                    return Err(invalid(
                        "tuic outbound: congestion_control new_reno unimplemented",
                    ));
                }
                other => {
                    return Err(invalid(format!(
                        "unknown congestion control algorithm: {other}"
                    )));
                }
            }
            if let Some(hb) = get_str(obj, "heartbeat") {
                if parse_duration(&hb).is_none() {
                    return Err(invalid(format!("tuic outbound: invalid heartbeat: {hb}")));
                }
            }
            let (server, server_port) = server_of(obj, "tuic outbound")?;
            let tls = parse_tls(obj, "tuic outbound")?;
            if !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("tuic outbound: tls required"));
            }
            OutboundKind::Tuic {
                server,
                server_port,
                uuid,
                password: get_str(obj, "password").unwrap_or_default(),
                congestion_control,
                udp_relay_mode,
                udp_over_stream,
                zero_rtt_handshake: get_bool(obj, "zero_rtt_handshake"),
                heartbeat: get_str(obj, "heartbeat"),
                tls,
                quic: parse_quic(obj, "tuic outbound")?,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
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

/// QUICOptions fields (option/http.go) flattened into QUIC outbounds.
const QUIC_KEYS: &[&str] = &[
    "idle_timeout",
    "keep_alive_period",
    "stream_receive_window",
    "connection_receive_window",
    "max_concurrent_streams",
    "initial_packet_size",
    "disable_path_mtu_discovery",
];

fn parse_memory_bytes(v: &Value) -> Option<u64> {
    // byteformats.MemoryBytes: plain number, or string with a
    // B/KB/MB/GB (decimal) or KiB/MiB/GiB (binary) suffix.
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    let s = v.as_str()?.trim();
    let (num, mult) = [
        ("KiB", 1u64 << 10),
        ("MiB", 1 << 20),
        ("GiB", 1 << 30),
        ("KB", 1_000),
        ("MB", 1_000_000),
        ("GB", 1_000_000_000),
        ("B", 1),
    ]
    .iter()
    .find_map(|(suffix, mult)| s.strip_suffix(suffix).map(|n| (n.trim(), *mult)))
    .unwrap_or((s, 1));
    num.parse::<f64>().ok().map(|n| (n * mult as f64) as u64)
}

fn parse_quic(obj: &Map<String, Value>, what: &str) -> Result<QuicOptions, ConfigError> {
    for field in ["idle_timeout", "keep_alive_period"] {
        if let Some(v) = get_str(obj, field) {
            if parse_duration(&v).is_none() {
                return Err(invalid(format!("{what}: invalid {field}: {v}")));
            }
        }
    }
    let window = |field: &str| -> Result<Option<u64>, ConfigError> {
        match obj.get(field) {
            None => Ok(None),
            Some(v) => parse_memory_bytes(v)
                .map(Some)
                .ok_or_else(|| invalid(format!("{what}: invalid {field}"))),
        }
    };
    Ok(QuicOptions {
        idle_timeout: get_str(obj, "idle_timeout"),
        keep_alive_period: get_str(obj, "keep_alive_period"),
        stream_receive_window: window("stream_receive_window")?,
        connection_receive_window: window("connection_receive_window")?,
        max_concurrent_streams: obj
            .get("max_concurrent_streams")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        initial_packet_size: obj
            .get("initial_packet_size")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        disable_path_mtu_discovery: get_bool(obj, "disable_path_mtu_discovery"),
    })
}

/// Strict UUID (hyphenated or 32 hex digits), as gofrs/uuid FromString
/// accepts in protocol/tuic/outbound.go.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || (s.contains('-') && s.len() != 36) {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// DialerOptions fields (option/outbound.go) not yet ported.
const DIALER_UNIMPL: &[&str] = &[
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

fn collect_unimpl(obj: &Map<String, Value>, what: &str, extra: &[&str]) -> Result<(), ConfigError> {
    let mut bad: Vec<&str> = DIALER_UNIMPL
        .iter()
        .chain(extra)
        .copied()
        .filter(|k| {
            // Entries like "obfs(gecko)" are literal problem labels.
            k.contains('(')
                || obj.get(*k).is_some_and(|v| {
                    !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
                })
        })
        .collect();
    if obj
        .get("multiplex")
        .and_then(|m| m.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        bad.push("multiplex");
    }
    let network = get_str_list(obj, "network");
    if !network.is_empty() && !network.iter().any(|n| n == "tcp") {
        bad.push("network(udp-only)");
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what}: unimplemented fields: {}",
            bad.join(", ")
        )))
    }
}

fn server_of(obj: &Map<String, Value>, what: &str) -> Result<(String, u16), ConfigError> {
    Ok((
        get_str(obj, "server").ok_or_else(|| invalid(format!("{what} missing server")))?,
        get_u16(obj, "server_port")
            .ok_or_else(|| invalid(format!("{what} missing server_port")))?,
    ))
}

/// OutboundTLSOptions (option/tls.go); utls/reality/ech/pinning unimplemented.
fn parse_tls(obj: &Map<String, Value>, what: &str) -> Result<Option<TlsOptions>, ConfigError> {
    let Some(tls) = obj.get("tls") else {
        return Ok(None);
    };
    let tls = obj_of(tls, "tls")?;
    check_keys(
        tls,
        &[
            "enabled",
            "engine",
            "disable_sni",
            "server_name",
            "insecure",
            "alpn",
            "min_version",
            "max_version",
            "cipher_suites",
            "curve_preferences",
            "certificate",
            "certificate_path",
            "certificate_sha256",
            "certificate_public_key_sha256",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
            "fragment",
            "fragment_fallback_delay",
            "record_fragment",
            "spoof",
            "spoof_method",
            "kernel_tx",
            "kernel_rx",
            "handshake_timeout",
            "ech",
            "utls",
            "reality",
        ],
        "tls",
    )?;
    let mut bad = Vec::new();
    for k in [
        "engine",
        "min_version",
        "max_version",
        "cipher_suites",
        "curve_preferences",
        "certificate",
        "certificate_path",
        "certificate_sha256",
        "certificate_public_key_sha256",
        "client_certificate",
        "client_certificate_path",
        "client_key",
        "client_key_path",
        "fragment",
        "fragment_fallback_delay",
        "record_fragment",
        "spoof",
        "spoof_method",
        "kernel_tx",
        "kernel_rx",
        "handshake_timeout",
    ] {
        if tls
            .get(k)
            .is_some_and(|v| !v.is_null() && v != &Value::Bool(false))
        {
            bad.push(k);
        }
    }
    for k in ["ech", "utls", "reality"] {
        if tls
            .get(k)
            .and_then(|v| v.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            bad.push(k);
        }
    }
    if !bad.is_empty() {
        return Err(invalid(format!(
            "{what} tls: unimplemented fields: {}",
            bad.join(", ")
        )));
    }
    Ok(Some(TlsOptions {
        enabled: get_bool(tls, "enabled"),
        server_name: get_str(tls, "server_name"),
        insecure: get_bool(tls, "insecure"),
        alpn: get_str_list(tls, "alpn"),
        disable_sni: get_bool(tls, "disable_sni"),
    }))
}

/// V2RayTransportOptions (option/v2ray_transport.go): ws only for now.
fn parse_transport(obj: &Map<String, Value>, what: &str) -> Result<Option<Transport>, ConfigError> {
    let Some(tr) = obj.get("transport") else {
        return Ok(None);
    };
    let tr = obj_of(tr, "transport")?;
    match get_str(tr, "type").unwrap_or_default().as_str() {
        "" => Ok(None),
        "ws" => {
            check_keys(
                tr,
                &[
                    "type",
                    "path",
                    "headers",
                    "max_early_data",
                    "early_data_header_name",
                ],
                "ws transport",
            )?;
            if tr
                .get("max_early_data")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
            {
                return Err(invalid(format!(
                    "{what} transport: max_early_data unimplemented"
                )));
            }
            let mut headers = Vec::new();
            if let Some(h) = tr.get("headers") {
                for (k, val) in obj_of(h, "ws headers")? {
                    match val {
                        Value::String(s) => headers.push((k.clone(), s.clone())),
                        Value::Array(a) => {
                            for item in a {
                                if let Some(s) = item.as_str() {
                                    headers.push((k.clone(), s.to_string()));
                                }
                            }
                        }
                        _ => return Err(invalid("ws headers must be strings")),
                    }
                }
            }
            Ok(Some(Transport::WebSocket {
                path: get_str(tr, "path"),
                headers,
            }))
        }
        other => Err(invalid(format!(
            "{what} transport type {other} unimplemented (only ws)"
        ))),
    }
}

fn parse_tls_transport(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<(Option<TlsOptions>, Option<Transport>), ConfigError> {
    match (parse_tls(obj, what), parse_transport(obj, what)) {
        (Ok(t), Ok(tr)) => Ok((t, tr)),
        (Err(a), Err(b)) => Err(invalid(format!("{a}; {b}"))),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

/// option/shadowsocks.go method enum (outbound).
const SS_METHODS: &[&str] = &[
    "none",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
];

fn parse_route(v: &Value) -> Result<Route, ConfigError> {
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

fn parse_rule(v: &Value) -> Result<Rule, ConfigError> {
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

fn parse_domain_resolver(v: &Value) -> Result<DomainResolver, ConfigError> {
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

fn check_strategy(s: Option<String>) -> Result<Option<String>, ConfigError> {
    // option/types.go DomainStrategy names.
    match s.as_deref() {
        None | Some("" | "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only") => Ok(s),
        Some(other) => Err(invalid(format!("unknown domain strategy: {other}"))),
    }
}

fn opt_resolver(obj: &Map<String, Value>) -> Result<Option<DomainResolver>, ConfigError> {
    match obj.get("domain_resolver") {
        Some(v) => Ok(Some(parse_domain_resolver(v)?)),
        None => Ok(None),
    }
}

fn parse_dns(v: &Value) -> Result<DnsOptions, ConfigError> {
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

fn parse_remote_dns(obj: &Map<String, Value>, what: &str) -> Result<RemoteDns, ConfigError> {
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

fn parse_dns_server(v: &Value, index: usize) -> Result<DnsServer, ConfigError> {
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

fn query_type_code(v: &Value) -> Result<u16, ConfigError> {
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

fn rcode_code(v: &Value) -> Result<u16, ConfigError> {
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

fn parse_dns_action(obj: &Map<String, Value>, nested: bool) -> Result<DnsAction, ConfigError> {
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

fn parse_dns_rule(v: &Value, nested: bool) -> Result<DnsRule, ConfigError> {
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
            OutboundKind::Direct { detour, .. }
            | OutboundKind::Socks { detour, .. }
            | OutboundKind::Shadowsocks { detour, .. }
            | OutboundKind::Vless { detour, .. }
            | OutboundKind::Vmess { detour, .. }
            | OutboundKind::Trojan { detour, .. }
            | OutboundKind::AnyTls { detour, .. }
            | OutboundKind::ShadowTls { detour, .. }
            | OutboundKind::Hysteria2 { detour, .. }
            | OutboundKind::Tuic { detour, .. } => {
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
            OutboundKind::UrlTest {
                outbounds,
                interval,
                idle_timeout,
                ..
            } => {
                // protocol/group/urltest.go NewURLTest/NewURLTestGroup:
                // missing/duplicate tags, interval <= idle_timeout after
                // defaults (constant/timeout.go: 3m / 30m).
                if outbounds.is_empty() {
                    problems.push(format!("group {} has no outbounds", outbound.tag));
                }
                let mut seen = HashSet::new();
                for member in outbounds {
                    if !seen.insert(member) {
                        problems.push(format!("duplicate tag: {member}"));
                    }
                    check_ref(member, "group member", problems);
                }
                let parse_field = |v: &Option<String>, name: &str, problems: &mut Vec<String>| {
                    v.as_ref().map(|s| {
                        parse_duration(s).unwrap_or_else(|| {
                            problems.push(format!("invalid {name}: {s}"));
                            std::time::Duration::ZERO
                        })
                    })
                };
                let interval = parse_field(interval, "interval", problems)
                    .filter(|d| !d.is_zero())
                    .unwrap_or(std::time::Duration::from_secs(180));
                let idle = parse_field(idle_timeout, "idle_timeout", problems)
                    .filter(|d| !d.is_zero())
                    .unwrap_or(std::time::Duration::from_secs(1800));
                if interval > idle {
                    problems.push("interval must be less or equal than idle_timeout".into());
                }
            }
            OutboundKind::LoadBalance { outbounds, .. } => {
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
    // DNS reference integrity.
    let mut dns_tags = HashSet::new();
    for server in &options.dns.servers {
        if !dns_tags.insert(server.tag.clone()) {
            problems.push(format!("duplicate dns server tag: {}", server.tag));
        }
    }
    let check_dns_ref = |tag: &str, what: &str, problems: &mut Vec<String>| {
        if !dns_tags.contains(tag) {
            problems.push(format!("{what} references unknown dns server: {tag}"));
        }
    };
    if let Some(final_tag) = &options.dns.final_server {
        check_dns_ref(final_tag, "dns final", problems);
    }
    for server in &options.dns.servers {
        match &server.kind {
            DnsServerKind::Group { servers } => {
                if servers.is_empty() {
                    problems.push(format!("group dns server {} has no servers", server.tag));
                }
                for member in servers {
                    check_dns_ref(member, "group dns member", problems);
                }
            }
            DnsServerKind::Udp(r)
            | DnsServerKind::Tcp(r)
            | DnsServerKind::Tls(r)
            | DnsServerKind::Https { remote: r, .. } => {
                if let Some(d) = &r.detour {
                    check_ref(d, "dns server detour", problems);
                }
                if let Some(resolver) = &r.domain_resolver {
                    check_dns_ref(&resolver.server, "dns server domain_resolver", problems);
                }
            }
            DnsServerKind::Local { detour: Some(d) } => {
                check_ref(d, "dns server detour", problems);
            }
            _ => {}
        }
    }
    fn check_dns_rule(
        rule: &DnsRule,
        dns_tags: &HashSet<String>,
        inbound_tags: &HashSet<String>,
        problems: &mut Vec<String>,
    ) {
        let action = match rule {
            DnsRule::Default {
                inbound, action, ..
            } => {
                for tag in inbound {
                    if !inbound_tags.contains(tag) {
                        problems.push(format!("dns rule references unknown inbound: {tag}"));
                    }
                }
                action
            }
            DnsRule::Logical { rules, action, .. } => {
                for sub in rules {
                    check_dns_rule(sub, dns_tags, inbound_tags, problems);
                }
                action
            }
        };
        if let DnsAction::Route {
            server: Some(tag), ..
        } = action
        {
            if !dns_tags.contains(tag) {
                problems.push(format!("dns rule references unknown dns server: {tag}"));
            }
        }
    }
    for rule in &options.dns.rules {
        check_dns_rule(rule, &dns_tags, &inbound_tags, problems);
    }
    let check_resolver =
        |resolver: &Option<DomainResolver>, what: &str, problems: &mut Vec<String>| {
            if let Some(r) = resolver {
                check_dns_ref(&r.server, what, problems);
            }
        };
    check_resolver(
        &options.route.default_domain_resolver,
        "default_domain_resolver",
        problems,
    );
    for outbound in &options.outbounds {
        match &outbound.kind {
            OutboundKind::Direct {
                domain_resolver, ..
            }
            | OutboundKind::Socks {
                domain_resolver, ..
            }
            | OutboundKind::Shadowsocks {
                domain_resolver, ..
            }
            | OutboundKind::Vless {
                domain_resolver, ..
            }
            | OutboundKind::Vmess {
                domain_resolver, ..
            }
            | OutboundKind::Trojan {
                domain_resolver, ..
            }
            | OutboundKind::AnyTls {
                domain_resolver, ..
            }
            | OutboundKind::ShadowTls {
                domain_resolver, ..
            }
            | OutboundKind::Hysteria2 {
                domain_resolver, ..
            }
            | OutboundKind::Tuic {
                domain_resolver, ..
            } => check_resolver(domain_resolver, "domain_resolver", problems),
            _ => {}
        }
    }
}

/// Parse a Go-style duration (`300ms`, `30s`, `3m`, `1h30m`) as used by
/// `badoption.Duration` fields (option/group.go interval/idle_timeout).
pub fn parse_duration(s: &str) -> Option<std::time::Duration> {
    let mut rest = s.trim();
    if rest.is_empty() {
        return None;
    }
    let mut total = std::time::Duration::ZERO;
    while !rest.is_empty() {
        let split = rest
            .find(|c: char| c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let (num, tail) = rest.split_at(split);
        let value: f64 = num.parse().ok()?;
        let (unit, next) = ["ms", "us", "µs", "ns", "s", "m", "h"]
            .iter()
            .find_map(|u| tail.strip_prefix(u).map(|n| (*u, n)))?;
        let secs = match unit {
            "ns" => value / 1e9,
            "us" | "µs" => value / 1e6,
            "ms" => value / 1e3,
            "s" => value,
            "m" => value * 60.0,
            "h" => value * 3600.0,
            _ => unreachable!(),
        };
        total += std::time::Duration::from_secs_f64(secs);
        rest = next;
    }
    Some(total)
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
        let err = parse(r#"{"outbounds":[{"type":"ssh","tag":"a"}],"bogus":1}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unimplemented outbound type: ssh"), "{err}");
        assert!(err.contains("unknown top-level field: bogus"), "{err}");
    }

    #[test]
    fn quic_outbound_validation() {
        // option/hysteria2.go + protocol/hysteria2/outbound.go.
        let err = parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"a","server":"127.0.0.1",
               "server_port":443,"server_ports":["2000:3000"],"hop_interval":"30s",
               "obfs":{"type":"gecko","password":"x"},"tls":{"enabled":true}}]}"#,
        )
        .unwrap_err()
        .to_string();
        for want in ["server_ports", "hop_interval", "obfs(gecko)"] {
            assert!(err.contains(want), "{want} missing in {err}");
        }
        let err = parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"a","server":"127.0.0.1",
               "server_port":443,"obfs":{"type":"salamander"}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("missing obfs password"), "{err}");
        // option/tuic.go + protocol/tuic/outbound.go.
        let err = parse(
            r#"{"outbounds":[{"type":"tuic","tag":"a","server":"127.0.0.1",
               "server_port":443,"uuid":"nope","tls":{"enabled":true}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("invalid uuid"), "{err}");
        let err = parse(
            r#"{"outbounds":[{"type":"tuic","tag":"a","server":"127.0.0.1",
               "server_port":443,"uuid":"00000000-0000-0000-0000-000000000001",
               "udp_over_stream":true,"udp_relay_mode":"quic",
               "tls":{"enabled":true}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("udp_over_stream is conflict with udp_relay_mode"),
            "{err}"
        );
        // Valid forms parse (QUICOptions flattened, MemoryBytes string).
        parse(
            r#"{"outbounds":[
              {"type":"hysteria2","tag":"h","server":"example.com","server_port":443,
               "up_mbps":100,"down_mbps":200,
               "obfs":{"type":"salamander","password":"x"},"password":"y",
               "stream_receive_window":"8MB","idle_timeout":"30s",
               "tls":{"enabled":true,"server_name":"example.com"}},
              {"type":"tuic","tag":"t","server":"example.com","server_port":443,
               "uuid":"00000000-0000-0000-0000-000000000001","password":"y",
               "congestion_control":"bbr","udp_relay_mode":"native",
               "zero_rtt_handshake":true,"heartbeat":"10s",
               "tls":{"enabled":true,"alpn":["h3"]}}]}"#,
        )
        .unwrap();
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
