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
//!   actions: `option/rule.go`, `option/rule_action.go`; rule-sets:
//!   `option/rule_set.go` (plus SBR remote `path` cache field,
//!   `domain_is_ech`, listable `clash_mode`, `domain_match_strategy`).
//! - DNS options/servers: `option/dns.go` (`RawDNSOptions`,
//!   `DNSClientOptions`, typed server options; group server is an
//!   SBR/reF1nd extension, `GroupDNSServerOptions` in the SBR branch).
//! - DNS rules: `option/rule_dns.go` (`RawDefaultDNSRule`,
//!   `RawLogicalDNSRule`); DNS actions: `option/rule_action.go`
//!   (`DNSRouteActionOptions`, `DNSRouteActionPredefined`).
//! - Shadowsocks/VLESS/Trojan/VMess outbound fields:
//!   `option/shadowsocks.go`, `option/vless.go` (plus SBR `encryption`
//!   extension), `option/trojan.go`, `option/vmess.go`.
//! - TUN inbound fields: `option/tun.go` (`TunInboundOptions`, plus SBR
//!   `auto_redirect_disable_mark_mode`), `option/tun_platform.go`,
//!   `option/inbound.go` (`UDPNATBehavior`, `UDPTimeoutCompat`, legacy
//!   `InboundOptions`); construction/defaults: `protocol/tun/inbound.go`
//!   (MTU defaults, legacy-field rejection, auto_redirect requires
//!   auto_route, uid range parsing, MAC parsing); stack names and DNS
//!   mode/address derivation: sagernet/sing-tun `stack.go`, `tun.go`
//!   (`DNSModeOrDefault`, `Inet4DNSAddress`/`Inet6DNSAddress`);
//!   `constant/timeout.go` (UDPTimeout 5m, ICMPTimeout 10s).
//! - AnyTLS/ShadowTLS outbound fields: `option/anytls.go`
//!   (`AnyTLSOutboundOptions`), `option/shadowtls.go`
//!   (`ShadowTLSOutboundOptions`; note: official outbound has no
//!   `handshake` field, that is inbound-only).
//! - Outbound TLS fields: `option/tls.go` (`OutboundTLSOptions`);
//!   transport fields: `option/v2ray_transport.go`; multiplex:
//!   `option/multiplex.go`.
//! - Providers (SBR/reF1nd extension, Felixardian/sing-box branch SBR):
//!   `option/provider.go` (local/remote/inline, health_check, overrides),
//!   `option/group.go` `GroupCommonOption` (providers/exclude/include/
//!   use_all_providers), `constant/provider.go` type names,
//!   `provider/parser/{parser,sing_box,raw,link}.go` subscription formats.
//! - Endpoints: `option/wireguard.go` (`WireGuardEndpointOptions`,
//!   `WireGuardPeer`), `protocol/wireguard/endpoint.go` (detour vs
//!   listen_port conflict), `transport/wireguard/endpoint.go`
//!   (key decoding, missing allowed ips, reserved length, MTU
//!   default 1408), `transport/wireguard/client_bind.go` (reserved
//!   bytes patched at the bind layer). Other endpoint types are
//!   modeled for validation from `option/tailscale.go`,
//!   `option/masque.go`, `option/openvpn.go`,
//!   `option/openconnect.go`, `option/ikev2.go` and error
//!   explicitly as unimplemented.
//! - Domain resolver: `option/outbound.go` (`DomainResolveOptions`,
//!   string-or-object form), `option/route.go` (`default_domain_resolver`).
//! - Strategy names: `option/types.go` (`DomainStrategy`); server type
//!   names: `constant/dns.go`.
//!
//! Deviation policy: known-but-unimplemented sections/types/fields are
//! collected and reported as errors, never silently accepted. Official
//! sing-box would accept them; this is intentional until each is ported.

pub mod dns;
pub mod endpoint;
pub mod inbound;
pub mod outbound;
pub mod provider;
pub mod route;
pub mod rule_set;
pub mod service;
mod validate;

pub use dns::*;
pub use endpoint::*;
pub use inbound::*;
pub use outbound::*;
pub use provider::*;
pub use route::*;
pub use rule_set::*;
pub use service::*;
pub(crate) use validate::validate;

use serde::Deserialize;
use serde_json::{Map, Value};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(String),
}

pub(crate) fn invalid(msg: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(msg.into())
}

/// Top-level keys from `option/options.go` `_Options`, plus `providers`
/// which is an SBR/reF1nd extension (not in official sing-box).
pub(crate) const TOP_KEYS: &[&str] = &[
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
    pub log: LogOptions,
    pub ntp: NtpOptions,
    pub certificate: CertificateOptions,
    pub certificate_providers: Vec<CertificateProvider>,
    pub http_clients: Vec<HttpClient>,
    pub network_namespaces: Vec<NetworkNamespace>,
    pub services: Vec<Service>,
    pub experimental: ExperimentalOptions,
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub endpoints: Vec<Endpoint>,
    pub providers: Vec<Provider>,
    pub route: Route,
    pub dns: DnsOptions,
}

/// SBR/reF1nd extension: `option/provider.go`.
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
    // log/ntp/certificate(+providers)/http_clients/
    // network_namespaces/services/experimental are modeled in
    // service.rs; runtimes not yet ported fail at engine startup
    // listing all of them, never silently.
    let mut options = Options::default();
    if let Some(log) = obj.get("log") {
        match parse_log(log) {
            Ok(v) => options.log = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(ntp) = obj.get("ntp") {
        match parse_ntp(ntp) {
            Ok(v) => options.ntp = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(certificate) = obj.get("certificate") {
        match parse_certificate(certificate) {
            Ok(v) => options.certificate = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(providers) = obj.get("certificate_providers") {
        for (i, item) in as_array(providers, "certificate_providers", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_certificate_provider(item, i) {
                Ok(v) => {
                    if options.certificate_providers.iter().any(|p| p.tag == v.tag) {
                        problems.push(format!("duplicate certificate provider tag: {}", v.tag));
                    } else {
                        options.certificate_providers.push(v);
                    }
                }
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(clients) = obj.get("http_clients") {
        for item in as_array(clients, "http_clients", &mut problems) {
            match parse_http_client(item) {
                Ok(v) => {
                    if options.http_clients.iter().any(|c| c.tag == v.tag) {
                        problems.push(format!("duplicate http client tag: {}", v.tag));
                    } else {
                        options.http_clients.push(v);
                    }
                }
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(namespaces) = obj.get("network_namespaces") {
        for item in as_array(namespaces, "network_namespaces", &mut problems) {
            match parse_network_namespace(item) {
                Ok(v) => options.network_namespaces.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(services) = obj.get("services") {
        for (i, item) in as_array(services, "services", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_service(item, i) {
                Ok(v) => options.services.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(experimental) = obj.get("experimental") {
        match parse_experimental(experimental) {
            Ok(v) => options.experimental = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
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
    if let Some(endpoints) = obj.get("endpoints") {
        for (i, item) in as_array(endpoints, "endpoints", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_endpoint(item, i) {
                Ok(v) => options.endpoints.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(providers) = obj.get("providers") {
        for (i, item) in as_array(providers, "providers", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_provider(item, i) {
                Ok(v) => options.providers.push(v),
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

pub(crate) fn check_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    what: &str,
) -> Result<(), ConfigError> {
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

pub(crate) fn get_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_string)
}

pub(crate) fn get_u16(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    obj.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
}

pub(crate) fn get_bool(obj: &Map<String, Value>, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub(crate) fn get_str_list(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    match obj.get(key) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn tag_of(obj: &Map<String, Value>, index: usize) -> String {
    // Official sing-box defaults an empty tag to the index
    // (`option/options.go` checkInbounds/checkOutbounds).
    get_str(obj, "tag").unwrap_or_else(|| index.to_string())
}

/// badoption.HTTPHeader: object of name -> string or list of strings.
pub(crate) fn parse_headers(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Vec<(String, String)>, ConfigError> {
    let mut out = Vec::new();
    if let Some(headers) = obj.get("headers") {
        let headers = obj_of(headers, "headers")?;
        for (name, value) in headers {
            match value {
                Value::String(v) => out.push((name.clone(), v.clone())),
                Value::Array(values) => {
                    for v in values {
                        let v = v.as_str().ok_or_else(|| {
                            invalid(format!("{what}: headers.{name} must be strings"))
                        })?;
                        out.push((name.clone(), v.to_string()));
                    }
                }
                _ => {
                    return Err(invalid(format!(
                        "{what}: headers.{name} must be a string or list of strings"
                    )))
                }
            }
        }
    }
    Ok(out)
}

pub fn base64_decode_strict(s: &str) -> Option<Vec<u8>> {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut vals = [0u32; 4];
        let mut pad = 0;
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                pad += 1;
                if i < 2 {
                    return None;
                }
            } else {
                if pad > 0 {
                    return None;
                }
                vals[i] = TABLE.iter().position(|&t| t == c)? as u32;
            }
        }
        if pad > 2 {
            return None;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

pub(crate) const QUIC_KEYS: &[&str] = &[
    "idle_timeout",
    "keep_alive_period",
    "stream_receive_window",
    "connection_receive_window",
    "max_concurrent_streams",
    "initial_packet_size",
    "disable_path_mtu_discovery",
];

pub(crate) fn parse_memory_bytes(v: &Value) -> Option<u64> {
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

pub(crate) fn parse_quic(obj: &Map<String, Value>, what: &str) -> Result<QuicOptions, ConfigError> {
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
pub(crate) const DIALER_UNIMPL: &[&str] = &[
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

pub(crate) fn collect_unimpl(
    obj: &Map<String, Value>,
    what: &str,
    extra: &[&str],
) -> Result<(), ConfigError> {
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
    if bad.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what}: unimplemented fields: {}",
            bad.join(", ")
        )))
    }
}

pub(crate) fn server_of(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<(String, u16), ConfigError> {
    Ok((
        get_str(obj, "server").ok_or_else(|| invalid(format!("{what} missing server")))?,
        get_u16(obj, "server_port")
            .ok_or_else(|| invalid(format!("{what} missing server_port")))?,
    ))
}

/// OutboundTLSOptions (option/tls.go); utls/reality/ech/pinning unimplemented.
pub(crate) fn parse_tls(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<TlsOptions>, ConfigError> {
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
pub(crate) fn parse_transport(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<Transport>, ConfigError> {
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

pub(crate) fn parse_tls_transport(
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
pub(crate) const SS_METHODS: &[&str] = &[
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

pub fn parse_signed_duration(s: &str) -> Option<std::time::Duration> {
    // Magnitude only; sign handled by caller via the leading '-'.
    parse_duration(s.trim().strip_prefix('-').unwrap_or(s.trim()))
}

/// Detour field of a leaf outbound, if it has one.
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
        let err = parse(r#"{"outbounds":[{"type":"tor","tag":"a"}],"bogus":1}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unimplemented outbound type: tor"), "{err}");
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
    fn provider_config_validation() {
        // option/provider.go + provider/remote/remote.go errors.
        let err = parse(
            r#"{"providers":[{"type":"remote","tag":"p"},
                            {"type":"bogus","tag":"q"},
                            {"type":"local","tag":"p"}],
                "outbounds":[{"type":"selector","tag":"s","providers":["nope"],
                              "default":"bare"}]}"#,
        )
        .unwrap_err()
        .to_string();
        for want in [
            "provider URL is required",
            "unknown provider type: bogus",
            "provider path is required",
            "outbound provider not found: nope",
            "default outbound not found: bare",
        ] {
            assert!(err.contains(want), "{want} missing in {err}");
        }
        let err = parse(
            r#"{"providers":[{"type":"inline","tag":"p","outbounds":[]},
                            {"type":"inline","tag":"p","outbounds":[]}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("duplicate provider tag: p"), "{err}");
        let err = parse(
            r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com",
                              "path":"a","initial_path":"b",
                              "override_dialer":{"bind_interface":"eth0"},
                              "override_tls":{"utls":{"enabled":true}}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("provider path and initial_path are mutually exclusive"),
            "{err}"
        );
        // Subscription formats: box JSON drops groups/direct, raw links.
        let nodes = parse_subscription(
            r#"{"outbounds":[{"type":"direct","tag":"d"},
                            {"type":"socks","tag":"n","server":"127.0.0.1","server_port":1080}]}"#,
        )
        .unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].tag, "n");
        let nodes = parse_subscription(
            "ss://YWVzLTI1Ni1nY206cGFzcw@127.0.0.1:8388#node1\ntrojan://pw@127.0.0.1:443?sni=example.com#node2",
        )
        .unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "node1");
        let err = parse_subscription("proxies:\n  - name: x")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("clash subscription format unimplemented"),
            "{err}"
        );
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
