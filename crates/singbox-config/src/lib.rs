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
    pub endpoints: Vec<Endpoint>,
    pub providers: Vec<Provider>,
    pub route: Route,
    pub dns: DnsOptions,
}

/// SBR/reF1nd extension: `option/provider.go`.
#[derive(Debug, Clone)]
pub struct Provider {
    pub tag: String,
    pub kind: ProviderKind,
}

#[derive(Debug, Clone)]
pub enum ProviderKind {
    Local {
        path: String,
        health_check: HealthCheck,
        overrides: ProviderOverrides,
    },
    Remote {
        url: String,
        path: Option<String>,
        initial_path: Option<String>,
        user_agent: Option<String>,
        update_interval: Option<String>,
        exclude: Option<String>,
        include: Option<String>,
        health_check: HealthCheck,
        overrides: ProviderOverrides,
        download_detour: Option<String>,
    },
    Inline {
        outbounds: Vec<Outbound>,
        health_check: HealthCheck,
    },
}

/// `option/provider.go` ProviderHealthCheckOptions. Defaults applied in
/// core (adapter/provider/adapter.go NewAdapter: timeout 3s, interval
/// 10m with 1m minimum).
#[derive(Debug, Clone, Default)]
pub struct HealthCheck {
    pub enabled: bool,
    pub url: Option<String>,
    pub interval: Option<String>,
    pub timeout: Option<String>,
}

/// Supported subset of override_dialer/override_tls/override_anytls
/// (`option/provider.go`); other fields are explicit unimplemented errors.
#[derive(Debug, Clone, Default)]
pub struct ProviderOverrides {
    pub dialer_detour: Option<String>,
    pub dialer_domain_resolver: Option<DomainResolver>,
    pub tls_enabled: Option<bool>,
    pub tls_disable_sni: Option<bool>,
    pub tls_server_name: Option<String>,
    pub tls_insecure: Option<bool>,
    pub anytls_client_metadata: Option<String>,
}

/// `option/group.go` GroupCommonOption provider binding.
#[derive(Debug, Clone, Default)]
pub struct GroupProviders {
    pub providers: Vec<String>,
    pub exclude: Option<String>,
    pub include: Option<String>,
    pub use_all_providers: bool,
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
        /// ListenOptions.udp_timeout (option/inbound.go
        /// UDPTimeoutCompat: bare number = seconds); None = 5m
        /// default (constant/timeout.go UDPTimeout).
        udp_timeout: Option<String>,
    },
    Tun(Box<TunOptions>),
}

/// `option/tun.go` TunInboundOptions (all fields; SBR branch adds
/// `auto_redirect_disable_mark_mode`). Platform side-effect fields
/// (auto_route/strict_route/include_*/...) are modeled and validated
/// here; the runtime errors explicitly when they are set without a
/// platform implementation (see singbox-core `tun.rs`).
#[derive(Debug, Clone, Default)]
pub struct TunOptions {
    pub interface_name: Option<String>,
    pub netns: Option<String>,
    /// 0 = official default (protocol/tun/inbound.go: Android 9000,
    /// NetworkExtension 4064, otherwise 65535; host may override).
    pub mtu: u32,
    pub address: Vec<String>,
    /// "", "disabled", "native" or "hijack" (sing-tun tun.go).
    pub dns_mode: String,
    pub dns_address: Vec<String>,
    pub auto_route: bool,
    pub iproute2_table_index: i64,
    pub iproute2_rule_index: i64,
    pub auto_redirect: bool,
    /// SBR/reF1nd extension (not in official sing-box).
    pub auto_redirect_disable_mark_mode: bool,
    pub auto_redirect_input_mark: u32,
    pub auto_redirect_output_mark: u32,
    pub auto_redirect_reset_mark: u32,
    pub auto_redirect_nfqueue: u16,
    pub auto_redirect_iproute2_fallback_rule_index: i64,
    pub exclude_mptcp: bool,
    pub loopback_address: Vec<String>,
    pub strict_route: bool,
    pub route_address: Vec<String>,
    pub route_address_set: Vec<String>,
    pub route_exclude_address: Vec<String>,
    pub route_exclude_address_set: Vec<String>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_uid: Vec<u32>,
    pub include_uid_range: Vec<String>,
    pub exclude_uid: Vec<u32>,
    pub exclude_uid_range: Vec<String>,
    pub include_android_user: Vec<i64>,
    pub include_package: Vec<String>,
    pub exclude_package: Vec<String>,
    pub include_mac_address: Vec<String>,
    pub exclude_mac_address: Vec<String>,
    /// Normalized Go duration string; a bare number means seconds
    /// (`UDPTimeoutCompat`, option/inbound.go). None = 5m default
    /// (constant/timeout.go UDPTimeout).
    pub udp_timeout: Option<String>,
    /// "", "endpoint_independent", "address_dependent" or
    /// "address_and_port_dependent" (`UDPNATBehavior`).
    pub udp_mapping: String,
    pub udp_filtering: String,
    pub udp_nat_max: u32,
    pub multi_queue: bool,
    pub platform: Option<TunPlatformOptions>,
    /// Deprecated upstream but still parsed: "", "go", "system",
    /// "gvisor" or "mixed" (sing-tun stack.go NewStack).
    pub stack: String,
}

/// `option/tun_platform.go` TunPlatformOptions.
#[derive(Debug, Clone, Default)]
pub struct TunPlatformOptions {
    pub http_proxy: Option<TunHttpProxyOptions>,
}

#[derive(Debug, Clone, Default)]
pub struct TunHttpProxyOptions {
    pub enabled: bool,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub bypass_domain: Vec<String>,
    pub match_domain: Vec<String>,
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
    /// DialerOptions.network restriction (option/outbound.go);
    /// empty = all networks the outbound supports.
    pub network: Vec<String>,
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
        group: GroupProviders,
    },
    UrlTest {
        outbounds: Vec<String>,
        url: Option<String>,
        interval: Option<String>,
        tolerance: Option<u16>,
        idle_timeout: Option<String>,
        interrupt_exist_connections: bool,
        group: GroupProviders,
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
        /// option/vless.go packet_encoding; None (absent) defaults
        /// to xudp, Some("") is plain length-prefixed UDP
        /// (protocol/vless/outbound.go NewOutbound).
        packet_encoding: Option<String>,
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
        /// option/vmess.go packet_encoding: ""/absent = plain
        /// CommandUDP chunk packets, packetaddr, xudp
        /// (protocol/vmess/outbound.go NewOutbound switch).
        packet_encoding: String,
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
    /// option/ssh.go SSHOutboundOptions.
    Ssh {
        server: String,
        server_port: u16,
        user: String,
        password: String,
        private_key: Vec<String>,
        private_key_path: String,
        private_key_passphrase: String,
        host_key: Vec<String>,
        host_key_algorithms: Vec<String>,
        client_version: String,
        cipher: Vec<String>,
        mac: Vec<String>,
        kex_algorithm: Vec<String>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/simple.go HTTPOutboundOptions (HTTP/1 CONNECT subset;
    /// version 2/3 error explicitly, see parse).
    Http {
        server: String,
        server_port: u16,
        username: String,
        password: String,
        path: String,
        headers: Vec<(String, String)>,
        version: i64,
        tls: Option<TlsOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// SBR extension (not in official sing-box).
    LoadBalance {
        outbounds: Vec<String>,
        strategy: Option<String>,
        group: GroupProviders,
    },
}

/// Endpoint node (`option/options.go` endpoints; endpoints share the
/// outbound tag namespace and can be routed to / group members).
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub tag: String,
    pub kind: EndpointKind,
}

#[derive(Debug, Clone)]
pub enum EndpointKind {
    WireGuard(Box<WireGuardOptions>),
    /// Modeled for validation, not implemented (parse errors).
    Unimplemented {
        type_name: String,
    },
}

/// `option/wireguard.go` WireGuardEndpointOptions (+ DialerOptions).
#[derive(Debug, Clone, Default)]
pub struct WireGuardOptions {
    pub system: bool,
    pub name: String,
    /// 0 = default 1408 (transport/wireguard/endpoint.go NewEndpoint).
    pub mtu: u32,
    pub address: Vec<String>,
    pub private_key: String,
    pub listen_port: u16,
    pub peers: Vec<WireGuardPeer>,
    /// badoption.Duration; None = 5m default (constant.UDPTimeout,
    /// applied in protocol/wireguard/endpoint.go NewEndpoint).
    pub udp_timeout: Option<String>,
    pub udp_mapping: String,
    pub udp_filtering: String,
    pub udp_nat_max: u32,
    pub workers: i64,
    pub on_demand: bool,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub network: Vec<String>,
}

/// `option/wireguard.go` WireGuardPeer. Note the peer endpoint is
/// `address`+`port` here (not server/server_port).
#[derive(Debug, Clone, Default)]
pub struct WireGuardPeer {
    pub address: String,
    pub port: u16,
    pub public_key: String,
    pub pre_shared_key: String,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive_interval: u16,
    pub reserved: Vec<u8>,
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

/// badoption.HTTPHeader: object of name -> string or list of strings.
fn parse_headers(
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
                    "udp_timeout",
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
            // ListenOptions.udp_timeout (UDPTimeoutCompat).
            let udp_timeout = match obj.get("udp_timeout") {
                None => None,
                Some(Value::Number(n)) => match n.as_i64() {
                    Some(secs) if secs >= 0 => Some(format!("{secs}s")),
                    _ => return Err(invalid("mixed inbound: invalid udp_timeout")),
                },
                Some(Value::String(v)) if parse_duration(v).is_some() => Some(v.clone()),
                Some(_) => return Err(invalid("mixed inbound: invalid udp_timeout")),
            };
            Ok(Inbound {
                tag,
                kind: InboundKind::Mixed {
                    listen: get_str(obj, "listen").unwrap_or_else(|| "127.0.0.1".into()),
                    listen_port: get_u16(obj, "listen_port").unwrap_or(0),
                    users,
                    udp_timeout,
                },
            })
        }
        "tun" => Ok(Inbound {
            tag,
            kind: InboundKind::Tun(Box::new(parse_tun(obj)?)),
        }),
        other => Err(invalid(format!("unimplemented inbound type: {other}"))),
    }
}

/// TUN inbound: `option/tun.go` + `protocol/tun/inbound.go` NewInbound
/// validation. All problems are collected and reported at once.
fn parse_tun(obj: &Map<String, Value>) -> Result<TunOptions, ConfigError> {
    const KEYS: &[&str] = &[
        "type",
        "tag",
        "interface_name",
        "netns",
        "mtu",
        "address",
        "dns_mode",
        "dns_address",
        "auto_route",
        "iproute2_table_index",
        "iproute2_rule_index",
        "auto_redirect",
        "auto_redirect_disable_mark_mode",
        "auto_redirect_input_mark",
        "auto_redirect_output_mark",
        "auto_redirect_reset_mark",
        "auto_redirect_nfqueue",
        "auto_redirect_iproute2_fallback_rule_index",
        "exclude_mptcp",
        "loopback_address",
        "strict_route",
        "route_address",
        "route_address_set",
        "route_exclude_address",
        "route_exclude_address_set",
        "include_interface",
        "exclude_interface",
        "include_uid",
        "include_uid_range",
        "exclude_uid",
        "exclude_uid_range",
        "include_android_user",
        "include_package",
        "exclude_package",
        "include_mac_address",
        "exclude_mac_address",
        "udp_timeout",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "multi_queue",
        "platform",
        "stack",
        // Deprecated/removed upstream fields: recognized so the official
        // rejection messages can be produced instead of "unknown field".
        "gso",
        "inet4_address",
        "inet6_address",
        "inet4_route_address",
        "inet6_route_address",
        "inet4_route_exclude_address",
        "inet6_route_exclude_address",
        "endpoint_independent_nat",
        "sniff",
        "sniff_override_destination",
        "sniff_timeout",
        "domain_strategy",
        "udp_disable_domain_unmapping",
    ];
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if !KEYS.contains(&key.as_str()) {
            problems.push(format!("tun inbound: unknown/unimplemented field: {key}"));
        }
    }
    // protocol/tun/inbound.go NewInbound legacy rejections (verbatim).
    if [
        "inet4_address",
        "inet6_address",
        "inet4_route_address",
        "inet6_route_address",
        "inet4_route_exclude_address",
        "inet6_route_exclude_address",
    ]
    .iter()
    .any(|k| !get_str_list(obj, k).is_empty())
    {
        problems.push(
            "legacy tun address fields are deprecated in sing-box 1.10.0 and removed in sing-box 1.12.0"
                .into(),
        );
    }
    if get_bool(obj, "gso") {
        problems.push(
            "GSO option in tun is deprecated in sing-box 1.11.0 and removed in sing-box 1.12.0"
                .into(),
        );
    }
    if get_bool(obj, "sniff")
        || get_bool(obj, "sniff_override_destination")
        || obj.get("sniff_timeout").is_some_and(|v| !v.is_null())
        || get_str(obj, "domain_strategy").is_some_and(|s| !s.is_empty())
        || get_bool(obj, "udp_disable_domain_unmapping")
    {
        problems.push(
            "legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, checkout migration: https://sing-box.sagernet.org/en/docs/migration/#migrate-legacy-inbound-fields-to-rule-actions"
                .into(),
        );
    }
    if get_bool(obj, "endpoint_independent_nat") {
        // Removed upstream (merged into udp_mapping/udp_filtering);
        // official silently ignores it, we error explicitly per policy.
        problems.push(
            "tun inbound: endpoint_independent_nat is removed upstream, use udp_mapping/udp_filtering"
                .into(),
        );
    }

    let mut tun = TunOptions {
        interface_name: get_str(obj, "interface_name").filter(|s| !s.is_empty()),
        netns: get_str(obj, "netns").filter(|s| !s.is_empty()),
        dns_mode: get_str(obj, "dns_mode").unwrap_or_default(),
        dns_address: get_str_list(obj, "dns_address"),
        auto_route: get_bool(obj, "auto_route"),
        auto_redirect: get_bool(obj, "auto_redirect"),
        auto_redirect_disable_mark_mode: get_bool(obj, "auto_redirect_disable_mark_mode"),
        exclude_mptcp: get_bool(obj, "exclude_mptcp"),
        loopback_address: get_str_list(obj, "loopback_address"),
        strict_route: get_bool(obj, "strict_route"),
        route_address: get_str_list(obj, "route_address"),
        route_address_set: get_str_list(obj, "route_address_set"),
        route_exclude_address: get_str_list(obj, "route_exclude_address"),
        route_exclude_address_set: get_str_list(obj, "route_exclude_address_set"),
        include_interface: get_str_list(obj, "include_interface"),
        exclude_interface: get_str_list(obj, "exclude_interface"),
        include_uid_range: get_str_list(obj, "include_uid_range"),
        exclude_uid_range: get_str_list(obj, "exclude_uid_range"),
        include_package: get_str_list(obj, "include_package"),
        exclude_package: get_str_list(obj, "exclude_package"),
        include_mac_address: get_str_list(obj, "include_mac_address"),
        exclude_mac_address: get_str_list(obj, "exclude_mac_address"),
        udp_mapping: get_str(obj, "udp_mapping").unwrap_or_default(),
        udp_filtering: get_str(obj, "udp_filtering").unwrap_or_default(),
        multi_queue: get_bool(obj, "multi_queue"),
        stack: get_str(obj, "stack").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        ..Default::default()
    };

    // Wrong-typed scalar fields must not silently default.
    let mut check_str = |key: &str| {
        if let Some(v) = obj.get(key) {
            if !v.is_string() {
                problems.push(format!("tun inbound: {key} must be a string"));
            }
        }
    };
    for key in [
        "interface_name",
        "netns",
        "dns_mode",
        "udp_mapping",
        "udp_filtering",
        "stack",
    ] {
        check_str(key);
    }
    let mut get_u32 = |key: &str| -> u32 {
        match obj.get(key) {
            None => 0,
            Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key} must be an unsigned integer"));
                    0
                }
            },
        }
    };
    tun.mtu = get_u32("mtu");
    tun.udp_nat_max = get_u32("udp_nat_max");
    let mut get_i64 = |key: &str| -> i64 {
        match obj.get(key) {
            None => 0,
            Some(v) => match v.as_i64() {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key} must be an integer"));
                    0
                }
            },
        }
    };
    tun.iproute2_table_index = get_i64("iproute2_table_index");
    tun.iproute2_rule_index = get_i64("iproute2_rule_index");
    tun.auto_redirect_iproute2_fallback_rule_index =
        get_i64("auto_redirect_iproute2_fallback_rule_index");
    tun.auto_redirect_nfqueue = match obj.get("auto_redirect_nfqueue") {
        None => 0,
        Some(v) => match v.as_u64().and_then(|n| u16::try_from(n).ok()) {
            Some(n) => n,
            None => {
                problems.push("tun inbound: auto_redirect_nfqueue must be 0-65535".into());
                0
            }
        },
    };
    // FwMark (option/tun.go): number, or string parsed base-0 ("0x...").
    let mut get_mark = |key: &str| -> u32 {
        match obj.get(key) {
            None => 0,
            Some(Value::Number(n)) => match n.as_u64().and_then(|n| u32::try_from(n).ok()) {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key}: invalid number or string mark"));
                    0
                }
            },
            Some(Value::String(s)) => {
                let parsed = s
                    .strip_prefix("0x")
                    .or_else(|| s.strip_prefix("0X"))
                    .map(|h| u32::from_str_radix(h, 16))
                    .unwrap_or_else(|| s.parse::<u32>());
                match parsed {
                    Ok(n) => n,
                    Err(_) => {
                        problems.push(format!("tun inbound: {key}: invalid number or string mark"));
                        0
                    }
                }
            }
            Some(_) => {
                problems.push(format!("tun inbound: {key}: invalid number or string mark"));
                0
            }
        }
    };
    tun.auto_redirect_input_mark = get_mark("auto_redirect_input_mark");
    tun.auto_redirect_output_mark = get_mark("auto_redirect_output_mark");
    tun.auto_redirect_reset_mark = get_mark("auto_redirect_reset_mark");

    let mut get_u32_list = |key: &str| -> Vec<u32> {
        match obj.get(key) {
            None => Vec::new(),
            Some(Value::Number(n)) => match n.as_u64().and_then(|n| u32::try_from(n).ok()) {
                Some(n) => vec![n],
                None => {
                    problems.push(format!("tun inbound: {key} must be unsigned integers"));
                    Vec::new()
                }
            },
            Some(Value::Array(a)) => {
                let mut out = Vec::new();
                for v in a {
                    match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                        Some(n) => out.push(n),
                        None => {
                            problems.push(format!("tun inbound: {key} must be unsigned integers"))
                        }
                    }
                }
                out
            }
            Some(_) => {
                problems.push(format!("tun inbound: {key} must be unsigned integers"));
                Vec::new()
            }
        }
    };
    tun.include_uid = get_u32_list("include_uid");
    tun.exclude_uid = get_u32_list("exclude_uid");
    tun.include_android_user = match obj.get("include_android_user") {
        None => Vec::new(),
        Some(Value::Number(n)) => n.as_i64().into_iter().collect(),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_i64).collect(),
        Some(_) => {
            problems.push("tun inbound: include_android_user must be integers".into());
            Vec::new()
        }
    };

    // Prefix/address validation (netip.Prefix / netip.Addr upstream).
    for (key, list) in [
        ("address", &tun.address),
        ("route_address", &tun.route_address),
        ("route_exclude_address", &tun.route_exclude_address),
    ] {
        for prefix in list {
            if parse_cidr(prefix).is_none() {
                problems.push(format!("tun inbound: invalid {key} prefix: {prefix}"));
            }
        }
    }
    for (key, list) in [
        ("dns_address", &tun.dns_address),
        ("loopback_address", &tun.loopback_address),
    ] {
        for addr in list {
            if addr.parse::<std::net::IpAddr>().is_err() {
                problems.push(format!("tun inbound: invalid {key} address: {addr}"));
            }
        }
    }
    if !matches!(tun.dns_mode.as_str(), "" | "disabled" | "native" | "hijack") {
        problems.push(format!("tun inbound: unknown dns_mode: {}", tun.dns_mode));
    }
    for (key, value) in [
        ("udp_mapping", &tun.udp_mapping),
        ("udp_filtering", &tun.udp_filtering),
    ] {
        if !matches!(
            value.as_str(),
            "" | "endpoint_independent" | "address_dependent" | "address_and_port_dependent"
        ) {
            problems.push(format!(
                "tun inbound: {key}: unknown UDP NAT behavior: {value}"
            ));
        }
    }
    // sing-tun stack.go NewStack names; unknown stack is an error there.
    if !matches!(
        tun.stack.as_str(),
        "" | "go" | "system" | "gvisor" | "mixed"
    ) {
        problems.push(format!("unknown stack: {}", tun.stack));
    }
    // protocol/tun/inbound.go: auto_redirect requires auto_route.
    if tun.auto_redirect && !tun.auto_route {
        problems.push("`auto_route` is required by `auto_redirect`".into());
    }
    // uid ranges "start:end" (protocol/tun/inbound.go parseRange).
    for (key, list) in [
        ("include_uid_range", &tun.include_uid_range),
        ("exclude_uid_range", &tun.exclude_uid_range),
    ] {
        for range in list {
            let valid = range
                .split_once(':')
                .is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok());
            if !valid {
                problems.push(format!("tun inbound: parse {key}: invalid range: {range}"));
            }
        }
    }
    // MAC addresses (net.ParseMAC upstream).
    for (key, list) in [
        ("include_mac_address", &tun.include_mac_address),
        ("exclude_mac_address", &tun.exclude_mac_address),
    ] {
        for mac in list {
            let parts: Vec<&str> = mac.split([':', '-']).collect();
            let valid = parts.len() == 6
                && parts
                    .iter()
                    .all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok());
            if !valid {
                problems.push(format!(
                    "tun inbound: parse {key}: invalid MAC address: {mac}"
                ));
            }
        }
    }
    // UDPTimeoutCompat: number = seconds, else Go duration string.
    tun.udp_timeout = match obj.get("udp_timeout") {
        None => None,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(secs) if secs >= 0 => Some(format!("{secs}s")),
            _ => {
                problems.push("tun inbound: invalid udp_timeout".into());
                None
            }
        },
        Some(Value::String(s)) => {
            if parse_duration(s).is_some() {
                Some(s.clone())
            } else {
                problems.push(format!("tun inbound: invalid udp_timeout: {s}"));
                None
            }
        }
        Some(_) => {
            problems.push("tun inbound: invalid udp_timeout".into());
            None
        }
    };
    // platform.http_proxy (option/tun_platform.go).
    if let Some(platform) = obj.get("platform") {
        match platform.as_object() {
            None => problems.push("tun inbound: platform must be an object".into()),
            Some(platform) => {
                for key in platform.keys() {
                    if key != "http_proxy" {
                        problems.push(format!(
                            "tun inbound: platform: unknown/unimplemented field: {key}"
                        ));
                    }
                }
                if let Some(proxy) = platform.get("http_proxy") {
                    match proxy.as_object() {
                        None => problems
                            .push("tun inbound: platform.http_proxy must be an object".into()),
                        Some(proxy) => {
                            for key in proxy.keys() {
                                if ![
                                    "enabled",
                                    "server",
                                    "server_port",
                                    "bypass_domain",
                                    "match_domain",
                                ]
                                .contains(&key.as_str())
                                {
                                    problems.push(format!(
                                        "tun inbound: platform.http_proxy: unknown/unimplemented field: {key}"
                                    ));
                                }
                            }
                            tun.platform = Some(TunPlatformOptions {
                                http_proxy: Some(TunHttpProxyOptions {
                                    enabled: get_bool(proxy, "enabled"),
                                    server: get_str(proxy, "server"),
                                    server_port: get_u16(proxy, "server_port"),
                                    bypass_domain: get_str_list(proxy, "bypass_domain"),
                                    match_domain: get_str_list(proxy, "match_domain"),
                                }),
                            });
                        }
                    }
                } else {
                    tun.platform = Some(TunPlatformOptions::default());
                }
            }
        }
    }

    if problems.is_empty() {
        Ok(tun)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

/// Endpoint parsing. WireGuard is implemented; the other official
/// endpoint types are field-modeled (option/tailscale.go,
/// option/masque.go, option/openvpn.go, option/openconnect.go,
/// option/ikev2.go) and rejected as unimplemented, listing unknown
/// fields too.
fn parse_endpoint(v: &Value, index: usize) -> Result<Endpoint, ConfigError> {
    let obj = obj_of(v, "endpoint")?;
    let ty = get_str(obj, "type").ok_or_else(|| invalid("endpoint missing type"))?;
    let tag = tag_of(obj, index);
    match ty.as_str() {
        "wireguard" => Ok(Endpoint {
            tag,
            kind: EndpointKind::WireGuard(Box::new(parse_wireguard(obj)?)),
        }),
        "tailscale" | "masque-client" | "masque-server" | "openvpn-client" | "openvpn-server"
        | "openconnect" | "ikev2-client" | "ikev2-server" => {
            let mut keys: Vec<&str> = vec!["type", "tag", "detour", "domain_resolver", "network"];
            keys.extend(DIALER_UNIMPL);
            keys.extend(match ty.as_str() {
                "tailscale" => &[
                    "state_directory",
                    "auth_key",
                    "control_url",
                    "ephemeral",
                    "hostname",
                    "accept_routes",
                    "exit_node",
                    "exit_node_allow_lan_access",
                    "advertise_routes",
                    "advertise_exit_node",
                    "advertise_tags",
                    "listen_port",
                    "relay_server_port",
                    "relay_server_static_endpoints",
                    "system_interface",
                    "system_interface_name",
                    "system_interface_mtu",
                    "udp_timeout",
                    "ssh_server",
                    "taildrop_directory",
                    "on_demand",
                ][..],
                "masque-client" | "masque-server" => &[
                    "system",
                    "name",
                    "mtu",
                    "udp_mapping",
                    "udp_filtering",
                    "udp_nat_max",
                    "server",
                    "server_port",
                    "username",
                    "password",
                    "users",
                    "tls",
                    "protocol",
                    "path",
                    "headers",
                    "version",
                    "disable_version_fallback",
                    "http2_connect_mode",
                    "capsule_include_context_id",
                    "address",
                    "advertise_routes",
                    "udp_timeout",
                    "on_demand",
                    "listen",
                    "listen_port",
                ][..],
                "openvpn-client" | "openvpn-server" => &[
                    "system",
                    "name",
                    "mtu",
                    "udp_mapping",
                    "udp_filtering",
                    "udp_nat_max",
                    "server",
                    "server_port",
                    "mode",
                    "network",
                    "servers",
                    "remote_random",
                    "address",
                    "peer_address",
                    "peer_address_ipv6",
                    "topology",
                    "username",
                    "password",
                    "users",
                    "auth_retry",
                    "static_challenge",
                    "static_key",
                    "static_key_path",
                    "key_direction",
                    "tls",
                    "cipher",
                    "data_ciphers",
                    "auth",
                    "mss_fix",
                    "fragment",
                    "replay_window",
                    "compression",
                    "route_no_pull",
                    "pull_filters",
                    "routes",
                    "redirect_gateway",
                    "block_ipv6",
                    "udp_timeout",
                    "on_demand",
                    "listen",
                    "listen_port",
                ][..],
                "openconnect" => &[
                    "system",
                    "name",
                    "udp_timeout",
                    "udp_mapping",
                    "udp_filtering",
                    "udp_nat_max",
                    "server",
                    "flavor",
                    "username",
                    "password",
                    "auth_group",
                    "cookie",
                    "token",
                    "reported_os",
                    "user_agent",
                    "version",
                    "local_hostname",
                    "mobile",
                    "csd",
                    "hip",
                    "tncc",
                    "fortinet_host_check",
                    "no_udp",
                    "dtls_local_port",
                    "compression_disabled",
                    "compression_mode",
                    "ipv6_disabled",
                    "mtu",
                    "base_mtu",
                    "dpd_interval",
                    "reconnect_timeout",
                    "allow_insecure_crypto",
                    "tls",
                    "form_entries",
                    "on_demand",
                ][..],
                _ => &[
                    "system",
                    "name",
                    "mtu",
                    "udp_mapping",
                    "udp_filtering",
                    "udp_nat_max",
                    "server",
                    "server_port",
                    "ike_proposals",
                    "esp_proposals",
                    "post_quantum",
                    "dpd_interval",
                    "ike_lifetime",
                    "child_lifetime",
                    "transport",
                    "nat_traversal_port",
                    "tcp_fallback",
                    "local_id",
                    "remote_id",
                    "certificate",
                    "certificate_path",
                    "pre_shared_key",
                    "username",
                    "password",
                    "users",
                    "client_certificate",
                    "client_certificate_path",
                    "client_key",
                    "client_key_path",
                    "eap_tls",
                    "address",
                    "advertise_routes",
                    "udp_timeout",
                    "on_demand",
                    "listen",
                    "listen_port",
                ][..],
            });
            let mut problems = vec![format!("unimplemented endpoint type: {ty}")];
            for key in obj.keys() {
                if !keys.contains(&key.as_str()) {
                    problems.push(format!("{ty} endpoint: unknown field: {key}"));
                }
            }
            Err(invalid(problems.join("; ")))
        }
        other => Err(invalid(format!("unknown endpoint type: {other}"))),
    }
}

/// option/wireguard.go + protocol/wireguard/endpoint.go +
/// transport/wireguard/endpoint.go validation, problems listed all
/// at once.
fn parse_wireguard(obj: &Map<String, Value>) -> Result<WireGuardOptions, ConfigError> {
    let mut keys = vec![
        "type",
        "tag",
        "system",
        "name",
        "mtu",
        "address",
        "private_key",
        "listen_port",
        "peers",
        "udp_timeout",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "workers",
        "on_demand",
        "detour",
        "domain_resolver",
        "network",
    ];
    keys.extend(DIALER_UNIMPL);
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if !keys.contains(&key.as_str()) {
            problems.push(format!("wireguard endpoint: unknown field: {key}"));
        }
    }
    // DialerOptions fields we do not implement (non-empty = error).
    for key in DIALER_UNIMPL {
        if obj.get(*key).is_some_and(|v| {
            !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
        }) {
            problems.push(format!("wireguard endpoint: unimplemented field: {key}"));
        }
    }
    let mut wg = WireGuardOptions {
        system: get_bool(obj, "system"),
        name: get_str(obj, "name").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        private_key: get_str(obj, "private_key").unwrap_or_default(),
        udp_mapping: get_str(obj, "udp_mapping").unwrap_or_default(),
        udp_filtering: get_str(obj, "udp_filtering").unwrap_or_default(),
        on_demand: get_bool(obj, "on_demand"),
        detour: get_str(obj, "detour").filter(|d| !d.is_empty()),
        network: get_str_list(obj, "network"),
        ..Default::default()
    };
    wg.mtu = match obj.get("mtu") {
        None => 0,
        Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
            Some(n) => n,
            None => {
                problems.push("wireguard endpoint: mtu must be an unsigned integer".into());
                0
            }
        },
    };
    wg.listen_port = match obj.get("listen_port") {
        None => 0,
        Some(_) => match get_u16(obj, "listen_port") {
            Some(n) => n,
            None => {
                problems.push("wireguard endpoint: listen_port must be 0-65535".into());
                0
            }
        },
    };
    wg.udp_nat_max = match obj.get("udp_nat_max") {
        None => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| {
                problems.push("wireguard endpoint: udp_nat_max must be an unsigned integer".into());
                0
            }),
    };
    wg.workers = match obj.get("workers") {
        None => 0,
        Some(v) => v.as_i64().unwrap_or_else(|| {
            problems.push("wireguard endpoint: workers must be an integer".into());
            0
        }),
    };
    // transport/wireguard/endpoint.go: missing private key / decode.
    if wg.private_key.is_empty() {
        problems.push("missing private key".into());
    } else {
        match base64_decode_strict(&wg.private_key) {
            Some(bytes) if bytes.len() == 32 => {}
            Some(bytes) => problems.push(format!(
                "invalid private key, required 32 bytes, got {}",
                bytes.len()
            )),
            None => problems.push("decode private key: illegal base64 data".into()),
        }
    }
    for prefix in &wg.address {
        if parse_cidr(prefix).is_none() {
            problems.push(format!(
                "wireguard endpoint: invalid address prefix: {prefix}"
            ));
        }
    }
    // protocol/wireguard/endpoint.go NewEndpoint conflict.
    if wg.detour.is_some() && wg.listen_port != 0 {
        problems.push("`listen_port` is conflict with `detour`".into());
    }
    for (key, value) in [
        ("udp_mapping", &wg.udp_mapping),
        ("udp_filtering", &wg.udp_filtering),
    ] {
        if !matches!(
            value.as_str(),
            "" | "endpoint_independent" | "address_dependent" | "address_and_port_dependent"
        ) {
            problems.push(format!(
                "wireguard endpoint: {key}: unknown UDP NAT behavior: {value}"
            ));
        }
    }
    wg.udp_timeout = match obj.get("udp_timeout") {
        None => None,
        Some(Value::String(s)) if parse_duration(s).is_some() => Some(s.clone()),
        Some(_) => {
            problems.push("wireguard endpoint: invalid udp_timeout".into());
            None
        }
    };
    wg.domain_resolver = match opt_resolver(obj) {
        Ok(r) => r,
        Err(e) => {
            problems.push(e.to_string());
            None
        }
    };
    if let Some(peers) = obj.get("peers") {
        match peers.as_array() {
            None => problems.push("wireguard endpoint: peers must be an array".into()),
            Some(peers) => {
                for (i, peer) in peers.iter().enumerate() {
                    match parse_wireguard_peer(peer, i) {
                        Ok(peer) => wg.peers.push(peer),
                        Err(e) => problems.push(e.to_string()),
                    }
                }
            }
        }
    }
    if problems.is_empty() {
        Ok(wg)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

fn parse_wireguard_peer(v: &Value, index: usize) -> Result<WireGuardPeer, ConfigError> {
    let obj = obj_of(v, "wireguard peer")?;
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if ![
            "address",
            "port",
            "public_key",
            "pre_shared_key",
            "allowed_ips",
            "persistent_keepalive_interval",
            "reserved",
        ]
        .contains(&key.as_str())
        {
            problems.push(format!("wireguard peer {index}: unknown field: {key}"));
        }
    }
    let mut peer = WireGuardPeer {
        address: get_str(obj, "address").unwrap_or_default(),
        public_key: get_str(obj, "public_key").unwrap_or_default(),
        pre_shared_key: get_str(obj, "pre_shared_key").unwrap_or_default(),
        allowed_ips: get_str_list(obj, "allowed_ips"),
        ..Default::default()
    };
    peer.port = match obj.get("port") {
        None => 0,
        Some(_) => get_u16(obj, "port").unwrap_or_else(|| {
            problems.push(format!("wireguard peer {index}: port must be 0-65535"));
            0
        }),
    };
    peer.persistent_keepalive_interval = match obj.get("persistent_keepalive_interval") {
        None => 0,
        Some(_) => get_u16(obj, "persistent_keepalive_interval").unwrap_or_else(|| {
            problems.push(format!(
                "wireguard peer {index}: persistent_keepalive_interval must be 0-65535"
            ));
            0
        }),
    };
    // transport/wireguard/endpoint.go peer key validation.
    match base64_decode_strict(&peer.public_key) {
        Some(bytes) if bytes.len() == 32 => {}
        Some(bytes) => problems.push(format!(
            "invalid public key for peer {index}, required 32 bytes, got {}",
            bytes.len()
        )),
        None => problems.push(format!(
            "decode public key for peer {index}: illegal base64 data"
        )),
    }
    if !peer.pre_shared_key.is_empty() {
        match base64_decode_strict(&peer.pre_shared_key) {
            Some(bytes) if bytes.len() == 32 => {}
            Some(bytes) => problems.push(format!(
                "invalid pre shared key for peer {index}, required 32 bytes, got {}",
                bytes.len()
            )),
            None => problems.push(format!(
                "decode pre shared key for peer {index}: illegal base64 data"
            )),
        }
    }
    if peer.allowed_ips.is_empty() {
        problems.push(format!("missing allowed ips for peer {index}"));
    }
    for prefix in &peer.allowed_ips {
        if parse_cidr(prefix).is_none() {
            problems.push(format!(
                "wireguard peer {index}: invalid allowed_ips prefix: {prefix}"
            ));
        }
    }
    if let Some(reserved) = obj.get("reserved") {
        match reserved.as_array() {
            Some(values) => {
                for value in values {
                    match value.as_u64().and_then(|n| u8::try_from(n).ok()) {
                        Some(n) => peer.reserved.push(n),
                        None => {
                            problems.push(format!("wireguard peer {index}: reserved must be bytes"))
                        }
                    }
                }
            }
            None => problems.push(format!("wireguard peer {index}: reserved must be an array")),
        }
        if !peer.reserved.is_empty() && peer.reserved.len() != 3 {
            problems.push(format!(
                "invalid reserved value for peer {index}, required 3 bytes, got {}",
                peer.reserved.len()
            ));
        }
    }
    if problems.is_empty() {
        Ok(peer)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

/// Strict standard base64 (Go encoding/base64 StdEncoding), for
/// WireGuard keys.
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

fn parse_outbound(v: &Value, index: usize) -> Result<Outbound, ConfigError> {
    parse_outbound_tagged(v, index, true)
}

/// Provider nodes keep an empty tag when unset: the provider adapter
/// names them `<provider>/<index>` (adapter/provider/adapter.go
/// resolveOutboundTags), unlike top-level outbounds.
fn parse_outbound_tagged(
    v: &Value,
    index: usize,
    default_tag: bool,
) -> Result<Outbound, ConfigError> {
    let obj = obj_of(v, "outbound")?;
    let ty = get_str(obj, "type").ok_or_else(|| invalid("outbound missing type"))?;
    let tag = if default_tag {
        tag_of(obj, index)
    } else {
        get_str(obj, "tag").unwrap_or_default()
    };
    let kind = match ty.as_str() {
        "direct" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "detour",
                    "domain_resolver",
                    "network",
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
            // protocol/vless/outbound.go packet_encoding switch:
            // absent defaults to xudp, "" is plain, packetaddr/xudp.
            let packet_encoding = get_str(obj, "packet_encoding");
            if let Some(pe) = &packet_encoding {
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
                packet_encoding,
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
            // protocol/vmess/outbound.go packet_encoding switch.
            let packet_encoding = get_str(obj, "packet_encoding").unwrap_or_default();
            if !["", "packetaddr", "xudp"].contains(&packet_encoding.as_str()) {
                return Err(invalid(format!(
                    "unknown packet encoding: {packet_encoding}"
                )));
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
                packet_encoding,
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
        "ssh" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "user",
                "password",
                "private_key",
                "private_key_path",
                "private_key_passphrase",
                "host_key",
                "host_key_algorithms",
                "client_version",
                "cipher",
                "mac",
                "kex_algorithm",
                "network",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "ssh outbound")?;
            collect_unimpl(obj, "ssh outbound", &[])?;
            // protocol/ssh/outbound.go NewOutbound: server_port 0 -> 22,
            // user "" -> "root" (applied in core ssh.rs).
            let server = get_str(obj, "server")
                .filter(|v| !v.is_empty())
                .ok_or_else(|| invalid("ssh outbound missing server"))?;
            OutboundKind::Ssh {
                server,
                server_port: get_u16(obj, "server_port").unwrap_or(0),
                user: get_str(obj, "user").unwrap_or_default(),
                password: get_str(obj, "password").unwrap_or_default(),
                private_key: get_str_list(obj, "private_key"),
                private_key_path: get_str(obj, "private_key_path").unwrap_or_default(),
                private_key_passphrase: get_str(obj, "private_key_passphrase").unwrap_or_default(),
                host_key: get_str_list(obj, "host_key"),
                host_key_algorithms: get_str_list(obj, "host_key_algorithms"),
                client_version: get_str(obj, "client_version").unwrap_or_default(),
                cipher: get_str_list(obj, "cipher"),
                mac: get_str_list(obj, "mac"),
                kex_algorithm: get_str_list(obj, "kex_algorithm"),
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "http" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "username",
                "password",
                "path",
                "headers",
                "version",
                "disable_version_fallback",
                "tls",
                "network",
            ];
            keys.extend(QUIC_KEYS);
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "http outbound")?;
            // transport/http/client.go NewClient/NewClientWithTLS:
            // version 3 requires TLS; path+Host header conflict;
            // version >= 2 rejects path/Host. HTTP/2 and HTTP/3
            // CONNECT are not ported yet and error explicitly
            // (official default version 0 resolves to 2 with TLS
            // fallback to 1; here 0/1 run HTTP/1 CONNECT).
            let version = obj.get("version").and_then(Value::as_i64).unwrap_or(0);
            if ![0, 1, 2, 3].contains(&version) {
                return Err(invalid(format!(
                    "http outbound: invalid version: {version}"
                )));
            }
            let path = get_str(obj, "path").unwrap_or_default();
            let headers = parse_headers(obj, "http outbound")?;
            let host_header = headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("host") && !v.is_empty());
            if host_header && !path.is_empty() {
                return Err(invalid(
                    "Host header and path are not allowed at the same time",
                ));
            }
            if version >= 2 && (!path.is_empty() || host_header) {
                return Err(invalid("path and Host header are only supported by HTTP/1"));
            }
            let tls = parse_tls(obj, "http outbound")?;
            if version == 3 && !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("http outbound: tls required"));
            }
            let mut extra: Vec<&str> = Vec::new();
            if version >= 2 {
                extra.push("version(http2/http3 CONNECT)");
            }
            if get_bool(obj, "disable_version_fallback") && version >= 2 {
                extra.push("disable_version_fallback");
            }
            // HTTP2/QUIC option fields only take effect at version
            // 2/3 upstream; non-default values are unimplemented.
            for k in QUIC_KEYS {
                if obj.get(*k).is_some_and(|v| {
                    !v.is_null() && v != &Value::Bool(false) && v != &Value::from(0)
                }) {
                    extra.push(k);
                }
            }
            collect_unimpl(obj, "http outbound", &extra)?;
            let (server, server_port) = server_of(obj, "http outbound")?;
            OutboundKind::Http {
                server,
                server_port,
                username: get_str(obj, "username").unwrap_or_default(),
                password: get_str(obj, "password").unwrap_or_default(),
                path,
                headers,
                version,
                tls,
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
                    "providers",
                    "exclude",
                    "include",
                    "use_all_providers",
                    "default",
                    "interrupt_exist_connections",
                ],
                "selector outbound",
            )?;
            OutboundKind::Selector {
                outbounds: get_str_list(obj, "outbounds"),
                default: get_str(obj, "default").filter(|d| !d.is_empty()),
                interrupt_exist_connections: get_bool(obj, "interrupt_exist_connections"),
                group: parse_group_providers(obj, "selector outbound")?,
            }
        }
        "urltest" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "outbounds",
                    "providers",
                    "exclude",
                    "include",
                    "use_all_providers",
                    "url",
                    "interval",
                    "tolerance",
                    "idle_timeout",
                    "interrupt_exist_connections",
                    "fallback",
                ],
                "urltest outbound",
            )?;
            if obj
                .get("fallback")
                .and_then(|f| f.get("enabled"))
                .and_then(Value::as_bool)
                == Some(true)
            {
                return Err(invalid(
                    "urltest outbound: fallback (SBR extension) unimplemented",
                ));
            }
            OutboundKind::UrlTest {
                outbounds: get_str_list(obj, "outbounds"),
                url: get_str(obj, "url"),
                interval: get_str(obj, "interval"),
                tolerance: get_u16(obj, "tolerance"),
                idle_timeout: get_str(obj, "idle_timeout"),
                interrupt_exist_connections: get_bool(obj, "interrupt_exist_connections"),
                group: parse_group_providers(obj, "urltest outbound")?,
            }
        }
        "loadbalance" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "outbounds",
                    "providers",
                    "exclude",
                    "include",
                    "use_all_providers",
                    "url",
                    "interval",
                    "idle_timeout",
                    "ttl",
                    "strategy",
                ],
                "loadbalance outbound",
            )?;
            // option/group.go LoadBalanceOutboundOptions health-check
            // fields are not ported (round-robin only, see core docs).
            let mut bad = Vec::new();
            for k in ["url", "interval", "idle_timeout", "ttl"] {
                if get_str(obj, k).is_some_and(|v| !v.is_empty()) {
                    bad.push(k);
                }
            }
            if !bad.is_empty() {
                return Err(invalid(format!(
                    "loadbalance outbound: unimplemented fields: {}",
                    bad.join(", ")
                )));
            }
            OutboundKind::LoadBalance {
                outbounds: get_str_list(obj, "outbounds"),
                strategy: get_str(obj, "strategy"),
                group: parse_group_providers(obj, "loadbalance outbound")?,
            }
        }
        other => return Err(invalid(format!("unimplemented outbound type: {other}"))),
    };
    // DialerOptions.network (option/outbound.go): tcp/udp/icmp list.
    let network = get_str_list(obj, "network");
    for n in &network {
        if !["tcp", "udp", "icmp"].contains(&n.as_str()) {
            return Err(invalid(format!("unknown network: {n}")));
        }
    }
    Ok(Outbound { tag, kind, network })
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

/// option/group.go GroupCommonOption.
fn parse_group_providers(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<GroupProviders, ConfigError> {
    let group = GroupProviders {
        providers: get_str_list(obj, "providers"),
        exclude: get_str(obj, "exclude").filter(|v| !v.is_empty()),
        include: get_str(obj, "include").filter(|v| !v.is_empty()),
        use_all_providers: get_bool(obj, "use_all_providers"),
    };
    for (name, pattern) in [("exclude", &group.exclude), ("include", &group.include)] {
        if let Some(pattern) = pattern {
            regex::Regex::new(pattern)
                .map_err(|e| invalid(format!("{what}: invalid {name} regexp: {e}")))?;
        }
    }
    Ok(group)
}

fn parse_health_check(obj: &Map<String, Value>, what: &str) -> Result<HealthCheck, ConfigError> {
    let Some(hc) = obj.get("health_check") else {
        return Ok(HealthCheck::default());
    };
    let hc = obj_of(hc, "health_check")?;
    check_keys(
        hc,
        &["enabled", "url", "interval", "timeout"],
        "health_check",
    )?;
    for field in ["interval", "timeout"] {
        if let Some(v) = get_str(hc, field).filter(|v| !v.is_empty()) {
            if parse_duration(&v).is_none() {
                return Err(invalid(format!(
                    "{what}: invalid health_check.{field}: {v}"
                )));
            }
        }
    }
    Ok(HealthCheck {
        enabled: get_bool(hc, "enabled"),
        url: get_str(hc, "url").filter(|v| !v.is_empty()),
        interval: get_str(hc, "interval").filter(|v| !v.is_empty()),
        timeout: get_str(hc, "timeout").filter(|v| !v.is_empty()),
    })
}

/// option/provider.go override_* subset. Fields that map onto dialer/TLS
/// features this kernel has not ported are collected and reported.
fn parse_provider_overrides(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<ProviderOverrides, ConfigError> {
    let mut overrides = ProviderOverrides::default();
    let mut bad: Vec<String> = Vec::new();
    let nonempty = |v: &Value| !v.is_null() && v != &Value::Bool(false);
    if let Some(d) = obj.get("override_dialer") {
        let d = obj_of(d, "override_dialer")?;
        check_keys(
            d,
            &[
                "detour",
                "bind_interface",
                "inet4_bind_address",
                "inet6_bind_address",
                "protect_path",
                "routing_mark",
                "reuse_addr",
                "connect_timeout",
                "tcp_fast_open",
                "tcp_multi_path",
                "tcp_keep_alive",
                "tcp_keep_alive_interval",
                "udp_gso",
                "udp_fragment",
                "domain_resolver",
                "network_strategy",
                "network_type",
                "fallback_network_type",
                "fallback_delay",
                "tcp_keep_alive_count",
                "disable_tcp_keep_alive",
                "domain_strategy",
            ],
            "override_dialer",
        )?;
        overrides.dialer_detour = get_str(d, "detour");
        if let Some(r) = d.get("domain_resolver") {
            overrides.dialer_domain_resolver = Some(parse_domain_resolver(r)?);
        }
        for (k, v) in d {
            if !["detour", "domain_resolver"].contains(&k.as_str()) && nonempty(v) {
                bad.push(format!("override_dialer.{k}"));
            }
        }
    }
    if let Some(t) = obj.get("override_tls") {
        let t = obj_of(t, "override_tls")?;
        check_keys(
            t,
            &[
                "enabled",
                "disable_sni",
                "server_name",
                "certificate_server_name",
                "insecure",
                "alpn",
                "min_version",
                "max_version",
                "cipher_suites",
                "curve_preferences",
                "certificate",
                "certificate_path",
                "certificate_public_key_sha256",
                "client_certificate",
                "client_certificate_path",
                "client_key",
                "client_key_path",
                "certificate_pin_sha256",
                "fragment",
                "fragment_fallback_delay",
                "record_fragment",
                "kernel_tx",
                "kernel_rx",
                "ech",
                "utls",
                "reality",
            ],
            "override_tls",
        )?;
        overrides.tls_enabled = t.get("enabled").and_then(Value::as_bool);
        overrides.tls_disable_sni = t.get("disable_sni").and_then(Value::as_bool);
        overrides.tls_server_name = get_str(t, "server_name");
        overrides.tls_insecure = t.get("insecure").and_then(Value::as_bool);
        for (k, v) in t {
            if !["enabled", "disable_sni", "server_name", "insecure"].contains(&k.as_str())
                && nonempty(v)
            {
                bad.push(format!("override_tls.{k}"));
            }
        }
    }
    if let Some(a) = obj.get("override_anytls") {
        let a = obj_of(a, "override_anytls")?;
        check_keys(a, &["client_metadata", "disable_reuse"], "override_anytls")?;
        overrides.anytls_client_metadata = get_str(a, "client_metadata");
        if a.get("disable_reuse").is_some_and(nonempty) {
            bad.push("override_anytls.disable_reuse".into());
        }
    }
    if let Some(e) = obj.get("override_endpoint") {
        let e = obj_of(e, "override_endpoint")?;
        check_keys(e, &["on_demand"], "override_endpoint")?;
        if e.get("on_demand").is_some_and(nonempty) {
            bad.push("override_endpoint.on_demand".into());
        }
    }
    if bad.is_empty() {
        Ok(overrides)
    } else {
        Err(invalid(format!(
            "{what}: unimplemented fields: {}",
            bad.join(", ")
        )))
    }
}

/// option/provider.go Provider{Local,Remote,Inline}Options;
/// constant/provider.go type names. Unknown type mirrors
/// option/provider.go UnmarshalJSONContext ("unknown provider type").
fn parse_provider(v: &Value, index: usize) -> Result<Provider, ConfigError> {
    let obj = obj_of(v, "provider")?;
    let ty = get_str(obj, "type").ok_or_else(|| invalid("provider missing type"))?;
    let tag = tag_of(obj, index);
    let kind = match ty.as_str() {
        "local" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "path",
                    "health_check",
                    "override_dialer",
                    "override_endpoint",
                    "override_tls",
                    "override_anytls",
                ],
                "local provider",
            )?;
            // provider/local/lcoal.go NewProviderLocal.
            let path = get_str(obj, "path").filter(|p| !p.is_empty());
            let path = path.ok_or_else(|| invalid("provider path is required"))?;
            ProviderKind::Local {
                path,
                health_check: parse_health_check(obj, "local provider")?,
                overrides: parse_provider_overrides(obj, "local provider")?,
            }
        }
        "remote" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "url",
                    "path",
                    "initial_path",
                    "user_agent",
                    "http_client",
                    "update_interval",
                    "exclude",
                    "include",
                    "health_check",
                    "override_dialer",
                    "override_endpoint",
                    "override_tls",
                    "override_anytls",
                    "download_detour",
                ],
                "remote provider",
            )?;
            // provider/remote/remote.go NewProviderRemote.
            let url = get_str(obj, "url").filter(|u| !u.is_empty());
            let url = url.ok_or_else(|| invalid("provider URL is required"))?;
            let path = get_str(obj, "path").filter(|p| !p.is_empty());
            let initial_path = get_str(obj, "initial_path").filter(|p| !p.is_empty());
            if path.is_some() && initial_path.is_some() {
                return Err(invalid(
                    "provider path and initial_path are mutually exclusive",
                ));
            }
            let user_agent = get_str(obj, "user_agent").filter(|u| !u.is_empty());
            let download_detour = get_str(obj, "download_detour").filter(|d| !d.is_empty());
            let http_client_nonempty = obj.get("http_client").is_some_and(|v| {
                v.as_str().is_some_and(|s| !s.is_empty())
                    || v.as_object().is_some_and(|o| !o.is_empty())
            });
            if user_agent.is_some() && http_client_nonempty {
                return Err(invalid(
                    "user_agent conflicts with http_client: configure User-Agent via http_client.headers instead",
                ));
            }
            if http_client_nonempty && download_detour.is_some() {
                return Err(invalid(
                    "http_client conflicts with deprecated download_detour field",
                ));
            }
            if http_client_nonempty {
                return Err(invalid(
                    "remote provider: http_client unimplemented (use download_detour)",
                ));
            }
            let update_interval = get_str(obj, "update_interval").filter(|v| !v.is_empty());
            if let Some(interval) = &update_interval {
                // Negative disables auto-update (normalizeUpdateInterval).
                if parse_signed_duration(interval).is_none() {
                    return Err(invalid(format!(
                        "remote provider: invalid update_interval: {interval}"
                    )));
                }
            }
            let exclude = get_str(obj, "exclude").filter(|v| !v.is_empty());
            let include = get_str(obj, "include").filter(|v| !v.is_empty());
            for (name, pattern) in [("exclude", &exclude), ("include", &include)] {
                if let Some(pattern) = pattern {
                    regex::Regex::new(pattern).map_err(|e| {
                        invalid(format!("remote provider: invalid {name} regexp: {e}"))
                    })?;
                }
            }
            ProviderKind::Remote {
                url,
                path,
                initial_path,
                user_agent,
                update_interval,
                exclude,
                include,
                health_check: parse_health_check(obj, "remote provider")?,
                overrides: parse_provider_overrides(obj, "remote provider")?,
                download_detour,
            }
        }
        "inline" => {
            check_keys(
                obj,
                &["type", "tag", "outbounds", "endpoints", "health_check"],
                "inline provider",
            )?;
            if obj
                .get("endpoints")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                return Err(invalid(
                    "inline provider: endpoints unimplemented in providers/subscriptions",
                ));
            }
            let mut outbounds = Vec::new();
            if let Some(items) = obj.get("outbounds") {
                let items = items
                    .as_array()
                    .ok_or_else(|| invalid("inline provider outbounds must be an array"))?;
                for (i, item) in items.iter().enumerate() {
                    outbounds.push(parse_outbound_tagged(item, i, false)?);
                }
            }
            ProviderKind::Inline {
                outbounds,
                health_check: parse_health_check(obj, "inline provider")?,
            }
        }
        other => return Err(invalid(format!("unknown provider type: {other}"))),
    };
    Ok(Provider { tag, kind })
}

/// Signed Go duration for update_interval ("-1s" disables auto-update).
pub fn parse_signed_duration(s: &str) -> Option<std::time::Duration> {
    // Magnitude only; sign handled by caller via the leading '-'.
    parse_duration(s.trim().strip_prefix('-').unwrap_or(s.trim()))
}

/// Detour field of a leaf outbound, if it has one.
pub fn outbound_detour(kind: &OutboundKind) -> Option<&str> {
    match kind {
        OutboundKind::Direct { detour, .. }
        | OutboundKind::Socks { detour, .. }
        | OutboundKind::Shadowsocks { detour, .. }
        | OutboundKind::Vless { detour, .. }
        | OutboundKind::Vmess { detour, .. }
        | OutboundKind::Trojan { detour, .. }
        | OutboundKind::AnyTls { detour, .. }
        | OutboundKind::ShadowTls { detour, .. }
        | OutboundKind::Hysteria2 { detour, .. }
        | OutboundKind::Tuic { detour, .. } => detour.as_deref(),
        _ => None,
    }
}

fn set_outbound_detour(kind: &mut OutboundKind, value: Option<String>) {
    match kind {
        OutboundKind::Direct { detour, .. }
        | OutboundKind::Socks { detour, .. }
        | OutboundKind::Shadowsocks { detour, .. }
        | OutboundKind::Vless { detour, .. }
        | OutboundKind::Vmess { detour, .. }
        | OutboundKind::Trojan { detour, .. }
        | OutboundKind::AnyTls { detour, .. }
        | OutboundKind::ShadowTls { detour, .. }
        | OutboundKind::Hysteria2 { detour, .. }
        | OutboundKind::Tuic { detour, .. } => *detour = value,
        _ => {}
    }
}

/// provider/parser/parser.go overrideOutbounds + overrideDialerOption +
/// overrideTLSOption (supported subset): internal detours are prefixed
/// with `<provider>/`, external detours are cleared, override detour
/// only fills an empty one.
pub fn apply_provider_overrides(
    outbound: &mut Outbound,
    provider_tag: &str,
    node_tags: &[String],
    overrides: &ProviderOverrides,
) {
    if let Some(detour) = outbound_detour(&outbound.kind).map(str::to_string) {
        if node_tags.contains(&detour) {
            set_outbound_detour(&mut outbound.kind, Some(format!("{provider_tag}/{detour}")));
        } else if detour
            .strip_prefix(&format!("{provider_tag}/"))
            .is_none_or(|rest| !node_tags.iter().any(|t| t == rest))
        {
            set_outbound_detour(&mut outbound.kind, None);
        }
    }
    if outbound_detour(&outbound.kind).is_none() {
        if let Some(detour) = &overrides.dialer_detour {
            set_outbound_detour(&mut outbound.kind, Some(detour.clone()));
        }
    }
    if let Some(resolver) = &overrides.dialer_domain_resolver {
        match &mut outbound.kind {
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
            } => *domain_resolver = Some(resolver.clone()),
            _ => {}
        }
    }
    let tls_slot = match &mut outbound.kind {
        OutboundKind::Vless { tls, .. }
        | OutboundKind::Vmess { tls, .. }
        | OutboundKind::Trojan { tls, .. }
        | OutboundKind::AnyTls { tls, .. }
        | OutboundKind::ShadowTls { tls, .. }
        | OutboundKind::Hysteria2 { tls, .. }
        | OutboundKind::Tuic { tls, .. } => Some(tls),
        _ => None,
    };
    if let Some(slot) = tls_slot {
        if overrides.tls_enabled == Some(false) {
            // overrideTLSOption: enabled=false clears the TLS block.
            *slot = Some(TlsOptions::default());
        } else if let Some(tls) = slot.as_mut() {
            if let Some(v) = overrides.tls_disable_sni {
                tls.disable_sni = v;
            }
            if let Some(v) = &overrides.tls_server_name {
                tls.server_name = Some(v.clone());
            }
            if let Some(v) = overrides.tls_insecure {
                tls.insecure = v;
            }
        }
    }
    if let OutboundKind::AnyTls {
        client_metadata, ..
    } = &mut outbound.kind
    {
        if let Some(v) = &overrides.anytls_client_metadata {
            *client_metadata = v.clone();
        }
    }
}

/// Inline providers only prefix internal detours and keep external ones
/// (adapter/provider/adapter.go RewriteDetourForProvider).
pub fn rewrite_inline_detour(outbound: &mut Outbound, provider_tag: &str, node_tags: &[String]) {
    if let Some(detour) = outbound_detour(&outbound.kind).map(str::to_string) {
        if node_tags.contains(&detour) {
            set_outbound_detour(&mut outbound.kind, Some(format!("{provider_tag}/{detour}")));
        }
    }
}

fn base64_decode_flexible(s: &str) -> Option<Vec<u8>> {
    // provider/parser/raw.go DecodeBase64URLSafe: spaces/slashes/pluses
    // normalized, padding stripped, raw URL encoding.
    let normalized: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            ' ' | '+' => '-',
            '/' => '_',
            c => c,
        })
        .filter(|c| *c != '=')
        .collect();
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in normalized.bytes() {
        let v = TABLE.iter().position(|&t| t == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Subscription content parsing, provider/parser/parser.go
/// ParseSubscription order: sing-box JSON, Clash, SIP008, raw links.
/// Clash YAML and SIP008 are not ported and report explicitly instead
/// of "no servers found". Returned outbounds keep raw (possibly empty)
/// tags; naming/filtering/overrides happen in core.
pub fn parse_subscription(content: &str) -> Result<Vec<Outbound>, ConfigError> {
    let trimmed = content.trim();
    if let Ok(nodes) = parse_box_subscription(trimmed) {
        return Ok(nodes);
    }
    if trimmed.contains("\nproxies:") || trimmed.starts_with("proxies:") {
        return Err(invalid(
            "clash subscription format unimplemented (provider/parser/clash.go)",
        ));
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        if value.get("servers").is_some() && value.get("version").is_some() {
            return Err(invalid(
                "sip008 subscription format unimplemented (provider/parser/sip008.go)",
            ));
        }
    }
    if let Some(decoded) = base64_decode_flexible(trimmed) {
        if let Ok(text) = String::from_utf8(decoded) {
            if text.trim() != trimmed {
                if let Ok(nodes) = parse_box_subscription(text.trim()) {
                    return Ok(nodes);
                }
                if let Ok(nodes) = parse_raw_links(&text) {
                    return Ok(nodes);
                }
            }
        }
    }
    parse_raw_links(content)
}

/// provider/parser/sing_box.go ParseBoxSubscription: {outbounds,
/// endpoints}; direct/block/dns/selector/urltest/loadbalance/pass
/// entries are dropped.
fn parse_box_subscription(content: &str) -> Result<Vec<Outbound>, ConfigError> {
    let value: Value = serde_json::from_str(content)
        .map_err(|e| invalid(format!("sing-box subscription: {e}")))?;
    let obj = obj_of(&value, "sing-box subscription")?;
    if obj
        .get("endpoints")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        return Err(invalid(
            "subscription endpoints unimplemented in providers/subscriptions",
        ));
    }
    let items = obj
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("no servers found"))?;
    let mut nodes = Vec::new();
    let mut problems = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let ty = item.get("type").and_then(Value::as_str).unwrap_or("");
        if [
            "direct",
            "block",
            "dns",
            "selector",
            "urltest",
            "loadbalance",
            "pass",
        ]
        .contains(&ty)
        {
            continue;
        }
        match parse_outbound_tagged(item, i, false) {
            Ok(node) => nodes.push(node),
            Err(e) => problems.push(e.to_string()),
        }
    }
    if !problems.is_empty() {
        return Err(invalid(problems.join("; ")));
    }
    if nodes.is_empty() {
        return Err(invalid("no servers found"));
    }
    Ok(nodes)
}

/// provider/parser/raw.go + link.go subset: ss/trojan/vless/vmess/
/// hysteria2/tuic/anytls share links, one per line; unparseable lines
/// are skipped (raw.go), zero servers is an error.
fn parse_raw_links(content: &str) -> Result<Vec<Outbound>, ConfigError> {
    let mut nodes = Vec::new();
    for line in content.replace("\r\n", "\n").lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(node) = parse_link(line) {
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        Err(invalid("no servers found"))
    } else {
        Ok(nodes)
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .is_some()
        {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Link {
    userinfo: String,
    host: String,
    port: u16,
    query: Vec<(String, String)>,
    name: String,
}

impl Link {
    fn param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    fn tls(&self, default_enabled: bool) -> Option<TlsOptions> {
        let enabled = match self.param("security") {
            Some("tls") => true,
            Some("none") => false,
            _ => default_enabled,
        };
        if !enabled {
            return None;
        }
        Some(TlsOptions {
            enabled: true,
            server_name: self
                .param("sni")
                .or_else(|| self.param("peer"))
                .map(str::to_string),
            insecure: matches!(
                self.param("insecure")
                    .or_else(|| self.param("allowInsecure"))
                    .or_else(|| self.param("skip-cert-verify")),
                Some("1" | "true")
            ),
            alpn: self
                .param("alpn")
                .map(|a| a.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
            disable_sni: false,
        })
    }
    fn transport(&self) -> Result<Option<Transport>, ConfigError> {
        match self.param("type").unwrap_or("tcp") {
            "tcp" | "" => Ok(None),
            "ws" => Ok(Some(Transport::WebSocket {
                path: self.param("path").map(str::to_string),
                headers: self
                    .param("host")
                    .map(|h| vec![("Host".to_string(), h.to_string())])
                    .unwrap_or_default(),
            })),
            other => Err(invalid(format!(
                "link transport type {other} unimplemented (only ws)"
            ))),
        }
    }
}

fn split_link(rest: &str) -> Result<Link, ConfigError> {
    let (rest, name) = match rest.split_once('#') {
        Some((r, n)) => (r, percent_decode(n)),
        None => (rest, String::new()),
    };
    let (authority, query) = match rest.split_once('?') {
        Some((a, q)) => (a, q),
        None => (rest, ""),
    };
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (percent_decode(u), h),
        None => (String::new(), authority),
    };
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| invalid("link: bad ipv6 host"))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| invalid("link: missing port"))?;
        (host.to_string(), port)
    } else {
        let (host, port) = hostport
            .rsplit_once(':')
            .ok_or_else(|| invalid("link: missing port"))?;
        (
            percent_decode(host),
            port.parse().map_err(|_| invalid("link: bad port"))?,
        )
    };
    let query = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect();
    Ok(Link {
        userinfo,
        host,
        port,
        query,
        name,
    })
}

fn parse_link(line: &str) -> Result<Outbound, ConfigError> {
    let (scheme, rest) = line
        .split_once("://")
        .ok_or_else(|| invalid("invalid link"))?;
    match scheme {
        "ss" => {
            // SIP002: ss://base64(method:password)@host:port#name, or
            // legacy ss://base64(method:password@host:port)#name.
            let link = if rest.contains('@') {
                let mut link = split_link(rest)?;
                if let Some(decoded) = base64_decode_flexible(&link.userinfo) {
                    if let Ok(text) = String::from_utf8(decoded) {
                        if text.contains(':') {
                            link.userinfo = text;
                        }
                    }
                }
                link
            } else {
                let (body, name) = match rest.split_once('#') {
                    Some((b, n)) => (b, n),
                    None => (rest, ""),
                };
                let decoded = base64_decode_flexible(body)
                    .and_then(|b| String::from_utf8(b).ok())
                    .ok_or_else(|| invalid("ss link: bad base64"))?;
                let mut link = split_link(&decoded)?;
                link.name = percent_decode(name);
                link
            };
            let (method, password) = link
                .userinfo
                .split_once(':')
                .ok_or_else(|| invalid("ss link: missing method:password"))?;
            if !SS_METHODS.contains(&method) {
                return Err(invalid(format!("unknown shadowsocks method: {method}")));
            }
            if link.param("plugin").is_some() {
                return Err(invalid("ss link: plugin unimplemented"));
            }
            Ok(Outbound {
                tag: link.name,
                kind: OutboundKind::Shadowsocks {
                    server: link.host,
                    server_port: link.port,
                    method: method.to_string(),
                    password: password.to_string(),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
            })
        }
        "trojan" => {
            let link = split_link(rest)?;
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Trojan {
                    server: link.host.clone(),
                    server_port: link.port,
                    password: link.userinfo.clone(),
                    tls: link.tls(true),
                    transport: link.transport()?,
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
            })
        }
        "vless" => {
            let link = split_link(rest)?;
            if link.param("security") == Some("reality") {
                return Err(invalid("vless link: reality unimplemented"));
            }
            let flow = link.param("flow").map(str::to_string);
            if let Some(f) = &flow {
                if !f.is_empty() && f != "xtls-rprx-vision" {
                    return Err(invalid(format!("unsupported flow: {f}")));
                }
            }
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Vless {
                    server: link.host.clone(),
                    server_port: link.port,
                    uuid: link.userinfo.clone(),
                    flow: flow.filter(|f| !f.is_empty()),
                    encryption: None,
                    packet_encoding: None,
                    tls: link.tls(false),
                    transport: link.transport()?,
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
            })
        }
        "vmess" => {
            // vmess://base64(json) (link.go parseVMessLink).
            let decoded = base64_decode_flexible(rest)
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| invalid("vmess link: bad base64"))?;
            let value: Value =
                serde_json::from_str(&decoded).map_err(|e| invalid(format!("vmess link: {e}")))?;
            let obj = obj_of(&value, "vmess link")?;
            let get = |k: &str| match obj.get(k) {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => String::new(),
            };
            let port: u16 = get("port")
                .parse()
                .map_err(|_| invalid("vmess link: bad port"))?;
            let tls = if get("tls") == "tls" {
                Some(TlsOptions {
                    enabled: true,
                    server_name: Some(get("sni")).filter(|s| !s.is_empty()),
                    insecure: false,
                    alpn: Vec::new(),
                    disable_sni: false,
                })
            } else {
                None
            };
            let transport = match get("net").as_str() {
                "" | "tcp" => None,
                "ws" => Some(Transport::WebSocket {
                    path: Some(get("path")).filter(|s| !s.is_empty()),
                    headers: Some(get("host"))
                        .filter(|s| !s.is_empty())
                        .map(|h| vec![("Host".to_string(), h)])
                        .unwrap_or_default(),
                }),
                other => {
                    return Err(invalid(format!(
                        "vmess link transport {other} unimplemented (only ws)"
                    )))
                }
            };
            Ok(Outbound {
                tag: get("ps"),
                kind: OutboundKind::Vmess {
                    server: get("add"),
                    server_port: port,
                    uuid: get("id"),
                    security: get("scy"),
                    alter_id: get("aid").parse().unwrap_or(0),
                    global_padding: false,
                    authenticated_length: false,
                    packet_encoding: String::new(),
                    tls,
                    transport,
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
            })
        }
        "hysteria2" | "hy2" => {
            let link = split_link(rest)?;
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Hysteria2 {
                    server: link.host.clone(),
                    server_port: link.port,
                    up_mbps: 0,
                    down_mbps: 0,
                    obfs_password: match link.param("obfs") {
                        Some("salamander") => link.param("obfs-password").map(str::to_string),
                        Some(other) => return Err(invalid(format!("unknown obfs type: {other}"))),
                        None => None,
                    },
                    password: link.userinfo.clone(),
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: link.param("sni").map(str::to_string),
                        insecure: matches!(link.param("insecure"), Some("1" | "true")),
                        alpn: Vec::new(),
                        disable_sni: false,
                    }),
                    quic: QuicOptions::default(),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
            })
        }
        "tuic" => {
            let link = split_link(rest)?;
            let (uuid, password) = link
                .userinfo
                .split_once(':')
                .map(|(u, p)| (u.to_string(), p.to_string()))
                .unwrap_or_else(|| (link.userinfo.clone(), String::new()));
            if parse_uuid(&uuid).is_none() {
                return Err(invalid("invalid uuid"));
            }
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Tuic {
                    server: link.host.clone(),
                    server_port: link.port,
                    uuid,
                    password,
                    congestion_control: link
                        .param("congestion_control")
                        .unwrap_or_default()
                        .to_string(),
                    udp_relay_mode: link.param("udp_relay_mode").unwrap_or_default().to_string(),
                    udp_over_stream: false,
                    zero_rtt_handshake: matches!(
                        link.param("zero_rtt_handshake")
                            .or_else(|| link.param("reduce_rtt")),
                        Some("1" | "true")
                    ),
                    heartbeat: None,
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: link.param("sni").map(str::to_string),
                        insecure: matches!(
                            link.param("insecure")
                                .or_else(|| link.param("allow_insecure")),
                            Some("1" | "true")
                        ),
                        alpn: link
                            .param("alpn")
                            .map(|a| a.split(',').map(str::to_string).collect())
                            .unwrap_or_default(),
                        disable_sni: false,
                    }),
                    quic: QuicOptions::default(),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
            })
        }
        "anytls" => {
            let link = split_link(rest)?;
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::AnyTls {
                    server: link.host.clone(),
                    server_port: link.port,
                    password: link.userinfo.clone(),
                    idle_session_check_interval: None,
                    idle_session_timeout: None,
                    min_idle_session: 0,
                    client_metadata: String::new(),
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: link.param("sni").map(str::to_string),
                        insecure: matches!(link.param("insecure"), Some("1" | "true")),
                        alpn: Vec::new(),
                        disable_sni: false,
                    }),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
            })
        }
        other => Err(invalid(format!("unsupported scheme: {other}"))),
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
    // Endpoints share the outbound namespace (option/options.go
    // checkEndpoints/checkOutbounds duplicate tag check).
    for endpoint in &options.endpoints {
        if !outbound_tags.insert(endpoint.tag.clone()) {
            problems.push(format!("duplicate outbound tag: {}", endpoint.tag));
        }
    }
    let mut provider_tags = HashSet::new();
    for provider in &options.providers {
        if !provider_tags.insert(provider.tag.clone()) {
            problems.push(format!("duplicate provider tag: {}", provider.tag));
        }
        if let ProviderKind::Remote {
            download_detour: Some(detour),
            ..
        } = &provider.kind
        {
            if !outbound_tags.contains(detour) {
                problems.push(format!(
                    "download_detour references unknown outbound: {detour}"
                ));
            }
        }
        if let ProviderKind::Local { overrides, .. } | ProviderKind::Remote { overrides, .. } =
            &provider.kind
        {
            if let Some(detour) = &overrides.dialer_detour {
                if !outbound_tags.contains(detour) {
                    problems.push(format!(
                        "override_dialer.detour references unknown outbound: {detour}"
                    ));
                }
            }
        }
    }
    // Provider nodes are dynamic (`<provider>/<node>`,
    // adapter/provider/adapter.go resolveOutboundTags), so a reference
    // into a known provider cannot be checked statically. The implicit
    // Compatible fallback exists when providers are configured
    // (protocol/group/provider_members.go collectProviderOutbounds).
    let check_ref = |tag: &str, what: &str, problems: &mut Vec<String>| {
        let provider_node = tag
            .split_once('/')
            .is_some_and(|(provider, node)| provider_tags.contains(provider) && !node.is_empty());
        if !outbound_tags.contains(tag)
            && !provider_node
            && !(tag == "Compatible" && !provider_tags.is_empty())
        {
            problems.push(format!("{what} references unknown outbound: {tag}"));
        }
    };
    for endpoint in &options.endpoints {
        if let EndpointKind::WireGuard(wg) = &endpoint.kind {
            if let Some(detour) = &wg.detour {
                check_ref(detour, "detour", problems);
            }
        }
    }
    let check_group =
        |group: &GroupProviders, outbounds: &[String], tag: &str, problems: &mut Vec<String>| {
            // protocol/group/{selector,urltest,loadbalance}.go start():
            // provider must exist, direct+provider must not both be empty.
            for provider in &group.providers {
                if !provider_tags.contains(provider) {
                    problems.push(format!("outbound provider not found: {provider}"));
                }
            }
            let mut seen = HashSet::new();
            for provider in &group.providers {
                if !seen.insert(provider) {
                    problems.push(format!("duplicate provider tag in group {tag}: {provider}"));
                }
            }
            if outbounds.is_empty() && group.providers.is_empty() && !group.use_all_providers {
                problems.push("missing outbound and provider tags".into());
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
            | OutboundKind::Tuic { detour, .. }
            | OutboundKind::Ssh { detour, .. }
            | OutboundKind::Http { detour, .. } => {
                if let Some(d) = detour {
                    check_ref(d, "detour", problems);
                }
            }
            OutboundKind::Selector {
                outbounds,
                default,
                group,
                ..
            } => {
                check_group(group, outbounds, &outbound.tag, problems);
                let mut seen = HashSet::new();
                for member in outbounds {
                    if !seen.insert(member) {
                        problems.push(format!("duplicate tag: {member}"));
                    }
                    check_ref(member, "selector member", problems);
                }
                // protocol/group/selector.go checkDefault.
                if let Some(d) = default {
                    if !outbounds.contains(d) {
                        let bound: Vec<&String> = if group.use_all_providers {
                            options.providers.iter().map(|p| &p.tag).collect()
                        } else {
                            group.providers.iter().collect()
                        };
                        if bound.is_empty() {
                            problems.push(format!("default outbound not found: {d}"));
                        } else if outbounds.is_empty() && d == "Compatible" {
                            // Implicit fallback member.
                        } else if !bound.iter().any(|provider| {
                            d.strip_prefix(&format!("{provider}/"))
                                .is_some_and(|node| !node.is_empty())
                        }) {
                            problems.push(format!(
                                "default outbound not found: {d} (provider outbounds must be referenced as <provider tag>/<outbound tag>)"
                            ));
                        } else {
                            if let Some(exclude) = &group.exclude {
                                if regex::Regex::new(exclude).is_ok_and(|re| re.is_match(d)) {
                                    problems.push(format!(
                                        "default outbound is excluded by exclude: {d}"
                                    ));
                                }
                            }
                            if let Some(include) = &group.include {
                                if regex::Regex::new(include).is_ok_and(|re| !re.is_match(d)) {
                                    problems.push(format!(
                                        "default outbound is not matched by include: {d}"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            OutboundKind::UrlTest {
                outbounds,
                interval,
                idle_timeout,
                group,
                ..
            } => {
                // protocol/group/urltest.go NewURLTest/NewURLTestGroup:
                // missing/duplicate tags, interval <= idle_timeout after
                // defaults (constant/timeout.go: 3m / 30m).
                check_group(group, outbounds, &outbound.tag, problems);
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
            OutboundKind::LoadBalance {
                outbounds, group, ..
            } => {
                check_group(group, outbounds, &outbound.tag, problems);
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
    for endpoint in &options.endpoints {
        if let EndpointKind::WireGuard(wg) = &endpoint.kind {
            check_resolver(&wg.domain_resolver, "domain_resolver", problems);
        }
    }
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
