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

pub mod build_tags;
pub mod dns;
pub mod endpoint;
pub mod inbound;
pub(crate) mod inout_validate;
pub mod outbound;
pub mod provider;
pub mod route;
pub mod rule_set;
pub mod service;
mod validate;

pub use build_tags::*;
pub use common::{EchOptions, QuicOptions, RealityOptions, TlsOptions, UtlsOptions};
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

impl Options {
    /// Every inbound-TLS options block in the config
    /// (inbounds, services, masque-server endpoints): the
    /// engine scans these at startup to create inline
    /// certificate providers / legacy ACME, mirroring
    /// manager.Resolve at each std_server construction.
    pub fn all_inbound_tls(&self) -> Vec<&InboundTlsOptions> {
        let mut out: Vec<&InboundTlsOptions> = Vec::new();
        for inbound in &self.inbounds {
            if let Some(tls) = inbound.kind.tls() {
                out.push(tls);
            }
        }
        for service in &self.services {
            if let Some(tls) = &service.tls {
                out.push(tls);
            }
        }
        for endpoint in &self.endpoints {
            if let EndpointKind::MasqueServer(server) = &endpoint.kind {
                if let Some(tls) = &server.tls {
                    out.push(tls);
                }
            }
            if let EndpointKind::SstpServer(server) = &endpoint.kind {
                if let Some(tls) = &server.tls {
                    out.push(tls);
                }
            }
        }
        out
    }

    /// Mutable variant: the engine injects cert-provider
    /// registry keys into the common TLS fields at construct
    /// time (Phase 2b).
    pub fn all_inbound_tls_mut(&mut self) -> Vec<&mut InboundTlsOptions> {
        let mut out: Vec<&mut InboundTlsOptions> = Vec::new();
        for inbound in &mut self.inbounds {
            if let Some(tls) = inbound.kind.tls_mut() {
                out.push(tls);
            }
        }
        for service in &mut self.services {
            if let Some(tls) = &mut service.tls {
                out.push(tls);
            }
        }
        for endpoint in &mut self.endpoints {
            match &mut endpoint.kind {
                EndpointKind::MasqueServer(server) => {
                    if let Some(tls) = &mut server.tls {
                        out.push(tls);
                    }
                }
                EndpointKind::SstpServer(server) => {
                    if let Some(tls) = &mut server.tls {
                        out.push(tls);
                    }
                }
                _ => {}
            }
        }
        out
    }
}

/// InboundMultiplexOptions (option/multiplex.go).
#[derive(Debug, Clone, Default)]
pub struct InboundMultiplexOptions {
    pub enabled: bool,
    pub padding: bool,
    pub brutal_enabled: bool,
    pub brutal_up_mbps: i64,
    pub brutal_down_mbps: i64,
}

/// OutboundMultiplexOptions (option/multiplex.go).
#[derive(Debug, Clone, Default)]
pub struct MultiplexOptions {
    pub enabled: bool,
    pub protocol: String,
    pub max_connections: i64,
    pub min_streams: i64,
    pub max_streams: i64,
    pub padding: bool,
    pub brutal_enabled: bool,
    pub brutal_up_mbps: i64,
    pub brutal_down_mbps: i64,
}

/// V2RayTransportOptions (option/v2ray_transport.go; xhttp is an
/// SBR extension, option/v2rayxhttp.go in the SBR branch).
#[derive(Debug, Clone)]
pub enum Transport {
    WebSocket {
        path: Option<String>,
        headers: Vec<(String, String)>,
        max_early_data: u32,
        early_data_header_name: String,
    },
    Http {
        host: Vec<String>,
        path: String,
        method: String,
        headers: Vec<(String, String)>,
        idle_timeout: String,
        ping_timeout: String,
    },
    Quic,
    Grpc {
        service_name: String,
        idle_timeout: String,
        ping_timeout: String,
        permit_without_stream: bool,
    },
    HttpUpgrade {
        host: String,
        path: String,
        headers: Vec<(String, String)>,
    },
    XHttp(Box<XHttpOptions>),
}

/// SBR V2RayXHTTPOptions (option/v2rayxhttp.go), all fields.
#[derive(Debug, Clone, Default)]
pub struct XHttpOptions {
    pub host: Vec<String>,
    pub path: String,
    pub mode: String,
    pub headers: Vec<(String, String)>,
    pub x_padding_bytes: (i64, i64),
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub session_id_table: String,
    pub session_id_length: (i64, i64),
    pub sc_max_buffered_posts: i64,
    pub sc_stream_up_server_secs: (i64, i64),
    pub server_max_header_bytes: i64,
    pub uplink_http_method: String,
    pub session_placement: String,
    pub session_key: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: (i64, i64),
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
    pub sc_max_each_post_bytes: (i64, i64),
    pub sc_min_posts_interval_ms: (i64, i64),
    pub user_agent: String,
    pub xmux: Option<XHttpXmuxOptions>,
    pub download_settings: Option<Box<XHttpDownloadOptions>>,
    /// XHTTP/3 QUIC congestion: "" / "bbr" / "reno" /
    /// "force-brutal" (option/v2rayxhttp.go QuicCongestion).
    pub quic_congestion: String,
    /// force-brutal send bandwidth, bytes/s (>= 65536).
    pub quic_up: u64,
}

impl XHttpOptions {
    /// download_settings present and not disabled
    /// (V2RayXHTTPDownloadOptions.IsEnabled).
    pub fn download_enabled(&self) -> bool {
        self.download_settings
            .as_ref()
            .is_some_and(|d| d.enabled != Some(false))
    }
}

/// V2RayXHTTPXmuxOptions (option/v2rayxhttp.go). All-zero means
/// Xray defaults (transport/v2rayxhttp/config.go): max_connections
/// 3, h_max_request_times 600-900, h_max_reusable_secs 1800-3000.
#[derive(Debug, Clone, Default)]
pub struct XHttpXmuxOptions {
    pub max_concurrency: (i64, i64),
    pub max_connections: (i64, i64),
    pub c_max_reuse_times: (i64, i64),
    pub h_max_request_times: (i64, i64),
    pub h_max_reusable_secs: (i64, i64),
    /// Seconds; 0 = default (H2 45 / H3 10), negative = off.
    pub h_keep_alive_period: i64,
}

/// V2RayXHTTPDownloadOptions (option/v2rayxhttp.go): the download
/// (GET stream-down) leg dials its own server/tls/dialer with its
/// own nested XHTTP parameters (not inherited from the upload
/// config); empty server/server_port reuse the upload address, an
/// all-empty dialer reuses the upload dialer
/// (transport/v2rayxhttp/xhttp.go newDownloadEndpoint).
#[derive(Debug, Clone, Default)]
pub struct XHttpDownloadOptions {
    pub enabled: Option<bool>,
    pub server: String,
    pub server_port: u16,
    pub tls: Option<TlsOptions>,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub dialer: common::DialerOptions,
    pub options: XHttpOptions,
}

impl Transport {
    pub fn type_name(&self) -> &'static str {
        match self {
            Transport::WebSocket { .. } => "ws",
            Transport::Http { .. } => "http",
            Transport::Quic => "quic",
            Transport::Grpc { .. } => "grpc",
            Transport::HttpUpgrade { .. } => "httpupgrade",
            Transport::XHttp(_) => "xhttp",
        }
    }
}

/// DialerOptions keys (option/outbound.go).
pub(crate) const DIALER_KEYS: &[&str] = &[
    "detour",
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
    "domain_resolver",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
    "domain_strategy",
    "tcp_keep_alive_count",
    "udp_gso",
];

/// `sing-box schema` (cmd_schema.go + schema.Generate over
/// option.Options). Deviation: official reflects every option
/// struct field with its JSON type; without reflection this
/// enumerates the top-level keys, the type enums per category
/// (constant/proxy.go + SBR extensions), dialer fields and rule
/// condition keys from the parser's own key tables, with nested
/// option objects open (additionalProperties: true).
pub fn generate_schema() -> Value {
    fn object_schema(properties: &[(&str, Value)], required: &[&str]) -> Value {
        let mut props = Map::new();
        for (name, schema) in properties {
            props.insert(name.to_string(), schema.clone());
        }
        let mut out = Map::new();
        out.insert("type".into(), Value::String("object".into()));
        out.insert("properties".into(), Value::Object(props));
        if !required.is_empty() {
            out.insert(
                "required".into(),
                Value::Array(
                    required
                        .iter()
                        .map(|r| Value::String(r.to_string()))
                        .collect(),
                ),
            );
        }
        out.insert("additionalProperties".into(), Value::Bool(true));
        Value::Object(out)
    }
    fn typed_object(types: &[&str], extra_keys: &[&str]) -> Value {
        let mut properties: Vec<(&str, Value)> = vec![
            (
                "type",
                serde_json::json!({
                    "type": "string",
                    "enum": types,
                }),
            ),
            ("tag", serde_json::json!({"type": "string"})),
        ];
        for key in extra_keys {
            properties.push((key, serde_json::json!({})));
        }
        object_schema(&properties, &["type"])
    }
    fn array_of(schema: Value) -> Value {
        serde_json::json!({"type": "array", "items": schema})
    }
    let dialer_keys: Vec<&str> = DIALER_KEYS.to_vec();
    let inbound_types = [
        "tun",
        "ebpf",
        "redirect",
        "tproxy",
        "direct",
        "socks",
        "http",
        "mixed",
        "shadowsocks",
        "snell",
        "vmess",
        "vless",
        "trojan",
        "naive",
        "hysteria",
        "hysteria2",
        "shadowtls",
        "tuic",
        "anytls",
        "cloudflared",
        "tailcat",
    ];
    let outbound_types = [
        "direct",
        "block",
        "pass",
        "dns",
        "selector",
        "urltest",
        "loadbalance",
        "socks",
        "http",
        "shadowsocks",
        "shadowsocksr",
        "snell",
        "vmess",
        "vless",
        "trojan",
        "naive",
        "hysteria",
        "hysteria2",
        "shadowtls",
        "tuic",
        "anytls",
        "ssh",
        "tor",
        "bridge",
        "cns",
    ];
    let endpoint_types = [
        "wireguard",
        "tailscale",
        "openconnect",
        "openvpn-client",
        "openvpn-server",
        "masque-client",
        "masque-server",
        "ikev2-client",
        "ikev2-server",
        "sstp-client",
        "sstp-server",
    ];
    let service_types = [
        "derp",
        "resolved",
        "ssm-api",
        "api",
        "ccm",
        "ocm",
        "oom-killer",
        "usbip-server",
        "usbip-client",
        "hysteria-realm",
    ];
    let mut defs = Map::new();
    defs.insert(
        "Inbound".into(),
        typed_object(&inbound_types, &["listen", "listen_port"]),
    );
    defs.insert(
        "Outbound".into(),
        typed_object(&outbound_types, &dialer_keys),
    );
    defs.insert(
        "Endpoint".into(),
        typed_object(&endpoint_types, &dialer_keys),
    );
    defs.insert(
        "Provider".into(),
        typed_object(
            &["local", "remote", "inline"],
            &[
                "path",
                "initial_path",
                "url",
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
                "outbounds",
                "endpoints",
            ],
        ),
    );
    defs.insert("Service".into(), typed_object(&service_types, &[]));
    defs.insert(
        "CertificateProvider".into(),
        typed_object(&["acme", "cloudflare-origin-ca", "tailscale"], &[]),
    );
    let condition_properties: Vec<(&str, Value)> = crate::rule_set::ROUTE_CONDITION_KEYS
        .iter()
        .map(|key| (*key, serde_json::json!({})))
        .collect();
    defs.insert(
        "RouteRule".into(),
        object_schema(&condition_properties, &[]),
    );
    let dns_condition_properties: Vec<(&str, Value)> = crate::rule_set::DNS_CONDITION_KEYS
        .iter()
        .map(|key| (*key, serde_json::json!({})))
        .collect();
    defs.insert(
        "DNSRule".into(),
        object_schema(&dns_condition_properties, &[]),
    );
    let mut properties: Vec<(&str, Value)> = Vec::new();
    for key in TOP_KEYS {
        let schema = match *key {
            "$schema" => serde_json::json!({"type": "string"}),
            "inbounds" => array_of(serde_json::json!({"$ref": "#/$defs/Inbound"})),
            "outbounds" => array_of(serde_json::json!({"$ref": "#/$defs/Outbound"})),
            "endpoints" => array_of(serde_json::json!({"$ref": "#/$defs/Endpoint"})),
            "providers" => array_of(serde_json::json!({"$ref": "#/$defs/Provider"})),
            "services" => array_of(serde_json::json!({"$ref": "#/$defs/Service"})),
            "certificate_providers" => {
                array_of(serde_json::json!({"$ref": "#/$defs/CertificateProvider"}))
            }
            "http_clients" | "network_namespaces" => {
                array_of(serde_json::json!({"type": "object"}))
            }
            _ => serde_json::json!({"type": "object"}),
        };
        properties.push((key, schema));
    }
    let mut root = match object_schema(&properties, &[]) {
        Value::Object(map) => map,
        _ => unreachable!(),
    };
    root.insert(
        "$schema".into(),
        Value::String("https://json-schema.org/draft/2020-12/schema".into()),
    );
    root.insert("$defs".into(), Value::Object(defs));
    Value::Object(root)
}

/// The core JSON decoder (sing/common/json) accepts comments and
/// trailing commas; profile documents carry the SBR local-node
/// marker as a JSON comment, so strip both before serde_json.
/// String contents are never touched.
pub fn strip_json_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut index = 0;
    let mut in_string = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            // Copy the whole scalar; escapes pass through.
            let ch_len = utf8_len(byte);
            out.push_str(&input[index..index + ch_len]);
            index += ch_len;
            if byte == b'\\' && index < bytes.len() {
                let ch_len = utf8_len(bytes[index]);
                out.push_str(&input[index..index + ch_len]);
                index += ch_len;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => {
                in_string = true;
                out.push('"');
                index += 1;
            }
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index += 2;
                while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/')
                {
                    if bytes[index] == b'\n' {
                        out.push('\n');
                    }
                    index += 1;
                }
                index = (index + 2).min(bytes.len());
                out.push(' ');
            }
            b',' => {
                // Drop a trailing comma before ] or } (comments and
                // whitespace may intervene; look ahead in the raw
                // input, skipping both).
                let mut look = index + 1;
                loop {
                    while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                        look += 1;
                    }
                    if bytes[look..].starts_with(b"//") {
                        while look < bytes.len() && bytes[look] != b'\n' {
                            look += 1;
                        }
                    } else if bytes[look..].starts_with(b"/*") {
                        look += 2;
                        while look + 1 < bytes.len()
                            && !(bytes[look] == b'*' && bytes[look + 1] == b'/')
                        {
                            look += 1;
                        }
                        look = (look + 2).min(bytes.len());
                    } else {
                        break;
                    }
                }
                if matches!(bytes.get(look), Some(b']' | b'}')) {
                    out.push(' ');
                } else {
                    out.push(',');
                }
                index += 1;
            }
            _ => {
                let ch_len = utf8_len(byte);
                out.push_str(&input[index..index + ch_len]);
                index += ch_len;
            }
        }
    }
    out
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

pub fn parse(input: &str) -> Result<Options, ConfigError> {
    // GEN-02: known fields with the wrong JSON type are decode
    // errors (official typed-struct decode), never silent
    // defaults. The get_* helpers record them into this scope;
    // inbound/outbound fields are additionally type-tabled by
    // inout_validate, this covers every other section.
    let (result, type_errors) = with_type_error_scope(|| parse_inner(input));
    merge_type_errors(result, type_errors)
}

fn parse_inner(input: &str) -> Result<Options, ConfigError> {
    let stripped = strip_json_comments(input);
    let input = stripped.as_str();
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
    if let Some(log) = obj.get("log").filter(|v| !v.is_null()) {
        match parse_log(log) {
            Ok(v) => options.log = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(ntp) = obj.get("ntp").filter(|v| !v.is_null()) {
        match parse_ntp(ntp) {
            Ok(v) => options.ntp = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(certificate) = obj.get("certificate").filter(|v| !v.is_null()) {
        match parse_certificate(certificate) {
            Ok(v) => options.certificate = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(providers) = obj.get("certificate_providers").filter(|v| !v.is_null()) {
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
    if let Some(clients) = obj.get("http_clients").filter(|v| !v.is_null()) {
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
    if let Some(namespaces) = obj.get("network_namespaces").filter(|v| !v.is_null()) {
        for item in as_array(namespaces, "network_namespaces", &mut problems) {
            match parse_network_namespace(item) {
                Ok(v) => options.network_namespaces.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(services) = obj.get("services").filter(|v| !v.is_null()) {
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
    if let Some(experimental) = obj.get("experimental").filter(|v| !v.is_null()) {
        match parse_experimental(experimental) {
            Ok(v) => options.experimental = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(inbounds) = obj.get("inbounds").filter(|v| !v.is_null()) {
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
    if let Some(outbounds) = obj.get("outbounds").filter(|v| !v.is_null()) {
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
    if let Some(endpoints) = obj.get("endpoints").filter(|v| !v.is_null()) {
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
    if let Some(providers) = obj.get("providers").filter(|v| !v.is_null()) {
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
    if let Some(dns) = obj.get("dns").filter(|v| !v.is_null()) {
        match parse_dns(dns) {
            Ok(v) => options.dns = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(route) = obj.get("route").filter(|v| !v.is_null()) {
        options.route = parse_route(route, &mut problems);
    }
    // Legacy domain_strategy synthesizes a strategy-only
    // resolver (server unset). Fill the server from
    // route.default_domain_resolver so the strategy combines
    // with the default server instead of replacing it
    // (option/outbound.go migration semantics).
    if let Some(default_server) = options
        .route
        .default_domain_resolver
        .as_ref()
        .and_then(|r| r.server.clone())
    {
        fn fill(resolver: &mut Option<DomainResolver>, server: &str) {
            if let Some(resolver) = resolver {
                if resolver.server.is_none() {
                    resolver.server = Some(server.to_string());
                }
            }
        }
        for outbound in &mut options.outbounds {
            if let Some(slot) = outbound_domain_resolver_mut(&mut outbound.kind) {
                fill(slot, &default_server);
            }
        }
        for endpoint in &mut options.endpoints {
            if let Some(slot) = endpoint.domain_resolver_mut() {
                fill(slot, &default_server);
            }
        }
        for server in &mut options.dns.servers {
            let remote = match &mut server.kind {
                DnsServerKind::Udp(r)
                | DnsServerKind::Tcp(r)
                | DnsServerKind::Tls(r)
                | DnsServerKind::Quic(r)
                | DnsServerKind::Https { remote: r, .. }
                | DnsServerKind::H3 { remote: r, .. } => Some(r),
                _ => None,
            };
            if let Some(remote) = remote {
                fill(&mut remote.domain_resolver, &default_server);
            }
        }
        for client in &mut options.http_clients {
            fill(&mut client.domain_resolver, &default_server);
        }
        for provider in &mut options.providers {
            match &mut provider.kind {
                ProviderKind::Remote { http_client, .. } => {
                    if let Some(HttpClientRef::Inline(client)) = http_client {
                        fill(&mut client.domain_resolver, &default_server);
                    }
                }
                ProviderKind::Inline { outbounds, .. } => {
                    for outbound in outbounds {
                        if let Some(slot) = outbound_domain_resolver_mut(&mut outbound.kind) {
                            fill(slot, &default_server);
                        }
                    }
                }
                ProviderKind::Local { .. } => {}
            }
        }
        for set in &mut options.route.rule_sets {
            if let RuleSetKind::Remote {
                http_client: Some(HttpClientRef::Inline(client)),
                ..
            } = &mut set.kind
            {
                fill(&mut client.domain_resolver, &default_server);
            }
        }
    }
    // Dialer/listen `netns` references are not resolved (or
    // checked against network_namespaces[]) at decode time:
    // upstream ResolvePath passes undeclared names/paths through
    // to the system namespace, and a declared unshare namespace
    // has no path until the manager creates it at Start
    // (common/netns manager_linux.go).
    validate(&options, &mut problems);
    if problems.is_empty() {
        Ok(options)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

fn as_array<'a>(v: &'a Value, name: &str, problems: &mut Vec<String>) -> Vec<&'a Value> {
    // 126: JSON null is a legal empty slice (Go decode).
    if v.is_null() {
        return Vec::new();
    }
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

thread_local! {
    /// GEN-01: official decode is strict about unknown
    /// fields (badjson UnmarshallExcludedContext ->
    /// UnmarshalContextDisallowUnknownFields), except the
    /// http inbound/outbound whose custom UnmarshalJSONContext
    /// (option/simple.go) decodes plainly and ignores them.
    /// Only those two types parse with lenient keys; every
    /// other inbound/outbound keeps strict rejection.
    static INOUT_LENIENT_KEYS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) fn with_inout_lenient_keys<T>(lenient: bool, f: impl FnOnce() -> T) -> T {
    INOUT_LENIENT_KEYS.with(|flag| {
        let previous = flag.replace(lenient);
        let out = f();
        flag.set(previous);
        out
    })
}

pub(crate) fn check_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    what: &str,
) -> Result<(), ConfigError> {
    if INOUT_LENIENT_KEYS.with(|flag| flag.get()) {
        return Ok(());
    }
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

thread_local! {
    /// GEN-02 wrong-type records for the innermost parse scope
    /// (see `parse`). Empty stack = recording inactive (direct
    /// internal parses outside a scope keep old behavior; the
    /// entry points that matter open a scope).
    static TYPE_ERROR_SCOPES: std::cell::RefCell<Vec<Vec<String>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

pub(crate) fn with_type_error_scope<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    TYPE_ERROR_SCOPES.with(|scopes| scopes.borrow_mut().push(Vec::new()));
    let out = f();
    let errors = TYPE_ERROR_SCOPES.with(|scopes| scopes.borrow_mut().pop().unwrap_or_default());
    (out, errors)
}

pub(crate) fn merge_type_errors<T>(
    result: Result<T, ConfigError>,
    type_errors: Vec<String>,
) -> Result<T, ConfigError> {
    if type_errors.is_empty() {
        return result;
    }
    match result {
        Ok(_) => Err(invalid(type_errors.join("; "))),
        Err(e) => Err(invalid(format!("{e}; {}", type_errors.join("; ")))),
    }
}

fn record_type_error(key: &str, expected: &str, value: &Value) {
    let kind = match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    let message = format!("{key}: wrong type {kind} (expected {expected}; official decode error)");
    TYPE_ERROR_SCOPES.with(|scopes| {
        if let Some(scope) = scopes.borrow_mut().last_mut() {
            if scope.len() < 64 && !scope.contains(&message) {
                scope.push(message);
            }
        }
    });
}

/// Missing field and JSON null both yield the default (Go JSON
/// null is a no-op); a present field of the wrong type records
/// a GEN-02 decode error instead of silently defaulting.
pub(crate) fn get_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(other) => {
            record_type_error(key, "string", other);
            None
        }
    }
}

pub(crate) fn get_u16(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_u64().and_then(|n| u16::try_from(n).ok()) {
            Some(n) => Some(n),
            None => {
                record_type_error(key, "unsigned 16-bit integer", value);
                None
            }
        },
    }
}

pub(crate) fn get_bool(obj: &Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(other) => {
            record_type_error(key, "bool", other);
            false
        }
    }
}

/// Strict optional integer/bool fields (124): a present field
/// of the wrong JSON type (or out of range) is a decode error
/// like official typed-struct unmarshal, never a silent
/// default. Missing and JSON null are the unset zero value.
pub(crate) fn get_u32_opt(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<u32>, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| invalid(format!("{what}: {key} must be an unsigned 32-bit integer"))),
    }
}

pub(crate) fn get_u64_opt(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<u64>, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid(format!("{what}: {key} must be an unsigned integer"))),
    }
}

pub(crate) fn get_i64_opt(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<i64>, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid(format!("{what}: {key} must be an integer"))),
    }
}

pub(crate) fn get_bool_opt(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<bool>, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(invalid(format!("{what}: {key} must be a boolean"))),
    }
}

pub(crate) fn get_str_list(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    match obj.get(key) {
        None | Some(Value::Null) => Vec::new(),
        // badoption.Listable[string]: single string or list.
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for item in a {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    // Go []string/Listable: null element is "".
                    Value::Null => out.push(String::new()),
                    other => record_type_error(key, "string or list of strings", other),
                }
            }
            out
        }
        Some(other) => {
            record_type_error(key, "string or list of strings", other);
            Vec::new()
        }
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
    if let Some(headers) = obj.get("headers").filter(|v| !v.is_null()) {
        let headers = obj_of(headers, "headers")?;
        for (name, value) in headers {
            match value {
                Value::Null => {}
                Value::String(v) => out.push((name.clone(), v.clone())),
                Value::Array(values) => {
                    for v in values {
                        // Go []string: null element is "".
                        if v.is_null() {
                            out.push((name.clone(), String::new()));
                            continue;
                        }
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

/// option/udp_over_tcp.go UDPOverTCPOptions: bool or
/// {enabled, version} (version enum 1,2; 0 = default uot.Version=2).
pub(crate) fn parse_udp_over_tcp(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<(bool, i64), ConfigError> {
    match obj.get("udp_over_tcp") {
        None => Ok((false, 0)),
        Some(Value::Bool(enabled)) => Ok((*enabled, 0)),
        Some(v) => {
            let map = obj_of(v, "udp_over_tcp")?;
            check_keys(map, &["enabled", "version"], "udp_over_tcp")?;
            let version = map.get("version").and_then(Value::as_i64).unwrap_or(0);
            if ![0, 1, 2].contains(&version) {
                return Err(invalid(format!(
                    "{what}: unknown udp_over_tcp version: {version}"
                )));
            }
            Ok((get_bool(map, "enabled"), version))
        }
    }
}

/// sing byteformats.NetworkBytesCompat (option/hysteria.go up/down):
/// plain number is bytes/s; strings carry a bit/byte rate suffix
/// ("100 Mbps", "1 Gbps", "500 KBps", ...). Returns bytes/s.
pub(crate) fn parse_network_bytes(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    let s = v.as_str()?.trim();
    // Longest suffix first; bit rates divide by 8.
    const SUFFIXES: &[(&str, f64)] = &[
        ("Gbps", 125_000_000.0),
        ("Mbps", 125_000.0),
        ("Kbps", 125.0),
        ("gbps", 125_000_000.0),
        ("mbps", 125_000.0),
        ("kbps", 125.0),
        ("GBps", 1_000_000_000.0),
        ("MBps", 1_000_000.0),
        ("KBps", 1_000.0),
        ("bps", 0.125),
        ("Bps", 1.0),
    ];
    for (suffix, mult) in SUFFIXES {
        if let Some(num) = s.strip_suffix(suffix) {
            return num.trim().parse::<f64>().ok().map(|n| (n * mult) as u64);
        }
    }
    s.parse::<f64>().ok().map(|n| n as u64)
}

/// badoption.Duration field: string ("30s") or number
/// (nanoseconds). Returns the normalized string form;
/// zero is kept (callers decide whether 0 means unset).
pub(crate) fn parse_duration_field(
    obj: &Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Option<String>, ConfigError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            // D-08: a negative badoption.Duration decodes
            // upstream; rotation only fires for > 0
            // (managed_transport.go), so negative is
            // set-but-disabled, uniformly at all four
            // connection_rotation_interval sites.
            let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
            if parse_duration(unsigned).is_none() {
                return Err(invalid(format!("{what}: invalid {field}: {text}")));
            }
            Ok(Some(text.clone()))
        }
        Some(Value::Number(number)) => {
            let nanos = number
                .as_u64()
                .ok_or_else(|| invalid(format!("{what}: invalid {field}: {number}")))?;
            Ok(Some(format!("{nanos}ns")))
        }
        Some(_) => Err(invalid(format!("{what}: invalid {field}"))),
    }
}

/// Non-zero duration including negative (official
/// `!= 0` checks on badoption.Duration).
pub(crate) fn duration_is_nonzero(text: &str) -> bool {
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    parse_duration(unsigned).is_some_and(|d| !d.is_zero())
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
            // Go/reF1nd: explicit 0 means unset (default window).
            Some(v) => parse_memory_bytes(v)
                .map(|n| (n > 0).then_some(n))
                .ok_or_else(|| invalid(format!("{what}: invalid {field}"))),
        }
    };
    Ok(QuicOptions {
        idle_timeout: get_str(obj, "idle_timeout"),
        keep_alive_period: get_str(obj, "keep_alive_period"),
        stream_receive_window: window("stream_receive_window")?,
        connection_receive_window: window("connection_receive_window")?,
        max_concurrent_streams: get_i64_opt(obj, "max_concurrent_streams", what)?.unwrap_or(0),
        initial_packet_size: get_i64_opt(obj, "initial_packet_size", what)?.unwrap_or(0),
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

/// DialerOptions fields (option/outbound.go
/// AbstractDialerOptions) are all implemented (common::platform
/// DialerOptions); this list stays empty so collect_unimpl only
/// reports caller-supplied extra labels.
pub(crate) const DIALER_UNIMPL: &[&str] = &[];

/// Extra allowed keys for objects embedding DialerOptions beyond
/// detour/domain_resolver: the unimplemented set (recognized so
/// it can error by name) plus legacy domain_strategy.
pub(crate) const DIALER_EXTRA_KEYS: &[&str] = &[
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
    "tcp_keep_alive_count",
    "udp_gso",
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
    let bad: Vec<&str> = DIALER_UNIMPL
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
    if bad.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what}: unimplemented fields: {}",
            bad.join(", ")
        )))
    }
}

/// Parse AbstractDialerOptions socket fields from an object
/// embedding DialerOptions (option/outbound.go). `detour` and
/// `domain_resolver`/`domain_strategy` are modeled separately by
/// callers. Invalid values error explicitly.
pub fn parse_dialer_options(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<common::DialerOptions, ConfigError> {
    let mut out = common::DialerOptions {
        bind_interface: get_str(obj, "bind_interface").filter(|v| !v.is_empty()),
        ..Default::default()
    };
    for (key, slot, v6) in [
        ("inet4_bind_address", &mut out.inet4_bind_address, false),
        ("inet6_bind_address", &mut out.inet6_bind_address, true),
    ] {
        // D-07: an explicitly empty bind address is a decode
        // error upstream, not silently unset.
        if get_str(obj, key).is_some_and(|v| v.is_empty()) {
            return Err(invalid(format!("{what}: invalid {key}: empty")));
        }
        if let Some(text) = get_str(obj, key).filter(|v| !v.is_empty()) {
            // option/outbound.go BindAddress: bare address or
            // CIDR prefix (single-IP prefix = exact address).
            let bind = common::BindAddress::parse(&text)
                .ok_or_else(|| invalid(format!("{what}: invalid {key}: {text}")))?;
            // common/dialer/default.go family checks (upstream
            // at dialer construction; here at config parse,
            // like the previous exact-address check). Note
            // inet6 uses Unmap().Is4(), so a 4-in-6 address is
            // rejected there and a plain IPv6 in inet4 too.
            let family_ok = if v6 {
                match bind.addr() {
                    std::net::IpAddr::V6(v6addr) => v6addr.to_ipv4_mapped().is_none(),
                    std::net::IpAddr::V4(_) => false,
                }
            } else {
                bind.addr().is_ipv4()
            };
            if !family_ok {
                let family = if v6 { "IPv6" } else { "IPv4" };
                return Err(invalid(format!(
                    "{what}: {key} requires an {family} address or prefix"
                )));
            }
            *slot = Some(bind);
        }
    }
    out.bind_address_no_port = get_bool(obj, "bind_address_no_port");
    out.protect_path = get_str(obj, "protect_path").filter(|v| !v.is_empty());
    if let Some(mark) = obj.get("routing_mark") {
        out.routing_mark = match mark {
            Value::Null => 0,
            Value::Number(n) => n
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| invalid(format!("{what}: invalid routing_mark")))?,
            Value::String(text) => parse_fwmark(text)
                .ok_or_else(|| invalid(format!("{what}: invalid routing_mark: {text}")))?,
            _ => return Err(invalid(format!("{what}: invalid routing_mark"))),
        };
    }
    out.reuse_addr = get_bool(obj, "reuse_addr");
    out.netns = get_str(obj, "netns").filter(|v| !v.is_empty());
    for (key, slot) in [
        ("connect_timeout", &mut out.connect_timeout),
        ("tcp_keep_alive", &mut out.tcp_keep_alive),
        ("tcp_keep_alive_interval", &mut out.tcp_keep_alive_interval),
        ("fallback_delay", &mut out.fallback_delay),
    ] {
        if let Some(text) = get_str(obj, key).filter(|v| !v.is_empty()) {
            *slot = Some(
                parse_duration(&text)
                    .ok_or_else(|| invalid(format!("{what}: invalid {key}: {text}")))?,
            );
        }
    }
    out.tcp_fast_open = get_bool(obj, "tcp_fast_open");
    out.tcp_multi_path = get_bool(obj, "tcp_multi_path");
    out.disable_tcp_keep_alive = get_bool(obj, "disable_tcp_keep_alive");
    if let Some(count) = get_i64_opt(obj, "tcp_keep_alive_count", what)? {
        out.tcp_keep_alive_count = Some(
            i32::try_from(count)
                .map_err(|_| invalid(format!("{what}: tcp_keep_alive_count out of range")))?,
        );
    }
    out.udp_gso = get_bool_opt(obj, "udp_gso", what)?;
    out.udp_fragment = get_bool_opt(obj, "udp_fragment", what)?;
    if let Some(strategy) = get_str(obj, "network_strategy").filter(|v| !v.is_empty()) {
        match strategy.as_str() {
            "default" | "fallback" | "hybrid" => out.network_strategy = Some(strategy),
            other => {
                return Err(invalid(format!(
                    "{what}: unknown network strategy: {other}"
                )))
            }
        }
    }
    for (key, slot) in [
        ("network_type", &mut out.network_type),
        ("fallback_network_type", &mut out.fallback_network_type),
    ] {
        *slot = get_str_list(obj, key);
        for value in slot.iter() {
            if !matches!(value.as_str(), "wifi" | "cellular" | "ethernet" | "other") {
                return Err(invalid(format!("{what}: unknown interface type: {value}")));
            }
        }
    }
    // common/dialer/default.go conflict rule.
    if (out.bind_interface.is_some()
        || out.inet4_bind_address.is_some()
        || out.inet6_bind_address.is_some()
        || out.tcp_fast_open)
        && (out.network_strategy.is_some()
            || (!out.network_type.is_empty()
                && out.fallback_network_type.is_empty()
                && out.fallback_delay.is_none()))
    {
        return Err(invalid(format!(
            "{what}: `network_strategy` is conflict with `bind_interface`, `inet4_bind_address`, `inet6_bind_address` and `tcp_fast_open`"
        )));
    }
    Ok(out)
}

/// FwMark: number or base-0 string (option/types.go).
pub(crate) fn parse_fwmark(text: &str) -> Option<u32> {
    // Go strconv.ParseUint(text, 0, 32): optional leading '+',
    // 0x/0X hex, 0b/0B binary, 0o/0O or leading-0 octal, else
    // decimal; underscores only between digits or right after
    // a base prefix. No surrounding whitespace.
    let text = text.strip_prefix('+').unwrap_or(text);
    let (digits, radix) =
        if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (rest, 16)
        } else if let Some(rest) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
            (rest, 2)
        } else if let Some(rest) = text.strip_prefix("0o").or_else(|| text.strip_prefix("0O")) {
            (rest, 8)
        } else if text.len() > 1 && text.starts_with('0') {
            (&text[1..], 8)
        } else {
            (text, 10)
        };
    if digits.is_empty() || digits.starts_with('_') && radix == 10 {
        return None;
    }
    // Validate underscore placement, then strip them.
    let bytes = digits.as_bytes();
    for (i, &c) in bytes.iter().enumerate() {
        if c == b'_' && (i + 1 == bytes.len() || bytes[i + 1] == b'_') {
            return None;
        }
    }
    let cleaned: String = digits.chars().filter(|c| *c != '_').collect();
    if cleaned.is_empty() {
        return None;
    }
    u32::from_str_radix(&cleaned, radix).ok()
}

pub(crate) fn server_of(
    obj: &Map<String, Value>,
    _what: &str,
) -> Result<(String, u16), ConfigError> {
    // OUT-06: option/outbound.go ServerOptions has no required
    // keys at decode; missing server/server_port default to
    // ""/0 and fail at dial like official constructors.
    Ok((
        get_str(obj, "server").unwrap_or_default(),
        get_u16(obj, "server_port").unwrap_or(0),
    ))
}

/// OutboundTLSOptions (option/tls.go): every field modeled.
/// Validation mirrors common/tls client constructors: unknown
/// engine/fingerprint/spoof_method/curve/version rejected, reality
/// requires utls and forbids disable_sni/spoof, ech conflicts with
/// reality, pinning conflicts with certificate roots, client
/// certificate/key must come together. Runtime-unimplemented items
/// (spoof, non-go engine) error at dial time in the transport
/// layer, listing all of them; kernel_tx/rx (kTLS) are honored
/// by the transport layer on bare TCP.
pub(crate) fn parse_tls(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<TlsOptions>, ConfigError> {
    // 126: `tls: null` is the unset pointer value.
    let Some(tls) = obj.get("tls").filter(|v| !v.is_null()) else {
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
            "certificate_server_name",
            "certificate_pin_sha256",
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
    let mut out = TlsOptions {
        enabled: get_bool(tls, "enabled"),
        engine: get_str(tls, "engine").unwrap_or_default(),
        disable_sni: get_bool(tls, "disable_sni"),
        server_name: get_str(tls, "server_name"),
        certificate_server_name: get_str(tls, "certificate_server_name").unwrap_or_default(),
        certificate_pin_sha256: get_str(tls, "certificate_pin_sha256").unwrap_or_default(),
        insecure: get_bool(tls, "insecure"),
        alpn: get_str_list(tls, "alpn"),
        min_version: get_str(tls, "min_version").unwrap_or_default(),
        max_version: get_str(tls, "max_version").unwrap_or_default(),
        cipher_suites: get_str_list(tls, "cipher_suites"),
        curve_preferences: get_str_list(tls, "curve_preferences"),
        certificate: get_str_list(tls, "certificate"),
        certificate_path: get_str(tls, "certificate_path").unwrap_or_default(),
        certificate_sha256: get_str_list(tls, "certificate_sha256"),
        certificate_public_key_sha256: get_str_list(tls, "certificate_public_key_sha256"),
        client_certificate: get_str_list(tls, "client_certificate"),
        client_certificate_path: get_str(tls, "client_certificate_path").unwrap_or_default(),
        client_key: get_str_list(tls, "client_key"),
        client_key_path: get_str(tls, "client_key_path").unwrap_or_default(),
        // option/tls.go TLSFragment: bool (legacy true =
        // segment) or method string segment/disorder/record,
        // merged with legacy record_fragment below.
        fragment: false,
        fragment_fallback_delay: get_str(tls, "fragment_fallback_delay").unwrap_or_default(),
        record_fragment: false,
        disorder_fragment: false,
        spoof: get_str(tls, "spoof").unwrap_or_default(),
        spoof_method: get_str(tls, "spoof_method").unwrap_or_default(),
        kernel_tx: get_bool(tls, "kernel_tx"),
        kernel_rx: get_bool(tls, "kernel_rx"),
        handshake_timeout: get_str(tls, "handshake_timeout").unwrap_or_default(),
        ech: None,
        utls: None,
        reality: None,
    };
    // TLSFragment unmarshal + mergeRecordFragment
    // (option/tls.go): record_fragment true with a non-empty
    // fragment method is mutually exclusive.
    let mut fragment_method = "";
    match tls.get("fragment") {
        Some(Value::Bool(true)) => fragment_method = "segment",
        Some(Value::Bool(false)) | None => {}
        Some(Value::String(method)) => match method.as_str() {
            "" => {}
            "segment" => fragment_method = "segment",
            "record" => fragment_method = "record",
            "disorder" => fragment_method = "disorder",
            other => {
                return Err(invalid(format!(
                    "{what} tls: unknown TLS fragment method: {other}"
                )))
            }
        },
        Some(_) => {
            return Err(invalid(format!(
                "{what} tls: fragment must be a boolean or method string"
            )))
        }
    }
    if get_bool(tls, "record_fragment") {
        if !fragment_method.is_empty() {
            return Err(invalid(format!(
                "{what} tls: `fragment` and `record_fragment` are mutually exclusive"
            )));
        }
        fragment_method = "record";
    }
    out.fragment = fragment_method == "segment";
    out.record_fragment = fragment_method == "record";
    out.disorder_fragment = fragment_method == "disorder";
    if !["", "go", "apple", "windows"].contains(&out.engine.as_str()) {
        return Err(invalid(format!(
            "{what} tls: unknown engine: {}",
            out.engine
        )));
    }
    for (field, value) in [
        ("min_version", &out.min_version),
        ("max_version", &out.max_version),
    ] {
        if !["", "1.0", "1.1", "1.2", "1.3"].contains(&value.as_str()) {
            return Err(invalid(format!(
                "{what} tls: parse {field}: unknown TLS version: {value}"
            )));
        }
    }
    for curve in &out.curve_preferences {
        if !["P256", "P384", "P521", "X25519", "X25519MLKEM768"]
            .iter()
            .any(|c| c.eq_ignore_ascii_case(curve))
        {
            return Err(invalid(format!("{what} tls: unknown curve name: {curve}")));
        }
    }
    if !out.spoof_method.is_empty()
        && ![
            "wrong-sequence",
            "wrong-checksum",
            "wrong-ack",
            "wrong-md5",
            "wrong-timestamp",
        ]
        .contains(&out.spoof_method.as_str())
    {
        return Err(invalid(format!(
            "{what} tls: unknown spoof_method: {}",
            out.spoof_method
        )));
    }
    for field in ["fragment_fallback_delay", "handshake_timeout"] {
        let value = get_str(tls, field).unwrap_or_default();
        if !value.is_empty() && parse_duration(&value).is_none() {
            return Err(invalid(format!("{what} tls: invalid {field}: {value}")));
        }
    }
    // common/tls: pinning conflicts with custom roots.
    if (!out.certificate_sha256.is_empty() || !out.certificate_public_key_sha256.is_empty())
        && (!out.certificate.is_empty() || !out.certificate_path.is_empty())
    {
        return Err(invalid(format!(
            "{what} tls: certificate_sha256 or certificate_public_key_sha256 is conflict with certificate or certificate_path"
        )));
    }
    // common/tls/certificate_pin.go parseCertificatePinSHA256.
    if !out.certificate_pin_sha256.is_empty() {
        if !out.certificate_sha256.is_empty()
            || !out.certificate_public_key_sha256.is_empty()
            || !out.certificate.is_empty()
            || !out.certificate_path.is_empty()
        {
            return Err(invalid(format!(
                "{what} tls: certificate_pin_sha256 is conflict with certificate_sha256, certificate_public_key_sha256, certificate or certificate_path"
            )));
        }
        let fingerprint: String = out
            .certificate_pin_sha256
            .trim()
            .chars()
            .filter(|c| *c != ':')
            .collect();
        if fingerprint.len() != 64 || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid(format!(
                "{what} tls: certificate_pin_sha256 must be a SHA-256 fingerprint (32 bytes)"
            )));
        }
    }
    let has_client_cert =
        !out.client_certificate.is_empty() || !out.client_certificate_path.is_empty();
    let has_client_key = !out.client_key.is_empty() || !out.client_key_path.is_empty();
    if has_client_cert != has_client_key {
        return Err(invalid(format!(
            "{what} tls: client certificate and client key must be provided together"
        )));
    }
    if let Some(ech) = tls.get("ech").filter(|v| !v.is_null()) {
        let ech = obj_of(ech, "tls.ech")?;
        check_keys(
            ech,
            &[
                "enabled",
                "config",
                "config_path",
                "query_server_name",
                "pq_signature_schemes_enabled",
                "dynamic_record_sizing_disabled",
            ],
            "tls.ech",
        )?;
        out.ech = Some(EchOptions {
            enabled: get_bool(ech, "enabled"),
            config: get_str_list(ech, "config"),
            config_path: get_str(ech, "config_path").unwrap_or_default(),
            query_server_name: get_str(ech, "query_server_name").unwrap_or_default(),
            pq_signature_schemes_enabled: get_bool(ech, "pq_signature_schemes_enabled"),
            dynamic_record_sizing_disabled: get_bool(ech, "dynamic_record_sizing_disabled"),
        });
    }
    if let Some(utls) = tls.get("utls").filter(|v| !v.is_null()) {
        let utls = obj_of(utls, "tls.utls")?;
        check_keys(utls, &["enabled", "fingerprint"], "tls.utls")?;
        let fingerprint = get_str(utls, "fingerprint").unwrap_or_default();
        const FINGERPRINTS: &[&str] = &[
            "",
            "chrome_psk",
            "chrome_psk_shuffle",
            "chrome_padding_psk_shuffle",
            "chrome_pq",
            "chrome_pq_psk",
            "chrome",
            "firefox",
            "edge",
            "safari",
            "360",
            "qq",
            "ios",
            "android",
            "random",
            "randomized",
        ];
        if !FINGERPRINTS.contains(&fingerprint.as_str()) {
            return Err(invalid(format!(
                "{what} tls: unknown uTLS fingerprint: {fingerprint}"
            )));
        }
        out.utls = Some(UtlsOptions {
            enabled: get_bool(utls, "enabled"),
            fingerprint,
        });
    }
    if let Some(reality) = tls.get("reality").filter(|v| !v.is_null()) {
        let reality = obj_of(reality, "tls.reality")?;
        check_keys(
            reality,
            &["enabled", "public_key", "short_id"],
            "tls.reality",
        )?;
        out.reality = Some(RealityOptions {
            enabled: get_bool(reality, "enabled"),
            public_key: get_str(reality, "public_key").unwrap_or_default(),
            short_id: get_str(reality, "short_id").unwrap_or_default(),
        });
    }
    let reality_enabled = out.reality.as_ref().is_some_and(|r| r.enabled);
    let utls_enabled = out.utls.as_ref().is_some_and(|u| u.enabled);
    let ech_enabled = out.ech.as_ref().is_some_and(|e| e.enabled);
    if reality_enabled {
        // common/tls/reality_client.go newRealityClient.
        if !utls_enabled {
            return Err(invalid(format!(
                "{what} tls: uTLS is required by reality client"
            )));
        }
        if !out.spoof.is_empty() || !out.spoof_method.is_empty() {
            return Err(invalid(format!(
                "{what} tls: spoof is unsupported in reality"
            )));
        }
        if out.disable_sni {
            return Err(invalid(format!(
                "{what} tls: disable_sni is unsupported in reality"
            )));
        }
        if ech_enabled {
            return Err(invalid(format!("{what} tls: Reality is conflict with ECH")));
        }
        if !out.certificate_pin_sha256.is_empty() {
            return Err(invalid(format!(
                "{what} tls: certificate_pin_sha256 is conflict with reality"
            )));
        }
    }
    Ok(Some(out))
}

pub(crate) fn parse_transport_headers(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Vec<(String, String)>, ConfigError> {
    // F-X5: header names/values are spliced into h1 request
    // heads downstream; control characters (CRLF injection
    // from subscription config) are a config error here.
    fn valid_header(name: &str, value: &str) -> bool {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            && !value
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f)
    }
    let mut headers = Vec::new();
    if let Some(h) = obj.get("headers").filter(|v| !v.is_null()) {
        for (k, val) in obj_of(h, what)? {
            match val {
                Value::Null => {}
                Value::String(s) => {
                    if !valid_header(k, s) {
                        return Err(invalid(format!("{what}: invalid header {k:?}")));
                    }
                    headers.push((k.clone(), s.clone()));
                }
                Value::Array(a) => {
                    for item in a {
                        if item.is_null() {
                            headers.push((k.clone(), String::new()));
                        } else if let Some(s) = item.as_str() {
                            if !valid_header(k, s) {
                                return Err(invalid(format!("{what}: invalid header {k:?}")));
                            }
                            headers.push((k.clone(), s.to_string()));
                        } else {
                            return Err(invalid(format!("{what} must be strings")));
                        }
                    }
                }
                _ => return Err(invalid(format!("{what} must be strings"))),
            }
        }
    }
    Ok(headers)
}

/// XHTTPRange (SBR option/v2rayxhttp.go): integer or "A-B" string.
pub(crate) fn parse_xhttp_range(
    obj: &Map<String, Value>,
    key: &str,
) -> Result<(i64, i64), ConfigError> {
    match obj.get(key) {
        None => Ok((0, 0)),
        Some(Value::Number(n)) => {
            // F-X7: floats / out-of-i64 numbers silently
            // became 0; they are a config error.
            let v = n
                .as_i64()
                .ok_or_else(|| invalid(format!("invalid range for {key}: {n}")))?;
            if v < 0 {
                return Err(invalid(format!(
                    "xhttp: invalid negative value of {key}"
                )));
            }
            Ok((v, v))
        }
        Some(Value::String(s)) => {
            let s = s.trim();
            if s.is_empty() {
                return Ok((0, 0));
            }
            let mut parts = s.splitn(2, '-');
            let from: i64 = parts
                .next()
                .unwrap_or_default()
                .trim()
                .parse()
                .map_err(|_| invalid(format!("invalid range: {s}")))?;
            let to: i64 = match parts.next() {
                Some(t) => t
                    .trim()
                    .parse()
                    .map_err(|_| invalid(format!("invalid range: {s}")))?,
                None => from,
            };
            if from > to || from < 0 {
                return Err(invalid(format!("invalid range: {s}")));
            }
            Ok((from, to))
        }
        Some(_) => Err(invalid(format!("invalid range for {key}"))),
    }
}

/// V2RayTransportOptions (option/v2ray_transport.go; xhttp from the
/// SBR branch option/v2rayxhttp.go). Unknown type errors like
/// official UnmarshalJSON.
pub(crate) fn parse_transport(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<Transport>, ConfigError> {
    let Some(tr) = obj.get("transport").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let tr = obj_of(tr, "transport")?;
    match get_str(tr, "type").unwrap_or_default().as_str() {
        "" => Err(invalid(format!("{what} transport: missing transport type"))),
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
            Ok(Some(Transport::WebSocket {
                path: get_str(tr, "path"),
                headers: parse_transport_headers(tr, "ws headers")?,
                max_early_data: tr
                    .get("max_early_data")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32,
                early_data_header_name: get_str(tr, "early_data_header_name").unwrap_or_default(),
            }))
        }
        "http" => {
            check_keys(
                tr,
                &[
                    "type",
                    "host",
                    "path",
                    "method",
                    "headers",
                    "idle_timeout",
                    "ping_timeout",
                ],
                "http transport",
            )?;
            Ok(Some(Transport::Http {
                host: get_str_list(tr, "host"),
                path: get_str(tr, "path").unwrap_or_default(),
                method: get_str(tr, "method").unwrap_or_default(),
                headers: parse_transport_headers(tr, "http headers")?,
                idle_timeout: get_str(tr, "idle_timeout").unwrap_or_default(),
                ping_timeout: get_str(tr, "ping_timeout").unwrap_or_default(),
            }))
        }
        "quic" => {
            check_keys(tr, &["type"], "quic transport")?;
            Ok(Some(Transport::Quic))
        }
        "grpc" => {
            check_keys(
                tr,
                &[
                    "type",
                    "service_name",
                    "idle_timeout",
                    "ping_timeout",
                    "permit_without_stream",
                ],
                "grpc transport",
            )?;
            Ok(Some(Transport::Grpc {
                service_name: get_str(tr, "service_name").unwrap_or_default(),
                idle_timeout: get_str(tr, "idle_timeout").unwrap_or_default(),
                ping_timeout: get_str(tr, "ping_timeout").unwrap_or_default(),
                permit_without_stream: get_bool(tr, "permit_without_stream"),
            }))
        }
        "httpupgrade" => {
            check_keys(
                tr,
                &["type", "host", "path", "headers"],
                "httpupgrade transport",
            )?;
            Ok(Some(Transport::HttpUpgrade {
                host: get_str(tr, "host").unwrap_or_default(),
                path: get_str(tr, "path").unwrap_or_default(),
                headers: parse_transport_headers(tr, "httpupgrade headers")?,
            }))
        }
        "xhttp" => Ok(Some(Transport::XHttp(Box::new(parse_xhttp(tr, what)?)))),
        other => Err(invalid(format!(
            "{what} transport: unknown transport type: {other}"
        ))),
    }
}

/// XHTTP field names (SBR option/v2rayxhttp.go
/// V2RayXHTTPOptions), shared by the transport object and the
/// nested download_settings object.
const XHTTP_KEYS: &[&str] = &[
    "host",
    "path",
    "mode",
    "headers",
    "x_padding_bytes",
    "x_padding_obfs_mode",
    "x_padding_key",
    "x_padding_header",
    "x_padding_placement",
    "x_padding_method",
    "uplink_http_method",
    "session_placement",
    "session_key",
    "session_id_table",
    "session_id_length",
    "seq_placement",
    "seq_key",
    "uplink_data_placement",
    "uplink_data_key",
    "uplink_chunk_size",
    "no_grpc_header",
    "no_sse_header",
    "sc_max_each_post_bytes",
    "sc_min_posts_interval_ms",
    "sc_max_buffered_posts",
    "sc_stream_up_server_secs",
    "server_max_header_bytes",
    "xmux",
    "download_settings",
    "user_agent",
    "quic_congestion",
    "quic_up",
];

/// SBR option/v2rayxhttp.go V2RayXHTTPOptions; validation mirrors
/// transport/v2rayxhttp/config.go newConfig (mode, padding,
/// placements, xmux mutual exclusion, quic congestion) and
/// xhttp.go newDownloadEndpoint (no download_settings in
/// stream-one mode, no nesting).
pub(crate) fn parse_xhttp(
    tr: &Map<String, Value>,
    what: &str,
) -> Result<XHttpOptions, ConfigError> {
    let mut allowed: Vec<&str> = vec!["type"];
    allowed.extend_from_slice(XHTTP_KEYS);
    check_keys(tr, &allowed, "xhttp transport")?;
    parse_xhttp_fields(tr, what, true)
}

fn parse_xhttp_fields(
    tr: &Map<String, Value>,
    what: &str,
    allow_download: bool,
) -> Result<XHttpOptions, ConfigError> {
    let mode = get_str(tr, "mode").unwrap_or_default();
    if !["", "auto", "packet-up", "stream-up", "stream-one"].contains(&mode.as_str()) {
        return Err(invalid(format!("xhttp: unsupported mode: {mode}")));
    }
    if parse_transport_headers(tr, "xhttp headers")?
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"))
    {
        return Err(invalid("xhttp: headers can't contain host"));
    }
    let padding_bytes = parse_xhttp_range(tr, "x_padding_bytes")?;
    if padding_bytes != (0, 0) && (padding_bytes.0 <= 0 || padding_bytes.1 <= 0) {
        return Err(invalid("xhttp: x_padding_bytes cannot be disabled"));
    }
    // transport/v2rayxhttp/config.go validation.
    let padding_placement = get_str(tr, "x_padding_placement").unwrap_or_default();
    if !["", "cookie", "header", "query", "queryInHeader"].contains(&padding_placement.as_str()) {
        return Err(invalid(format!(
            "xhttp: unsupported padding placement: {padding_placement}"
        )));
    }
    let padding_method = get_str(tr, "x_padding_method").unwrap_or_default();
    if !["", "repeat-x", "tokenish"].contains(&padding_method.as_str()) {
        return Err(invalid(format!(
            "xhttp: unsupported padding method: {padding_method}"
        )));
    }
    let uplink_data_placement = get_str(tr, "uplink_data_placement").unwrap_or_default();
    match uplink_data_placement.as_str() {
        "" | "auto" | "body" => {}
        "cookie" | "header" => {
            if mode != "packet-up" {
                return Err(invalid(format!(
                    "xhttp: uplink_data_placement can be {uplink_data_placement} only in packet-up mode"
                )));
            }
        }
        other => {
            return Err(invalid(format!(
                "xhttp: unsupported uplink data placement: {other}"
            )))
        }
    }
    let uplink_http_method = get_str(tr, "uplink_http_method")
        .unwrap_or_default()
        .to_ascii_uppercase();
    if uplink_http_method == "GET" && mode != "packet-up" {
        return Err(invalid(
            "xhttp: uplink_http_method can be GET only in packet-up mode",
        ));
    }
    for (key, label) in [("session_placement", "session"), ("seq_placement", "seq")] {
        let placement = get_str(tr, key).unwrap_or_default();
        if !["", "path", "cookie", "header", "query"].contains(&placement.as_str()) {
            return Err(invalid(format!(
                "xhttp: unsupported {label} placement: {placement}"
            )));
        }
    }
    if tr
        .get("server_max_header_bytes")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        < 0
    {
        return Err(invalid(
            "xhttp: invalid negative value of server_max_header_bytes",
        ));
    }
    let sc_max_each_post_bytes = parse_xhttp_range(tr, "sc_max_each_post_bytes")?;
    if sc_max_each_post_bytes.1 != 0 && sc_max_each_post_bytes.0 <= 0 {
        return Err(invalid(
            "xhttp: sc_max_each_post_bytes should be bigger than 0",
        ));
    }
    // xmux (config.go): max_connections and max_concurrency are
    // mutually exclusive.
    let xmux = match tr.get("xmux") {
        Some(v) if !v.is_null() => {
            let xmux = obj_of(v, "xhttp xmux")?;
            check_keys(
                xmux,
                &[
                    "max_concurrency",
                    "max_connections",
                    "c_max_reuse_times",
                    "h_max_request_times",
                    "h_max_reusable_secs",
                    "h_keep_alive_period",
                ],
                "xhttp xmux",
            )?;
            let parsed = XHttpXmuxOptions {
                max_concurrency: parse_xhttp_range(xmux, "max_concurrency")?,
                max_connections: parse_xhttp_range(xmux, "max_connections")?,
                c_max_reuse_times: parse_xhttp_range(xmux, "c_max_reuse_times")?,
                h_max_request_times: parse_xhttp_range(xmux, "h_max_request_times")?,
                h_max_reusable_secs: parse_xhttp_range(xmux, "h_max_reusable_secs")?,
                h_keep_alive_period: get_i64_opt(xmux, "h_keep_alive_period", "xhttp xmux")?
                    .unwrap_or(0),
            };
            if parsed.max_connections.1 > 0 && parsed.max_concurrency.1 > 0 {
                return Err(invalid(
                    "xhttp: xmux max_connections cannot be specified together with max_concurrency",
                ));
            }
            Some(parsed)
        }
        _ => None,
    };
    // quic_congestion/quic_up (config.go).
    let quic_congestion = get_str(tr, "quic_congestion").unwrap_or_default();
    let quic_up = get_u64_opt(tr, "quic_up", "xhttp transport")?.unwrap_or(0);
    match quic_congestion.as_str() {
        "" | "bbr" | "reno" => {}
        "force-brutal" => {
            if quic_up < 65536 {
                return Err(invalid(
                    "xhttp: quic_congestion=force-brutal requires quic_up >= 65536 bytes/s",
                ));
            }
        }
        other => return Err(invalid(format!("xhttp: unknown quic_congestion: {other}"))),
    }
    // download_settings (xhttp.go newDownloadEndpoint).
    let download_settings = match tr.get("download_settings") {
        Some(v) if !v.is_null() => {
            if !allow_download {
                return Err(invalid("xhttp: nested download_settings is not allowed"));
            }
            let download = parse_xhttp_download(v, what)?;
            if download.enabled != Some(false) && mode == "stream-one" {
                return Err(invalid(
                    "xhttp: can not use download_settings in stream-one mode",
                ));
            }
            Some(Box::new(download))
        }
        _ => None,
    };
    Ok(XHttpOptions {
        host: get_str_list(tr, "host"),
        path: get_str(tr, "path").unwrap_or_default(),
        mode,
        headers: parse_transport_headers(tr, "xhttp headers")?,
        x_padding_bytes: padding_bytes,
        x_padding_obfs_mode: get_bool(tr, "x_padding_obfs_mode"),
        x_padding_key: get_str(tr, "x_padding_key").unwrap_or_default(),
        x_padding_header: get_str(tr, "x_padding_header").unwrap_or_default(),
        x_padding_placement: get_str(tr, "x_padding_placement").unwrap_or_default(),
        x_padding_method: get_str(tr, "x_padding_method").unwrap_or_default(),
        session_id_table: get_str(tr, "session_id_table").unwrap_or_default(),
        session_id_length: parse_xhttp_range(tr, "session_id_length")?,
        sc_max_buffered_posts: match tr.get("sc_max_buffered_posts") {
            None => 0,
            Some(v) => {
                let value = v.as_i64().ok_or_else(|| {
                    invalid("xhttp: sc_max_buffered_posts must be an integer")
                })?;
                if value < 0 {
                    return Err(invalid(
                        "xhttp: invalid negative value of sc_max_buffered_posts",
                    ));
                }
                value
            }
        },
        sc_stream_up_server_secs: parse_xhttp_range(tr, "sc_stream_up_server_secs")?,
        server_max_header_bytes: tr
            .get("server_max_header_bytes")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        uplink_http_method,
        session_placement: get_str(tr, "session_placement").unwrap_or_default(),
        session_key: get_str(tr, "session_key").unwrap_or_default(),
        seq_placement: get_str(tr, "seq_placement").unwrap_or_default(),
        seq_key: get_str(tr, "seq_key").unwrap_or_default(),
        uplink_data_placement,
        uplink_data_key: get_str(tr, "uplink_data_key").unwrap_or_default(),
        uplink_chunk_size: parse_xhttp_range(tr, "uplink_chunk_size")?,
        no_grpc_header: get_bool(tr, "no_grpc_header"),
        no_sse_header: get_bool(tr, "no_sse_header"),
        sc_max_each_post_bytes,
        sc_min_posts_interval_ms: parse_xhttp_range(tr, "sc_min_posts_interval_ms")?,
        user_agent: get_str(tr, "user_agent").unwrap_or_default(),
        xmux,
        download_settings,
        quic_congestion,
        quic_up,
    })
}

/// V2RayXHTTPDownloadOptions: enabled + ServerOptions +
/// OutboundTLSOptionsContainer + DialerOptions + nested
/// V2RayXHTTPOptions in one object (option/v2rayxhttp.go).
fn parse_xhttp_download(value: &Value, what: &str) -> Result<XHttpDownloadOptions, ConfigError> {
    let obj = obj_of(value, "xhttp download_settings")?;
    let mut allowed: Vec<&str> = vec!["enabled", "server", "server_port", "tls"];
    allowed.extend_from_slice(DIALER_KEYS);
    allowed.extend_from_slice(XHTTP_KEYS);
    check_keys(obj, &allowed, "xhttp download_settings")?;
    collect_unimpl(obj, "xhttp download_settings", &[])?;
    Ok(XHttpDownloadOptions {
        enabled: obj.get("enabled").and_then(Value::as_bool),
        server: get_str(obj, "server").unwrap_or_default(),
        server_port: get_u16(obj, "server_port").unwrap_or(0),
        tls: parse_tls(obj, &format!("{what} xhttp download_settings"))?,
        detour: get_str(obj, "detour").filter(|s| !s.is_empty()),
        domain_resolver: match obj.get("domain_resolver") {
            Some(v) if !v.is_null() => Some(parse_domain_resolver(v)?),
            _ => get_str(obj, "domain_strategy")
                .filter(|s| !s.is_empty())
                .map(|strategy| DomainResolver {
                    server: None,
                    strategy: Some(strategy),
                    disable_cache: false,
                    rewrite_ttl: None,
                    timeout: None,
                    disable_optimistic_cache: false,
                    client_subnet: None,
                }),
        },
        dialer: parse_dialer_options(obj, "xhttp download_settings")?,
        options: parse_xhttp_fields(obj, what, false)?,
    })
}

/// Hysteria2Realm (option/hysteria2.go): NAT-traversal
/// rendezvous via realm server + STUN (sing-quic
/// hysteria2/realm).
#[derive(Debug, Clone, Default)]
pub struct Hy2Realm {
    pub server_url: String,
    pub token: String,
    pub realm_id: String,
    pub stun_servers: Vec<String>,
    pub ip_version: i64,
    pub port_mapping_enabled: bool,
    pub port_mapping_timeout: Option<String>,
    pub port_mapping_lifetime: Option<String>,
    pub stun_domain_resolver: Option<DomainResolver>,
    pub http_client: Option<HttpClientRef>,
}

impl Hy2Realm {
    /// sing-quic realm.NewServer/NewClient + hysteria2
    /// client.go validation, listed together.
    pub fn validate(&self, what: &str) -> Result<(), ConfigError> {
        let mut problems = Vec::new();
        if self.server_url.is_empty() {
            problems.push("control server URL is required".to_string());
        }
        if self.realm_id.is_empty() {
            problems.push("realm ID is required".to_string());
        }
        if self.stun_servers.is_empty() {
            problems.push("at least one STUN server is required".to_string());
        }
        if !matches!(self.ip_version, 0 | 4 | 6) {
            problems.push(format!("invalid IP version: {}", self.ip_version));
        }
        if self.ip_version == 6 && self.port_mapping_enabled {
            problems.push("port mapping requires IPv4".to_string());
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(invalid(format!("{what} realm: {}", problems.join("; "))))
        }
    }
}

pub(crate) fn parse_hy2_realm(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<Hy2Realm>, ConfigError> {
    let Some(realm) = obj.get("realm") else {
        return Ok(None);
    };
    if realm.is_null() {
        return Ok(None);
    }
    let realm = obj_of(realm, &format!("{what}.realm"))?;
    check_keys(
        realm,
        &[
            "server_url",
            "token",
            "realm_id",
            "stun_servers",
            "ip_version",
            "port_mapping",
            "http_client",
            "stun_domain_resolver",
        ],
        &format!("{what}.realm"),
    )?;
    let mut out = Hy2Realm {
        server_url: get_str(realm, "server_url").unwrap_or_default(),
        token: get_str(realm, "token").unwrap_or_default(),
        realm_id: get_str(realm, "realm_id").unwrap_or_default(),
        stun_servers: get_str_list(realm, "stun_servers"),
        ip_version: realm.get("ip_version").and_then(Value::as_i64).unwrap_or(0),
        ..Default::default()
    };
    if let Some(mapping) = realm.get("port_mapping").and_then(Value::as_object) {
        check_keys(
            mapping,
            &["enabled", "timeout", "lifetime"],
            &format!("{what}.realm.port_mapping"),
        )?;
        out.port_mapping_enabled = get_bool(mapping, "enabled");
        out.port_mapping_timeout = get_str(mapping, "timeout");
        out.port_mapping_lifetime = get_str(mapping, "lifetime");
    }
    if let Some(http_client) = realm.get("http_client") {
        out.http_client =
            crate::service::parse_http_client_ref(http_client, &format!("{what}.realm"))?;
    }
    if let Some(resolver) = realm.get("stun_domain_resolver") {
        let wrapper: Map<String, Value> = [("domain_resolver".to_string(), resolver.clone())]
            .into_iter()
            .collect();
        out.stun_domain_resolver = opt_resolver(&wrapper)?;
    }
    Ok(Some(out))
}

/// OutboundMultiplexOptions (option/multiplex.go).
pub(crate) fn parse_multiplex(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<MultiplexOptions>, ConfigError> {
    let Some(m) = obj.get("multiplex") else {
        return Ok(None);
    };
    let m = obj_of(m, "multiplex")?;
    check_keys(
        m,
        &[
            "enabled",
            "protocol",
            "max_connections",
            "min_streams",
            "max_streams",
            "padding",
            "brutal",
        ],
        "multiplex",
    )?;
    let protocol = get_str(m, "protocol").unwrap_or_default();
    if !["", "h2mux", "smux", "yamux"].contains(&protocol.as_str()) {
        return Err(invalid(format!(
            "{what} multiplex: unknown protocol: {protocol}"
        )));
    }
    let mut out = MultiplexOptions {
        enabled: get_bool(m, "enabled"),
        protocol,
        max_connections: m
            .get("max_connections")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        min_streams: m.get("min_streams").and_then(Value::as_i64).unwrap_or(0),
        max_streams: m.get("max_streams").and_then(Value::as_i64).unwrap_or(0),
        padding: get_bool(m, "padding"),
        ..Default::default()
    };
    if let Some(brutal) = m.get("brutal") {
        let brutal = obj_of(brutal, "multiplex.brutal")?;
        check_keys(
            brutal,
            &["enabled", "up_mbps", "down_mbps"],
            "multiplex.brutal",
        )?;
        out.brutal_enabled = get_bool(brutal, "enabled");
        out.brutal_up_mbps = brutal.get("up_mbps").and_then(Value::as_i64).unwrap_or(0);
        out.brutal_down_mbps = brutal.get("down_mbps").and_then(Value::as_i64).unwrap_or(0);
        // common/mux/client.go: brutal speeds below the minimum are
        // rejected (BrutalMinSpeedBPS = 65536 B/s).
        if out.brutal_enabled {
            // C-TR-9: saturating — a huge configured mbps
            // must not overflow i64 (debug panic / release
            // wrap to a negative that fails the minimum).
            if out.brutal_up_mbps.saturating_mul(125_000) < 65_536 {
                return Err(invalid(format!(
                    "{what} multiplex: brutal: invalid upload speed"
                )));
            }
            if out.brutal_down_mbps.saturating_mul(125_000) < 65_536 {
                return Err(invalid(format!(
                    "{what} multiplex: brutal: invalid download speed"
                )));
            }
        }
    }
    Ok(Some(out))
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

pub use common::parse_duration;

/// Parse `addr/prefix` (moved to common in Phase 3e;
/// re-exported for the existing path).
pub use common::parse_cidr;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xhttp_range_rejects_float_and_negative() {
        // F-X7: float/overflow silently became 0, negatives
        // fell back to defaults at use sites.
        let obj = |v: Value| {
            let mut map = Map::new();
            map.insert("k".to_string(), v);
            map
        };
        assert!(parse_xhttp_range(&obj(serde_json::json!(1.5)), "k").is_err());
        assert!(parse_xhttp_range(&obj(serde_json::json!(-5)), "k").is_err());
        assert!(parse_xhttp_range(&obj(serde_json::json!("-5-10")), "k").is_err());
        assert_eq!(
            parse_xhttp_range(&obj(serde_json::json!("5-10")), "k").unwrap(),
            (5, 10)
        );
        assert_eq!(
            parse_xhttp_range(&obj(serde_json::json!(7)), "k").unwrap(),
            (7, 7)
        );
    }

    #[test]
    fn parse_duration_never_panics() {
        use std::time::Duration;
        assert_eq!(parse_duration("0"), Some(Duration::ZERO));
        assert_eq!(parse_duration("1m30s"), Some(Duration::from_secs(90)));
        assert_eq!(parse_duration("1.5s"), Some(Duration::from_millis(1500)));
        // Client-generated update_interval units beyond Go's.
        assert_eq!(
            parse_duration("10d"),
            Some(Duration::from_secs(10 * 86_400))
        );
        assert_eq!(parse_duration("1w"), Some(Duration::from_secs(7 * 86_400)));
        assert_eq!(
            parse_duration("1y"),
            Some(Duration::from_secs(365 * 86_400))
        );
        assert_eq!(
            parse_duration("1d12h"),
            Some(Duration::from_secs(36 * 3600))
        );
        assert_eq!(
            parse_signed_duration("-10d"),
            Some(Duration::from_secs(10 * 86_400))
        );
        // Negative / overflowing / non-finite used to panic inside
        // Duration::from_secs_f64 or the `+=`.
        for bad in [
            "-5s",
            "1h-30m",
            "999999999999999999h",
            "1e999h",
            "18446744073709551615h",
            "5",
            "",
            "s",
            "5x",
            "5ss",
            "10dd",
            "d",
            "1.5.2d",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn reality_inbound_conflicting_fields_rejected() {
        // C-TLS-2 / official common/tls/reality_server.go
        // NewRealityServer: certificate_provider, acme (with
        // domain), curve_preferences, certificate, client
        // authentication (mode or any client cert/pin), key
        // and ECH are unavailable/conflicting with REALITY and
        // error at construction -- never silently ignored.
        // kTLS is the one deviation: official wraps the
        // REALITY config in KTlSServerConfig, we do not
        // implement kTLS-over-REALITY, so it errors explicitly
        // instead of fake-enabling.
        let reality = r#""reality":{"enabled":true,"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","handshake":{"server":"example.com","server_port":443}}"#;
        let config = |extra: &str| {
            format!(
                r#"{{"inbounds":[{{"type":"vless","tag":"in","listen_port":8443,"users":[{{"uuid":"00000000-0000-4000-8000-000000000000"}}],"tls":{{"enabled":true,"server_name":"example.com",{extra}{reality}}}}}]}}"#
            )
        };
        // Baseline: REALITY alone parses.
        parse(&config("")).unwrap();
        for (extra, needle) in [
            (
                r#""client_authentication":"require-and-verify","#,
                "client authentication is unavailable in reality",
            ),
            (
                r#""client_certificate":["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"],"#,
                "client authentication is unavailable in reality",
            ),
            (
                r#""client_certificate_path":["/tmp/ca.pem"],"#,
                "client authentication is unavailable in reality",
            ),
            (
                r#""client_certificate_sha256":["AAAA"],"#,
                "client authentication is unavailable in reality",
            ),
            (
                r#""client_certificate_public_key_sha256":["AAAA"],"#,
                "client authentication is unavailable in reality",
            ),
            (
                r#""ech":{"enabled":true,"key":["-----BEGIN ECH KEYS-----\nAAAA\n-----END ECH KEYS-----"]},"#,
                "Reality is conflict with ECH",
            ),
            (r#""kernel_tx":true,"#, "kernel_tx/kernel_rx"),
            (r#""kernel_rx":true,"#, "kernel_tx/kernel_rx"),
            (
                r#""certificate_provider":"acme","#,
                "certificate_provider is unavailable in reality",
            ),
            (
                r#""acme":{"domain":"x.example.com"},"#,
                "acme is unavailable in reality",
            ),
            (
                r#""certificate":["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"],"#,
                "certificate is unavailable in reality",
            ),
            (
                r#""certificate_path":"/tmp/cert.pem","#,
                "certificate is unavailable in reality",
            ),
            (
                r#""key":["-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"],"#,
                "key is unavailable in reality",
            ),
            (
                r#""key_path":"/tmp/key.pem","#,
                "key is unavailable in reality",
            ),
            (
                r#""curve_preferences":["X25519"],"#,
                "curve preferences is unavailable in reality",
            ),
        ] {
            let err = parse(&config(extra)).unwrap_err().to_string();
            assert!(err.contains(needle), "{extra} -> {err}");
        }
        // All conflicts are listed at once, not one per run.
        let err = parse(&config(
            r#""client_authentication":"request","kernel_tx":true,"certificate_provider":"acme","#,
        ))
        .unwrap_err()
        .to_string();
        for needle in [
            "client authentication is unavailable in reality",
            "kernel_tx/kernel_rx",
            "certificate_provider is unavailable in reality",
        ] {
            assert!(err.contains(needle), "{err}");
        }
        // Disabled REALITY / disabled ECH / client_authentication
        // "no" do not conflict (official checks enabled state /
        // NoClientCert only).
        parse(&config(
            r#""client_authentication":"no","ech":{"enabled":false},"#,
        ))
        .unwrap();
    }

    #[test]
    fn hop_interval_validated() {
        // hysteria2 hop_interval/hop_interval_max were parsed but
        // never validated: an illegal value silently fell back to
        // the 30s default at dial time.
        for (hop, max) in [
            (r#""hop_interval":"bogus","#, ""),
            (r#""hop_interval":"0s","#, ""),
            (r#""hop_interval":"-5s","#, ""),
            ("", r#""hop_interval_max":"bogus","#),
            (r#""hop_interval":"30s","#, r#""hop_interval_max":"10s","#),
        ] {
            let config = format!(
                r#"{{"outbounds":[{{"type":"hysteria2","tag":"a","server":"127.0.0.1",
                   "server_port":443,"server_ports":["2000:3000"],{hop}{max}
                   "tls":{{"enabled":true}}}}]}}"#
            );
            assert!(parse(&config).is_err(), "{config}");
        }
        // hysteria (v1) zero hop interval is rejected too.
        let err = parse(
            r#"{"outbounds":[{"type":"hysteria","tag":"a","server":"127.0.0.1",
               "server_port":443,"server_ports":["2000:3000"],"hop_interval":"0s",
               "up_mbps":10,"down_mbps":10,"tls":{"enabled":true}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("hop_interval"), "{err}");
    }

    #[test]
    fn gen02_wrong_types_outside_inout_error() {
        // External review: get_str/get_bool/get_u16/get_str_list
        // silently defaulted wrong-typed known fields outside
        // the inbound/outbound type table.
        for (config, field) in [
            (r#"{"route":{"final":123}}"#, "final"),
            (
                r#"{"route":{"auto_detect_interface":"yes"}}"#,
                "auto_detect_interface",
            ),
            (r#"{"log":{"level":3}}"#, "level"),
            (
                r#"{"experimental":{"cache_file":{"enabled":"yes"}}}"#,
                "enabled",
            ),
            (
                r#"{"dns":{"servers":[{"type":"udp","tag":"d","server":"1.1.1.1","detour":7}]}}"#,
                "detour",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":42}]}"#,
                "url",
            ),
            (
                r#"{"endpoints":[{"type":"wireguard","tag":"wg","address":[123],
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}"#,
                "address",
            ),
            (
                r#"{"endpoints":[{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers":[{"address":"1.2.3.4","port":51820,
                    "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "persistent_keepalive_interval":"25"}]}]}"#,
                "persistent_keepalive_interval",
            ),
            (
                r#"{"endpoints":[{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers":[{"address":"1.2.3.4","port":70000,
                    "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}]}"#,
                "port",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(field), "{config} -> {err}");
            assert!(err.contains("wrong type"), "{config} -> {err}");
        }
        // JSON null is a Go no-op, not a type error.
        parse(r#"{"route":{"final":null,"auto_detect_interface":null}}"#).unwrap();
    }

    #[test]
    fn strict_and_unimplemented_reported() {
        let err = parse(r#"{"outbounds":[{"type":"nosuchtype","tag":"a"}],"bogus":1}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown outbound type: nosuchtype"), "{err}");
        assert!(err.contains("unknown top-level field: bogus"), "{err}");
    }

    #[test]
    fn quic_outbound_validation() {
        // option/hysteria2.go + protocol/hysteria2/outbound.go.
        // server_ports/hop_interval + gecko obfs parse (runtime
        // wired: hop socket + gecko fragmentation).
        parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"a","server":"127.0.0.1",
               "server_port":443,"server_ports":["2000:3000"],"hop_interval":"30s",
               "obfs":{"type":"gecko","password":"x"},"tls":{"enabled":true}}]}"#,
        )
        .unwrap();
        parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"a","server":"127.0.0.1",
               "server_port":443,"server_ports":["2000:3000"],"hop_interval":"30s",
               "tls":{"enabled":true}}]}"#,
        )
        .unwrap();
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
        assert!(err.contains("skipped 1 unknown-type"), "{err}");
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
        assert!(err.contains("default outbound not found: nope"), "{err}");
    }
    #[test]
    fn reject_methods_and_auto_detect_interface() {
        // option/rule_action.go RejectActionOptions /
        // DNSRejectActionOptions, option/route.go
        // AutoDetectInterface.
        let options = parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                "dns":{"servers":[{"type":"local","tag":"local"}],
                       "rules":[{"domain_suffix":"ads.test","action":"reject","method":"drop"},
                                {"domain_suffix":"refused.test","action":"reject","rcode":"NXDOMAIN"}],
                       "final":"local"},
                "route":{"auto_detect_interface":true,
                         "rules":[{"port":853,"action":"reject"},
                                  {"port":854,"action":"reject","method":"default","no_drop":true},
                                  {"port":855,"action":"reject","method":"drop"},
                                  {"network":"icmp","action":"reject","method":"reply"}],
                         "final":"direct"}}"#,
        )
        .unwrap();
        assert!(options.route.auto_detect_interface);
        let methods: Vec<RejectMethod> = options
            .route
            .rules
            .iter()
            .map(|rule| match rule.action() {
                RuleAction::Reject { method, .. } => *method,
                other => panic!("expected reject, got {other:?}"),
            })
            .collect();
        assert_eq!(
            methods,
            [
                RejectMethod::Default,
                RejectMethod::Default,
                RejectMethod::Drop,
                RejectMethod::Reply
            ]
        );
        match &options.dns.rules[1] {
            crate::DnsRule::Default { action, .. } => match action {
                crate::DnsAction::Reject { method, rcode, .. } => {
                    assert_eq!(*method, RejectMethod::Default);
                    assert_eq!(*rcode, Some(3));
                }
                other => panic!("expected dns reject, got {other:?}"),
            },
            other => panic!("expected default dns rule, got {other:?}"),
        }
        for (config, want) in [
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "route":{"rules":[{"port":1,"action":"reject","method":"bogus"}]}}"#,
                "unknown reject method: bogus",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "route":{"rules":[{"port":1,"action":"reject","method":"drop","no_drop":true}]}}"#,
                "no_drop is not available in current context",
            ),
            (
                // reply is route-only; DNS reject knows default/drop.
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "dns":{"servers":[{"type":"local","tag":"l"}],
                           "rules":[{"domain_suffix":"x.test","action":"reject","method":"reply"}]}}"#,
                "unknown reject method: reply",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "dns":{"servers":[{"type":"local","tag":"l"}],
                           "rules":[{"domain_suffix":"x.test","action":"reject","method":"drop","no_drop":true}]}}"#,
                "no_drop is not available in current context",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(want), "{err}, want {want}");
        }
        // Absent/false auto_detect_interface stays off.
        let options = parse(r#"{"outbounds":[{"type":"direct","tag":"d"}]}"#).unwrap();
        assert!(!options.route.auto_detect_interface);
    }

    #[test]
    fn dns_rule_rule_set_reference_and_update_interval_days() {
        // Import shape that failed: remote rule-set with
        // update_interval "10d" referenced from a DNS rule.
        // The duration error used to drop the whole route
        // section, cascading into "dns rule references unknown
        // rule-set: alibaba" for a defined set.
        let options = parse(
            r#"{"dns":{"servers":[{"type":"local","tag":"local"}],
                       "rules":[{"rule_set":"alibaba","server":"local"}],
                       "final":"local"},
                "outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"rule_set":[{"type":"remote","tag":"alibaba",
                           "format":"binary","url":"https://example.com/alibaba.srs",
                           "update_interval":"10d"}],
                         "final":"direct"}}"#,
        )
        .unwrap();
        assert_eq!(options.route.rule_sets.len(), 1);
        assert_eq!(options.route.rule_sets[0].tags, vec!["alibaba".to_string()]);
        // Provider update_interval in days too.
        parse(
            r#"{"providers":[{"type":"remote","tag":"p",
                   "url":"https://example.com/sub","update_interval":"7d"}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        // A genuinely unknown reference lists the defined tags.
        let err = parse(
            r#"{"dns":{"servers":[{"type":"local","tag":"local"}],
                       "rules":[{"rule_set":"alibaba2","server":"local"}],
                       "final":"local"},
                "outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"rule_set":[{"type":"remote","tag":"alibaba",
                           "format":"binary","url":"https://example.com/alibaba.srs"}],
                         "final":"direct"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("dns rule references unknown rule-set: alibaba2")
                && err.contains("defined rule-sets: alibaba"),
            "{err}"
        );
        // One bad rule-set item must not cascade: the good set
        // stays defined for DNS validation, only the real
        // problem is reported.
        let err = parse(
            r#"{"dns":{"servers":[{"type":"local","tag":"local"}],
                       "rules":[{"rule_set":"alibaba","server":"local"}],
                       "final":"local"},
                "outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"rule_set":[
                           {"type":"remote","tag":"alibaba","format":"binary",
                            "url":"https://example.com/alibaba.srs"},
                           {"type":"remote","tag":"broken","format":"binary",
                            "url":"https://example.com/broken.srs",
                            "update_interval":"10x"}],
                         "final":"direct"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("invalid update_interval: 10x"), "{err}");
        assert!(!err.contains("unknown rule-set"), "{err}");
    }

    #[test]
    fn beta4_rotation_and_disorder_fragment_parse() {
        // http_client + naive connection_rotation_interval,
        // naive stream/connection receive windows (stream is
        // retained upstream, connection added), tls fragment
        // disorder, route tls_fragment disorder.
        let options = parse(
            r#"{
              "http_clients":[{"tag":"h","version":2,
                "connection_rotation_interval":"5m"}],
              "outbounds":[
                {"type":"naive","tag":"n","server":"example.com","server_port":443,
                 "stream_receive_window":"1 MB",
                 "connection_receive_window":"2 MB",
                 "connection_rotation_interval":"10m",
                 "quic_session_receive_window":"3 MB",
                 "tls":{"enabled":true,"server_name":"example.com"}},
                {"type":"trojan","tag":"t","server":"example.com",
                 "server_port":443,"password":"x",
                 "tls":{"enabled":true,"fragment":"disorder"}},
                {"type":"direct","tag":"direct"}],
              "route":{"rules":[
                {"action":"route-options","tls_fragment":"disorder"}],
                "final":"direct"}}"#,
        )
        .unwrap();
        assert_eq!(
            options.http_clients[0]
                .connection_rotation_interval
                .as_deref(),
            Some("5m")
        );
        let crate::OutboundKind::Naive {
            stream_receive_window,
            connection_receive_window,
            connection_rotation_interval,
            quic_session_receive_window,
            ..
        } = &options.outbounds[0].kind
        else {
            panic!("expected naive outbound");
        };
        assert_eq!(*stream_receive_window, Some(1_000_000));
        assert_eq!(*connection_receive_window, Some(2_000_000));
        assert_eq!(connection_rotation_interval.as_deref(), Some("10m"));
        assert_eq!(*quic_session_receive_window, Some(3_000_000));
        let crate::OutboundKind::Trojan { tls, .. } = &options.outbounds[1].kind else {
            panic!("expected trojan outbound");
        };
        let tls = tls.as_ref().unwrap();
        assert!(tls.disorder_fragment && !tls.fragment && !tls.record_fragment);
        let crate::Rule::Default { action, .. } = &options.route.rules[0] else {
            panic!("expected default rule");
        };
        let crate::RuleAction::RouteOptions { options: fields } = action else {
            panic!("expected route-options action");
        };
        assert!(fields.tls_disorder_fragment && !fields.tls_fragment);

        // Legacy forms: fragment true = segment,
        // record_fragment merges to record, both together
        // (and tls_fragment + tls_record_fragment) error.
        let legacy = parse(
            r#"{"outbounds":[{"type":"trojan","tag":"t","server":"example.com",
              "server_port":443,"password":"x",
              "tls":{"enabled":true,"fragment":true}}]}"#,
        )
        .unwrap();
        let crate::OutboundKind::Trojan { tls, .. } = &legacy.outbounds[0].kind else {
            panic!("expected trojan outbound");
        };
        assert!(tls.as_ref().unwrap().fragment);
        for bad in [
            r#"{"outbounds":[{"type":"trojan","tag":"t","server":"example.com",
              "server_port":443,"password":"x","tls":{"enabled":true,
              "fragment":"disorder","record_fragment":true}}]}"#,
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
              "route":{"rules":[{"action":"route-options",
              "tls_fragment":"disorder","tls_record_fragment":true}],
              "final":"d"}}"#,
            // connection_rotation_interval requires HTTP/2 or 3.
            r#"{"http_clients":[{"tag":"h","version":1,
              "connection_rotation_interval":"5m"}],
              "outbounds":[{"type":"direct","tag":"d"}]}"#,
            r#"{"outbounds":[{"type":"trojan","tag":"t","server":"example.com",
              "server_port":443,"password":"x","tls":{"enabled":true,
              "fragment":"bogus"}}]}"#,
        ] {
            assert!(parse(bad).is_err(), "expected parse error: {bad}");
        }
    }

    #[test]
    fn beta4_http_and_masque_rotation_parse() {
        // HTTPClientTransportOptions embedded in the http
        // outbound and masque-client (option/simple.go,
        // option/masque.go).
        let options = parse(
            r#"{"outbounds":[
                 {"type":"http","tag":"h","server":"example.com","server_port":443,
                  "version":2,"connection_rotation_interval":"5m",
                  "tls":{"enabled":true,"server_name":"example.com"}},
                 {"type":"direct","tag":"direct"}],
               "endpoints":[
                 {"type":"masque-client","tag":"m","server":"example.com",
                  "server_port":443,"version":3,
                  "connection_rotation_interval":"10m",
                  "tls":{"enabled":true,"server_name":"example.com"}}]}"#,
        )
        .unwrap();
        let crate::OutboundKind::Http {
            connection_rotation_interval,
            ..
        } = &options.outbounds[0].kind
        else {
            panic!("expected http outbound");
        };
        assert_eq!(connection_rotation_interval.as_deref(), Some("5m"));
        let crate::EndpointKind::MasqueClient(masque) = &options.endpoints[0].kind else {
            panic!("expected masque-client endpoint");
        };
        assert_eq!(masque.connection_rotation_interval.as_deref(), Some("10m"));
        // Version 1 rejects a non-zero interval on both
        // (unmarshalVersionOptions); masque version 0
        // resolves to 3 and accepts it.
        for bad in [
            r#"{"outbounds":[{"type":"http","tag":"h","server":"example.com",
              "server_port":8080,"version":1,
              "connection_rotation_interval":"5m"}]}"#,
            r#"{"endpoints":[{"type":"masque-client","tag":"m",
              "server":"example.com","server_port":443,"version":1,
              "connection_rotation_interval":"5m"}]}"#,
        ] {
            let err = parse(bad).unwrap_err().to_string();
            assert!(
                err.contains("connection_rotation_interval requires HTTP/2 or HTTP/3"),
                "{err}"
            );
        }
        assert!(parse(
            r#"{"endpoints":[{"type":"masque-client","tag":"m",
              "server":"example.com","server_port":443,
              "connection_rotation_interval":"5m"}]}"#
        )
        .is_ok());
    }

    #[test]
    fn remote_dns_server_dialer_socket_fields_parse() {
        // Remote DNS servers embed DialerOptions: socket fields
        // parse into RemoteDns.dialer like an outbound's dialer.
        let options = parse(
            r#"{"dns":{"servers":[
                {"type":"https","tag":"doh","server":"1.12.12.12",
                 "bind_interface":"wlan0","network_type":["wifi"],
                 "fallback_delay":"1s",
                 "routing_mark":4660,"connect_timeout":"3s"}],
              "final":"doh"},
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        let crate::DnsServerKind::Https { remote, .. } = &options.dns.servers[0].kind else {
            panic!("expected https dns server");
        };
        assert_eq!(remote.dialer.bind_interface.as_deref(), Some("wlan0"));
        assert_eq!(remote.dialer.network_type, vec!["wifi".to_string()]);
        assert_eq!(remote.dialer.routing_mark, 4660);
        assert_eq!(
            remote.dialer.connect_timeout,
            Some(std::time::Duration::from_secs(3))
        );
    }

    #[test]
    fn real_config_domain_strategy_http_client_and_route_fields() {
        // Real-device import shape: vmess domain_strategy,
        // remote provider http_client (tag + inline), top-level
        // http_clients, route default_http_client /
        // auto_detect_interface / default_interface/default_mark.
        let options = parse(
            r#"{
              "dns":{"servers":[
                {"type":"hosts","tag":"hosts","predefined":{"example.com":["127.0.0.1","::1"]}},
                {"type":"udp","tag":"remote","server":"example.com","domain_strategy":"prefer_ipv6"}
              ],"final":"hosts"},
              "http_clients":[
                {"tag":"chosen","headers":{"User-Agent":"client-agent","X-Test":"yes"}},
                {"tag":"inline-default","domain_strategy":"ipv4_only"}
              ],
              "outbounds":[
                {"type":"direct","tag":"direct","direct_domain_strategy":"prefer_ipv6"},
                {"type":"vmess","tag":"vmess","server":"example.com","server_port":443,
                 "uuid":"00000000-0000-0000-0000-000000000001","security":"auto",
                 "domain_strategy":"prefer_ipv6"},
                {"type":"vmess","tag":"vmess2","server":"example.com","server_port":443,
                 "uuid":"00000000-0000-0000-0000-000000000001","security":"auto",
                 "domain_resolver":"hosts","domain_strategy":"ipv4_only"},
                {"type":"vmess","tag":"vmess3","server":"example.com","server_port":443,
                 "uuid":"00000000-0000-0000-0000-000000000001","security":"auto",
                 "domain_resolver":{"server":"hosts","strategy":"ipv6_only"},
                 "domain_strategy":"ipv4_only"}
              ],
              "providers":[
                {"type":"remote","tag":"p1","url":"https://example.com/sub",
                 "http_client":"chosen","update_interval":"-1s",
                 "override_dialer":{"domain_strategy":"prefer_ipv6"}},
                {"type":"remote","tag":"p2","url":"https://example.com/sub2",
                 "http_client":{"domain_resolver":"hosts","headers":{"User-Agent":"inline-agent"}},
                 "update_interval":"-1s"}
              ],
              "route":{
                "auto_detect_interface":true,
                "default_interface":"wlan0",
                "default_mark":"0x1234",
                "default_domain_resolver":"hosts",
                "default_http_client":"chosen",
                "find_process":true,
                "find_neighbor":true,
                "dhcp_lease_files":["/tmp/dnsmasq.leases"],
                "default_domain_match_strategy":"as_is",
                "rule_set":[{"type":"remote","tag":"rs","url":"https://example.com/rs.srs",
                             "http_client":"chosen"}],
                "final":"direct"
              }
            }"#,
        )
        .unwrap();
        assert!(options.route.auto_detect_interface);
        assert_eq!(options.route.default_interface.as_deref(), Some("wlan0"));
        assert_eq!(options.route.default_mark, 0x1234);
        assert_eq!(options.route.default_http_client.as_deref(), Some("chosen"));
        assert!(options.route.find_neighbor);
        let resolver_of = |tag: &str| {
            let outbound = options.outbounds.iter().find(|o| o.tag == tag).unwrap();
            match &outbound.kind {
                OutboundKind::Direct {
                    domain_resolver, ..
                }
                | OutboundKind::Vmess {
                    domain_resolver, ..
                } => domain_resolver.clone(),
                other => panic!("unexpected outbound {other:?}"),
            }
            .unwrap()
        };
        // Legacy strategy combines with route default server.
        let r = resolver_of("vmess");
        assert_eq!(r.server.as_deref(), Some("hosts"));
        assert_eq!(r.strategy.as_deref(), Some("prefer_ipv6"));
        // String resolver + legacy strategy.
        let r = resolver_of("vmess2");
        assert_eq!(r.server.as_deref(), Some("hosts"));
        assert_eq!(r.strategy.as_deref(), Some("ipv4_only"));
        // Explicit resolver strategy wins over legacy field.
        assert_eq!(resolver_of("vmess3").strategy.as_deref(), Some("ipv6_only"));
        assert_eq!(
            resolver_of("direct").strategy.as_deref(),
            Some("prefer_ipv6")
        );
        match &options.providers[0].kind {
            ProviderKind::Remote {
                http_client,
                overrides,
                ..
            } => {
                assert!(matches!(http_client, Some(HttpClientRef::Tag(t)) if t == "chosen"));
                assert_eq!(
                    overrides.dialer_domain_strategy.as_deref(),
                    Some("prefer_ipv6")
                );
            }
            other => panic!("unexpected provider {other:?}"),
        }
        match &options.providers[1].kind {
            ProviderKind::Remote { http_client, .. } => match http_client {
                Some(HttpClientRef::Inline(client)) => {
                    assert_eq!(
                        client.domain_resolver.as_ref().and_then(|r| r.server_tag()),
                        Some("hosts")
                    );
                    assert!(client
                        .headers
                        .iter()
                        .any(|(k, v)| k == "User-Agent" && v == "inline-agent"));
                }
                other => panic!("unexpected http_client {other:?}"),
            },
            other => panic!("unexpected provider {other:?}"),
        }
        for (config, want) in [
            (
                r#"{"outbounds":[{"type":"vmess","tag":"v","server":"example.com","server_port":443,
                    "uuid":"00000000-0000-0000-0000-000000000001","domain_strategy":"bogus"}]}"#,
                "unknown domain strategy: bogus",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "providers":[{"type":"remote","tag":"p","url":"https://example.com",
                    "user_agent":"x","http_client":"chosen"}],
                    "http_clients":[{"tag":"chosen"}]}"#,
                "user_agent conflicts with http_client",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "providers":[{"type":"remote","tag":"p","url":"https://example.com",
                    "download_detour":"direct","http_client":"chosen"}],
                    "http_clients":[{"tag":"chosen"}]}"#,
                "http_client conflicts with deprecated download_detour",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "route":{"default_network_strategy":"bogus","final":"d"}}"#,
                "unknown network strategy: bogus",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(want), "{err}, want {want}");
        }
        // H5 lazy: http_client references are validated at
        // construction (manager Start for the default,
        // ResolveTransport for the rest), not at parse. A
        // missing default tag, a referenced client with a
        // dangling detour/domain_resolver, a missing
        // referenced tag and an unknown engine all parse.
        for config in [
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "route":{"default_http_client":"missing","final":"d"}}"#,
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "http_clients":[{"tag":"bad","detour":"nope",
                    "domain_resolver":"nope","engine":"bogus"}],
                "providers":[{"type":"remote","tag":"p",
                    "url":"https://example.com","http_client":"bad"}]}"#,
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "providers":[{"type":"remote","tag":"p",
                    "url":"https://example.com","http_client":"missing"}]}"#,
        ] {
            parse(config).unwrap();
        }
    }
    #[test]
    fn certificate_store_and_providers() {
        // store defaults to system; unknown store errors with
        // the official NewStore text.
        let options =
            parse(r#"{"certificate":{"store":"chrome","certificate_path":"ca.pem"}}"#).unwrap();
        assert_eq!(options.certificate.store_kind(), "chrome");
        assert!(options.certificate.has_custom_roots());
        let options = parse(r#"{}"#).unwrap();
        assert_eq!(options.certificate.store_kind(), "system");
        let err = parse(r#"{"certificate":{"store":"bogus"}}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown certificate store: bogus"), "{err}");

        // C4: parse keeps raw values (key_type enum is
        // lowercased at unmarshal); constructor defaults
        // (letsencrypt, IP domain -> shortlived profile)
        // apply in validate_construction.
        let options = parse(
            r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"203.0.113.1","key_type":"P256"}]}"#,
        )
        .unwrap();
        let mut provider = options.certificate_providers[0].clone();
        assert_eq!(provider.acme_provider, "");
        assert_eq!(provider.key_type, "p256");
        provider.validate_construction(false).unwrap();
        assert_eq!(provider.acme_provider, "letsencrypt");
        assert_eq!(provider.profile, "shortlived");
        // Idempotent.
        provider.validate_construction(false).unwrap();

        // origin-ca defaults + hostname normalization are
        // likewise constructor-time.
        let options = parse(
            r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","domain":["B.Example.COM.","a.example.com","b.example.com"],"api_token":"x"}]}"#,
        )
        .unwrap();
        let mut provider = options.certificate_providers[0].clone();
        assert_eq!(provider.request_type, "");
        assert_eq!(provider.requested_validity, 0);
        provider.validate_construction(false).unwrap();
        assert_eq!(provider.domain, ["a.example.com", "b.example.com"]);
        assert_eq!(provider.request_type, "origin-rsa");
        assert_eq!(provider.requested_validity, 5475);
        assert!(provider.summary().contains("requested_validity=5475"));

        // tls.certificate_provider tag/inline + legacy tls.acme
        // (option/certificate_provider.go, option/tls_acme.go).
        let options = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"certificate_provider":"acme"}}]}"#,
        )
        .unwrap();
        let tls = options.all_inbound_tls()[0];
        assert!(matches!(
            &tls.certificate_provider,
            Some(CertificateProviderRef::Tag(tag)) if tag == "acme"
        ));
        let options = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"certificate_provider":
                {"type":"cloudflare-origin-ca","domain":"x.example.com","api_token":"secret"}}}]}"#,
        )
        .unwrap();
        let tls = options.all_inbound_tls()[0];
        match &tls.certificate_provider {
            Some(CertificateProviderRef::Inline(provider)) => {
                assert_eq!(provider.provider_type, "cloudflare-origin-ca");
                assert_eq!(provider.tag, "");
                // Secrets never appear in Debug output.
                assert!(!format!("{provider:?}").contains("secret"));
            }
            other => panic!("expected inline provider, got {other:?}"),
        }
        let options = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"acme":{"domain":"x.example.com","email":"a@b.c"}}}]}"#,
        )
        .unwrap();
        let tls = options.all_inbound_tls()[0];
        let mut acme = tls.acme.as_ref().expect("legacy acme").clone();
        assert_eq!(acme.acme_provider, "");
        acme.validate_construction(true).unwrap();
        assert_eq!(acme.acme_provider, "letsencrypt");
        // Empty legacy domain means no provider (std_server.go).
        let options = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"acme":{}}}]}"#,
        )
        .unwrap();
        assert!(options.all_inbound_tls()[0].acme.is_none());
        let err = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"certificate_provider":{"domain":"x.example.com"}}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("missing certificate provider type"), "{err}");

        // C4: constructor errors parse fine and fail in
        // validate_construction (official
        // NewCertificateProvider); enum errors stay parse-time
        // (official option unmarshal).
        for (config, want) in [
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a"}]}"#,
                "missing domain",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","provider":"bogus"}]}"#,
                "unsupported ACME provider: bogus",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","provider":"zerossl"}]}"#,
                "email is required to use the ZeroSSL ACME endpoint",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","dns01_challenge":{"provider":"acmedns","username":"u"}}]}"#,
                "ACME-DNS password cannot be empty",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","dns01_challenge":{"provider":"cloudflare","ttl":"-5s"}}]}"#,
                "invalid ACME DNS01 ttl: -5s",
            ),
            (
                r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","domain":"x.example.com"}]}"#,
                "api_token or origin_ca_key is required",
            ),
            (
                r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","domain":"x.example.com","api_token":"x","origin_ca_key":"y"}]}"#,
                "api_token and origin_ca_key are mutually exclusive",
            ),
            (
                r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","domain":"203.0.113.1","api_token":"x"}]}"#,
                "hostname cannot be an IP address",
            ),
            (
                r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","api_token":"x"}]}"#,
                "missing domain",
            ),
            (
                r#"{"certificate_providers":[{"type":"tailscale","tag":"t"}]}"#,
                "missing tailscale endpoint tag",
            ),
        ] {
            let options = parse(config).unwrap();
            let mut provider = options.certificate_providers[0].clone();
            let err = provider
                .validate_construction(false)
                .unwrap_err()
                .to_string();
            assert!(err.contains(want), "{err}, want {want}");
        }
        for (config, want) in [
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","key_type":"rsa1024"}]}"#,
                "unknown ACME key type: rsa1024",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","dns01_challenge":{}}]}"#,
                "missing provider type",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","dns01_challenge":{"provider":"route53"}}]}"#,
                "unknown provider type: route53",
            ),
            (
                r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","domain":"x.example.com","api_token":"x","requested_validity":42}]}"#,
                "unsupported Cloudflare Origin CA requested validity: 42",
            ),
            (
                r#"{"certificate_providers":[{"type":"bogus","tag":"b"}]}"#,
                "unknown certificate provider type: bogus",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(want), "{err}, want {want}");
        }
        // Legacy tls.acme provider error is construction-time
        // with the startACME lowercase text.
        let options = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"acme":{"domain":"x.example.com","provider":"bogus"}}}]}"#,
        )
        .unwrap();
        let mut acme = options.all_inbound_tls()[0].acme.clone().unwrap();
        let err = acme.validate_construction(true).unwrap_err().to_string();
        assert!(err.contains("unsupported acme provider: bogus"), "{err}");
    }

    #[test]
    fn option_review_121_129_strict_types_and_nulls() {
        // 121: rewrite_ttl overflow / wrong type, all three sites.
        for config in [
            r#"{"route":{"rules":[{"action":"resolve","rewrite_ttl":4294967297}]}}"#,
            r#"{"route":{"rules":[{"action":"resolve","rewrite_ttl":"60"}]}}"#,
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[{"domain":["x.example"],"server":"a","rewrite_ttl":-1}]}}"#,
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}]},
                "route":{"default_domain_resolver":{"server":"a","rewrite_ttl":1.5}}}"#,
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains("rewrite_ttl"), "{config}: {err}");
        }
        // 122 + 123: route_only parses distinctly; sniff and
        // protocol condition accept wireguard/tailscale-disco.
        let options = parse(
            r#"{"route":{"rules":[
                {"action":"sniff","sniffer":["wireguard","tailscale-disco"]},
                {"protocol":["wireguard","tailscale-disco"],"outbound":"direct"},
                {"action":"resolve","route_only":true,"match_only":false}]},
               "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        match options.route.rules[2].action() {
            RuleAction::Resolve {
                route_only,
                match_only,
                ..
            } => assert!(*route_only && !*match_only),
            other => panic!("unexpected action {other:?}"),
        }
        // 124: wrong-typed int/bool fields error, never default.
        for (config, want) in [
            (
                r#"{"experimental":{"debug":{"gc_percent":"x"}}}"#,
                "gc_percent",
            ),
            (
                r#"{"experimental":{"debug":{"panic_on_fault":"x"}}}"#,
                "panic_on_fault",
            ),
            (
                r#"{"experimental":{"debug":{"max_threads":1.5}}}"#,
                "max_threads",
            ),
            (r#"{"http_clients":[{"tag":"h","version":"2"}]}"#, "version"),
            (
                r#"{"services":[{"type":"hysteria-realm","tag":"r","listen_port":8443,
                    "users":[{"name":"u","token":"t","max_realms":"1"}]}]}"#,
                "max_realms",
            ),
            (r#"{"dns":{"cache_capacity":"x"}}"#, "cache_capacity"),
            (r#"{"dns":{"min_cache_ttl":4294967297}}"#, "min_cache_ttl"),
            (r#"{"dns":{"max_cache_ttl":-1}}"#, "max_cache_ttl"),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_tls":{"insecure":"yes"}}]}"#,
                "insecure",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_tls":{"utls":{"enabled":1}}}]}"#,
                "enabled",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_tls":{"ech":{"pq_signature_schemes_enabled":"x"}}}]}"#,
                "pq_signature_schemes_enabled",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_tls":{"record_fragment":"x"}}]}"#,
                "record_fragment",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_anytls":{"disable_reuse":"x"}}]}"#,
                "disable_reuse",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_endpoint":{"on_demand":1}}]}"#,
                "on_demand",
            ),
            (
                r#"{"endpoints":[{"type":"masque-client","tag":"m","server":"example.com",
                    "server_port":443,"version":"3"}]}"#,
                "version",
            ),
            (
                r#"{"endpoints":[{"type":"masque-client","tag":"m","server":"example.com",
                    "server_port":443,"capsule_include_context_id":"yes"}]}"#,
                "capsule_include_context_id",
            ),
            (
                r#"{"endpoints":[{"type":"masque-server","tag":"m","listen_port":443,
                    "address":["10.0.0.1/32"],"version":[3,"2"]}]}"#,
                "version",
            ),
            (
                r#"{"endpoints":[{"type":"openvpn-client","tag":"o","server":"example.com",
                    "renegotiate_bytes":"1"}]}"#,
                "renegotiate_bytes",
            ),
            (
                r#"{"endpoints":[{"type":"openvpn-server","tag":"o","listen_port":1194,
                    "address":["10.8.0.1/24"],"renegotiate_packets":-1}]}"#,
                "renegotiate_packets",
            ),
            (
                r#"{"endpoints":[{"type":"tailscale","tag":"t",
                    "system_interface_mtu":"1280"}]}"#,
                "system_interface_mtu",
            ),
            (
                r#"{"endpoints":[{"type":"tailscale","tag":"t",
                    "system_interface_gso":"yes"}]}"#,
                "system_interface_gso",
            ),
            (
                r#"{"endpoints":[{"type":"tailscale","tag":"t","ssh_server":"yes"}]}"#,
                "ssh_server",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(want), "{config}: {err}, want {want}");
        }
        // 125: wrong-typed rules arrays (inline/plain/logical).
        for config in [
            r#"{"route":{"rule_set":[{"type":"inline","tag":"s","rules":{}}]}}"#,
            r#"{"route":{"rules":[{"type":"logical","mode":"and","rules":{}}]}}"#,
            r#"{"dns":{"rules":[{"type":"logical","mode":"and","rules":1}]}}"#,
            r#"{"route":{"rule_set":[{"type":"inline","tag":"s",
                "rules":[{"type":"logical","mode":"and","rules":"x"}]}]}}"#,
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains("rules must be an array"), "{config}: {err}");
        }
        let err = parse_plain_rule_set(br#"{"version":1,"rules":{}}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("rules must be an array"), "{err}");
        assert!(parse_plain_rule_set(br#"{"version":1,"rules":null}"#)
            .unwrap()
            .is_empty());
        // 126: JSON null is the unset pointer/slice value.
        parse(
            r#"{"log":null,"ntp":null,"certificate":null,"dns":null,"route":null,
                "experimental":null,"inbounds":null,"outbounds":null,
                "endpoints":null,"providers":null,"services":null,
                "http_clients":null,"certificate_providers":null}"#,
        )
        .unwrap();
        parse(
            r#"{"dns":{"servers":null,"rules":null,"optimistic":null,
                    "client_subnet":null},
                "route":{"rules":null,"rule_set":null,
                    "default_domain_resolver":null},
                "outbounds":[{"type":"direct","tag":"d","domain_resolver":null}],
                "providers":[{"type":"remote","tag":"p",
                    "url":"https://example.com/s","http_client":null,
                    "override_tls":null,"health_check":null}]}"#,
        )
        .unwrap();
        // 127: headers array elements must be strings.
        for ty in ["https", "h3"] {
            let config = format!(
                r#"{{"dns":{{"servers":[{{"type":"{ty}","tag":"a",
                    "server":"1.1.1.1","headers":{{"X":[1]}}}}]}}}}"#
            );
            let err = parse(&config).unwrap_err().to_string();
            assert!(err.contains("headers"), "{config}: {err}");
            let config = format!(
                r#"{{"dns":{{"servers":[{{"type":"{ty}","tag":"a",
                    "server":"1.1.1.1","headers":null}}]}}}}"#
            );
            parse(&config).unwrap();
        }
        // 128/129: endpoint nested wrong types, per protocol.
        let oc = |extra: &str| {
            format!(
                r#"{{"endpoints":[{{"type":"openconnect","tag":"o",
                    "server":"vpn.example.com"{extra}}}]}}"#
            )
        };
        for (config, want) in [
            (oc(r#","token":"x""#), "token"),
            (oc(r#","token":{"counter":"1"}"#), "counter"),
            (oc(r#","mobile":1"#), "mobile"),
            (oc(r#","csd":[]"#), "csd"),
            (oc(r#","hip":"x""#), "hip"),
            (oc(r#","tncc":"x""#), "tncc"),
            (oc(r#","tncc":{"certificates":{}}"#), "certificates"),
            (oc(r#","tncc":{"certificates":[1]}"#), "certificates[0]"),
            (oc(r#","fortinet_host_check":"x""#), "fortinet_host_check"),
            (oc(r#","form_entries":{}"#), "form_entries"),
            (oc(r#","form_entries":[1]"#), "form_entries[0]"),
            (oc(r#","base_mtu":"1400""#), "base_mtu"),
            (
                r#"{"endpoints":[{"type":"masque-client","tag":"m",
                    "server":"example.com","server_port":443,"warp":"x"}]}"#
                    .to_string(),
                "warp",
            ),
            (
                r#"{"endpoints":[{"type":"openvpn-server","tag":"o",
                    "listen_port":1194,"address":["10.8.0.1/24"],
                    "users":{}}]}"#
                    .to_string(),
                "users",
            ),
            (
                r#"{"endpoints":[{"type":"openvpn-server","tag":"o",
                    "listen_port":1194,"address":["10.8.0.1/24"],
                    "users":[1]}]}"#
                    .to_string(),
                "users[0]",
            ),
            (
                r#"{"endpoints":[{"type":"masque-server","tag":"m",
                    "listen_port":443,"address":["10.0.0.1/32"],
                    "users":"x"}]}"#
                    .to_string(),
                "users",
            ),
            (
                r#"{"endpoints":[{"type":"sstp-server","tag":"s",
                    "listen_port":443,"address":["10.9.0.1/24"],
                    "users":[[]]}]}"#
                    .to_string(),
                "users[0]",
            ),
            (
                r#"{"endpoints":[{"type":"sstp-client","tag":"s",
                    "server":"example.com","authentication":1}]}"#
                    .to_string(),
                "authentication",
            ),
            (
                r#"{"endpoints":[{"type":"ikev2-client","tag":"i",
                    "server":"example.com","eap_tls":"x"}]}"#
                    .to_string(),
                "eap_tls",
            ),
            (
                r#"{"endpoints":[{"type":"wireguard","tag":"w",
                    "address":["10.0.0.2/32"],
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers":{}}]}"#
                    .to_string(),
                "peers",
            ),
        ] {
            let err = parse(&config).unwrap_err().to_string();
            assert!(err.contains(want), "{config}: {err}, want {want}");
        }
        // Endpoint nested nulls are unset, not errors.
        parse(&oc(
            r#","token":null,"mobile":null,"tncc":null,"form_entries":null"#,
        ))
        .unwrap();
    }

    #[test]
    fn option_review_164_165_fwmark_and_126_null_expansion() {
        // 164: routing_mark numbers are strict u32, never truncated
        // or defaulted; null is the Go zero value.
        for bad in ["4294967297", "-1", "1.5"] {
            let config =
                format!(r#"{{"outbounds":[{{"type":"direct","tag":"d","routing_mark":{bad}}}]}}"#);
            let err = parse(&config).unwrap_err().to_string();
            assert!(err.contains("routing_mark"), "{config}: {err}");
        }
        for (mark, want) in [
            ("0", 0),
            ("4294967295", u32::MAX),
            ("null", 0),
            (r#""0b10""#, 2),
            (r#""0o17""#, 15),
            (r#""017""#, 15),
            (r#""0X1f""#, 31),
            (r#""0x_1f""#, 31),
        ] {
            let config =
                format!(r#"{{"outbounds":[{{"type":"direct","tag":"d","routing_mark":{mark}}}]}}"#);
            let options = parse(&config).unwrap();
            assert_eq!(options.outbounds[0].dialer.routing_mark, want, "{config}");
        }
        for bad in [
            r#""0b2""#,
            r#""08""#,
            r#""4294967296""#,
            r#"" 1""#,
            r#""1_""#,
        ] {
            let config =
                format!(r#"{{"outbounds":[{{"type":"direct","tag":"d","routing_mark":{bad}}}]}}"#);
            assert!(parse(&config).is_err(), "{config}");
        }
        // 165: route.default_mark and tun auto_redirect marks share
        // the same Go base-0 parser.
        let options = parse(
            r#"{"route":{"default_mark":"0B101"},
                "outbounds":[{"type":"direct","tag":"d"}]}"#,
        )
        .unwrap();
        assert_eq!(options.route.default_mark, 5);
        parse(
            r#"{"inbounds":[{"type":"tun","tag":"tun","address":["172.19.0.1/30"],
                "auto_route":true,"auto_redirect":true,"auto_redirect_input_mark":"0o10",
                "auto_redirect_output_mark":null}],
               "outbounds":[{"type":"direct","tag":"d"}]}"#,
        )
        .unwrap();
        // 126 expansion: explicit null = unset for pointer, slice,
        // Listable and scalar fields alike.
        parse(
            r#"{"dns":{"servers":[{"type":"hosts","tag":"h","predefined":null},
                                  {"type":"local","tag":"l"}],
                        "rules":[{"domain":["x.example"],"query_type":null,
                                  "match_response":null,"response_rcode":null,
                                  "server":"l"},
                                 {"domain":["y.example"],"action":"predefined",
                                  "rcode":null,"answer":["y.example. 60 IN A 1.2.3.4"]}],
                        "final":"l"},
               "route":{"rules":[{"ip_version":null,"outbound":"d"}]},
               "services":[{"type":"api","tag":"api","listen_port":9090,"dashboard":null},
                           {"type":"derp","tag":"derp","listen_port":8443,
                            "verify_client_url":null,"mesh_with":null},
                           {"type":"usbip-server","tag":"usb","devices":null}],
               "experimental":{"cache_file":{"enabled":true,"buffer_size":null},
                               "v2ray_api":{"listen":"127.0.0.1:10085","stats":null},
                               "debug":{"memory_limit":null}},
               "outbounds":[{"type":"direct","tag":"d"},
                            {"type":"vmess","tag":"v","server":"example.com",
                             "server_port":443,
                             "uuid":"00000000-0000-0000-0000-000000000001",
                             "transport":null},
                            {"type":"trojan","tag":"t","server":"example.com",
                             "server_port":443,"password":"x",
                             "transport":{"type":"ws","headers":null}}]}"#,
        )
        .unwrap();
    }

    #[test]
    fn option_review_166_null_array_elements_are_empty_strings() {
        // Go []string / Listable[string]: null element decodes
        // to "" and keeps its position, never dropped.
        let obj: Map<String, Value> =
            serde_json::from_str(r#"{"tags":["a",null,"b"],"headers":{"X":["a",null],"Y":null}}"#)
                .unwrap();
        assert_eq!(get_str_list(&obj, "tags"), vec!["a", "", "b"]);
        assert_eq!(
            parse_headers(&obj, "test").unwrap(),
            vec![
                ("X".to_string(), "a".to_string()),
                ("X".to_string(), String::new())
            ]
        );
        assert_eq!(
            parse_transport_headers(&obj, "test").unwrap(),
            vec![
                ("X".to_string(), "a".to_string()),
                ("X".to_string(), String::new())
            ]
        );
        // ArrStr (tor extra_args) and StrList validation accept
        // null elements end to end.
        parse(
            r#"{"outbounds":[{"type":"tor","tag":"tor","extra_args":[null,"--quiet"]},
                             {"type":"direct","tag":"d"}]}"#,
        )
        .unwrap();
    }

    #[test]
    fn beta4_gateway_mac_address_parse() {
        // Route + DNS rules accept gateway_mac_address
        // (option/rule.go, option/rule_dns.go); listable.
        let options = parse(
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "route":{"rules":[{"gateway_mac_address":"AA:BB:CC:DD:EE:FF","outbound":"d"},
                                  {"gateway_mac_address":["aa-bb-cc-dd-ee-ff"],"outbound":"d"}]},
                "dns":{"servers":[{"type":"local","tag":"l"}],
                       "rules":[{"gateway_mac_address":["aabb.ccdd.eeff"],"server":"l"}]}}"#,
        )
        .unwrap();
        match &options.route.rules[0] {
            Rule::Default { conditions, .. } => {
                assert_eq!(conditions.gateway_mac_address, ["AA:BB:CC:DD:EE:FF"])
            }
            other => panic!("{other:?}"),
        }
        // Invalid MAC is NOT a config error upstream
        // (newMACAddressMap keeps the raw string; it simply
        // never matches).
        parse(
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "route":{"rules":[{"gateway_mac_address":"not-a-mac","outbound":"d"}]}}"#,
        )
        .unwrap();
        // Headless (rule-set) rules do not carry it upstream.
        let err = parse(
            r#"{"route":{"rule_set":[{"type":"inline","tag":"s",
                "rules":[{"gateway_mac_address":"aa:bb:cc:dd:ee:ff"}]}]}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("gateway_mac_address"), "{err}");
    }

    #[test]
    fn beta4_bind_address_cidr_parse() {
        let options = parse(
            r#"{"outbounds":[{"type":"direct","tag":"d",
                "inet4_bind_address":"192.168.1.10/24",
                "inet6_bind_address":"2001:db8::1/32"}]}"#,
        )
        .unwrap();
        let dialer = &options.outbounds[0].dialer;
        assert_eq!(
            dialer.inet4_bind_address,
            Some(common::BindAddress::Prefix {
                network: "192.168.1.0".parse().unwrap(),
                bits: 24
            })
        );
        assert_eq!(
            dialer.inet6_bind_address,
            Some(common::BindAddress::Prefix {
                network: "2001:db8::".parse().unwrap(),
                bits: 32
            })
        );
        // Single-IP prefix collapses to exact; bare IP exact.
        let options = parse(
            r#"{"outbounds":[{"type":"direct","tag":"d",
                "inet4_bind_address":"192.168.1.10/32"}]}"#,
        )
        .unwrap();
        assert_eq!(
            options.outbounds[0].dialer.inet4_bind_address,
            Some(common::BindAddress::Addr("192.168.1.10".parse().unwrap()))
        );
        // Family mismatches keep the upstream messages.
        for (config, needle) in [
            (
                r#"{"outbounds":[{"type":"direct","tag":"d","inet4_bind_address":"2001:db8::/32"}]}"#,
                "inet4_bind_address requires an IPv4 address or prefix",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d","inet6_bind_address":"192.168.0.0/24"}]}"#,
                "inet6_bind_address requires an IPv6 address or prefix",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d","inet6_bind_address":"::ffff:192.168.1.1"}]}"#,
                "inet6_bind_address requires an IPv6 address or prefix",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d","inet4_bind_address":"192.168.1.10/33"}]}"#,
                "invalid inet4_bind_address",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(needle), "{config} -> {err}");
        }
    }

    #[test]
    fn beta4_vpn_server_user_address_pools() {
        let user = |name: &str, address: &[&str]| VpnUser {
            username: name.into(),
            password: "p".into(),
            address: address.iter().map(|a| a.to_string()).collect(),
        };
        let server = vec!["10.88.0.1/24".to_string()];
        // Happy path + identical duplicate collapses.
        let pools = build_vpn_address_pools(
            &[
                user("alice", &["10.88.0.10/32"]),
                user("alice", &["10.88.0.10/32"]),
                user("bob", &["10.88.0.16/28"]),
                user("carol", &[]),
            ],
            &server,
        )
        .unwrap();
        assert_eq!(pools.len(), 2);
        assert_eq!(pools["alice"], ["10.88.0.10/32"]);
        for (users, needle) in [
            (vec![user("", &["10.88.0.10/32"])], "requires a username"),
            (
                vec![
                    user("alice", &["10.88.0.10/32"]),
                    user("alice", &["10.88.0.11/32"]),
                ],
                "conflicts with another entry",
            ),
            (
                vec![user("alice", &["10.88.0.10/24"])],
                "expected a network prefix",
            ),
            (
                vec![user("alice", &["10.99.0.10/32"])],
                "outside the server address pools",
            ),
            (
                vec![
                    user("alice", &["10.88.0.0/25"]),
                    user("bob", &["10.88.0.64/26"]),
                ],
                "overlapping user address pools",
            ),
        ] {
            let err = build_vpn_address_pools(&users, &server).unwrap_err();
            assert!(err.contains(needle), "{err}");
        }
        // All four servers accept users[].address now
        // (openvpn/ikev2 previously rejected the field);
        // bare IPs normalize to host prefixes.
        for config in [
            r#"{"endpoints":[{"type":"openvpn-server","tag":"s","listen":"127.0.0.1",
                "listen_port":1194,"address":["10.8.0.1/24"],
                "users":[{"username":"alice","password":"p","address":["10.8.0.10/32"]}]}]}"#,
            r#"{"endpoints":[{"type":"ikev2-server","tag":"s","listen":"127.0.0.1",
                "listen_port":500,"address":["10.8.0.1/24"],"pre_shared_key":"k",
                "users":[{"username":"alice","password":"p","address":"10.8.0.10"}]}]}"#,
        ] {
            parse(config).unwrap();
        }
        // Pool validation runs at parse for every server.
        let err = parse(
            r#"{"endpoints":[{"type":"openvpn-server","tag":"s","listen":"127.0.0.1",
                "listen_port":1194,"address":["10.8.0.1/24"],
                "users":[{"username":"alice","password":"p","address":["10.9.0.10/32"]}]}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("outside the server address pools"), "{err}");
    }
    #[test]
    fn brutal_huge_mbps_does_not_overflow() {
        // C-TR-9: up_mbps * 125_000 overflowed i64 for a
        // huge configured speed (panic in debug builds).
        let config = format!(
            r#"{{"outbounds":[{{"type":"vmess","tag":"v","server":"example.com","server_port":443,
                "uuid":"00000000-0000-0000-0000-000000000000",
                "multiplex":{{"enabled":true,"brutal":{{"enabled":true,
                "up_mbps":{},"down_mbps":{}}}}}}}]}}"#,
            i64::MAX,
            i64::MAX
        );
        parse(&config).unwrap();
        // Below-minimum speeds still reject.
        let err = parse(
            r#"{"outbounds":[{"type":"vmess","tag":"v","server":"example.com","server_port":443,
                "uuid":"00000000-0000-0000-0000-000000000000",
                "multiplex":{"enabled":true,"brutal":{"enabled":true,
                "up_mbps":0,"down_mbps":100}}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("invalid upload speed"), "{err}");
    }
    #[test]
    fn openconnect_keepalive_conflict_and_default_off() {
        // D-03: protocol/openconnect/client.go NewEndpoint.
        let parse_ep = |extra: &str| {
            parse(&format!(
                r#"{{"endpoints":[{{"type":"openconnect","tag":"oc","server":"vpn.example.com"{extra}}}]}}"#
            ))
        };
        // Default: keepalive off.
        let options = parse_ep("").unwrap();
        assert!(options.endpoints[0].dialer.disable_tcp_keep_alive);
        // Explicit enable: on, no conflict.
        let options = parse_ep(r#","tcp_keep_alive_enabled":true"#).unwrap();
        assert!(!options.endpoints[0].dialer.disable_tcp_keep_alive);
        // Enable + disable: conflict error.
        let err = parse_ep(r#","tcp_keep_alive_enabled":true,"disable_tcp_keep_alive":true"#)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("tcp_keep_alive_enabled conflicts with disable_tcp_keep_alive"),
            "{err}"
        );
        // A keepalive duration alone also conflicts.
        assert!(parse_ep(r#","tcp_keep_alive":"30s","disable_tcp_keep_alive":true"#).is_err());
    }
    #[test]
    fn network_field_rejected_on_outbounds_without_it() {
        // D-05: official outbound options without a network
        // field reject it (DisallowUnknownFields).
        for config in [
            r#"{"outbounds":[{"type":"anytls","tag":"a","server":"example.com","server_port":443,"password":"p","network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"direct","tag":"d","network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"shadowtls","tag":"s","server":"example.com","server_port":443,"password":"p","network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"selector","tag":"g","outbounds":["d"],"network":["tcp"]},{"type":"direct","tag":"d"}]}"#,
            // http outbound is exempt: official custom
            // unmarshal ignores unknown fields (GEN-01).
            r#"{"outbounds":[{"type":"naive","tag":"n","server":"example.com","server_port":443,"tls":{"enabled":true},"network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"ssh","tag":"s","server":"example.com","server_port":22,"network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"block","tag":"b","network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"urltest","tag":"u","outbounds":["d"],"network":["tcp"]},{"type":"direct","tag":"d"}]}"#,
        ] {
            assert!(parse(config).is_err(), "accepted: {config}");
        }
        // Outbounds with the field still accept it.
        parse(
            r#"{"outbounds":[{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"00000000-0000-0000-0000-000000000000","network":["tcp"]}]}"#,
        )
        .unwrap();
    }
    #[test]
    fn legacy_sniff_timeout_zero_accepted_negative_rejected() {
        // D-06: option/inbound.go zero-struct comparison.
        for ok in ["\"0s\"", "\"-0s\"", "null"] {
            parse(&format!(
                r#"{{"inbounds":[{{"type":"socks","tag":"in","listen_port":1080,"sniff_timeout":{ok}}}]}}"#
            ))
            .unwrap_or_else(|e| panic!("{ok} rejected: {e}"));
        }
        for bad in ["\"5s\"", "\"-5s\""] {
            assert!(
                parse(&format!(
                    r#"{{"inbounds":[{{"type":"socks","tag":"in","listen_port":1080,"sniff_timeout":{bad}}}]}}"#
                ))
                .is_err(),
                "{bad} accepted"
            );
        }
    }
    #[test]
    fn cidr_bits_strict_and_bind_empty_rejected() {
        // D-07: netip.ParsePrefix bits syntax; empty bind
        // address is a decode error upstream, not unset.
        for bad in ["10.0.0.0/+8", "10.0.0.0/08", "10.0.0.0/8 ", "10.0.0.0/ 8"] {
            assert!(
                parse(&format!(
                    r#"{{"route":{{"rules":[{{"ip_cidr":["{bad}"],"action":"route","outbound":"d"}}]}},"outbounds":[{{"type":"direct","tag":"d"}}]}}"#
                ))
                .is_err(),
                "{bad} accepted"
            );
        }
        parse(
            r#"{"route":{"rules":[{"ip_cidr":["10.0.0.0/8"],"action":"route","outbound":"d"}]},"outbounds":[{"type":"direct","tag":"d"}]}"#,
        )
        .unwrap();
        assert!(
            parse(r#"{"outbounds":[{"type":"direct","tag":"d","inet4_bind_address":""}]}"#)
                .is_err()
        );
        assert!(
            parse(r#"{"outbounds":[{"type":"direct","tag":"d","inet6_bind_address":""}]}"#)
                .is_err()
        );
    }
    #[test]
    fn negative_rotation_interval_consistent_at_four_sites() {
        // D-08: negative decodes upstream, rotation fires
        // only for > 0, version 1 rejects non-zero.
        for ok in [
            r#"{"http_clients":[{"tag":"h","version":2,"connection_rotation_interval":"-5m"}],"outbounds":[{"type":"direct","tag":"d"}]}"#,
            r#"{"outbounds":[{"type":"http","tag":"h","server":"example.com","server_port":443,"version":2,"connection_rotation_interval":"-5m","tls":{"enabled":true}}]}"#,
            r#"{"outbounds":[{"type":"naive","tag":"n","server":"example.com","server_port":443,"connection_rotation_interval":"-5m","tls":{"enabled":true}}]}"#,
            r#"{"endpoints":[{"type":"masque-client","tag":"m","server":"example.com","server_port":443,"version":3,"connection_rotation_interval":"-5m","tls":{"enabled":true}}]}"#,
        ] {
            parse(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            r#"{"http_clients":[{"tag":"h","version":1,"connection_rotation_interval":"-5m"}],"outbounds":[{"type":"direct","tag":"d"}]}"#,
            r#"{"outbounds":[{"type":"http","tag":"h","server":"example.com","server_port":8080,"version":1,"connection_rotation_interval":"-5m"}]}"#,
            r#"{"endpoints":[{"type":"masque-client","tag":"m","server":"example.com","server_port":443,"version":1,"connection_rotation_interval":"-5m"}]}"#,
        ] {
            assert!(parse(bad).is_err(), "accepted: {bad}");
        }
    }
    #[test]
    fn openvpn_server_multiple_pools_rejected() {
        // D-11: validateServerAddresses.
        let server = |address: &str| {
            parse(&format!(
                r#"{{"endpoints":[{{"type":"openvpn-server","tag":"s","listen_port":1194,"address":{address},"users":[{{"username":"u","password":"p"}}]}}]}}"#
            ))
        };
        assert!(server(r#"["10.8.0.1/24","10.9.0.1/24"]"#).is_err());
        assert!(server(r#"["fd00::1/64","fd01::1/64"]"#).is_err());
        // One pool per family is fine (may fail on other
        // required fields, but not the pool rule).
        if let Err(e) = server(r#"["10.8.0.1/24","fd00::1/64"]"#) {
            assert!(!e.to_string().contains("address pools"), "{e}");
        }
    }
}
