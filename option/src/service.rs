//! Top-level sections beyond inbounds/outbounds: log, ntp,
//! certificate(+providers), http_clients, network_namespaces,
//! services, experimental.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `option/options.go` (`LogOptions`, top-level `_Options`,
//!   duplicate-tag checks for certificate providers / http clients).
//! - `option/ntp.go` (`NTPOptions`: enabled/interval/write_to_system
//!   + ServerOptions + DialerOptions).
//! - `option/certificate.go`, `option/certificate_provider.go`
//!   (types acme / cloudflare-origin-ca / tailscale from
//!   `include/registry.go` CertificateProviderRegistry;
//!   fields `option/acme.go`, `option/origin_ca.go`).
//! - `option/http.go` (`HTTPClient`: tag/engine/version/headers +
//!   HTTP2/QUIC windows + outbound TLS + dialer).
//! - `option/netns.go` (default: path; unshare: pid_file).
//! - `option/service.go` + `include/registry.go` ServiceRegistry:
//!   api (`option/api.go`), resolved (`option/resolved.go`),
//!   ssm-api (`option/ssmapi.go`), derp (`option/tailscale.go`
//!   DERPServiceOptions), hysteria-realm (`option/hysteria2.go`),
//!   oom-killer (`option/oom_killer.go`), usbip-server/-client
//!   (`option/usbip.go`). Listen fields: `option/inbound.go`
//!   ListenOptions; `tls` container: `option/tls.go`
//!   InboundTLSOptionsContainer.
//! - `option/experimental.go` (cache_file / clash_api / v2ray_api /
//!   debug; `option/debug.go` DebugOptions).
//! - SBR/reF1nd extensions (Felixardian/sing-box branch SBR):
//!   experimental http_rewrite/mitm/scripts/modules/observability/
//!   urltest_unified_delay and clash_api external_ui_http_client /
//!   external_ui_update_interval (`option/experimental.go`,
//!   `option/processing.go`, deep fields in
//!   `experimental/httpdebug/{mitm,rewrite,script}_config.go`);
//!   services ccm/ocm still exist in SBR (`option/ccm.go`,
//!   `option/ocm.go`) although official removed them in 1.14.10
//!   (`option/service.go` rejects them at parse time) — SBR wins
//!   here, they are modeled and error as unimplemented at startup.
//!
//! Modeling policy: every known field is accepted and validated
//! (unknown fields are parse errors). Sections whose runtime is not
//! ported yet are NOT rejected here; the engine collects them and
//! fails startup listing all of them (see engine services module),
//! so a config is never silently accepted with no effect.

use crate::inbound::{parse_inbound_tls, parse_listen};
use crate::{
    check_keys, get_bool, get_str, get_str_list, get_u16, invalid, obj_of, opt_resolver,
    parse_dialer_options, parse_duration, parse_headers, parse_memory_bytes, parse_tls,
    ConfigError, DomainResolver, InboundTlsOptions, ListenOptions, TlsOptions, DIALER_UNIMPL,
};
use serde_json::{Map, Value};

/// `option/options.go` LogOptions. Level names: `log/level.go`
/// ParseLevel (empty = info upstream, `log/log.go` New).
#[derive(Debug, Clone, Default)]
pub struct LogOptions {
    pub disabled: bool,
    pub level: Option<String>,
    pub output: Option<String>,
    pub timestamp: bool,
}

pub const LOG_LEVELS: &[&str] = &[
    "trace", "debug", "info", "warn", "warning", "error", "fatal", "panic",
];

pub(crate) fn parse_log(v: &Value) -> Result<LogOptions, ConfigError> {
    let obj = obj_of(v, "log")?;
    check_keys(obj, &["disabled", "level", "output", "timestamp"], "log")?;
    if get_bool(obj, "disabled") {
        // log/log.go New: disabled returns the NOP factory before
        // parsing level or opening output.
        return Ok(LogOptions {
            disabled: true,
            ..Default::default()
        });
    }
    let level = get_str(obj, "level").filter(|s| !s.is_empty());
    if let Some(level) = &level {
        if !LOG_LEVELS.contains(&level.as_str()) {
            // log/level.go ParseLevel error text.
            return Err(invalid(format!("unknown log level: {level}")));
        }
    }
    Ok(LogOptions {
        disabled: false,
        level,
        output: get_str(obj, "output").filter(|s| !s.is_empty()),
        timestamp: get_bool(obj, "timestamp"),
    })
}

/// `option/ntp.go` NTPOptions (+ ServerOptions + DialerOptions).
#[derive(Debug, Clone, Default)]
pub struct NtpOptions {
    pub enabled: bool,
    pub interval: Option<String>,
    pub write_to_system: bool,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub detour: Option<String>,
    pub domain_resolver: Option<String>,
    /// Legacy dialer domain_strategy / domain_resolver.strategy.
    pub domain_strategy: Option<String>,
    pub dialer: common::DialerOptions,
}

impl NtpOptions {
    /// sing `common/ntp` NewService: an empty/invalid server
    /// defaults to `time.apple.com` (never a startup error).
    pub fn server_or_default(&self) -> &str {
        self.server
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("time.apple.com")
    }

    /// sing `common/ntp` NewService: port 0 defaults to 123.
    pub fn server_port_or_default(&self) -> u16 {
        match self.server_port {
            Some(port) if port != 0 => port,
            _ => 123,
        }
    }

    /// sing `common/ntp` NewService: interval <= 0 (unset, "0",
    /// or negative) defaults to 30 minutes; a positive interval
    /// is used as-is.
    pub fn interval_or_default(&self) -> std::time::Duration {
        self.interval
            .as_deref()
            .and_then(parse_duration)
            .filter(|d| !d.is_zero())
            .unwrap_or(std::time::Duration::from_secs(30 * 60))
    }
}

const DIALER_KEYS: &[&str] = &[
    "detour",
    "domain_resolver",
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
    "tcp_keep_alive_count",
    "udp_gso",
];

fn unimplemented_dialer(obj: &Map<String, Value>) -> Vec<String> {
    DIALER_UNIMPL
        .iter()
        .filter(|k| {
            obj.get(**k).is_some_and(|v| {
                !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
            })
        })
        .map(|k| k.to_string())
        .collect()
}

fn domain_resolver_tag(obj: &Map<String, Value>) -> Option<String> {
    // An empty server tag is "no explicit resolver" upstream
    // (`common/dialer` NewWithOptions checks Server != "").
    match obj.get("domain_resolver") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Object(o)) => get_str(o, "server"),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

pub(crate) fn parse_ntp(v: &Value) -> Result<NtpOptions, ConfigError> {
    let obj = obj_of(v, "ntp")?;
    let mut allowed: Vec<&str> = vec![
        "enabled",
        "interval",
        "write_to_system",
        "server",
        "server_port",
    ];
    allowed.extend_from_slice(DIALER_KEYS);
    check_keys(obj, &allowed, "ntp")?;
    // badoption.Duration accepts negative values; sing
    // `common/ntp` NewService maps interval <= 0 to 30m, so a
    // negative interval is stored as unset (same effective
    // value) instead of a parse error.
    let interval = match get_str(obj, "interval") {
        Some(interval) if parse_duration(&interval).is_some() => Some(interval),
        Some(interval)
            if interval
                .strip_prefix('-')
                .is_some_and(|rest| parse_duration(rest).is_some()) =>
        {
            None
        }
        Some(interval) => {
            return Err(invalid(format!("ntp: invalid interval: {interval}")));
        }
        None => None,
    };
    Ok(NtpOptions {
        enabled: get_bool(obj, "enabled"),
        interval,
        write_to_system: get_bool(obj, "write_to_system"),
        server: get_str(obj, "server").filter(|s| !s.is_empty()),
        server_port: get_u16(obj, "server_port"),
        // Empty detour is "no detour" upstream
        // (`common/dialer` NewWithOptions checks Detour != "").
        detour: get_str(obj, "detour").filter(|s| !s.is_empty()),
        domain_resolver: domain_resolver_tag(obj),
        domain_strategy: opt_resolver(obj)?.and_then(|r| r.strategy),
        dialer: parse_dialer_options(obj, "ntp")?,
    })
}

/// `option/certificate.go` CertificateOptions.
#[derive(Debug, Clone, Default)]
pub struct CertificateOptions {
    /// "" / "system" / "mozilla" / "chrome" / "none".
    pub store: Option<String>,
    pub certificate: Vec<String>,
    pub certificate_path: Vec<String>,
    pub certificate_directory_path: Vec<String>,
}

pub(crate) fn parse_certificate(v: &Value) -> Result<CertificateOptions, ConfigError> {
    let obj = obj_of(v, "certificate")?;
    check_keys(
        obj,
        &[
            "store",
            "certificate",
            "certificate_path",
            "certificate_directory_path",
        ],
        "certificate",
    )?;
    let store = get_str(obj, "store").filter(|s| !s.is_empty());
    if let Some(store) = &store {
        if !["system", "mozilla", "chrome", "none"].contains(&store.as_str()) {
            return Err(invalid(format!("certificate: unknown store: {store}")));
        }
    }
    Ok(CertificateOptions {
        store,
        certificate: get_str_list(obj, "certificate"),
        certificate_path: get_str_list(obj, "certificate_path"),
        certificate_directory_path: get_str_list(obj, "certificate_directory_path"),
    })
}

/// One `certificate_providers[]` entry. Deep per-type fields are
/// validated against the official field lists; runtime is not
/// ported (startup error).
#[derive(Debug, Clone)]
pub struct CertificateProvider {
    pub provider_type: String,
    pub tag: String,
}

const ACME_KEYS: &[&str] = &[
    "domain",
    "data_directory",
    "default_server_name",
    "email",
    "provider",
    "account_key",
    "disable_http_challenge",
    "disable_tls_alpn_challenge",
    "alternative_http_port",
    "alternative_tls_port",
    "external_account",
    "dns01_challenge",
    "key_type",
    "profile",
    "http_client",
];
const ORIGIN_CA_KEYS: &[&str] = &[
    "domain",
    "data_directory",
    "api_token",
    "origin_ca_key",
    "request_type",
    "requested_validity",
    "http_client",
];

pub(crate) fn parse_certificate_provider(
    v: &Value,
    index: usize,
) -> Result<CertificateProvider, ConfigError> {
    let obj = obj_of(v, "certificate_providers[]")?;
    let provider_type = get_str(obj, "type").unwrap_or_default();
    let deep: &[&str] = match provider_type.as_str() {
        "acme" => ACME_KEYS,
        "cloudflare-origin-ca" => ORIGIN_CA_KEYS,
        // tailscale provider fields live in the tailscale endpoint
        // options upstream; accept the container shape only.
        "tailscale" => &["endpoint"],
        other => {
            return Err(invalid(format!(
                "unknown certificate provider type: {other}"
            )))
        }
    };
    let mut allowed: Vec<&str> = vec!["type", "tag"];
    allowed.extend_from_slice(deep);
    check_keys(obj, &allowed, "certificate_providers[]")?;
    Ok(CertificateProvider {
        provider_type,
        tag: get_str(obj, "tag").unwrap_or_else(|| index.to_string()),
    })
}

/// One `http_clients[]` entry (`option/http.go` HTTPClient:
/// tag/engine/version/disable_version_fallback/headers +
/// HTTP2/QUIC tuning + outbound TLS + DialerOptions).
///
/// Runtime (engine provider/rule-set downloads): headers, detour,
/// domain_resolver/domain_strategy and tls are honored over
/// HTTP/1.1. Deviations (explicit at use, never silent): engine
/// "apple" (platform URLSession) and version 2/3 with
/// disable_version_fallback are unimplemented — without the
/// disable flag, version 0/2/3 fall back to HTTP/1.1 as Go's
/// version fallback would; HTTP2/QUIC tuning fields and
/// unimplemented dialer fields error listing all of them.
#[derive(Debug, Clone, Default)]
pub struct HttpClient {
    pub tag: String,
    pub engine: Option<String>,
    pub version: i64,
    pub disable_version_fallback: bool,
    pub headers: Vec<(String, String)>,
    pub tls: Option<TlsOptions>,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub dialer: common::DialerOptions,
    /// Fields set in config that the download runtime cannot
    /// honor (HTTP2/QUIC tuning, dialer socket options, ...).
    pub unimplemented: Vec<String>,
}

impl HttpClient {
    /// Problems that make this client unusable for a download,
    /// listed all at once (empty = usable).
    pub fn unimplemented_problems(&self) -> Vec<String> {
        let mut problems = self.unimplemented.clone();
        if self.engine.as_deref() == Some("apple") {
            problems.push("engine(apple)".to_string());
        }
        if self.version >= 2 && self.disable_version_fallback {
            problems.push(format!("version({})", self.version));
        }
        problems
    }
}

/// `option/http.go` HTTPClientOptions reference: a string is a
/// tag into top-level `http_clients`, an object is an inline
/// client definition (its `tag` field is discarded upstream).
#[derive(Debug, Clone)]
pub enum HttpClientRef {
    Tag(String),
    Inline(Box<HttpClient>),
}

fn parse_http_client_object(
    obj: &Map<String, Value>,
    what: &str,
    require_tag: bool,
) -> Result<HttpClient, ConfigError> {
    let mut allowed: Vec<&str> = vec![
        "tag",
        "engine",
        "version",
        "disable_version_fallback",
        "headers",
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
        "tls",
    ];
    allowed.extend_from_slice(DIALER_KEYS);
    check_keys(obj, &allowed, what)?;
    let tag = get_str(obj, "tag").unwrap_or_default();
    if require_tag && tag.is_empty() {
        // option/options.go checkHTTPClients.
        return Err(invalid("missing http client tag"));
    }
    let engine = get_str(obj, "engine").filter(|s| !s.is_empty());
    if let Some(engine) = &engine {
        if !["go", "apple"].contains(&engine.as_str()) {
            return Err(invalid(format!("{what}: unknown engine: {engine}")));
        }
    }
    let version = obj.get("version").and_then(Value::as_i64).unwrap_or(0);
    if !(0..=3).contains(&version) {
        // option/http.go unmarshalHTTPVersionOptions.
        return Err(invalid(format!("unknown HTTP version: {version}")));
    }
    // option/http.go: version 1 takes no HTTP2/QUIC fields,
    // version 0/2 no QUIC-only fields. Setting them is an
    // upstream unknown-field error; here they are recorded as
    // unimplemented (the download runtime is HTTP/1.1).
    let unimplemented: Vec<String> = [
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
    ]
    .into_iter()
    .filter(|k| {
        obj.get(*k).is_some_and(|v| {
            !v.is_null()
                && v != &Value::Bool(false)
                && v != &Value::from(0)
                && v != &Value::String(String::new())
        })
    })
    .map(str::to_string)
    .collect();
    Ok(HttpClient {
        tag: if require_tag { tag } else { String::new() },
        engine,
        version,
        disable_version_fallback: get_bool(obj, "disable_version_fallback"),
        headers: parse_headers(obj, what)?,
        tls: parse_tls(obj, what)?,
        detour: get_str(obj, "detour").filter(|s| !s.is_empty()),
        domain_resolver: opt_resolver(obj)?,
        dialer: parse_dialer_options(obj, what)?,
        unimplemented,
    })
}

pub(crate) fn parse_http_client(v: &Value) -> Result<HttpClient, ConfigError> {
    let obj = obj_of(v, "http_clients[]")?;
    parse_http_client_object(obj, "http_clients[]", true)
}

/// Parse an `http_client` field (provider/rule-set/dashboard):
/// string tag or inline object. Empty string / empty object is
/// the empty client upstream (`HTTPClientOptions.IsEmpty`), i.e.
/// no explicit client — the route default applies.
pub(crate) fn parse_http_client_ref(
    v: &Value,
    what: &str,
) -> Result<Option<HttpClientRef>, ConfigError> {
    match v {
        Value::String(tag) if tag.is_empty() => Ok(None),
        Value::String(tag) => Ok(Some(HttpClientRef::Tag(tag.clone()))),
        Value::Object(obj) if obj.is_empty() => Ok(None),
        Value::Object(obj) => Ok(Some(HttpClientRef::Inline(Box::new(
            parse_http_client_object(obj, what, false)?,
        )))),
        _ => Err(invalid(format!(
            "{what}: http_client must be a string tag or an object"
        ))),
    }
}

/// One `network_namespaces[]` entry (`option/netns.go`).
#[derive(Debug, Clone)]
pub struct NetworkNamespace {
    /// "default" (empty in JSON) or "unshare".
    pub ns_type: String,
    pub tag: String,
    pub path: Option<String>,
    pub pid_file: Option<String>,
}

pub(crate) fn parse_network_namespace(v: &Value) -> Result<NetworkNamespace, ConfigError> {
    let obj = obj_of(v, "network_namespaces[]")?;
    let ns_type = get_str(obj, "type").unwrap_or_default();
    let (ns_type, deep): (&str, &[&str]) = match ns_type.as_str() {
        "" | "default" => ("default", &["path"]),
        "unshare" => ("unshare", &["pid_file"]),
        other => return Err(invalid(format!("unknown network namespace type: {other}"))),
    };
    let mut allowed: Vec<&str> = vec!["type", "tag"];
    allowed.extend_from_slice(deep);
    check_keys(obj, &allowed, "network_namespaces[]")?;
    let tag = get_str(obj, "tag").unwrap_or_default();
    if tag.is_empty() {
        return Err(invalid("network_namespaces[]: missing tag"));
    }
    Ok(NetworkNamespace {
        ns_type: ns_type.to_string(),
        tag,
        path: get_str(obj, "path"),
        pid_file: get_str(obj, "pid_file"),
    })
}

/// ListenOptions fields (`option/inbound.go`).
const LISTEN_KEYS: &[&str] = &[
    "listen",
    "listen_port",
    "bind_interface",
    "routing_mark",
    "reuse_addr",
    "netns",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "udp_timeout",
    "detour",
    "proxy_protocol",
    "proxy_protocol_accept_no_header",
];

/// One `services[]` entry with typed fields per type. Runtimes
/// live in engine::service_runtime; fields whose runtime subset
/// cannot honor them fail startup listing all of them.
/// option/tailscale.go DERPVerifyClientURLOptions: url +
/// embedded HTTPClientOptions (http_client field).
/// option/tailscale.go DERPMeshOptions: server options + host
/// + tls + dialer options.
#[derive(Debug, Clone, Default)]
pub struct DerpMeshWith {
    pub server: String,
    pub server_port: u16,
    pub host: String,
    pub tls: Option<TlsOptions>,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub dialer: common::DialerOptions,
}

#[derive(Debug, Clone)]
pub struct DerpVerifyClientUrl {
    pub url: String,
    pub http_client: Option<HttpClientRef>,
}

#[derive(Debug, Clone, Default)]
pub struct Service {
    pub service_type: String,
    pub tag: String,
    pub listen: Option<ListenOptions>,
    pub tls: Option<InboundTlsOptions>,
    /// api secret / derp home etc. per type below.
    pub secret: Option<String>,
    pub access_control_allow_origin: Vec<String>,
    pub access_control_allow_private_network: bool,
    /// api dashboard (enabled, path); download_url/http_client/
    /// update_interval are recorded as unimplemented flags.
    pub dashboard_enabled: bool,
    pub dashboard_path: Option<String>,
    pub dashboard_download_url: Option<String>,
    pub dashboard_http_client: Option<HttpClientRef>,
    pub dashboard_update_interval: Option<String>,
    /// ssm-api: (route prefix, inbound tag) in config order
    /// (`option/ssmapi.go` Servers TypedMap).
    pub ssm_servers: Vec<(String, String)>,
    pub cache_path: Option<String>,
    /// derp (`option/tailscale.go` DERPServiceOptions).
    pub config_path: Option<String>,
    pub verify_client_endpoint: Vec<String>,
    pub verify_client_url: Vec<DerpVerifyClientUrl>,
    pub verify_client_inbound: Vec<String>,
    pub verify_client_key: Vec<String>,
    pub home: Option<String>,
    pub mesh_with: Vec<DerpMeshWith>,
    pub mesh_psk: Option<String>,
    pub mesh_psk_file: Option<String>,
    pub stun_listen: Option<ListenOptions>,
    pub stun_enabled: bool,
    /// hysteria-realm users (name, token, max_realms).
    pub realm_users: Vec<(String, String, i64)>,
    /// oom-killer (`option/oom_killer.go`).
    pub memory_limit: Option<u64>,
    pub safety_margin: Option<u64>,
    pub min_interval: Option<String>,
    pub max_interval: Option<String>,
    /// usbip (`option/usbip.go`).
    pub usbip_provider: String,
    pub usbip_devices: Vec<UsbipDeviceMatch>,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub detour: Option<String>,
    /// usbip-client dialer domain_resolver/domain_strategy.
    pub domain_resolver: Option<DomainResolver>,
    pub unimplemented_dialer: Vec<String>,
    /// ccm/ocm (SBR `option/ccm.go`, `option/ocm.go`).
    pub credential_path: Option<String>,
    pub users: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub usages_path: Option<String>,
}

/// `option/usbip.go` USBIPDeviceMatch.
#[derive(Debug, Clone, Default)]
pub struct UsbipDeviceMatch {
    pub bus_id: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial: String,
}

fn parse_usbip_devices(obj: &Map<String, Value>) -> Result<Vec<UsbipDeviceMatch>, ConfigError> {
    let mut out = Vec::new();
    if let Some(devices) = obj.get("devices") {
        let devices = devices
            .as_array()
            .ok_or_else(|| invalid("usbip devices must be an array"))?;
        for device in devices {
            let device = obj_of(device, "usbip device")?;
            check_keys(
                device,
                &["bus_id", "vendor_id", "product_id", "serial"],
                "usbip device",
            )?;
            out.push(UsbipDeviceMatch {
                bus_id: get_str(device, "bus_id").unwrap_or_default(),
                vendor_id: get_u16(device, "vendor_id").unwrap_or(0),
                product_id: get_u16(device, "product_id").unwrap_or(0),
                serial: get_str(device, "serial").unwrap_or_default(),
            });
        }
    }
    Ok(out)
}

pub(crate) fn parse_service(v: &Value, index: usize) -> Result<Service, ConfigError> {
    let obj = obj_of(v, "services[]")?;
    let service_type = get_str(obj, "type").unwrap_or_default();
    // (deep fields, has listen options, has tls container, has dialer)
    let (deep, listen, tls, dialer): (&[&str], bool, bool, bool) = match service_type.as_str() {
        // option/api.go APIServiceOptions
        "api" => (
            &[
                "secret",
                "access_control_allow_origin",
                "access_control_allow_private_network",
                "dashboard",
            ],
            true,
            true,
            false,
        ),
        // option/resolved.go ResolvedServiceOptions (listen only,
        // defaults 127.0.0.53:53 upstream)
        "resolved" => (&[], true, false, false),
        // option/ssmapi.go SSMAPIServiceOptions
        "ssm-api" => (&["servers", "cache_path"], true, true, false),
        // option/tailscale.go DERPServiceOptions
        "derp" => (
            &[
                "config_path",
                "verify_client_endpoint",
                "verify_client_url",
                "verify_client_inbound",
                "verify_client_key",
                "home",
                "mesh_with",
                "mesh_psk",
                "mesh_psk_file",
                "stun",
            ],
            true,
            true,
            false,
        ),
        // option/hysteria2.go HysteriaRealmServiceOptions (+ HTTP2Options)
        "hysteria-realm" => (
            &[
                "users",
                "idle_timeout",
                "keep_alive_period",
                "stream_receive_window",
                "connection_receive_window",
                "max_concurrent_streams",
            ],
            true,
            true,
            false,
        ),
        // option/oom_killer.go OOMKillerServiceOptions
        "oom-killer" => (
            &[
                "memory_limit",
                "safety_margin",
                "min_interval",
                "max_interval",
            ],
            false,
            false,
            false,
        ),
        // option/usbip.go USBIPServerServiceOptions
        "usbip-server" => (&["provider", "devices"], true, false, false),
        // option/usbip.go USBIPClientServiceOptions (+ ServerOptions)
        "usbip-client" => (&["server", "server_port", "devices"], false, false, true),
        // SBR option/ccm.go / option/ocm.go
        "ccm" | "ocm" => (
            &[
                "credential_path",
                "users",
                "headers",
                "detour",
                "usages_path",
            ],
            true,
            true,
            false,
        ),
        other => return Err(invalid(format!("unknown service type: {other}"))),
    };
    let mut allowed: Vec<&str> = vec!["type", "tag"];
    allowed.extend_from_slice(deep);
    if listen {
        allowed.extend_from_slice(LISTEN_KEYS);
    }
    if tls {
        allowed.push("tls");
    }
    if dialer {
        allowed.extend_from_slice(DIALER_KEYS);
    }
    check_keys(obj, &allowed, &format!("services[{service_type}]"))?;
    let mut service = Service {
        tag: get_str(obj, "tag").unwrap_or_else(|| index.to_string()),
        service_type: service_type.clone(),
        ..Default::default()
    };
    if listen {
        service.listen = Some(parse_listen(obj, &format!("services[{service_type}]"))?);
    }
    if tls {
        service.tls = parse_inbound_tls(obj, &format!("services[{service_type}]"))?;
    }
    match service_type.as_str() {
        "api" => {
            service.secret = get_str(obj, "secret").filter(|s| !s.is_empty());
            service.access_control_allow_origin = get_str_list(obj, "access_control_allow_origin");
            service.access_control_allow_private_network =
                get_bool(obj, "access_control_allow_private_network");
            // option/api.go APIDashboardOptions: bool | path string
            // | object forms.
            match obj.get("dashboard") {
                Some(Value::Bool(enabled)) => service.dashboard_enabled = *enabled,
                Some(Value::String(path)) => {
                    service.dashboard_enabled = true;
                    service.dashboard_path = Some(path.clone());
                }
                Some(Value::Object(dashboard)) => {
                    check_keys(
                        dashboard,
                        &[
                            "enabled",
                            "path",
                            "download_url",
                            "http_client",
                            "update_interval",
                        ],
                        "services[api].dashboard",
                    )?;
                    service.dashboard_enabled = get_bool(dashboard, "enabled");
                    service.dashboard_path = get_str(dashboard, "path").filter(|s| !s.is_empty());
                    service.dashboard_download_url =
                        get_str(dashboard, "download_url").filter(|s| !s.is_empty());
                    service.dashboard_http_client = match dashboard.get("http_client") {
                        Some(v) => parse_http_client_ref(v, "services[api].dashboard http_client")?,
                        None => None,
                    };
                    service.dashboard_update_interval =
                        get_str(dashboard, "update_interval").filter(|s| !s.is_empty());
                }
                Some(_) => return Err(invalid("services[api].dashboard: invalid form")),
                None => {}
            }
        }
        "resolved" => {
            // option/resolved.go defaults 127.0.0.53:53.
            let listen = service.listen.get_or_insert_with(Default::default);
            if listen.listen.is_none() {
                listen.listen = Some("127.0.0.53".into());
            }
            if listen.listen_port == 0 && !obj.contains_key("listen_port") {
                listen.listen_port = 53;
            }
        }
        "ssm-api" => {
            let Some(servers) = obj.get("servers").and_then(Value::as_object) else {
                // service/ssmapi/server.go NewService error text.
                return Err(invalid("missing servers"));
            };
            if servers.is_empty() {
                return Err(invalid("missing servers"));
            }
            for (prefix, inbound) in servers {
                let inbound = inbound
                    .as_str()
                    .ok_or_else(|| invalid("services[ssm-api]: servers values must be strings"))?;
                service
                    .ssm_servers
                    .push((prefix.clone(), inbound.to_string()));
            }
            service.cache_path = get_str(obj, "cache_path").filter(|s| !s.is_empty());
        }
        "derp" => {
            service.config_path = get_str(obj, "config_path").filter(|s| !s.is_empty());
            service.verify_client_endpoint = get_str_list(obj, "verify_client_endpoint");
            service.verify_client_inbound = get_str_list(obj, "verify_client_inbound");
            service.verify_client_key = get_str_list(obj, "verify_client_key");
            // verify_client_url entries: string URL or object
            // {url, http_client} (option/tailscale.go
            // DERPVerifyClientURLOptions).
            for entry in match obj.get("verify_client_url") {
                Some(Value::Array(a)) => a.clone(),
                Some(v) => vec![v.clone()],
                None => Vec::new(),
            } {
                match &entry {
                    Value::String(url) => service.verify_client_url.push(DerpVerifyClientUrl {
                        url: url.clone(),
                        http_client: None,
                    }),
                    Value::Object(o) => {
                        check_keys(
                            o,
                            &["url", "http_client"],
                            "services[derp].verify_client_url",
                        )?;
                        let http_client = match o.get("http_client") {
                            Some(v) => parse_http_client_ref(
                                v,
                                "services[derp].verify_client_url http_client",
                            )?,
                            None => None,
                        };
                        service.verify_client_url.push(DerpVerifyClientUrl {
                            url: get_str(o, "url").unwrap_or_default(),
                            http_client,
                        });
                    }
                    _ => return Err(invalid("services[derp]: invalid verify_client_url")),
                }
            }
            service.home = get_str(obj, "home").filter(|s| !s.is_empty());
            for entry in match obj.get("mesh_with") {
                Some(Value::Array(a)) => a.clone(),
                Some(v) => vec![v.clone()],
                None => Vec::new(),
            } {
                let entry = obj_of(&entry, "services[derp].mesh_with")?;
                let mut allowed: Vec<&str> = vec!["server", "server_port", "host", "tls"];
                allowed.extend_from_slice(DIALER_KEYS);
                check_keys(entry, &allowed, "services[derp].mesh_with")?;
                let dialer = parse_dialer_options(entry, "services[derp].mesh_with")?;
                service.mesh_with.push(DerpMeshWith {
                    server: get_str(entry, "server").unwrap_or_default(),
                    server_port: get_u16(entry, "server_port").unwrap_or(0),
                    host: get_str(entry, "host").unwrap_or_default(),
                    tls: parse_tls(entry, "services[derp].mesh_with")?,
                    detour: get_str(entry, "detour").filter(|d| !d.is_empty()),
                    domain_resolver: opt_resolver(entry)?,
                    dialer,
                });
            }
            service.mesh_psk = get_str(obj, "mesh_psk").filter(|s| !s.is_empty());
            service.mesh_psk_file = get_str(obj, "mesh_psk_file").filter(|s| !s.is_empty());
            if let Some(stun) = obj.get("stun") {
                let stun = obj_of(stun, "services[derp].stun")?;
                let mut keys: Vec<&str> = vec!["enabled"];
                keys.extend_from_slice(LISTEN_KEYS);
                check_keys(stun, &keys, "services[derp].stun")?;
                service.stun_enabled = get_bool(stun, "enabled");
                let mut stun_listen = parse_listen(stun, "services[derp].stun")?;
                // service/derp/service.go STUN defaults ::/3478.
                if stun_listen.listen.is_none() {
                    stun_listen.listen = Some("::".into());
                }
                if stun_listen.listen_port == 0 && !stun.contains_key("listen_port") {
                    stun_listen.listen_port = 3478;
                }
                service.stun_listen = Some(stun_listen);
            }
        }
        "hysteria-realm" => {
            let Some(users) = obj.get("users").and_then(Value::as_array) else {
                // protocol/hysteria2/realm.go NewRealmService text.
                return Err(invalid("missing users"));
            };
            if users.is_empty() {
                return Err(invalid("missing users"));
            }
            for (i, user) in users.iter().enumerate() {
                let user = obj_of(user, "services[hysteria-realm] user")?;
                check_keys(user, &["name", "token", "max_realms"], "realm user")?;
                let name = get_str(user, "name").unwrap_or_default();
                let token = get_str(user, "token").unwrap_or_default();
                if name.is_empty() {
                    return Err(invalid(format!("missing name for user[{i}]")));
                }
                if token.is_empty() {
                    return Err(invalid(format!("missing token for user[{i}]")));
                }
                service.realm_users.push((
                    name,
                    token,
                    user.get("max_realms").and_then(Value::as_i64).unwrap_or(0),
                ));
            }
        }
        "oom-killer" => {
            for (field, slot) in [
                ("memory_limit", &mut service.memory_limit),
                ("safety_margin", &mut service.safety_margin),
            ] {
                if let Some(v) = obj.get(field) {
                    *slot = Some(
                        parse_memory_bytes(v)
                            .ok_or_else(|| invalid(format!("oom-killer: invalid {field}")))?,
                    );
                }
            }
            service.min_interval = get_str(obj, "min_interval");
            service.max_interval = get_str(obj, "max_interval");
            for interval in [&service.min_interval, &service.max_interval]
                .into_iter()
                .flatten()
            {
                if parse_duration(interval).is_none() {
                    return Err(invalid(format!("oom-killer: invalid interval: {interval}")));
                }
            }
        }
        "usbip-server" => {
            let provider = get_str(obj, "provider").unwrap_or_default();
            if !["", "default", "dynamic"].contains(&provider.as_str()) {
                // option/usbip.go UnmarshalJSON error text.
                return Err(invalid(format!("unknown usbip provider type: {provider}")));
            }
            service.usbip_provider = if provider.is_empty() {
                "default".into()
            } else {
                provider
            };
            service.usbip_devices = parse_usbip_devices(obj)?;
            // service/usbip/server.go default port 3240.
            let listen = service.listen.get_or_insert_with(Default::default);
            if listen.listen_port == 0 && !obj.contains_key("listen_port") {
                listen.listen_port = 3240;
            }
        }
        "usbip-client" => {
            service.server = get_str(obj, "server").filter(|s| !s.is_empty());
            service.server_port = get_u16(obj, "server_port");
            service.usbip_devices = parse_usbip_devices(obj)?;
            service.detour = get_str(obj, "detour").filter(|s| !s.is_empty());
            service.domain_resolver = opt_resolver(obj)?;
            service.unimplemented_dialer = unimplemented_dialer(obj);
        }
        "ccm" | "ocm" => {
            service.credential_path = get_str(obj, "credential_path").filter(|s| !s.is_empty());
            if let Some(users) = obj.get("users") {
                let users = users
                    .as_array()
                    .ok_or_else(|| invalid("services users must be an array"))?;
                for user in users {
                    let user = obj_of(user, "service user")?;
                    check_keys(user, &["name", "token"], "service user")?;
                    service.users.push((
                        get_str(user, "name").unwrap_or_default(),
                        get_str(user, "token").unwrap_or_default(),
                    ));
                }
            }
            service.headers = parse_headers(obj, &format!("services[{service_type}]"))?;
            service.detour = get_str(obj, "detour").filter(|s| !s.is_empty());
            service.usages_path = get_str(obj, "usages_path").filter(|s| !s.is_empty());
        }
        _ => {}
    }
    Ok(service)
}

/// `option/experimental.go` CacheFileOptions.
#[derive(Debug, Clone, Default)]
pub struct CacheFileOptions {
    pub enabled: bool,
    pub path: Option<String>,
    pub cache_id: Option<String>,
    pub store_fakeip: bool,
    pub store_dns: bool,
    pub buffer_size: Option<u64>,
    pub flush_interval: Option<String>,
    /// Deprecated upstream, replaced by store_dns.
    pub store_rdrc: bool,
    pub rdrc_timeout: Option<String>,
}

/// `option/experimental.go` ClashAPIOptions (+ SBR external-ui
/// http client / update interval).
#[derive(Debug, Clone, Default)]
pub struct ClashApiOptions {
    pub external_controller: Option<String>,
    pub external_ui: Option<String>,
    pub external_ui_download_url: Option<String>,
    pub external_ui_download_detour: Option<String>,
    pub external_ui_http_client: Option<HttpClientRef>,
    pub external_ui_update_interval: Option<String>,
    pub secret: Option<String>,
    pub default_mode: Option<String>,
    pub access_control_allow_origin: Vec<String>,
    pub access_control_allow_private_network: bool,
    /// Deprecated pre-1.8 fields; upstream rejects them at server
    /// construction (`experimental/clashapi/server.go` NewServer).
    pub deprecated_cache_fields: bool,
}

/// `option/experimental.go` V2RayAPIOptions.
#[derive(Debug, Clone, Default)]
pub struct V2RayApiOptions {
    pub listen: Option<String>,
    pub stats_enabled: bool,
    pub stats_inbounds: Vec<String>,
    pub stats_outbounds: Vec<String>,
    pub stats_users: Vec<String>,
}

/// SBR `option/experimental.go` ObservabilityOptions.
#[derive(Debug, Clone, Default)]
pub struct ObservabilityOptions {
    pub enabled: bool,
    pub recent_connections: i64,
    pub recent_ttl: Option<String>,
    pub top_k_size: i64,
    pub expose_sensitive: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ExperimentalOptions {
    pub cache_file: Option<CacheFileOptions>,
    pub clash_api: Option<ClashApiOptions>,
    pub v2ray_api: Option<V2RayApiOptions>,
    /// DebugOptions present with any field set (Go runtime knobs).
    pub debug_set: bool,
    pub observability: Option<ObservabilityOptions>,
    pub http_rewrite: Option<crate::RewriteOptions>,
    pub mitm: Option<crate::MitmOptions>,
    pub scripts: Option<crate::ScriptsOptions>,
    pub modules: Vec<crate::ModuleOptions>,
    pub urltest_unified_delay: bool,
}

fn parse_cache_file(v: &Value) -> Result<CacheFileOptions, ConfigError> {
    let obj = obj_of(v, "experimental.cache_file")?;
    check_keys(
        obj,
        &[
            "enabled",
            "path",
            "cache_id",
            "store_fakeip",
            "store_dns",
            "buffer_size",
            "flush_interval",
            "store_rdrc",
            "rdrc_timeout",
        ],
        "experimental.cache_file",
    )?;
    let buffer_size = match obj.get("buffer_size") {
        None => None,
        Some(v) => Some(
            parse_memory_bytes(v)
                .ok_or_else(|| invalid("experimental.cache_file: invalid buffer_size"))?,
        ),
    };
    for field in ["flush_interval", "rdrc_timeout"] {
        if let Some(s) = get_str(obj, field) {
            if parse_duration(&s).is_none() {
                return Err(invalid(format!(
                    "experimental.cache_file: invalid {field}: {s}"
                )));
            }
        }
    }
    Ok(CacheFileOptions {
        enabled: get_bool(obj, "enabled"),
        path: get_str(obj, "path").filter(|s| !s.is_empty()),
        cache_id: get_str(obj, "cache_id").filter(|s| !s.is_empty()),
        store_fakeip: get_bool(obj, "store_fakeip"),
        store_dns: get_bool(obj, "store_dns"),
        buffer_size,
        flush_interval: get_str(obj, "flush_interval"),
        store_rdrc: get_bool(obj, "store_rdrc"),
        rdrc_timeout: get_str(obj, "rdrc_timeout"),
    })
}

fn parse_clash_api(v: &Value) -> Result<ClashApiOptions, ConfigError> {
    let obj = obj_of(v, "experimental.clash_api")?;
    check_keys(
        obj,
        &[
            "external_controller",
            "external_ui",
            "external_ui_download_url",
            "external_ui_download_detour",
            "external_ui_http_client",
            "external_ui_update_interval",
            "secret",
            "default_mode",
            "access_control_allow_origin",
            "access_control_allow_private_network",
            "cache_file",
            "cache_id",
            "store_mode",
            "store_selected",
            "store_fakeip",
        ],
        "experimental.clash_api",
    )?;
    Ok(ClashApiOptions {
        external_controller: get_str(obj, "external_controller").filter(|s| !s.is_empty()),
        external_ui: get_str(obj, "external_ui").filter(|s| !s.is_empty()),
        external_ui_download_url: get_str(obj, "external_ui_download_url")
            .filter(|s| !s.is_empty()),
        external_ui_download_detour: get_str(obj, "external_ui_download_detour")
            .filter(|s| !s.is_empty()),
        external_ui_http_client: match obj.get("external_ui_http_client") {
            Some(v) => parse_http_client_ref(v, "experimental.clash_api.external_ui_http_client")?,
            None => None,
        },
        external_ui_update_interval: get_str(obj, "external_ui_update_interval"),
        secret: get_str(obj, "secret").filter(|s| !s.is_empty()),
        default_mode: get_str(obj, "default_mode").filter(|s| !s.is_empty()),
        access_control_allow_origin: get_str_list(obj, "access_control_allow_origin"),
        access_control_allow_private_network: get_bool(obj, "access_control_allow_private_network"),
        deprecated_cache_fields: get_bool(obj, "store_mode")
            || get_bool(obj, "store_selected")
            || get_bool(obj, "store_fakeip")
            || get_str(obj, "cache_file").is_some_and(|s| !s.is_empty())
            || get_str(obj, "cache_id").is_some_and(|s| !s.is_empty()),
    })
}

pub(crate) fn parse_experimental(v: &Value) -> Result<ExperimentalOptions, ConfigError> {
    let obj = obj_of(v, "experimental")?;
    check_keys(
        obj,
        &[
            "cache_file",
            "clash_api",
            "v2ray_api",
            "debug",
            "http_rewrite",
            "mitm",
            "scripts",
            "modules",
            "observability",
            "urltest_unified_delay",
        ],
        "experimental",
    )?;
    let mut out = ExperimentalOptions {
        urltest_unified_delay: get_bool(obj, "urltest_unified_delay"),
        ..Default::default()
    };
    if let Some(v) = obj.get("cache_file") {
        out.cache_file = Some(parse_cache_file(v)?);
    }
    if let Some(v) = obj.get("clash_api") {
        out.clash_api = Some(parse_clash_api(v)?);
    }
    if let Some(v) = obj.get("v2ray_api") {
        let v2ray = obj_of(v, "experimental.v2ray_api")?;
        check_keys(v2ray, &["listen", "stats"], "experimental.v2ray_api")?;
        let mut stats_enabled = false;
        let mut stats_inbounds = Vec::new();
        let mut stats_outbounds = Vec::new();
        let mut stats_users = Vec::new();
        if let Some(stats) = v2ray.get("stats") {
            let stats = obj_of(stats, "experimental.v2ray_api.stats")?;
            check_keys(
                stats,
                &["enabled", "inbounds", "outbounds", "users"],
                "experimental.v2ray_api.stats",
            )?;
            stats_enabled = get_bool(stats, "enabled");
            stats_inbounds = get_str_list(stats, "inbounds");
            stats_outbounds = get_str_list(stats, "outbounds");
            stats_users = get_str_list(stats, "users");
        }
        out.v2ray_api = Some(V2RayApiOptions {
            listen: get_str(v2ray, "listen").filter(|s| !s.is_empty()),
            stats_enabled,
            stats_inbounds,
            stats_outbounds,
            stats_users,
        });
    }
    if let Some(v) = obj.get("debug") {
        let debug = obj_of(v, "experimental.debug")?;
        check_keys(
            debug,
            &[
                "listen",
                "gc_percent",
                "max_stack",
                "max_threads",
                "panic_on_fault",
                "trace_back",
                "memory_limit",
                "oom_killer",
            ],
            "experimental.debug",
        )?;
        out.debug_set = !debug.is_empty();
    }
    if let Some(v) = obj.get("observability") {
        let obs = obj_of(v, "experimental.observability")?;
        check_keys(
            obs,
            &[
                "enabled",
                "recent_connections",
                "recent_ttl",
                "top_k_size",
                "expose_sensitive",
            ],
            "experimental.observability",
        )?;
        out.observability = Some(ObservabilityOptions {
            enabled: get_bool(obs, "enabled"),
            recent_connections: obs
                .get("recent_connections")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            recent_ttl: get_str(obs, "recent_ttl"),
            top_k_size: obs.get("top_k_size").and_then(Value::as_i64).unwrap_or(0),
            expose_sensitive: get_bool(obs, "expose_sensitive"),
        });
    }
    // SBR experimental/httpdebug/{mitm,rewrite,script}_config.go
    // full field modeling lives in processing.rs.
    if let Some(v) = obj.get("mitm") {
        out.mitm = Some(crate::processing::parse_mitm(v)?);
    }
    if let Some(v) = obj.get("scripts") {
        out.scripts = Some(crate::processing::parse_scripts(v)?);
    }
    if let Some(v) = obj.get("http_rewrite") {
        out.http_rewrite = Some(crate::processing::parse_rewrite(v)?);
    }
    if let Some(v) = obj.get("modules") {
        out.modules = crate::processing::parse_modules(v)?;
    }
    Ok(out)
}
