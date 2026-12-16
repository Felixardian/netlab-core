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

use crate::{
    check_keys, get_bool, get_str, get_str_list, get_u16, invalid, obj_of, parse_duration,
    parse_memory_bytes, ConfigError, DIALER_UNIMPL,
};
use serde_json::{Map, Value};

/// `option/options.go` LogOptions. Level names: `log/level.go`
/// ParseLevel (empty = trace upstream, `log/log.go` New).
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
    let level = get_str(obj, "level").filter(|s| !s.is_empty());
    if let Some(level) = &level {
        if !LOG_LEVELS.contains(&level.as_str()) {
            // log/level.go ParseLevel error text.
            return Err(invalid(format!("unknown log level: {level}")));
        }
    }
    Ok(LogOptions {
        disabled: get_bool(obj, "disabled"),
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
    /// Dialer fields we cannot honor yet (bind_interface, netns, ...).
    pub unimplemented_dialer: Vec<String>,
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
    match obj.get("domain_resolver") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Object(o)) => get_str(o, "server"),
        _ => None,
    }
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
    let interval = get_str(obj, "interval");
    if let Some(interval) = &interval {
        if parse_duration(interval).is_none() {
            return Err(invalid(format!("ntp: invalid interval: {interval}")));
        }
    }
    Ok(NtpOptions {
        enabled: get_bool(obj, "enabled"),
        interval,
        write_to_system: get_bool(obj, "write_to_system"),
        server: get_str(obj, "server").filter(|s| !s.is_empty()),
        server_port: get_u16(obj, "server_port"),
        detour: get_str(obj, "detour"),
        domain_resolver: domain_resolver_tag(obj),
        unimplemented_dialer: unimplemented_dialer(obj),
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

/// One `http_clients[]` entry (`option/http.go` HTTPClient).
#[derive(Debug, Clone)]
pub struct HttpClient {
    pub tag: String,
    pub engine: Option<String>,
    pub version: i64,
}

pub(crate) fn parse_http_client(v: &Value) -> Result<HttpClient, ConfigError> {
    let obj = obj_of(v, "http_clients[]")?;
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
    check_keys(obj, &allowed, "http_clients[]")?;
    let tag = get_str(obj, "tag").unwrap_or_default();
    if tag.is_empty() {
        // option/options.go checkHTTPClients.
        return Err(invalid("missing http client tag"));
    }
    let engine = get_str(obj, "engine").filter(|s| !s.is_empty());
    if let Some(engine) = &engine {
        if !["go", "apple"].contains(&engine.as_str()) {
            return Err(invalid(format!(
                "http_clients[{tag}]: unknown engine: {engine}"
            )));
        }
    }
    let version = obj.get("version").and_then(Value::as_i64).unwrap_or(0);
    if !(0..=3).contains(&version) {
        // option/http.go unmarshalHTTPVersionOptions.
        return Err(invalid(format!("unknown HTTP version: {version}")));
    }
    Ok(HttpClient {
        tag,
        engine,
        version,
    })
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

/// InboundTLSOptions fields (`option/tls.go`), shallow-validated.
const INBOUND_TLS_KEYS: &[&str] = &[
    "enabled",
    "server_name",
    "insecure",
    "alpn",
    "min_version",
    "max_version",
    "cipher_suites",
    "curve_preferences",
    "certificate",
    "certificate_path",
    "client_authentication",
    "client_certificate",
    "client_certificate_path",
    "client_certificate_sha256",
    "client_certificate_public_key_sha256",
    "ech",
    "reality",
    "certificate_provider",
];

fn check_tls_container(obj: &Map<String, Value>, what: &str) -> Result<(), ConfigError> {
    if let Some(tls) = obj.get("tls") {
        let tls = obj_of(tls, &format!("{what}.tls"))?;
        check_keys(tls, INBOUND_TLS_KEYS, &format!("{what}.tls"))?;
    }
    Ok(())
}

/// One `services[]` entry. All types are modeled/validated; none
/// has a ported runtime yet, so the engine fails startup listing
/// every configured service.
#[derive(Debug, Clone)]
pub struct Service {
    pub service_type: String,
    pub tag: String,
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
    if tls {
        check_tls_container(obj, &format!("services[{service_type}]"))?;
    }
    match service_type.as_str() {
        "ssm-api" if !obj.contains_key("servers") => {
            return Err(invalid("services[ssm-api]: missing servers"));
        }
        "hysteria-realm" if !obj.contains_key("users") => {
            return Err(invalid("services[hysteria-realm]: missing users"));
        }
        "usbip-server" => {
            let provider = get_str(obj, "provider").unwrap_or_default();
            if !["", "default", "dynamic"].contains(&provider.as_str()) {
                // option/usbip.go UnmarshalJSON error text.
                return Err(invalid(format!("unknown usbip provider type: {provider}")));
            }
        }
        "api" => {
            if let Some(Value::Object(dashboard)) = obj.get("dashboard") {
                {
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
                }
            }
        }
        _ => {}
    }
    Ok(Service {
        service_type,
        tag: get_str(obj, "tag").unwrap_or_else(|| index.to_string()),
    })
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
    pub external_ui_http_client: bool,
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

/// SBR deep processing sections (mitm/scripts/http_rewrite):
/// top-level fields validated, runtime not ported.
#[derive(Debug, Clone, Default)]
pub struct ProcessingOptions {
    pub enabled: bool,
}

/// SBR `option/processing.go` ModuleOptions.
#[derive(Debug, Clone, Default)]
pub struct ModuleOptions {
    pub id: Option<String>,
    pub name: Option<String>,
    pub url: Option<String>,
    pub enabled: bool,
    pub content: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct ExperimentalOptions {
    pub cache_file: Option<CacheFileOptions>,
    pub clash_api: Option<ClashApiOptions>,
    pub v2ray_api: Option<V2RayApiOptions>,
    /// DebugOptions present with any field set (Go runtime knobs).
    pub debug_set: bool,
    pub observability: Option<ObservabilityOptions>,
    pub http_rewrite: Option<ProcessingOptions>,
    pub mitm: Option<ProcessingOptions>,
    pub scripts: Option<ProcessingOptions>,
    pub modules: Vec<ModuleOptions>,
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
        external_ui_http_client: obj.contains_key("external_ui_http_client"),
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

fn parse_processing(
    v: &Value,
    what: &str,
    keys: &[&str],
) -> Result<ProcessingOptions, ConfigError> {
    let obj = obj_of(v, what)?;
    check_keys(obj, keys, what)?;
    Ok(ProcessingOptions {
        enabled: get_bool(obj, "enabled"),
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
        if let Some(stats) = v2ray.get("stats") {
            let stats = obj_of(stats, "experimental.v2ray_api.stats")?;
            check_keys(
                stats,
                &["enabled", "inbounds", "outbounds", "users"],
                "experimental.v2ray_api.stats",
            )?;
            stats_enabled = get_bool(stats, "enabled");
        }
        out.v2ray_api = Some(V2RayApiOptions {
            listen: get_str(v2ray, "listen").filter(|s| !s.is_empty()),
            stats_enabled,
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
    // top-level fields.
    if let Some(v) = obj.get("mitm") {
        out.mitm = Some(parse_processing(
            v,
            "experimental.mitm",
            &[
                "enabled",
                "hosts",
                "ports",
                "packages",
                "tcp",
                "h2",
                "h3",
                "skip_server_cert_verify",
                "block_quic",
            ],
        )?);
    }
    if let Some(v) = obj.get("scripts") {
        out.scripts = Some(parse_processing(
            v,
            "experimental.scripts",
            &[
                "enabled",
                "ports",
                "packages",
                "max_body_bytes",
                "http",
                "stream",
                "cron",
                "event",
                "generic",
                "resources",
            ],
        )?);
    }
    if let Some(v) = obj.get("http_rewrite") {
        out.http_rewrite = Some(parse_processing(
            v,
            "experimental.http_rewrite",
            &[
                "enabled",
                "ports",
                "packages",
                "max_body_bytes",
                "max_request_body_bytes",
                "max_response_body_bytes",
                "header_rewrite",
                "url_rewrite",
                "map_remote",
                "body_rewrite",
                "map_local",
                "resources",
            ],
        )?);
    }
    if let Some(v) = obj.get("modules") {
        let modules = v
            .as_array()
            .ok_or_else(|| invalid("experimental.modules must be an array"))?;
        for module in modules {
            let module = obj_of(module, "experimental.modules[]")?;
            check_keys(
                module,
                &[
                    "id",
                    "name",
                    "url",
                    "enabled",
                    "content",
                    "attachments",
                    "updated_at",
                ],
                "experimental.modules[]",
            )?;
            out.modules.push(ModuleOptions {
                id: get_str(module, "id"),
                name: get_str(module, "name"),
                url: get_str(module, "url"),
                enabled: get_bool(module, "enabled"),
                content: get_str(module, "content"),
                updated_at: module
                    .get("updated_at")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            });
        }
    }
    Ok(out)
}
