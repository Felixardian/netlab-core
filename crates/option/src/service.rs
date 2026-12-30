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
//!   experimental observability/urltest_unified_delay and clash_api
//!   external_ui_http_client / external_ui_update_interval /
//!   external_ui_download_timeout (kernel extension: bounds
//!   the synchronous external_ui download; absent/0 = no cap,
//!   upstream behavior)
//!   (`option/experimental.go`). The SBR http_rewrite/mitm/scripts/
//!   modules extension was removed from this kernel (2026-12-20,
//!   user decision): official sing-box has no such fields, and a
//!   non-empty value now errors explicitly at parse instead of
//!   being silently ignored (see parse_experimental).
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
    check_keys, get_bool, get_i64_opt, get_ref, get_str, get_str_list, get_u16, invalid, obj_of,
    opt_resolver, parse_dialer_options, parse_duration, parse_headers, parse_memory_bytes,
    parse_tls, ConfigError, DIALER_KEYS, LISTEN_KEYS,
};
pub use common::{
    apply_endpoint_overrides, apply_provider_overrides, outbound_detour,
    outbound_domain_resolver_mut, rewrite_inline_detour, rewrite_inline_endpoint_detour,
    set_outbound_detour, CacheFileOptions, ClashApiOptions, DebugOptions, DerpMeshWith,
    DerpVerifyClientUrl, EchOverride, ExperimentalOptions, FailedSubscriptionNode, HealthCheck,
    Inbound, InboundKind, LogOptions, NtpOptions, ObservabilityOptions, Options, Outbound,
    OutboundKind, Provider, ProviderKind, ProviderOverrides, RealityOverride, Service,
    SubscriptionNodes, TlsFragmentOverride, UsbipDeviceMatch, UtlsOverride, V2RayApiOptions,
    LOG_LEVELS,
};
use serde_json::{Map, Value};

pub use crate::certificate::*;
pub(crate) use crate::{experimental::*, http_client::*};

pub use common::{
    validate_network_namespaces, validate_network_namespaces_on, AcmeDns01Options,
    CertificateProvider, CertificateProviderRef, HttpClient, HttpClientRef, NetworkNamespace,
    SecretString,
};

/// `option/options.go` LogOptions. Level names: `log/level.go`
pub(crate) fn parse_log(v: &Value) -> Result<LogOptions, ConfigError> {
    let obj = obj_of(v, "log")?;
    check_keys(obj, &["disabled", "level", "output", "timestamp"], "log")?;
    // Decoding precedes the disabled logger short circuit in log/log.go.
    let level = get_str(obj, "level").filter(|s| !s.is_empty());
    let output = get_str(obj, "output").filter(|s| !s.is_empty());
    let timestamp = get_bool(obj, "timestamp");
    if get_bool(obj, "disabled") {
        // log/log.go New: disabled returns the NOP factory before
        // parsing level or opening output.
        return Ok(LogOptions {
            disabled: true,
            ..Default::default()
        });
    }
    if let Some(level) = &level {
        if !LOG_LEVELS.contains(&level.as_str()) {
            // log/level.go ParseLevel error text.
            return Err(invalid(format!("unknown log level: {level}")));
        }
    }
    Ok(LogOptions {
        disabled: false,
        level,
        output,
        timestamp,
    })
}

/// `option/ntp.go` NTPOptions (+ ServerOptions + DialerOptions).
pub(crate) fn domain_resolver_tag(obj: &Map<String, Value>) -> Option<String> {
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
        detour: get_ref(obj, "detour").filter(|s| !s.is_empty()),
        domain_resolver: domain_resolver_tag(obj),
        domain_strategy: opt_resolver(obj)?.and_then(|r| r.strategy),
        dialer: parse_dialer_options(obj, "ntp")?,
    })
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
    // Tag/path presence is NOT a decode error upstream: it is
    // validated by the manager constructor at box.New
    // (common/netns NewManager), see validate_network_namespaces.
    Ok(NetworkNamespace {
        ns_type: ns_type.to_string(),
        tag: get_str(obj, "tag").unwrap_or_default(),
        path: get_str(obj, "path").filter(|v| !v.is_empty()),
        pid_file: get_str(obj, "pid_file").filter(|v| !v.is_empty()),
    })
}

/// One `services[]` entry with typed fields per type. Runtimes
/// live in service::service_runtime; fields whose runtime subset
/// cannot honor them fail startup listing all of them.
/// option/tailscale.go DERPVerifyClientURLOptions: url +
/// embedded HTTPClientOptions (http_client field).
/// option/tailscale.go DERPMeshOptions: server options + host
/// + tls + dialer options.
fn parse_usbip_devices(obj: &Map<String, Value>) -> Result<Vec<UsbipDeviceMatch>, ConfigError> {
    let mut out = Vec::new();
    if let Some(devices) = obj.get("devices").filter(|v| !v.is_null()) {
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
    // Build-tag stub (include/*_stub.go), as endpoints.
    if let Some(stub) = crate::service_stub_error(&service_type) {
        return Err(invalid(stub));
    }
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
                None | Some(Value::Null) => {}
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
            }
        }
        "resolved" => {
            // option/resolved.go defaults 127.0.0.53:53.
            let listen = service.listen.get_or_insert_with(Default::default);
            if listen.listen.is_none() {
                listen.listen = Some("127.0.0.53".into());
            }
            if listen.listen_port == 0 {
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
                Some(v) if !v.is_null() => vec![v.clone()],
                _ => Vec::new(),
            } {
                match &entry {
                    Value::String(url) => service.verify_client_url.push(DerpVerifyClientUrl {
                        url: url.clone(),
                        http_client: None,
                    }),
                    Value::Object(o) => {
                        // option/tailscale.go DERPVerifyClientURLOptions embeds
                        // the HTTP client next to url. Keep the SBR wrapper
                        // only as a separate, unambiguous input form.
                        let what = "services[derp].verify_client_url";
                        let http_client = if let Some(v) = o.get("http_client") {
                            check_keys(o, &["url", "http_client"], what)?;
                            parse_http_client_ref(v, what)?
                        } else {
                            let mut fields = o.clone();
                            fields.remove("url");
                            let tag = get_str(&fields, "tag").filter(|v| !v.is_empty());
                            let client = parse_http_client_ref(&Value::Object(fields), what)?;
                            match tag {
                                Some(tag) => Some(HttpClientRef::Tag(tag)),
                                None => client,
                            }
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
                Some(v) if !v.is_null() => vec![v.clone()],
                _ => Vec::new(),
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
                    detour: get_ref(entry, "detour").filter(|d| !d.is_empty()),
                    domain_resolver: opt_resolver(entry)?,
                    dialer,
                });
            }
            service.mesh_psk = get_str(obj, "mesh_psk").filter(|s| !s.is_empty());
            service.mesh_psk_file = get_str(obj, "mesh_psk_file").filter(|s| !s.is_empty());
            if let Some(stun) = obj.get("stun").filter(|v| !v.is_null()) {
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
                if stun_listen.listen_port == 0 {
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
                    get_i64_opt(user, "max_realms", "services[hysteria-realm] user")?.unwrap_or(0),
                ));
            }
        }
        "oom-killer" => {
            for (field, slot) in [
                ("memory_limit", &mut service.memory_limit),
                ("safety_margin", &mut service.safety_margin),
            ] {
                if let Some(v) = obj.get(field).filter(|v| !v.is_null()) {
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
            if service.usbip_provider == "dynamic" && !service.usbip_devices.is_empty() {
                // option/usbip.go USBIPDynamicProviderOptions is
                // empty; devices belong to the default provider.
                return Err(invalid(
                    "services[usbip-server]: devices is only supported with the default provider",
                ));
            }
            // service/usbip/server.go default port 3240.
            let listen = service.listen.get_or_insert_with(Default::default);
            if listen.listen_port == 0 {
                listen.listen_port = 3240;
            }
        }
        "usbip-client" => {
            service.server = get_str(obj, "server").filter(|s| !s.is_empty());
            service.server_port = get_u16(obj, "server_port");
            service.usbip_devices = parse_usbip_devices(obj)?;
            service.detour = get_ref(obj, "detour").filter(|s| !s.is_empty());
            service.domain_resolver = opt_resolver(obj)?;
            service.dialer = parse_dialer_options(obj, "services[usbip-client]")?;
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
            service.detour = get_ref(obj, "detour").filter(|s| !s.is_empty());
            service.usages_path = get_str(obj, "usages_path").filter(|s| !s.is_empty());
        }
        _ => {}
    }
    Ok(service)
}

#[cfg(test)]
mod netns_tests {
    use super::*;

    fn namespace(ns_type: &str, tag: &str, path: Option<&str>) -> NetworkNamespace {
        NetworkNamespace {
            ns_type: ns_type.to_string(),
            tag: tag.to_string(),
            path: path.map(str::to_string),
            pid_file: None,
        }
    }

    #[test]
    fn manager_construction_validation() {
        // common/netns NewManager texts and order.
        assert_eq!(
            validate_network_namespaces_on(&[namespace("default", "", Some("/x"))], true)
                .unwrap_err(),
            "network namespace: missing tag"
        );
        assert_eq!(
            validate_network_namespaces_on(
                &[
                    namespace("unshare", "a", None),
                    namespace("default", "a", Some("/x")),
                ],
                true
            )
            .unwrap_err(),
            "network namespace: duplicated tag: a"
        );
        assert_eq!(
            validate_network_namespaces_on(&[namespace("default", "a", None)], true).unwrap_err(),
            "network namespace[a]: missing path"
        );
        assert!(validate_network_namespaces_on(
            &[
                namespace("default", "a", Some("system-name")),
                namespace("unshare", "b", None),
            ],
            true
        )
        .is_ok());
        // manager_stub.go: any declaration fails off Linux
        // (Android included), empty is fine.
        assert_eq!(
            validate_network_namespaces_on(&[namespace("unshare", "a", None)], false).unwrap_err(),
            "network namespaces are only supported on Linux"
        );
        assert!(validate_network_namespaces_on(&[], false).is_ok());
    }
}
