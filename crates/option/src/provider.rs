use crate::*;
use serde_json::{Map, Value};

#[derive(Debug, Clone)]
pub struct Provider {
    pub tag: String,
    pub kind: ProviderKind,
}

impl Provider {
    /// Official type name (`constant/provider.go`):
    /// provider/inline|local|remote[<tag>] logger (provider/*).
    pub fn type_name(&self) -> &'static str {
        match &self.kind {
            ProviderKind::Inline { .. } => "inline",
            ProviderKind::Local { .. } => "local",
            ProviderKind::Remote { .. } => "remote",
        }
    }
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
        /// option/provider.go ProviderRemoteOptions.HTTPClient:
        /// tag reference or inline client; None = route default.
        http_client: Option<HttpClientRef>,
    },
    Inline {
        outbounds: Vec<Outbound>,
        endpoints: Vec<Endpoint>,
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

/// override_dialer/override_tls/override_anytls
/// (`option/provider.go` OverrideDialerOptions/OverrideTLSOptions/
/// OverrideAnyTLSOptions), pointer semantics throughout: only
/// fields present in the override object replace node values.
/// override_tls is implemented field-wise (provider/parser/
/// parser.go overrideTLSOption). kernel_tx/kernel_rx apply to the
/// node TLS options and are honored/rejected by the transport
/// kTLS dispatch like a directly configured field.
#[derive(Debug, Clone, Default)]
pub struct ProviderOverrides {
    pub dialer_detour: Option<String>,
    pub dialer_domain_resolver: Option<DomainResolver>,
    /// override_dialer.domain_strategy (deprecated, migrated to
    /// domain resolver strategy on each node).
    pub dialer_domain_strategy: Option<String>,
    pub dialer_options: platform::DialerOptions,
    pub dialer_keys: Vec<String>,
    pub tls_enabled: Option<bool>,
    pub tls_disable_sni: Option<bool>,
    pub tls_server_name: Option<String>,
    pub tls_certificate_server_name: Option<String>,
    pub tls_insecure: Option<bool>,
    pub tls_alpn: Option<Vec<String>>,
    pub tls_min_version: Option<String>,
    pub tls_max_version: Option<String>,
    pub tls_cipher_suites: Option<Vec<String>>,
    pub tls_curve_preferences: Option<Vec<String>>,
    pub tls_certificate: Option<Vec<String>>,
    pub tls_certificate_path: Option<String>,
    pub tls_certificate_public_key_sha256: Option<Vec<String>>,
    pub tls_client_certificate: Option<Vec<String>>,
    pub tls_client_certificate_path: Option<String>,
    pub tls_client_key: Option<Vec<String>>,
    pub tls_client_key_path: Option<String>,
    pub tls_certificate_pin_sha256: Option<String>,
    /// override_tls.fragment (+ legacy record_fragment merged
    /// per option/provider.go OverrideTLSOptions unmarshal):
    /// a present pointer replaces the node's fragment method
    /// wholesale, Disabled included.
    pub tls_fragment: Option<TlsFragmentOverride>,
    pub tls_fragment_fallback_delay: Option<String>,
    pub tls_kernel_tx: Option<bool>,
    pub tls_kernel_rx: Option<bool>,
    /// override_tls.utls (OverrideUTLSOptions): field-wise merge.
    pub tls_utls: Option<UtlsOverride>,
    /// override_tls.reality (OverrideRealityOptions).
    pub tls_reality: Option<RealityOverride>,
    /// override_tls.ech (OverrideECHOptions).
    pub tls_ech: Option<EchOverride>,
    pub anytls_client_metadata: Option<String>,
    pub anytls_disable_reuse: Option<bool>,
    /// override_endpoint.on_demand (OverrideEndpointOptions).
    pub endpoint_on_demand: Option<bool>,
}

/// option/provider.go OverrideUTLSOptions (pointer fields: only set
/// fields override the node's tls.utls).
#[derive(Debug, Clone, Default)]
pub struct UtlsOverride {
    pub enabled: Option<bool>,
    pub fingerprint: Option<String>,
}

/// option/provider.go OverrideRealityOptions.
#[derive(Debug, Clone, Default)]
pub struct RealityOverride {
    pub enabled: Option<bool>,
    pub public_key: Option<String>,
    pub short_id: Option<String>,
}

/// option/provider.go OverrideECHOptions. Note it has no
/// query_server_name (that is node tls.ech only); setting it
/// in override_tls.ech is an unknown-field error, as upstream.
#[derive(Debug, Clone, Default)]
pub struct EchOverride {
    pub enabled: Option<bool>,
    pub config: Option<Vec<String>>,
    pub config_path: Option<String>,
    pub pq_signature_schemes_enabled: Option<bool>,
    pub dynamic_record_sizing_disabled: Option<bool>,
}

/// option/tls.go TLSFragment method as an override pointer
/// value ("" / "segment" / "disorder" / "record").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsFragmentOverride {
    Disabled,
    Segment,
    Disorder,
    Record,
}

/// `option/group.go` GroupCommonOption provider binding.
#[derive(Debug, Clone, Default)]
pub struct GroupProviders {
    pub providers: Vec<String>,
    pub exclude: Option<String>,
    pub include: Option<String>,
    pub use_all_providers: bool,
}

pub(crate) fn parse_group_providers(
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

pub(crate) fn parse_health_check(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<HealthCheck, ConfigError> {
    let Some(hc) = obj.get("health_check").filter(|v| !v.is_null()) else {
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

/// option/provider.go override_* subset.
pub(crate) fn parse_provider_overrides(
    obj: &Map<String, Value>,
    _what: &str,
) -> Result<ProviderOverrides, ConfigError> {
    let mut overrides = ProviderOverrides::default();
    let nonempty = |v: &Value| !v.is_null() && v != &Value::Bool(false);
    if let Some(d) = obj.get("override_dialer").filter(|v| !v.is_null()) {
        let d = obj_of(d, "override_dialer")?;
        check_keys(
            d,
            &[
                "detour",
                "bind_interface",
                "inet4_bind_address",
                "inet6_bind_address",
                "protect_path",
                "bind_address_no_port",
                "netns",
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
        if let Some(r) = d.get("domain_resolver").filter(|v| !v.is_null()) {
            overrides.dialer_domain_resolver = Some(parse_domain_resolver(r)?);
        }
        overrides.dialer_domain_strategy = legacy_domain_strategy(d)?;
        overrides.dialer_options = parse_dialer_options(d, "override_dialer")?;
        overrides.dialer_keys = d.keys().cloned().collect();
        let _ = nonempty;
    }
    if let Some(t) = obj.get("override_tls").filter(|v| !v.is_null()) {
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
        overrides.tls_enabled = get_bool_opt(t, "enabled", "override_tls")?;
        overrides.tls_disable_sni = get_bool_opt(t, "disable_sni", "override_tls")?;
        overrides.tls_server_name = get_str(t, "server_name");
        overrides.tls_certificate_server_name = get_str(t, "certificate_server_name");
        overrides.tls_insecure = get_bool_opt(t, "insecure", "override_tls")?;
        // Listable fields: presence (even empty) overrides.
        let list = |key: &str| t.get(key).map(|_| get_str_list(t, key));
        overrides.tls_alpn = list("alpn");
        overrides.tls_min_version = get_str(t, "min_version");
        overrides.tls_max_version = get_str(t, "max_version");
        for (field, value) in [
            ("min_version", &overrides.tls_min_version),
            ("max_version", &overrides.tls_max_version),
        ] {
            if let Some(value) = value {
                if !["", "1.0", "1.1", "1.2", "1.3"].contains(&value.as_str()) {
                    return Err(invalid(format!(
                        "override_tls: parse {field}: unknown TLS version: {value}"
                    )));
                }
            }
        }
        overrides.tls_cipher_suites = list("cipher_suites");
        overrides.tls_curve_preferences = list("curve_preferences");
        if let Some(curves) = &overrides.tls_curve_preferences {
            for curve in curves {
                if !["P256", "P384", "P521", "X25519", "X25519MLKEM768"]
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(curve))
                {
                    return Err(invalid(format!(
                        "override_tls: unknown curve name: {curve}"
                    )));
                }
            }
        }
        overrides.tls_certificate = list("certificate");
        overrides.tls_certificate_path = get_str(t, "certificate_path");
        overrides.tls_certificate_public_key_sha256 = list("certificate_public_key_sha256");
        overrides.tls_client_certificate = list("client_certificate");
        overrides.tls_client_certificate_path = get_str(t, "client_certificate_path");
        overrides.tls_client_key = list("client_key");
        overrides.tls_client_key_path = get_str(t, "client_key_path");
        overrides.tls_certificate_pin_sha256 = get_str(t, "certificate_pin_sha256");
        if let Some(pin) = &overrides.tls_certificate_pin_sha256 {
            if !pin.is_empty() {
                let fingerprint: String = pin.trim().chars().filter(|c| *c != ':').collect();
                if fingerprint.len() != 64 || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(invalid(
                        "override_tls: certificate_pin_sha256 must be a SHA-256 fingerprint (32 bytes)",
                    ));
                }
            }
        }
        // fragment is a TLSFragment: bool or method string;
        // legacy record_fragment merges into it exactly like
        // option/provider.go OverrideTLSOptions unmarshal +
        // option/tls.go mergeRecordFragment: record_fragment
        // true with a non-empty fragment is mutually
        // exclusive, record_fragment false alone still sets a
        // present-but-disabled fragment pointer (clearing the
        // node's method), and a present fragment pointer
        // replaces the node's method wholesale.
        match t.get("fragment") {
            Some(Value::Bool(true)) => overrides.tls_fragment = Some(TlsFragmentOverride::Segment),
            Some(Value::Bool(false)) => {
                overrides.tls_fragment = Some(TlsFragmentOverride::Disabled)
            }
            Some(Value::String(v)) => match v.as_str() {
                "" => overrides.tls_fragment = Some(TlsFragmentOverride::Disabled),
                "segment" => overrides.tls_fragment = Some(TlsFragmentOverride::Segment),
                "record" => overrides.tls_fragment = Some(TlsFragmentOverride::Record),
                "disorder" => overrides.tls_fragment = Some(TlsFragmentOverride::Disorder),
                other => {
                    return Err(invalid(format!(
                        "override_tls: unknown TLS fragment method: {other}"
                    )))
                }
            },
            Some(Value::Null) | None => {}
            Some(_) => {
                return Err(invalid(
                    "override_tls: fragment must be a boolean or method string",
                ))
            }
        }
        if let Some(record_fragment) = get_bool_opt(t, "record_fragment", "override_tls")? {
            if record_fragment {
                match overrides.tls_fragment {
                    None | Some(TlsFragmentOverride::Disabled) => {
                        overrides.tls_fragment = Some(TlsFragmentOverride::Record);
                    }
                    Some(_) => {
                        return Err(invalid(
                            "override_tls: `fragment` and `record_fragment` are mutually exclusive",
                        ));
                    }
                }
            } else if overrides.tls_fragment.is_none() {
                overrides.tls_fragment = Some(TlsFragmentOverride::Disabled);
            }
        }
        overrides.tls_fragment_fallback_delay = get_str(t, "fragment_fallback_delay");
        if let Some(delay) = &overrides.tls_fragment_fallback_delay {
            if !delay.is_empty() && parse_duration(delay).is_none() {
                return Err(invalid(format!(
                    "override_tls: invalid fragment_fallback_delay: {delay}"
                )));
            }
        }
        overrides.tls_kernel_tx = get_bool_opt(t, "kernel_tx", "override_tls")?;
        overrides.tls_kernel_rx = get_bool_opt(t, "kernel_rx", "override_tls")?;
        if let Some(u) = t.get("utls").filter(|v| !v.is_null()) {
            let u = obj_of(u, "override_tls.utls")?;
            check_keys(u, &["enabled", "fingerprint"], "override_tls.utls")?;
            let fingerprint = get_str(u, "fingerprint");
            if let Some(fp) = &fingerprint {
                // option/tls.go fingerprint enum (same list as
                // parse_tls validation).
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
                if !FINGERPRINTS.contains(&fp.as_str()) {
                    return Err(invalid(format!(
                        "override_tls.utls: unknown uTLS fingerprint: {fp}"
                    )));
                }
            }
            overrides.tls_utls = Some(UtlsOverride {
                enabled: get_bool_opt(u, "enabled", "override_tls.utls")?,
                fingerprint,
            });
        }
        if let Some(r) = t.get("reality").filter(|v| !v.is_null()) {
            let r = obj_of(r, "override_tls.reality")?;
            check_keys(
                r,
                &["enabled", "public_key", "short_id"],
                "override_tls.reality",
            )?;
            overrides.tls_reality = Some(RealityOverride {
                enabled: get_bool_opt(r, "enabled", "override_tls.reality")?,
                public_key: get_str(r, "public_key"),
                short_id: get_str(r, "short_id"),
            });
        }
        if let Some(e) = t.get("ech").filter(|v| !v.is_null()) {
            let e = obj_of(e, "override_tls.ech")?;
            check_keys(
                e,
                &[
                    "enabled",
                    "config",
                    "config_path",
                    "pq_signature_schemes_enabled",
                    "dynamic_record_sizing_disabled",
                ],
                "override_tls.ech",
            )?;
            overrides.tls_ech = Some(EchOverride {
                enabled: get_bool_opt(e, "enabled", "override_tls.ech")?,
                config: e.get("config").map(|_| get_str_list(e, "config")),
                config_path: get_str(e, "config_path"),
                pq_signature_schemes_enabled: get_bool_opt(
                    e,
                    "pq_signature_schemes_enabled",
                    "override_tls.ech",
                )?,
                dynamic_record_sizing_disabled: get_bool_opt(
                    e,
                    "dynamic_record_sizing_disabled",
                    "override_tls.ech",
                )?,
            });
        }
    }
    if let Some(a) = obj.get("override_anytls").filter(|v| !v.is_null()) {
        let a = obj_of(a, "override_anytls")?;
        check_keys(a, &["client_metadata", "disable_reuse"], "override_anytls")?;
        overrides.anytls_client_metadata = get_str(a, "client_metadata");
        overrides.anytls_disable_reuse = get_bool_opt(a, "disable_reuse", "override_anytls")?;
    }
    if let Some(e) = obj.get("override_endpoint").filter(|v| !v.is_null()) {
        let e = obj_of(e, "override_endpoint")?;
        check_keys(e, &["on_demand"], "override_endpoint")?;
        overrides.endpoint_on_demand = get_bool_opt(e, "on_demand", "override_endpoint")?;
    }
    Ok(overrides)
}

/// option/provider.go Provider{Local,Remote,Inline}Options;
/// constant/provider.go type names. Unknown type mirrors
/// option/provider.go UnmarshalJSONContext ("unknown provider type").
pub(crate) fn parse_provider(v: &Value, index: usize) -> Result<Provider, ConfigError> {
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
            let http_client = match obj.get("http_client") {
                Some(v) => parse_http_client_ref(v, "remote provider http_client")?,
                None => None,
            };
            let http_client_nonempty = http_client.as_ref().is_some_and(|c| !c.is_empty());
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
                http_client,
            }
        }
        "inline" => {
            check_keys(
                obj,
                &["type", "tag", "outbounds", "endpoints", "health_check"],
                "inline provider",
            )?;
            let mut outbounds = Vec::new();
            if let Some(items) = obj.get("outbounds").filter(|v| !v.is_null()) {
                let items = items
                    .as_array()
                    .ok_or_else(|| invalid("inline provider outbounds must be an array"))?;
                for (i, item) in items.iter().enumerate() {
                    outbounds.push(parse_outbound_tagged(item, i, false)?);
                }
            }
            // ProviderInlineOptions.Endpoints (option/provider.go).
            let mut endpoints = Vec::new();
            if let Some(items) = obj.get("endpoints").filter(|v| !v.is_null()) {
                let items = items
                    .as_array()
                    .ok_or_else(|| invalid("inline provider endpoints must be an array"))?;
                for (i, item) in items.iter().enumerate() {
                    endpoints.push(crate::endpoint::parse_endpoint(item, i)?);
                }
            }
            ProviderKind::Inline {
                outbounds,
                endpoints,
                health_check: parse_health_check(obj, "inline provider")?,
            }
        }
        other => return Err(invalid(format!("unknown provider type: {other}"))),
    };
    Ok(Provider { tag, kind })
}

/// Signed Go duration for update_interval ("-1s" disables auto-update).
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
        | OutboundKind::Tuic { detour, .. }
        | OutboundKind::Ssh { detour, .. }
        | OutboundKind::Http { detour, .. }
        | OutboundKind::Naive { detour, .. }
        | OutboundKind::Snell { detour, .. }
        | OutboundKind::Hysteria { detour, .. }
        | OutboundKind::Cns { detour, .. }
        | OutboundKind::Tor { detour, .. } => detour.as_deref(),
        _ => None,
    }
}

pub(crate) fn set_outbound_detour(kind: &mut OutboundKind, value: Option<String>) {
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
        | OutboundKind::Tuic { detour, .. }
        | OutboundKind::Ssh { detour, .. }
        | OutboundKind::Http { detour, .. }
        | OutboundKind::Naive { detour, .. }
        | OutboundKind::Snell { detour, .. }
        | OutboundKind::Hysteria { detour, .. }
        | OutboundKind::Cns { detour, .. }
        | OutboundKind::Tor { detour, .. } => *detour = value,
        _ => {}
    }
}

/// provider/parser/parser.go overrideOutbounds + overrideDialerOption +
/// overrideTLSOption (supported subset): internal detours are prefixed
/// with `<provider>/`, external detours are cleared, override detour
/// only fills an empty one.
/// Mutable domain_resolver slot of a dialer outbound, if it has
/// one (groups/block/pass/bridge do not).
pub fn outbound_domain_resolver_mut(
    kind: &mut OutboundKind,
) -> Option<&mut Option<DomainResolver>> {
    match kind {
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
        }
        | OutboundKind::Ssh {
            domain_resolver, ..
        }
        | OutboundKind::Http {
            domain_resolver, ..
        }
        | OutboundKind::Naive {
            domain_resolver, ..
        }
        | OutboundKind::Snell {
            domain_resolver, ..
        }
        | OutboundKind::Hysteria {
            domain_resolver, ..
        }
        | OutboundKind::Cns {
            domain_resolver, ..
        }
        | OutboundKind::Tor {
            domain_resolver, ..
        } => Some(domain_resolver),
        _ => None,
    }
}

pub fn apply_provider_overrides(
    outbound: &mut Outbound,
    provider_tag: &str,
    node_tags: &[String],
    overrides: &ProviderOverrides,
) {
    // override_dialer socket fields: pointer semantics, only
    // keys present in the override object replace node values.
    {
        let o = &overrides.dialer_options;
        let d = &mut outbound.dialer;
        for key in &overrides.dialer_keys {
            match key.as_str() {
                "bind_interface" => d.bind_interface = o.bind_interface.clone(),
                "inet4_bind_address" => d.inet4_bind_address = o.inet4_bind_address,
                "inet6_bind_address" => d.inet6_bind_address = o.inet6_bind_address,
                "bind_address_no_port" => d.bind_address_no_port = o.bind_address_no_port,
                "protect_path" => d.protect_path = o.protect_path.clone(),
                "routing_mark" => d.routing_mark = o.routing_mark,
                "reuse_addr" => d.reuse_addr = o.reuse_addr,
                "netns" => d.netns = o.netns.clone(),
                "connect_timeout" => d.connect_timeout = o.connect_timeout,
                "tcp_fast_open" => d.tcp_fast_open = o.tcp_fast_open,
                "tcp_multi_path" => d.tcp_multi_path = o.tcp_multi_path,
                "disable_tcp_keep_alive" => d.disable_tcp_keep_alive = o.disable_tcp_keep_alive,
                "tcp_keep_alive" => d.tcp_keep_alive = o.tcp_keep_alive,
                "tcp_keep_alive_interval" => d.tcp_keep_alive_interval = o.tcp_keep_alive_interval,
                "tcp_keep_alive_count" => d.tcp_keep_alive_count = o.tcp_keep_alive_count,
                "udp_gso" => d.udp_gso = o.udp_gso,
                "udp_fragment" => d.udp_fragment = o.udp_fragment,
                "network_strategy" => d.network_strategy = o.network_strategy.clone(),
                "network_type" => d.network_type = o.network_type.clone(),
                "fallback_network_type" => {
                    d.fallback_network_type = o.fallback_network_type.clone()
                }
                "fallback_delay" => d.fallback_delay = o.fallback_delay,
                _ => {}
            }
        }
    }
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
            }
            | OutboundKind::Ssh {
                domain_resolver, ..
            }
            | OutboundKind::Http {
                domain_resolver, ..
            }
            | OutboundKind::Naive {
                domain_resolver, ..
            }
            | OutboundKind::Snell {
                domain_resolver, ..
            }
            | OutboundKind::Hysteria {
                domain_resolver, ..
            }
            | OutboundKind::Cns {
                domain_resolver, ..
            }
            | OutboundKind::Tor {
                domain_resolver, ..
            } => *domain_resolver = Some(resolver.clone()),
            _ => {}
        }
    }
    if overrides.dialer_domain_resolver.is_none() {
        if let Some(strategy) = &overrides.dialer_domain_strategy {
            // override_dialer.domain_strategy overrides each
            // node's resolution family (creating a strategy-only
            // resolver when the node has none).
            if let Some(slot) = outbound_domain_resolver_mut(&mut outbound.kind) {
                match slot {
                    Some(resolver) => resolver.strategy = Some(strategy.clone()),
                    None => {
                        *slot = Some(DomainResolver {
                            server: None,
                            strategy: Some(strategy.clone()),
                            disable_cache: false,
                            rewrite_ttl: None,
                            timeout: None,
                            disable_optimistic_cache: false,
                            client_subnet: None,
                        });
                    }
                }
            }
        }
    }
    // provider/parser/parser.go overrideOutbounds applies
    // overrideTLSOption to http/tuic/vmess/vless/trojan/hysteria/
    // shadowtls/hysteria2/anytls/naive nodes.
    let tls_slot = match &mut outbound.kind {
        OutboundKind::Vless { tls, .. }
        | OutboundKind::Vmess { tls, .. }
        | OutboundKind::Trojan { tls, .. }
        | OutboundKind::AnyTls { tls, .. }
        | OutboundKind::ShadowTls { tls, .. }
        | OutboundKind::Hysteria2 { tls, .. }
        | OutboundKind::Tuic { tls, .. }
        | OutboundKind::Http { tls, .. }
        | OutboundKind::Naive { tls, .. }
        | OutboundKind::Hysteria { tls, .. } => Some(tls),
        _ => None,
    };
    if let Some(slot) = tls_slot {
        apply_tls_override(slot, overrides);
    }
    if let OutboundKind::AnyTls {
        client_metadata,
        disable_reuse,
        ..
    } = &mut outbound.kind
    {
        if let Some(v) = &overrides.anytls_client_metadata {
            *client_metadata = v.clone();
        }
        if let Some(v) = overrides.anytls_disable_reuse {
            *disable_reuse = v;
        }
    }
}

/// provider/parser/parser.go overrideTLSOption, field-wise
/// with pointer semantics and its cross-field clearing
/// (certificate vs certificate_path, pin vs public-key pins,
/// client cert/key vs their paths, ech config vs config_path).
/// A node without a TLS block gains one only when
/// override_tls.enabled is true; enabled=false clears the
/// block; ech/utls/reality enabled=false clears the sub-block.
fn apply_tls_override(slot: &mut Option<TlsOptions>, overrides: &ProviderOverrides) {
    if slot.is_none() {
        if overrides.tls_enabled != Some(true) {
            return;
        }
        *slot = Some(TlsOptions {
            enabled: true,
            ..Default::default()
        });
    }
    if overrides.tls_enabled == Some(false) {
        *slot = Some(TlsOptions::default());
        return;
    }
    let tls = slot.as_mut().expect("tls block present");
    if overrides.tls_enabled == Some(true) {
        tls.enabled = true;
    }
    if let Some(v) = overrides.tls_disable_sni {
        tls.disable_sni = v;
    }
    if let Some(v) = &overrides.tls_server_name {
        tls.server_name = Some(v.clone());
    }
    if let Some(v) = &overrides.tls_certificate_server_name {
        tls.certificate_server_name = v.clone();
    }
    if let Some(v) = overrides.tls_insecure {
        tls.insecure = v;
    }
    if let Some(v) = &overrides.tls_alpn {
        tls.alpn = v.clone();
    }
    if let Some(v) = &overrides.tls_min_version {
        tls.min_version = v.clone();
    }
    if let Some(v) = &overrides.tls_max_version {
        tls.max_version = v.clone();
    }
    if let Some(v) = &overrides.tls_cipher_suites {
        tls.cipher_suites = v.clone();
    }
    if let Some(v) = &overrides.tls_curve_preferences {
        tls.curve_preferences = v.clone();
    }
    if let Some(v) = &overrides.tls_certificate {
        tls.certificate = v.clone();
        if overrides.tls_certificate_path.is_none() {
            tls.certificate_path = String::new();
        }
    }
    if let Some(v) = &overrides.tls_certificate_path {
        tls.certificate_path = v.clone();
        if overrides.tls_certificate.is_none() {
            tls.certificate = Vec::new();
        }
    }
    if let Some(v) = &overrides.tls_certificate_public_key_sha256 {
        tls.certificate_public_key_sha256 = v.clone();
        tls.certificate_sha256 = Vec::new();
        if overrides.tls_certificate_pin_sha256.is_none() {
            tls.certificate_pin_sha256 = String::new();
        }
    }
    if let Some(v) = &overrides.tls_client_certificate {
        tls.client_certificate = v.clone();
        if overrides.tls_client_certificate_path.is_none() {
            tls.client_certificate_path = String::new();
        }
    }
    if let Some(v) = &overrides.tls_client_certificate_path {
        tls.client_certificate_path = v.clone();
        if overrides.tls_client_certificate.is_none() {
            tls.client_certificate = Vec::new();
        }
    }
    if let Some(v) = &overrides.tls_client_key {
        tls.client_key = v.clone();
        if overrides.tls_client_key_path.is_none() {
            tls.client_key_path = String::new();
        }
    }
    if let Some(v) = &overrides.tls_client_key_path {
        tls.client_key_path = v.clone();
        if overrides.tls_client_key.is_none() {
            tls.client_key = Vec::new();
        }
    }
    if let Some(v) = &overrides.tls_certificate_pin_sha256 {
        tls.certificate_pin_sha256 = v.clone();
        if overrides.tls_certificate_public_key_sha256.is_none() {
            tls.certificate_public_key_sha256 = Vec::new();
            tls.certificate_sha256 = Vec::new();
        }
    }
    if let Some(v) = overrides.tls_fragment {
        // Present pointer replaces the method wholesale:
        // Disabled clears all node flags, each method sets
        // exactly one.
        tls.fragment = v == TlsFragmentOverride::Segment;
        tls.record_fragment = v == TlsFragmentOverride::Record;
        tls.disorder_fragment = v == TlsFragmentOverride::Disorder;
    }
    if let Some(v) = &overrides.tls_fragment_fallback_delay {
        tls.fragment_fallback_delay = v.clone();
    }
    if let Some(v) = overrides.tls_kernel_tx {
        tls.kernel_tx = v;
    }
    if let Some(v) = overrides.tls_kernel_rx {
        tls.kernel_rx = v;
    }
    if let Some(e) = &overrides.tls_ech {
        if e.enabled == Some(false) {
            tls.ech = Some(EchOptions::default());
        } else {
            let ech = tls.ech.get_or_insert_with(EchOptions::default);
            if let Some(v) = e.enabled {
                ech.enabled = v;
            }
            if let Some(v) = &e.config {
                ech.config = v.clone();
                if e.config_path.is_none() {
                    ech.config_path = String::new();
                }
            }
            if let Some(v) = &e.config_path {
                ech.config_path = v.clone();
                if e.config.is_none() {
                    ech.config = Vec::new();
                }
            }
            if let Some(v) = e.pq_signature_schemes_enabled {
                ech.pq_signature_schemes_enabled = v;
            }
            if let Some(v) = e.dynamic_record_sizing_disabled {
                ech.dynamic_record_sizing_disabled = v;
            }
        }
    }
    if let Some(u) = &overrides.tls_utls {
        if u.enabled == Some(false) {
            tls.utls = Some(UtlsOptions::default());
        } else {
            let utls = tls.utls.get_or_insert_with(UtlsOptions::default);
            if let Some(v) = u.enabled {
                utls.enabled = v;
            }
            if let Some(v) = &u.fingerprint {
                utls.fingerprint = v.clone();
            }
        }
    }
    if let Some(r) = &overrides.tls_reality {
        if r.enabled == Some(false) {
            tls.reality = Some(RealityOptions::default());
        } else {
            let reality = tls.reality.get_or_insert_with(RealityOptions::default);
            if let Some(v) = r.enabled {
                reality.enabled = v;
            }
            if let Some(v) = &r.public_key {
                reality.public_key = v.clone();
            }
            if let Some(v) = &r.short_id {
                reality.short_id = v.clone();
            }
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

/// RewriteDetourForProviderEndpoints: same prefixing for inline
/// provider endpoints.
pub fn rewrite_inline_endpoint_detour(
    endpoint: &mut Endpoint,
    provider_tag: &str,
    node_tags: &[String],
) {
    if let Some(detour) = endpoint.detour().map(str::to_string) {
        if node_tags.contains(&detour) {
            if let Some(slot) = endpoint.detour_mut() {
                *slot = Some(format!("{provider_tag}/{detour}"));
            }
        }
    }
}

/// provider/parser/parser.go overrideEndpoints: dialer overrides
/// like outbounds, except masque/openvpn/openconnect/ikev2 client
/// endpoints preserve an external (non-provider) detour;
/// override_endpoint.on_demand replaces the client on_demand.
pub fn apply_endpoint_overrides(
    endpoint: &mut Endpoint,
    provider_tag: &str,
    node_tags: &[String],
    overrides: &ProviderOverrides,
) {
    let preserve_external = matches!(
        endpoint.kind,
        EndpointKind::MasqueClient(_)
            | EndpointKind::OpenVpnClient(_)
            | EndpointKind::OpenConnect(_)
            | EndpointKind::IkeV2Client(_)
            | EndpointKind::SstpClient(_)
    );
    // override_dialer socket fields (pointer semantics).
    {
        let o = &overrides.dialer_options;
        let d = &mut endpoint.dialer;
        for key in &overrides.dialer_keys {
            match key.as_str() {
                "bind_interface" => d.bind_interface = o.bind_interface.clone(),
                "inet4_bind_address" => d.inet4_bind_address = o.inet4_bind_address,
                "inet6_bind_address" => d.inet6_bind_address = o.inet6_bind_address,
                "bind_address_no_port" => d.bind_address_no_port = o.bind_address_no_port,
                "protect_path" => d.protect_path = o.protect_path.clone(),
                "routing_mark" => d.routing_mark = o.routing_mark,
                "reuse_addr" => d.reuse_addr = o.reuse_addr,
                "netns" => d.netns = o.netns.clone(),
                "connect_timeout" => d.connect_timeout = o.connect_timeout,
                "tcp_fast_open" => d.tcp_fast_open = o.tcp_fast_open,
                "tcp_multi_path" => d.tcp_multi_path = o.tcp_multi_path,
                "disable_tcp_keep_alive" => d.disable_tcp_keep_alive = o.disable_tcp_keep_alive,
                "tcp_keep_alive" => d.tcp_keep_alive = o.tcp_keep_alive,
                "tcp_keep_alive_interval" => d.tcp_keep_alive_interval = o.tcp_keep_alive_interval,
                "tcp_keep_alive_count" => d.tcp_keep_alive_count = o.tcp_keep_alive_count,
                "udp_gso" => d.udp_gso = o.udp_gso,
                "udp_fragment" => d.udp_fragment = o.udp_fragment,
                "network_strategy" => d.network_strategy = o.network_strategy.clone(),
                "network_type" => d.network_type = o.network_type.clone(),
                "fallback_network_type" => {
                    d.fallback_network_type = o.fallback_network_type.clone()
                }
                "fallback_delay" => d.fallback_delay = o.fallback_delay,
                _ => {}
            }
        }
    }
    if let Some(detour) = endpoint.detour().map(str::to_string) {
        if node_tags.contains(&detour) {
            if let Some(slot) = endpoint.detour_mut() {
                *slot = Some(format!("{provider_tag}/{detour}"));
            }
        } else if !preserve_external
            && detour
                .strip_prefix(&format!("{provider_tag}/"))
                .is_none_or(|rest| !node_tags.iter().any(|t| t == rest))
        {
            if let Some(slot) = endpoint.detour_mut() {
                *slot = None;
            }
        }
    }
    if endpoint.detour().is_none() {
        if let Some(detour) = &overrides.dialer_detour {
            if let Some(slot) = endpoint.detour_mut() {
                *slot = Some(detour.clone());
            }
        }
    }
    if let Some(resolver) = &overrides.dialer_domain_resolver {
        if let Some(slot) = endpoint.domain_resolver_mut() {
            *slot = Some(resolver.clone());
        }
    }
    if let Some(on_demand) = overrides.endpoint_on_demand {
        if let Some(slot) = endpoint.on_demand_mut() {
            *slot = on_demand;
        }
    }
}

pub(crate) fn base64_decode_flexible(s: &str) -> Option<Vec<u8>> {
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
/// The first parser yielding at least one node wins; parser errors
/// accumulate into the final "no servers found" error. Returned
/// nodes keep raw (possibly empty) tags; naming/filtering/
/// overrides happen in core. WireGuard/MASQUE Clash proxies and
/// sing-box `endpoints` entries come back as provider endpoints
/// (clash.go ParseClashSubscription / sing_box.go).
///
/// Deviation (explicit): SBR silently skips unknown Clash proxy
/// types; here those (and Tailscale proxies, whose tsnet runtime
/// is not ported) are skipped with a counted note instead of
/// silently. Nodes of a known type that this kernel cannot
/// build come back in `failed` (per-node update semantics,
/// adapter/provider/update.go UpdateNodes: the old node with
/// the same tag is retained, other nodes still update, and the
/// aggregated error is returned); when nothing usable remains
/// the error lists every skip/failure. In reF1nd the same
/// split happens one stage later (options parse whole-document,
/// construction fails per node in UpdateNodes); this kernel
/// validates at parse, so the per-node split is here.
pub struct SubscriptionNodes {
    pub outbounds: Vec<Outbound>,
    pub endpoints: Vec<Endpoint>,
    pub notes: Vec<String>,
    pub failed: Vec<FailedSubscriptionNode>,
}

/// One subscription node that failed to build, with its raw
/// (pre-prefix) tag so core can retain the previous node.
pub struct FailedSubscriptionNode {
    pub tag: String,
    pub error: String,
}

pub fn parse_subscription(content: &str) -> Result<Vec<Outbound>, ConfigError> {
    Ok(parse_subscription_detailed(content)?.0)
}

/// parse_subscription plus human-readable notes about skipped
/// entries (unknown/unsupported Clash types, unbuildable nodes).
/// Core logs the notes so skips are never silent. Endpoints are
/// dropped by this wrapper; use parse_subscription_nodes.
pub fn parse_subscription_detailed(
    content: &str,
) -> Result<(Vec<Outbound>, Vec<String>), ConfigError> {
    let nodes = parse_subscription_nodes(content)?;
    Ok((nodes.outbounds, nodes.notes))
}

pub fn parse_subscription_nodes(content: &str) -> Result<SubscriptionNodes, ConfigError> {
    let trimmed = content.trim();
    let mut errors: Vec<String> = Vec::new();
    match parse_box_subscription(trimmed) {
        Ok((outbounds, endpoints, failed)) if !outbounds.is_empty() || !endpoints.is_empty() => {
            return Ok(SubscriptionNodes {
                outbounds,
                endpoints,
                notes: Vec::new(),
                failed,
            })
        }
        Ok(_) => {}
        Err(e) => errors.push(e.to_string()),
    }
    match parse_clash_subscription(trimmed) {
        Ok((outbounds, endpoints, notes, failed))
            if !outbounds.is_empty() || !endpoints.is_empty() =>
        {
            return Ok(SubscriptionNodes {
                outbounds,
                endpoints,
                notes,
                failed,
            })
        }
        Ok((_, _, notes, _)) => errors.extend(notes),
        Err(e) => errors.push(e.to_string()),
    }
    match parse_sip008_subscription(trimmed) {
        Ok((nodes, failed)) if !nodes.is_empty() => {
            return Ok(SubscriptionNodes {
                outbounds: nodes,
                endpoints: Vec::new(),
                notes: Vec::new(),
                failed,
            })
        }
        Ok(_) => {}
        Err(e) => errors.push(e.to_string()),
    }
    // provider/parser/raw.go: base64-wrapped content is decoded and
    // re-parsed (box JSON first, then links).
    if let Some(decoded) = base64_decode_flexible(trimmed) {
        if let Ok(text) = String::from_utf8(decoded) {
            if text.trim() != trimmed {
                if let Ok((outbounds, endpoints, failed)) = parse_box_subscription(text.trim()) {
                    if !outbounds.is_empty() || !endpoints.is_empty() {
                        return Ok(SubscriptionNodes {
                            outbounds,
                            endpoints,
                            notes: Vec::new(),
                            failed,
                        });
                    }
                }
                if let Ok((outbounds, endpoints, notes, failed)) =
                    parse_clash_subscription(text.trim())
                {
                    if !outbounds.is_empty() || !endpoints.is_empty() {
                        return Ok(SubscriptionNodes {
                            outbounds,
                            endpoints,
                            notes,
                            failed,
                        });
                    }
                }
                if let Ok(nodes) = parse_raw_links(&text) {
                    return Ok(SubscriptionNodes {
                        outbounds: nodes,
                        endpoints: Vec::new(),
                        notes: Vec::new(),
                        failed: Vec::new(),
                    });
                }
            }
        }
    }
    match parse_raw_links(content) {
        Ok(nodes) => Ok(SubscriptionNodes {
            outbounds: nodes,
            endpoints: Vec::new(),
            notes: Vec::new(),
            failed: Vec::new(),
        }),
        Err(e) => {
            errors.push(e.to_string());
            Err(invalid(format!("no servers found: {}", errors.join("; "))))
        }
    }
}

/// provider/parser/sip008.go ParseSIP008Subscription: Shadowsocks
/// SIP008 document {version, servers:[{id, remarks, server,
/// server_port, password, method, plugin, plugin_opts}]}. Tag is
/// remarks; id is unused. A document without servers yields no
/// nodes (the next parser is tried), malformed JSON is an error
/// only when it looks like a SIP008 document (servers/version),
/// matching the parser-chain fallthrough for other formats.
pub(crate) fn parse_sip008_subscription(
    content: &str,
) -> Result<(Vec<Outbound>, Vec<FailedSubscriptionNode>), ConfigError> {
    let value: Value = match serde_json::from_str(content) {
        Ok(v) => v,
        Err(_) => return Ok((Vec::new(), Vec::new())),
    };
    let Some(obj) = value.as_object() else {
        return Ok((Vec::new(), Vec::new()));
    };
    if !obj.contains_key("servers") && !obj.contains_key("version") {
        return Ok((Vec::new(), Vec::new()));
    }
    let servers = obj
        .get("servers")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("parse SIP008 document: servers must be an array"))?;
    let mut nodes = Vec::new();
    let mut failed = Vec::new();
    for (i, server) in servers.iter().enumerate() {
        let Some(server) = server.as_object() else {
            failed.push(FailedSubscriptionNode {
                tag: String::new(),
                error: format!("sip008 server {i}: not an object"),
            });
            continue;
        };
        let mut node = Map::new();
        node.insert("type".into(), Value::String("shadowsocks".into()));
        node.insert(
            "tag".into(),
            Value::String(get_str(server, "remarks").unwrap_or_default()),
        );
        if let Some(v) = get_str(server, "server") {
            node.insert("server".into(), Value::String(v));
        }
        if let Some(v) = server.get("server_port") {
            node.insert("server_port".into(), v.clone());
        }
        if let Some(v) = get_str(server, "password") {
            node.insert("password".into(), Value::String(v));
        }
        if let Some(v) = get_str(server, "method") {
            node.insert("method".into(), Value::String(v));
        }
        // sip008.go always sets Plugin/PluginOptions; empty plugin
        // is fine, a real plugin errors explicitly in outbound
        // parsing (plugin unimplemented), per node.
        if let Some(v) = get_str(server, "plugin").filter(|v| !v.is_empty()) {
            node.insert("plugin".into(), Value::String(v));
        }
        if let Some(v) = get_str(server, "plugin_opts").filter(|v| !v.is_empty()) {
            node.insert("plugin_opts".into(), Value::String(v));
        }
        match parse_outbound_tagged(&Value::Object(node), i, false) {
            Ok(node) => nodes.push(node),
            Err(e) => failed.push(FailedSubscriptionNode {
                tag: get_str(server, "remarks").unwrap_or_default(),
                error: format!(
                    "sip008 server {}: {e}",
                    get_str(server, "remarks").unwrap_or_else(|| i.to_string())
                ),
            }),
        }
    }
    if nodes.is_empty() && !failed.is_empty() {
        return Err(invalid(
            failed
                .iter()
                .map(|f| f.error.as_str())
                .collect::<Vec<_>>()
                .join("; "),
        ));
    }
    Ok((nodes, failed))
}

// ---- Clash YAML (provider/parser/clash.go) ----
//
// YAML library choice: serde_yaml 0.9 (Value API + apply_merge for
// anchors/merge keys, mirroring gopkg.in/yaml.v3 decode in SBR).
// Upstream serde_yaml is deprecated but pinned in Cargo.lock and
// used only to parse untrusted subscription YAML into a Value tree;
// each proxy is then converted to the equivalent sing-box JSON
// outbound (the clash.go Build() mapping) and validated by the
// normal outbound parser, so unimplemented features (ss plugin,
// hy2 port hopping, dialer tfo/...) error explicitly per node.

type YMap = serde_yaml::Mapping;

fn y_get<'a>(map: &'a YMap, key: &str) -> Option<&'a serde_yaml::Value> {
    map.get(serde_yaml::Value::String(key.to_string()))
}

/// yaml.v3 decoding a scalar into a Go string keeps the literal
/// text (numeric passwords/names in Clash YAML are common).
fn y_scalar(value: &serde_yaml::Value) -> Option<String> {
    match value {
        serde_yaml::Value::String(s) => Some(s.clone()),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        serde_yaml::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn y_str(map: &YMap, key: &str) -> Option<String> {
    y_get(map, key).and_then(y_scalar)
}

fn y_bool(map: &YMap, key: &str) -> bool {
    match y_get(map, key) {
        Some(serde_yaml::Value::Bool(b)) => *b,
        Some(v) => y_scalar(v).is_some_and(|s| s == "true"),
        None => false,
    }
}

fn y_i64(map: &YMap, key: &str) -> i64 {
    match y_get(map, key) {
        Some(serde_yaml::Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(v) => y_scalar(v).and_then(|s| s.parse().ok()).unwrap_or(0),
        None => 0,
    }
}

fn y_str_list(map: &YMap, key: &str) -> Vec<String> {
    match y_get(map, key) {
        Some(serde_yaml::Value::Sequence(items)) => items.iter().filter_map(y_scalar).collect(),
        Some(v) => y_scalar(v).into_iter().collect(),
        None => Vec::new(),
    }
}

fn y_map<'a>(map: &'a YMap, key: &str) -> Option<&'a YMap> {
    y_get(map, key).and_then(|v| v.as_mapping())
}

/// Insert a non-empty string field into the sing-box JSON node.
fn set_str(node: &mut Map<String, Value>, key: &str, value: Option<String>) {
    if let Some(value) = value.filter(|v| !v.is_empty()) {
        node.insert(key.into(), Value::String(value));
    }
}

/// clashNetworks / clashSnellNetworks: udp=false restricts to tcp.
fn set_network(node: &mut Map<String, Value>, proxy: &YMap) {
    if !y_bool(proxy, "udp") {
        node.insert(
            "network".into(),
            Value::Array(vec![Value::String("tcp".into())]),
        );
    }
}

/// DialerOptions.Build: dialer-proxy -> detour, tfo/mptcp/
/// interface-name/routing-mark -> dialer fields (unimplemented
/// ones error explicitly in outbound parsing when set).
fn set_dialer(node: &mut Map<String, Value>, proxy: &YMap, tfo_override: Option<bool>) {
    set_str(node, "detour", y_str(proxy, "dialer-proxy"));
    if tfo_override.unwrap_or_else(|| y_bool(proxy, "tfo")) {
        node.insert("tcp_fast_open".into(), Value::Bool(true));
    }
    if y_bool(proxy, "mptcp") {
        node.insert("tcp_multi_path".into(), Value::Bool(true));
    }
    set_str(node, "bind_interface", y_str(proxy, "interface-name"));
    let mark = y_i64(proxy, "routing-mark");
    if mark != 0 {
        node.insert("routing_mark".into(), Value::from(mark));
    }
}

/// clashSpeedToIntMbps: bare integer is already Mbps, otherwise a
/// network-bytes rate converted bytes/s -> Mbps.
fn clash_speed_mbps(speed: &str) -> i64 {
    if speed.is_empty() {
        return 0;
    }
    if let Ok(n) = speed.parse::<i64>() {
        return n;
    }
    match parse_network_bytes(&Value::String(speed.to_string())) {
        Some(bytes) => (bytes / 1_000_000 * 8) as i64,
        None => 0,
    }
}

/// clashPorts: "20000-30000,30001/30002" -> ["20000:30000", ...].
fn clash_ports(ports: &str) -> Vec<String> {
    if ports.is_empty() {
        return Vec::new();
    }
    ports
        .replace('/', ",")
        .split(',')
        .filter(|p| !p.is_empty())
        .map(|p| p.replacen('-', ":", 1))
        .collect()
}

/// Hex SHA256 (Clash fingerprint) -> base64 pin for
/// tls.certificate_sha256 (SBR maps it to certificate_pin_sha256,
/// which this kernel models as certificate_sha256 pins).
fn hex_pin_to_base64(hex: &str) -> Option<String> {
    let hex: String = hex
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = Vec::with_capacity(32);
    for i in (0..64).step_by(2) {
        bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    Some(base64_encode(&bytes))
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// TLSOptions.Build + clashTLSOptions: TLS block exists only when
/// tls is true (forced for trojan/hysteria/hysteria2/tuic/anytls);
/// empty SNI falls back to the server. `sni_override` carries the
/// vmess/vless servername replacement (clash.go sets SNI =
/// ServerName unconditionally, discarding the sni field).
fn clash_tls(
    proxy: &YMap,
    server: &str,
    force: bool,
    sni_override: Option<Option<String>>,
) -> Result<Option<Map<String, Value>>, ConfigError> {
    if !force && !y_bool(proxy, "tls") {
        return Ok(None);
    }
    let mut tls = Map::new();
    tls.insert("enabled".into(), Value::Bool(true));
    let sni = match sni_override {
        Some(servername) => servername.unwrap_or_default(),
        None => y_str(proxy, "sni").unwrap_or_default(),
    };
    let sni = if sni.is_empty() {
        server.to_string()
    } else {
        sni
    };
    set_str(&mut tls, "server_name", Some(sni));
    if y_bool(proxy, "skip-cert-verify") {
        tls.insert("insecure".into(), Value::Bool(true));
    }
    if let Some(fingerprint) = y_str(proxy, "fingerprint").filter(|v| !v.is_empty()) {
        let pin = hex_pin_to_base64(&fingerprint).ok_or_else(|| {
            invalid(format!(
                "clash fingerprint is not a hex SHA256 pin: {fingerprint}"
            ))
        })?;
        tls.insert(
            "certificate_sha256".into(),
            Value::Array(vec![Value::String(pin)]),
        );
    }
    let alpn = y_str_list(proxy, "alpn");
    if !alpn.is_empty() {
        tls.insert(
            "alpn".into(),
            Value::Array(alpn.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(fp) = y_str(proxy, "client-fingerprint").filter(|v| !v.is_empty()) {
        // clashClientFingerprint.
        let mut utls = Map::new();
        utls.insert("enabled".into(), Value::Bool(true));
        utls.insert("fingerprint".into(), Value::String(fp));
        tls.insert("utls".into(), Value::Object(utls));
    }
    set_str(&mut tls, "certificate_path", y_str(proxy, "ca"));
    if let Some(ca) = y_str(proxy, "ca-str") {
        let lines: Vec<Value> = ca
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| Value::String(l.to_string()))
            .collect();
        if !lines.is_empty() {
            tls.insert("certificate".into(), Value::Array(lines));
        }
    }
    if let Some(ech_opts) = y_map(proxy, "ech-opts") {
        // ECHOptions.Build: config is base64 of PEM-ish lines.
        let config = y_str(ech_opts, "config").unwrap_or_default();
        let decoded = base64_decode_flexible(&config)
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| invalid("clash ech-opts.config is not valid base64"))?;
        let mut ech = Map::new();
        ech.insert("enabled".into(), Value::Bool(y_bool(ech_opts, "enable")));
        ech.insert(
            "config".into(),
            Value::Array(
                decoded
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| Value::String(l.to_string()))
                    .collect(),
            ),
        );
        tls.insert("ech".into(), Value::Object(ech));
    }
    if let Some(reality_opts) = y_map(proxy, "reality-opts") {
        // RealityOptions.Build: presence enables reality.
        let mut reality = Map::new();
        reality.insert("enabled".into(), Value::Bool(true));
        set_str(
            &mut reality,
            "public_key",
            y_str(reality_opts, "public-key"),
        );
        set_str(&mut reality, "short_id", y_str(reality_opts, "short-id"));
        tls.insert("reality".into(), Value::Object(reality));
    }
    if y_bool(proxy, "kernel-tx") {
        tls.insert("kernel_tx".into(), Value::Bool(true));
    }
    if y_bool(proxy, "kernel-rx") {
        tls.insert("kernel_rx".into(), Value::Bool(true));
    }
    Ok(Some(tls))
}

fn set_tls(
    node: &mut Map<String, Value>,
    proxy: &YMap,
    server: &str,
    force: bool,
    sni_override: Option<Option<String>>,
) -> Result<(), ConfigError> {
    if let Some(tls) = clash_tls(proxy, server, force, sni_override)? {
        node.insert("tls".into(), Value::Object(tls));
    }
    Ok(())
}

/// MuxOptions.Build (smux).
fn clash_mux(proxy: &YMap) -> Option<Map<String, Value>> {
    let mux = y_map(proxy, "smux")?;
    let mut out = Map::new();
    out.insert("enabled".into(), Value::Bool(y_bool(mux, "enabled")));
    set_str(&mut out, "protocol", y_str(mux, "protocol"));
    for (yaml_key, json_key) in [
        ("max-connections", "max_connections"),
        ("min-streams", "min_streams"),
        ("max-streams", "max_streams"),
    ] {
        let v = y_i64(mux, yaml_key);
        if v != 0 {
            out.insert(json_key.into(), Value::from(v));
        }
    }
    if y_bool(mux, "padding") {
        out.insert("padding".into(), Value::Bool(true));
    }
    if let Some(brutal) = y_map(mux, "brutal-opts") {
        let mut b = Map::new();
        b.insert("enabled".into(), Value::Bool(y_bool(brutal, "enabled")));
        b.insert(
            "up_mbps".into(),
            Value::from(clash_speed_mbps(&y_str(brutal, "up").unwrap_or_default())),
        );
        b.insert(
            "down_mbps".into(),
            Value::from(clash_speed_mbps(&y_str(brutal, "down").unwrap_or_default())),
        );
        out.insert("brutal".into(), Value::Object(b));
    }
    Some(out)
}

fn set_mux(node: &mut Map<String, Value>, proxy: &YMap) {
    if let Some(mux) = clash_mux(proxy) {
        node.insert("multiplex".into(), Value::Object(mux));
    }
}

fn clash_headers(headers: Option<&YMap>) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(headers) = headers {
        for (k, v) in headers {
            let value = match v {
                serde_yaml::Value::Sequence(items) => items.first().and_then(y_scalar),
                _ => y_scalar(v),
            };
            if let (Some(k), Some(v)) = (y_scalar(k), value) {
                out.insert(k, Value::String(v));
            }
        }
    }
    out
}

/// clashTransport: network http/h2/grpc/ws; anything else (incl.
/// empty/tcp) is no transport.
fn clash_transport(proxy: &YMap) -> Option<Map<String, Value>> {
    let network = y_str(proxy, "network").unwrap_or_default();
    let mut tr = Map::new();
    match network.as_str() {
        "http" => {
            tr.insert("type".into(), Value::String("http".into()));
            if let Some(opts) = y_map(proxy, "http-opts") {
                set_str(&mut tr, "method", y_str(opts, "method"));
                // clashStringList: first path only.
                set_str(&mut tr, "path", y_str_list(opts, "path").into_iter().next());
                let headers = clash_headers(y_map(opts, "headers"));
                if !headers.is_empty() {
                    tr.insert("headers".into(), Value::Object(headers));
                }
            }
        }
        "h2" => {
            tr.insert("type".into(), Value::String("http".into()));
            if let Some(opts) = y_map(proxy, "h2-opts") {
                set_str(&mut tr, "path", y_str(opts, "path"));
                let host = y_str_list(opts, "host");
                if !host.is_empty() {
                    tr.insert(
                        "host".into(),
                        Value::Array(host.into_iter().map(Value::String).collect()),
                    );
                }
            }
        }
        "grpc" => {
            tr.insert("type".into(), Value::String("grpc".into()));
            if let Some(opts) = y_map(proxy, "grpc-opts") {
                set_str(&mut tr, "service_name", y_str(opts, "grpc-service-name"));
            }
        }
        "ws" => {
            let opts = y_map(proxy, "ws-opts");
            let headers = clash_headers(opts.and_then(|o| y_map(o, "headers")));
            if opts.is_some_and(|o| y_bool(o, "v2ray-http-upgrade")) {
                tr.insert("type".into(), Value::String("httpupgrade".into()));
                if let Some(host) = headers.get("Host").and_then(Value::as_str) {
                    tr.insert("host".into(), Value::String(host.to_string()));
                }
                if let Some(opts) = opts {
                    set_str(&mut tr, "path", y_str(opts, "path"));
                }
            } else {
                tr.insert("type".into(), Value::String("ws".into()));
                if let Some(opts) = opts {
                    set_str(&mut tr, "path", y_str(opts, "path"));
                    let max_early = y_i64(opts, "max-early-data");
                    if max_early != 0 {
                        tr.insert("max_early_data".into(), Value::from(max_early));
                    }
                    // mihomo ws-opts: early data rides
                    // Sec-WebSocket-Protocol unless
                    // early-data-header-name overrides it;
                    // sing-box's empty name means path-suffix,
                    // so name the header explicitly here.
                    let early_header = y_str(opts, "early-data-header-name")
                        .or_else(|| (max_early != 0).then(|| "Sec-WebSocket-Protocol".to_string()));
                    set_str(&mut tr, "early_data_header_name", early_header);
                }
            }
            if !headers.is_empty() {
                tr.insert("headers".into(), Value::Object(headers));
            }
        }
        _ => return None,
    }
    Some(tr)
}

fn set_transport(node: &mut Map<String, Value>, proxy: &YMap) {
    if let Some(tr) = clash_transport(proxy) {
        node.insert("transport".into(), Value::Object(tr));
    }
}

/// Convert one Clash proxy mapping to a sing-box JSON outbound,
/// mirroring the clash.go Build() of its type. Ok(None) = skipped
/// (unknown type / provider endpoint type).
fn clash_proxy_to_json(proxy: &YMap) -> Result<Option<Map<String, Value>>, ConfigError> {
    let name = y_str(proxy, "name").unwrap_or_default();
    let ty = y_str(proxy, "type").unwrap_or_default();
    let server = y_str(proxy, "server").unwrap_or_default();
    let port = y_i64(proxy, "port");
    let mut node = Map::new();
    node.insert("tag".into(), Value::String(name));
    let base = |node: &mut Map<String, Value>, sing_type: &str| {
        node.insert("type".into(), Value::String(sing_type.into()));
        set_str(node, "server", Some(server.clone()));
        if port != 0 {
            node.insert("server_port".into(), Value::from(port));
        }
    };
    match ty.as_str() {
        "ss" => {
            base(&mut node, "shadowsocks");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "password", y_str(proxy, "password"));
            let cipher = y_str(proxy, "cipher").unwrap_or_default();
            // clashShadowsocksCipher: dummy -> none.
            node.insert(
                "method".into(),
                Value::String(if cipher == "dummy" {
                    "none".into()
                } else {
                    cipher
                }),
            );
            let plugin = y_str(proxy, "plugin").unwrap_or_default();
            if !plugin.is_empty() {
                // clashPluginName/clashPluginOptions.
                node.insert(
                    "plugin".into(),
                    Value::String(if plugin == "obfs" {
                        "obfs-local".into()
                    } else {
                        plugin.clone()
                    }),
                );
                let opts = y_map(proxy, "plugin-opts");
                let opt = |key: &str| opts.and_then(|o| y_str(o, key)).unwrap_or_default();
                let mut parts: Vec<String> = Vec::new();
                let mut push = |key: &str, value: String| {
                    if !value.is_empty() {
                        parts.push(format!("{key}={value}"));
                    }
                };
                match plugin.as_str() {
                    "obfs" => {
                        push("obfs", opt("mode"));
                        push("obfs-host", opt("host"));
                    }
                    "v2ray-plugin" => {
                        push("mode", opt("mode"));
                        push("tls", opt("tls"));
                        push("host", opt("host"));
                        push("path", opt("path"));
                    }
                    _ => {}
                }
                if !parts.is_empty() {
                    node.insert("plugin_opts".into(), Value::String(parts.join(";")));
                }
            }
            if y_bool(proxy, "udp-over-tcp") {
                let mut uot = Map::new();
                uot.insert("enabled".into(), Value::Bool(true));
                let version = y_i64(proxy, "udp-over-tcp-version");
                if version != 0 {
                    uot.insert("version".into(), Value::from(version));
                }
                node.insert("udp_over_tcp".into(), Value::Object(uot));
            }
            set_network(&mut node, proxy);
            set_mux(&mut node, proxy);
        }
        "tuic" => {
            base(&mut node, "tuic");
            // TuicOption.Build: ip replaces server, fast-open -> tfo.
            if let Some(ip) = y_str(proxy, "ip").filter(|v| !v.is_empty()) {
                node.insert("server".into(), Value::String(ip));
            }
            set_dialer(&mut node, proxy, Some(y_bool(proxy, "fast-open")));
            set_str(&mut node, "uuid", y_str(proxy, "uuid"));
            set_str(&mut node, "password", y_str(proxy, "password"));
            set_str(
                &mut node,
                "congestion_control",
                y_str(proxy, "congestion-controller"),
            );
            set_str(&mut node, "udp_relay_mode", y_str(proxy, "udp-relay-mode"));
            if y_bool(proxy, "udp-over-stream") {
                node.insert("udp_over_stream".into(), Value::Bool(true));
            }
            if y_bool(proxy, "reduce-rtt") {
                node.insert("zero_rtt_handshake".into(), Value::Bool(true));
            }
            // Deviation: SBR casts the clash seconds int straight
            // to time.Duration (nanoseconds); convert as seconds.
            let heartbeat = y_i64(proxy, "heartbeat-interval");
            if heartbeat != 0 {
                node.insert("heartbeat".into(), Value::String(format!("{heartbeat}s")));
            }
            if y_bool(proxy, "disable-mtu-discovery") {
                node.insert("disable_path_mtu_discovery".into(), Value::Bool(true));
            }
            set_tls(&mut node, proxy, &server, true, None)?;
            if y_bool(proxy, "disable-sni") {
                if let Some(Value::Object(tls)) = node.get_mut("tls") {
                    tls.insert("disable_sni".into(), Value::Bool(true));
                }
            }
        }
        "vmess" => {
            base(&mut node, "vmess");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "uuid", y_str(proxy, "uuid"));
            let cipher = y_str(proxy, "cipher").unwrap_or_default();
            // VmessOption.Build auto resolution (clash_vmess_test.go):
            // aes-128-gcm on amd64/arm64/s390x, else chacha20-poly1305.
            let security = if cipher == "auto" {
                if cfg!(any(
                    target_arch = "x86_64",
                    target_arch = "aarch64",
                    target_arch = "s390x"
                )) {
                    "aes-128-gcm"
                } else {
                    "chacha20-poly1305"
                }
                .to_string()
            } else {
                cipher
            };
            set_str(&mut node, "security", Some(security));
            let alter_id = y_i64(proxy, "alterId");
            if alter_id != 0 {
                node.insert("alter_id".into(), Value::from(alter_id));
            }
            if y_bool(proxy, "global-padding") {
                node.insert("global_padding".into(), Value::Bool(true));
            }
            if y_bool(proxy, "authenticated-length") {
                node.insert("authenticated_length".into(), Value::Bool(true));
            }
            let mut packet_encoding = y_str(proxy, "packet-encoding").unwrap_or_default();
            match packet_encoding.as_str() {
                "" => {
                    if y_bool(proxy, "xudp") {
                        packet_encoding = "xudp".into();
                    } else if y_bool(proxy, "packet-addr") {
                        packet_encoding = "packetaddr".into();
                    }
                }
                "packet" => packet_encoding = "packetaddr".into(),
                _ => {}
            }
            set_str(&mut node, "packet_encoding", Some(packet_encoding));
            set_network(&mut node, proxy);
            set_tls(
                &mut node,
                proxy,
                &server,
                false,
                Some(y_str(proxy, "servername")),
            )?;
            set_mux(&mut node, proxy);
            set_transport(&mut node, proxy);
        }
        "vless" => {
            base(&mut node, "vless");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "uuid", y_str(proxy, "uuid"));
            set_str(&mut node, "flow", y_str(proxy, "flow"));
            let mut packet_encoding = y_str(proxy, "packet-encoding").unwrap_or_default();
            match packet_encoding.as_str() {
                "" => {
                    packet_encoding = if y_bool(proxy, "packet-addr") {
                        "packetaddr".into()
                    } else {
                        "xudp".into()
                    };
                }
                "packet" => packet_encoding = "packetaddr".into(),
                _ => {}
            }
            node.insert("packet_encoding".into(), Value::String(packet_encoding));
            set_network(&mut node, proxy);
            set_tls(
                &mut node,
                proxy,
                &server,
                false,
                Some(y_str(proxy, "servername")),
            )?;
            set_mux(&mut node, proxy);
            set_transport(&mut node, proxy);
        }
        "socks5" => {
            base(&mut node, "socks");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "username", y_str(proxy, "username"));
            set_str(&mut node, "password", y_str(proxy, "password"));
            set_network(&mut node, proxy);
        }
        "http" => {
            base(&mut node, "http");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "username", y_str(proxy, "username"));
            set_str(&mut node, "password", y_str(proxy, "password"));
            let headers = clash_headers(y_map(proxy, "headers"));
            if !headers.is_empty() {
                node.insert("headers".into(), Value::Object(headers));
            }
            set_tls(&mut node, proxy, &server, false, None)?;
        }
        "trojan" => {
            base(&mut node, "trojan");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "password", y_str(proxy, "password"));
            set_network(&mut node, proxy);
            set_tls(&mut node, proxy, &server, true, None)?;
            set_mux(&mut node, proxy);
            set_transport(&mut node, proxy);
        }
        "hysteria" => {
            base(&mut node, "hysteria");
            set_dialer(&mut node, proxy, Some(y_bool(proxy, "fast-open")));
            let ports = clash_ports(&y_str(proxy, "ports").unwrap_or_default());
            if !ports.is_empty() {
                node.insert(
                    "server_ports".into(),
                    Value::Array(ports.into_iter().map(Value::String).collect()),
                );
            }
            // Deviation: hop-interval seconds (see tuic heartbeat).
            let hop = y_i64(proxy, "hop-interval");
            if hop != 0 {
                node.insert("hop_interval".into(), Value::String(format!("{hop}s")));
            }
            // clashSpeedToNetworkBytes: bare int is Mbps.
            for (yaml_key, mbps_yaml, json_key, json_mbps) in [
                ("up", "up-speed", "up", "up_mbps"),
                ("down", "down-speed", "down", "down_mbps"),
            ] {
                let speed = y_str(proxy, yaml_key).unwrap_or_default();
                if let Ok(n) = speed.parse::<i64>() {
                    if n != 0 {
                        node.insert(json_mbps.into(), Value::from(n));
                    }
                } else if !speed.is_empty() {
                    node.insert(json_key.into(), Value::String(speed));
                }
                let mbps = y_i64(proxy, mbps_yaml);
                if mbps != 0 {
                    node.insert(json_mbps.into(), Value::from(mbps));
                }
            }
            set_str(&mut node, "obfs", y_str(proxy, "obfs"));
            // Auth []byte(auth) is base64 in JSON; auth_str is plain.
            if let Some(auth) = y_str(proxy, "auth").filter(|v| !v.is_empty()) {
                node.insert("auth".into(), Value::String(base64_encode(auth.as_bytes())));
            }
            set_str(&mut node, "auth_str", y_str(proxy, "auth-str"));
            let recv_conn = y_i64(proxy, "recv-window-conn");
            if recv_conn != 0 {
                node.insert("recv_window_conn".into(), Value::from(recv_conn));
            }
            let recv = y_i64(proxy, "recv-window");
            if recv != 0 {
                node.insert("recv_window".into(), Value::from(recv));
            }
            if y_bool(proxy, "disable-mtu-discovery") {
                node.insert("disable_mtu_discovery".into(), Value::Bool(true));
            }
            set_tls(&mut node, proxy, &server, true, None)?;
        }
        "hysteria2" => {
            base(&mut node, "hysteria2");
            set_dialer(&mut node, proxy, None);
            let ports = clash_ports(&y_str(proxy, "ports").unwrap_or_default());
            if !ports.is_empty() {
                node.insert(
                    "server_ports".into(),
                    Value::Array(ports.into_iter().map(Value::String).collect()),
                );
            }
            let hop = y_i64(proxy, "hop-interval");
            if hop != 0 {
                node.insert("hop_interval".into(), Value::String(format!("{hop}s")));
            }
            let up = clash_speed_mbps(&y_str(proxy, "up").unwrap_or_default());
            if up != 0 {
                node.insert("up_mbps".into(), Value::from(up));
            }
            let down = clash_speed_mbps(&y_str(proxy, "down").unwrap_or_default());
            if down != 0 {
                node.insert("down_mbps".into(), Value::from(down));
            }
            if let Some(obfs) = y_str(proxy, "obfs").filter(|v| !v.is_empty()) {
                let mut o = Map::new();
                o.insert("type".into(), Value::String(obfs));
                set_str(&mut o, "password", y_str(proxy, "obfs-password"));
                node.insert("obfs".into(), Value::Object(o));
            }
            set_str(&mut node, "password", y_str(proxy, "password"));
            set_tls(&mut node, proxy, &server, true, None)?;
        }
        "ssh" => {
            base(&mut node, "ssh");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "user", y_str(proxy, "username"));
            set_str(&mut node, "password", y_str(proxy, "password"));
            if let Some(key) = y_str(proxy, "private-key").filter(|v| !v.is_empty()) {
                if key.contains("PRIVATE KEY") {
                    node.insert(
                        "private_key".into(),
                        Value::Array(
                            key.lines()
                                .filter(|l| !l.trim().is_empty())
                                .map(|l| Value::String(l.to_string()))
                                .collect(),
                        ),
                    );
                } else {
                    node.insert("private_key_path".into(), Value::String(key));
                }
            }
            set_str(
                &mut node,
                "private_key_passphrase",
                y_str(proxy, "private-key-passphrase"),
            );
            let host_key = y_str_list(proxy, "host-key");
            if !host_key.is_empty() {
                node.insert(
                    "host_key".into(),
                    Value::Array(host_key.into_iter().map(Value::String).collect()),
                );
            }
            let algorithms = y_str_list(proxy, "host-key-algorithms");
            if !algorithms.is_empty() {
                node.insert(
                    "host_key_algorithms".into(),
                    Value::Array(algorithms.into_iter().map(Value::String).collect()),
                );
            }
        }
        "snell" => {
            base(&mut node, "snell");
            set_dialer(&mut node, proxy, None);
            let version = y_i64(proxy, "version");
            if version != 0 {
                node.insert("version".into(), Value::from(version));
            }
            set_str(&mut node, "psk", y_str(proxy, "psk"));
            if y_bool(proxy, "reuse") {
                node.insert("reuse".into(), Value::Bool(true));
            }
            if let Some(opts) = y_map(proxy, "obfs-opts") {
                set_str(&mut node, "obfs_mode", y_str(opts, "mode"));
                set_str(&mut node, "obfs_host", y_str(opts, "host"));
            }
            set_network(&mut node, proxy);
        }
        "anytls" => {
            base(&mut node, "anytls");
            if y_bool(proxy, "disable-reuse") {
                node.insert("disable_reuse".into(), Value::Bool(true));
            }
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "password", y_str(proxy, "password"));
            // Deviation: idle intervals are clash seconds (see tuic).
            let check = y_i64(proxy, "idle-session-check-interval");
            if check != 0 {
                node.insert(
                    "idle_session_check_interval".into(),
                    Value::String(format!("{check}s")),
                );
            }
            let timeout = y_i64(proxy, "idle-session-timeout");
            if timeout != 0 {
                node.insert(
                    "idle_session_timeout".into(),
                    Value::String(format!("{timeout}s")),
                );
            }
            let min_idle = y_i64(proxy, "min-idle-session");
            if min_idle != 0 {
                node.insert("min_idle_session".into(), Value::from(min_idle));
            }
            set_tls(&mut node, proxy, &server, true, None)?;
        }
        // Endpoint types are converted by clash_endpoint_to_json
        // in parse_clash_subscription, never as outbounds.
        "wireguard" | "tailscale" | "masque" => return Ok(None),
        _ => return Ok(None),
    }
    Ok(Some(node))
}

/// clash.go ClashWireGuardOption.Build: ip/ipv6 -> address
/// prefixes (/32, /128 appended when bare, unparseable dropped),
/// peers list or the inline peer, persistent-keepalive applies to
/// every peer. amnezia-wg-option drops the endpoint in SBR
/// (ParseClashSubscription); here that is a counted skip reason.
fn clash_wireguard_to_json(proxy: &YMap) -> Result<Map<String, Value>, String> {
    if y_get(proxy, "amnezia-wg-option").is_some() {
        return Err("amnezia-wg-option wireguard endpoint skipped (SBR drops it)".into());
    }
    let mut node = Map::new();
    node.insert("type".into(), Value::String("wireguard".into()));
    node.insert(
        "tag".into(),
        Value::String(y_str(proxy, "name").unwrap_or_default()),
    );
    set_dialer(&mut node, proxy, None);
    let mut address: Vec<Value> = Vec::new();
    for (key, suffix) in [("ip", "/32"), ("ipv6", "/128")] {
        if let Some(raw) = y_str(proxy, key).filter(|v| !v.is_empty()) {
            let prefix = if raw.contains('/') {
                raw
            } else {
                format!("{raw}{suffix}")
            };
            if prefix.parse::<std::net::IpAddr>().is_ok()
                || prefix.split_once('/').is_some_and(|(ip, bits)| {
                    ip.parse::<std::net::IpAddr>().is_ok() && bits.parse::<u8>().is_ok()
                })
            {
                address.push(Value::String(prefix));
            }
        }
    }
    if !address.is_empty() {
        node.insert("address".into(), Value::Array(address));
    }
    set_str(&mut node, "private_key", y_str(proxy, "private-key"));
    let mtu = y_i64(proxy, "mtu");
    if mtu != 0 {
        node.insert("mtu".into(), Value::from(mtu));
    }
    let workers = y_i64(proxy, "workers");
    if workers != 0 {
        node.insert("workers".into(), Value::from(workers));
    }
    let keepalive = y_i64(proxy, "persistent-keepalive");
    let peer_json = |peer: &YMap| {
        let mut out = Map::new();
        set_str(&mut out, "address", y_str(peer, "server"));
        let port = y_i64(peer, "port");
        if port != 0 {
            out.insert("port".into(), Value::from(port));
        }
        set_str(&mut out, "public_key", y_str(peer, "public-key"));
        set_str(&mut out, "pre_shared_key", y_str(peer, "pre-shared-key"));
        let allowed: Vec<Value> = y_str_list(peer, "allowed-ips")
            .into_iter()
            .filter(|ip| {
                ip.split_once('/').is_some_and(|(addr, bits)| {
                    addr.parse::<std::net::IpAddr>().is_ok() && bits.parse::<u8>().is_ok()
                })
            })
            .map(Value::String)
            .collect();
        if !allowed.is_empty() {
            out.insert("allowed_ips".into(), Value::Array(allowed));
        }
        if keepalive != 0 {
            out.insert(
                "persistent_keepalive_interval".into(),
                Value::from(keepalive),
            );
        }
        // ClashWireGuardReserved: base64 string or byte list.
        let reserved: Vec<u8> = match y_get(peer, "reserved") {
            Some(serde_yaml::Value::Sequence(items)) => items
                .iter()
                .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect(),
            Some(v) => y_scalar(v)
                .and_then(|text| base64_decode_flexible(&text))
                .unwrap_or_default(),
            None => Vec::new(),
        };
        if !reserved.is_empty() {
            out.insert(
                "reserved".into(),
                Value::Array(reserved.into_iter().map(Value::from).collect()),
            );
        }
        Value::Object(out)
    };
    let peers: Vec<Value> = match y_get(proxy, "peers").and_then(|v| v.as_sequence()) {
        Some(items) if !items.is_empty() => items
            .iter()
            .filter_map(|item| item.as_mapping())
            .map(peer_json)
            .collect(),
        _ => vec![peer_json(proxy)],
    };
    node.insert("peers".into(), Value::Array(peers));
    Ok(node)
}

/// clash.go ClashMASQUEOption.Build (validation subset): warp
/// private-key required, peer public-key required unless
/// skip-cert-verify, network h3/quic -> version 3, h2 -> 2,
/// congestion/ip-stack mapping, uri -> Host header + path (h3).
/// Invalid entries return the reason (SBR drops them silently).
fn clash_masque_to_json(proxy: &YMap) -> Result<Map<String, Value>, String> {
    let server = y_str(proxy, "server").unwrap_or_default();
    let server = server.trim().to_string();
    let port = y_i64(proxy, "port");
    if server.is_empty() || !(1..=65535).contains(&port) {
        return Err("masque proxy: invalid server/port".into());
    }
    let version = match y_str(proxy, "network")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" => 0,
        "h3" | "quic" => 3,
        "h2" => 2,
        other => return Err(format!("masque proxy: unknown network: {other}")),
    };
    let private_key = y_str(proxy, "private-key").unwrap_or_default();
    let private_key = private_key.trim().to_string();
    if private_key.is_empty() {
        return Err("masque proxy: missing private-key".into());
    }
    let public_key = y_str(proxy, "public-key").unwrap_or_default();
    let public_key = public_key.trim().to_string();
    let skip_cert_verify = y_bool(proxy, "skip-cert-verify");
    if !skip_cert_verify && public_key.is_empty() {
        return Err("masque proxy: public-key required without skip-cert-verify".into());
    }
    let mut address: Vec<Value> = Vec::new();
    for (key, suffix, v6) in [("ip", "/32", false), ("ipv6", "/128", true)] {
        if let Some(raw) = y_str(proxy, key).filter(|v| !v.trim().is_empty()) {
            let raw = raw.trim();
            let prefix = if raw.contains('/') {
                raw.to_string()
            } else {
                format!("{raw}{suffix}")
            };
            let valid = prefix.split_once('/').is_some_and(|(ip, bits)| {
                ip.parse::<std::net::IpAddr>()
                    .is_ok_and(|addr| addr.is_ipv6() == v6 && !addr.is_unspecified())
                    && bits.parse::<u8>().is_ok()
            });
            if !valid {
                return Err(format!("masque proxy: invalid {key}: {raw}"));
            }
            address.push(Value::String(prefix));
        }
    }
    if address.is_empty() {
        return Err("masque proxy: ip/ipv6 address required".into());
    }
    let mut node = Map::new();
    node.insert("type".into(), Value::String("masque-client".into()));
    node.insert(
        "tag".into(),
        Value::String(y_str(proxy, "name").unwrap_or_default()),
    );
    set_dialer(&mut node, proxy, None);
    node.insert("server".into(), Value::String(server));
    node.insert("server_port".into(), Value::from(port));
    if version != 0 {
        node.insert("version".into(), Value::from(version));
    }
    node.insert("address".into(), Value::Array(address));
    let mtu = y_i64(proxy, "mtu");
    if mtu < 0 {
        return Err("masque proxy: invalid mtu".into());
    }
    if mtu != 0 {
        node.insert("mtu".into(), Value::from(mtu));
    }
    // uri: https URL; Host header unless cloudflareaccess.com,
    // path+query only for h3 (parseClashMASQUEURI).
    if let Some(uri) = y_str(proxy, "uri").filter(|v| !v.trim().is_empty()) {
        let uri = uri.trim();
        let rest = uri
            .strip_prefix("https://")
            .ok_or_else(|| "masque proxy: uri must be https".to_string())?;
        let (host, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if host.is_empty() || host.contains('@') || uri.contains('#') || uri.contains(['{', '}']) {
            return Err("masque proxy: invalid uri".into());
        }
        if !host.eq_ignore_ascii_case("cloudflareaccess.com") {
            let mut headers = Map::new();
            headers.insert(
                "Host".into(),
                Value::Array(vec![Value::String(host.to_string())]),
            );
            node.insert("headers".into(), Value::Object(headers));
        }
        if version != 2 && !path.is_empty() && path != "/" {
            node.insert("path".into(), Value::String(path.to_string()));
        }
    }
    let mut tls = Map::new();
    tls.insert("enabled".into(), Value::Bool(true));
    set_str(&mut tls, "server_name", y_str(proxy, "sni"));
    if skip_cert_verify {
        tls.insert("insecure".into(), Value::Bool(true));
    }
    node.insert("tls".into(), Value::Object(tls));
    let mut warp = Map::new();
    warp.insert("enabled".into(), Value::Bool(true));
    warp.insert("private_key".into(), Value::String(private_key));
    if !skip_cert_verify {
        warp.insert("peer_public_key".into(), Value::String(public_key));
    }
    node.insert("warp".into(), Value::Object(warp));
    if version != 2 {
        let congestion = match y_str(proxy, "congestion-controller")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "cubic" => Some("cubic"),
            "new_reno" => Some("new_reno"),
            "bbr" | "bbr_meta_v1" | "bbr_meta_v2" => Some("bbr"),
            _ => None,
        };
        if let Some(congestion) = congestion {
            node.insert(
                "h3_congestion_control".into(),
                Value::String(congestion.into()),
            );
        }
    }
    if let Some(stack) = y_map(proxy, "ip-stack") {
        let mode = y_str(stack, "mode").unwrap_or_default();
        if matches!(
            mode.trim().to_ascii_lowercase().as_str(),
            "" | "auto" | "mips"
        ) {
            let tcp = match y_str(stack, "congestion-controller")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "reno" => Some("reno"),
                "cubic" => Some("cubic"),
                "bbr" => Some("bbr"),
                _ => None,
            };
            if let Some(tcp) = tcp {
                node.insert("tcp_congestion_control".into(), Value::String(tcp.into()));
            }
        }
    } else if let Some(mode) = y_str(proxy, "ip-stack") {
        // Scalar ip-stack is the mode alone (no congestion).
        let _ = mode;
    }
    Ok(node)
}

/// provider/parser/clash.go ParseClashSubscription: {proxies: [...]}.
/// Non-Clash content (no proxies list) yields no nodes and no error
/// so the parser chain falls through, like SBR. Unknown types are
/// skipped (SBR behavior) but counted in the notes; nodes that fail
/// outbound validation are likewise skipped with the reason, unless
/// no node survives, in which case all reasons are the error.
type ClashNodes = (
    Vec<Outbound>,
    Vec<Endpoint>,
    Vec<String>,
    Vec<FailedSubscriptionNode>,
);

pub(crate) fn parse_clash_subscription(content: &str) -> Result<ClashNodes, ConfigError> {
    let mut value: serde_yaml::Value = match serde_yaml::from_str(content) {
        Ok(v) => v,
        Err(e) => {
            // Only a document that claims to be Clash (has a
            // proxies key) reports the YAML error; other formats
            // fall through to the next parser.
            if content.contains("proxies:") {
                return Err(invalid(format!("parse clash config: {e}")));
            }
            return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new()));
        }
    };
    // Anchors/merge keys (yaml.v3 resolves them during decode).
    let _ = value.apply_merge();
    let Some(proxies) = value
        .as_mapping()
        .and_then(|m| y_get(m, "proxies"))
        .and_then(|v| v.as_sequence())
    else {
        return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    };
    let mut nodes = Vec::new();
    let mut endpoints = Vec::new();
    let mut skipped_unknown: Vec<String> = Vec::new();
    let mut skipped_endpoint: Vec<String> = Vec::new();
    let mut failed: Vec<FailedSubscriptionNode> = Vec::new();
    for (i, proxy) in proxies.iter().enumerate() {
        let Some(proxy) = proxy.as_mapping() else {
            failed.push(FailedSubscriptionNode {
                tag: String::new(),
                error: format!("clash proxy {i}: not a mapping"),
            });
            continue;
        };
        let name = y_str(proxy, "name").unwrap_or_else(|| i.to_string());
        let ty = y_str(proxy, "type").unwrap_or_default();
        // Endpoint proxies (clash.go BuildEndpoint): wireguard and
        // masque become provider endpoints; clash tailscale
        // proxy conversion is unimplemented (the endpoint
        // runtime itself runs via the tsnet sidecar), skipped
        // with a counted note.
        if ty == "wireguard" || ty == "masque" {
            let converted = if ty == "wireguard" {
                clash_wireguard_to_json(proxy)
            } else {
                clash_masque_to_json(proxy)
            };
            match converted {
                Ok(json) => match crate::endpoint::parse_endpoint(&Value::Object(json), i) {
                    Ok(endpoint) => endpoints.push(endpoint),
                    Err(e) => failed.push(FailedSubscriptionNode {
                        tag: name.clone(),
                        error: format!("clash proxy {name} ({ty}): {e}"),
                    }),
                },
                Err(reason) => failed.push(FailedSubscriptionNode {
                    tag: name.clone(),
                    error: format!("clash proxy {name} ({ty}): {reason}"),
                }),
            }
            continue;
        }
        match clash_proxy_to_json(proxy) {
            Ok(Some(json)) => match parse_outbound_tagged(&Value::Object(json), i, false) {
                Ok(node) => nodes.push(node),
                Err(e) => failed.push(FailedSubscriptionNode {
                    tag: name.clone(),
                    error: format!("clash proxy {name} ({ty}): {e}"),
                }),
            },
            Ok(None) => {
                if ty == "tailscale" {
                    skipped_endpoint.push(format!("{name} ({ty})"));
                } else {
                    skipped_unknown.push(format!("{name} ({ty})"));
                }
            }
            Err(e) => failed.push(FailedSubscriptionNode {
                tag: name.clone(),
                error: format!("clash proxy {name} ({ty}): {e}"),
            }),
        }
    }
    let mut notes = Vec::new();
    if !skipped_unknown.is_empty() {
        notes.push(format!(
            "clash subscription: skipped {} unknown-type proxies: {}",
            skipped_unknown.len(),
            skipped_unknown.join(", ")
        ));
    }
    if !skipped_endpoint.is_empty() {
        notes.push(format!(
            "clash subscription: skipped {} tailscale proxies (clash tailscale proxy conversion unimplemented; configure a tailscale endpoint instead): {}",
            skipped_endpoint.len(),
            skipped_endpoint.join(", ")
        ));
    }
    if !failed.is_empty() {
        notes.push(format!(
            "clash subscription: skipped {} unbuildable proxies: {}",
            failed.len(),
            failed
                .iter()
                .map(|f| f.error.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    if nodes.is_empty() && endpoints.is_empty() && !proxies.is_empty() {
        return Err(invalid(if notes.is_empty() {
            "clash subscription: no supported proxies".to_string()
        } else {
            notes.join("; ")
        }));
    }
    Ok((nodes, endpoints, notes, failed))
}

/// provider/parser/sing_box.go ParseBoxSubscription: {outbounds,
/// endpoints}; direct/block/dns/selector/urltest/loadbalance/pass
/// entries are dropped. Per-node build failures are returned in
/// `failed` when at least one node survives (UpdateNodes
/// retention in core); a document where every node fails is an
/// error listing all of them, so the parser chain falls through
/// exactly like a whole-document parse failure upstream.
type BoxNodes = (Vec<Outbound>, Vec<Endpoint>, Vec<FailedSubscriptionNode>);

pub(crate) fn parse_box_subscription(content: &str) -> Result<BoxNodes, ConfigError> {
    let value: Value = serde_json::from_str(content)
        .map_err(|e| invalid(format!("sing-box subscription: {e}")))?;
    let obj = obj_of(&value, "sing-box subscription")?;
    let mut endpoints = Vec::new();
    let mut failed = Vec::new();
    if let Some(items) = obj.get("endpoints").filter(|v| !v.is_null()) {
        let items = items
            .as_array()
            .ok_or_else(|| invalid("sing-box subscription: endpoints must be an array"))?;
        for (i, item) in items.iter().enumerate() {
            match crate::endpoint::parse_endpoint(item, i) {
                Ok(endpoint) => endpoints.push(endpoint),
                Err(e) => failed.push(FailedSubscriptionNode {
                    tag: item
                        .get("tag")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    error: e.to_string(),
                }),
            }
        }
    }
    let mut nodes = Vec::new();
    if let Some(items) = obj.get("outbounds").filter(|v| !v.is_null()) {
        let items = items
            .as_array()
            .ok_or_else(|| invalid("sing-box subscription: outbounds must be an array"))?;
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
                Err(e) => failed.push(FailedSubscriptionNode {
                    tag: item
                        .get("tag")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    error: e.to_string(),
                }),
            }
        }
    }
    if nodes.is_empty() && endpoints.is_empty() {
        if failed.is_empty() {
            return Err(invalid("no servers found"));
        }
        return Err(invalid(
            failed
                .iter()
                .map(|f| f.error.as_str())
                .collect::<Vec<_>>()
                .join("; "),
        ));
    }
    Ok((nodes, endpoints, failed))
}

/// provider/parser/raw.go + link.go subset: ss/trojan/vless/vmess/
/// hysteria2/tuic/anytls share links, one per line; unparseable lines
/// are skipped (raw.go), zero servers is an error.
pub(crate) fn parse_raw_links(content: &str) -> Result<Vec<Outbound>, ConfigError> {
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

pub(crate) fn percent_decode(s: &str) -> String {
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

pub(crate) struct Link {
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
        // provider/parser/link.go: security=tls|reality|none, fp=
        // fingerprint, pbk/sid reality keys.
        let reality = self.param("security") == Some("reality");
        let enabled = match self.param("security") {
            Some("tls") | Some("reality") => true,
            Some("none") => false,
            _ => default_enabled,
        };
        if !enabled {
            return None;
        }
        let fingerprint = self.param("fp").unwrap_or_default().to_string();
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
            utls: if reality || !fingerprint.is_empty() {
                Some(UtlsOptions {
                    enabled: true,
                    fingerprint: if fingerprint.is_empty() {
                        "chrome".into()
                    } else {
                        fingerprint
                    },
                })
            } else {
                None
            },
            reality: reality.then(|| RealityOptions {
                enabled: true,
                public_key: self.param("pbk").unwrap_or_default().to_string(),
                short_id: self.param("sid").unwrap_or_default().to_string(),
            }),
            ..Default::default()
        })
    }
    fn transport(&self) -> Result<Option<Transport>, ConfigError> {
        // provider/parser/link.go transport switch (type=...).
        match self.param("type").unwrap_or("tcp") {
            "tcp" | "" => Ok(None),
            "ws" => Ok(Some(Transport::WebSocket {
                path: self.param("path").map(str::to_string),
                headers: self
                    .param("host")
                    .map(|h| vec![("Host".to_string(), h.to_string())])
                    .unwrap_or_default(),
                max_early_data: self.param("ed").and_then(|v| v.parse().ok()).unwrap_or(0),
                // Share-link `ed` is the clash/xray form:
                // early data in Sec-WebSocket-Protocol.
                early_data_header_name: if self
                    .param("ed")
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(0)
                    > 0
                {
                    "Sec-WebSocket-Protocol".to_string()
                } else {
                    String::new()
                },
            })),
            "grpc" => Ok(Some(Transport::Grpc {
                service_name: self.param("serviceName").unwrap_or_default().to_string(),
                idle_timeout: String::new(),
                ping_timeout: String::new(),
                permit_without_stream: false,
            })),
            "httpupgrade" => Ok(Some(Transport::HttpUpgrade {
                host: self.param("host").unwrap_or_default().to_string(),
                path: self.param("path").unwrap_or_default().to_string(),
                headers: Vec::new(),
            })),
            "xhttp" => Ok(Some(Transport::XHttp(Box::new(XHttpOptions {
                host: self
                    .param("host")
                    .map(|h| vec![h.to_string()])
                    .unwrap_or_default(),
                path: self.param("path").unwrap_or_default().to_string(),
                mode: self.param("mode").unwrap_or_default().to_string(),
                ..Default::default()
            })))),
            "quic" => Ok(Some(Transport::Quic)),
            "http" | "h2" => Ok(Some(Transport::Http {
                host: self
                    .param("host")
                    .map(|h| h.split(',').map(str::to_string).collect())
                    .unwrap_or_default(),
                path: self.param("path").unwrap_or_default().to_string(),
                method: String::new(),
                headers: Vec::new(),
                idle_timeout: String::new(),
                ping_timeout: String::new(),
            })),
            other => Err(invalid(format!(
                "link transport type {other} unimplemented"
            ))),
        }
    }
}

pub(crate) fn split_link(rest: &str) -> Result<Link, ConfigError> {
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

/// split_link with a default port when the link omits it
/// (naive 443, hysteria 0 in SBR link parsing).
pub(crate) fn split_link_default_port(rest: &str, default_port: u16) -> Result<Link, ConfigError> {
    match split_link(rest) {
        Ok(link) => Ok(link),
        Err(_) => {
            let (before, tail) = match rest.find(['?', '#']) {
                Some(index) => rest.split_at(index),
                None => (rest, ""),
            };
            split_link(&format!(
                "{}:{}{}",
                before.trim_end_matches('/'),
                default_port,
                tail
            ))
        }
    }
}

pub(crate) fn parse_link(line: &str) -> Result<Outbound, ConfigError> {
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
            // SIP002 plugin param: "name;opts..." percent-decoded
            // by link.param.
            let (plugin, plugin_opts) = match link.param("plugin") {
                Some(raw) => match raw.split_once(';') {
                    Some((name, opts)) => (name.to_string(), opts.to_string()),
                    None => (raw.to_string(), String::new()),
                },
                None => (String::new(), String::new()),
            };
            if !plugin.is_empty() && !matches!(plugin.as_str(), "obfs-local" | "v2ray-plugin") {
                return Err(invalid(format!("plugin not found: {plugin}")));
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
                    multiplex: None,
                    udp_over_tcp_enabled: false,
                    udp_over_tcp_version: 2,
                    plugin,
                    plugin_opts,
                },
                network: Vec::new(),
                dialer: Default::default(),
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
                    multiplex: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        "vless" => {
            let link = split_link(rest)?;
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
                    multiplex: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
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
                    ..Default::default()
                })
            } else {
                None
            };
            // net/type/host/path mapping mirrors ui_nodes
            // vmess_json + link_transport (SBR ui_nodes_scheme.go
            // / ui_nodes_link.go); the provider path previously
            // accepted ws only (external corner X11).
            let net = get("net").to_lowercase();
            let host_list = |h: &str| -> Vec<String> {
                h.split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(str::to_string)
                    .collect()
            };
            let http_transport = |method: &str| {
                Some(Transport::Http {
                    host: host_list(&get("host")),
                    path: get("path")
                        .split(',')
                        .next()
                        .unwrap_or_default()
                        .to_string(),
                    method: method.to_string(),
                    headers: Vec::new(),
                    idle_timeout: String::new(),
                    ping_timeout: String::new(),
                })
            };
            let transport = match net.as_str() {
                "" | "tcp" | "raw" => {
                    if get("type").eq_ignore_ascii_case("http") {
                        http_transport("GET")
                    } else {
                        None
                    }
                }
                "ws" | "websocket" => Some(Transport::WebSocket {
                    path: Some(get("path")).filter(|s| !s.is_empty()),
                    headers: Some(get("host"))
                        .filter(|s| !s.is_empty())
                        .map(|h| vec![("Host".to_string(), h)])
                        .unwrap_or_default(),
                    max_early_data: 0,
                    early_data_header_name: String::new(),
                }),
                "grpc" => Some(Transport::Grpc {
                    // vmess_json: path carries the service name.
                    service_name: get("path"),
                    idle_timeout: String::new(),
                    ping_timeout: String::new(),
                    permit_without_stream: false,
                }),
                "h2" => http_transport("GET"),
                "http" => http_transport(""),
                "httpupgrade" => Some(Transport::HttpUpgrade {
                    host: get("host"),
                    path: get("path"),
                    headers: Vec::new(),
                }),
                "quic" => {
                    // vmess_json: host=quicSecurity, type=headerType;
                    // the quic transport takes neither (ui_nodes).
                    for v in [get("host"), get("type")] {
                        if !v.is_empty() && !v.eq_ignore_ascii_case("none") {
                            return Err(invalid(
                                "vmess link quic transport with security/header unimplemented",
                            ));
                        }
                    }
                    Some(Transport::Quic)
                }
                "xhttp" | "splithttp" => Some(Transport::XHttp(Box::new(XHttpOptions {
                    host: host_list(&get("host")),
                    path: get("path"),
                    mode: get("mode"),
                    ..Default::default()
                }))),
                other => {
                    return Err(invalid(format!(
                        "vmess link transport {other} unimplemented"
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
                    multiplex: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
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
                        Some("salamander" | "gecko") => {
                            link.param("obfs-password").map(str::to_string)
                        }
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
                        ..Default::default()
                    }),
                    quic: QuicOptions::default(),
                    detour: None,
                    domain_resolver: None,
                    realm: None,
                    obfs_type: link.param("obfs").unwrap_or_default().to_string(),
                    obfs_min_packet_size: link
                        .param("min_packet_size")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                    obfs_max_packet_size: link
                        .param("max_packet_size")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                    server_ports: Vec::new(),
                    hop_interval: None,
                    hop_interval_max: None,
                    bbr_profile: String::new(),
                    brutal_debug: false,
                },
                network: Vec::new(),
                dialer: Default::default(),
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
                        ..Default::default()
                    }),
                    quic: QuicOptions::default(),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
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
                    // OUT-09: no default fingerprint; official
                    // client_metadata zero value is "".
                    client_metadata: String::new(),
                    disable_reuse: false,
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: link.param("sni").map(str::to_string),
                        insecure: matches!(link.param("insecure"), Some("1" | "true")),
                        alpn: Vec::new(),
                        disable_sni: false,
                        ..Default::default()
                    }),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }

        // SBR provider/parser/link.go parseHysteriaLink.
        "hysteria" => {
            let link = split_link_default_port(rest, 0)?;
            let rate = |name: &str, mbps_name: &str| -> u64 {
                if let Some(value) = link.param(name) {
                    if let Some(bps) = crate::parse_network_bytes(&Value::String(value.to_string()))
                    {
                        return bps;
                    }
                }
                link.param(mbps_name)
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|mbps| mbps * 125_000)
                    .unwrap_or(0)
            };
            if link.param("ca").is_some() || link.param("ca_str").is_some() {
                return Err(invalid(
                    "hysteria link: ca/ca_str unimplemented (certificate pinning not ported)",
                ));
            }
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Hysteria {
                    server: link.host.clone(),
                    server_port: link.port,
                    server_ports: Vec::new(),
                    hop_interval: None,
                    send_bps: rate("up", "up_mbps"),
                    receive_bps: rate("down", "down_mbps"),
                    obfs: link
                        .param("obfs")
                        .or_else(|| link.param("obfsParam"))
                        .unwrap_or_default()
                        .to_string(),
                    auth: link.param("auth").unwrap_or_default().to_string(),
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: Some(
                            link.param("peer")
                                .or_else(|| link.param("sni"))
                                .unwrap_or(&link.host)
                                .to_string(),
                        ),
                        insecure: matches!(
                            link.param("insecure")
                                .or_else(|| link.param("skip-cert-verify")),
                            Some("1" | "true")
                        ),
                        alpn: link
                            .param("alpn")
                            .map(|v| v.split(',').map(str::to_string).collect())
                            .unwrap_or_default(),
                        disable_sni: false,
                        ..Default::default()
                    }),
                    quic: QuicOptions::default(),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        // SBR experimental/libbox/ui_nodes_scheme.go
        // uiNodeNaiveLink (naive+https / naive+quic).
        "naive+https" | "naive+quic" => {
            let link = split_link_default_port(rest, 443)?;
            let (username, password) = link
                .userinfo
                .split_once(':')
                .map(|(u, p)| (u.to_string(), p.to_string()))
                .unwrap_or_else(|| (link.userinfo.clone(), String::new()));
            let uot = link
                .param("udp_over_tcp")
                .or_else(|| link.param("udp-over-tcp"));
            let (uot_enabled, uot_version) = match uot {
                Some("1" | "true") => (true, 2),
                Some("2") => (true, 2),
                Some(other) => {
                    return Err(invalid(format!(
                        "naive link: unsupported udp_over_tcp: {other}"
                    )))
                }
                None => (false, 0),
            };
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Naive {
                    server: link.host.clone(),
                    server_port: link.port,
                    username,
                    password,
                    insecure_concurrency: link
                        .param("insecure-concurrency")
                        .or_else(|| link.param("insecure_concurrency"))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                    extra_headers: Vec::new(),
                    stream_receive_window: None,
                    connection_receive_window: None,
                    connection_rotation_interval: None,
                    udp_over_tcp_enabled: uot_enabled,
                    udp_over_tcp_version: uot_version,
                    quic: scheme == "naive+quic",
                    quic_congestion_control: if scheme == "naive+quic" {
                        link.param("congestion_control")
                            .unwrap_or_default()
                            .to_lowercase()
                    } else {
                        String::new()
                    },
                    quic_session_receive_window: None,
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: link.param("sni").map(str::to_string),
                        insecure: false,
                        alpn: Vec::new(),
                        disable_sni: false,
                        ..Default::default()
                    }),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        other => Err(invalid(format!("unsupported scheme: {other}"))),
    }
}

#[cfg(test)]
mod link_tests {
    use super::parse_link;
    use crate::OutboundKind;

    #[test]
    fn hysteria_link() {
        // SBR provider/parser/link.go parseHysteriaLink.
        let node = parse_link(
            "hysteria://example.com:443?auth=secret&peer=sni.example.com&up_mbps=100&down=50%20Mbps&obfs=xplus&insecure=1#hy1-node",
        )
        .unwrap();
        assert_eq!(node.tag, "hy1-node");
        match node.kind {
            OutboundKind::Hysteria {
                server,
                server_port,
                send_bps,
                receive_bps,
                obfs,
                auth,
                tls,
                ..
            } => {
                assert_eq!(server, "example.com");
                assert_eq!(server_port, 443);
                assert_eq!(send_bps, 100 * 125_000);
                assert_eq!(receive_bps, 50 * 125_000);
                assert_eq!(obfs, "xplus");
                assert_eq!(auth, "secret");
                let tls = tls.unwrap();
                assert!(tls.enabled && tls.insecure);
                assert_eq!(tls.server_name.as_deref(), Some("sni.example.com"));
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }

    #[test]
    fn vmess_link_transports() {
        // X11: provider vmess links map net like ui_nodes
        // vmess_json (grpc service name in path, h2/http,
        // quic, xhttp, tcp+http header); kcp stays explicit.
        use crate::Transport;
        fn link(json: &str) -> String {
            // base64 without padding dependency: reuse alphabet
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let b = json.as_bytes();
            let mut out = String::from("vmess://");
            for c in b.chunks(3) {
                let n = ((c[0] as u32) << 16)
                    | ((*c.get(1).unwrap_or(&0) as u32) << 8)
                    | (*c.get(2).unwrap_or(&0) as u32);
                out.push(T[(n >> 18) as usize & 63] as char);
                out.push(T[(n >> 12) as usize & 63] as char);
                if c.len() > 1 {
                    out.push(T[(n >> 6) as usize & 63] as char);
                }
                if c.len() > 2 {
                    out.push(T[n as usize & 63] as char);
                }
            }
            out
        }
        let base = |net: &str, extra: &str| {
            link(&format!(
                r#"{{"ps":"n","add":"example.com","port":"443","id":"00000000-0000-0000-0000-000000000001","aid":"0","scy":"auto","net":"{net}",{extra}"tls":"tls"}}"#
            ))
        };
        let t = |l: String| match parse_link(&l).unwrap().kind {
            OutboundKind::Vmess { transport, .. } => transport,
            other => panic!("unexpected kind: {other:?}"),
        };
        assert!(matches!(
            t(base("grpc", r#""type":"gun","path":"svc","#)),
            Some(Transport::Grpc { service_name, .. }) if service_name == "svc"
        ));
        assert!(matches!(
            t(base("h2", r#""host":"a.example.com,b.example.com","path":"/h2","#)),
            Some(Transport::Http { host, path, .. }) if host.len() == 2 && path == "/h2"
        ));
        assert!(matches!(
            t(base("quic", r#""type":"none","#)),
            Some(Transport::Quic)
        ));
        assert!(parse_link(&base("quic", r#""host":"aes-128-gcm","#)).is_err());
        assert!(matches!(
            t(base("xhttp", r#""host":"cdn.example.com","path":"/x","mode":"stream-up","#)),
            Some(Transport::XHttp(o)) if o.mode == "stream-up" && o.path == "/x"
        ));
        assert!(matches!(
            t(base("tcp", r#""type":"http","host":"a.example.com","path":"/one,/two","#)),
            Some(Transport::Http { path, .. }) if path == "/one"
        ));
        assert!(t(base("tcp", r#""type":"none","#)).is_none());
        assert!(parse_link(&base("kcp", "")).is_err());
    }

    #[test]
    fn naive_links() {
        // SBR experimental/libbox/ui_nodes_scheme.go uiNodeNaiveLink.
        let node =
            parse_link("naive+https://user:pass@example.com?insecure-concurrency=4#naive-node")
                .unwrap();
        assert_eq!(node.tag, "naive-node");
        match node.kind {
            OutboundKind::Naive {
                server_port,
                username,
                password,
                insecure_concurrency,
                quic,
                ..
            } => {
                assert_eq!(server_port, 443);
                assert_eq!(username, "user");
                assert_eq!(password, "pass");
                assert_eq!(insecure_concurrency, 4);
                assert!(!quic);
            }
            other => panic!("unexpected kind: {other:?}"),
        }
        let node = parse_link(
            "naive+quic://user:pass@example.com:8443?congestion_control=BBR&sni=sni.example.com",
        )
        .unwrap();
        match node.kind {
            OutboundKind::Naive {
                server_port,
                quic,
                quic_congestion_control,
                tls,
                ..
            } => {
                assert_eq!(server_port, 8443);
                assert!(quic);
                assert_eq!(quic_congestion_control, "bbr");
                assert_eq!(tls.unwrap().server_name.as_deref(), Some("sni.example.com"));
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }
}
