use crate::*;
use serde_json::{Map, Value};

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
/// (`option/provider.go` OverrideDialerOptions/OverrideTLSOptions/
/// OverrideAnyTLSOptions); other fields are explicit unimplemented
/// errors, listed all at once.
#[derive(Debug, Clone, Default)]
pub struct ProviderOverrides {
    pub dialer_detour: Option<String>,
    pub dialer_domain_resolver: Option<DomainResolver>,
    pub tls_enabled: Option<bool>,
    pub tls_disable_sni: Option<bool>,
    pub tls_server_name: Option<String>,
    pub tls_insecure: Option<bool>,
    /// override_tls.utls (OverrideUTLSOptions): field-wise merge.
    pub tls_utls: Option<UtlsOverride>,
    /// override_tls.reality (OverrideRealityOptions).
    pub tls_reality: Option<RealityOverride>,
    /// override_tls.ech (OverrideECHOptions).
    pub tls_ech: Option<EchOverride>,
    pub anytls_client_metadata: Option<String>,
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

/// option/provider.go OverrideECHOptions. The deprecated
/// pq_signature_schemes_enabled / dynamic_record_sizing_disabled
/// fields are not modeled and error explicitly when set.
#[derive(Debug, Clone, Default)]
pub struct EchOverride {
    pub enabled: Option<bool>,
    pub config: Option<Vec<String>>,
    pub config_path: Option<String>,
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
pub(crate) fn parse_provider_overrides(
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
        if let Some(u) = t.get("utls") {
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
                enabled: u.get("enabled").and_then(Value::as_bool),
                fingerprint,
            });
        }
        if let Some(r) = t.get("reality") {
            let r = obj_of(r, "override_tls.reality")?;
            check_keys(
                r,
                &["enabled", "public_key", "short_id"],
                "override_tls.reality",
            )?;
            overrides.tls_reality = Some(RealityOverride {
                enabled: r.get("enabled").and_then(Value::as_bool),
                public_key: get_str(r, "public_key"),
                short_id: get_str(r, "short_id"),
            });
        }
        if let Some(e) = t.get("ech") {
            let e = obj_of(e, "override_tls.ech")?;
            check_keys(
                e,
                &[
                    "enabled",
                    "config",
                    "config_path",
                    "query_server_name",
                    "pq_signature_schemes_enabled",
                    "dynamic_record_sizing_disabled",
                ],
                "override_tls.ech",
            )?;
            for k in [
                "query_server_name",
                "pq_signature_schemes_enabled",
                "dynamic_record_sizing_disabled",
            ] {
                if e.get(k).is_some_and(nonempty) {
                    bad.push(format!("override_tls.ech.{k}"));
                }
            }
            overrides.tls_ech = Some(EchOverride {
                enabled: e.get("enabled").and_then(Value::as_bool),
                config: e.get("config").map(|_| get_str_list(e, "config")),
                config_path: get_str(e, "config_path"),
            });
        }
        for (k, v) in t {
            if ![
                "enabled",
                "disable_sni",
                "server_name",
                "insecure",
                "utls",
                "reality",
                "ech",
            ]
            .contains(&k.as_str())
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
        if overrides.tls_enabled == Some(false) {
            // overrideTLSOption: enabled=false clears the TLS block.
            *slot = Some(TlsOptions::default());
        } else if let Some(tls) = slot.as_mut() {
            // overrideTLSOption: a node without a TLS block stays
            // without one (options == nil returns nil); overrides
            // never create TLS from nothing.
            if let Some(v) = overrides.tls_disable_sni {
                tls.disable_sni = v;
            }
            if let Some(v) = &overrides.tls_server_name {
                tls.server_name = Some(v.clone());
            }
            if let Some(v) = overrides.tls_insecure {
                tls.insecure = v;
            }
            // Deviation from SBR overrideTLSOption, which silently
            // drops override utls/reality/ech (it only merges
            // disable_sni/server_name/certificate_server_name/
            // insecure/certificate_pin_sha256/kernel_tx/kernel_rx):
            // here the three sub-blocks merge field-wise into the
            // node's tls, creating the sub-block when absent.
            if let Some(u) = &overrides.tls_utls {
                let utls = tls.utls.get_or_insert_with(UtlsOptions::default);
                if let Some(v) = u.enabled {
                    utls.enabled = v;
                }
                if let Some(v) = &u.fingerprint {
                    utls.fingerprint = v.clone();
                }
            }
            if let Some(r) = &overrides.tls_reality {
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
            if let Some(e) = &overrides.tls_ech {
                let ech = tls.ech.get_or_insert_with(EchOptions::default);
                if let Some(v) = e.enabled {
                    ech.enabled = v;
                }
                if let Some(v) = &e.config {
                    ech.config = v.clone();
                }
                if let Some(v) = &e.config_path {
                    ech.config_path = v.clone();
                }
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
pub(crate) fn parse_box_subscription(content: &str) -> Result<Vec<Outbound>, ConfigError> {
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
                early_data_header_name: String::new(),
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
                    multiplex: None,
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
                    multiplex: None,
                },
                network: Vec::new(),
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
            let transport = match get("net").as_str() {
                "" | "tcp" => None,
                "ws" => Some(Transport::WebSocket {
                    path: Some(get("path")).filter(|s| !s.is_empty()),
                    headers: Some(get("host"))
                        .filter(|s| !s.is_empty())
                        .map(|h| vec![("Host".to_string(), h)])
                        .unwrap_or_default(),
                    max_early_data: 0,
                    early_data_header_name: String::new(),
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
                    multiplex: None,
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
                        ..Default::default()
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
                        ..Default::default()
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
                        ..Default::default()
                    }),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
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
