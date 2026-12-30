use crate::*;
use serde_json::Value;

/// `option/experimental.go` CacheFileOptions.
pub(crate) fn parse_cache_file(v: &Value) -> Result<CacheFileOptions, ConfigError> {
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
        None | Some(Value::Null) => None,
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

pub(crate) fn parse_clash_api(v: &Value) -> Result<ClashApiOptions, ConfigError> {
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
            "external_ui_download_timeout",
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
    if let Some(timeout) = get_str(obj, "external_ui_download_timeout") {
        if parse_duration(&timeout).is_none() {
            return Err(invalid(format!(
                "experimental.clash_api: invalid external_ui_download_timeout: {timeout}"
            )));
        }
    }
    Ok(ClashApiOptions {
        external_controller: get_str(obj, "external_controller").filter(|s| !s.is_empty()),
        external_ui: get_str(obj, "external_ui").filter(|s| !s.is_empty()),
        external_ui_download_url: get_str(obj, "external_ui_download_url")
            .filter(|s| !s.is_empty()),
        external_ui_download_detour: get_ref(obj, "external_ui_download_detour")
            .filter(|s| !s.is_empty()),
        external_ui_http_client: match obj.get("external_ui_http_client") {
            Some(v) => parse_http_client_ref(v, "experimental.clash_api.external_ui_http_client")?,
            None => None,
        },
        external_ui_update_interval: get_str(obj, "external_ui_update_interval"),
        external_ui_download_timeout: get_str(obj, "external_ui_download_timeout"),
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

/// A removed-extension value that could never have taken
/// effect: null, empty object/array, or an object whose only
/// content is `enabled: false` plus empty collections/strings.
pub(crate) fn removed_field_is_inert(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(obj) => obj.iter().all(|(key, value)| match value {
            Value::Null => true,
            Value::Bool(false) => key == "enabled",
            Value::Array(items) => items.is_empty(),
            Value::Object(inner) => inner.is_empty(),
            Value::String(s) => s.is_empty(),
            _ => false,
        }),
        _ => false,
    }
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
            "x_forwarded_for",
        ],
        "experimental",
    )?;
    let mut out = ExperimentalOptions {
        urltest_unified_delay: get_bool(obj, "urltest_unified_delay"),
        ..Default::default()
    };
    if let Some(v) = obj.get("x_forwarded_for").filter(|v| !v.is_null()) {
        out.x_forwarded_for = parse_x_forwarded_for(v)?;
    }
    if let Some(v) = obj.get("cache_file").filter(|v| !v.is_null()) {
        out.cache_file = Some(parse_cache_file(v)?);
    }
    if let Some(v) = obj.get("clash_api").filter(|v| !v.is_null()) {
        out.clash_api = Some(parse_clash_api(v)?);
    }
    if let Some(v) = obj.get("v2ray_api").filter(|v| !v.is_null()) {
        let v2ray = obj_of(v, "experimental.v2ray_api")?;
        check_keys(v2ray, &["listen", "stats"], "experimental.v2ray_api")?;
        let mut stats_enabled = false;
        let mut stats_inbounds = Vec::new();
        let mut stats_outbounds = Vec::new();
        let mut stats_users = Vec::new();
        if let Some(stats) = v2ray.get("stats").filter(|v| !v.is_null()) {
            let stats = obj_of(stats, "experimental.v2ray_api.stats")?;
            check_keys(
                stats,
                &["enabled", "inbounds", "outbounds", "users"],
                "experimental.v2ray_api.stats",
            )?;
            // option/experimental.go: []string, not badoption.Listable.
            for key in ["inbounds", "outbounds", "users"] {
                if let Some(v) = stats.get(key).filter(|v| !v.is_null() && !v.is_array()) {
                    crate::record_type_error(key, "array of strings", v);
                }
            }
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
    if let Some(v) = obj.get("debug").filter(|v| !v.is_null()) {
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
        let memory_limit = match debug.get("memory_limit") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                parse_memory_bytes(v)
                    .ok_or_else(|| invalid("experimental.debug: invalid memory_limit"))?,
            ),
        };
        out.debug =
            Some(DebugOptions {
                listen: get_str(debug, "listen").filter(|s| !s.is_empty()),
                gc_percent: get_i64_opt(debug, "gc_percent", "experimental.debug")?,
                max_stack: get_i64_opt(debug, "max_stack", "experimental.debug")?,
                max_threads: get_i64_opt(debug, "max_threads", "experimental.debug")?,
                panic_on_fault: get_bool_opt(debug, "panic_on_fault", "experimental.debug")?,
                trace_back: get_str(debug, "trace_back").filter(|s| !s.is_empty()),
                memory_limit,
                oom_killer: match debug.get("oom_killer") {
                    None | Some(Value::Null) => None,
                    // option/debug.go: *bool; a non-bool is a parse
                    // error upstream, never silently dropped (the
                    // presence check in checkDebugOptions must see it).
                    Some(v) => Some(v.as_bool().ok_or_else(|| {
                        invalid("experimental.debug: oom_killer must be a boolean")
                    })?),
                },
            });
    }
    if let Some(v) = obj.get("observability").filter(|v| !v.is_null()) {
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
        if let Some(ttl) = get_str(obs, "recent_ttl") {
            if parse_duration(&ttl).is_none() {
                return Err(invalid(format!(
                    "experimental.observability: invalid recent_ttl: {ttl}"
                )));
            }
        }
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
    // Removed SBR deep-processing extension (mitm/http_rewrite/
    // scripts/modules): official sing-box experimental has no
    // such fields. Empty/disabled remnants from stored SBR
    // profiles stay accepted so old configs still load; anything
    // that would have taken effect errors explicitly, listing
    // every offending field at once.
    let removed: Vec<&str> = ["mitm", "http_rewrite", "scripts", "modules"]
        .into_iter()
        .filter(|name| obj.get(*name).is_some_and(|v| !removed_field_is_inert(v)))
        .collect();
    if !removed.is_empty() {
        return Err(invalid(format!(
            "experimental.{}: MitM/http_rewrite/scripts/modules were removed from this kernel and are not supported (official sing-box has no such fields); remove them from the configuration",
            removed.join(", experimental.")
        )));
    }
    Ok(out)
}

/// F-TR1 frozen XFF policy (extension field; official
/// sing-box trusts X-Forwarded-For unconditionally and has
/// no such option). Default disabled: inbound XFF is
/// stripped, never trusted or generated. Enabling requires
/// an explicit trusted-proxy CIDR list — no implicit
/// trust-all.
pub(crate) fn parse_x_forwarded_for(
    v: &Value,
) -> Result<common::XForwardedForOptions, ConfigError> {
    let obj = obj_of(v, "experimental.x_forwarded_for")?;
    check_keys(
        obj,
        &["enabled", "trusted_proxies"],
        "experimental.x_forwarded_for",
    )?;
    let enabled = get_bool_opt(obj, "enabled", "experimental.x_forwarded_for")?.unwrap_or(false);
    let trusted_proxies = get_str_list(obj, "trusted_proxies");
    for cidr in &trusted_proxies {
        let normalized = if cidr.contains('/') {
            cidr.clone()
        } else if cidr.contains(':') {
            format!("{cidr}/128")
        } else {
            format!("{cidr}/32")
        };
        if common::util::parse_cidr(&normalized).is_none() {
            return Err(invalid(format!(
                "experimental.x_forwarded_for: invalid trusted_proxies: {cidr}"
            )));
        }
    }
    if enabled && trusted_proxies.is_empty() {
        return Err(invalid(
            "experimental.x_forwarded_for: enabled requires a non-empty trusted_proxies list (no implicit trust-all)",
        ));
    }
    Ok(common::XForwardedForOptions {
        enabled,
        trusted_proxies,
    })
}

#[cfg(test)]
mod xff_tests {
    use super::*;

    #[test]
    fn x_forwarded_for_parse() {
        // Default: disabled, no trusted proxies.
        let out = parse_experimental(&serde_json::json!({})).unwrap();
        assert!(!out.x_forwarded_for.enabled);
        assert!(out.x_forwarded_for.trusted_proxies.is_empty());
        // Explicit trusted list.
        let out = parse_experimental(&serde_json::json!({
            "x_forwarded_for": {
                "enabled": true,
                "trusted_proxies": ["10.0.0.0/8", "2001:db8::1"]
            }
        }))
        .unwrap();
        assert!(out.x_forwarded_for.enabled);
        assert_eq!(out.x_forwarded_for.trusted_proxies.len(), 2);
        // Enabled without a list: no implicit trust-all.
        assert!(parse_experimental(&serde_json::json!({
            "x_forwarded_for": {"enabled": true}
        }))
        .is_err());
        // Invalid CIDR and unknown keys are explicit errors.
        assert!(parse_experimental(&serde_json::json!({
            "x_forwarded_for": {"enabled": true, "trusted_proxies": ["bogus/8"]}
        }))
        .is_err());
        assert!(parse_experimental(&serde_json::json!({
            "x_forwarded_for": {"enabled": true, "trusted_proxies": ["10.0.0.0/8"], "trust_all": true}
        }))
        .is_err());
        assert!(parse_experimental(&serde_json::json!({
            "x_forwarded_for": {"enabled": "yes", "trusted_proxies": ["10.0.0.0/8"]}
        }))
        .is_err());
    }
}
