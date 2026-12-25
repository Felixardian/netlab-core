use super::*;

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
        overrides.dialer_detour = get_ref(d, "detour");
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
            let download_detour = get_ref(obj, "download_detour").filter(|d| !d.is_empty());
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
            // Tag Options: parameterized references inside the
            // inline section resolve against its own nodes
            // (derived endpoints join the inline list and are
            // provider-prefixed with the rest at load).
            let (parsed, refs) = with_ref_scope(|| {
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
                Ok::<_, ConfigError>((outbounds, endpoints))
            });
            let (outbounds, mut endpoints) = parsed?;
            let mut problems = Vec::new();
            resolve_parameterized_refs(refs, &outbounds, &mut endpoints, &mut problems);
            if !problems.is_empty() {
                return Err(invalid(problems.join("; ")));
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

/// provider/parser/sing_box.go ParseBoxSubscription: {outbounds,
/// endpoints}; direct/block/dns/selector/urltest/loadbalance/pass
/// entries are dropped. Per-node build failures are returned in
/// `failed` when at least one node survives (UpdateNodes
/// retention in core); a document where every node fails is an
/// error listing all of them, so the parser chain falls through
/// exactly like a whole-document parse failure upstream.
pub(super) type BoxNodes = (Vec<Outbound>, Vec<Endpoint>, Vec<FailedSubscriptionNode>);

pub(crate) fn parse_box_subscription(content: &str) -> Result<BoxNodes, ConfigError> {
    // Tag Options: parameterized references in the document
    // resolve against its own nodes; derived endpoints join
    // the endpoint list.
    let (result, refs) = with_ref_scope(|| parse_box_subscription_inner(content));
    let (nodes, mut endpoints, failed) = result?;
    let mut problems = Vec::new();
    resolve_parameterized_refs(refs, &nodes, &mut endpoints, &mut problems);
    if !problems.is_empty() {
        return Err(invalid(problems.join("; ")));
    }
    Ok((nodes, endpoints, failed))
}

fn parse_box_subscription_inner(content: &str) -> Result<BoxNodes, ConfigError> {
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
