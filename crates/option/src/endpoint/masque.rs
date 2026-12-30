use super::*;

pub(crate) fn parse_masque_client(
    obj: &Map<String, Value>,
) -> Result<MasqueClientOptions, ConfigError> {
    let what = "masque-client";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "username",
        "password",
        "tls",
        "protocol",
        "path",
        "headers",
        "version",
        "disable_version_fallback",
        "http2_connect_mode",
        "disable_capsule_context_id",
        "address",
        "address_mode",
        "advertise_routes",
        "connection_rotation_interval",
        "warp",
        "h3_congestion_control",
    ];
    // QUICOptions flattened (option/http.go); which subset is
    // accepted depends on the HTTP version (checked below).
    allowed.extend(QUIC_KEYS);
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(VPN_CLIENT_KEYS);
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let mut out = MasqueClientOptions {
        common: parse_vpn_common(obj, what, &mut problems, false),
        server: get_str(obj, "server").unwrap_or_default(),
        server_port: get_u16(obj, "server_port").unwrap_or(0),
        username: get_str(obj, "username").unwrap_or_default(),
        password: get_str(obj, "password").unwrap_or_default(),
        protocol: get_str(obj, "protocol").unwrap_or_default(),
        path: get_str(obj, "path").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        advertise_routes: get_str_list(obj, "advertise_routes"),
        ..Default::default()
    };
    if out.server.is_empty() {
        problems.push(format!("{what} endpoint: missing server"));
    }
    if out.server_port == 0 {
        problems.push(format!("{what} endpoint: missing server_port"));
    }
    out.version = match get_i64_opt(obj, "version", what) {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            problems.push(e.to_string());
            0
        }
    };
    if ![0, 1, 2, 3].contains(&out.version) {
        problems.push(format!(
            "{what} endpoint: version: unknown value: {}",
            out.version
        ));
    }
    if !out.protocol.is_empty() && !matches!(out.protocol.as_str(), "connect-ip" | "cf-connect-ip")
    {
        problems.push(format!(
            "{what} endpoint: unknown protocol: {}",
            out.protocol
        ));
    }
    out.disable_version_fallback = get_bool(obj, "disable_version_fallback");
    out.http2_connect_mode = get_str(obj, "http2_connect_mode").unwrap_or_default();
    if !matches!(out.http2_connect_mode.as_str(), "" | "extended" | "plain") {
        problems.push(format!(
            "{what} endpoint: unknown http2_connect_mode: {}",
            out.http2_connect_mode
        ));
    }
    // option/masque.go DisableCapsuleContextID (beta.5+
    // rename, polarity flipped); the deleted old name
    // capsule_include_context_id is an unknown field here.
    out.disable_capsule_context_id = match get_bool_opt(obj, "disable_capsule_context_id", what) {
        Ok(v) => v.unwrap_or(false),
        Err(e) => {
            problems.push(e.to_string());
            false
        }
    };
    out.address_mode = get_str(obj, "address_mode").unwrap_or_default();
    if !matches!(out.address_mode.as_str(), "" | "static" | "request") {
        problems.push(format!("unknown address_mode: {}", out.address_mode));
    }
    if !out.address_mode.is_empty() && out.address.is_empty() {
        problems.push("address_mode requires address".into());
    }
    // Flattened HTTP2/QUIC tuning (option/http.go
    // unmarshalHTTPVersionOptions): version 1 accepts none,
    // version 2 the HTTP2 subset, version 0/3 all QUICOptions.
    let resolved_version = if out.version == 0 { 3 } else { out.version };
    for key in QUIC_KEYS {
        if obj.get(*key).is_none() {
            continue;
        }
        let quic_only = matches!(*key, "initial_packet_size" | "disable_path_mtu_discovery");
        if resolved_version == 1 || (resolved_version == 2 && quic_only) {
            problems.push(format!("{what} endpoint: unknown field: {key}"));
        }
    }
    match parse_quic(obj, what) {
        Ok(quic) => out.quic = quic,
        Err(e) => problems.push(e.to_string()),
    }
    match crate::parse_duration_field(obj, "connection_rotation_interval", what) {
        Ok(value) => out.connection_rotation_interval = value,
        Err(e) => problems.push(e.to_string()),
    }
    // option/masque.go UnmarshalJSONContext runs
    // unmarshalVersionOptions with ResolvedVersion (0 -> 3):
    // version 1 rejects a non-zero rotation interval.
    if resolved_version == 1
        && out
            .connection_rotation_interval
            .as_deref()
            .is_some_and(crate::duration_is_nonzero)
    {
        problems.push("connection_rotation_interval requires HTTP/2 or HTTP/3".into());
    }
    out.h3_congestion_control =
        validate_h3_congestion(obj, what, &[resolved_version], &mut problems);
    if let Some(warp) = nested_obj(obj, "warp", what, &mut problems) {
        check_keys(
            warp,
            &["enabled", "private_key", "peer_public_key"],
            "masque-client.warp",
        )?;
        let warp = MasqueWarpOptions {
            enabled: get_bool(warp, "enabled"),
            private_key: get_str(warp, "private_key").unwrap_or_default(),
            peer_public_key: get_str(warp, "peer_public_key").unwrap_or_default(),
        };
        if warp.enabled {
            let version = if out.version == 0 { 3 } else { out.version };
            if version != 2 && version != 3 {
                problems.push("warp only supports HTTP version 2 or 3".into());
            }
            if out.address.is_empty() {
                problems.push("warp requires address".into());
            }
            if warp.private_key.trim().is_empty() {
                problems.push("warp requires private_key".into());
            }
            if !out.protocol.is_empty() {
                problems.push("warp does not support protocol".into());
            }
            if !out.http2_connect_mode.is_empty() {
                problems.push("warp does not support http2_connect_mode".into());
            }
            // reF1nd option/masque.go Validate: warp forces
            // no-context-ID internally, so only an explicit
            // disable_capsule_context_id: true conflicts;
            // false (the default) is accepted.
            if out.disable_capsule_context_id {
                problems.push("warp does not support disable_capsule_context_id".into());
            }
            if !out.address_mode.is_empty() {
                problems.push("warp does not support address_mode".into());
            }
        }
        out.warp = Some(warp);
    }
    match parse_headers(obj, what) {
        Ok(headers) => out.headers = headers,
        Err(e) => problems.push(e.to_string()),
    }
    match parse_http_client_tls(obj, resolved_version, what) {
        Ok(tls) => out.tls = tls,
        Err(e) => problems.push(e.to_string()),
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    vpn_prefixes(
        &mut problems,
        what,
        "advertise_routes",
        &out.advertise_routes,
    );
    finish(problems, out)
}

pub(crate) fn parse_masque_server(
    obj: &Map<String, Value>,
) -> Result<MasqueServerOptions, ConfigError> {
    let what = "masque-server";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "users",
        "version",
        "tls",
        "path",
        "address",
        "advertise_routes",
        "h3_congestion_control",
    ];
    allowed.extend(QUIC_KEYS);
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(LISTEN_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let mut out = MasqueServerOptions {
        common: parse_vpn_common(obj, what, &mut problems, true),
        users: parse_vpn_users(obj, what, &mut problems, true),
        path: get_str(obj, "path").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        advertise_routes: get_str_list(obj, "advertise_routes"),
        ..Default::default()
    };
    match parse_listen(obj, what) {
        Ok(listen) => out.listen = listen,
        Err(e) => problems.push(e.to_string()),
    }
    match parse_inbound_tls(obj, what) {
        Ok(tls) => out.tls = tls,
        Err(e) => problems.push(e.to_string()),
    }
    out.versions = match obj.get("version") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(v) => vec![v],
            None => {
                problems.push(format!("{what} endpoint: version must be an integer"));
                Vec::new()
            }
        },
        Some(Value::Array(values)) => {
            let mut versions = Vec::new();
            for value in values {
                match value.as_i64() {
                    Some(v) => versions.push(v),
                    None => problems.push(format!("{what} endpoint: version must be integers")),
                }
            }
            versions
        }
        Some(_) => {
            problems.push(format!(
                "{what} endpoint: version must be a number or array"
            ));
            Vec::new()
        }
    };
    for version in &out.versions {
        if ![1, 2, 3].contains(version) {
            problems.push(format!(
                "{what} endpoint: version: unknown value: {version}"
            ));
        }
    }
    // Versions() default is [1, 2, 3] (option/masque.go).
    let versions: Vec<i64> = if out.versions.is_empty() {
        vec![1, 2, 3]
    } else {
        out.versions.clone()
    };
    for key in QUIC_KEYS {
        if obj.get(*key).is_none() {
            continue;
        }
        let quic_only = matches!(*key, "initial_packet_size" | "disable_path_mtu_discovery");
        if !versions.contains(&2) && !versions.contains(&3) || (quic_only && !versions.contains(&3))
        {
            problems.push(format!("{what} endpoint: unknown field: {key}"));
        }
    }
    match parse_quic(obj, what) {
        Ok(quic) => out.quic = quic,
        Err(e) => problems.push(e.to_string()),
    }
    out.h3_congestion_control = validate_h3_congestion(obj, what, &versions, &mut problems);
    vpn_user_pools(&mut problems, what, &out.users, &out.address);
    // protocol/masque/server.go buildAllowedRoutes runs at
    // server construction upstream; same errors at parse.
    if let Err(error) = build_masque_allowed_routes(&out.users, &out.address) {
        problems.push(format!("{what} endpoint: {error}"));
    }
    if out.address.is_empty() {
        problems.push(format!("{what} endpoint: missing address"));
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    vpn_prefixes(
        &mut problems,
        what,
        "advertise_routes",
        &out.advertise_routes,
    );
    finish(problems, out)
}
