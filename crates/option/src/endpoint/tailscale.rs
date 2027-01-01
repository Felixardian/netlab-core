use super::*;

pub(crate) fn parse_tailscale(obj: &Map<String, Value>) -> Result<TailscaleOptions, ConfigError> {
    let what = "tailscale";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "detour",
        "domain_resolver",
        "inner_domain_resolver",
        "tcp_congestion_control",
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
        "derp_region",
        "derp_servers",
        "disable_control_derp_servers",
        "derp_dialer",
        "wireguard_dialer",
        "listen_port",
        "relay_server_port",
        "relay_server_static_endpoints",
        "system_interface",
        "system_interface_name",
        "system_interface_mtu",
        "system_interface_gso",
        "udp_timeout",
        "ssh_server",
        "taildrop_directory",
        "on_demand",
    ];
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let mut out = TailscaleOptions {
        detour: get_ref(obj, "detour").filter(|d| !d.is_empty()),
        state_directory: get_str(obj, "state_directory").unwrap_or_default(),
        auth_key: get_str(obj, "auth_key").unwrap_or_default(),
        control_url: get_str(obj, "control_url").unwrap_or_default(),
        ephemeral: get_bool(obj, "ephemeral"),
        hostname: get_str(obj, "hostname").unwrap_or_default(),
        accept_routes: get_bool(obj, "accept_routes"),
        exit_node: get_str(obj, "exit_node").unwrap_or_default(),
        exit_node_allow_lan_access: get_bool(obj, "exit_node_allow_lan_access"),
        advertise_routes: get_str_list(obj, "advertise_routes"),
        advertise_exit_node: get_bool(obj, "advertise_exit_node"),
        advertise_tags: get_str_list(obj, "advertise_tags"),
        disable_control_derp_servers: get_bool(obj, "disable_control_derp_servers"),
        listen_port: get_u16(obj, "listen_port").unwrap_or(0),
        relay_server_port: match obj.get("relay_server_port") {
            None | Some(Value::Null) => None,
            Some(_) => match get_u16(obj, "relay_server_port") {
                Some(port) => Some(port),
                None => {
                    problems.push("tailscale endpoint: relay_server_port must be 0-65535".into());
                    None
                }
            },
        },
        relay_server_static_endpoints: get_str_list(obj, "relay_server_static_endpoints"),
        system_interface: get_bool(obj, "system_interface"),
        system_interface_name: get_str(obj, "system_interface_name").unwrap_or_default(),
        taildrop_directory: get_str(obj, "taildrop_directory").unwrap_or_default(),
        on_demand: get_bool(obj, "on_demand"),
        ..Default::default()
    };
    if obj
        .get("taildrop_directory")
        .is_some_and(|v| !v.is_null() && !v.is_string())
    {
        problems.push("tailscale.taildrop_directory must be a string".into());
    }
    parse_device_common(
        obj,
        what,
        &mut problems,
        &mut out.tcp_congestion_control,
        &mut None,
        &mut out.inner_domain_resolver,
    );
    if obj
        .get("tcp_congestion_control")
        .is_some_and(Value::is_null)
    {
        problems.push("tcp_congestion_control must be a nonempty algorithm name".into());
    }
    out.system_interface_mtu = strict_u32(obj, "system_interface_mtu", what, &mut problems);
    out.udp_timeout = vpn_duration(obj, &mut problems, what, "udp_timeout");
    out.system_interface_gso = match get_bool_opt(obj, "system_interface_gso", what) {
        Ok(v) => v,
        Err(e) => {
            problems.push(e.to_string());
            None
        }
    };
    match obj.get("ssh_server") {
        None | Some(Value::Null) => {}
        Some(Value::Bool(enabled)) => out.ssh_server_enabled = *enabled,
        Some(Value::Object(ssh)) => {
            check_keys(
                ssh,
                &[
                    "enabled",
                    "disable_pty",
                    "disable_sftp",
                    "disable_forwarding",
                ],
                "tailscale.ssh_server",
            )?;
            for (key, target) in [
                ("enabled", &mut out.ssh_server_enabled),
                ("disable_pty", &mut out.ssh_disable_pty),
                ("disable_sftp", &mut out.ssh_disable_sftp),
                ("disable_forwarding", &mut out.ssh_disable_forwarding),
            ] {
                match get_bool_opt(ssh, key, "tailscale.ssh_server") {
                    Ok(value) => *target = value.unwrap_or_default(),
                    Err(error) => problems.push(error.to_string()),
                }
            }
        }
        Some(_) => problems.push(format!(
            "{what} endpoint: ssh_server must be a boolean or object"
        )),
    }
    out.domain_resolver = match opt_resolver(obj) {
        Ok(r) => r,
        Err(e) => {
            problems.push(e.to_string());
            None
        }
    };
    // beta.5 DERP surface (option/tailscale.go): parsed and
    // type/unknown-checked here; the official conflict rules
    // and the explicit tsnet-capability rejection run at
    // endpoint start (sidecar_config), listing every problem.
    match get_i64_opt(obj, "derp_region", what) {
        Ok(region) => out.derp_region = region.unwrap_or(0),
        Err(e) => problems.push(e.to_string()),
    }
    match parse_derp_servers(obj, what) {
        Ok(servers) => out.derp_servers = servers,
        Err(e) => problems.push(e.to_string()),
    }
    for (key, slot) in [
        ("derp_dialer", &mut out.derp_dialer),
        ("wireguard_dialer", &mut out.wireguard_dialer),
    ] {
        match parse_nested_dialer(obj, key, what) {
            Ok(dialer) => *slot = dialer,
            Err(e) => problems.push(e.to_string()),
        }
    }
    vpn_prefixes(
        &mut problems,
        what,
        "advertise_routes",
        &out.advertise_routes,
    );
    for endpoint in &out.relay_server_static_endpoints {
        if endpoint.parse::<std::net::SocketAddr>().is_err() {
            problems.push(format!(
                "tailscale endpoint: invalid relay_server_static_endpoints address: {endpoint}"
            ));
        }
    }
    finish(problems, out)
}

/// `derp_servers` (option/tailscale.go DERPServerOptions,
/// Listable): a single entry or a list; each entry is a bare
/// server string or `{server, server_port, stun_port, tls}`.
/// The pre-beta.5 tailcat entry shape (`host`/`ipv4`/`ipv6`/
/// `derp_port`/`cert_name`) is an unknown-field error, as
/// upstream (DisallowUnknownFields).
pub(crate) fn parse_derp_servers(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Vec<DerpServerOptions>, ConfigError> {
    let entries: Vec<&Value> = match obj.get("derp_servers") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items.iter().collect(),
        Some(single) => vec![single],
    };
    let mut out = Vec::with_capacity(entries.len());
    for (index, entry) in entries.into_iter().enumerate() {
        let entry_what = format!("{what} derp_servers[{index}]");
        match entry {
            Value::String(server) => out.push(DerpServerOptions {
                server: server.clone(),
                ..Default::default()
            }),
            Value::Object(entry) => {
                check_keys(
                    entry,
                    &["server", "server_port", "stun_port", "tls"],
                    &entry_what,
                )?;
                out.push(DerpServerOptions {
                    server: get_str(entry, "server").unwrap_or_default(),
                    server_port: match get_u16(entry, "server_port") {
                        Some(port) => port,
                        None if entry.get("server_port").is_some_and(|v| !v.is_null()) => {
                            return Err(invalid(format!(
                                "{entry_what}: server_port must be 0-65535"
                            )))
                        }
                        None => 0,
                    },
                    stun_port: match get_u16(entry, "stun_port") {
                        Some(port) => port,
                        None if entry.get("stun_port").is_some_and(|v| !v.is_null()) => {
                            return Err(invalid(format!("{entry_what}: stun_port must be 0-65535")))
                        }
                        None => 0,
                    },
                    tls: parse_tls(entry, &entry_what)?,
                });
            }
            other => {
                return Err(invalid(format!(
                    "{entry_what}: must be a string or object, got {}",
                    crate::inout_validate::type_name(other)
                )))
            }
        }
    }
    Ok(out)
}

/// One nested DialerOptions object (`derp_dialer` /
/// `wireguard_dialer`): presence is preserved (an empty
/// object still counts for the official conflict rules);
/// `detour` accepts the Tag Options object form.
fn parse_nested_dialer(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<NestedDialerOptions>, ConfigError> {
    let Some(value) = obj.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let nested = obj_of(value, &format!("{what} {key}"))?;
    check_keys(nested, DIALER_KEYS, &format!("{what} {key}"))?;
    let detour = get_ref(nested, "detour");
    if nested
        .get("detour")
        .is_some_and(|v| !v.is_null() && !v.is_string())
        && detour.is_none()
    {
        return Err(invalid(format!(
            "{key}.detour must be an outbound reference"
        )));
    }
    Ok(Some(NestedDialerOptions {
        detour: detour.filter(|d| !d.is_empty()),
        domain_resolver: opt_resolver(nested)?,
        dialer: parse_dialer_options(nested, &format!("{what} {key}"))?,
    }))
}

#[cfg(test)]
mod batch116_ssh {
    use super::*;

    #[test]
    fn batch135_service_json() {
        for ssh in [serde_json::json!(true), serde_json::json!({"enabled":true})] {
            let cfg = serde_json::json!({"type":"tailscale","ssh_server":ssh,"taildrop_directory":"drop"});
            let options = parse_tailscale(cfg.as_object().unwrap()).unwrap();
            assert!(options.ssh_server_enabled);
            assert_eq!(options.taildrop_directory, "drop");
        }
        let bad = serde_json::json!({"type":"tailscale","ssh_server":{"disable_sftp":1},"taildrop_directory":false});
        let error = parse_tailscale(bad.as_object().unwrap())
            .unwrap_err()
            .to_string();
        assert!(error.contains("disable_sftp") && error.contains("taildrop_directory"));
    }

    #[test]
    fn strict_switches() {
        for field in [
            "enabled",
            "disable_pty",
            "disable_sftp",
            "disable_forwarding",
        ] {
            for value in [
                serde_json::json!("true"),
                serde_json::json!(1),
                serde_json::json!([]),
            ] {
                let cfg = serde_json::json!({"type":"tailscale","ssh_server":{(field):value}});
                let error = parse_tailscale(cfg.as_object().unwrap())
                    .expect_err("non-boolean accepted")
                    .to_string();
                assert!(
                    error.contains("ssh_server") && error.contains(field),
                    "{error}"
                );
            }
        }
        for form in [
            serde_json::json!(true),
            serde_json::json!({"enabled":true,"disable_sftp":true}),
        ] {
            let cfg = serde_json::json!({"type":"tailscale","ssh_server":form});
            assert!(
                parse_tailscale(cfg.as_object().unwrap())
                    .unwrap()
                    .ssh_server_enabled
            );
        }
    }
}
