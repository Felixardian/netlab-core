use super::*;

pub(crate) fn parse_tailscale(obj: &Map<String, Value>) -> Result<TailscaleOptions, ConfigError> {
    let what = "tailscale";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "detour",
        "domain_resolver",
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
            out.ssh_server_enabled = get_bool(ssh, "enabled");
            out.ssh_disable_pty = get_bool(ssh, "disable_pty");
            out.ssh_disable_sftp = get_bool(ssh, "disable_sftp");
            out.ssh_disable_forwarding = get_bool(ssh, "disable_forwarding");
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
