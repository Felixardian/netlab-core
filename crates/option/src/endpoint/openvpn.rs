use super::*;

pub(super) const OPENVPN_CIPHERS: &[&str] = &[
    "",
    "AES-128-GCM",
    "AES-192-GCM",
    "AES-256-GCM",
    "CHACHA20-POLY1305",
    "AES-128-CBC",
    "AES-192-CBC",
    "AES-256-CBC",
    "none",
];

pub(super) fn parse_openvpn_tls(
    obj: &Map<String, Value>,
    what: &str,
    server: bool,
    problems: &mut Vec<String>,
) -> Option<OpenVpnTlsOptions> {
    let tls = obj.get("tls").filter(|v| !v.is_null())?;
    let Some(tls) = tls.as_object() else {
        problems.push(format!("{what} endpoint: tls must be an object"));
        return None;
    };
    let allowed: &[&str] = if server {
        &[
            "certificate",
            "certificate_path",
            "key",
            "key_path",
            "client_certificate",
            "client_certificate_path",
            "verify_client_certificate",
            "client_name",
            "client_name_type",
            "peer_fingerprint",
            "crl_path",
            "remote_certificate_ku",
            "remote_certificate_eku",
            "remote_certificate_tls",
            "certificate_profile",
            "ns_certificate_type",
            "version_min",
            "version_max",
            "cipher",
            "groups",
            "control_wrap",
        ]
    } else {
        &[
            "server_name",
            "server_name_type",
            "certificate",
            "certificate_path",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
            "peer_fingerprint",
            "crl_path",
            "remote_certificate_ku",
            "remote_certificate_eku",
            "remote_certificate_tls",
            "certificate_profile",
            "ns_certificate_type",
            "version_min",
            "version_max",
            "cipher",
            "groups",
            "control_wrap",
        ]
    };
    for key in tls.keys() {
        if !allowed.contains(&key.as_str()) {
            problems.push(format!("{what} endpoint: tls: unknown field: {key}"));
        }
    }
    for key in [
        "server_name_type",
        "verify_client_certificate",
        "client_name",
        "client_name_type",
        "crl_path",
        "remote_certificate_ku",
        "remote_certificate_eku",
        "remote_certificate_tls",
        "certificate_profile",
        "ns_certificate_type",
        "version_min",
        "version_max",
        "cipher",
        "groups",
    ] {
        if tls.get(key).is_some_and(|v| {
            !v.is_null() && v != &Value::String(String::new()) && v != &Value::Array(Vec::new())
        }) {
            problems.push(format!("{what} endpoint: unimplemented field: tls.{key}"));
        }
    }
    let mut out = OpenVpnTlsOptions {
        server_name: get_str(tls, "server_name").unwrap_or_default(),
        certificate: get_str_list(tls, "certificate"),
        certificate_path: get_str(tls, "certificate_path").unwrap_or_default(),
        client_certificate: get_str_list(tls, "client_certificate"),
        client_certificate_path: get_str(tls, "client_certificate_path").unwrap_or_default(),
        client_key: get_str_list(tls, "client_key"),
        client_key_path: get_str(tls, "client_key_path").unwrap_or_default(),
        key: get_str_list(tls, "key"),
        key_path: get_str(tls, "key_path").unwrap_or_default(),
        peer_fingerprint: get_str_list(tls, "peer_fingerprint"),
        ..Default::default()
    };
    if let Some(wrap) = tls.get("control_wrap").filter(|v| !v.is_null()) {
        match wrap.as_object() {
            None => problems.push(format!(
                "{what} endpoint: tls.control_wrap must be an object"
            )),
            Some(wrap) => {
                for key in wrap.keys() {
                    if !["type", "key", "key_path", "direction", "force_cookie"]
                        .contains(&key.as_str())
                    {
                        problems.push(format!(
                            "{what} endpoint: tls.control_wrap: unknown field: {key}"
                        ));
                    }
                }
                if get_bool(wrap, "force_cookie") {
                    problems.push(format!(
                        "{what} endpoint: unimplemented field: tls.control_wrap.force_cookie"
                    ));
                }
                out.control_wrap_type = get_str(wrap, "type").unwrap_or_default();
                out.control_wrap_key = get_str_list(wrap, "key");
                out.control_wrap_key_path = get_str(wrap, "key_path").unwrap_or_default();
                out.control_wrap_direction = get_str(wrap, "direction").unwrap_or_default();
                vpn_enum(
                    problems,
                    what,
                    "tls.control_wrap.type",
                    &out.control_wrap_type,
                    &["", "tls_auth", "tls_crypt", "tls_crypt_v2"],
                );
                vpn_enum(
                    problems,
                    what,
                    "tls.control_wrap.direction",
                    &out.control_wrap_direction,
                    &["", "server", "client"],
                );
            }
        }
    }
    Some(out)
}

pub(crate) fn parse_openvpn_client(
    obj: &Map<String, Value>,
) -> Result<OpenVpnClientOptions, ConfigError> {
    let what = "openvpn-client";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "mode",
        "network",
        "servers",
        "remote_random",
        "address",
        "peer_address",
        "peer_address_ipv6",
        "topology",
        "username",
        "password",
        "auth_retry",
        "static_challenge",
        "static_challenge_echo",
        "static_key",
        "static_key_path",
        "key_direction",
        "tls",
        "cipher",
        "data_ciphers",
        "data_ciphers_fallback",
        "auth",
        "mss_fix",
        "mss_fix_disabled",
        "mss_fix_mode",
        "fragment",
        "replay_window",
        "replay_window_time",
        "compression",
        "compression_lzo",
        "allow_compression",
        "route_no_pull",
        "pull_filters",
        "routes",
        "route_gateway",
        "route_metric",
        "redirect_gateway",
        "redirect_gateway_flags",
        "redirect_private",
        "block_ipv6",
        "ping_interval",
        "ping_restart",
        "ping_restart_disabled",
        "renegotiate_interval",
        "renegotiate_disabled",
        "renegotiate_bytes",
        "renegotiate_packets",
        "tls_timeout",
        "handshake_window",
        "explicit_exit_notify",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(VPN_CLIENT_KEYS);
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(
        obj,
        what,
        &allowed,
        &[
            "peer_address_ipv6",
            "topology",
            "auth_retry",
            "data_ciphers_fallback",
            "mss_fix",
            "mss_fix_disabled",
            "mss_fix_mode",
            "fragment",
            "replay_window",
            "replay_window_time",
            "compression",
            "compression_lzo",
            "allow_compression",
            "pull_filters",
            "routes",
            "route_gateway",
            "route_metric",
            "redirect_gateway",
            "redirect_gateway_flags",
            "redirect_private",
            "block_ipv6",
            "ping_restart",
            "ping_restart_disabled",
            "tls_timeout",
            "handshake_window",
            "explicit_exit_notify",
        ],
    );
    let mut out = OpenVpnClientOptions {
        common: parse_vpn_common(obj, what, &mut problems, false),
        remote_random: get_bool(obj, "remote_random"),
        route_no_pull: get_bool(obj, "route_no_pull"),
        server: get_str(obj, "server").unwrap_or_default(),
        server_port: get_u16(obj, "server_port").unwrap_or(0),
        mode: get_str(obj, "mode").unwrap_or_default(),
        network: get_str(obj, "network").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        peer_address: {
            let value = get_str(obj, "peer_address");
            if value
                .as_ref()
                .is_some_and(|s| s.parse::<std::net::IpAddr>().is_err())
            {
                problems.push(format!("{what} endpoint: invalid peer_address"));
            }
            value.unwrap_or_default()
        },
        username: get_str(obj, "username").unwrap_or_default(),
        static_challenge: get_str(obj, "static_challenge").unwrap_or_default(),
        static_challenge_echo: get_bool(obj, "static_challenge_echo"),
        password: get_str(obj, "password").unwrap_or_default(),
        static_key: get_str_list(obj, "static_key"),
        static_key_path: get_str(obj, "static_key_path").unwrap_or_default(),
        key_direction: get_str(obj, "key_direction").unwrap_or_default(),
        cipher: get_str(obj, "cipher").unwrap_or_default(),
        data_ciphers: get_str_list(obj, "data_ciphers"),
        auth: get_str(obj, "auth").unwrap_or_default(),
        ..Default::default()
    };
    out.ping_interval = vpn_duration(obj, &mut problems, what, "ping_interval");
    out.renegotiate_interval = vpn_duration(obj, &mut problems, what, "renegotiate_interval");
    out.renegotiate_disabled = get_bool(obj, "renegotiate_disabled");
    out.renegotiate_bytes = strict_u64(obj, "renegotiate_bytes", what, &mut problems);
    out.renegotiate_packets = strict_u64(obj, "renegotiate_packets", what, &mut problems);
    out.tls = parse_openvpn_tls(obj, what, false, &mut problems);
    // servers[] remotes (option/openvpn.go OpenVPNRemoteOptions:
    // ServerOptions + network). The top-level server/server_port
    // is the first remote when set.
    if let Some(servers) = obj.get("servers").filter(|v| !v.is_null()) {
        match servers.as_array() {
            None => problems.push(format!("{what} endpoint: servers must be an array")),
            Some(servers) => {
                for (i, server) in servers.iter().enumerate() {
                    match server.as_object() {
                        None => problems
                            .push(format!("{what} endpoint: servers[{i}] must be an object")),
                        Some(server) => {
                            for key in server.keys() {
                                if !["server", "server_port", "network"].contains(&key.as_str()) {
                                    problems.push(format!(
                                        "{what} endpoint: servers[{i}]: unknown field: {key}"
                                    ));
                                }
                            }
                            let remote = OpenVpnRemote {
                                server: get_str(server, "server").unwrap_or_default(),
                                server_port: get_u16(server, "server_port").unwrap_or(0),
                                network: get_str(server, "network").unwrap_or_default(),
                            };
                            if remote.server.is_empty() {
                                problems
                                    .push(format!("{what} endpoint: servers[{i}]: missing server"));
                            }
                            vpn_enum(
                                &mut problems,
                                what,
                                "servers.network",
                                &remote.network,
                                &["", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"],
                            );
                            out.servers.push(remote);
                        }
                    }
                }
            }
        }
    }
    if out.server.is_empty() && out.servers.is_empty() {
        problems.push(format!("{what} endpoint: missing server"));
    }
    vpn_enum(
        &mut problems,
        what,
        "mode",
        &out.mode,
        &["", "tls", "static_key"],
    );
    vpn_enum(
        &mut problems,
        what,
        "network",
        &out.network,
        &["", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"],
    );
    vpn_enum(
        &mut problems,
        what,
        "key_direction",
        &out.key_direction,
        &["", "server", "client"],
    );
    vpn_enum(&mut problems, what, "cipher", &out.cipher, OPENVPN_CIPHERS);
    for cipher in &out.data_ciphers {
        vpn_enum(&mut problems, what, "data_ciphers", cipher, OPENVPN_CIPHERS);
    }
    vpn_enum(
        &mut problems,
        what,
        "auth",
        &out.auth,
        &["", "SHA1", "SHA256", "SHA384", "SHA512", "none"],
    );
    vpn_prefixes(&mut problems, what, "address", &out.address);
    finish(problems, out)
}

pub(crate) fn parse_openvpn_server(
    obj: &Map<String, Value>,
) -> Result<OpenVpnServerOptions, ConfigError> {
    let what = "openvpn-server";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "mode",
        "network",
        "remote",
        "remote_port",
        "max_clients",
        "address",
        "peer_address",
        "peer_address_ipv6",
        "topology",
        "duplicate_cn",
        "users",
        "static_key",
        "static_key_path",
        "key_direction",
        "tls",
        "cipher",
        "data_ciphers",
        "data_ciphers_fallback",
        "auth",
        "mss_fix",
        "mss_fix_disabled",
        "mss_fix_mode",
        "replay_window",
        "replay_window_time",
        "push",
        "ping_interval",
        "ping_restart",
        "renegotiate_interval",
        "renegotiate_disabled",
        "renegotiate_bytes",
        "renegotiate_packets",
        "handshake_window",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(LISTEN_KEYS);
    let mut problems = vpn_problems(
        obj,
        what,
        &allowed,
        &[
            "remote",
            "remote_port",
            "max_clients",
            "peer_address_ipv6",
            "topology",
            "duplicate_cn",
            "data_ciphers_fallback",
            "mss_fix",
            "mss_fix_disabled",
            "mss_fix_mode",
            "replay_window",
            "replay_window_time",
            "ping_interval",
            "ping_restart",
            "handshake_window",
        ],
    );
    let mut out = OpenVpnServerOptions {
        common: parse_vpn_common(obj, what, &mut problems, true),
        mode: get_str(obj, "mode").unwrap_or_default(),
        network: get_str(obj, "network").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        peer_address: {
            let value = get_str(obj, "peer_address");
            if value
                .as_ref()
                .is_some_and(|s| s.parse::<std::net::IpAddr>().is_err())
            {
                problems.push(format!("{what} endpoint: invalid peer_address"));
            }
            value.unwrap_or_default()
        },
        users: parse_vpn_users(obj, what, &mut problems, false),
        static_key: get_str_list(obj, "static_key"),
        static_key_path: get_str(obj, "static_key_path").unwrap_or_default(),
        key_direction: get_str(obj, "key_direction").unwrap_or_default(),
        cipher: get_str(obj, "cipher").unwrap_or_default(),
        data_ciphers: get_str_list(obj, "data_ciphers"),
        auth: get_str(obj, "auth").unwrap_or_default(),
        ..Default::default()
    };
    match parse_listen(obj, what) {
        Ok(listen) => out.listen = listen,
        Err(e) => problems.push(e.to_string()),
    }
    out.renegotiate_interval = vpn_duration(obj, &mut problems, what, "renegotiate_interval");
    out.renegotiate_disabled = get_bool(obj, "renegotiate_disabled");
    out.renegotiate_bytes = strict_u64(obj, "renegotiate_bytes", what, &mut problems);
    out.renegotiate_packets = strict_u64(obj, "renegotiate_packets", what, &mut problems);
    out.tls = parse_openvpn_tls(obj, what, true, &mut problems);
    if let Some(push) = obj.get("push").filter(|v| !v.is_null()) {
        match push.as_object() {
            None => problems.push(format!("{what} endpoint: push must be an object")),
            Some(push) => {
                // OpenVPNPushOptions embeds non-pointer badoption.Duration.
                crate::wire::check_scalars(push, "openvpn-server.push");
                for key in push.keys() {
                    if ![
                        "routes",
                        "dns",
                        "dns_servers",
                        "search_domains",
                        "dhcp_options",
                        "redirect_gateway",
                        "redirect_gateway_flags",
                        "block_outside_dns",
                        "ping_interval",
                        "ping_restart",
                    ]
                    .contains(&key.as_str())
                    {
                        problems.push(format!("{what} endpoint: push: unknown field: {key}"));
                    } else if !["routes", "dns", "dns_servers", "search_domains"]
                        .contains(&key.as_str())
                        && push.get(key).is_some_and(|v| {
                            !v.is_null()
                                && v != &Value::Bool(false)
                                && v != &Value::Array(Vec::new())
                        })
                    {
                        problems.push(format!("{what} endpoint: unimplemented field: push.{key}"));
                    }
                }
                out.push_routes = get_str_list(push, "routes");
                out.push_dns = get_str_list(push, "dns");
                out.push_search_domains = get_str_list(push, "search_domains");
                if let Some(servers) = push.get("dns_servers").filter(|v| !v.is_null()) {
                    match servers.as_array() {
                        None => problems.push(format!(
                            "{what} endpoint: push.dns_servers must be an array"
                        )),
                        Some(servers) => {
                            for (i, server) in servers.iter().enumerate() {
                                let Some(server) = server.as_object() else {
                                    problems.push(format!(
                                        "{what} endpoint: push.dns_servers[{i}] must be an object"
                                    ));
                                    continue;
                                };
                                check_keys(
                                    server,
                                    &[
                                        "priority",
                                        "addresses",
                                        "resolve_domains",
                                        "dnssec",
                                        "transport",
                                        "sni",
                                    ],
                                    "openvpn-server.push.dns_servers",
                                )?;
                                let entry = OpenVpnPushDnsServer {
                                    priority: match get_i64_opt(
                                        server,
                                        "priority",
                                        "openvpn-server.push.dns_servers",
                                    ) {
                                        Ok(v) => v.unwrap_or(0),
                                        Err(e) => {
                                            problems.push(e.to_string());
                                            0
                                        }
                                    },
                                    addresses: get_str_list(server, "addresses"),
                                    resolve_domains: get_str_list(server, "resolve_domains"),
                                    dnssec: get_str(server, "dnssec").unwrap_or_default(),
                                    transport: get_str(server, "transport").unwrap_or_default(),
                                    sni: get_str(server, "sni").unwrap_or_default(),
                                };
                                // option/openvpn.go
                                // OpenVPNPushDNSServerOptions enums;
                                // protocol/openvpn/server.go address
                                // validation (IP, or IP:port with a
                                // non-zero port).
                                vpn_enum(
                                    &mut problems,
                                    what,
                                    "push.dns_servers.dnssec",
                                    &entry.dnssec,
                                    &["", "yes", "optional", "no"],
                                );
                                vpn_enum(
                                    &mut problems,
                                    what,
                                    "push.dns_servers.transport",
                                    &entry.transport,
                                    &["", "plain", "dot", "doh"],
                                );
                                if entry.addresses.is_empty() {
                                    problems.push(format!(
                                        "{what} endpoint: push.dns_servers[{i}].addresses is required"
                                    ));
                                }
                                for (j, address) in entry.addresses.iter().enumerate() {
                                    let valid = address.parse::<std::net::IpAddr>().is_ok()
                                        || address
                                            .parse::<std::net::SocketAddr>()
                                            .is_ok_and(|addr| addr.port() != 0);
                                    if !valid {
                                        problems.push(format!(
                                            "{what} endpoint: invalid push.dns_servers[{i}].addresses[{j}]: {address}"
                                        ));
                                    }
                                }
                                out.push_dns_servers.push(entry);
                            }
                        }
                    }
                }
            }
        }
    }
    vpn_enum(
        &mut problems,
        what,
        "mode",
        &out.mode,
        &["", "tls", "static_key"],
    );
    vpn_enum(
        &mut problems,
        what,
        "network",
        &out.network,
        &["", "tcp", "udp"],
    );
    vpn_enum(
        &mut problems,
        what,
        "key_direction",
        &out.key_direction,
        &["", "server", "client"],
    );
    vpn_enum(&mut problems, what, "cipher", &out.cipher, OPENVPN_CIPHERS);
    for cipher in &out.data_ciphers {
        vpn_enum(&mut problems, what, "data_ciphers", cipher, OPENVPN_CIPHERS);
    }
    vpn_enum(
        &mut problems,
        what,
        "auth",
        &out.auth,
        &["", "SHA1", "SHA256", "SHA384", "SHA512", "none"],
    );
    if out.address.is_empty() {
        problems.push(format!("{what} endpoint: missing address"));
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    // D-11: protocol/openvpn/server.go validateServerAddresses:
    // at most one IPv4 and one IPv6 server address pool.
    let (mut v4_pools, mut v6_pools) = (0, 0);
    for address in &out.address {
        if let Some((addr, _)) = address.split_once('/') {
            match addr.parse::<std::net::IpAddr>() {
                Ok(ip) if ip.is_ipv4() => v4_pools += 1,
                Ok(_) => v6_pools += 1,
                Err(_) => {}
            }
        }
    }
    if v4_pools > 1 {
        problems.push("multiple IPv4 server address pools are not supported".into());
    }
    if v6_pools > 1 {
        problems.push("multiple IPv6 server address pools are not supported".into());
    }
    vpn_prefixes(&mut problems, what, "push.routes", &out.push_routes);
    vpn_user_pools(&mut problems, what, &out.users, &out.address);
    finish(problems, out)
}
