use super::*;

/// option/sstp.go SSTPEndpointOptions.auth_methods (enum
/// mschapv2,eap-mschapv2,peap,mschap,chap,pap,eap-tls,
/// eap-md5). The pre-beta.4 non-official `authentication`
/// key is retained as a compatibility alias; specifying
/// both with different values is an error.
pub(super) fn parse_sstp_auth_methods(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Vec<String> {
    let read = |key: &str, problems: &mut Vec<String>| -> Option<Vec<String>> {
        // Accept a single string or a list (badoption.Listable).
        match obj.get(key) {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => Some(vec![value.clone()]),
            Some(Value::Array(_)) => Some(get_str_list(obj, key)),
            Some(_) => {
                problems.push(format!(
                    "{what} endpoint: {key} must be a string or array of strings"
                ));
                Some(Vec::new())
            }
        }
    };
    let official = read("auth_methods", problems);
    let legacy = read("authentication", problems);
    let values = match (official, legacy) {
        (Some(official), Some(legacy)) => {
            if official != legacy {
                problems.push(format!(
                    "{what} endpoint: auth_methods and legacy authentication differ; specify only auth_methods"
                ));
            }
            official
        }
        (Some(values), None) | (None, Some(values)) => values,
        (None, None) => Vec::new(),
    };
    for value in &values {
        vpn_enum(
            problems,
            what,
            "auth_methods",
            value,
            &[
                "mschapv2",
                "eap-mschapv2",
                "peap",
                "mschap",
                "chap",
                "pap",
                "eap-tls",
                "eap-md5",
            ],
        );
    }
    values
}

pub(super) fn parse_sstp_client_eap_tls(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<SstpClientEapTlsOptions> {
    let eap = nested_obj(obj, "eap_tls", what, problems)?;
    if let Err(e) = check_keys(
        eap,
        &[
            "server_name",
            "insecure",
            "certificate",
            "certificate_path",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
        ],
        "sstp-client.eap_tls",
    ) {
        problems.push(e.to_string());
    }
    Some(SstpClientEapTlsOptions {
        server_name: get_str(eap, "server_name").unwrap_or_default(),
        insecure: get_bool(eap, "insecure"),
        certificate: get_str_list(eap, "certificate"),
        certificate_path: get_str(eap, "certificate_path").unwrap_or_default(),
        client_certificate: get_str_list(eap, "client_certificate"),
        client_certificate_path: get_str(eap, "client_certificate_path").unwrap_or_default(),
        client_key: get_str_list(eap, "client_key"),
        client_key_path: get_str(eap, "client_key_path").unwrap_or_default(),
    })
}

pub(super) fn parse_sstp_server_eap_tls(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<SstpServerEapTlsOptions> {
    let eap = nested_obj(obj, "eap_tls", what, problems)?;
    if let Err(e) = check_keys(
        eap,
        &["client_certificate", "client_certificate_path"],
        "sstp-server.eap_tls",
    ) {
        problems.push(e.to_string());
    }
    let out = SstpServerEapTlsOptions {
        client_certificate: get_str_list(eap, "client_certificate"),
        client_certificate_path: get_str_list(eap, "client_certificate_path"),
    };
    // protocol/sstp/tls.go serverClientCAs.
    if out.client_certificate.is_empty() && out.client_certificate_path.is_empty() {
        problems.push(format!(
            "{what} endpoint: eap_tls: missing client certificate"
        ));
    }
    Some(out)
}

pub(crate) fn parse_sstp_client(
    obj: &Map<String, Value>,
) -> Result<SstpClientOptions, ConfigError> {
    let what = "sstp-client";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "host",
        "username",
        "password",
        "identity",
        "auth_methods",
        // Legacy non-official alias of auth_methods.
        "authentication",
        "mppe",
        "eap_tls",
        "tls",
        // Non-official superset (static address request).
        "address",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(VPN_CLIENT_KEYS);
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let mut out = SstpClientOptions {
        common: parse_vpn_common(obj, what, &mut problems, false),
        server: get_str(obj, "server").unwrap_or_default(),
        server_port: get_u16(obj, "server_port").unwrap_or(0),
        host: get_str(obj, "host").unwrap_or_default(),
        username: get_str(obj, "username").unwrap_or_default(),
        password: get_str(obj, "password").unwrap_or_default(),
        identity: get_str(obj, "identity").unwrap_or_default(),
        auth_methods: parse_sstp_auth_methods(obj, what, &mut problems),
        mppe: get_bool(obj, "mppe"),
        eap_tls: parse_sstp_client_eap_tls(obj, what, &mut problems),
        address: get_str_list(obj, "address"),
        ..Default::default()
    };
    if out.server.is_empty() {
        problems.push(format!("{what} endpoint: missing server"));
    }
    if obj.contains_key("server_port") && out.server_port == 0 {
        problems.push(format!("{what} endpoint: server_port must be 1-65535"));
    }
    match parse_tls(obj, what) {
        Ok(tls) => out.tls = tls,
        Err(e) => problems.push(e.to_string()),
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    finish(problems, out)
}

pub(crate) fn parse_sstp_server(
    obj: &Map<String, Value>,
) -> Result<SstpServerOptions, ConfigError> {
    let what = "sstp-server";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "users",
        "auth_methods",
        // Legacy non-official alias of auth_methods.
        "authentication",
        "mppe",
        "tls",
        "address",
        "advertise_routes",
        "dns",
        "search_domains",
        "wins",
        "eap_tls",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(LISTEN_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let mut out = SstpServerOptions {
        common: parse_vpn_common(obj, what, &mut problems, true),
        users: parse_vpn_users(obj, what, &mut problems, false),
        auth_methods: parse_sstp_auth_methods(obj, what, &mut problems),
        mppe: get_bool(obj, "mppe"),
        address: get_str_list(obj, "address"),
        advertise_routes: get_str_list(obj, "advertise_routes"),
        dns: get_str_list(obj, "dns"),
        search_domains: get_str_list(obj, "search_domains"),
        wins: get_str_list(obj, "wins"),
        eap_tls: parse_sstp_server_eap_tls(obj, what, &mut problems),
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
    if out.address.is_empty() {
        problems.push(format!("{what} endpoint: missing address"));
    }
    if out.users.is_empty() {
        problems.push(format!("{what} endpoint: missing users"));
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    vpn_prefixes(
        &mut problems,
        what,
        "advertise_routes",
        &out.advertise_routes,
    );
    for dns in &out.dns {
        if dns.parse::<std::net::IpAddr>().is_err() {
            problems.push(format!("{what} endpoint: invalid dns address: {dns}"));
        }
    }
    for wins in &out.wins {
        if wins.parse::<std::net::IpAddr>().is_err() {
            problems.push(format!("{what} endpoint: invalid wins address: {wins}"));
        }
    }
    for domain in &out.search_domains {
        if domain.is_empty()
            || domain
                .chars()
                .any(|c| c.is_whitespace() || c == '/' || c == ':')
        {
            problems.push(format!(
                "{what} endpoint: invalid search_domains entry: {domain}"
            ));
        }
    }
    vpn_user_pools(&mut problems, what, &out.users, &out.address);
    finish(problems, out)
}
