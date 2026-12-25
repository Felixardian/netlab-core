use super::*;

pub(super) fn parse_ike_proposals(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> (Vec<String>, Vec<String>) {
    let ike = get_str_list(obj, "ike_proposals");
    let esp = get_str_list(obj, "esp_proposals");
    let _ = (what, problems);
    (ike, esp)
}

pub(super) fn parse_ikev2_client_eap_tls(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<IkeV2ClientEapTlsOptions> {
    let eap = obj.get("eap_tls").filter(|v| !v.is_null())?;
    let Some(eap) = eap.as_object() else {
        problems.push(format!("{what} endpoint: eap_tls must be an object"));
        return None;
    };
    for key in eap.keys() {
        if ![
            "identity",
            "server_name",
            "certificate",
            "certificate_path",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
        ]
        .contains(&key.as_str())
        {
            problems.push(format!("{what} endpoint: eap_tls: unknown field: {key}"));
        }
    }
    Some(IkeV2ClientEapTlsOptions {
        identity: get_str(eap, "identity").unwrap_or_default(),
        server_name: get_str(eap, "server_name").unwrap_or_default(),
        certificate: get_str_list(eap, "certificate"),
        certificate_path: get_str(eap, "certificate_path").unwrap_or_default(),
        client_certificate: get_str_list(eap, "client_certificate"),
        client_certificate_path: get_str(eap, "client_certificate_path").unwrap_or_default(),
        client_key: get_str_list(eap, "client_key"),
        client_key_path: get_str(eap, "client_key_path").unwrap_or_default(),
    })
}

pub(super) fn parse_ikev2_server_eap_tls(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<IkeV2ServerEapTlsOptions> {
    let eap = obj.get("eap_tls").filter(|v| !v.is_null())?;
    let Some(eap) = eap.as_object() else {
        problems.push(format!("{what} endpoint: eap_tls must be an object"));
        return None;
    };
    for key in eap.keys() {
        if !["client_certificate", "client_certificate_path"].contains(&key.as_str()) {
            problems.push(format!("{what} endpoint: eap_tls: unknown field: {key}"));
        }
    }
    Some(IkeV2ServerEapTlsOptions {
        client_certificate: get_str_list(eap, "client_certificate"),
        client_certificate_path: get_str(eap, "client_certificate_path").unwrap_or_default(),
    })
}

pub(crate) fn parse_ikev2_client(
    obj: &Map<String, Value>,
) -> Result<IkeV2ClientOptions, ConfigError> {
    let what = "ikev2-client";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "ike_proposals",
        "esp_proposals",
        "post_quantum",
        "dpd_interval",
        "ike_lifetime",
        "child_lifetime",
        "transport",
        "nat_traversal_port",
        "tcp_fallback",
        "tcp_fallback_port",
        "local_id",
        "remote_id",
        "certificate",
        "certificate_path",
        "pre_shared_key",
        "username",
        "password",
        "client_certificate",
        "client_certificate_path",
        "client_key",
        "client_key_path",
        "eap_tls",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(VPN_CLIENT_KEYS);
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let (ike_proposals, esp_proposals) = parse_ike_proposals(obj, what, &mut problems);
    let mut out = IkeV2ClientOptions {
        common: parse_vpn_common(obj, what, &mut problems, false),
        server: get_str(obj, "server").unwrap_or_default(),
        server_port: get_u16(obj, "server_port").unwrap_or(0),
        ike_proposals,
        esp_proposals,
        transport: get_str(obj, "transport").unwrap_or_default(),
        nat_traversal_port: get_u16(obj, "nat_traversal_port").unwrap_or(0),
        post_quantum: get_str(obj, "post_quantum").unwrap_or_default(),
        tcp_fallback: get_bool(obj, "tcp_fallback"),
        tcp_fallback_port: get_u16(obj, "tcp_fallback_port").unwrap_or(0),
        local_id: get_str(obj, "local_id").unwrap_or_default(),
        remote_id: get_str(obj, "remote_id").unwrap_or_default(),
        certificate: get_str_list(obj, "certificate"),
        certificate_path: get_str(obj, "certificate_path").unwrap_or_default(),
        pre_shared_key: get_str(obj, "pre_shared_key").unwrap_or_default(),
        username: get_str(obj, "username").unwrap_or_default(),
        password: get_str(obj, "password").unwrap_or_default(),
        client_certificate: get_str_list(obj, "client_certificate"),
        client_certificate_path: get_str(obj, "client_certificate_path").unwrap_or_default(),
        client_key: get_str_list(obj, "client_key"),
        client_key_path: get_str(obj, "client_key_path").unwrap_or_default(),
        eap_tls: parse_ikev2_client_eap_tls(obj, what, &mut problems),
        ..Default::default()
    };
    out.dpd_interval = vpn_duration(obj, &mut problems, what, "dpd_interval");
    out.ike_lifetime = vpn_duration(obj, &mut problems, what, "ike_lifetime");
    out.child_lifetime = vpn_duration(obj, &mut problems, what, "child_lifetime");
    vpn_enum(
        &mut problems,
        what,
        "post_quantum",
        &get_str(obj, "post_quantum").unwrap_or_default(),
        &["", "preferred", "required"],
    );
    if out.server.is_empty() {
        problems.push(format!("{what} endpoint: missing server"));
    }
    vpn_enum(
        &mut problems,
        what,
        "transport",
        &out.transport,
        &["", "udp", "udp_encapsulation", "tcp"],
    );
    finish(problems, out)
}

pub(crate) fn parse_ikev2_server(
    obj: &Map<String, Value>,
) -> Result<IkeV2ServerOptions, ConfigError> {
    let what = "ikev2-server";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "ike_proposals",
        "esp_proposals",
        "post_quantum",
        "dpd_interval",
        "ike_lifetime",
        "child_lifetime",
        "nat_traversal_port",
        "tcp_encapsulation",
        "tcp_port",
        "local_id",
        "certificate",
        "certificate_path",
        "key",
        "key_path",
        "certificate_provider",
        "pre_shared_key",
        "users",
        "client_certificate",
        "client_certificate_path",
        "eap_tls",
        "address",
        "advertise_routes",
        "dns",
        "split_dns_domains",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(LISTEN_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &["certificate_provider"]);
    let (ike_proposals, esp_proposals) = parse_ike_proposals(obj, what, &mut problems);
    let mut out = IkeV2ServerOptions {
        common: parse_vpn_common(obj, what, &mut problems, true),
        ike_proposals,
        esp_proposals,
        nat_traversal_port: get_u16(obj, "nat_traversal_port").unwrap_or(0),
        post_quantum: get_str(obj, "post_quantum").unwrap_or_default(),
        tcp_encapsulation: get_bool(obj, "tcp_encapsulation"),
        tcp_port: get_u16(obj, "tcp_port").unwrap_or(0),
        local_id: get_str(obj, "local_id").unwrap_or_default(),
        certificate: get_str_list(obj, "certificate"),
        certificate_path: get_str(obj, "certificate_path").unwrap_or_default(),
        key: get_str_list(obj, "key"),
        key_path: get_str(obj, "key_path").unwrap_or_default(),
        pre_shared_key: get_str(obj, "pre_shared_key").unwrap_or_default(),
        users: parse_vpn_users(obj, what, &mut problems, false),
        client_certificate: get_str_list(obj, "client_certificate"),
        client_certificate_path: get_str(obj, "client_certificate_path").unwrap_or_default(),
        eap_tls: parse_ikev2_server_eap_tls(obj, what, &mut problems),
        address: get_str_list(obj, "address"),
        advertise_routes: get_str_list(obj, "advertise_routes"),
        dns: get_str_list(obj, "dns"),
        split_dns_domains: get_str_list(obj, "split_dns_domains"),
        ..Default::default()
    };
    out.dpd_interval = vpn_duration(obj, &mut problems, what, "dpd_interval");
    out.ike_lifetime = vpn_duration(obj, &mut problems, what, "ike_lifetime");
    out.child_lifetime = vpn_duration(obj, &mut problems, what, "child_lifetime");
    vpn_enum(
        &mut problems,
        what,
        "post_quantum",
        &get_str(obj, "post_quantum").unwrap_or_default(),
        &["", "preferred", "required"],
    );
    match parse_listen(obj, what) {
        Ok(listen) => out.listen = listen,
        Err(e) => problems.push(e.to_string()),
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
    for dns in &out.dns {
        if dns.parse::<std::net::IpAddr>().is_err() {
            problems.push(format!("{what} endpoint: invalid dns address: {dns}"));
        }
    }
    vpn_user_pools(&mut problems, what, &out.users, &out.address);
    finish(problems, out)
}
