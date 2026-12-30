use super::*;

pub(crate) fn parse_openconnect(
    obj: &Map<String, Value>,
) -> Result<OpenConnectOptions, ConfigError> {
    let what = "openconnect";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "server",
        "flavor",
        "username",
        "password",
        "auth_group",
        "cookie",
        "token",
        "reported_os",
        "user_agent",
        "version",
        "local_hostname",
        "mobile",
        "csd",
        "hip",
        "tncc",
        "fortinet_host_check",
        "no_udp",
        "dtls_local_port",
        "compression_disabled",
        "compression_mode",
        "ipv6_disabled",
        "http_keepalive_disabled",
        "xml_post_disabled",
        "external_auth_disabled",
        "password_authentication_disabled",
        "tcp_keep_alive_enabled",
        "pfs",
        "base_mtu",
        "dpd_interval",
        "reconnect_timeout",
        "trojan_interval",
        "queue_length",
        "allow_insecure_crypto",
        "tls",
        "form_entries",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(VPN_CLIENT_KEYS);
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(
        obj,
        what,
        &allowed,
        &[
            "compression_mode",
            "http_keepalive_disabled",
            "xml_post_disabled",
            "pfs",
            "trojan_interval",
            "queue_length",
            "allow_insecure_crypto",
        ],
    );
    let mut out = OpenConnectOptions {
        common: parse_vpn_common(obj, what, &mut problems, false),
        server: get_str(obj, "server").unwrap_or_default(),
        flavor: get_str(obj, "flavor").unwrap_or_default(),
        username: get_str(obj, "username").unwrap_or_default(),
        password: get_str(obj, "password").unwrap_or_default(),
        auth_group: get_str(obj, "auth_group").unwrap_or_default(),
        cookie: get_str(obj, "cookie").unwrap_or_default(),
        reported_os: get_str(obj, "reported_os").unwrap_or_default(),
        user_agent: get_str(obj, "user_agent").unwrap_or_default(),
        version: get_str(obj, "version").unwrap_or_default(),
        local_hostname: get_str(obj, "local_hostname").unwrap_or_default(),
        no_udp: get_bool(obj, "no_udp"),
        dtls_local_port: get_u16(obj, "dtls_local_port").unwrap_or(0),
        compression_disabled: get_bool(obj, "compression_disabled"),
        external_auth_disabled: get_bool(obj, "external_auth_disabled"),
        password_authentication_disabled: get_bool(obj, "password_authentication_disabled"),
        ipv6_disabled: get_bool(obj, "ipv6_disabled"),
        tcp_keep_alive_enabled: get_bool(obj, "tcp_keep_alive_enabled"),
        ..Default::default()
    };
    out.base_mtu = strict_u32(obj, "base_mtu", what, &mut problems);
    out.dpd_interval = vpn_duration(obj, &mut problems, what, "dpd_interval");
    out.reconnect_timeout = vpn_duration(obj, &mut problems, what, "reconnect_timeout");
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
        "flavor",
        &out.flavor,
        &["", "anyconnect", "gp", "fortinet", "f5", "pulse", "nc"],
    );
    vpn_enum(
        &mut problems,
        what,
        "compression_mode",
        &get_str(obj, "compression_mode").unwrap_or_default(),
        &["", "stateless", "all"],
    );
    if let Some(tls) = obj.get("tls").filter(|v| !v.is_null()) {
        match tls.as_object() {
            None => problems.push(format!("{what} endpoint: tls must be an object")),
            Some(tls) => {
                for key in tls.keys() {
                    if ![
                        "insecure",
                        "server_name",
                        "peer_fingerprint",
                        "system_trust_disabled",
                        "certificate_authority",
                        "certificate_authority_path",
                        "client_certificate",
                        "client_certificate_path",
                        "client_key",
                        "client_key_path",
                        "client_key_password",
                        "mca_certificate",
                        "mca_certificate_path",
                        "mca_key",
                        "mca_key_path",
                        "mca_key_password",
                    ]
                    .contains(&key.as_str())
                    {
                        problems.push(format!("{what} endpoint: tls: unknown field: {key}"));
                    }
                }
                for key in [
                    "system_trust_disabled",
                    "client_key_password",
                    "mca_certificate",
                    "mca_certificate_path",
                    "mca_key",
                    "mca_key_path",
                    "mca_key_password",
                ] {
                    if tls.get(key).is_some_and(|v| {
                        !v.is_null()
                            && v != &Value::Bool(false)
                            && v != &Value::String(String::new())
                            && v != &Value::Array(Vec::new())
                    }) {
                        problems.push(format!("{what} endpoint: unimplemented field: tls.{key}"));
                    }
                }
                get_bool(tls, "system_trust_disabled");
                out.tls_insecure = get_bool(tls, "insecure");
                out.tls_server_name = get_str(tls, "server_name").unwrap_or_default();
                out.tls_peer_fingerprint = get_str_list(tls, "peer_fingerprint");
                out.tls_certificate_authority = get_str_list(tls, "certificate_authority");
                out.tls_certificate_authority_path =
                    get_str(tls, "certificate_authority_path").unwrap_or_default();
                out.tls_client_certificate = get_str_list(tls, "client_certificate");
                out.tls_client_certificate_path =
                    get_str(tls, "client_certificate_path").unwrap_or_default();
                out.tls_client_key = get_str_list(tls, "client_key");
                out.tls_client_key_path = get_str(tls, "client_key_path").unwrap_or_default();
            }
        }
    }
    // Nested token/mobile/csd/hip/tncc/fortinet/form_entries
    // (option/openconnect.go).
    if let Some(token) = nested_obj(obj, "token", what, &mut problems) {
        check_keys(
            token,
            &[
                "mode",
                "secret",
                "secret_path",
                "pin",
                "password",
                "device_id",
                "counter",
            ],
            "openconnect.token",
        )?;
        out.token_mode = get_str(token, "mode").unwrap_or_default();
        if out.token_mode.is_empty() {
            problems.push("openconnect token: mode is required".to_string());
        }
        if !matches!(
            out.token_mode.as_str(),
            "" | "totp" | "hotp" | "stoken" | "oidc"
        ) {
            problems.push(format!(
                "openconnect token: unknown mode: {}",
                out.token_mode
            ));
        }
        out.token_secret = get_str(token, "secret").unwrap_or_default();
        out.token_secret_path = get_str(token, "secret_path").unwrap_or_default();
        out.token_pin = get_str(token, "pin").unwrap_or_default();
        out.token_password = get_str(token, "password").unwrap_or_default();
        out.token_device_id = get_str(token, "device_id").unwrap_or_default();
        out.token_counter = strict_u64(token, "counter", "openconnect.token", &mut problems);
    }
    if let Some(mobile) = nested_obj(obj, "mobile", what, &mut problems) {
        check_keys(
            mobile,
            &["platform_version", "device_type", "device_unique_id"],
            "openconnect.mobile",
        )?;
        out.mobile_platform_version = get_str(mobile, "platform_version").unwrap_or_default();
        out.mobile_device_type = get_str(mobile, "device_type").unwrap_or_default();
        out.mobile_device_unique_id = get_str(mobile, "device_unique_id").unwrap_or_default();
    }
    if let Some(csd) = nested_obj(obj, "csd", what, &mut problems) {
        check_keys(csd, &["wrapper_path"], "openconnect.csd")?;
        out.csd_wrapper_path = get_str(csd, "wrapper_path").unwrap_or_default();
    }
    if let Some(hip) = nested_obj(obj, "hip", what, &mut problems) {
        check_keys(hip, &["wrapper_path"], "openconnect.hip")?;
        out.hip_wrapper_path = get_str(hip, "wrapper_path").unwrap_or_default();
    }
    if let Some(tncc) = nested_obj(obj, "tncc", what, &mut problems) {
        check_keys(
            tncc,
            &[
                "wrapper_path",
                "device_id",
                "user_agent",
                "machine_identification_enabled",
                "certificate_authority_path",
                "client_certificate",
                "client_certificate_path",
                "client_key",
                "client_key_path",
                "client_key_password",
                "mca_certificate",
                "mca_certificate_path",
                "mca_key",
                "mca_key_path",
                "mca_key_password",
                "certificates",
            ],
            "openconnect.tncc",
        )?;
        out.tncc_wrapper_path = get_str(tncc, "wrapper_path").unwrap_or_default();
        out.tncc_device_id = get_str(tncc, "device_id").unwrap_or_default();
        out.tncc_user_agent = get_str(tncc, "user_agent").unwrap_or_default();
        out.tncc_machine_identification_enabled = get_bool(tncc, "machine_identification_enabled");
        if let Some(certs) = nested_arr(tncc, "certificates", "openconnect.tncc", &mut problems) {
            for (i, cert) in certs.iter().enumerate() {
                match cert.as_object() {
                    Some(cert) => {
                        check_keys(
                            cert,
                            &["certificate", "certificate_path"],
                            "openconnect.tncc.certificates[]",
                        )?;
                        let parts = get_str_list(cert, "certificate");
                        let path = get_str(cert, "certificate_path");
                        out.tncc_certificates
                            .push(path.unwrap_or_else(|| parts.join("\n")));
                    }
                    None if cert.is_null() => out.tncc_certificates.push(String::new()),
                    None => problems.push(format!(
                        "openconnect endpoint: tncc.certificates[{i}] must be an object"
                    )),
                }
            }
        }
    }
    if let Some(host_check) = nested_obj(obj, "fortinet_host_check", what, &mut problems) {
        check_keys(
            host_check,
            &["hostcheck", "check_virtual_desktop"],
            "openconnect.fortinet_host_check",
        )?;
        out.fortinet_hostcheck = get_str(host_check, "hostcheck").unwrap_or_default();
        out.fortinet_check_virtual_desktop =
            get_str(host_check, "check_virtual_desktop").unwrap_or_default();
    }
    if let Some(entries) = nested_arr(obj, "form_entries", what, &mut problems) {
        for (i, entry) in entries.iter().enumerate() {
            match entry.as_object() {
                Some(entry) => {
                    check_keys(
                        entry,
                        &["form_id", "submission_key", "name", "value", "promote"],
                        "openconnect.form_entries",
                    )?;
                    out.form_entries.push(OpenConnectFormEntry {
                        form_id: get_str(entry, "form_id").unwrap_or_default(),
                        submission_key: get_str(entry, "submission_key").unwrap_or_default(),
                        name: get_str(entry, "name").unwrap_or_default(),
                        value: get_str(entry, "value").unwrap_or_default(),
                        promote: get_bool(entry, "promote"),
                    });
                }
                None if entry.is_null() => out.form_entries.push(OpenConnectFormEntry {
                    form_id: String::new(),
                    submission_key: String::new(),
                    name: String::new(),
                    value: String::new(),
                    promote: false,
                }),
                None => problems.push(format!(
                    "openconnect endpoint: form_entries[{i}] must be an object"
                )),
            }
        }
    }
    finish(problems, out)
}
