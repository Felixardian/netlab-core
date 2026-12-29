//! Split from `sstp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- Client endpoint ----

/// Validate eap_tls certificate material the way
/// protocol/sstp/tls.go builds it at construction: PEM
/// blocks must parse and referenced files must read.
pub(super) fn eap_tls_pem_problems(
    problems: &mut Vec<String>,
    field: &str,
    inline: &[String],
    paths: &[String],
    kind: &str,
) {
    if !inline.is_empty() && tls::tls::pem_blocks(&inline.join("\n"), kind).is_empty() {
        problems.push(format!("eap_tls.{field}: invalid {kind} PEM"));
    }
    for path in paths.iter().filter(|path| !path.is_empty()) {
        match std::fs::read_to_string(path) {
            Ok(pem) => {
                if tls::tls::pem_blocks(&pem, kind).is_empty() {
                    problems.push(format!("eap_tls.{field}: invalid {kind} PEM in {path}"));
                }
            }
            Err(e) => problems.push(format!("eap_tls.{field}: read {path}: {e}")),
        }
    }
}

pub fn validate_client(tag: &str, options: &SstpClientOptions) -> Result<(), CoreError> {
    let mut problems = options.common.start_problems("sstp-client");
    let methods = auth_methods(&options.auth_methods);
    if options.username.is_empty() && !methods.contains(&AuthMethod::EapTls) {
        // EAP-TLS authenticates by certificate; the EAP
        // identity then comes from `identity` (possibly
        // empty, server uses the certificate).
        problems.push("username (required for PPP authentication)".into());
    }
    if methods.contains(&AuthMethod::EapTls) {
        match &options.eap_tls {
            None => {
                problems.push("eap_tls (client_certificate/client_key required for eap-tls)".into())
            }
            Some(eap)
                if (eap.client_certificate.is_empty()
                    && eap.client_certificate_path.is_empty())
                    || (eap.client_key.is_empty() && eap.client_key_path.is_empty()) =>
            {
                problems.push("eap_tls.client_certificate/client_key (required for eap-tls)".into())
            }
            _ => {}
        }
    }
    if let Some(tls) = &options.tls {
        if !tls.enabled {
            problems.push("tls.enabled=false (SSTP requires HTTPS)".into());
        }
    }
    problems.extend(auth_problems(&options.auth_methods));
    if options.mppe
        && !options.auth_methods.is_empty()
        && !methods.iter().any(|m| {
            matches!(
                m,
                AuthMethod::MsChapV2
                    | AuthMethod::EapMsChapV2
                    | AuthMethod::MsChap
                    | AuthMethod::EapTls
            )
        })
    {
        problems
            .push("mppe (requires mschapv2/eap-mschapv2/mschap/eap-tls keying material)".into());
    }
    if let Some(eap) = &options.eap_tls {
        eap_tls_pem_problems(
            &mut problems,
            "certificate",
            &eap.certificate,
            std::slice::from_ref(&eap.certificate_path),
            "CERTIFICATE",
        );
        eap_tls_pem_problems(
            &mut problems,
            "client_certificate",
            &eap.client_certificate,
            std::slice::from_ref(&eap.client_certificate_path),
            "CERTIFICATE",
        );
        eap_tls_pem_problems(
            &mut problems,
            "client_key",
            &eap.client_key,
            std::slice::from_ref(&eap.client_key_path),
            concat!("PRIVATE ", "KEY"),
        );
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "sstp-client endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    Ok(())
}

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: SstpClientOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    validate_client(&tag, &options)?;
    // Resolve EAP-TLS material before dialing so PEM/config
    // errors are explicit start failures.
    let eap_tls = client_eap_tls_material(&options)?;
    let port = if options.server_port == 0 {
        DEFAULT_PORT
    } else {
        options.server_port
    };
    let target = Target {
        host: options.server.clone(),
        port,
        network: "tcp".into(),
        inbound: tag.clone(),
        meta: Default::default(),
    };
    let stream = engine
        .dial_resolved_server(
            options.common.detour.as_deref(),
            options.common.domain_resolver.as_ref(),
            &target,
        )
        .await?;
    let mut tls = options.tls.clone().unwrap_or_default();
    tls.enabled = true;
    if tls.alpn.is_empty() {
        tls.alpn = vec!["http/1.1".to_string()];
    }
    let (stream, cert_der) =
        tls::tls::tls_wrap_peer_certificate(stream, &tls, &options.server).await?;
    let mut conn = SstpConn {
        stream,
        buffer: Vec::new(),
    };
    let correlation: [u8; 16] = random_bytes()?;
    let guid = format!(
        "{{{:08x}-{:04x}-{:04x}-{:04x}-{:012x}}}",
        u32::from_be_bytes(correlation[0..4].try_into().unwrap()),
        u16::from_be_bytes(correlation[4..6].try_into().unwrap()),
        u16::from_be_bytes(correlation[6..8].try_into().unwrap()),
        u16::from_be_bytes(correlation[8..10].try_into().unwrap()),
        u64::from_be_bytes([
            0,
            0,
            correlation[10],
            correlation[11],
            correlation[12],
            correlation[13],
            correlation[14],
            correlation[15],
        ])
    );
    // option/sstp.go host overrides the HTTPS Host header.
    let host = if !options.host.is_empty() {
        options.host.clone()
    } else if port == DEFAULT_PORT {
        options.server.clone()
    } else {
        format!("{}:{port}", options.server)
    };
    let request = format!(
        "SSTP_DUPLEX_POST {SSTP_URI} HTTP/1.1\r\nHost: {host}\r\nSSTPCORRELATIONID: {guid}\r\nContent-Length: 18446744073709551615\r\n\r\n"
    );
    conn.stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| msg(format!("sstp: HTTPS request: {e}")))?;
    conn.stream
        .flush()
        .await
        .map_err(|e| msg(format!("sstp: HTTPS request: {e}")))?;
    let headers = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn.read_http_headers())
        .await
        .map_err(|_| msg("sstp: HTTPS response timeout"))??;
    let status = headers.lines().next().unwrap_or_default().to_string();
    if !status.contains(" 200") {
        return Err(msg(format!(
            "sstp-client endpoint {tag}: HTTPS handshake rejected: {status}"
        )));
    }
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    let addresses: Vec<(IpAddr, u8)> = options
        .address
        .iter()
        .filter_map(|value| parse_prefix(value))
        .collect();
    let mut negotiator = Negotiator::new(SessionConfig {
        role: Role::Client,
        username: options.username.clone(),
        identity: options.identity.clone(),
        password: options.password.clone(),
        users: Vec::new(),
        auth: auth_methods(&options.auth_methods),
        mppe: options.mppe,
        mtu,
        addresses,
        dns_push: Vec::new(),
        wins_push: Vec::new(),
        pool: None,
        eap_tls,
    })?;
    let result = run_handshake(
        &mut conn,
        &mut negotiator,
        BindingContext {
            hash_protocol: HASH_SHA256,
            nonce: [0; 32],
            cert_der,
        },
    )
    .await?;
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        result.established.addresses.clone(),
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    if !result.established.dns.is_empty() {
        handle.set_dns_config(adapter::EndpointDnsConfig {
            resolvers: vec![adapter::EndpointDnsResolver {
                addresses: result
                    .established
                    .dns
                    .iter()
                    .map(|ip| SocketAddr::new(*ip, 53))
                    .collect(),
                ..Default::default()
            }],
            // IPCP DNS are general resolvers; no split
            // domains are pushed over PPP.
            default_requires_no_split: true,
            ..Default::default()
        });
    }
    runtime::spawn_scoped(run_data_plane(
        conn,
        result.established,
        result.send_acfc,
        result.send_pfc,
        packet_out_rx,
        inner_tx,
    ));
    Ok(handle)
}
