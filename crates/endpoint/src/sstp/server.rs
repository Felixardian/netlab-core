//! Split from `sstp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- Server endpoint ----

pub fn validate_server(tag: &str, options: &SstpServerOptions) -> Result<(), CoreError> {
    let mut problems = options.common.start_problems("sstp-server");
    problems.extend(crate::stack::listen_problems(&options.listen));
    match &options.tls {
        None => problems.push("tls (required for SSTP HTTPS)".into()),
        Some(tls) if !tls.enabled => {
            problems.push("tls.enabled=false (SSTP requires HTTPS)".into())
        }
        Some(tls) if tls.certificate_provider.is_some() || tls.acme.is_some() => problems.push(
            "tls.certificate_provider/acme (crypto binding needs a static certificate)".into(),
        ),
        _ => {}
    }
    problems.extend(auth_problems(&options.auth_methods));
    let methods = auth_methods(&options.auth_methods);
    if methods.contains(&AuthMethod::EapTls) && options.eap_tls.is_none() {
        problems.push("eap_tls (client_certificate required for eap-tls)".into());
    }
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
    if !options.search_domains.is_empty() {
        // Parsed/validated in option; the DHCP-Inform push
        // is not implemented, so refuse explicitly instead
        // of silently dropping the domains.
        problems.push("search_domains (DHCP-Inform push unimplemented)".into());
    }
    if let Some(eap) = &options.eap_tls {
        eap_tls_pem_problems(
            &mut problems,
            "client_certificate",
            &eap.client_certificate,
            &eap.client_certificate_path,
            "CERTIFICATE",
        );
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "sstp-server endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    Ok(())
}

pub(super) fn server_cert_der(options: &SstpServerOptions) -> Result<Vec<u8>, CoreError> {
    let tls = options
        .tls
        .as_ref()
        .ok_or_else(|| msg("sstp-server: missing tls"))?;
    let pem = if !tls.certificate.is_empty() {
        tls.certificate.join("\n")
    } else if !tls.certificate_path.is_empty() {
        std::fs::read_to_string(&tls.certificate_path)
            .map_err(|e| msg(format!("sstp-server: read certificate: {e}")))?
    } else {
        return Err(msg("sstp-server: missing tls certificate"));
    };
    tls::tls::pem_blocks(&pem, "CERTIFICATE")
        .into_iter()
        .next()
        .ok_or_else(|| msg("sstp-server: failed to parse tls certificate"))
}

pub(super) type ServerSessions = Arc<Mutex<Vec<(Vec<IpAddr>, mpsc::Sender<Vec<u8>>)>>>;

pub async fn start_server(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: SstpServerOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    validate_server(&tag, &options)?;
    let eap_tls = server_eap_tls_material(&options)?;
    let cert_der = server_cert_der(&options)?;
    let tls = options.tls.clone().unwrap();
    let tls_config = tls::tls::tls_server_config(&tls, &["http/1.1"])?;
    let addresses: Vec<(IpAddr, u8)> = options
        .address
        .iter()
        .filter_map(|value| parse_prefix(value))
        .collect();
    if addresses.is_empty() {
        return Err(msg(format!("sstp-server endpoint {tag}: missing address")));
    }
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    let mut listen = options.listen.clone();
    if listen.listen_port == 0 {
        listen.listen_port = DEFAULT_PORT;
    }
    let bind = listen.tcp_socket_addr();
    let listener = net::bind_tcp_listener(bind, &listen.dialer)
        .await
        .map_err(|e| msg(format!("sstp-server listen {bind}: {e}")))?;
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let forwarder = Forwarder {
        engine: engine.clone(),
        inbound: tag.clone(),
        udp_timeout: options.common.udp_timeout_duration(),
        udp_nat_max: options.common.udp_nat_max,
        udp_mapping: crate::stack::nat_behavior(&options.common.udp_mapping),
        udp_filtering: crate::stack::nat_behavior(&options.common.udp_filtering),
        user_lookup: None,
        dst_rewrite: None,
        reply_source: None,
    };
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses.clone(),
        mtu,
        options.common.udp_timeout_duration(),
        Some(forwarder),
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    let sessions: ServerSessions = Arc::new(Mutex::new(Vec::new()));
    let sessions_out = sessions.clone();
    runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            let Some(parsed) = netstack::stack::parse_ip(&packet) else {
                continue;
            };
            let sender = sessions_out
                .lock()
                .unwrap()
                .iter()
                .find(|(ips, _)| ips.contains(&parsed.dst))
                .map(|(_, sender)| sender.clone());
            if let Some(sender) = sender {
                let _ = sender.try_send(packet);
            }
        }
    });
    let pool = Arc::new(Mutex::new(AddressPool {
        prefixes: addresses.clone(),
        assigned: HashSet::new(),
    }));
    runtime::spawn_scoped(async move {
        loop {
            let Ok((tcp, _peer)) = listener.accept().await else {
                break;
            };
            let tag = tag.clone();
            let options = options.clone();
            let addresses = addresses.clone();
            let tls_config = tls_config.clone();
            let cert_der = cert_der.clone();
            let eap_tls = eap_tls.clone();
            let inner_tx = inner_tx.clone();
            let sessions = sessions.clone();
            let pool = pool.clone();
            runtime::spawn_scoped(async move {
                let _ = serve_connection(
                    tag,
                    options,
                    addresses,
                    tls_config,
                    cert_der,
                    eap_tls,
                    Box::pin(tcp),
                    inner_tx,
                    sessions,
                    pool,
                )
                .await;
            });
        }
    });
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_connection(
    _tag: String,
    options: SstpServerOptions,
    addresses: Vec<(IpAddr, u8)>,
    tls_config: Arc<rustls::ServerConfig>,
    cert_der: Vec<u8>,
    eap_tls: Option<EapTlsMaterial>,
    tcp: BoxStream,
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: ServerSessions,
    pool: Arc<Mutex<AddressPool>>,
) -> Result<(), CoreError> {
    let stream = tls::tls::tls_accept(tcp, tls_config, Some(HANDSHAKE_TIMEOUT)).await?;
    let mut conn = SstpConn {
        stream,
        buffer: Vec::new(),
    };
    let headers = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn.read_http_headers())
        .await
        .map_err(|_| msg("sstp-server: HTTPS request timeout"))??;
    let request_line = headers.lines().next().unwrap_or_default();
    if !request_line.starts_with("SSTP_DUPLEX_POST ") || !request_line.contains(SSTP_URI) {
        let response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let _ = conn.stream.write_all(response.as_bytes()).await;
        return Err(msg(format!(
            "sstp-server: invalid HTTPS request: {request_line}"
        )));
    }
    let response = "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nServer: Microsoft-HTTPAPI/2.0\r\n\r\n";
    conn.stream
        .write_all(response.as_bytes())
        .await
        .map_err(|e| msg(format!("sstp-server: HTTPS response: {e}")))?;
    conn.stream
        .flush()
        .await
        .map_err(|e| msg(format!("sstp-server: HTTPS response: {e}")))?;
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    let dns_push: Vec<Ipv4Addr> = options
        .dns
        .iter()
        .filter_map(|value| value.parse::<Ipv4Addr>().ok())
        .collect();
    let wins_push: Vec<Ipv4Addr> = options
        .wins
        .iter()
        .filter_map(|value| value.parse::<Ipv4Addr>().ok())
        .collect();
    let mut negotiator = Negotiator::new(SessionConfig {
        role: Role::Server,
        username: String::new(),
        identity: String::new(),
        password: String::new(),
        users: options.users.clone(),
        auth: auth_methods(&options.auth_methods),
        mppe: options.mppe,
        mtu,
        addresses,
        dns_push,
        wins_push,
        pool: Some(pool.clone()),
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
    let assigned = result.established.addresses.clone();
    let ips: Vec<IpAddr> = assigned.iter().map(|(ip, _)| *ip).collect();
    let (packet_tx, packet_rx) = mpsc::channel::<Vec<u8>>(1024);
    sessions.lock().unwrap().push((ips.clone(), packet_tx));
    run_data_plane(
        conn,
        result.established,
        result.send_acfc,
        result.send_pfc,
        packet_rx,
        inner_tx,
    )
    .await;
    sessions
        .lock()
        .unwrap()
        .retain(|(session_ips, _)| session_ips != &ips);
    pool.lock().unwrap().release(&assigned);
    Ok(())
}
