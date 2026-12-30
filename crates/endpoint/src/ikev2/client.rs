//! Split from `ikev2.rs` (layout batch 4, pure move).

use super::*;

// ---- Client ----

/// UDP transport: direct socket, or a detour packet connection
/// (DialerOptions.detour; NAT-D then hashes an unspecified local
/// address, which reads as NAT detected and selects UDP
/// encapsulation -- the safe outcome through a proxy).
pub(super) enum IkeTransport {
    Socket(Arc<UdpSocket>),
    Detour(adapter::PacketConn),
    /// RFC 8229 TCP encapsulation: 2-byte big-endian length
    /// prefix per packet; IKE packets keep the 4-byte
    /// non-ESP marker, Child SA packets are raw.
    Tcp {
        read: Mutex<tokio::io::ReadHalf<common::BoxStream>>,
        write: Mutex<tokio::io::WriteHalf<common::BoxStream>>,
    },
}

impl IkeTransport {
    pub(super) fn is_tcp(&self) -> bool {
        matches!(self, IkeTransport::Tcp { .. })
    }
}

impl IkeTransport {
    pub(super) async fn send(&self, peer: SocketAddr, data: &[u8]) -> Result<(), CoreError> {
        match self {
            IkeTransport::Socket(socket) => socket
                .send_to(data, peer)
                .await
                .map(|_| ())
                .map_err(|e| msg(format!("ikev2: send: {e}"))),
            IkeTransport::Detour(conn) => {
                conn.send_to(
                    data,
                    &common::UdpAddr::new(peer.ip().to_string(), peer.port()),
                )
                .await
            }
            IkeTransport::Tcp { write, .. } => {
                let mut frame = Vec::with_capacity(2 + data.len());
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                frame.extend_from_slice(data);
                let mut write = write.lock().await;
                write
                    .write_all(&frame)
                    .await
                    .map_err(|e| msg(format!("ikev2: tcp send: {e}")))
            }
        }
    }
    pub(super) async fn recv(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, Option<SocketAddr>), CoreError> {
        match self {
            IkeTransport::Socket(socket) => socket
                .recv_from(buf)
                .await
                .map(|(n, src)| (n, Some(src)))
                .map_err(|e| msg(format!("ikev2: receive: {e}"))),
            IkeTransport::Detour(conn) => {
                let (src, data) = conn.recv_from().await?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, src.ip().map(|ip| SocketAddr::new(ip, src.port))))
            }
            IkeTransport::Tcp { read, .. } => {
                let mut read = read.lock().await;
                let mut header = [0u8; 2];
                read.read_exact(&mut header)
                    .await
                    .map_err(|e| msg(format!("ikev2: tcp receive: {e}")))?;
                let length = u16::from_be_bytes(header) as usize;
                if length == 0 {
                    // RFC 8229 keepalive / stream sync.
                    return Ok((0, None));
                }
                if length > buf.len() {
                    return Err(msg("ikev2: tcp frame too large"));
                }
                read.read_exact(&mut buf[..length])
                    .await
                    .map_err(|e| msg(format!("ikev2: tcp receive: {e}")))?;
                Ok((length, None))
            }
        }
    }
}

pub(super) async fn connect_tcp_transport(
    peer: SocketAddr,
) -> Result<(IkeTransport, SocketAddr), CoreError> {
    let stream = net::connect_tcp(peer)
        .await
        .map_err(|e| msg(format!("ikev2: tcp connect {peer}: {e}")))?;
    let local_addr = stream.local_addr().unwrap_or(peer);
    Ok((tcp_transport(Box::pin(stream)), local_addr))
}

pub(super) fn tcp_transport(stream: common::BoxStream) -> IkeTransport {
    let (read, write) = tokio::io::split(stream);
    IkeTransport::Tcp {
        read: Mutex::new(read),
        write: Mutex::new(write),
    }
}

// Initial TCP and UDP-to-TCP fallback must use the same outbound.
// A detoured stream has no meaningful local interface address for NAT-D.
async fn dial_ike_tcp(
    engine: &dyn adapter::DialContext,
    detour: Option<&str>,
    inbound: &str,
    peer: SocketAddr,
) -> Result<(IkeTransport, SocketAddr), CoreError> {
    let Some(tag) = detour else {
        return connect_tcp_transport(peer).await;
    };
    let target = common::Target {
        host: peer.ip().to_string(),
        port: peer.port(),
        network: "tcp".into(),
        inbound: inbound.to_string(),
        meta: Default::default(),
    };
    let stream = engine.dial_detour(Some(tag), &target).await?;
    let local = if peer.is_ipv6() {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    };
    Ok((tcp_transport(stream), SocketAddr::new(local, 0)))
}

/// Verify the responder's AUTH: shared-key MIC when method 2
/// (PSK configured), otherwise X.509 certificate signature
/// against the configured roots (system roots when unset).
pub(super) fn verify_responder_auth(
    auth: &IkePayload,
    certs: &[Vec<u8>],
    signed_octets: &[u8],
    psk: Option<&[u8]>,
    configured_roots: &[Vec<u8>],
    expected_identity: &str,
) -> Result<(), CoreError> {
    if auth.body.first() == Some(&2) {
        let Some(psk) = psk else {
            return Err(msg(
                "ikev2-client: responder used shared-key AUTH but no pre_shared_key is configured",
            ));
        };
        if !verify_auth(psk, signed_octets, auth) {
            return Err(msg("ikev2-client: responder AUTH verification failed"));
        }
        return Ok(());
    }
    let roots;
    let roots_ref: &[Vec<u8>] = if configured_roots.is_empty() {
        roots = (*tls::tls::effective_roots(&common::TlsOptions::default())?).clone();
        &roots
    } else {
        configured_roots
    };
    crate::ikev2::auth::verify_peer_certificate(
        certs,
        roots_ref,
        Some(expected_identity),
        true,
        &auth.body,
        signed_octets,
    )
}

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: IkeV2ClientOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut problems = options.common.start_problems("ikev2-client");
    // Authentication mode (option/ikev2.go): exactly one client
    // credential — pre_shared_key, client_certificate/client_key,
    // username/password (EAP-MSCHAPv2) or eap_tls. `certificate`
    // is the trust root set for the responder's certificate.
    let client_identity = crate::ikev2::auth::load_identity(
        &options.client_certificate,
        &options.client_certificate_path,
        &options.client_key,
        &options.client_key_path,
        "client",
    )?;
    let server_roots = crate::ikev2::auth::load_certificates(
        &options.certificate,
        &options.certificate_path,
        "server",
    )?;
    let has_psk = !options.pre_shared_key.is_empty();
    let has_user = !options.username.is_empty() || !options.password.is_empty();
    if has_user && (options.username.is_empty() || options.password.is_empty()) {
        problems.push("username and password must be provided together".into());
    }
    let modes = has_psk as usize
        + client_identity.is_some() as usize
        + has_user as usize
        + options.eap_tls.is_some() as usize;
    if modes == 0 {
        problems.push(
            "missing authentication (pre_shared_key, client_certificate/client_key, username/password or eap_tls)"
                .into(),
        );
    } else if modes > 1 {
        problems.push(
            "multiple client authentication methods configured (choose one of pre_shared_key, client_certificate/client_key, username/password, eap_tls)"
                .into(),
        );
    }
    // EAP-TLS material, loaded up front so config errors are
    // explicit at start.
    #[allow(clippy::type_complexity)]
    let mut eap_tls_material: Option<(Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u8>, String, String)> = None;
    if let Some(eap_tls) = &options.eap_tls {
        let roots = crate::ikev2::auth::load_certificates(
            &eap_tls.certificate,
            &eap_tls.certificate_path,
            "eap_tls server",
        )?;
        let identity = crate::ikev2::auth::load_identity(
            &eap_tls.client_certificate,
            &eap_tls.client_certificate_path,
            &eap_tls.client_key,
            &eap_tls.client_key_path,
            "eap_tls client",
        )?;
        match identity {
            Some(identity) => {
                let key_der = crate::ikev2::auth::load_key_der(
                    &eap_tls.client_key,
                    &eap_tls.client_key_path,
                    "eap_tls client",
                )?
                .unwrap_or_default();
                let server_name = if eap_tls.server_name.is_empty() {
                    options.server.clone()
                } else {
                    eap_tls.server_name.clone()
                };
                let eap_identity = if eap_tls.identity.is_empty() {
                    options.local_id.clone()
                } else {
                    eap_tls.identity.clone()
                };
                eap_tls_material = Some((
                    roots,
                    identity.chain_der,
                    key_der,
                    server_name,
                    eap_identity,
                ));
            }
            None => problems
                .push("eap_tls.client_certificate/client_key are required for EAP-TLS".into()),
        }
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "ikev2-client endpoint {tag}: {}",
            problems.join(", ")
        )));
    }
    check_proposal_strings(&options.ike_proposals, "ike_proposals")?;
    check_proposal_strings(&options.esp_proposals, "esp_proposals")?;

    let ips = engine
        .resolve_server(
            &options.server,
            options.common.domain_resolver.as_ref(),
            &tag,
        )
        .await?;
    let server_ip = ips.first().copied().ok_or_else(|| {
        msg(format!(
            "ikev2-client endpoint {tag}: server did not resolve"
        ))
    })?;
    let server_port = if options.server_port == 0 {
        500
    } else {
        options.server_port
    };
    let nat_port = if options.nat_traversal_port == 0 {
        4500
    } else {
        options.nat_traversal_port
    };
    let encapsulation = options.transport == "udp_encapsulation";
    let use_tcp = options.transport == "tcp";
    // RFC 8229: TCP encapsulation normally uses port 4500;
    // an explicit server_port wins, then tcp_fallback_port.
    let tcp_port = if options.server_port != 0 {
        options.server_port
    } else if options.tcp_fallback_port != 0 {
        options.tcp_fallback_port
    } else {
        4500
    };
    let mut peer = SocketAddr::new(server_ip, if use_tcp { tcp_port } else { server_port });
    let bind: SocketAddr = if server_ip.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let (mut socket, mut local_addr) = if use_tcp {
        let (transport, local_addr) =
            dial_ike_tcp(&*engine, options.common.detour.as_deref(), &tag, peer).await?;
        (Arc::new(transport), local_addr)
    } else if let Some(detour) = &options.common.detour {
        let conn = Box::pin(engine.listen_packet_detour(
            detour,
            &common::UdpAddr::new(server_ip.to_string(), server_port),
            &tag,
        ))
        .await?;
        (Arc::new(IkeTransport::Detour(conn)), bind)
    } else {
        let socket = net::bind_udp(bind)
            .await
            .map_err(|e| msg(format!("ikev2-client bind: {e}")))?;
        let bound = socket.local_addr().unwrap();
        // The socket binds the wildcard address, so its local
        // address is unspecified; the MOBIKE route probe in
        // client_pump would observe the real source IP at its
        // first tick and report a spurious address change,
        // firing UPDATE_SA_ADDRESSES seconds after IKE_AUTH.
        // Baseline local_addr on the route-selected source IP
        // toward the peer so only genuine moves trigger
        // MOBIKE. (NAT-D source hashes are faked separately,
        // see nat_d_src_payload.)
        let local_addr = if bound.ip().is_unspecified() {
            probe_local_ip(peer)
                .map(|ip| SocketAddr::new(ip, bound.port()))
                .unwrap_or(bound)
        } else {
            bound
        };
        (Arc::new(IkeTransport::Socket(Arc::new(socket))), local_addr)
    };

    let spi_i = random_u64();
    let mut dh_group = DH_CURVE25519;
    let mut cookie: Option<Vec<u8>> = None;
    let (
        message1,
        message2,
        keys,
        nonce_i,
        nonce_r,
        spi_r,
        nat_detected,
        peer_schemes,
        nat_dst_hash,
        addke_selected,
        fragmentation_supported,
    ) = loop {
        let keypair = dh_generate(dh_group)?;
        let nonce_i = random_bytes(32);
        let addke_offer: Vec<u16> = match options.post_quantum.as_str() {
            "preferred" => vec![KE_MLKEM768, 0],
            "required" => vec![KE_MLKEM768],
            _ => Vec::new(),
        };
        let mut proposals: Vec<Proposal> = ike_encrs(&options.ike_proposals)
            .into_iter()
            .enumerate()
            .map(|(index, encr)| Proposal {
                num: (index + 1) as u8,
                protocol: 1,
                spi: vec![],
                dh_group: Some(dh_group),
                encr,
                integ: encr.is_cbc(),
                esn: false,
                addke: addke_offer.clone(),
            })
            .collect();
        if dh_group == DH_CURVE25519 {
            proposals.push(Proposal {
                num: (proposals.len() + 1) as u8,
                protocol: 1,
                spi: vec![],
                dh_group: Some(DH_P256),
                encr: proposals[0].encr,
                integ: proposals[0].integ,
                esn: false,
                addke: addke_offer.clone(),
            });
        }
        let mut payloads = Vec::new();
        if let Some(cookie) = &cookie {
            payloads.push(notify_payload(NOTIFY_COOKIE, cookie));
        }
        payloads.push(sa_payload(&proposals));
        let mut ke_body = Vec::new();
        ke_body.extend_from_slice(&dh_group.to_be_bytes());
        ke_body.extend_from_slice(&[0, 0]);
        ke_body.extend_from_slice(&keypair.public);
        payloads.push(IkePayload {
            payload_type: PL_KE,
            body: ke_body,
        });
        payloads.push(IkePayload {
            payload_type: PL_NONCE,
            body: nonce_i.clone(),
        });
        payloads.push(nat_d_src_payload(spi_i, 0, local_addr));
        payloads.push(nat_d_payload(NOTIFY_NAT_D_DST, spi_i, 0, peer));
        payloads.push(sig_hash_notify());
        if !socket.is_tcp() {
            // RFC 7383 §2.3: offer IKE fragmentation; only
            // used when the responder echoes it. Not offered
            // over TCP encapsulation, whose stream already
            // carries large messages unfragmented.
            payloads.push(notify_payload(NOTIFY_FRAGMENTATION_SUPPORTED, &[]));
        }
        if !options.post_quantum.is_empty() {
            payloads.push(notify_payload(NOTIFY_INTERMEDIATE_SUPPORTED, &[]));
        }
        let request = build_message(spi_i, 0, EX_SA_INIT, 0x08, 0, &payloads);
        let response = match exchange(
            &socket,
            peer,
            &request,
            encapsulation || peer.port() != 500 || socket.is_tcp(),
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                // RFC 8229 §3 fallback: UDP IKE_SA_INIT got
                // no response; retry the whole exchange over
                // TCP encapsulation when configured.
                if options.tcp_fallback && !socket.is_tcp() {
                    peer.set_port(tcp_port);
                    let (transport, tcp_local) =
                        dial_ike_tcp(&*engine, options.common.detour.as_deref(), &tag, peer)
                            .await?;
                    socket = Arc::new(transport);
                    local_addr = tcp_local;
                    cookie = None;
                    continue;
                }
                return Err(error);
            }
        };
        let message = parse_message(&response)?;
        if message.exchange != EX_SA_INIT {
            return Err(msg("ikev2-client: unexpected exchange in SA_INIT response"));
        }
        let notifies = message.notifies();
        if let Some((_, data)) = notifies.iter().find(|(t, _)| *t == NOTIFY_COOKIE) {
            if cookie.is_some() {
                return Err(msg("ikev2-client: repeated COOKIE notify"));
            }
            cookie = Some(data.clone());
            continue;
        }
        if let Some((_, data)) = notifies.iter().find(|(t, _)| *t == NOTIFY_INVALID_KE) {
            if data.len() != 2 {
                return Err(msg("ikev2-client: invalid INVALID_KE_PAYLOAD notify"));
            }
            dh_group = u16::from_be_bytes([data[0], data[1]]);
            continue;
        }
        if let Some((notify_type, _)) = notifies.iter().find(|(t, _)| *t < 16384) {
            return Err(msg(format!(
                "ikev2-client: SA_INIT error notify {notify_type}"
            )));
        }
        let sa = message
            .find(PL_SA)
            .ok_or_else(|| msg("ikev2-client: missing SAr1"))?;
        let chosen = parse_sa(&sa.body)?;
        let chosen = chosen
            .first()
            .ok_or_else(|| msg("ikev2-client: no acceptable IKE proposal chosen"))?;
        if chosen.dh_group != Some(dh_group) {
            return Err(msg("ikev2-client: responder chose different DH group"));
        }
        let ke = message
            .find(PL_KE)
            .ok_or_else(|| msg("ikev2-client: missing KEr"))?;
        if ke.body.len() < 4 {
            return Err(msg("ikev2-client: truncated KEr"));
        }
        let shared = dh_shared(&keypair, &ke.body[4..])?;
        let nonce_r = message
            .find(PL_NONCE)
            .ok_or_else(|| msg("ikev2-client: missing Nr"))?
            .body
            .clone();
        let spi_r = message.spi_r;
        let addke_selected = chosen.addke.first() == Some(&KE_MLKEM768);
        if options.post_quantum == "required" && !addke_selected {
            return Err(msg(
                "ikev2-client: post_quantum=required but responder did not select ML-KEM-768 ADDKE1",
            ));
        }
        if addke_selected
            && !notifies
                .iter()
                .any(|(t, _)| *t == NOTIFY_INTERMEDIATE_SUPPORTED)
        {
            return Err(msg(
                "ikev2-client: responder selected ADDKE1 without INTERMEDIATE_EXCHANGE_SUPPORTED",
            ));
        }
        let keys = derive_ike_keys_suite(&shared, &nonce_i, &nonce_r, spi_i, spi_r, chosen.encr);
        // NAT detection: compare NAT-D hashes against observed.
        let mut nat_detected = encapsulation;
        for (notify_type, data) in &notifies {
            let expected = match *notify_type {
                NOTIFY_NAT_D_SRC => {
                    nat_d_payload(NOTIFY_NAT_D_SRC, spi_i, spi_r, peer).body[4..].to_vec()
                }
                NOTIFY_NAT_D_DST => {
                    nat_d_payload(NOTIFY_NAT_D_DST, spi_i, spi_r, local_addr).body[4..].to_vec()
                }
                _ => continue,
            };
            if &expected != data {
                nat_detected = true;
            }
        }
        break (
            request,
            message.raw.clone(),
            keys,
            nonce_i,
            nonce_r,
            spi_r,
            nat_detected,
            peer_sig_schemes(&notifies),
            notifies
                .iter()
                .find(|(t, _)| *t == NOTIFY_NAT_D_DST)
                .map(|(_, data)| data.clone()),
            addke_selected,
            !socket.is_tcp()
                && notifies
                    .iter()
                    .any(|(t, _)| *t == NOTIFY_FRAGMENTATION_SUPPORTED),
        );
    };
    if nat_detected && peer.port() == 500 && !socket.is_tcp() {
        peer.set_port(nat_port);
    }
    // RFC 9370 IKE_INTERMEDIATE (message ID 1) carrying the
    // ML-KEM-768 encapsulation key; AUTH then starts at 2.
    let mut keys = keys;
    let mut auth_message_id = 1u32;
    let mut auth_iv_counter = 1u64;
    if addke_selected {
        let (dk, ek) = mlkem768_keypair();
        let inner = vec![ke_payload(KE_MLKEM768, &ek)];
        // ML-KEM-768 encapsulation key (1184 bytes) is the
        // canonical large message fragmentation exists for.
        let requests = build_sk_messages(
            spi_i,
            spi_r,
            EX_INTERMEDIATE,
            0x08,
            1,
            &keys.sk_ei,
            &inner,
            &mut auth_iv_counter,
            fragmentation_supported.then(|| udp_fragment_budget(peer.ip())),
        );
        let (message, resp_inner) = exchange_sk(
            &socket,
            peer,
            requests,
            &keys.sk_er,
            fragmentation_supported,
        )
        .await?;
        if message.exchange != EX_INTERMEDIATE {
            return Err(msg(
                "ikev2-client: unexpected exchange in INTERMEDIATE response",
            ));
        }
        let ke = resp_inner
            .iter()
            .find(|p| p.payload_type == PL_KE && p.body.len() >= 4)
            .ok_or_else(|| msg("ikev2-client: missing KE in INTERMEDIATE response"))?;
        if u16::from_be_bytes([ke.body[0], ke.body[1]]) != KE_MLKEM768 {
            return Err(msg(
                "ikev2-client: INTERMEDIATE KE method is not ML-KEM-768",
            ));
        }
        let shared = mlkem768_decapsulate(&dk, &ke.body[4..])?;
        keys = addke_derive_keys(&keys, &shared, &nonce_i, &nonce_r, spi_i, spi_r);
        auth_message_id = 2;
    }

    // IKE_AUTH (RFC 7296 §2.15; EAP rounds per §2.16).
    let esp_spi_in = random_u32();
    let id_i = id_payload(PL_IDI, &options.local_id, Some(local_addr.ip()));
    let mut signed = message1.clone();
    signed.extend_from_slice(&nonce_r);
    signed.extend_from_slice(&prf(&keys.sk_pi, &id_i.body));
    let eap_mode = has_user || options.eap_tls.is_some();
    let mut inner = vec![id_i];
    if !options.remote_id.is_empty() {
        inner.push(id_payload(PL_IDR, &options.remote_id, None));
    }
    if let Some(body) = crate::ikev2::auth::certreq_body(&server_roots) {
        inner.push(IkePayload {
            payload_type: PL_CERTREQ,
            body,
        });
    }
    if let Some(identity) = &client_identity {
        inner.extend(cert_payloads(&identity.chain_der));
        let auth_body = identity
            .key
            .auth_payload(&signed, peer_schemes.as_deref())?;
        inner.push(IkePayload {
            payload_type: PL_AUTH,
            body: auth_body,
        });
    } else if has_psk {
        inner.push(auth_payload(options.pre_shared_key.as_bytes(), &signed));
    }
    // EAP modes send no AUTH in the first request.
    inner.push(cp_payload(
        1,
        &[
            (1, vec![]),
            (2, vec![]),
            (3, vec![]),
            (8, vec![]),
            (10, vec![]),
            (13, vec![]),
            (15, vec![]),
            // RFC 8598 INTERNAL_DNS_DOMAIN: empty value in
            // CFG_REQUEST signals split-DNS support.
            (25, vec![]),
        ],
    ));
    let esp_cfg = esp_config(&options.esp_proposals);
    inner.push(sa_payload(&[Proposal {
        num: 1,
        protocol: esp_cfg.protocol,
        spi: esp_spi_in.to_be_bytes().to_vec(),
        dh_group: None,
        encr: esp_cfg.encr,
        integ: esp_cfg.encr != Encr::AesGcm256,
        esn: esp_cfg.esn,
        addke: Vec::new(),
    }]));
    if esp_cfg.transport_mode {
        inner.push(notify_payload(NOTIFY_USE_TRANSPORT_MODE, &[]));
    }
    let wildcard = vec![
        (
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
        ),
        (
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(std::net::Ipv6Addr::from(u128::MAX)),
        ),
    ];
    inner.push(ts_payload(PL_TSI, &wildcard));
    inner.push(ts_payload(PL_TSR, &wildcard));
    inner.push(notify_payload(NOTIFY_INITIAL_CONTACT, &[]));
    // MOBIKE (RFC 4555 §3.2): offered in IKE_AUTH; only used
    // when the responder also signals support. No additional
    // addresses are announced: this subset has no host
    // address enumeration API (common::egress exposes masked
    // prefixes, not host addresses), so the current pair is
    // the only announced pair and moves via
    // UPDATE_SA_ADDRESSES.
    inner.push(notify_payload(NOTIFY_MOBIKE_SUPPORTED, &[]));
    inner.push(notify_payload(NOTIFY_NO_ADDITIONAL, &[]));

    let expected_server_id = if options.remote_id.is_empty() {
        options.server.clone()
    } else {
        options.remote_id.clone()
    };
    let mut eap_tls_peer: Option<EapTlsPeer> = None;
    if let Some((roots, chain, key_der, server_name, _)) = &eap_tls_material {
        let roots = if roots.is_empty() {
            (*tls::tls::effective_roots(&common::TlsOptions::default())?).clone()
        } else {
            roots.clone()
        };
        eap_tls_peer = Some(EapTlsPeer::client(
            &roots,
            chain.clone(),
            key_der.clone(),
            server_name,
        )?);
    }
    let mut msk: Option<[u8; 64]> = None;
    let mut mschap_expected: Option<String> = None;
    let mut responder_verified = false;
    // IDr from the first IKE_AUTH response. With EAP the
    // final response need not repeat it (strongSwan sends
    // IDr only in the first response; RFC 7296 §2.16 final
    // AUTH is still computed over that IDr), so the MSK
    // verification below reuses the stashed body.
    let mut responder_id_body: Option<Vec<u8>> = None;
    let mut mobike_supported = false;
    let mut peer_additional: Vec<IpAddr> = Vec::new();
    let mut message_id = auth_message_id;
    let mut iv_counter = auth_iv_counter;
    let inner = loop {
        let requests = build_sk_messages(
            spi_i,
            spi_r,
            EX_AUTH,
            0x08,
            message_id,
            &keys.sk_ei,
            &inner,
            &mut iv_counter,
            fragmentation_supported.then(|| udp_fragment_budget(peer.ip())),
        );
        let (message, resp_inner) = exchange_sk(
            &socket,
            peer,
            requests,
            &keys.sk_er,
            fragmentation_supported,
        )
        .await?;
        if message.exchange != EX_AUTH {
            return Err(msg("ikev2-client: unexpected exchange in AUTH response"));
        }
        if has_notify(&resp_inner, NOTIFY_MOBIKE_SUPPORTED) {
            mobike_supported = true;
        }
        if let Some(addresses) = parse_additional_addresses(&resp_inner) {
            peer_additional = addresses;
        }
        let find = |payload_type: u8| resp_inner.iter().find(|p| p.payload_type == payload_type);
        for notify in resp_inner.iter().filter(|p| p.payload_type == PL_NOTIFY) {
            if notify.body.len() >= 4 {
                let notify_type = u16::from_be_bytes([notify.body[2], notify.body[3]]);
                if notify_type < 16384 {
                    return Err(msg(format!(
                        "ikev2-client: IKE_AUTH error notify {notify_type} (authentication failed?)"
                    )));
                }
            }
        }
        // Responder authentication arrives in the first response
        // (and again, MSK-keyed, in the EAP final response).
        if !responder_verified {
            let id_r = find(PL_IDR).ok_or_else(|| msg("ikev2-client: missing IDr"))?;
            if !options.remote_id.is_empty() {
                let expected = id_payload(PL_IDR, &options.remote_id, None);
                if expected.body != id_r.body {
                    return Err(msg("ikev2-client: remote_id mismatch"));
                }
            }
            let auth = find(PL_AUTH).ok_or_else(|| msg("ikev2-client: missing AUTH"))?;
            let mut signed_r = message2.clone();
            signed_r.extend_from_slice(&nonce_i);
            signed_r.extend_from_slice(&prf(&keys.sk_pr, &id_r.body));
            verify_responder_auth(
                auth,
                &collect_certs(&resp_inner),
                &signed_r,
                has_psk.then_some(options.pre_shared_key.as_bytes()),
                &server_roots,
                &expected_server_id,
            )?;
            responder_id_body = Some(id_r.body.clone());
            responder_verified = true;
        }
        if find(PL_SA).is_some() {
            // Final response.
            if eap_mode {
                let msk =
                    msk.ok_or_else(|| msg("ikev2-client: final IKE_AUTH before EAP completed"))?;
                let auth = find(PL_AUTH).ok_or_else(|| msg("ikev2-client: missing final AUTH"))?;
                // IDr may be omitted in the EAP final
                // response (strongSwan); reuse the first
                // response's IDr. If repeated, it must match.
                let id_r_body = match find(PL_IDR) {
                    Some(id_r) => {
                        if let Some(first) = &responder_id_body {
                            if *first != id_r.body {
                                return Err(msg(
                                    "ikev2-client: IDr changed between IKE_AUTH responses",
                                ));
                            }
                        }
                        id_r.body.clone()
                    }
                    None => responder_id_body
                        .clone()
                        .ok_or_else(|| msg("ikev2-client: missing IDr"))?,
                };
                let mut signed_r = message2.clone();
                signed_r.extend_from_slice(&nonce_i);
                signed_r.extend_from_slice(&prf(&keys.sk_pr, &id_r_body));
                if !verify_auth(&msk, &signed_r, auth) {
                    return Err(msg(
                        "ikev2-client: responder final AUTH (EAP MSK) verification failed",
                    ));
                }
            }
            break resp_inner;
        }
        if !eap_mode {
            return Err(msg("ikev2-client: IKE_AUTH response without SAr2"));
        }
        let eap = find(PL_EAP)
            .and_then(|payload| parse_eap(&payload.body))
            .ok_or_else(|| msg("ikev2-client: IKE_AUTH response without EAP payload"))?;
        message_id += 1;
        if message_id > 32 {
            return Err(msg("ikev2-client: too many EAP rounds"));
        }
        let reply: EapPacket = match eap.code {
            4 => return Err(msg("ikev2-client: EAP failure from server")),
            3 => {
                // EAP-Success: final AUTH keyed by the MSK.
                let msk_value = msk
                    .ok_or_else(|| msg("ikev2-client: EAP success before key material derived"))?;
                inner = vec![auth_payload(&msk_value, &signed)];
                continue;
            }
            1 => match eap.eap_type {
                Some(EAP_TYPE_IDENTITY) => {
                    let identity = if let Some((_, _, _, _, eap_identity)) = &eap_tls_material {
                        eap_identity.clone()
                    } else {
                        options.username.clone()
                    };
                    EapPacket {
                        code: 2,
                        id: eap.id,
                        eap_type: Some(EAP_TYPE_IDENTITY),
                        data: identity.into_bytes(),
                    }
                }
                Some(EAP_TYPE_MSCHAPV2) => {
                    if eap.data.is_empty() {
                        return Err(msg("ikev2-client: truncated EAP-MSCHAPv2"));
                    }
                    match eap.data[0] {
                        1 => {
                            // Challenge: opcode, id, length, value-size, challenge, name.
                            if eap.data.len() < 5 {
                                return Err(msg("ikev2-client: truncated MSCHAPv2 challenge"));
                            }
                            let value_size = eap.data[4] as usize;
                            if eap.data.len() < 5 + value_size {
                                return Err(msg("ikev2-client: truncated MSCHAPv2 challenge"));
                            }
                            let authenticator_challenge = &eap.data[5..5 + value_size];
                            let peer_challenge = random_bytes(16);
                            let result = crate::ikev2::auth::mschapv2(
                                &options.username,
                                &options.password,
                                authenticator_challenge,
                                &peer_challenge,
                            );
                            mschap_expected = Some(result.authenticator_response.clone());
                            msk = Some(result.msk);
                            let mut data = vec![2, eap.data[1], 0, 0, 49];
                            data.extend_from_slice(&peer_challenge);
                            data.extend_from_slice(&[0u8; 8]);
                            data.extend_from_slice(&result.nt_response);
                            data.push(0);
                            data.extend_from_slice(options.username.as_bytes());
                            let length = (data.len() + 5) as u16;
                            data[2..4].copy_from_slice(&length.to_be_bytes());
                            EapPacket {
                                code: 2,
                                id: eap.id,
                                eap_type: Some(EAP_TYPE_MSCHAPV2),
                                data,
                            }
                        }
                        3 => {
                            // Success request: verify S=..., reply empty success.
                            let text = String::from_utf8_lossy(&eap.data[4..]).into_owned();
                            let expected = mschap_expected.clone().ok_or_else(|| {
                                msg("ikev2-client: MSCHAPv2 success before challenge")
                            })?;
                            if !text.starts_with(&expected) {
                                return Err(msg(
                                    "ikev2-client: MSCHAPv2 authenticator response mismatch",
                                ));
                            }
                            EapPacket {
                                code: 2,
                                id: eap.id,
                                eap_type: Some(EAP_TYPE_MSCHAPV2),
                                data: vec![3, eap.data[1], 0, 4],
                            }
                        }
                        4 => {
                            return Err(msg(
                                "ikev2-client: EAP-MSCHAPv2 failure (wrong username/password?)",
                            ))
                        }
                        opcode => {
                            return Err(msg(format!(
                                "ikev2-client: unsupported MSCHAPv2 opcode {opcode}"
                            )))
                        }
                    }
                }
                Some(EAP_TYPE_TLS) => {
                    let peer_tls = eap_tls_peer.as_mut().ok_or_else(|| {
                        msg("ikev2-client: server requested EAP-TLS but eap_tls is not configured")
                    })?;
                    let complete = peer_tls.feed(&eap.data)?;
                    let data = if complete {
                        peer_tls.next_outbound()
                    } else {
                        vec![0]
                    };
                    if peer_tls.handshake_complete() {
                        msk = Some(peer_tls.msk()?);
                    }
                    EapPacket {
                        code: 2,
                        id: eap.id,
                        eap_type: Some(EAP_TYPE_TLS),
                        data,
                    }
                }
                Some(other) => {
                    // EAP Nak with the method we do support.
                    let wanted = if options.eap_tls.is_some() {
                        EAP_TYPE_TLS
                    } else {
                        EAP_TYPE_MSCHAPV2
                    };
                    if other == wanted {
                        return Err(msg(format!("ikev2-client: unsupported EAP type {other}")));
                    }
                    EapPacket {
                        code: 2,
                        id: eap.id,
                        eap_type: Some(3), // Nak
                        data: vec![wanted],
                    }
                }
                None => return Err(msg("ikev2-client: EAP request without type")),
            },
            code => return Err(msg(format!("ikev2-client: unexpected EAP code {code}"))),
        };
        inner = vec![eap_payload(&reply)];
    };
    let find = |payload_type: u8| inner.iter().find(|p| p.payload_type == payload_type);
    let sa2 = find(PL_SA).ok_or_else(|| msg("ikev2-client: missing SAr2"))?;
    let chosen = parse_sa(&sa2.body)?;
    let chosen_child = chosen
        .first()
        .ok_or_else(|| msg("ikev2-client: missing ESP SPI in SAr2"))?
        .clone();
    if chosen_child.protocol != esp_cfg.protocol
        || chosen_child.encr != esp_cfg.encr
        || chosen_child.esn != esp_cfg.esn
    {
        return Err(msg(
            "ikev2-client: responder chose a Child SA suite different from esp_proposals",
        ));
    }
    if esp_cfg.transport_mode && !has_notify(&inner, NOTIFY_USE_TRANSPORT_MODE) {
        return Err(msg(
            "ikev2-client: transport mode requested but responder did not echo USE_TRANSPORT_MODE",
        ));
    }
    let esp_spi_out = <[u8; 4]>::try_from(chosen_child.spi.as_slice())
        .map(u32::from_be_bytes)
        .map_err(|_| msg("ikev2-client: missing ESP SPI in SAr2"))?;
    // Assigned addresses + pushed DNS from CP (RFC 7296
    // INTERNAL_IP4_DNS=3 / INTERNAL_IP6_DNS=10, RFC 8598
    // INTERNAL_DNS_DOMAIN=25 split domains).
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
    let mut pushed_dns: Vec<IpAddr> = Vec::new();
    let mut split_dns_domains: Vec<String> = Vec::new();
    if let Some(cp) = find(PL_CP) {
        let attrs = parse_cp(&cp.body);
        let mut v4: Option<IpAddr> = None;
        let mut v4_bits = 32u8;
        for (attr_type, value) in &attrs {
            match attr_type {
                1 if value.len() == 4 => {
                    v4 = Some(IpAddr::V4(std::net::Ipv4Addr::new(
                        value[0], value[1], value[2], value[3],
                    )));
                }
                2 if value.len() == 4 => {
                    v4_bits =
                        u32::from_be_bytes(value.as_slice().try_into().unwrap()).count_ones() as u8;
                }
                8 if value.len() == 17 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&value[..16]);
                    addresses.push((IpAddr::V6(std::net::Ipv6Addr::from(octets)), value[16]));
                }
                3 if value.len() == 4 => {
                    pushed_dns.push(IpAddr::V4(std::net::Ipv4Addr::new(
                        value[0], value[1], value[2], value[3],
                    )));
                }
                10 if value.len() == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(value);
                    pushed_dns.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
                }
                25 if !value.is_empty() => {
                    if let Ok(domain) = std::str::from_utf8(value) {
                        let domain = domain.trim().trim_end_matches('.').to_string();
                        if !domain.is_empty() {
                            split_dns_domains.push(domain);
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(ip) = v4 {
            addresses.insert(0, (ip, v4_bits));
        }
    }
    if addresses.is_empty() {
        // Fall back to TSi single-address selectors.
        if let Some(tsi) = find(PL_TSI) {
            for (start, end) in parse_ts(&tsi.body) {
                if start == end {
                    addresses.push((start, if start.is_ipv6() { 128 } else { 32 }));
                }
            }
        }
    }
    if addresses.is_empty() {
        return Err(msg(format!(
            "ikev2-client endpoint {tag}: server assigned no address"
        )));
    }
    let (key_i2r, key_r2i) =
        child_keymat_suite(&keys.sk_d, None, &nonce_i, &nonce_r, chosen_child.encr);
    let esp = Arc::new(EspSa {
        spi_in: esp_spi_in,
        spi_out: esp_spi_out,
        key_in: key_r2i,
        key_out: key_i2r,
        seq_out: AtomicU64::new(0),
        bytes_out: AtomicU64::new(0),
        encr: chosen_child.encr,
        protocol: chosen_child.protocol,
        esn: chosen_child.esn,
        transport: if esp_cfg.transport_mode || chosen_child.protocol == 2 {
            Some((addresses[0].0, peer.ip()))
        } else {
            None
        },
        ah_tunnel: chosen_child.protocol == 2 && !esp_cfg.transport_mode,
        replay: Mutex::new(ReplayWindow {
            highest: 0,
            bitmap: 0,
        }),
    });
    let mtu = if options.common.mtu == 0 {
        1400
    } else {
        options.common.mtu as usize
    };
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses,
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    handle.set_dns_config(adapter::EndpointDnsConfig {
        resolvers: vec![adapter::EndpointDnsResolver {
            addresses: pushed_dns
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, 53))
                .collect(),
            ..Default::default()
        }],
        // Split domains double as search domains
        // (accept_search_domain, protocol/ikev2/dns_transport.go).
        search_domains: split_dns_domains.clone(),
        split_domains: split_dns_domains,
        tunnel_all_dns: false,
        default_requires_no_split: true,
    });
    let dpd_interval = options
        .dpd_interval
        .as_deref()
        .and_then(common::parse_duration)
        .unwrap_or(Duration::from_secs(120));
    let policy = RekeyPolicy::from_options(
        options.ike_lifetime.as_deref(),
        options.child_lifetime.as_deref(),
    );
    let direct_socket = matches!(&*socket, IkeTransport::Socket(_));
    let mut session = IkeSession::new(
        peer,
        local_addr,
        true,
        true,
        spi_i,
        spi_r,
        keys,
        esp,
        dh_group,
        mobike_supported,
        fragmentation_supported,
        nat_detected,
        policy,
        dpd_interval,
        message_id + 1,
        iv_counter,
        Instant::now(),
    );
    session.peer_additional = peer_additional;
    session.last_nat_dst_hash = nat_dst_hash;
    // Graceful shutdown (adapter::Endpoint::close): the
    // hook signals the pump, which sends an INFORMATIONAL
    // Delete for the current IKE SA and waits briefly for
    // the ack before exiting. Without it the peer held the
    // SA until DPD timeout after every client stop
    // (strongSwan interop dispatch 50884595665: rekeyed SA
    // still ESTABLISHED 25s after shutdown).
    let (close_tx, close_rx) = oneshot::channel::<oneshot::Sender<()>>();
    let close_tx = Arc::new(Mutex::new(Some(close_tx)));
    handle.set_close_hook(Arc::new(move || {
        let close_tx = close_tx.clone();
        Box::pin(async move {
            let sender = close_tx.lock().await.take();
            if let Some(sender) = sender {
                let (done_tx, done_rx) = oneshot::channel::<()>();
                if sender.send(done_tx).is_ok() {
                    // Pump budget is ~2.5s; bound the wait so
                    // a wedged pump cannot hold shutdown.
                    let _ = tokio::time::timeout(Duration::from_secs(3), done_rx).await;
                }
            }
        })
    }));
    runtime::spawn_scoped(client_pump(
        socket,
        session,
        direct_socket,
        inner_tx,
        packet_out_rx,
        close_rx,
    ));
    Ok(handle)
}

pub(super) async fn exchange(
    socket: &IkeTransport,
    peer: SocketAddr,
    request: &[u8],
    marker: bool,
) -> Result<Vec<u8>, CoreError> {
    let mut wire = Vec::new();
    if marker {
        wire.extend_from_slice(&[0, 0, 0, 0]);
    }
    wire.extend_from_slice(request);
    let mut timeout = Duration::from_secs(2);
    for _ in 0..5 {
        socket.send(peer, &wire).await?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let mut buf = vec![0u8; 65536];
            match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                Ok(Ok((0, _))) => continue, // TCP keepalive frame
                Ok(Ok((n, _))) => {
                    let data = &buf[..n];
                    if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                        return Ok(data[4..].to_vec());
                    }
                    return Ok(data.to_vec());
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    timeout *= 2;
                    break;
                }
            }
        }
    }
    Err(msg("ikev2: exchange timed out"))
}

/// SK-protected exchange during IKE_INTERMEDIATE/IKE_AUTH:
/// sends every request datagram (one SK message or all SKF
/// fragments), retransmits them all on timeout (fragments
/// are not individually acknowledged, RFC 7383 §2.6.1), and
/// returns the response message with its decrypted inner
/// payloads, reassembling a fragmented response. Stray or
/// replayed datagrams that do not match the outstanding
/// exchange are ignored.
pub(super) async fn exchange_sk(
    socket: &IkeTransport,
    peer: SocketAddr,
    requests: Vec<Vec<u8>>,
    recv_keys: &SkKeys,
    fragmentation: bool,
) -> Result<(Message, Vec<IkePayload>), CoreError> {
    let request = parse_message(&requests[0])?;
    let wires = marker_wires(requests);
    let mut reassembler = FragmentReassembler::default();
    let mut timeout = Duration::from_secs(2);
    for _ in 0..5 {
        for wire in &wires {
            socket.send(peer, wire).await?;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let mut buf = vec![0u8; 65536];
            match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                Ok(Ok((0, _))) => continue, // TCP keepalive frame
                Ok(Ok((n, _))) => {
                    let data = &buf[..n];
                    let data = if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                        &data[4..]
                    } else {
                        data
                    };
                    let Ok(message) = parse_message(data) else {
                        continue;
                    };
                    if message.exchange != request.exchange
                        || message.message_id != request.message_id
                        || (message.spi_i, message.spi_r) != (request.spi_i, request.spi_r)
                        || message.flags & 0x20 == 0
                    {
                        continue;
                    }
                    if let Some((number, total)) = message_fragment(&message) {
                        if !fragmentation || number == 0 || total == 0 || number > total {
                            continue;
                        }
                        let Ok((first_inner, chunk)) =
                            decrypt_sk_content(&message, recv_keys, PL_SKF)
                        else {
                            continue;
                        };
                        if let Some(inner) = reassembler.feed(
                            FragKey::of(&message),
                            number,
                            total,
                            first_inner,
                            chunk,
                            Instant::now(),
                        ) {
                            return Ok((message, inner));
                        }
                        continue;
                    }
                    if let Ok(inner) = sk_decrypt(&message, recv_keys) {
                        return Ok((message, inner));
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    timeout *= 2;
                    break;
                }
            }
        }
    }
    Err(msg("ikev2: exchange timed out"))
}

/// Route-selected source IP toward `peer` (UDP connect probe;
/// no packets sent). Used for MOBIKE local-address change
/// detection: the platform has no interface-change callback
/// wired into endpoints (platform::host_interfaces carries
/// names/types only, common::egress masked prefixes), so the
/// client polls this probe; detour transports cannot probe
/// and skip MOBIKE initiation (peer-initiated updates and
/// rekey still work).
pub(super) fn probe_local_ip(peer: SocketAddr) -> Option<IpAddr> {
    let bind: SocketAddr = if peer.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = std::net::UdpSocket::bind(bind).ok()?;
    socket.connect(peer).ok()?;
    socket.local_addr().ok().map(|addr| addr.ip())
}

pub(super) fn is_packet_too_big(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    const TOO_BIG: i32 = 10040; // WSAEMSGSIZE
    #[cfg(not(windows))]
    const TOO_BIG: i32 = libc::EMSGSIZE;
    error.raw_os_error() == Some(TOO_BIG)
}

pub(super) async fn client_pump(
    socket: Arc<IkeTransport>,
    mut session: IkeSession,
    direct_socket: bool,
    inner_tx: mpsc::Sender<Vec<u8>>,
    mut packet_out: mpsc::Receiver<Vec<u8>>,
    mut close_rx: oneshot::Receiver<oneshot::Sender<()>>,
) {
    let mut buf = vec![0u8; 65536];
    let mut limiter = crate::masque::PacketTooBigLimiter::new();
    let mut keepalive = tokio::time::interval(Duration::from_secs(20));
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut probe = tokio::time::interval(Duration::from_secs(5));
    probe.tick().await;
    'pump: loop {
        tokio::select! {
            close = &mut close_rx => {
                // Engine shutdown: Delete the current IKE
                // SA and wait briefly for the ack.
                shutdown_session(&socket, &mut session, &mut buf).await;
                if let Ok(done) = close {
                    let _ = done.send(());
                }
                break 'pump;
            }
            recv = socket.recv(&mut buf) => {
                let Ok((n, src)) = recv else { break };
                let data = buf[..n].to_vec();
                if data == [0xff] {
                    continue;
                }
                if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                    let src = src.unwrap_or(session.peer);
                    for outgoing in session.handle_ike(&data[4..], src, Instant::now()) {
                        let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                    }
                    if session.closed {
                        break 'pump;
                    }
                    continue;
                }
                let src = src.unwrap_or(session.peer);
                if let Some(packet) = session.esp_decrypt(&data, src).await {
                    if !session.mobike && src != session.peer {
                        // Authenticated ESP dynamic update.
                        session.peer = src;
                    }
                    if inner_tx.send(packet).await.is_err() {
                        shutdown_session(&socket, &mut session, &mut buf).await;
                        break 'pump;
                    }
                }
            }
            packet = packet_out.recv() => {
                match packet {
                    Some(packet) => {
                        if let Some(limit)=session.esp_udp_limit().filter(|limit|packet.len()>*limit) {
                            if let Some(reply)=limiter.reply(&packet,limit) { let _=inner_tx.try_send(reply); }
                            continue;
                        }
                        let (dest, encrypted) = session.esp_encrypt(&packet);
                        if !encrypted.is_empty() {
                            if let IkeTransport::Socket(udp)=socket.as_ref() {
                                if let Err(error)=udp.send_to(&encrypted,dest).await {
                                    if is_packet_too_big(&error) {
                                        session.note_packet_too_big(encrypted.len());
                                        if let Some(limit)=session.esp_udp_limit() {
                                            if let Some(reply)=limiter.reply(&packet,limit) { let _=inner_tx.try_send(reply); }
                                        }
                                    }
                                }
                            } else if socket.send(dest, &encrypted).await.is_err() && socket.is_tcp() {
                                break 'pump;
                            }
                        }
                    }
                    None => {
                        // Inner stack gone: same graceful
                        // Delete as engine shutdown.
                        shutdown_session(&socket, &mut session, &mut buf).await;
                        break 'pump;
                    }
                }
            }
            _ = keepalive.tick() => {
                if !socket.is_tcp() {
                    let _ = socket.send(session.peer, &[0xff]).await;
                }
            }
            _ = tick.tick() => {
                for outgoing in session.tick(Instant::now()) {
                    let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                }
                if session.closed {
                    break 'pump;
                }
            }
            _ = probe.tick() => {
                if direct_socket && session.mobike {
                    if let Some(ip) = probe_local_ip(session.peer) {
                        let observed = SocketAddr::new(ip, session.local_addr.port());
                        for outgoing in session.note_local_address(observed, Instant::now()) {
                            let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                        }
                    }
                }
            }
        }
    }
}

/// Graceful client teardown: briefly drain first --
/// answer any peer request already in flight (e.g. a
/// CREATE_CHILD_SA rekey charon started on the rekeyed SA
/// just before shutdown; leaving it unanswered makes
/// charon queue task initiation behind that exchange) and
/// let an unacked local request complete -- then send the
/// INFORMATIONAL Delete for the current IKE SA and wait
/// for its ack, retransmitting via `tick`. Total budget
/// ~2.5s; on expiry the SA is left to peer DPD, but the
/// Delete has still been sent (and retransmitted).
pub(super) async fn shutdown_session(
    socket: &IkeTransport,
    session: &mut IkeSession,
    buf: &mut [u8],
) {
    if session.closed {
        return;
    }
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while session.pending.is_some() && !session.closed {
        let remaining = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, socket.recv(buf)).await {
            Ok(Ok((n, src))) => {
                let data = buf[..n].to_vec();
                if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                    let src = src.unwrap_or(session.peer);
                    for outgoing in session.handle_ike(&data[4..], src, Instant::now()) {
                        let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                    }
                }
            }
            _ => break,
        }
    }
    // Even with nothing pending locally, a peer request may
    // already be queued in the socket; answer what is
    // immediately available without blocking shutdown.
    for _ in 0..20 {
        match tokio::time::timeout(Duration::from_millis(50), socket.recv(buf)).await {
            Ok(Ok((n, src))) => {
                let data = buf[..n].to_vec();
                if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                    let src = src.unwrap_or(session.peer);
                    for outgoing in session.handle_ike(&data[4..], src, Instant::now()) {
                        let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                    }
                    if session.closed {
                        return;
                    }
                    continue;
                }
                break;
            }
            _ => break,
        }
    }
    if session.closed {
        return;
    }
    for outgoing in session.begin_shutdown(Instant::now()) {
        let _ = socket.send(outgoing.dest, &outgoing.wire).await;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    while !session.closed {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::select! {
            recv = socket.recv(buf) => {
                let Ok((n, src)) = recv else { break };
                let data = buf[..n].to_vec();
                if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                    let src = src.unwrap_or(session.peer);
                    for outgoing in session.handle_ike(&data[4..], src, Instant::now()) {
                        let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                    }
                }
            }
            _ = tick.tick() => {
                for outgoing in session.tick(Instant::now()) {
                    let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                }
            }
            _ = tokio::time::sleep(remaining) => break,
        }
    }
}

pub(super) enum CreateChildApply {
    Child(Arc<EspSa>),
    Ike(IkeKeys, u64, u64),
}
