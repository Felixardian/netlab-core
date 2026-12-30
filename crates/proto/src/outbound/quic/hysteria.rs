//! Split from `quic.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

pub struct Hysteria2Params<'a> {
    pub server: &'a str,
    pub server_port: u16,
    pub up_mbps: i64,
    pub down_mbps: i64,
    pub obfs_password: Option<&'a str>,
    pub password: &'a str,
    pub tls: &'a TlsOptions,
    pub quic: &'a QuicOptions,
    pub domain_resolver: Option<&'a DomainResolver>,
    pub detour: Option<&'a str>,
    /// Port hopping (sing-quic hysteria/hop.go).
    pub server_ports: &'a [u16],
    pub hop_interval: Option<Duration>,
    pub hop_interval_max: Option<Duration>,
    pub gecko: Option<(usize, usize)>,
    /// Realm rendezvous (sing-quic hysteria2/realm): when set,
    /// server/server_port are unused (server carries the realm
    /// server_url hostname for TLS server_name default).
    pub realm: Option<&'a common::Hy2Realm>,
    pub bbr_profile: &'a str,
    pub brutal_debug: bool,
    /// outbound/hysteria2[<tag>] logger tag.
    pub log_tag: String,
}

// sing-quic hysteria2/client.go NewClient defaults to ProfileStandard.
// Keep the unset case on the same sender as explicit "standard": Quinn
// 0.11's generic BBR can enter ProbeRTT on the first busy ACK round.
fn hy2_congestion(up_mbps: i64, profile: &str) -> &'static str {
    if up_mbps > 0 {
        return ""; // The auth response selects the per-connection sender.
    }
    match profile {
        "conservative" => "bbr-profile:conservative",
        "aggressive" => "bbr-profile:aggressive",
        _ => "bbr-profile:standard",
    }
}

#[test]
fn hy2_default_uses_standard_profile_unless_rate_limited() {
    assert_eq!(hy2_congestion(0, ""), "bbr-profile:standard");
    for profile in ["standard", "conservative", "aggressive"] {
        assert_eq!(hy2_congestion(0, profile), format!("bbr-profile:{profile}"));
        assert_eq!(hy2_congestion(10, profile), "");
    }
    assert_eq!(hy2_congestion(10, ""), "");
}

// sing-quic hysteria2/client.go authenticateAndWrap. The response uses
// bytes/s. A missing, malformed or zero Rx leaves the client hint intact.
// "auto" asks for bandwidth detection even if the client supplied a rate.
fn hy2_upload_bps(up_mbps: i64, rx: Option<&str>) -> Option<u64> {
    if up_mbps <= 0 || rx == Some("auto") {
        return None;
    }
    let local = (up_mbps as u64).saturating_mul(MBPS_TO_BPS);
    let remote = rx
        .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(local);
    Some(local.min(remote).saturating_mul(8))
}

#[test]
fn hy2_upload_negotiation_preserves_auto_units_and_caps() {
    assert_eq!(hy2_upload_bps(0, Some("12500000")), None);
    assert_eq!(hy2_upload_bps(-1, None), None);
    assert_eq!(hy2_upload_bps(300, Some("auto")), None);
    assert_eq!(hy2_upload_bps(300, Some("12500000")), Some(100_000_000));
    assert_eq!(hy2_upload_bps(300, Some("1")), Some(8));
    for rx in [
        None,
        Some("0"),
        Some(""),
        Some("+1"),
        Some("bad"),
        Some("50000000"),
    ] {
        assert_eq!(hy2_upload_bps(300, rx), Some(300_000_000));
    }
    assert_eq!(hy2_upload_bps(i64::MAX, None), Some(u64::MAX));
}

pub(super) async fn hysteria2_conn(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Hysteria2Params<'_>,
    inbound: &str,
) -> Result<quinn::Connection, CoreError> {
    let mut guard = cache.established.lock().await;
    if let Some(conn) = guard
        .as_ref()
        .filter(|e| e.conn.close_reason().is_none())
        .map(|e| e.conn.clone())
    {
        return Ok(conn);
    }
    let dial = DialParams {
        server: params.server,
        server_port: params.server_port,
        domain_resolver: params.domain_resolver,
        tls: params.tls,
        quic: params.quic,
        salamander_password: params.obfs_password,
        xplus_password: None,
        server_ports: params.server_ports,
        hop_interval: params.hop_interval,
        hop_interval_max: params.hop_interval_max,
        gecko: params.gecko,
        default_alpn: Some("h3"),
        congestion: hy2_congestion(params.up_mbps, params.bbr_profile),
        // Quinn fixes the factory before dialing. Reuse the per-connection
        // switch from the inbound, including for realm and 0-RTT retries.
        // The common no-hint path keeps its lock-free BBR factory.
        hy2_upload: (params.up_mbps > 0).then(|| {
            let profile = quic::bbr_profile::parse_profile(params.bbr_profile)
                .unwrap_or(quic::bbr_profile::PROFILE_STANDARD);
            Arc::new(quic::brutal::DynamicBrutalConfig {
                fallback: Arc::new(quic::bbr_profile::BbrProfileConfig { profile }),
                handle: quic::brutal::DynamicBrutalHandle::new(),
                logger: engine.logger(),
                log_tag: params.log_tag.clone(),
            })
        }),
        brutal_bps: 0,
        detour: params.detour,
        hy2_defaults: true,
        early_data: true,
    };
    let (endpoint, conn, zero_rtt_accepted) = if let Some(realm) = params.realm {
        // offerNewRealm: STUN + control connect + punch, then
        // QUIC over the winning socket (obfs outside).
        let realm_dial = crate::realm::realm_dial(
            engine,
            realm,
            &params.log_tag,
            params.detour,
            inbound,
            params.domain_resolver,
        )
        .await?;
        let server_name = quic_server_name(params.tls, params.server)?;
        let resolved_ech = tls::tls::resolve_ech_query(dial.tls, dial.server).await?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config_resolved(
            cache,
            &dial,
            resolved_ech.as_ref(),
        )?)
        .map_err(|e| msg(format!("quic tls config: {e}")))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        client_config.transport_config(Arc::new(transport_config(&dial)?));
        let base: Arc<dyn quinn::AsyncUdpSocket> = realm_dial.socket;
        let socket: Arc<dyn quinn::AsyncUdpSocket> =
            if let Some(password) = dial.salamander_password {
                Arc::new(SalamanderSocket::new(
                    base,
                    password.as_bytes().to_vec(),
                    dial.gecko,
                ))
            } else {
                base
            };
        let socket = match &dial.hy2_upload {
            Some(upload) => upload.handle.pace_socket(socket),
            None => socket,
        };
        let runtime = quinn::default_runtime().ok_or_else(|| msg("quic: no async runtime"))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime,
        )?;
        let connecting = endpoint
            .connect_with(client_config, realm_dial.peer, &server_name)
            .map_err(|e| msg(format!("quic connect: {e}")))?;
        let (conn, accepted) = match connecting.into_0rtt() {
            Ok((conn, accepted)) => (conn, Some(accepted)),
            Err(connecting) => (
                connecting.await.map_err(|e| msg(format!("quic: {e}")))?,
                None,
            ),
        };
        // Keep the port mapping alive for the connection.
        if let Some(mapper) = realm_dial.port_mapper {
            let conn = conn.clone();
            runtime::spawn_scoped(async move {
                let _ = conn.closed().await;
                let _ = mapper.close().await;
            });
        }
        (endpoint, conn, accepted)
    } else {
        connect(engine, cache, &dial, inbound, false).await?
    };
    let (send, udp_enabled, upload_bps) = match hysteria2_auth(&conn, params).await {
        Ok(pair) => pair,
        Err(e) => {
            // Auth sent as 0-RTT early data is discarded when
            // the server rejects 0-RTT (restart, expired ticket,
            // hop landing elsewhere); the connection itself is
            // now 1-RTT, so authenticate once more on it. The
            // server never saw the first attempt.
            let rejected = match zero_rtt_accepted {
                Some(accepted) => !accepted.await,
                None => false,
            };
            let retry = if rejected {
                hysteria2_auth(&conn, params).await
            } else {
                Err(e)
            };
            retry.inspect_err(|_| conn.close(0u32.into(), b""))?
        }
    };
    if let (Some(upload), Some(bps)) = (&dial.hy2_upload, upload_bps) {
        upload.handle.set_brutal(bps, params.brutal_debug);
    }
    *cache.hy2_udp_enabled.lock().unwrap() = udp_enabled;
    if udp_enabled {
        spawn_datagram_loop(cache, conn.clone(), QuicUdpKind::Hysteria2);
    }
    *guard = Some(Established {
        _endpoint: endpoint,
        conn: conn.clone(),
        _h3_send: Some(send),
        created_at: std::time::Instant::now(),
    });
    Ok(conn)
}

pub async fn hysteria2_dial(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Hysteria2Params<'_>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let conn = hysteria2_conn(engine, cache, params, &target.inbound).await?;
    // A silently dead cached connection (network switch, NAT
    // expiry) must fail the dial in bounded time, not at the
    // 30s idle timeout, and must be evicted so the next dial
    // reconnects instead of reusing the corpse.
    let (mut send, recv) = match tokio::time::timeout(Duration::from_secs(10), conn.open_bi()).await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            cache.evict(&conn);
            return Err(msg(format!("hysteria2 open stream: {e}")));
        }
        Err(_) => {
            cache.evict(&conn);
            return Err(msg("hysteria2 open stream: timeout"));
        }
    };
    // sing-quic hysteria2/internal/protocol/proxy.go WriteTCPRequest.
    let address = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let padding = padding_string(64, 512)?;
    let mut request = Vec::new();
    varint_encode(0x401, &mut request);
    varint_encode(address.len() as u64, &mut request);
    request.extend_from_slice(address.as_bytes());
    varint_encode(padding.len() as u64, &mut request);
    request.extend_from_slice(padding.as_bytes());
    tokio::time::timeout(Duration::from_secs(10), send.write_all(&request))
        .await
        .map_err(|_| msg("hysteria2 write TCP request: timeout"))?
        .map_err(|e| msg(format!("hysteria2 write TCP request: {e}")))?;
    Ok(Box::pin(QuicStream::new(send, recv, true)))
}

pub(super) async fn hysteria2_auth(
    conn: &quinn::Connection,
    params: &Hysteria2Params<'_>,
) -> Result<
    (
        h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
        bool,
        Option<u64>,
    ),
    CoreError,
> {
    // sing-quic hysteria2/client.go authenticateAndWrap uses the TLS
    // handshake budget for the authentication exchange (default 15s).
    let timeout = common::resolve_tls_handshake_timeout(Some(&params.tls.handshake_timeout))
        .ok_or_else(|| msg("hysteria2: invalid handshake_timeout"))?;
    let auth = async {
        let (mut driver, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(|e| msg(format!("hysteria2 http3: {e}")))?;
        runtime::spawn_scoped(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let request = http::Request::post("https://hysteria/auth")
            .header("hysteria-auth", params.password)
            .header(
                "hysteria-cc-rx",
                (params.down_mbps.max(0) as u64 * MBPS_TO_BPS).to_string(),
            )
            .header("hysteria-padding", padding_string(256, 2048)?)
            .body(())
            .map_err(|e| msg(format!("hysteria2 auth request: {e}")))?;
        let mut stream = send_request
            .send_request(request)
            .await
            .map_err(|e| msg(format!("hysteria2 auth: {e}")))?;
        stream
            .finish()
            .await
            .map_err(|e| msg(format!("hysteria2 auth: {e}")))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|e| msg(format!("hysteria2 auth: {e}")))?;
        if response.status().as_u16() != 233 {
            return Err(msg(format!(
                "authentication failed, status code: {}",
                response.status().as_u16()
            )));
        }
        // AuthResponseFromHeader: Hysteria-UDP bool.
        let udp_enabled = response
            .headers()
            .get("hysteria-udp")
            .and_then(|v| v.to_str().ok())
            // Go strconv.ParseBool true spellings. Missing or invalid
            // values keep UDP disabled, as in AuthResponseFromHeader.
            .is_some_and(|v| matches!(v, "1" | "t" | "T" | "true" | "True" | "TRUE"));
        let rx = response
            .headers()
            .get("hysteria-cc-rx")
            .and_then(|v| v.to_str().ok());
        Ok((
            send_request,
            udp_enabled,
            hy2_upload_bps(params.up_mbps, rx),
        ))
    };
    tokio::time::timeout(timeout, auth)
        .await
        .map_err(|_| msg("hysteria2 authentication timeout"))?
}

// ---- Hysteria v1 + Naive QUIC ----
//
// Reference (official sing-box): `option/hysteria.go`,
// `protocol/hysteria/outbound.go` + `quic.go`; sagernet/sing-quic
// `hysteria/protocol.go` (ClientHello version 3 + send/recv BPS
// + auth, ServerHello, ClientRequest udp/host/port,
// ServerResponse ok/session/message, ALPN "hysteria", 8MB/20MB
// windows, 30s idle, 10s keep-alive), `hysteria/client.go`
// (control stream handshake, per-stream TCP request, UDP
// session stream + datagrams, speed validation, ParsePorts),
// `hysteria/packet.go` (UDP message pack/fragment),
// `hysteria/xplus.go` (obfs), `hysteria/hop.go` (port hopping,
// 30s default interval).
// Deviations: Brutal fixed-rate congestion (sing-quic
// hysteria/congestion) is not ported, as with hysteria2;
// send/recv BPS are exchanged in the hello only. Port hopping
// rewrites the destination port on a timer instead of swapping
// sockets (hop.go), replies are presented from the current
// port. TCP request header is written eagerly at dial.

pub struct Hysteria1Params<'a> {
    pub detour: Option<&'a str>,
    pub server: &'a str,
    pub server_port: u16,
    pub server_ports: &'a [u16],
    pub hop_interval: Option<Duration>,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub obfs: &'a str,
    pub auth: &'a str,
    pub tls: &'a TlsOptions,
    pub quic: &'a QuicOptions,
    pub domain_resolver: Option<&'a DomainResolver>,
}

/// sing-quic hysteria/packet.go udpMessage.pack.
pub fn hy1_udp_pack(
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_total: u8,
    dst: &UdpAddr,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + dst.host.len() + data.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&(dst.host.len() as u16).to_be_bytes());
    out.extend_from_slice(dst.host.as_bytes());
    out.extend_from_slice(&dst.port.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(fragment_id);
    out.push(fragment_total);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub fn hy1_udp_unpack(data: &[u8]) -> Result<(u32, QuicUdpMessage), CoreError> {
    if data.len() < 14 {
        return Err(msg("hysteria udp: packet too short"));
    }
    let session_id = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let host_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    if data.len() < 14 + host_len {
        return Err(msg("hysteria udp: packet too short"));
    }
    let host = String::from_utf8_lossy(&data[6..6 + host_len]).into_owned();
    let mut pos = 6 + host_len;
    let port = u16::from_be_bytes([data[pos], data[pos + 1]]);
    pos += 2;
    let packet_id = u16::from_be_bytes([data[pos], data[pos + 1]]);
    pos += 2;
    let fragment_id = data[pos];
    let fragment_total = data[pos + 1];
    pos += 2;
    let data_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    if data.len() < pos + data_len {
        return Err(msg("hysteria udp: packet too short"));
    }
    Ok((
        session_id,
        QuicUdpMessage {
            packet_id,
            fragment_id,
            fragment_total,
            destination: UdpAddr::new(host, port),
            data: data[pos..pos + data_len].to_vec(),
        },
    ))
}

pub(super) async fn hysteria1_conn(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Hysteria1Params<'_>,
    inbound: &str,
) -> Result<quinn::Connection, CoreError> {
    let mut guard = cache.established.lock().await;
    if let Some(conn) = guard
        .as_ref()
        .filter(|e| e.conn.close_reason().is_none())
        .map(|e| e.conn.clone())
    {
        return Ok(conn);
    }
    let dial = DialParams {
        server: params.server,
        server_port: params.server_port,
        domain_resolver: params.domain_resolver,
        tls: params.tls,
        quic: params.quic,
        salamander_password: None,
        xplus_password: (!params.obfs.is_empty()).then_some(params.obfs),
        server_ports: params.server_ports,
        hop_interval: params.hop_interval,
        hop_interval_max: None,
        gecko: None,
        // sing-quic hysteria/protocol.go DefaultALPN.
        default_alpn: Some("hysteria"),
        congestion: "",
        // Hysteria v1 always runs Brutal at the send rate
        // (send_bps is bytes/sec in the v1 protocol).
        brutal_bps: params.send_bps.saturating_mul(8),
        hy2_upload: None,
        detour: params.detour,
        // Same window/idle/keep-alive defaults as hy2
        // (hysteria/protocol.go constants).
        hy2_defaults: true,
        early_data: false,
    };
    let (endpoint, conn, _accepted) = connect(engine, cache, &dial, inbound, false).await?;
    // Control stream: ClientHello -> ServerHello (10s timeout,
    // protocol.go ProtocolTimeout).
    let handshake = async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| msg(format!("hysteria open control stream: {e}")))?;
        let mut hello = vec![3u8]; // ProtocolVersion
        hello.extend_from_slice(&params.send_bps.to_be_bytes());
        hello.extend_from_slice(&params.receive_bps.to_be_bytes());
        hello.extend_from_slice(&(params.auth.len() as u16).to_be_bytes());
        hello.extend_from_slice(params.auth.as_bytes());
        send.write_all(&hello)
            .await
            .map_err(|e| msg(format!("hysteria write client hello: {e}")))?;
        let mut head = [0u8; 19];
        recv.read_exact(&mut head)
            .await
            .map_err(|e| msg(format!("hysteria read server hello: {e}")))?;
        let ok = head[0] == 1;
        let recv_bps = u64::from_be_bytes(head[9..17].try_into().unwrap());
        let message_len = u16::from_be_bytes([head[17], head[18]]) as usize;
        let mut message = vec![0u8; message_len];
        if message_len > 0 {
            recv.read_exact(&mut message)
                .await
                .map_err(|e| msg(format!("hysteria read server hello: {e}")))?;
        }
        if !ok {
            return Err(msg(format!(
                "remote error: {}",
                String::from_utf8_lossy(&message)
            )));
        }
        if recv_bps == 0 {
            return Err(msg("invalid receive bandwidth from server"));
        }
        Ok::<(), CoreError>(())
    };
    tokio::time::timeout(Duration::from_secs(10), handshake)
        .await
        .map_err(|_| msg("hysteria handshake timeout"))??;
    spawn_datagram_loop(cache, conn.clone(), QuicUdpKind::Hysteria1);
    *guard = Some(Established {
        _endpoint: endpoint,
        conn: conn.clone(),
        _h3_send: None,
        created_at: std::time::Instant::now(),
    });
    Ok(conn)
}

pub(super) fn hy1_client_request(udp: bool, host: &str, port: u16) -> Vec<u8> {
    // sing-quic hysteria/protocol.go WriteClientRequest.
    let mut out = vec![u8::from(udp)];
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

pub async fn hysteria1_dial(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Hysteria1Params<'_>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let conn = hysteria1_conn(engine, cache, params, &target.inbound).await?;
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| msg(format!("hysteria open stream: {e}")))?;
    send.write_all(&hy1_client_request(false, &target.host, target.port))
        .await
        .map_err(|e| msg(format!("hysteria write request: {e}")))?;
    Ok(Box::pin(QuicStream::new_hy1(send, recv)))
}

pub async fn hysteria1_listen_packet(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Hysteria1Params<'_>,
    dst: &UdpAddr,
    inbound: &str,
) -> Result<Arc<QuicUdpSession>, CoreError> {
    let conn = hysteria1_conn(engine, cache, params, inbound).await?;
    if conn.max_datagram_size().is_none() {
        return Err(msg("UDP disabled by server"));
    }
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| msg(format!("hysteria open udp stream: {e}")))?;
    send.write_all(&hy1_client_request(true, &dst.host, dst.port))
        .await
        .map_err(|e| msg(format!("hysteria write udp request: {e}")))?;
    // ServerResponse: ok, session id, message.
    let mut head = [0u8; 7];
    recv.read_exact(&mut head)
        .await
        .map_err(|e| msg(format!("hysteria read udp response: {e}")))?;
    let ok = head[0] == 1;
    let session_id = u32::from_be_bytes(head[1..5].try_into().unwrap());
    let message_len = u16::from_be_bytes([head[5], head[6]]) as usize;
    let mut message = vec![0u8; message_len];
    if message_len > 0 {
        recv.read_exact(&mut message)
            .await
            .map_err(|e| msg(format!("hysteria read udp response: {e}")))?;
    }
    if !ok {
        return Err(msg(format!(
            "remote error: {}",
            String::from_utf8_lossy(&message)
        )));
    }
    // Hold stream: server closing it ends the session
    // (client.go ListenPacket hold goroutine).
    let (tx, rx) = mpsc::channel(64);
    cache
        .udp_sessions
        .lock()
        .unwrap()
        .insert(session_id, (conn.stable_id(), tx));
    let sessions = cache.udp_sessions.clone();
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 1024];
        loop {
            match recv.read(&mut buf).await {
                Ok(None) | Err(_) => break,
                Ok(_) => continue,
            }
        }
        sessions.lock().unwrap().remove(&session_id);
        drop(send);
    });
    Ok(Arc::new(QuicUdpSession {
        conn,
        kind: QuicUdpKind::Hysteria1,
        session_id,
        packet_id: AtomicU32::new(0),
        udp_stream: false,
        rx: tokio::sync::Mutex::new(rx),
        defrag: Mutex::default(),
        sessions: cache.udp_sessions.clone(),
    }))
}
