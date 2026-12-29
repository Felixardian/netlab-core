//! Split from `quic.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

pub struct TuicParams<'a> {
    pub detour: Option<&'a str>,
    pub server: &'a str,
    pub server_port: u16,
    pub uuid: &'a str,
    pub password: &'a str,
    pub congestion_control: &'a str,
    pub udp_relay_mode: &'a str,
    pub udp_over_stream: bool,
    pub zero_rtt_handshake: bool,
    pub heartbeat: Option<&'a str>,
    pub tls: &'a TlsOptions,
    pub quic: &'a QuicOptions,
    pub domain_resolver: Option<&'a DomainResolver>,
}

pub(super) async fn tuic_conn(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &TuicParams<'_>,
    inbound: &str,
) -> Result<quinn::Connection, CoreError> {
    let uuid = common::parse_uuid(params.uuid).ok_or_else(|| msg("tuic: invalid uuid"))?;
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
        xplus_password: None,
        server_ports: &[],
        hop_interval: None,
        hop_interval_max: None,
        gecko: None,
        default_alpn: None,
        congestion: params.congestion_control,
        brutal_bps: 0,
        detour: params.detour,
        hy2_defaults: false,
        early_data: params.zero_rtt_handshake,
        brutal_debug: false,
        logger: None,
        log_tag: String::new(),
    };
    let (endpoint, conn, accepted) = connect(engine, cache, &dial, inbound, false).await?;
    tuic_handshake(&conn, params, uuid, accepted);
    spawn_datagram_loop(cache, conn.clone(), QuicUdpKind::Tuic);
    spawn_tuic_uni_loop(cache, conn.clone());
    *guard = Some(Established {
        _endpoint: endpoint,
        conn: conn.clone(),
        _h3_send: None,
        created_at: std::time::Instant::now(),
    });
    Ok(conn)
}

fn connect_request(target: &Target) -> Result<Vec<u8>, CoreError> {
    common::addr::check_socks_host(&target.host)?;
    // tuic/address.go serializer.
    let mut request = vec![5u8, 1u8];
    if let Ok(ip) = target.host.parse::<std::net::Ipv4Addr>() {
        request.push(1);
        request.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = target.host.parse::<std::net::Ipv6Addr>() {
        request.push(2);
        request.extend_from_slice(&ip.octets());
    } else {
        request.push(0);
        request.push(target.host.len() as u8);
        request.extend_from_slice(target.host.as_bytes());
    }
    request.extend_from_slice(&target.port.to_be_bytes());
    Ok(request)
}

pub async fn tuic_dial(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &TuicParams<'_>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let request = connect_request(target)?;
    let conn = tuic_conn(engine, cache, params, &target.inbound).await?;
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| msg(format!("tuic open stream: {e}")))?;
    // sing-quic tuic/client.go clientConn.Write header +
    send.write_all(&request)
        .await
        .map_err(|e| msg(format!("tuic write connect request: {e}")))?;
    Ok(Box::pin(QuicStream::new(send, recv, false)))
}

/// sing-quic tuic/client.go clientHandshake + loopHeartbeats, run in
/// background as official does; failures close the connection.
pub(super) fn tuic_handshake(
    conn: &quinn::Connection,
    params: &TuicParams<'_>,
    uuid: [u8; 16],
    zero_rtt_accepted: Option<quinn::ZeroRttAccepted>,
) {
    let password = params.password.to_string();
    let heartbeat = params
        .heartbeat
        .and_then(common::parse_duration)
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_secs(10));
    let conn = conn.clone();
    runtime::spawn_scoped(async move {
        let auth = async {
            let mut stream = conn
                .open_uni()
                .await
                .map_err(|e| format!("open handshake stream: {e}"))?;
            // Exporter needs the completed handshake (0-RTT case).
            let mut token = [0u8; 32];
            let mut last_err = String::new();
            for _ in 0..100 {
                match conn.export_keying_material(&mut token, &uuid, password.as_bytes()) {
                    Ok(()) => {
                        last_err.clear();
                        break;
                    }
                    Err(e) => {
                        last_err = format!("{e:?}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            if !last_err.is_empty() {
                return Err(format!("export keying material: {last_err}"));
            }
            let mut request = Vec::with_capacity(50);
            request.push(5u8); // Version
            request.push(0u8); // CommandAuthenticate
            request.extend_from_slice(&uuid);
            request.extend_from_slice(&token);
            stream
                .write_all(&request)
                .await
                .map_err(|e| e.to_string())?;
            stream.finish().map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        };
        if let Err(e) = auth.await {
            // C-QUIC-1: the auth uni stream opened in 0-RTT
            // is discarded when the server rejects 0-RTT
            // (quinn does not resend it, quic-go does); the
            // connection is 1-RTT by then, so authenticate
            // once more on a fresh stream instead of
            // closing the connection (hy2 auth does the
            // same).
            let rejected = match zero_rtt_accepted {
                Some(accepted) => !accepted.await,
                None => false,
            };
            if !rejected {
                conn.close(quinn::VarInt::from_u64(0).unwrap(), e.as_bytes());
                return;
            }
            let retry = async {
                let mut stream = conn
                    .open_uni()
                    .await
                    .map_err(|e| format!("open handshake stream: {e}"))?;
                let mut token = [0u8; 32];
                conn.export_keying_material(&mut token, &uuid, password.as_bytes())
                    .map_err(|e| format!("export keying material: {e:?}"))?;
                let mut request = Vec::with_capacity(50);
                request.push(5u8);
                request.push(0u8);
                request.extend_from_slice(&uuid);
                request.extend_from_slice(&token);
                stream
                    .write_all(&request)
                    .await
                    .map_err(|e| e.to_string())?;
                stream.finish().map_err(|e| e.to_string())?;
                Ok::<(), String>(())
            };
            if let Err(e) = retry.await {
                conn.close(quinn::VarInt::from_u64(0).unwrap(), e.as_bytes());
                return;
            }
        }
        let mut ticker = tokio::time::interval(heartbeat);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if conn.close_reason().is_some() {
                return;
            }
            if let Err(e) = conn.send_datagram(bytes::Bytes::from_static(&[5u8, 4u8])) {
                conn.close(
                    quinn::VarInt::from_u64(0).unwrap(),
                    format!("send heartbeat: {e}").as_bytes(),
                );
                return;
            }
        }
    });
}

#[test]
fn batch101_tuic_connect_width() {
    let mut t = Target {
        host: "::1".into(),
        port: 443,
        network: "tcp".into(),
        inbound: String::new(),
        meta: Default::default(),
    };
    let ip = connect_request(&t).unwrap();
    assert_eq!(&ip[..3], &[5, 1, 2]);
    assert_eq!(&ip[19..], &t.port.to_be_bytes());
    t.host = "x".repeat(255);
    let name = connect_request(&t).unwrap();
    assert_eq!(&name[..4], &[5, 1, 0, 255]);
    t.host.push('x');
    assert!(connect_request(&t).is_err());
}
