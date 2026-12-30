//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

pub(super) async fn finish(
    mut http: HttpConn,
    cookie: String,
    url: &ServerUrl,
    options: &OpenConnectOptions,
    user_agent: &str,
    tag: &str,
    engine: &Arc<dyn DialContext>,
) -> Result<Arc<StackHandle>, CoreError> {
    let mtu = if options.common.mtu == 0 {
        1500
    } else {
        options.common.mtu
    };
    let mut request = format!(
        "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nCookie: webvpn={cookie}\r\nX-CSTP-Version: 1\r\nX-CSTP-MTU: {mtu}\r\nX-CSTP-Address-Type: {}\r\n",
        url.host,
        if options.ipv6_disabled { "IPv4" } else { "IPv4,IPv6" }
    );
    if http.dtls_psk.is_some() {
        request += "X-DTLS-CipherSuite: PSK-NEGOTIATE\r\n";
        request += &format!("X-DTLS-MTU: {mtu}\r\n");
    }
    request += "\r\n";
    let response = http.request(&request, false).await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect endpoint {tag}: CONNECT rejected with status {}",
            response.status
        )));
    }
    finish_with_response(http, response, options, tag, engine, &url.host).await
}

// sing-openconnect/cstp_client.go and cstp_rekey.go. Even SSL
// rekey requires a new tunnel, not renegotiation on the TLS stream.
fn rekey_after(time: &str, method: &str) -> Result<Option<Duration>, CoreError> {
    let time = time.trim();
    let seconds = if time.is_empty()
        || time.eq_ignore_ascii_case("none")
        || time.eq_ignore_ascii_case("disabled")
    {
        0
    } else {
        time.parse::<u64>()
            .map_err(|_| msg("openconnect: invalid X-CSTP-Rekey-Time"))?
    };
    if seconds > i64::MAX as u64 / 2_000_000_000 {
        return Err(msg(
            "openconnect: X-CSTP-Rekey-Time exceeds safe timer limit",
        ));
    }
    match method.trim() {
        "" | "none" => Ok(None),
        "ssl" | "new-tunnel" => Ok((seconds != 0).then(|| Duration::from_secs(seconds))),
        _ => Err(msg("openconnect: unknown negotiated rekey method")),
    }
}

pub(super) async fn finish_with_response(
    http: HttpConn,
    response: HttpResponse,
    options: &OpenConnectOptions,
    tag: &str,
    engine: &Arc<dyn DialContext>,
    server_host: &str,
) -> Result<Arc<StackHandle>, CoreError> {
    let rekey = rekey_after(
        response.header("x-cstp-rekey-time").unwrap_or_default(),
        response.header("x-cstp-rekey-method").unwrap_or_default(),
    )?;
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
    if let Some(address) = response.header("x-cstp-address") {
        if let Ok(ip) = address.parse::<IpAddr>() {
            let bits = response
                .header("x-cstp-netmask")
                .and_then(|mask| mask.parse::<std::net::Ipv4Addr>().ok())
                .map(|mask| u32::from(mask).count_ones() as u8)
                .unwrap_or(32);
            addresses.push((ip, bits));
        }
    }
    if let Some(address) = response.header("x-cstp-address-ip6") {
        if let Some((ip, bits)) = address.split_once('/') {
            if let (Ok(ip), Ok(bits)) = (ip.parse::<IpAddr>(), bits.parse::<u8>()) {
                addresses.push((ip, bits));
            }
        }
    }
    if addresses.is_empty() {
        return Err(msg(format!(
            "openconnect endpoint {tag}: server assigned no address"
        )));
    }
    let mtu = response
        .header("x-cstp-mtu")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(if options.common.mtu == 0 {
            1500
        } else {
            options.common.mtu as usize
        });
    let dpd = options
        .dpd_interval
        .as_deref()
        .and_then(common::parse_duration)
        .or_else(|| {
            response
                .header("x-cstp-dpd")
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|seconds| *seconds > 0)
                .map(Duration::from_secs)
        });
    let keepalive = response
        .header("x-cstp-keepalive")
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs);

    // DTLS data channel when negotiated (PSK-NEGOTIATE +
    // X-DTLS-App-ID + X-DTLS-Port); failure falls back to
    // CSTP-only with a warn, like the UDP-blocked path.
    let dtls_dpd = response
        .header("x-dtls-dpd")
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .or(dpd);
    let dtls_keepalive = response
        .header("x-dtls-keepalive")
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .or(keepalive);
    let mut dtls_channel: Option<DtlsChannel> = None;
    if !options.no_udp {
        match establish_dtls(
            engine,
            options,
            tag,
            server_host,
            &response,
            http.dtls_psk.as_deref(),
        )
        .await
        {
            Ok(Some(channel)) => {
                engine.log_tagged(
                    common::LogLevel::Info,
                    &common::instance_log_tag("endpoint", "openconnect", tag),
                    format!("openconnect endpoint {tag}: DTLS data channel established"),
                );
                dtls_channel = Some(channel);
            }
            Ok(None) => {
                engine.log_tagged(
                    common::LogLevel::Warn, &common::instance_log_tag("endpoint", "openconnect", tag),
                    format!(
                        "openconnect endpoint {tag}: server did not offer DTLS-PSK, running CSTP-only"
                    ),
                );
            }
            Err(e) => {
                engine.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("endpoint", "openconnect", tag),
                    format!("openconnect endpoint {tag}: DTLS failed ({e}), running CSTP-only"),
                );
            }
        }
    }

    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.to_string(),
        addresses,
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    handle.set_dns_config(openconnect_dns_config(&response));
    let HttpConn { stream, buffer, .. } = http;
    let mut initial = response.rest;
    initial.extend_from_slice(&buffer);
    let peer_terminated = handle.peer_terminated.clone();
    let pump_engine = engine.clone();
    let pump_log_tag = common::instance_log_tag("endpoint", "openconnect", tag);
    runtime::spawn_scoped(async move {
        let pump = tunnel_pump(
            pump_engine.clone(),
            &pump_log_tag,
            stream,
            initial,
            inner_tx,
            &mut packet_out_rx,
            dpd,
            keepalive,
            dtls_channel,
            dtls_dpd,
            dtls_keepalive,
            peer_terminated,
        );
        let result = match rekey {
            Some(interval) => match tokio::time::timeout(interval, pump).await {
                Ok(result) => result,
                Err(_) => {
                    pump_engine.log_tagged(
                        common::LogLevel::Info,
                        &pump_log_tag,
                        "CSTP rekey requires a new tunnel".into(),
                    );
                    return;
                }
            },
            None => pump.await,
        };
        if let Err(e) = result {
            pump_engine.log_tagged(
                common::LogLevel::Warn,
                &pump_log_tag,
                format!("openconnect tunnel pump error: {e}"),
            );
        }
    });
    Ok(handle)
}

/// Pushed DNS from CONNECT response headers
/// (draft-mavrogiannopoulos-openconnect §CSTP headers;
/// protocol/openconnect/dns_transport.go semantics are
/// applied by the engine exchange).
pub(super) fn openconnect_dns_config(response: &HttpResponse) -> adapter::EndpointDnsConfig {
    let mut addresses: Vec<IpAddr> = Vec::new();
    for name in ["x-cstp-dns", "x-cstp-dns-ip6"] {
        for value in response.headers_all(name) {
            for part in value.split([',', ' ']) {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    if !addresses.contains(&ip) {
                        addresses.push(ip);
                    }
                }
            }
        }
    }
    let split_domains: Vec<String> = response
        .headers_all("x-cstp-split-dns")
        .iter()
        .flat_map(|value| value.split(','))
        .map(|domain| domain.trim().trim_end_matches('.').to_string())
        .filter(|domain| !domain.is_empty())
        .collect();
    let search_domains: Vec<String> = response
        .headers_all("x-cstp-default-domain")
        .iter()
        .flat_map(|value| value.split([',', ' ']))
        .map(|domain| domain.trim().trim_end_matches('.').to_string())
        .filter(|domain| !domain.is_empty())
        .collect();
    let tunnel_all_dns = response
        .header("x-cstp-tunnel-all-dns")
        .is_some_and(|value| value.eq_ignore_ascii_case("true") || value == "1");
    adapter::EndpointDnsConfig {
        resolvers: vec![adapter::EndpointDnsResolver {
            addresses: addresses
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, 53))
                .collect(),
            ..Default::default()
        }],
        split_domains,
        search_domains,
        tunnel_all_dns,
        default_requires_no_split: true,
    }
}

/// CSTP STF + optional DTLS channel pump
/// (draft-mavrogiannopoulos-openconnect): outbound IP packets
/// prefer DTLS (1-byte type header), inbound is accepted on
/// both channels; DTLS DPD failure drops to CSTP-only.
#[allow(clippy::too_many_arguments)]
pub(super) async fn tunnel_pump(
    engine: Arc<dyn DialContext>,
    log_tag: &str,
    mut stream: BoxStream,
    initial: Vec<u8>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    packet_out: &mut mpsc::Receiver<Vec<u8>>,
    dpd: Option<Duration>,
    keepalive: Option<Duration>,
    mut dtls: Option<DtlsChannel>,
    dtls_dpd: Option<Duration>,
    dtls_keepalive: Option<Duration>,
    peer_terminated: Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), CoreError> {
    const TYPE_DATA: u8 = 0x00;
    const TYPE_DPD_REQ: u8 = 0x03;
    const TYPE_DPD_RESP: u8 = 0x04;
    const TYPE_DISCONNECT: u8 = 0x05;
    const TYPE_KEEPALIVE: u8 = 0x07;
    const TYPE_COMPRESSED: u8 = 0x08;
    const TYPE_TERMINATE: u8 = 0x09;

    fn frame(frame_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x53, 0x54, 0x46, 0x01];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.push(frame_type);
        out.push(0x00);
        out.extend_from_slice(payload);
        out
    }

    let mut buffer = initial;
    let mut read_chunk = [0u8; 16384];
    let mut last_inbound = tokio::time::Instant::now();
    let mut last_outbound = tokio::time::Instant::now();
    let mut dpd_sent_at: Option<tokio::time::Instant> = None;
    let mut dtls_buf = vec![0u8; 65536];
    let mut dtls_last_inbound = tokio::time::Instant::now();
    let mut dtls_last_outbound = tokio::time::Instant::now();
    let mut dtls_dpd_sent_at: Option<tokio::time::Instant> = None;
    loop {
        // Parse complete frames already buffered.
        loop {
            if buffer.len() < 8 {
                break;
            }
            if buffer[0..3] != [0x53, 0x54, 0x46] {
                return Err(msg("openconnect: invalid CSTP frame magic"));
            }
            let len = u16::from_be_bytes([buffer[4], buffer[5]]) as usize;
            if buffer.len() < 8 + len {
                break;
            }
            let frame_type = buffer[6];
            let payload = buffer[8..8 + len].to_vec();
            buffer.drain(..8 + len);
            last_inbound = tokio::time::Instant::now();
            dpd_sent_at = None;
            match frame_type {
                TYPE_DATA => {
                    if !payload.is_empty() && inner_tx.send(payload).await.is_err() {
                        return Ok(());
                    }
                }
                TYPE_DPD_REQ => {
                    stream
                        .write_all(&frame(TYPE_DPD_RESP, &payload))
                        .await
                        .map_err(|e| msg(format!("openconnect: write DPD response: {e}")))?;
                    last_outbound = tokio::time::Instant::now();
                }
                TYPE_DISCONNECT | TYPE_TERMINATE => {
                    peer_terminated.store(true, std::sync::atomic::Ordering::Release);
                    return Ok(());
                }
                TYPE_COMPRESSED => {
                    return Err(msg(
                        "openconnect: compressed CSTP frame received but compression unimplemented",
                    ));
                }
                // DPD-RESP, KEEPALIVE (0x07; tolerate 0x01 from
                // conflicting summaries), unknown: ignore.
                _ => {}
            }
        }
        let dpd_deadline = dpd.map(|interval| {
            dpd_sent_at
                .map(|sent| sent + interval)
                .unwrap_or(last_inbound + interval)
        });
        let keepalive_deadline = keepalive.map(|interval| last_outbound + interval);
        tokio::select! {
            read = stream.read(&mut read_chunk) => {
                match read {
                    Ok(0) => return Ok(()),
                    Ok(n) => buffer.extend_from_slice(&read_chunk[..n]),
                    Err(e) => return Err(msg(format!("openconnect: read CSTP: {e}"))),
                }
            }
            packet = packet_out.recv() => {
                match packet {
                    Some(packet) => {
                        if packet.len() > u16::MAX as usize {
                            continue;
                        }
                        let mut sent_dtls = false;
                        if let Some(channel) = &mut dtls {
                            let mut payload = vec![TYPE_DATA];
                            payload.extend_from_slice(&packet);
                            let record = channel.session.encrypt_application(&payload);
                            match channel.transport.send(&record).await {
                                Ok(()) => {
                                    sent_dtls = true;
                                    dtls_last_outbound = tokio::time::Instant::now();
                                }
                                Err(e) => {
                                    engine.log_tagged(common::LogLevel::Warn, log_tag, format!("openconnect DTLS send failed ({e}), falling back to CSTP"));
                                    dtls = None;
                                }
                            }
                        }
                        if !sent_dtls {
                            stream.write_all(&frame(TYPE_DATA, &packet)).await
                                .map_err(|e| msg(format!("openconnect: write CSTP data: {e}")))?;
                            last_outbound = tokio::time::Instant::now();
                        }
                    }
                    None => {
                        if let Some(channel) = &mut dtls {
                            let record = channel.session.close_notify();
                            let _ = channel.transport.send(&record).await;
                        }
                        let _ = stream.write_all(&frame(TYPE_DISCONNECT, &[])).await;
                        return Ok(());
                    }
                }
            }
            _ = async {
                match dpd_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                if dpd_sent_at.is_some() {
                    return Err(msg("openconnect: DPD timeout"));
                }
                stream.write_all(&frame(TYPE_DPD_REQ, &[])).await
                    .map_err(|e| msg(format!("openconnect: write DPD request: {e}")))?;
                dpd_sent_at = Some(tokio::time::Instant::now());
                last_outbound = tokio::time::Instant::now();
            }
            _ = async {
                match keepalive_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                stream.write_all(&frame(TYPE_KEEPALIVE, &[])).await
                    .map_err(|e| msg(format!("openconnect: write keepalive: {e}")))?;
                last_outbound = tokio::time::Instant::now();
            }
            read = async {
                match &dtls {
                    Some(channel) => channel.transport.recv(&mut dtls_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                match read {
                    Ok(n) => {
                        dtls_last_inbound = tokio::time::Instant::now();
                        dtls_dpd_sent_at = None;
                        let records = match &mut dtls {
                            Some(channel) => channel.session.decrypt_datagram(&dtls_buf[..n]),
                            None => Vec::new(),
                        };
                        for (content_type, payload) in records {
                            if content_type == 21 {
                                // Alert: drop DTLS, keep CSTP.
                                engine.log_tagged(common::LogLevel::Warn, log_tag, "openconnect DTLS alert received, falling back to CSTP".to_string());
                                dtls = None;
                                break;
                            }
                            if content_type != 23 || payload.is_empty() {
                                continue;
                            }
                            match payload[0] {
                                TYPE_DATA => {
                                    if payload.len() > 1
                                        && inner_tx.send(payload[1..].to_vec()).await.is_err()
                                    {
                                        return Ok(());
                                    }
                                }
                                TYPE_DPD_REQ => {
                                    if let Some(channel) = &mut dtls {
                                        let mut response = vec![TYPE_DPD_RESP];
                                        response.extend_from_slice(&payload[1..]);
                                        let record =
                                            channel.session.encrypt_application(&response);
                                        let _ = channel.transport.send(&record).await;
                                        dtls_last_outbound = tokio::time::Instant::now();
                                    }
                                }
                                TYPE_DISCONNECT | TYPE_TERMINATE => {
                    peer_terminated.store(true,std::sync::atomic::Ordering::Release);
                    return Ok(());
                }
                                TYPE_COMPRESSED => {
                                    return Err(msg(
                                        "openconnect: compressed DTLS frame received but compression unimplemented",
                                    ));
                                }
                                _ => {}
                            }
                        }
                    }
                    Err(e) => {
                        engine.log_tagged(common::LogLevel::Warn, log_tag, format!("openconnect DTLS receive failed ({e}), falling back to CSTP"));
                        dtls = None;
                    }
                }
            }
            _ = async {
                match (dtls.is_some(), dtls_dpd) {
                    (true, Some(interval)) => {
                        let deadline = dtls_dpd_sent_at
                            .map(|sent| sent + interval)
                            .unwrap_or(dtls_last_inbound + interval);
                        tokio::time::sleep_until(deadline).await
                    }
                    _ => std::future::pending().await,
                }
            } => {
                if dtls_dpd_sent_at.is_some() {
                    engine.log_tagged(common::LogLevel::Warn, log_tag, "openconnect DTLS DPD timeout, falling back to CSTP".to_string());
                    dtls = None;
                    dtls_dpd_sent_at = None;
                } else if let Some(channel) = &mut dtls {
                    let record = channel.session.encrypt_application(&[TYPE_DPD_REQ]);
                    if channel.transport.send(&record).await.is_ok() {
                        dtls_dpd_sent_at = Some(tokio::time::Instant::now());
                        dtls_last_outbound = tokio::time::Instant::now();
                    } else {
                        dtls = None;
                    }
                }
            }
            _ = async {
                match (dtls.is_some(), dtls_keepalive) {
                    (true, Some(interval)) => {
                        tokio::time::sleep_until(dtls_last_outbound + interval).await
                    }
                    _ => std::future::pending().await,
                }
            } => {
                if let Some(channel) = &mut dtls {
                    let record = channel.session.encrypt_application(&[TYPE_KEEPALIVE]);
                    if channel.transport.send(&record).await.is_ok() {
                        dtls_last_outbound = tokio::time::Instant::now();
                    } else {
                        dtls = None;
                    }
                }
            }
        }
    }
}

#[test]
fn batch116_cstp_rekey_headers() {
    for method in ["ssl", "new-tunnel"] {
        assert_eq!(
            rekey_after(" 12 ", method).unwrap(),
            Some(Duration::from_secs(12))
        );
        for disabled in ["", "0", "None", "DISABLED"] {
            assert_eq!(rekey_after(disabled, method).unwrap(), None);
        }
    }
    assert!(rekey_after("0", "unknown").is_err());
    assert!(rekey_after("-1", "ssl").is_err());
    assert!(rekey_after("4611686019", "ssl").is_err());
    assert_eq!(rekey_after("1", "none").unwrap(), None);
}
