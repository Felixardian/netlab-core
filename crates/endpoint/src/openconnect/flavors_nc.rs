//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

// ---- NC (Juniper Network Connect, oNCP) ----

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct NcConfig {
    pub(super) mtu: Option<usize>,
    pub(super) dns: Vec<IpAddr>,
    pub(super) dns_suffix: Vec<String>,
    pub(super) assigned4: Option<(std::net::Ipv4Addr, u8)>,
    pub(super) esp_enc: Option<EspEnc>,
    pub(super) esp_hmac: Option<EspHmac>,
    pub(super) esp_compression: bool,
    pub(super) esp_port: u16,
    pub(super) server_spi: Option<u32>,
    pub(super) server_secrets: Vec<u8>,
}

pub(super) fn kmp_header(id: u16, payload_len: usize) -> Vec<u8> {
    let mut header = vec![0u8; 6];
    header.extend_from_slice(&id.to_be_bytes());
    header.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    header.extend_from_slice(&(payload_len as u16).to_be_bytes());
    header
}

pub(super) fn kmp_tlv(group: u16, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (attr, value) in attrs {
        body.extend_from_slice(&attr.to_be_bytes());
        body.extend_from_slice(&(value.len() as u32).to_be_bytes());
        body.extend_from_slice(value);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&group.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

pub(super) fn parse_nc_config(payload: &[u8]) -> NcConfig {
    let mut config = NcConfig {
        esp_port: 4500,
        ..Default::default()
    };
    let mut netmask_bits = 32u8;
    let mut assigned: Option<std::net::Ipv4Addr> = None;
    let mut offset = 0;
    while offset + 6 <= payload.len() {
        let group = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let group_len =
            u32::from_be_bytes(payload[offset + 2..offset + 6].try_into().unwrap()) as usize;
        let group_end = (offset + 6 + group_len).min(payload.len());
        let mut at = offset + 6;
        while at + 6 <= group_end {
            let attr = u16::from_be_bytes([payload[at], payload[at + 1]]);
            let attr_len = u32::from_be_bytes(payload[at + 2..at + 6].try_into().unwrap()) as usize;
            let value_start = at + 6;
            let value_end = (value_start + attr_len).min(group_end);
            let value = &payload[value_start..value_end];
            match (group, attr) {
                (6, 2) if value.len() >= 4 => {
                    config.mtu = Some(u32::from_be_bytes(value[..4].try_into().unwrap()) as usize);
                }
                (2, 1) if value.len() == 4 => {
                    let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                        value[0], value[1], value[2], value[3],
                    ));
                    if !config.dns.contains(&ip) {
                        config.dns.push(ip);
                    }
                }
                (2, 2) => {
                    let domain = String::from_utf8_lossy(value)
                        .trim_end_matches('\0')
                        .trim_end_matches('.')
                        .to_string();
                    if !domain.is_empty() {
                        config.dns_suffix.push(domain);
                    }
                }
                (1, 1) if value.len() == 4 => {
                    assigned = Some(std::net::Ipv4Addr::new(
                        value[0], value[1], value[2], value[3],
                    ));
                }
                (1, 2) if value.len() == 4 => {
                    netmask_bits = u32::from_be_bytes(value.try_into().unwrap()).count_ones() as u8;
                }
                (8, 1) if !value.is_empty() => {
                    config.esp_enc = match value[0] {
                        2 => Some(EspEnc::Aes128),
                        5 => Some(EspEnc::Aes256),
                        _ => None,
                    };
                }
                (8, 2) if !value.is_empty() => {
                    config.esp_hmac = match value[0] {
                        1 => Some(EspHmac::Md5),
                        2 => Some(EspHmac::Sha1),
                        3 => Some(EspHmac::Sha256),
                        _ => None,
                    };
                }
                (8, 3) if !value.is_empty() => {
                    config.esp_compression = value[0] != 0;
                }
                (8, 4) if value.len() >= 2 => {
                    config.esp_port = u16::from_be_bytes([value[0], value[1]]);
                }
                (7, 1) if value.len() == 4 => {
                    config.server_spi = Some(u32::from_be_bytes(value.try_into().unwrap()));
                }
                (7, 2) => {
                    config.server_secrets = value.to_vec();
                }
                _ => {}
            }
            at = value_start + attr_len;
        }
        offset = offset + 6 + group_len;
    }
    config.assigned4 = assigned.map(|ip| (ip, netmask_bits));
    config
}

/// Split a KMP stream buffer into complete messages
/// (id, payload); incomplete tail stays buffered.
pub(super) fn kmp_feed(buffer: &mut Vec<u8>) -> Vec<(u16, Vec<u8>)> {
    let mut messages = Vec::new();
    loop {
        if buffer.len() < 20 {
            break;
        }
        let id = u16::from_be_bytes([buffer[6], buffer[7]]);
        let payload_len = u16::from_be_bytes([buffer[18], buffer[19]]) as usize;
        if buffer.len() < 20 + payload_len {
            break;
        }
        let payload = buffer[20..20 + payload_len].to_vec();
        buffer.drain(..20 + payload_len);
        messages.push((id, payload));
    }
    messages
}

pub(super) fn oncp_record(kmp_messages: &[u8]) -> Vec<u8> {
    let mut record = Vec::new();
    record.extend_from_slice(&(kmp_messages.len() as u16).to_le_bytes());
    record.extend_from_slice(kmp_messages);
    record
}

pub(super) fn nc_esp_client_message(spi: u32, secrets: &[u8]) -> Vec<u8> {
    // KMP 302 with group 7: attr 1 = client SPI, attr 2 =
    // 64-byte secret block (enc key || hmac key || padding).
    let mut block = vec![0u8; 64];
    block[..secrets.len().min(64)].copy_from_slice(&secrets[..secrets.len().min(64)]);
    let payload = kmp_tlv(7, &[(1, &spi.to_be_bytes()), (2, &block)]);
    let mut message = kmp_header(302, payload.len());
    message.extend_from_slice(&payload);
    message
}

pub(super) fn nc_control_message(attr: u16, value: u32) -> Vec<u8> {
    let payload = kmp_tlv(6, &[(attr, &value.to_be_bytes())]);
    let mut message = kmp_header(303, payload.len());
    message.extend_from_slice(&payload);
    message
}

pub(super) async fn start_nc(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
    user_agent: String,
    broker: Arc<AuthChallengeBroker>,
) -> Result<Arc<StackHandle>, CoreError> {
    let url = parse_server(&options.server)?;
    let state =
        html_authenticate(&engine, &url, &tag, &options, &user_agent, "nc", &broker).await?;
    let cookie_header = state.cookie_header();
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    // oNCP start: HTTP-like request, then the oNCP stream
    // on the same TLS connection. Content-Length: 256 with
    // no body is the reference wire behavior.
    let request = format!(
        "POST /dana/js?prot=1&svc=4 HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nCookie: {cookie_header}\r\nConnection: close\r\nContent-Length: 256\r\n\r\n",
        url.host
    );
    let response = http.request(&request, false).await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect nc endpoint {tag}: oNCP start rejected with status {} (TNCC/host checker may be required; wrapper execution unimplemented)",
            response.status
        )));
    }
    let HttpConn { stream, buffer, .. } = http;
    let mut initial = response.rest;
    initial.extend_from_slice(&buffer);
    let mut conn = OcStream {
        stream,
        buffer: initial,
    };
    let hostname = if options.local_hostname.is_empty() {
        "localhost".to_string()
    } else {
        options.local_hostname.clone()
    };
    let mut hello = vec![0, 4, 0, 0, 0];
    hello.extend_from_slice(&(hostname.len() as u16).to_le_bytes());
    hello.extend_from_slice(hostname.as_bytes());
    hello.extend_from_slice(&[0xbb, 1, 0, 0, 0, 0]);
    let mut wire = (hello.len() as u16).to_le_bytes().to_vec();
    wire.extend_from_slice(&hello);
    conn.write_all(&wire).await?;
    let reply = conn.read_exact(3).await?;
    let error = reply[2];
    if error != 0 {
        if error == 8 {
            return Err(msg(format!(
                "openconnect nc endpoint {tag}: server disabled oNCP (Pulse only); use flavor=pulse"
            )));
        }
        return Err(msg(format!(
            "openconnect nc endpoint {tag}: oNCP hostname exchange error {error}"
        )));
    }
    // Read records until the KMP 301 configuration arrives.
    let mut kmp_buffer: Vec<u8> = Vec::new();
    let mut config: Option<NcConfig> = None;
    let mut esp_keys: Option<(u32, Vec<u8>)> = None;
    for _ in 0..64 {
        let header = conn.read_exact(2).await?;
        let length = u16::from_le_bytes([header[0], header[1]]) as usize;
        if length == 0 {
            let reason = conn.read_exact(1).await?[0];
            return Err(msg(format!(
                "openconnect nc endpoint {tag}: server terminated oNCP session (reason {reason})"
            )));
        }
        let record = conn.read_exact(length).await?;
        kmp_buffer.extend_from_slice(&record);
        for (id, payload) in kmp_feed(&mut kmp_buffer) {
            match id {
                301 => config = Some(parse_nc_config(&payload)),
                302 => {
                    let parsed = parse_nc_config(&payload);
                    if let Some(spi) = parsed.server_spi {
                        esp_keys = Some((spi, parsed.server_secrets));
                    }
                }
                _ => {}
            }
        }
        if config.is_some() {
            break;
        }
    }
    let mut config = config.ok_or_else(|| {
        msg(format!(
            "openconnect nc endpoint {tag}: no KMP configuration received"
        ))
    })?;
    if let Some((spi, secrets)) = esp_keys {
        if config.server_spi.is_none() {
            config.server_spi = Some(spi);
            config.server_secrets = secrets;
        }
    }
    let Some((assigned, bits)) = config.assigned4 else {
        return Err(msg(format!(
            "openconnect nc endpoint {tag}: gateway assigned no IPv4 address"
        )));
    };
    let mtu = oc_mtu(&options, config.mtu);
    // Client config (MTU) + ESP keys when ESP is offered.
    let mut messages = nc_control_message(2, mtu as u32);
    let mut esp: Option<JuniperEsp> = None;
    let want_esp = !options.no_udp
        && config.esp_enc.is_some()
        && config.esp_hmac.is_some()
        && config.server_spi.is_some();
    if want_esp && config.esp_compression {
        oc_warn(
            &engine,
            &tag,
            format!(
                "openconnect nc endpoint {tag}: ESP LZO compression unimplemented, using the TLS tunnel"
            ),
        );
    } else if want_esp {
        let enc = config.esp_enc.unwrap();
        let hmac = config.esp_hmac.unwrap();
        let client_spi = random_u32_oc();
        let enc_key_out = random_bytes_oc(enc.key_len());
        let hmac_key_out = random_bytes_oc(hmac.key_len());
        let mut secrets = enc_key_out.clone();
        secrets.extend_from_slice(&hmac_key_out);
        messages.extend_from_slice(&nc_esp_client_message(client_spi, &secrets));
        let server_secrets = &config.server_secrets;
        esp = Some(JuniperEsp {
            spi_out: config.server_spi.unwrap(),
            spi_in: client_spi,
            enc,
            hmac,
            enc_key_out,
            hmac_key_out,
            enc_key_in: server_secrets
                .get(..enc.key_len())
                .unwrap_or_default()
                .to_vec(),
            hmac_key_in: server_secrets
                .get(enc.key_len()..enc.key_len() + hmac.key_len())
                .unwrap_or_default()
                .to_vec(),
            seq_out: 0,
            replay_highest: 0,
            replay_bitmap: 0,
        });
    }
    conn.write_all(&oncp_record(&messages)).await?;
    let mut esp_socket: Option<tokio::net::UdpSocket> = None;
    if let Some(esp_state) = &mut esp {
        esp_socket =
            juniper_esp_probe(&engine, &url, &tag, &options, esp_state, config.esp_port).await;
        if esp_socket.is_some() {
            let enable = nc_control_message(1, 1);
            conn.write_all(&oncp_record(&enable)).await?;
        } else {
            oc_warn(
                &engine,
                &tag,
                format!("openconnect nc endpoint {tag}: ESP probe failed, using the TLS tunnel"),
            );
            esp = None;
        }
    }
    let (handle, inner_tx, mut packet_out_rx) = oc_start_stack(
        &tag,
        &options,
        vec![(IpAddr::V4(assigned), bits)],
        mtu,
        config.dns.clone(),
        config.dns_suffix.clone(),
    )?;
    let dpd = oc_dpd(&options);
    let pump_engine = engine.clone();
    let pump_tag = tag.clone();
    runtime::spawn_scoped(async move {
        if let Err(e) = nc_tunnel_pump(
            conn,
            kmp_buffer,
            esp,
            esp_socket,
            inner_tx,
            &mut packet_out_rx,
            dpd,
        )
        .await
        {
            oc_warn(
                &pump_engine,
                &pump_tag,
                format!("openconnect nc tunnel pump error: {e}"),
            );
        }
    });
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn nc_tunnel_pump(
    mut conn: OcStream,
    mut kmp_buffer: Vec<u8>,
    mut esp: Option<JuniperEsp>,
    esp_socket: Option<tokio::net::UdpSocket>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    packet_out_rx: &mut mpsc::Receiver<Vec<u8>>,
    dpd: Duration,
) -> Result<(), CoreError> {
    let mut record_buffer: Vec<u8> = std::mem::take(&mut conn.buffer);
    let mut last_inbound = tokio::time::Instant::now();
    loop {
        // Drain buffered oNCP records.
        loop {
            if record_buffer.len() < 2 {
                break;
            }
            let length = u16::from_le_bytes([record_buffer[0], record_buffer[1]]) as usize;
            if length == 0 {
                if record_buffer.len() < 3 {
                    break;
                }
                let reason = record_buffer[2];
                return Err(msg(format!(
                    "openconnect nc: server terminated session (reason {reason})"
                )));
            }
            if record_buffer.len() < 2 + length {
                break;
            }
            let record: Vec<u8> = record_buffer.drain(..2 + length).skip(2).collect();
            kmp_buffer.extend_from_slice(&record);
            last_inbound = tokio::time::Instant::now();
            for (id, payload) in kmp_feed(&mut kmp_buffer) {
                match id {
                    300 => {
                        // One or more IPv4 packets.
                        let mut offset = 0;
                        while offset + 20 <= payload.len() {
                            let total =
                                u16::from_be_bytes([payload[offset + 2], payload[offset + 3]])
                                    as usize;
                            if total < 20 || offset + total > payload.len() {
                                break;
                            }
                            let _ = inner_tx
                                .send(payload[offset..offset + total].to_vec())
                                .await;
                            offset += total;
                        }
                    }
                    302 => {
                        // ESP rekey: new server SPI/secrets;
                        // answer with fresh client keys.
                        if let Some(esp_state) = &mut esp {
                            let parsed = parse_nc_config(&payload);
                            if let Some(spi) = parsed.server_spi {
                                let enc = esp_state.enc;
                                let hmac = esp_state.hmac;
                                esp_state.spi_out = spi;
                                esp_state.enc_key_in = parsed
                                    .server_secrets
                                    .get(..enc.key_len())
                                    .unwrap_or_default()
                                    .to_vec();
                                esp_state.hmac_key_in = parsed
                                    .server_secrets
                                    .get(enc.key_len()..enc.key_len() + hmac.key_len())
                                    .unwrap_or_default()
                                    .to_vec();
                                esp_state.replay_highest = 0;
                                esp_state.replay_bitmap = 0;
                                esp_state.spi_in = random_u32_oc();
                                esp_state.enc_key_out = random_bytes_oc(enc.key_len());
                                esp_state.hmac_key_out = random_bytes_oc(hmac.key_len());
                                let mut secrets = esp_state.enc_key_out.clone();
                                secrets.extend_from_slice(&esp_state.hmac_key_out);
                                let message = nc_esp_client_message(esp_state.spi_in, &secrets);
                                conn.write_all(&oncp_record(&message)).await?;
                                let enable = nc_control_message(1, 1);
                                conn.write_all(&oncp_record(&enable)).await?;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut chunk = [0u8; 16384];
        let mut esp_buf = vec![0u8; 65536];
        tokio::select! {
            read = conn.stream.read(&mut chunk) => {
                match read {
                    Ok(0) => return Err(msg("openconnect nc: tunnel closed")),
                    Ok(n) => {
                        record_buffer.extend_from_slice(&conn.buffer);
                        conn.buffer.clear();
                        record_buffer.extend_from_slice(&chunk[..n]);
                    }
                    Err(e) => return Err(msg(format!("openconnect nc: read: {e}"))),
                }
            }
            recv = async {
                match &esp_socket {
                    Some(socket) => socket.recv(&mut esp_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(n) = recv {
                    last_inbound = tokio::time::Instant::now();
                    if let Some(esp_state) = &mut esp {
                        if let Some((packet, next_header)) =
                            esp_state.decrypt(&esp_buf[..n])
                        {
                            if matches!(next_header, 4 | 41) && packet.len() > 1 {
                                let _ = inner_tx.send(packet).await;
                            }
                        }
                    }
                }
            }
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else {
                    return Err(msg("openconnect nc: stack closed"));
                };
                let mut sent_esp = false;
                if let (Some(esp_state), Some(socket)) = (&mut esp, &esp_socket) {
                    let next_header = if packet.first().map(|b| b >> 4) == Some(6) {
                        41
                    } else {
                        4
                    };
                    let wire = esp_state.encrypt(&packet, next_header);
                    sent_esp = socket.send(&wire).await.is_ok();
                }
                if !sent_esp {
                    let mut message = kmp_header(300, packet.len());
                    message.extend_from_slice(&packet);
                    conn.write_all(&oncp_record(&message)).await?;
                }
            }
            _ = tokio::time::sleep(dpd) => {
                if last_inbound.elapsed() > dpd * 3 {
                    return Err(msg("openconnect nc: DPD timeout"));
                }
            }
        }
    }
}
