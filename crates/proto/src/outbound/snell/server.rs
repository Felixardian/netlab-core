//! Split from `snell.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

pub struct SnellServerParams {
    pub version: i64,
    pub psk: String,
    /// (name, userkey); empty = psk-only.
    pub users: Vec<(String, String)>,
    /// (name, psk) for psk multi-user authentication
    /// (option/snell.go); the record layer is keyed per user.
    pub user_psks: Vec<(String, String)>,
    pub obfs_mode: String,
    pub mode: String,
}

#[allow(clippy::type_complexity)]
pub(super) fn parse_request(
    record: &[u8],
) -> Result<(u8, String, Option<(String, u16)>, Vec<u8>), CoreError> {
    // sing-snell request.go: [version=1, command, userkey_len,
    // userkey, host_len, host, port]; remainder is stream data.
    if record.len() < 3 || record[0] != 0x01 {
        return Err(msg("snell: bad request header"));
    }
    let command = record[1];
    let uk_len = record[2] as usize;
    if record.len() < 3 + uk_len {
        return Err(msg("snell: short request userkey"));
    }
    let userkey = String::from_utf8_lossy(&record[3..3 + uk_len]).into_owned();
    let rest = &record[3 + uk_len..];
    if command == 0x06 {
        return Ok((command, userkey, None, rest.to_vec()));
    }
    if rest.is_empty() {
        return Err(msg("snell: short request host"));
    }
    let host_len = rest[0] as usize;
    if rest.len() < 1 + host_len + 2 {
        return Err(msg("snell: short request host"));
    }
    let host = String::from_utf8_lossy(&rest[1..1 + host_len]).into_owned();
    let port = u16::from_be_bytes([rest[1 + host_len], rest[2 + host_len]]);
    Ok((
        command,
        userkey,
        Some((host, port)),
        rest[3 + host_len..].to_vec(),
    ))
}

pub(super) fn parse_udp_request(record: &[u8]) -> Result<(UdpAddr, Vec<u8>), CoreError> {
    // address.go ReadUDPRequestAddress: [0x01, 0x00, 0x04/0x06,
    // ip, port] or [0x01, host_len, host, port].
    if record.len() < 2 || record[0] != 0x01 {
        return Err(msg("snell: bad udp request"));
    }
    if record[1] == 0x00 {
        if record.len() < 3 {
            return Err(msg("snell: short udp request"));
        }
        match record[2] {
            0x04 if record.len() >= 9 => {
                let ip = IpAddr::from(<[u8; 4]>::try_from(&record[3..7]).unwrap());
                let port = u16::from_be_bytes([record[7], record[8]]);
                Ok((UdpAddr::new(ip.to_string(), port), record[9..].to_vec()))
            }
            0x06 if record.len() >= 21 => {
                let ip = IpAddr::from(<[u8; 16]>::try_from(&record[3..19]).unwrap());
                let port = u16::from_be_bytes([record[19], record[20]]);
                Ok((UdpAddr::new(ip.to_string(), port), record[21..].to_vec()))
            }
            other => Err(msg(format!("snell: udp request address type {other}"))),
        }
    } else {
        let host_len = record[1] as usize;
        if record.len() < 2 + host_len + 2 {
            return Err(msg("snell: short udp request host"));
        }
        let host = String::from_utf8_lossy(&record[2..2 + host_len]).into_owned();
        let port = u16::from_be_bytes([record[2 + host_len], record[3 + host_len]]);
        Ok((UdpAddr::new(host, port), record[4 + host_len..].to_vec()))
    }
}

pub(super) fn udp_response_record(src: &UdpAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let ip = src.host.parse::<IpAddr>().ok()?;
    let mut out = Vec::new();
    match ip {
        IpAddr::V4(v4) => {
            out.push(0x04);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x06);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&src.port.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// Snell inbound connection (v5 record layer with none/http
/// obfs, v6 shaped / unshaped / unsafe-raw).
/// Supports session reuse: after a clean zero-chunk EOF both
/// ways the next request is read on the same record layer.
#[allow(clippy::too_many_arguments)]
pub async fn handle_snell_server(
    engine: Arc<dyn adapter::DialContext>,
    stream: BoxStream,
    tag: &str,
    source: std::net::SocketAddr,
    params: SnellServerParams,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    validate_obfs(params.version, &params.obfs_mode, true)?;
    let kind = record_kind(&SnellParams {
        version: params.version,
        psk: params.psk.clone(),
        userkey: String::new(),
        reuse: false,
        obfs_mode: String::new(),
        obfs_host: String::new(),
        mode: params.mode.clone(),
        quic_proxy_mode: false,
        server_port: 0,
    })?;
    let stream: BoxStream = match params.obfs_mode.as_str() {
        "http" => Box::pin(ObfsServerStream {
            inner: stream,
            read_buf: Vec::new(),
            head_done: false,
            first_write: true,
        }),
        "tls" => Box::pin(TlsObfsServerStream::new(stream)),
        _ => stream,
    };
    // psk multi-user auth (option/snell.go
    // multi_user_authentication=psk): trial-decrypt the
    // first record header with each user psk to identify
    // the user, then replay the peeked bytes into the
    // record reader. preset_auth_user is
    // Some(name) once a user matched (name may be empty),
    // so the userkey check below never runs in psk mode.
    let mut params = params;
    let mut preset_auth_user: Option<Option<String>> = None;
    let stream: BoxStream = if params.user_psks.is_empty() {
        stream
    } else if kind == RecordKind::V6Raw {
        return Err(msg(
            "snell: psk multi-user authentication with unsafe-raw mode unimplemented",
        ));
    } else if kind == RecordKind::V6Shaped {
        // Shaped: each user's PSK-derived profile fixes the
        // salt block length and first-record prefix length
        // (snell_shaped.rs), so the first header sits at a
        // per-user offset. Peek incrementally — never past
        // the true user's header end, so a client that sent
        // one complete first record and waits for the reply
        // cannot deadlock against a larger peek window for
        // another user — and trial-decrypt per candidate as
        // soon as its header bytes have arrived.
        struct Candidate {
            name: String,
            psk: String,
            profile: super::super::snell_shaped::ShapedProfile,
            header_end: usize,
            tried: bool,
        }
        let mut candidates: Vec<Candidate> = params
            .user_psks
            .iter()
            .map(|(name, psk)| {
                let profile = super::super::snell_shaped::ShapedProfile::new(psk.as_bytes());
                let header_end = profile.salt_block_len + profile.record_prefix_len(0) + 7 + 16;
                Candidate {
                    name: name.clone(),
                    psk: psk.clone(),
                    profile,
                    header_end,
                    tried: false,
                }
            })
            .collect();
        let max_peek = candidates
            .iter()
            .map(|candidate| candidate.header_end)
            .max()
            .unwrap_or(0);
        let mut stream = stream;
        let mut peek: Vec<u8> = Vec::with_capacity(max_peek);
        let matched = loop {
            let mut found: Option<(String, String)> = None;
            for candidate in &mut candidates {
                if candidate.tried || peek.len() < candidate.header_end {
                    continue;
                }
                candidate.tried = true;
                let salt_block = &peek[..candidate.profile.salt_block_len];
                let salt = candidate.profile.extract_salt(salt_block);
                let prefix_start = candidate.profile.salt_block_len;
                let prefix_end = prefix_start + candidate.profile.record_prefix_len(0);
                let aead = AeadKind::Aes128Gcm(Box::new(
                    aes_gcm::Aes128Gcm::new_from_slice(&derive_key(
                        candidate.psk.as_bytes(),
                        &salt,
                        16,
                    ))
                    .unwrap(),
                ));
                if let Ok(header) = aead.open_aad(
                    &[0u8; 12],
                    &peek[prefix_end..candidate.header_end],
                    &peek[prefix_start..prefix_end],
                ) {
                    if header.first() == Some(&HEADER_VERSION) {
                        found = Some((candidate.name.clone(), candidate.psk.clone()));
                        break;
                    }
                }
            }
            if let Some(found) = found {
                break Some(found);
            }
            if peek.len() >= max_peek {
                break None;
            }
            let mut chunk = vec![0u8; max_peek - peek.len()];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                break None;
            }
            peek.extend_from_slice(&chunk[..read]);
        };
        let (name, psk) = matched.ok_or_else(|| msg("snell: invalid psk"))?;
        preset_auth_user = Some(Some(name).filter(|n| !n.is_empty()));
        params.psk = psk;
        Box::pin(crate::inbound::server::Prefixed {
            prefix: peek.into(),
            inner: stream,
        })
    } else {
        let mut stream = stream;
        let mut peek = vec![0u8; SALT_LEN + 7 + 16];
        stream.read_exact(&mut peek).await?;
        let (salt, header_cipher) = peek.split_at(SALT_LEN);
        let mut matched: Option<(String, String)> = None;
        for (name, psk) in &params.user_psks {
            let aead = AeadKind::Aes128Gcm(Box::new(
                aes_gcm::Aes128Gcm::new_from_slice(&derive_key(psk.as_bytes(), salt, 16)).unwrap(),
            ));
            if aead.open(&[0u8; 12], header_cipher).is_ok() {
                matched = Some((name.clone(), psk.clone()));
                break;
            }
        }
        let (name, psk) = matched.ok_or_else(|| msg("snell: invalid psk"))?;
        preset_auth_user = Some(Some(name).filter(|n| !n.is_empty()));
        params.psk = psk;
        Box::pin(crate::inbound::server::Prefixed {
            prefix: peek.into(),
            inner: stream,
        })
    };
    let (mut read, mut write) = tokio::io::split(stream);
    let mut reader = RecordReader::new(kind, params.psk.as_bytes());
    let mut writer = RecordWriter::new(kind, params.psk.as_bytes());
    loop {
        let record = match reader.read_record(&mut read).await? {
            Some(record) => record,
            None => return Ok(()),
        };
        let (command, userkey, destination, remainder) = parse_request(&record)?;
        let auth_user = if let Some(preset) = &preset_auth_user {
            preset.clone()
        } else if params.users.is_empty() {
            None
        } else {
            match params.users.iter().find(|(_, key)| *key == userkey) {
                Some((name, _)) => Some(name.clone()).filter(|n| !n.is_empty()),
                None => {
                    // request.go ReplyError(2) + code + message.
                    let message = b"invalid userkey";
                    let mut reply = vec![0x02, 0x01, message.len() as u8];
                    reply.extend_from_slice(message);
                    let encoded = writer.encode(&reply);
                    let _ = write.write_all(&encoded).await;
                    return Err(msg("snell: invalid userkey"));
                }
            }
        };
        match command {
            0x01 | 0x05 => {
                let (host, port) = destination.ok_or_else(|| msg("snell: missing destination"))?;
                let target = crate::inbound::server::target_of(
                    tag,
                    host,
                    port,
                    "tcp",
                    Some(source),
                    auth_user,
                );
                // Bridge record layer to a duplex stream; the
                // reply record goes out in relay_routed's
                // reply_ok (after route+dial), upload data
                // buffers in the duplex meanwhile.
                let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                let (mut duplex_read, mut duplex_write) = tokio::io::split(server_side);
                if !remainder.is_empty() {
                    duplex_write.write_all(&remainder).await?;
                }
                let shared_writer = Arc::new(tokio::sync::Mutex::new((writer, write)));
                let up_writer = shared_writer.clone();
                let upload = runtime::spawn_scoped(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        match duplex_read.read(&mut buf).await {
                            Ok(0) => {
                                let mut guard = up_writer.lock().await;
                                let encoded = guard.0.encode(&[]);
                                let _ = guard.1.write_all(&encoded).await;
                                return true;
                            }
                            Ok(n) => {
                                let mut guard = up_writer.lock().await;
                                let encoded = guard.0.encode(&buf[..n]);
                                if guard.1.write_all(&encoded).await.is_err() {
                                    return false;
                                }
                            }
                            Err(_) => return false,
                        }
                    }
                });
                let reply_writer = shared_writer.clone();
                let relay = crate::inbound::server::relay_routed(
                    engine.clone(),
                    Box::pin(client_side),
                    target,
                    Vec::new(),
                    |s| async move {
                        let mut guard = reply_writer.lock().await;
                        let encoded = guard.0.encode(&[0x00]);
                        guard.1.write_all(&encoded).await?;
                        Ok(s)
                    },
                );
                let download = async {
                    loop {
                        match reader.read_record(&mut read).await {
                            Ok(Some(record)) => {
                                if duplex_write.write_all(&record).await.is_err() {
                                    return false;
                                }
                            }
                            Ok(None) => {
                                let _ = duplex_write.shutdown().await;
                                return true;
                            }
                            Err(_) => return false,
                        }
                    }
                };
                let (relay_result, down_clean) = tokio::join!(relay, download);
                let up_clean = upload.await.unwrap_or(false);
                let (w, wr) = Arc::try_unwrap(shared_writer)
                    .map(|m| m.into_inner())
                    .map_err(|_| msg("snell: writer still shared"))?;
                writer = w;
                write = wr;
                relay_result?;
                if !(up_clean && down_clean) {
                    return Ok(());
                }
                // Clean EOF both ways: reuse session, next request.
            }
            0x06 => {
                let encoded = writer.encode(&[0x00]);
                write.write_all(&encoded).await?;
                let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
                let shared_writer = Arc::new(tokio::sync::Mutex::new((writer, write)));
                let reply_writer = shared_writer.clone();
                let replies = runtime::spawn_scoped(async move {
                    while let Some((src, payload)) = reply_rx.recv().await {
                        let Some(record) = udp_response_record(&src, &payload) else {
                            continue;
                        };
                        let mut guard = reply_writer.lock().await;
                        let encoded = guard.0.encode_packet(&record);
                        if guard.1.write_all(&encoded).await.is_err() {
                            break;
                        }
                    }
                });
                let mut pending = if remainder.is_empty() {
                    None
                } else {
                    Some(remainder)
                };
                loop {
                    let record = match pending.take() {
                        Some(record) => Some(record),
                        None => reader.read_record(&mut read).await?,
                    };
                    let Some(record) = record else { break };
                    let (dst, payload) = parse_udp_request(&record)?;
                    crate::inbound::server::forward_udp(
                        &engine,
                        tag,
                        source,
                        &dst,
                        &payload,
                        udp_timeout,
                        adapter::ReplySink::Channel(reply_tx.clone()),
                        auth_user.as_deref(),
                    )
                    .await?;
                }
                drop(reply_tx);
                let _ = replies.await;
                let (w, wr) = Arc::try_unwrap(shared_writer)
                    .map(|m| m.into_inner())
                    .map_err(|_| msg("snell: writer still shared"))?;
                writer = w;
                write = wr;
            }
            other => return Err(msg(format!("snell: unknown command {other}"))),
        }
    }
}
