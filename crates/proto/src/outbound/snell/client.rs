//! Split from `snell.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- request / reply (sing-snell request.go) ----

pub(super) fn connect_request(
    params: &SnellParams,
    host: &str,
    port: u16,
) -> Result<Vec<u8>, CoreError> {
    if host.len() > 255 {
        return Err(msg(format!("snell: host too long: {host}")));
    }
    // legacy/client.go: v2 uses CommandConnectV2, v1/v3
    // CommandConnect; snellv4/v6 client.go always ConnectV2.
    let command = match params.version {
        1 | 3 => 0x01,
        _ => 0x05,
    };
    let userkey = if params.version <= 3 {
        Vec::new()
    } else {
        params.userkey.as_bytes().to_vec()
    };
    let mut out = vec![0x01, command, userkey.len() as u8];
    out.extend_from_slice(&userkey);
    out.push(host.len() as u8);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

pub(super) fn udp_request(params: &SnellParams) -> Vec<u8> {
    let userkey = if params.version <= 3 {
        Vec::new()
    } else {
        params.userkey.as_bytes().to_vec()
    };
    let mut out = vec![0x01, 0x06, userkey.len() as u8];
    out.extend_from_slice(&userkey);
    out
}

/// internal/reuse ParseReply + legacy readReply: first record
/// starts with ReplyTunnel(0)/ReplyError(2); remainder is cached
/// stream data. Returns cached remainder.
pub(super) fn parse_reply(record: Vec<u8>) -> Result<Vec<u8>, CoreError> {
    let Some((&reply, rest)) = record.split_first() else {
        return Err(msg("snell: empty reply record"));
    };
    match reply {
        0x00 => Ok(rest.to_vec()),
        0x02 => {
            // request.go ReadServerError: code, message len, message.
            if rest.len() < 2 {
                return Err(msg("snell: short server error reply"));
            }
            let code = rest[0];
            let len = rest[1] as usize;
            let message = String::from_utf8_lossy(&rest[2..2 + len.min(rest.len() - 2)]);
            Err(msg(format!("snell: server error {code}: {message}")))
        }
        other => Err(msg(format!("snell: unexpected reply opcode {other}"))),
    }
}

// ---- session / reuse pool ----

pub(super) struct Session {
    pub(super) read: tokio::io::ReadHalf<BoxStream>,
    pub(super) write: tokio::io::WriteHalf<BoxStream>,
    pub(super) reader: RecordReader,
    pub(super) writer: RecordWriter,
}

pub struct SnellClient {
    pub(super) params: SnellParams,
    pub(super) idle: std::sync::Mutex<Option<Session>>,
}

impl SnellClient {
    pub fn new(params: SnellParams) -> Self {
        Self {
            params,
            idle: std::sync::Mutex::new(None),
        }
    }

    /// InterfaceUpdated (network switch): drop the
    /// pooled reuse session — it rides a connection
    /// pinned to the old network. A session still in
    /// use returns to this client's pool on clean EOF,
    /// but the engine orphans the client on reset (map
    /// drain), so no later dial can take it again.
    pub fn reset_network(&self) {
        let _ = self.idle.lock().unwrap().take();
    }

    pub(super) fn new_session(&self, stream: BoxStream) -> Result<Session, CoreError> {
        let kind = record_kind(&self.params)?;
        let stream = wrap_obfs(stream, &self.params);
        let (read, write) = tokio::io::split(stream);
        Ok(Session {
            read,
            write,
            reader: RecordReader::new(kind, self.params.psk.as_bytes()),
            writer: RecordWriter::new(kind, self.params.psk.as_bytes()),
        })
    }

    pub async fn dial<F, Fut>(
        self: &Arc<Self>,
        target: &Target,
        connect: F,
    ) -> Result<BoxStream, CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        validate_obfs(self.params.version, &self.params.obfs_mode, false)?;
        let mut session = if self.params.reuse {
            self.idle.lock().unwrap().take()
        } else {
            None
        };
        if session.is_none() {
            session = Some(self.new_session(connect().await?)?);
        }
        let mut session = session.unwrap();
        let request = connect_request(&self.params, &target.host, target.port)?;
        let encoded = session.writer.encode(&request);
        if let Err(e) = session.write.write_all(&encoded).await {
            return Err(e.into());
        }
        Ok(self.bridge(session))
    }

    /// Bridge record layer to a duplex stream; on clean EOF both
    /// ways the session returns to the reuse pool.
    pub(super) fn bridge(self: &Arc<Self>, session: Session) -> BoxStream {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let client = self.clone();
        runtime::spawn_scoped(async move {
            let Session {
                mut read,
                mut write,
                mut reader,
                mut writer,
            } = session;
            let (mut duplex_read, mut duplex_write) = tokio::io::split(server_side);
            // Upload must run concurrently with the reply read:
            // the official server sends the reply lazily with
            // the first downstream data, so waiting for it
            // before uploading deadlocks (verified against
            // official 1.15.0-beta.1 snell v6 unshaped/raw).
            let upload = async {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match duplex_read.read(&mut buf).await {
                        Ok(0) => {
                            let encoded = writer.encode(&[]);
                            let _ = write.write_all(&encoded).await;
                            return (writer, write, true);
                        }
                        Ok(n) => {
                            let encoded = writer.encode(&buf[..n]);
                            if write.write_all(&encoded).await.is_err() {
                                return (writer, write, false);
                            }
                        }
                        Err(_) => return (writer, write, false),
                    }
                }
            };
            let download = async {
                // Reply record first; remainder is stream data.
                match reader.read_record(&mut read).await {
                    Ok(Some(record)) => match parse_reply(record) {
                        Ok(cached) => {
                            if !cached.is_empty() && duplex_write.write_all(&cached).await.is_err()
                            {
                                return (reader, read, false);
                            }
                        }
                        Err(_) => return (reader, read, false),
                    },
                    _ => return (reader, read, false),
                }
                loop {
                    match reader.read_record(&mut read).await {
                        Ok(Some(record)) => {
                            if duplex_write.write_all(&record).await.is_err() {
                                return (reader, read, false);
                            }
                        }
                        Ok(None) => {
                            let _ = duplex_write.shutdown().await;
                            return (reader, read, true);
                        }
                        Err(_) => return (reader, read, false),
                    }
                }
            };
            let ((writer, write, up_clean), (reader, read, down_clean)) =
                tokio::join!(upload, download);
            if client.params.reuse && up_clean && down_clean {
                *client.idle.lock().unwrap() = Some(Session {
                    read,
                    write,
                    reader,
                    writer,
                });
            }
        });
        Box::pin(client_side)
    }

    /// UDP over TCP (snellv4/packet.go, legacy/packet.go,
    /// snellv6/packet.go): CommandUDP request, reply, then one
    /// record per packet: [0x01, udp-addr, payload] out,
    /// [udp-response-addr, payload] in.
    pub async fn listen_packet<F, Fut>(
        self: &Arc<Self>,
        connect: F,
    ) -> Result<Arc<dyn adapter::PacketConnection>, CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        validate_obfs(self.params.version, &self.params.obfs_mode, false)?;
        if self.params.version < 3 {
            return Err(msg("snell: UDP requires version 3 or above"));
        }
        let mut session = self.new_session(connect().await?)?;
        let encoded = session.writer.encode(&udp_request(&self.params));
        session.write.write_all(&encoded).await?;
        match session.reader.read_record(&mut session.read).await? {
            Some(record) => {
                let cached = parse_reply(record)?;
                if !cached.is_empty() {
                    session.reader.cache = cached;
                }
            }
            None => return Err(msg("snell: server closed before udp reply")),
        }
        Ok(Arc::new(SnellPacket {
            read: tokio::sync::Mutex::new((session.reader, session.read)),
            write: tokio::sync::Mutex::new((session.writer, session.write)),
        }))
    }
}

pub(super) struct SnellPacket {
    // A pending read must leave the opposite direction available.
    // Serialize each record codec with its own half of the stream.
    read: tokio::sync::Mutex<(RecordReader, tokio::io::ReadHalf<BoxStream>)>,
    write: tokio::sync::Mutex<(RecordWriter, tokio::io::WriteHalf<BoxStream>)>,
}

/// sing-snell address.go WriteUDPRequestAddress.
pub(super) fn udp_request_address(dst: &UdpAddr) -> Result<Vec<u8>, CoreError> {
    let mut out = vec![0x01]; // UDPCommandForward
    if let Ok(ip) = dst.host.parse::<IpAddr>() {
        out.push(0x00);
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
    } else {
        if dst.host.is_empty() || dst.host.len() > 255 {
            return Err(msg(format!("snell: invalid udp host: {}", dst.host)));
        }
        out.push(dst.host.len() as u8);
        out.extend_from_slice(dst.host.as_bytes());
    }
    out.extend_from_slice(&dst.port.to_be_bytes());
    Ok(out)
}

/// sing-snell address.go ReadUDPResponseAddress.
pub(super) fn parse_udp_response(record: &[u8]) -> Result<(UdpAddr, Vec<u8>), CoreError> {
    let Some((&atyp, rest)) = record.split_first() else {
        return Err(msg("snell: udp response too short"));
    };
    match atyp {
        0x04 => {
            if rest.len() < 6 {
                return Err(msg("snell: udp response too short"));
            }
            let ip = IpAddr::from(<[u8; 4]>::try_from(&rest[..4]).unwrap());
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok((UdpAddr::new(ip.to_string(), port), rest[6..].to_vec()))
        }
        0x06 => {
            if rest.len() < 18 {
                return Err(msg("snell: udp response too short"));
            }
            let ip = IpAddr::from(<[u8; 16]>::try_from(&rest[..16]).unwrap());
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok((UdpAddr::new(ip.to_string(), port), rest[18..].to_vec()))
        }
        other => Err(msg(format!(
            "snell: udp response address type {other} unsupported"
        ))),
    }
}

impl adapter::PacketConnection for SnellPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let mut packet = udp_request_address(dst)?;
            packet.extend_from_slice(payload);
            let mut guard = self.write.lock().await;
            let (writer, write) = &mut *guard;
            let encoded = writer.encode_packet(&packet)?;
            write.write_all(&encoded).await?;
            Ok(())
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let mut guard = self.read.lock().await;
            let (reader, read) = &mut *guard;
            loop {
                match reader.read_record(read).await? {
                    Some(record) => {
                        if record.len() < 8 {
                            return Err(msg("snell: udp response too short"));
                        }
                        // v4 packet.go ignores frames whose address
                        // type is neither IPv4 nor IPv6.
                        if record[0] != 0x04 && record[0] != 0x06 {
                            continue;
                        }
                        return parse_udp_response(&record);
                    }
                    None => return Err(msg("snell: udp connection closed")),
                }
            }
        })
    }
}
