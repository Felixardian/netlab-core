//! Split from `udp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

/// Bound packet conn over message channels (vmess CommandUDP:
/// one chunk = one packet, destination fixed at dial).
pub struct BoundChannel {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    pub destination: UdpAddr,
}

/// XUDP frames over message channels (vmess CommandMux); chunk
/// boundaries need not align with frame boundaries.
pub struct XudpChannel {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub read: tokio::sync::Mutex<XudpChannelRead>,
    pub destination: UdpAddr,
    pub first: AtomicBool,
    /// Serializes first-flag swap + channel send so the "new"
    /// frame is enqueued before any "keep" frame.
    pub send_lock: tokio::sync::Mutex<()>,
}

pub struct XudpChannelRead {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub buf: Vec<u8>,
    pub last_dst: Option<UdpAddr>,
}

/// A UDP packet connection through one outbound (official
/// net.PacketConn from ListenPacket): send to arbitrary
/// destinations, receive with source addresses.
pub enum PacketConnKind {
    Direct(Box<DirectPacket>),
    Socks {
        transport: DatagramTransport,
        // TCP control connection; dropping it ends the association.
        _control: tokio::sync::Mutex<BoxStream>,
    },
    Shadowsocks {
        transport: DatagramTransport,
        codec: SsUdpCodec,
    },
    PacketAddr {
        inner: Box<PacketConnKind>,
    },
    Vless(Box<VlessPacket>),
    Xudp(Box<XudpPacket>),
    Trojan(Box<TrojanPacket>),
    Uot(Box<UotPacket>),
    BoundChannel(Box<BoundChannel>),
    XudpChannel(Box<XudpChannel>),
    Quic(Arc<crate::outbound::quic::QuicUdpSession>),
    /// Protocol packet conns implemented in their own modules
    /// (cns/snell/naive/hysteria1) behind the adapter trait.
    Generic(Arc<dyn adapter::PacketConnection>),
}

impl PacketConnKind {
    pub async fn send_to(&self, payload: &[u8], dst: &UdpAddr) -> Result<(), CoreError> {
        match self {
            PacketConnKind::Direct(direct) => {
                if direct.connected.is_some() {
                    direct.socket.send(payload).await?;
                    return Ok(());
                }
                let peer = Self::direct_resolve(direct, dst).await?;
                direct.socket.send_to(payload, peer).await?;
                Ok(())
            }
            PacketConnKind::Socks { transport, .. } => {
                transport.send(&socks_udp_encode(dst, payload)).await
            }
            PacketConnKind::Shadowsocks { transport, codec } => {
                transport.send(&codec.encode(dst, payload)?).await
            }
            PacketConnKind::PacketAddr { inner } => {
                let packet = packetaddr_encode(dst, payload)?;
                // Inner conn is bound to the magic address; the
                // destination argument is ignored by it.
                Box::pin(inner.send_to(&packet, dst)).await
            }
            PacketConnKind::Vless(vless) => {
                if payload.len() > u16::MAX as usize {
                    return Err(msg("vless udp: packet too large"));
                }
                let mut frame = (payload.len() as u16).to_be_bytes().to_vec();
                frame.extend_from_slice(payload);
                let mut write = vless.write.lock().await;
                write.write_all(&frame).await?;
                Ok(())
            }
            PacketConnKind::Xudp(xudp) => {
                // first-flag swap under the write lock so the
                // "new" frame cannot be overtaken by a "keep".
                let mut write = xudp.write.lock().await;
                let first = xudp.first.swap(false, Ordering::SeqCst);
                let frame = xudp_encode(first, dst, payload)?;
                write.write_all(&frame).await?;
                Ok(())
            }
            PacketConnKind::Trojan(trojan) => {
                if payload.len() > u16::MAX as usize {
                    return Err(msg("trojan udp: packet too large"));
                }
                // transport/trojan/protocol.go WritePacket.
                // Header take under the write lock (see UoT).
                let mut write = trojan.write.lock().await;
                let mut frame = Vec::new();
                if let Some(header) = trojan.pending_header.lock().await.take() {
                    frame.extend_from_slice(&header);
                }
                frame.extend_from_slice(&socksaddr(&dst.host, dst.port));
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(b"\r\n");
                frame.extend_from_slice(payload);
                write.write_all(&frame).await?;
                Ok(())
            }
            PacketConnKind::Uot(uot) => {
                uot_send(&uot.write, &uot.pending_header, &uot.scratch, payload, dst).await
            }
            PacketConnKind::BoundChannel(bound) => {
                if payload.len() > 15000 {
                    return Err(msg("vmess udp: packet too large (chunk size 15000)"));
                }
                bound
                    .tx
                    .send(payload.to_vec())
                    .await
                    .map_err(|_| msg("vmess udp: session closed"))
            }
            PacketConnKind::XudpChannel(xudp) => {
                let _guard = xudp.send_lock.lock().await;
                let first = xudp.first.swap(false, Ordering::SeqCst);
                let frame = xudp_encode(first, dst, payload)?;
                xudp.tx
                    .send(frame)
                    .await
                    .map_err(|_| msg("xudp: session closed"))
            }
            PacketConnKind::Quic(session) => session.send_to(payload, dst).await,
            PacketConnKind::Generic(conn) => Box::pin(conn.send_to(payload, dst)).await,
        }
    }

    pub async fn recv_from(&self) -> Result<(UdpAddr, Vec<u8>), CoreError> {
        match self {
            PacketConnKind::Direct(direct) => {
                let batch = Self::direct_recv_batch(direct, 1).await?;
                Ok(batch.into_iter().next().expect("recv_batch >= 1"))
            }
            PacketConnKind::Socks { transport, .. } => {
                let packet = transport.recv().await?;
                socks_udp_decode(&packet)
            }
            PacketConnKind::Shadowsocks { transport, codec } => {
                let packet = transport.recv().await?;
                codec.decode(&packet)
            }
            PacketConnKind::PacketAddr { inner } => {
                let (_, packet) = Box::pin(inner.recv_from()).await?;
                packetaddr_decode(&packet)
            }
            PacketConnKind::Vless(vless) => {
                let mut read = vless.read.lock().await;
                if !read.response_read {
                    // vless/protocol.go ReadResponse.
                    let mut head = [0u8; 2];
                    read.half.read_exact(&mut head).await?;
                    if head[0] != 0 {
                        return Err(msg(format!("vless: unknown version: {}", head[0])));
                    }
                    if head[1] > 0 {
                        let mut skip = vec![0u8; head[1] as usize];
                        read.half.read_exact(&mut skip).await?;
                    }
                    read.response_read = true;
                }
                let mut len = [0u8; 2];
                read.half.read_exact(&mut len).await?;
                let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                read.half.read_exact(&mut payload).await?;
                Ok((vless.destination.clone(), payload))
            }
            PacketConnKind::Xudp(xudp) => {
                let mut read = xudp.read.lock().await;
                let mut last_dst = xudp.last_dst.lock().await;
                if last_dst.is_none() {
                    *last_dst = Some(xudp.destination.clone());
                }
                xudp_read(&mut read, &mut last_dst).await
            }
            PacketConnKind::Trojan(trojan) => {
                // transport/trojan/protocol.go ReadPacket.
                let mut read = trojan.read.lock().await;
                let dst = read_socksaddr_stream(&mut read).await?;
                let mut len = [0u8; 2];
                read.read_exact(&mut len).await?;
                let mut crlf = [0u8; 2];
                read.read_exact(&mut crlf).await?;
                if &crlf != b"\r\n" {
                    return Err(msg("trojan: bad udp frame terminator"));
                }
                let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                read.read_exact(&mut payload).await?;
                Ok((dst, payload))
            }
            PacketConnKind::Uot(uot) => uot_recv(&uot.read).await,
            PacketConnKind::BoundChannel(bound) => {
                let mut rx = bound.rx.lock().await;
                let payload = rx
                    .recv()
                    .await
                    .ok_or_else(|| msg("vmess udp: session closed"))?;
                Ok((bound.destination.clone(), payload))
            }
            PacketConnKind::XudpChannel(xudp) => {
                let mut read = xudp.read.lock().await;
                loop {
                    if read.last_dst.is_none() {
                        read.last_dst = Some(xudp.destination.clone());
                    }
                    let mut last_dst = read.last_dst.take();
                    let parsed = xudp_parse(&read.buf, &mut last_dst);
                    read.last_dst = last_dst;
                    match parsed? {
                        XudpParse::NeedMore => {
                            let chunk = read
                                .rx
                                .recv()
                                .await
                                .ok_or_else(|| msg("xudp: session closed"))?;
                            read.buf.extend_from_slice(&chunk);
                        }
                        XudpParse::Skip(consumed) => {
                            read.buf.drain(..consumed);
                        }
                        XudpParse::Packet(consumed, dst, payload) => {
                            read.buf.drain(..consumed);
                            return Ok((dst, payload));
                        }
                    }
                }
            }
            PacketConnKind::Quic(session) => session.recv_from().await,
            PacketConnKind::Generic(conn) => Box::pin(conn.recv_from()).await,
        }
    }

    /// Direct batch receive: one recvmmsg drains a burst
    /// on Linux/Android (single-datagram drain elsewhere
    /// or after a latched rejection). A connected socket
    /// is kernel-filtered to its peer; replies are
    /// presented from that peer exactly as the former
    /// `recv` path presented them.
    pub(super) async fn direct_recv_batch(
        direct: &DirectPacket,
        max: usize,
    ) -> Result<Vec<(UdpAddr, Vec<u8>)>, CoreError> {
        let mut state = direct.recv_state.lock().await;
        let mut datagrams = Vec::new();
        state
            .recv_batch(&direct.socket, max, &mut datagrams)
            .await?;
        Ok(datagrams
            .into_iter()
            .map(|(peer, payload)| (UdpAddr::from(direct.connected.unwrap_or(peer)), payload))
            .collect())
    }

    /// Batch receive for the session reply pump: direct
    /// drains with recvmmsg, generic conns delegate,
    /// stream-framed kinds return one datagram (their
    /// try_recv_from is None, so no partial-frame risk).
    pub async fn recv_batch(&self, max: usize) -> Result<Vec<(UdpAddr, Vec<u8>)>, CoreError> {
        match self {
            PacketConnKind::Direct(direct) => Self::direct_recv_batch(direct, max).await,
            PacketConnKind::Generic(conn) => Box::pin(conn.recv_batch(max)).await,
            _ => {
                let mut batch = vec![self.recv_from().await?];
                while batch.len() < max.max(1) {
                    match self.try_recv_from() {
                        Some(Ok(pair)) => batch.push(pair),
                        _ => break,
                    }
                }
                Ok(batch)
            }
        }
    }

    pub(super) async fn direct_resolve(
        direct: &DirectPacket,
        dst: &UdpAddr,
    ) -> Result<std::net::SocketAddr, CoreError> {
        let default_resolver = direct.engine.default_domain_resolver();
        let resolver = direct.resolver.as_ref().or(default_resolver.as_ref());
        let ips = if !direct.destination_ips.is_empty()
            && dst.host.eq_ignore_ascii_case(&direct.resolved_host)
        {
            direct.destination_ips.clone()
        } else {
            direct
                .engine
                .resolve_domain(
                    &dst.host,
                    resolver.and_then(|r| r.server_tag()),
                    resolver.and_then(|r| r.strategy.as_deref()),
                    &direct.inbound,
                    false,
                )
                .await?
        };
        let local_v6 = direct
            .socket
            .local_addr()
            .map(|a| a.is_ipv6())
            .unwrap_or(false);
        let ip = ips
            .iter()
            .find(|ip| ip.is_ipv6() == local_v6)
            .copied()
            .ok_or_else(|| {
                msg(format!(
                    "direct udp: no {} address for {}",
                    if local_v6 { "ipv6" } else { "ipv4" },
                    dst.host
                ))
            })?;
        Ok(std::net::SocketAddr::new(ip, dst.port))
    }

    /// Batch send: the direct conn resolves each distinct
    /// destination once and writes one sendmmsg
    /// (UDP_SEGMENT GSO unless the outbound set
    /// `udp_gso: false`); other kinds send per packet.
    pub async fn send_batch(&self, packets: &[(UdpAddr, Vec<u8>)]) -> Result<(), CoreError> {
        match self {
            PacketConnKind::Direct(direct) => {
                let mut resolved: Vec<(std::net::SocketAddr, &[u8])> =
                    Vec::with_capacity(packets.len());
                let mut cache: std::collections::HashMap<UdpAddr, std::net::SocketAddr> =
                    std::collections::HashMap::new();
                for (dst, payload) in packets {
                    let peer = match direct.connected {
                        Some(peer) => peer,
                        None => match cache.get(dst) {
                            Some(peer) => *peer,
                            None => {
                                let peer = Self::direct_resolve(direct, dst).await?;
                                cache.insert(dst.clone(), peer);
                                peer
                            }
                        },
                    };
                    resolved.push((peer, payload.as_slice()));
                }
                net::send_udp_batch(&direct.socket, &resolved, direct.disable_gso).await?;
                Ok(())
            }
            PacketConnKind::Generic(conn) => Box::pin(conn.send_batch(packets)).await,
            _ => {
                for (dst, payload) in packets {
                    self.send_to(payload, dst).await?;
                }
                Ok(())
            }
        }
    }

    pub fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        match self {
            PacketConnKind::Direct(direct) => {
                // The async batch receiver holds the state
                // while waiting; a contended try_lock means
                // that receiver will surface the datagram.
                let mut state = direct.recv_state.try_lock().ok()?;
                let mut datagrams = Vec::new();
                match state.try_recv_batch(&direct.socket, 1, &mut datagrams) {
                    Ok(_) => {
                        let (peer, payload) = datagrams.into_iter().next().expect("try batch >= 1");
                        Some(Ok((
                            UdpAddr::from(direct.connected.unwrap_or(peer)),
                            payload,
                        )))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => None,
                    Err(error) => Some(Err(error.into())),
                }
            }
            PacketConnKind::Generic(conn) => conn.try_recv_from(),
            _ => None,
        }
    }
}

/// XUDP frame reader (sing-vmess xudp.go ReadPacket), client
/// direction: assemble one frame and validate it with the
/// shared parser. Status state machine: Keep carries a packet
/// (meta optional once a source is known), KeepAlive is
/// skipped, End is a remote close, New from a server is a
/// protocol error.
pub(super) async fn xudp_read(
    read: &mut tokio::io::ReadHalf<BoxStream>,
    last_dst: &mut Option<UdpAddr>,
) -> Result<(UdpAddr, Vec<u8>), CoreError> {
    loop {
        let mut header = [0u8; 6];
        read.read_exact(&mut header).await?;
        let length = u16::from_be_bytes([header[0], header[1]]) as usize;
        if !(4..=512).contains(&length) {
            return Err(msg(format!("xudp: invalid frame length {length}")));
        }
        let mut frame = header.to_vec();
        frame.resize(2 + length, 0);
        read.read_exact(&mut frame[6..]).await?;
        if header[5] & 1 == 1 {
            let mut len = [0u8; 2];
            read.read_exact(&mut len).await?;
            let data_len = u16::from_be_bytes(len) as usize;
            frame.extend_from_slice(&len);
            let at = frame.len();
            frame.resize(at + data_len, 0);
            read.read_exact(&mut frame[at..]).await?;
        }
        match parse_xudp_frame(&frame, last_dst)? {
            XudpFrame::Packet {
                dst,
                payload,
                status,
            } => {
                if status == 1 {
                    return Err(msg("xudp: unexpected frame new"));
                }
                return Ok((dst, payload));
            }
            XudpFrame::KeepAlive => continue,
            XudpFrame::End => return Err(msg("xudp: remote closed (status end)")),
        }
    }
}

/// Read a socksaddr from a stream (sing metadata
/// SocksaddrSerializer.ReadAddrPort).
pub(super) async fn read_socksaddr_stream(
    read: &mut tokio::io::ReadHalf<BoxStream>,
) -> Result<UdpAddr, CoreError> {
    let mut atyp = [0u8; 1];
    read.read_exact(&mut atyp).await?;
    let mut buf = vec![atyp[0]];
    match atyp[0] {
        0x01 => {
            let mut rest = [0u8; 6];
            read.read_exact(&mut rest).await?;
            buf.extend_from_slice(&rest);
        }
        0x04 => {
            let mut rest = [0u8; 18];
            read.read_exact(&mut rest).await?;
            buf.extend_from_slice(&rest);
        }
        0x03 => {
            let mut len = [0u8; 1];
            read.read_exact(&mut len).await?;
            buf.push(len[0]);
            let mut rest = vec![0u8; len[0] as usize + 2];
            read.read_exact(&mut rest).await?;
            buf.extend_from_slice(&rest);
        }
        other => return Err(msg(format!("socksaddr: unknown address type {other}"))),
    }
    Ok(parse_socksaddr(&buf)?.0)
}

/// Encoded length of a UoT AddrParser address, validating
/// the domain length before anything is appended.
pub(super) fn uot_addr_len(dst: &UdpAddr) -> Result<usize, CoreError> {
    Ok(match dst.ip() {
        Some(IpAddr::V4(_)) => 1 + 4 + 2,
        Some(IpAddr::V6(_)) => 1 + 16 + 2,
        None => {
            if dst.host.len() > 255 {
                return Err(msg(format!("uot: domain too long: {}", dst.host)));
            }
            1 + 1 + dst.host.len() + 2
        }
    })
}

/// UoT AddrParser encode into a retained buffer (sing
/// common/uot/protocol.go: family 0=ipv4, 1=ipv6, 2=fqdn).
/// Validation happens before the first append, so a
/// rejected address leaves `out` untouched.
pub fn uot_addr_encode_into(out: &mut Vec<u8>, dst: &UdpAddr) -> Result<(), CoreError> {
    uot_addr_len(dst)?;
    match dst.ip() {
        Some(IpAddr::V4(v4)) => {
            out.push(0x00);
            out.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            out.push(0x01);
            out.extend_from_slice(&v6.octets());
        }
        None => {
            out.push(0x02);
            out.push(dst.host.len() as u8);
            out.extend_from_slice(dst.host.as_bytes());
        }
    }
    out.extend_from_slice(&dst.port.to_be_bytes());
    Ok(())
}

/// UoT AddrParser encode (sing common/uot/protocol.go: family
/// 0=ipv4, 1=ipv6, 2=fqdn).
pub fn uot_addr_encode(dst: &UdpAddr) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::with_capacity(uot_addr_len(dst)?);
    uot_addr_encode_into(&mut out, dst)?;
    Ok(out)
}

/// Encode one UoT frame into a retained scratch buffer:
/// non-connect `[AddrParser address][u16 length][payload]`,
/// connect (`dst = None`) `[u16 length][payload]` (sing
/// common/uot conn.go encodePacket). This is the single
/// encode path for the client senders and both server reply
/// paths. The payload budget is checked before the length
/// is narrowed to u16 and before the scratch reserves space,
/// so an oversized payload is rejected whole instead of
/// being truncated into a corrupt frame; on any error
/// `out` is restored to its entry length.
pub fn uot_encode_into(
    out: &mut Vec<u8>,
    dst: Option<&UdpAddr>,
    payload: &[u8],
) -> Result<(), CoreError> {
    if UOT_FRAME_BUDGET.check_payload(payload.len()).is_err() {
        return Err(msg("uot: packet too large"));
    }
    let addr_len = match dst {
        Some(dst) => uot_addr_len(dst)?,
        None => 0,
    };
    let total = UOT_FRAME_BUDGET
        .check_frame(addr_len + 2, payload.len())
        .map_err(|_| msg("uot: packet too large"))?;
    let start = out.len();
    out.reserve(total);
    let encoded = (|| -> Result<(), CoreError> {
        if let Some(dst) = dst {
            uot_addr_encode_into(out, dst)?;
        }
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        Ok(())
    })();
    if encoded.is_err() {
        out.truncate(start);
    }
    encoded
}

pub(super) async fn read_uot_addr_stream(
    read: &mut tokio::io::ReadHalf<BoxStream>,
) -> Result<UdpAddr, CoreError> {
    let mut family = [0u8; 1];
    read.read_exact(&mut family).await?;
    let host = match family[0] {
        0x00 => {
            let mut octets = [0u8; 4];
            read.read_exact(&mut octets).await?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        0x01 => {
            let mut octets = [0u8; 16];
            read.read_exact(&mut octets).await?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        0x02 => {
            let mut len = [0u8; 1];
            read.read_exact(&mut len).await?;
            if len[0] == 0 {
                record_uot_malformed();
                return Err(msg("uot: empty domain"));
            }
            let mut name = vec![0u8; len[0] as usize];
            read.read_exact(&mut name).await?;
            // Official sing common/uot AddrParser takes the raw
            // bytes as a Go string without UTF-8 validation;
            // a non-UTF-8 name can never resolve, so reject it
            // explicitly instead of lossy-replacing it into a
            // different name (explicit deviation, stricter).
            String::from_utf8(name).map_err(|_| {
                record_uot_malformed();
                msg("uot: domain not utf-8")
            })?
        }
        other => {
            record_uot_malformed();
            return Err(msg(format!("uot: unknown address family {other}")));
        }
    };
    let mut port = [0u8; 2];
    read.read_exact(&mut port).await?;
    Ok(UdpAddr {
        host,
        port: u16::from_be_bytes(port),
    })
}

pub(super) enum XudpParse {
    NeedMore,
    Skip(usize),
    Packet(usize, UdpAddr, Vec<u8>),
}

/// Buffered XUDP frame parse (client direction, chunk
/// boundaries need not align): determine the exact frame
/// length, then validate the slice with the shared parser.
/// Same status state machine as `xudp_read`.
pub(super) fn xudp_parse(
    buf: &[u8],
    last_dst: &mut Option<UdpAddr>,
) -> Result<XudpParse, CoreError> {
    if buf.len() < 6 {
        return Ok(XudpParse::NeedMore);
    }
    let length = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if !(4..=512).contains(&length) {
        return Err(msg(format!("xudp: invalid frame length {length}")));
    }
    if buf.len() < 2 + length {
        return Ok(XudpParse::NeedMore);
    }
    let total = if buf[5] & 1 == 1 {
        if buf.len() < 2 + length + 2 {
            return Ok(XudpParse::NeedMore);
        }
        let data_len = u16::from_be_bytes([buf[2 + length], buf[3 + length]]) as usize;
        let total = 2 + length + 2 + data_len;
        if buf.len() < total {
            return Ok(XudpParse::NeedMore);
        }
        total
    } else {
        2 + length
    };
    match parse_xudp_frame(&buf[..total], last_dst)? {
        XudpFrame::Packet {
            dst,
            payload,
            status,
        } => {
            if status == 1 {
                return Err(msg("xudp: unexpected frame new"));
            }
            Ok(XudpParse::Packet(total, dst, payload))
        }
        XudpFrame::KeepAlive => Ok(XudpParse::Skip(total)),
        XudpFrame::End => Err(msg("xudp: remote closed (status end)")),
    }
}

// ---- NAT / session table ----

/// sing-tun udp_nat.go NATMapping / NATFiltering (option/tun.go
/// udp_mapping / udp_filtering strings).
impl PacketConnection for PacketConnKind {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { PacketConnKind::send_to(self, payload, dst).await })
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move { PacketConnKind::recv_from(self).await })
    }
    fn send_batch<'a>(
        &'a self,
        packets: &'a [(UdpAddr, Vec<u8>)],
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { PacketConnKind::send_batch(self, packets).await })
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        PacketConnKind::try_recv_from(self)
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> adapter::BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        Box::pin(async move { PacketConnKind::recv_batch(self, max).await })
    }
}

pub fn packet_conn(kind: PacketConnKind) -> PacketConn {
    Arc::new(kind)
}
