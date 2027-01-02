//! Split from `quic.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- UDP relay sessions (hy2/tuic) ----

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum QuicUdpKind {
    Hysteria2,
    Tuic,
    Hysteria1,
}

pub struct QuicUdpMessage {
    pub packet_id: u16,
    pub fragment_id: u8,
    pub fragment_total: u8,
    pub destination: UdpAddr,
    pub data: Vec<u8>,
}

/// hy2 udpMessage.pack (sing-quic hysteria2/packet.go).
pub fn hy2_udp_pack(
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_total: u8,
    dst: &UdpAddr,
    data: &[u8],
) -> Vec<u8> {
    let destination = dst.to_string();
    let mut out = Vec::new();
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(fragment_id);
    out.push(fragment_total);
    varint_encode(destination.len() as u64, &mut out);
    out.extend_from_slice(destination.as_bytes());
    out.extend_from_slice(data);
    out
}

pub fn hy2_udp_unpack(data: &[u8]) -> Result<(u32, QuicUdpMessage), CoreError> {
    if data.len() < 8 {
        return Err(msg("hysteria2 udp: packet too short"));
    }
    let session_id = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let packet_id = u16::from_be_bytes([data[4], data[5]]);
    let fragment_id = data[6];
    let fragment_total = data[7];
    let (addr_len, n) =
        varint_decode(&data[8..]).ok_or_else(|| msg("hysteria2 udp: bad destination length"))?;
    if addr_len > 2048 {
        return Err(msg("hysteria2 udp: invalid address length"));
    }
    let start = 8 + n;
    let end = start + addr_len as usize;
    if data.len() < end {
        return Err(msg("hysteria2 udp: packet too short"));
    }
    let destination_str = String::from_utf8_lossy(&data[start..end]).into_owned();
    let (host, port) = common::split_host_port(&destination_str, 0);
    if !host.parse::<std::net::IpAddr>().is_ok() && host.len() > 255 {
        return Err(msg("hysteria2 udp: fqdn too long"));
    }
    Ok((
        session_id,
        QuicUdpMessage {
            packet_id,
            fragment_id,
            fragment_total,
            destination: UdpAddr { host, port },
            data: data[end..].to_vec(),
        },
    ))
}

pub(super) fn tuic_addr_encode(dst: Option<&UdpAddr>) -> Vec<u8> {
    // tuic/address.go serializer; empty = 0xff, no port.
    let Some(dst) = dst else {
        return vec![0xff];
    };
    let mut out = Vec::new();
    if let Ok(ip) = dst.host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = dst.host.parse::<std::net::Ipv6Addr>() {
        out.push(2);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(0);
        out.push(dst.host.len() as u8);
        out.extend_from_slice(dst.host.as_bytes());
    }
    out.extend_from_slice(&dst.port.to_be_bytes());
    out
}

pub(super) fn tuic_addr_decode(buf: &[u8]) -> Result<(Option<UdpAddr>, usize), CoreError> {
    let Some(&family) = buf.first() else {
        return Err(msg("tuic udp: empty address"));
    };
    let (host, used) = match family {
        0xff => return Ok((None, 1)),
        1 => {
            if buf.len() < 5 {
                return Err(msg("tuic udp: short ipv4"));
            }
            (
                std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]).to_string(),
                5,
            )
        }
        2 => {
            if buf.len() < 17 {
                return Err(msg("tuic udp: short ipv6"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            (std::net::Ipv6Addr::from(octets).to_string(), 17)
        }
        0 => {
            if buf.len() < 2 {
                return Err(msg("tuic udp: short fqdn"));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len {
                return Err(msg("tuic udp: short fqdn"));
            }
            (
                String::from_utf8_lossy(&buf[2..2 + len]).into_owned(),
                2 + len,
            )
        }
        other => return Err(msg(format!("tuic udp: unknown address family: {other}"))),
    };
    if buf.len() < used + 2 {
        return Err(msg("tuic udp: short port"));
    }
    let port = u16::from_be_bytes([buf[used], buf[used + 1]]);
    Ok((Some(UdpAddr { host, port }), used + 2))
}

/// TUIC udpMessage.pack (sing-quic tuic/packet.go), including the
/// [Version, CommandPacket] prefix. `dst` is None for fragments
/// after the first (empty address).
pub fn tuic_udp_pack(
    session_id: u16,
    packet_id: u16,
    fragment_total: u8,
    fragment_id: u8,
    dst: Option<&UdpAddr>,
    data: &[u8],
) -> Vec<u8> {
    let mut out = vec![5u8, 2];
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(fragment_total);
    out.push(fragment_id);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(&tuic_addr_encode(dst));
    out.extend_from_slice(data);
    out
}

pub fn tuic_udp_unpack(data: &[u8]) -> Result<(u16, QuicUdpMessage), CoreError> {
    if data.len() < 10 {
        return Err(msg("tuic udp: packet too short"));
    }
    if data[0] != 5 {
        return Err(msg(format!("tuic udp: unknown version {}", data[0])));
    }
    if data[1] != 2 {
        return Err(msg(format!("tuic udp: unknown command {}", data[1])));
    }
    let session_id = u16::from_be_bytes([data[2], data[3]]);
    let packet_id = u16::from_be_bytes([data[4], data[5]]);
    let fragment_total = data[6];
    let fragment_id = data[7];
    let data_len = u16::from_be_bytes([data[8], data[9]]) as usize;
    let (destination, used) = tuic_addr_decode(&data[10..])?;
    let start = 10 + used;
    if data.len() - start != data_len {
        return Err(msg("tuic udp: unexpected EOF"));
    }
    Ok((
        session_id,
        QuicUdpMessage {
            packet_id,
            fragment_id,
            fragment_total,
            destination: destination.unwrap_or_else(|| UdpAddr::new("", 0)),
            data: data[start..].to_vec(),
        },
    ))
}

pub(super) fn dispatch_udp(
    cache_sessions: &UdpSessionMap,
    session_id: u32,
    message: QuicUdpMessage,
) {
    let sender = cache_sessions
        .lock()
        .unwrap()
        .get(&session_id)
        .map(|(_, tx)| tx.clone());
    if let Some(sender) = sender {
        let _ = sender.try_send(message);
    }
}

pub(super) fn spawn_datagram_loop(
    cache: &Arc<QuicCache>,
    conn: quinn::Connection,
    kind: QuicUdpKind,
) {
    let sessions = cache.udp_sessions.clone();
    runtime::spawn_scoped(async move {
        while let Ok(data) = conn.read_datagram().await {
            match kind {
                QuicUdpKind::Hysteria2 => {
                    if let Ok((session_id, message)) = hy2_udp_unpack(&data) {
                        dispatch_udp(&sessions, session_id, message);
                    }
                }
                QuicUdpKind::Hysteria1 => {
                    if let Ok((session_id, message)) = hy1_udp_unpack(&data) {
                        dispatch_udp(&sessions, session_id, message);
                    }
                }
                QuicUdpKind::Tuic => {
                    if data.len() >= 2 && data[0] == 5 && data[1] == 4 {
                        continue; // heartbeat
                    }
                    if let Ok((session_id, message)) = tuic_udp_unpack(&data) {
                        dispatch_udp(&sessions, session_id as u32, message);
                    }
                }
            }
        }
        // Only this connection's sessions end with it; a newer
        // connection may already have registered its own.
        let stable_id = conn.stable_id();
        sessions
            .lock()
            .unwrap()
            .retain(|_, (owner, _)| *owner != stable_id);
    });
}

pub(super) fn spawn_tuic_uni_loop(cache: &Arc<QuicCache>, conn: quinn::Connection) {
    let sessions = cache.udp_sessions.clone();
    runtime::spawn_scoped(async move {
        while let Ok(mut stream) = conn.accept_uni().await {
            let sessions = sessions.clone();
            runtime::spawn_scoped(async move {
                if let Ok(data) = stream.read_to_end(128 * 1024).await {
                    if let Ok((session_id, message)) = tuic_udp_unpack(&data) {
                        dispatch_udp(&sessions, session_id as u32, message);
                    }
                }
            });
        }
    });
}

pub(super) struct FragItem {
    pub(super) fragments: Vec<Option<Vec<u8>>>,
    pub(super) destination: UdpAddr,
    pub(super) count: usize,
    pub(super) bytes: usize,
    pub(super) created: std::time::Instant,
}

/// Reassembly bounds: packet_id is u16 and wraps, so stale
/// fragments must expire instead of splicing into a later
/// packet with the same id; entry count and total size are
/// capped (official receivers bound reassembly state too).
pub(super) const DEFRAG_TTL: Duration = Duration::from_secs(5);
pub(super) const DEFRAG_MAX_ENTRIES: usize = 128;
pub(super) const DEFRAG_MAX_BYTES: usize = 65535;

/// sing-quic {hysteria,hysteria2,tuic}/packet.go udpDefragger.
/// Inbound associations share one QUIC connection, so a packet ID
/// alone is insufficient. Limit pending data across all associations.
#[derive(Default)]
pub(crate) struct UdpReassembly {
    pending: HashMap<(u32, u16), FragItem>,
}

impl UdpReassembly {
    pub(crate) fn feed(&mut self, session: u32, message: QuicUdpMessage) -> Option<QuicUdpMessage> {
        let key = (session, message.packet_id);
        if message.fragment_total <= 1 {
            self.pending.remove(&key);
            return (message.fragment_id == 0).then_some(message);
        }
        if message.fragment_id >= message.fragment_total {
            return None;
        }
        self.pending.retain(|_, f| f.created.elapsed() < DEFRAG_TTL);
        if !self.pending.contains_key(&key) && self.pending.len() >= DEFRAG_MAX_ENTRIES {
            return None;
        }
        let total = usize::from(message.fragment_total);
        let index = usize::from(message.fragment_id);
        let fresh = || FragItem {
            fragments: vec![None; total],
            destination: message.destination.clone(),
            count: 0,
            bytes: 0,
            created: std::time::Instant::now(),
        };
        let item = self.pending.entry(key).or_insert_with(fresh);
        if item.fragments.len() != total {
            *item = fresh();
        }
        if item.fragments[index].is_some() {
            return None;
        }
        if index == 0 {
            item.destination = message.destination;
        }
        item.bytes += message.data.len();
        if item.bytes > DEFRAG_MAX_BYTES {
            self.pending.remove(&key);
            return None;
        }
        item.fragments[index] = Some(message.data);
        item.count += 1;
        if item.count != total {
            return None;
        }
        let item = self.pending.remove(&key)?;
        let mut data = Vec::with_capacity(item.bytes);
        for fragment in item.fragments {
            data.extend(fragment?);
        }
        Some(QuicUdpMessage {
            packet_id: message.packet_id,
            fragment_id: 0,
            fragment_total: 1,
            destination: item.destination,
            data,
        })
    }
}

/// One hy2/tuic UDP session (sing-quic udpPacketConn).
pub struct QuicUdpSession {
    pub(super) conn: quinn::Connection,
    pub(super) kind: QuicUdpKind,
    pub(super) session_id: u32,
    pub(super) packet_id: AtomicU32,
    pub(super) udp_stream: bool,
    pub(super) rx: tokio::sync::Mutex<mpsc::Receiver<QuicUdpMessage>>,
    pub(super) defrag: Mutex<UdpReassembly>,
    pub(super) sessions: UdpSessionMap,
}

impl Drop for QuicUdpSession {
    fn drop(&mut self) {
        self.sessions.lock().unwrap().remove(&self.session_id);
        if self.kind == QuicUdpKind::Tuic && self.conn.close_reason().is_none() {
            // CommandDissociate on a uni stream (tuic/packet.go Close).
            let conn = self.conn.clone();
            let session_id = self.session_id as u16;
            runtime::spawn_scoped(async move {
                if let Ok(mut stream) = conn.open_uni().await {
                    let mut buf = vec![5u8, 3];
                    buf.extend_from_slice(&session_id.to_be_bytes());
                    let _ = stream.write_all(&buf).await;
                    let _ = stream.finish();
                }
            });
        }
    }
}

impl QuicUdpSession {
    pub(super) fn register(
        cache: &Arc<QuicCache>,
        conn: quinn::Connection,
        kind: QuicUdpKind,
        udp_stream: bool,
    ) -> Arc<Self> {
        let session_id = cache.next_udp_session.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(64);
        cache
            .udp_sessions
            .lock()
            .unwrap()
            .insert(session_id, (conn.stable_id(), tx));
        Arc::new(Self {
            conn,
            kind,
            session_id,
            packet_id: AtomicU32::new(0),
            udp_stream,
            rx: tokio::sync::Mutex::new(rx),
            defrag: Mutex::default(),
            sessions: cache.udp_sessions.clone(),
        })
    }

    pub(super) fn header_size(&self, dst: &UdpAddr) -> usize {
        match self.kind {
            QuicUdpKind::Hysteria2 => {
                let destination = dst.to_string();
                let mut varint = Vec::new();
                varint_encode(destination.len() as u64, &mut varint);
                8 + varint.len() + destination.len()
            }
            QuicUdpKind::Tuic => 10 + tuic_addr_encode(Some(dst)).len(),
            // sing-quic hysteria/packet.go headerSize: 14 + host.
            QuicUdpKind::Hysteria1 => 14 + dst.host.len(),
        }
    }

    pub(super) fn pack_fragment(
        &self,
        packet_id: u16,
        fragment_id: u8,
        fragment_total: u8,
        dst: &UdpAddr,
        data: &[u8],
    ) -> Vec<u8> {
        match self.kind {
            QuicUdpKind::Hysteria2 => hy2_udp_pack(
                self.session_id,
                packet_id,
                fragment_id,
                fragment_total,
                dst,
                data,
            ),
            QuicUdpKind::Hysteria1 => hy1_udp_pack(
                self.session_id,
                packet_id,
                fragment_id,
                fragment_total,
                dst,
                data,
            ),
            QuicUdpKind::Tuic => tuic_udp_pack(
                self.session_id as u16,
                packet_id,
                fragment_total,
                fragment_id,
                if fragment_id == 0 { Some(dst) } else { None },
                data,
            ),
        }
    }

    pub(super) async fn send_fragments(
        &self,
        packet_id: u16,
        dst: &UdpAddr,
        payload: &[u8],
        max_packet_size: usize,
    ) -> Result<(), CoreError> {
        let header = self.header_size(dst);
        let mtu = max_packet_size.saturating_sub(header).max(1);
        // sing-quic/tuic/packet.go: only QUIC datagrams need an MTU.
        // A uni stream carries the whole packet, including an empty one.
        let chunks: Vec<&[u8]> = if self.udp_stream || payload.len() <= mtu {
            vec![payload]
        } else {
            payload.chunks(mtu).collect()
        };
        let total = chunks.len() as u8;
        for (i, chunk) in chunks.iter().enumerate() {
            let packet = self.pack_fragment(packet_id, i as u8, total, dst, chunk);
            if self.udp_stream {
                let mut stream = self
                    .conn
                    .open_uni()
                    .await
                    .map_err(|e| msg(format!("tuic udp open stream: {e}")))?;
                stream
                    .write_all(&packet)
                    .await
                    .map_err(|e| msg(format!("tuic udp write stream: {e}")))?;
                stream
                    .finish()
                    .map_err(|e| msg(format!("tuic udp finish stream: {e}")))?;
            } else {
                self.conn
                    .send_datagram(bytes::Bytes::from(packet))
                    .map_err(|e| msg(format!("quic udp send datagram: {e}")))?;
            }
        }
        Ok(())
    }

    pub async fn send_to(&self, payload: &[u8], dst: &UdpAddr) -> Result<(), CoreError> {
        match self.kind {
            QuicUdpKind::Hysteria2 if payload.len() > 4096 => {
                return Err(msg("hysteria2 udp: packet too large (max 4096)"));
            }
            QuicUdpKind::Tuic if payload.len() > 0xffff => {
                return Err(msg("tuic udp: packet too large"));
            }
            QuicUdpKind::Hysteria1 if payload.len() > 0xffff => {
                return Err(msg("hysteria udp: packet too large"));
            }
            _ => {}
        }
        if !dst.is_ip() && dst.host.len() > 255 {
            return Err(msg("fqdn too long"));
        }
        let packet_id = ((self.packet_id.fetch_add(1, Ordering::SeqCst) + 1) % 65535) as u16;
        // Initial MTU 1200-3 (sing-quic udpPacketConn.udpMTU).
        match self.send_fragments(packet_id, dst, payload, 1197).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // Refragment at the connection's datagram limit.
                if !self.udp_stream {
                    if let Some(max) = self.conn.max_datagram_size() {
                        if max > self.header_size(dst) + 3 && max - 3 < 1197 {
                            return self.send_fragments(packet_id, dst, payload, max - 3).await;
                        }
                    }
                }
                Err(e)
            }
        }
    }

    pub async fn recv_from(&self) -> Result<(UdpAddr, Vec<u8>), CoreError> {
        let mut rx = self.rx.lock().await;
        loop {
            let message = rx
                .recv()
                .await
                .ok_or_else(|| msg("quic udp session closed"))?;
            if let Some(message) = self.defrag.lock().unwrap().feed(self.session_id, message) {
                return Ok((message.destination, message.data));
            }
        }
    }
}

pub async fn hysteria2_listen_packet(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Hysteria2Params<'_>,
    inbound: &str,
) -> Result<Arc<QuicUdpSession>, CoreError> {
    let conn = hysteria2_conn(engine, cache, params, inbound).await?;
    if !*cache.hy2_udp_enabled.lock().unwrap() {
        return Err(msg("UDP disabled by server"));
    }
    Ok(QuicUdpSession::register(
        cache,
        conn,
        QuicUdpKind::Hysteria2,
        false,
    ))
}

pub async fn tuic_listen_packet(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &TuicParams<'_>,
    inbound: &str,
) -> Result<Arc<QuicUdpSession>, CoreError> {
    if params.udp_over_stream {
        return Err(msg(
            "tuic outbound: udp_over_stream uses tuic_udp_over_stream",
        ));
    }
    let conn = tuic_conn(engine, cache, params, inbound).await?;
    Ok(QuicUdpSession::register(
        cache,
        conn,
        QuicUdpKind::Tuic,
        params.udp_relay_mode == "quic",
    ))
}

/// TUIC udp_over_stream (protocol/tuic/outbound.go
/// ListenPacket): dial the UoT v2 magic destination over a
/// TUIC stream and wrap it as a UoT packet conn.
pub async fn tuic_udp_over_stream(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &TuicParams<'_>,
    dst: &UdpAddr,
    inbound: &str,
) -> Result<Arc<dyn adapter::PacketConnection>, CoreError> {
    let magic = crate::outbound::udp::uot_magic_target(2, inbound);
    let stream = tuic_dial(engine, cache, params, &magic).await?;
    Ok(crate::outbound::udp::uot_packet_conn(stream, dst))
}

#[cfg(test)]
mod reassembly_tests {
    use super::*;

    fn packet(index: u8, data: &[u8]) -> QuicUdpMessage {
        QuicUdpMessage {
            packet_id: 42,
            fragment_id: index,
            fragment_total: 2,
            destination: if index == 0 {
                UdpAddr::new("demo.test", 53)
            } else {
                UdpAddr::new("", 0)
            },
            data: data.to_vec(),
        }
    }

    #[test]
    fn reassembly_separates_sessions_and_accepts_out_of_order() {
        let mut buffer = UdpReassembly::default();
        assert!(buffer.feed(1, packet(1, b"b")).is_none());
        assert!(buffer.feed(2, packet(0, b"x")).is_none());
        assert!(buffer.feed(1, packet(1, b"duplicate")).is_none());
        let first = buffer.feed(1, packet(0, b"a")).unwrap();
        assert_eq!(first.destination, UdpAddr::new("demo.test", 53));
        assert_eq!(first.data, b"ab");
        assert_eq!(buffer.feed(2, packet(1, b"y")).unwrap().data, b"xy");
        assert!(buffer.pending.is_empty());
    }

    #[test]
    fn reassembly_bounds_and_expiry() {
        let mut buffer = UdpReassembly::default();
        assert!(buffer.feed(1, packet(2, b"")).is_none());
        buffer.feed(1, packet(0, &vec![1; 65535]));
        assert!(buffer.feed(1, packet(1, b"b")).is_none());
        assert!(buffer.pending.is_empty());
        buffer.feed(1, packet(0, b"old"));
        buffer.pending.get_mut(&(1, 42)).unwrap().created -= DEFRAG_TTL;
        assert!(buffer.feed(1, packet(1, b"new")).is_none());
        for session in 2..=200 {
            buffer.feed(session, packet(0, b"x"));
        }
        assert_eq!(buffer.pending.len(), DEFRAG_MAX_ENTRIES);
    }
}
