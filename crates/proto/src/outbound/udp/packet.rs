//! Split from `udp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- packet connection ----

pub struct DirectPacket {
    pub socket: Arc<UdpSocket>,
    pub engine: Arc<dyn adapter::DialContext>,
    pub inbound: String,
    pub resolver: Option<DomainResolver>,
    /// Route-options `udp_connect`: the socket is connected
    /// to this peer (route/conn.go DialContext instead of
    /// ListenPacket) — writes ignore the per-packet
    /// destination, the kernel filters replies to the peer
    /// and surfaces ICMP errors on send/recv.
    pub connected: Option<std::net::SocketAddr>,
    /// 141: route `resolve` result for `resolved_host`;
    /// per-packet sends to that host use these addresses
    /// instead of re-resolving.
    pub resolved_host: String,
    pub destination_ips: Vec<std::net::IpAddr>,
    /// Outbound `udp_gso` resolved through common/udpgso
    /// Disabled at leaf creation.
    pub disable_gso: bool,
    /// Batch-receive state (recvmmsg slots + GRO/recvmmsg
    /// latches), reused for the life of the conn instead
    /// of a fresh 64 KiB zeroed buffer per datagram.
    pub recv_state: tokio::sync::Mutex<net::UdpRecvBatch>,
}

pub struct VlessPacket {
    pub write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pub read: tokio::sync::Mutex<VlessRead>,
    pub destination: UdpAddr,
}

pub struct VlessRead {
    pub half: tokio::io::ReadHalf<BoxStream>,
    pub response_read: bool,
}

pub struct XudpPacket {
    pub write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pub read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    pub destination: UdpAddr,
    pub first: AtomicBool,
    /// Last source seen in a Keep frame meta; a Keep frame
    /// without meta reuses it (initially the bound destination).
    pub last_dst: tokio::sync::Mutex<Option<UdpAddr>>,
}

pub struct TrojanPacket {
    pub write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pub read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    /// CommandUDP handshake header, prepended to the first packet
    /// (transport/trojan ClientHandshakePacket).
    pub pending_header: tokio::sync::Mutex<Option<Vec<u8>>>,
}

pub struct UotPacket {
    pub write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pub read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    /// UoT v2 request, prepended to the first packet (common/uot
    /// lazy conn writes the request with the first packet).
    pub pending_header: tokio::sync::Mutex<Option<Vec<u8>>>,
    /// Retained encode scratch, reused across packets instead
    /// of allocating a fresh frame buffer per packet.
    pub scratch: tokio::sync::Mutex<Vec<u8>>,
}

impl UotPacket {
    pub fn new(
        write: tokio::io::WriteHalf<BoxStream>,
        read: tokio::io::ReadHalf<BoxStream>,
        pending_header: Option<Vec<u8>>,
    ) -> Self {
        Self {
            write: tokio::sync::Mutex::new(write),
            read: tokio::sync::Mutex::new(read),
            pending_header: tokio::sync::Mutex::new(pending_header),
            scratch: tokio::sync::Mutex::new(Vec::new()),
        }
    }
}

/// UoT packet conn as a standalone PacketConnection (naive
/// udp_over_tcp); same wire format as PacketConnKind::Uot.
pub struct UotPacketConn {
    pub write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pub read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    pub pending_header: tokio::sync::Mutex<Option<Vec<u8>>>,
    pub scratch: tokio::sync::Mutex<Vec<u8>>,
    pub destination: UdpAddr,
}

/// UoT frame budget: payload is length-prefixed with a u16
/// (sing common/uot conn.go), so that is the wire maximum;
/// buffered adds the largest AddrParser address
/// (family + len + 255-byte domain + port) and the length
/// prefix itself. Existing limit, now checked in one place
/// before encoding/allocation instead of at each call site.
pub const UOT_FRAME_BUDGET: FrameBudget =
    FrameBudget::new(u16::MAX as usize, u16::MAX as usize + 259 + 2);

/// Shared UoT client send (PacketConnKind::Uot and
/// UotPacketConn were byte-identical copies). The payload
/// budget and the address are validated and the frame is
/// fully encoded into the retained scratch *before* the
/// pending request header is taken, so a rejected packet
/// (oversized / unencodable address) cannot consume the
/// header and leave the next packet headerless on the wire.
/// Header and frame are written under the same write lock,
/// so no other packet can interleave between them.
pub(super) async fn uot_send(
    write: &tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pending_header: &tokio::sync::Mutex<Option<Vec<u8>>>,
    scratch: &tokio::sync::Mutex<Vec<u8>>,
    payload: &[u8],
    dst: &UdpAddr,
) -> Result<(), CoreError> {
    if UOT_FRAME_BUDGET.check_payload(payload.len()).is_err() {
        record_uot_oversized_dropped();
        return Err(msg("uot: packet too large"));
    }
    // sing common/uot/conn.go encodePacket (not connect:
    // AddrParser address + u16 length + payload).
    let mut write = write.lock().await;
    let mut frame = scratch.lock().await;
    frame.clear();
    uot_encode_into(&mut frame, Some(dst), payload)?;
    if let Some(header) = pending_header.lock().await.take() {
        write.write_all(&header).await?;
    }
    write.write_all(&frame).await?;
    Ok(())
}

/// Shared UoT client receive: AddrParser address + u16
/// length + payload (sing common/uot/conn.go ReadPacket).
/// The declared length passes the frame budget before it
/// sizes the payload allocation.
pub(super) async fn uot_recv(
    read: &tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
) -> Result<(UdpAddr, Vec<u8>), CoreError> {
    let mut read = read.lock().await;
    let dst = read_uot_addr_stream(&mut read).await?;
    let mut len = [0u8; 2];
    read.read_exact(&mut len).await?;
    let len = UOT_FRAME_BUDGET
        .check_declared(u16::from_be_bytes(len) as u64)
        .map_err(|_| msg("uot: packet too large"))?;
    let mut payload = vec![0u8; len];
    read.read_exact(&mut payload).await?;
    Ok((dst, payload))
}

impl adapter::PacketConnection for UotPacketConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            uot_send(
                &self.write,
                &self.pending_header,
                &self.scratch,
                payload,
                dst,
            )
            .await
        })
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move { uot_recv(&self.read).await })
    }
}

/// UoT magic destination (sing common/uot RequestDestination):
/// version 1 `sp.udp-over-tcp.arpa`, version 2 (default)
/// `sp.v2.udp-over-tcp.arpa`, port 0.
pub fn uot_magic_target(version: i64, inbound: &str) -> Target {
    Target {
        host: if version == 1 {
            "sp.udp-over-tcp.arpa".into()
        } else {
            "sp.v2.udp-over-tcp.arpa".into()
        },
        port: 0,
        network: "tcp".into(),
        inbound: inbound.to_string(),
        meta: Default::default(),
    }
}

/// UoT v2 over a stream already dialed to the magic destination.
pub fn uot_packet_conn(stream: BoxStream, dst: &UdpAddr) -> Arc<dyn adapter::PacketConnection> {
    uot_packet_conn_version(stream, dst, 2)
}

/// sing/common/uot/client.go: legacy streams start directly with
/// addressed frames. Only v2 sends a lazy, non-connect request.
pub fn uot_packet_conn_version(
    stream: BoxStream,
    dst: &UdpAddr,
    version: i64,
) -> Arc<dyn adapter::PacketConnection> {
    let (read, write) = tokio::io::split(stream);
    let header = (version != 1).then(|| {
        let mut request = vec![0]; // isConnect = false
        request.extend_from_slice(&socksaddr(&dst.host, dst.port));
        request
    });
    Arc::new(UotPacketConn {
        write: tokio::sync::Mutex::new(write),
        read: tokio::sync::Mutex::new(read),
        pending_header: tokio::sync::Mutex::new(header),
        scratch: tokio::sync::Mutex::new(Vec::new()),
        destination: dst.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn uot_legacy_starts_with_address_v2_has_one_request() {
        let dst = UdpAddr::new("127.0.0.1", 53);
        let next = UdpAddr::new("::1", 54);
        for version in [1, 2, 0] {
            let (mut peer, stream) = tokio::io::duplex(256);
            let conn = uot_packet_conn_version(Box::pin(stream), &dst, version);
            conn.send_to(b"a", &dst).await.unwrap();
            conn.send_to(b"bc", &next).await.unwrap();
            drop(conn);
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            let mut expected = Vec::new();
            if version != 1 {
                expected.extend_from_slice(&[0, 1, 127, 0, 0, 1, 0, 53]);
            }
            expected.extend_from_slice(&[0, 127, 0, 0, 1, 0, 53, 0, 1, b'a']);
            expected.push(1);
            expected.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
            expected.extend_from_slice(&[0, 54, 0, 2, b'b', b'c']);
            assert_eq!(wire, expected, "version {version}");
        }
    }
}
