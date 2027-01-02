//! Split from `snell.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- QUIC proxy UDP (v5 / v6 quic_proxy_mode) ----

/// quic_proxy.go IsQUICInitial.
pub fn is_quic_initial(packet: &[u8]) -> bool {
    if packet.len() < 5 || packet[0] & 0xc0 != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    if version == 0 {
        return false;
    }
    let packet_type = packet[0] & 0x30;
    if version == 0x6b33_43cf {
        packet_type == 0x10
    } else {
        packet_type == 0x00
    }
}

pub(super) fn is_quic_looking(first: u8) -> bool {
    first >= 0xc0 || (0x40..=0x7f).contains(&first)
}

/// quic_proxy.go encodeQUICProxyFrame + encodeQUICProxyInit.
pub fn quic_proxy_init_frame(
    psk: &[u8],
    userkey: &[u8],
    destination: &UdpAddr,
    payload: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if userkey.len() > 255 {
        return Err(msg("snell quic proxy: user key too long"));
    }
    if destination.host.is_empty() || destination.host.len() > 255 {
        return Err(msg("snell quic proxy: invalid target host"));
    }
    let mut plain = vec![0x01, userkey.len() as u8];
    plain.extend_from_slice(userkey);
    plain.push(destination.host.len() as u8);
    plain.extend_from_slice(destination.host.as_bytes());
    plain.extend_from_slice(&destination.port.to_be_bytes());
    plain.extend_from_slice(payload);
    let mut salt = random_bytes(SALT_LEN);
    while is_quic_looking(salt[0]) {
        salt = random_bytes(SALT_LEN);
    }
    let aead = AeadKind::Aes128Gcm(Box::new(
        aes_gcm::Aes128Gcm::new_from_slice(&derive_key(psk, &salt, 16)).unwrap(),
    ));
    let mut nonce = [0u8; 12];
    let mut frame = salt;
    for chunk in plain.chunks(1417) {
        let mut header = [0u8; 7];
        header[0] = HEADER_VERSION;
        header[5..7].copy_from_slice(&(chunk.len() as u16).to_be_bytes());
        frame.extend_from_slice(&aead.seal(&nonce, &header));
        increase_nonce(&mut nonce);
        frame.extend_from_slice(&aead.seal(&nonce, chunk));
        increase_nonce(&mut nonce);
    }
    Ok(frame)
}

/// Lazy QUIC-proxy packet conn (SBR outbound.go
/// quicProxyLazyPacketConn): first packet decides QUIC-proxy
/// (UDP to server) vs UDP-over-TCP.
/// Connect closures are `Fn`, not `FnOnce`: a failed first
/// connect must be retryable on the next packet instead of
/// leaving a taken `Option` that panics on retry.
pub type UdpConnectFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<adapter::DatagramTransport, CoreError>> + Send + Sync,
>;
pub type TcpConnectFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Arc<dyn adapter::PacketConnection>, CoreError>>
        + Send
        + Sync,
>;

pub struct SnellQuicProxyPacket {
    pub(super) inner: tokio::sync::Mutex<Option<Arc<dyn adapter::PacketConnection>>>,
    pub(super) destination: UdpAddr,
    pub(super) params: SnellParams,
    /// Opens UDP datagram transport to the snell server.
    pub(super) udp_connect: UdpConnectFn,
    /// Opens UDP-over-TCP packet conn (fallback).
    pub(super) tcp_connect: TcpConnectFn,
}

impl SnellQuicProxyPacket {
    #[allow(clippy::type_complexity)]
    pub fn new(
        params: SnellParams,
        destination: UdpAddr,
        udp_connect: UdpConnectFn,
        tcp_connect: TcpConnectFn,
    ) -> Self {
        Self {
            inner: tokio::sync::Mutex::new(None),
            destination,
            params,
            udp_connect,
            tcp_connect,
        }
    }

    pub(super) async fn ensure(
        &self,
        first_payload: &[u8],
    ) -> Result<Arc<dyn adapter::PacketConnection>, CoreError> {
        validate_obfs(self.params.version, &self.params.obfs_mode, false)?;
        let mut guard = self.inner.lock().await;
        if let Some(conn) = guard.as_ref() {
            return Ok(conn.clone());
        }
        // On connect error `inner` stays None and the next
        // packet retries; never panic on a taken closure.
        let conn: Arc<dyn adapter::PacketConnection> = if is_quic_initial(first_payload) {
            let transport = (self.udp_connect)().await?;
            Arc::new(QuicProxyConn {
                transport,
                destination: self.destination.clone(),
                psk: self.params.psk.as_bytes().to_vec(),
                userkey: self.params.userkey.as_bytes().to_vec(),
                initial_sent: std::sync::atomic::AtomicBool::new(false),
            })
        } else {
            (self.tcp_connect)().await?
        };
        *guard = Some(conn.clone());
        Ok(conn)
    }
}

impl adapter::PacketConnection for SnellQuicProxyPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if payload.is_empty() {
                return Ok(());
            }
            let conn = self.ensure(payload).await?;
            Box::pin(conn.send_to(payload, dst)).await
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            // Official lazy conn blocks reads until first write
            // initializes; poll for initialization.
            loop {
                // End the guard's lifetime before awaiting I/O. An if-let
                // scrutinee would keep it alive and block ensure() on send.
                let conn = self.inner.lock().await.clone();
                if let Some(conn) = conn {
                    return Box::pin(conn.recv_from()).await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
    }
}

pub(super) struct QuicProxyConn {
    pub(super) transport: adapter::DatagramTransport,
    pub(super) destination: UdpAddr,
    pub(super) psk: Vec<u8>,
    pub(super) userkey: Vec<u8>,
    pub(super) initial_sent: std::sync::atomic::AtomicBool,
}

impl adapter::PacketConnection for QuicProxyConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        _dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if payload.is_empty() {
                return Ok(());
            }
            // quic_proxy.go WriteTo: Initial -> init frame,
            // QUIC-looking -> raw, otherwise init frame. The
            // first packet always goes through the init frame
            // (NewQUICProxyPacketConn sendInitFrame).
            let first = !self
                .initial_sent
                .swap(true, std::sync::atomic::Ordering::SeqCst);
            if first || is_quic_initial(payload) || !is_quic_looking(payload[0]) {
                let frame =
                    quic_proxy_init_frame(&self.psk, &self.userkey, &self.destination, payload)?;
                self.transport.send(&frame).await
            } else {
                self.transport.send(payload).await
            }
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let data = self.transport.recv().await?;
            Ok((self.destination.clone(), data))
        })
    }
}
