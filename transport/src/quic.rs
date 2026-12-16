use blake2::{Blake2b, Digest};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;

/// tokio UdpSocket as quinn AsyncUdpSocket.
#[derive(Debug)]
pub struct UdpSocketWrapper(pub tokio::net::UdpSocket);

impl quinn::AsyncUdpSocket for UdpSocketWrapper {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        #[derive(Debug)]
        struct Poller(Arc<UdpSocketWrapper>);
        impl quinn::UdpPoller for Poller {
            fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
                self.0 .0.poll_send_ready(cx)
            }
        }
        Box::pin(Poller(self))
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.0
            .try_send_to(transmit.contents, transmit.destination)?;
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let mut read_buf = ReadBuf::new(&mut bufs[0]);
        match self.0.poll_recv_from(cx, &mut read_buf) {
            Poll::Ready(Ok(addr)) => {
                let len = read_buf.filled().len();
                meta[0] = quinn::udp::RecvMeta {
                    addr,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

/// QUIC over a detour packet connection (official dialer detour
/// for QUIC outbounds: datagrams ride the detour outbound's UDP
/// relay). Sends are serialized through a task to keep order;
/// receives are queued from a recv task.
pub struct PacketConnSocket {
    send_tx: tokio::sync::mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    recv_rx: std::sync::Mutex<tokio::sync::mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    local: SocketAddr,
}

impl std::fmt::Debug for PacketConnSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketConnSocket").finish()
    }
}

impl PacketConnSocket {
    pub fn new(packet: adapter::PacketConn, local: SocketAddr) -> Self {
        // Unbounded: bounded queue + always-writable poller makes
        // quinn spin on WouldBlock and starve the runtime; quinn
        // pacing/congestion bounds in-flight datagrams.
        let (send_tx, mut send_rx) =
            tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, SocketAddr)>();
        let (recv_tx, recv_rx) = tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
        let send_packet = packet.clone();
        tokio::spawn(async move {
            while let Some((data, dst)) = send_rx.recv().await {
                let addr = common::UdpAddr::new(dst.ip().to_string(), dst.port());
                if std::env::var_os("SB_DEBUG_QUIC_DETOUR").is_some() {
                    eprintln!("detour quic send {} -> {}", data.len(), dst);
                }
                if let Err(e) = send_packet.send_to(&data, &addr).await {
                    if std::env::var_os("SB_DEBUG_QUIC_DETOUR").is_some() {
                        eprintln!("detour quic send error: {e}");
                    }
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Ok((src, data)) = packet.recv_from().await {
                if std::env::var_os("SB_DEBUG_QUIC_DETOUR").is_some() {
                    eprintln!(
                        "detour quic recv {} <- {}:{}",
                        data.len(),
                        src.host,
                        src.port
                    );
                }
                let Ok(ip) = src.host.parse::<std::net::IpAddr>() else {
                    continue;
                };
                if recv_tx
                    .send((SocketAddr::new(ip, src.port), data))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            send_tx,
            recv_rx: std::sync::Mutex::new(recv_rx),
            local,
        }
    }
}

impl quinn::AsyncUdpSocket for PacketConnSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        #[derive(Debug)]
        struct Poller;
        impl quinn::UdpPoller for Poller {
            fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        Box::pin(Poller)
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.send_tx
            .send((transmit.contents.to_vec(), transmit.destination))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let mut rx = self.recv_rx.lock().unwrap();
        match rx.poll_recv(cx) {
            Poll::Ready(Some((addr, data))) => {
                let len = data.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&data[..len]);
                meta[0] = quinn::udp::RecvMeta {
                    addr,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "detour packet connection closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local)
    }
}

pub struct SalamanderSocket {
    pub socket: Arc<dyn quinn::AsyncUdpSocket>,
    pub password: Vec<u8>,
}

impl std::fmt::Debug for SalamanderSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderSocket").finish()
    }
}

fn salamander_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2b::<blake2::digest::consts::U32>::new();
    hasher.update(password);
    hasher.update(salt);
    hasher.finalize().into()
}

fn salamander_xor(data: &mut [u8], key: &[u8; 32]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % 32];
    }
}

pub fn salamander_encode(password: &[u8], salt: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    let key = salamander_key(password, salt);
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(payload);
    salamander_xor(&mut out[8..], &key);
    out
}

pub fn salamander_decode(password: &[u8], datagram: &mut [u8]) -> Option<usize> {
    if datagram.len() <= 8 {
        return None;
    }
    let key = salamander_key(password, &datagram[..8]);
    datagram.copy_within(8.., 0);
    let len = datagram.len() - 8;
    salamander_xor(&mut datagram[..len], &key);
    Some(len)
}

struct SalamanderPoller {
    pub inner: Pin<Box<dyn quinn::UdpPoller>>,
}

impl std::fmt::Debug for SalamanderPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderPoller").finish()
    }
}

impl quinn::UdpPoller for SalamanderPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_writable(cx)
    }
}

impl quinn::AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(SalamanderPoller {
            inner: self.socket.clone().create_io_poller(),
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let mut salt = [0u8; 8];
        getrandom::fill(&mut salt).map_err(|e| std::io::Error::other(e.to_string()))?;
        let datagram = salamander_encode(&self.password, &salt, transmit.contents);
        self.socket.try_send(&quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &datagram,
            segment_size: None,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            match self.socket.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(_)) => {
                    let n = meta[0].len;
                    match salamander_decode(&self.password, &mut bufs[0][..n]) {
                        Some(len) => {
                            meta[0].len = len;
                            meta[0].stride = len;
                            return Poll::Ready(Ok(1));
                        }
                        // Official returns a 0-length packet; quinn
                        // would drop it, so just receive again.
                        None => continue,
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

// QUIC varint (RFC 9000 §16), as quicvarint in sing-quic protocol.
pub fn varint_encode(value: u64, out: &mut Vec<u8>) {
    if value <= 63 {
        out.push(value as u8);
    } else if value <= 16383 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value <= 1_073_741_823 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// Returns (value, bytes consumed) or None if incomplete.
pub fn varint_decode(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = (first & 0x3f) as u64;
    for &byte in &buf[1..len] {
        value = (value << 8) | byte as u64;
    }
    Some((value, len))
}

// ---- Hysteria v1 XPlus obfs (sing-quic hysteria/xplus.go) ----
// Each datagram: salt(16) || payload XOR sha256(key||salt)
// keystream (cyclic 32 bytes).

pub fn xplus_encode(key: &[u8], salt: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(key);
    hasher.update(salt);
    let stream = hasher.finalize();
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(salt);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ stream[i % 32]));
    out
}

pub fn xplus_decode(key: &[u8], datagram: &mut [u8]) -> Option<usize> {
    use sha2::Digest;
    if datagram.len() < 16 {
        return None;
    }
    let mut hasher = sha2::Sha256::new();
    hasher.update(key);
    hasher.update(&datagram[..16]);
    let stream = hasher.finalize();
    datagram.copy_within(16.., 0);
    let len = datagram.len() - 16;
    for (i, byte) in datagram[..len].iter_mut().enumerate() {
        *byte ^= stream[i % 32];
    }
    Some(len)
}

pub struct XPlusSocket {
    pub socket: Arc<dyn quinn::AsyncUdpSocket>,
    pub key: Vec<u8>,
}

impl std::fmt::Debug for XPlusSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XPlusSocket").finish()
    }
}

impl quinn::AsyncUdpSocket for XPlusSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(SalamanderPoller {
            inner: self.socket.clone().create_io_poller(),
        })
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| std::io::Error::other(e.to_string()))?;
        let datagram = xplus_encode(&self.key, &salt, transmit.contents);
        self.socket.try_send(&quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &datagram,
            segment_size: None,
            src_ip: transmit.src_ip,
        })
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            match self.socket.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(_)) => {
                    let n = meta[0].len;
                    match xplus_decode(&self.key, &mut bufs[0][..n]) {
                        Some(len) => {
                            meta[0].len = len;
                            meta[0].stride = len;
                            return Poll::Ready(Ok(1));
                        }
                        None => continue,
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

// ---- Hysteria port hopping (sing-quic hysteria/hop.go) ----
// Destination port rotates through server_ports every
// hop_interval (default 30s upstream when unset... see
// hysteria2 hop defaults; v1 hop.go uses the same interval
// handling). Implemented as a socket wrapper rewriting the
// destination port; replies from any hop port are accepted and
// presented as from the current port so quinn path validation
// sees a stable peer.

#[derive(Debug)]
pub struct HopSocket {
    pub inner: Arc<dyn quinn::AsyncUdpSocket>,
    pub ports: Vec<u16>,
    pub interval: std::time::Duration,
    pub started: std::time::Instant,
    pub offset: usize,
}

impl HopSocket {
    fn current_port(&self) -> u16 {
        if self.ports.is_empty() {
            return 0;
        }
        let hops = if self.interval.is_zero() {
            0
        } else {
            (self.started.elapsed().as_millis() / self.interval.as_millis().max(1)) as usize
        };
        self.ports[(self.offset + hops) % self.ports.len()]
    }
}

impl quinn::AsyncUdpSocket for HopSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let mut destination = transmit.destination;
        destination.set_port(self.current_port());
        let rewritten = quinn::udp::Transmit {
            destination,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&rewritten)
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let result = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(count)) = &result {
            for meta in meta.iter_mut().take(*count) {
                meta.addr.set_port(self.current_port());
            }
        }
        result
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}
