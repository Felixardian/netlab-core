use blake2::{Blake2b, Digest};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

/// tokio UdpSocket as quinn AsyncUdpSocket, with batch
/// I/O: poll_recv drains up to 32 queued datagrams with
/// one recvmmsg on Linux/Android (latched single-receive
/// fallback), while quinn-udp uses UDP_SEGMENT on Linux
/// and sendmsg_x on supported macOS versions for batched
/// sends. No GRO: each buffer holds exactly one datagram
/// so obfs/demux wrappers above keep per-datagram semantics.
#[derive(Debug)]
pub struct UdpSocketWrapper {
    socket: Arc<tokio::net::UdpSocket>,
    recv_latch: net::CapabilityLatch,
    send_state: Option<quinn_udp::UdpSocketState>,
    may_fragment: bool,
    #[cfg(any(target_os = "linux", target_os = "android", test))]
    connected_peer: Option<SocketAddr>,
}

impl UdpSocketWrapper {
    pub fn new(socket: Arc<tokio::net::UdpSocket>) -> Self {
        // quinn-udp batched send only on macOS (sendmsg_x).
        // Linux/Android keep the proven UDP_SEGMENT path:
        // routing Linux through quinn-udp broke xhttp h3
        // echo in CI (batch60 PR #39, reproduced twice).
        let send_state = if cfg!(target_os = "macos") {
            quinn_udp::UdpSocketState::new(quinn_udp::UdpSockRef::from(socket.as_ref())).ok()
        } else {
            None
        };
        Self {
            socket,
            recv_latch: net::CapabilityLatch::new(),
            send_state,
            may_fragment: true,
            #[cfg(any(target_os = "linux", target_os = "android", test))]
            connected_peer: None,
        }
    }

    /// Opt in only for fixed peers. Never claim DF for an unknown socket,
    /// or change socket options chosen by the dialer.
    pub fn enable_mtu_discovery(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(state) = &self.send_state {
            self.may_fragment = self.socket.peer_addr().is_err() || state.may_fragment();
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            self.may_fragment = !net::socket::udp_df_enabled(&self.socket);
        }
    }

    /// Connect a bound, protected socket dedicated to one QUIC peer.
    pub fn connect(socket: std::net::UdpSocket, peer: SocketAddr) -> std::io::Result<Self> {
        socket.connect(peer)?;
        let wrapper = Self::new(Arc::new(tokio::net::UdpSocket::from_std(socket)?));
        #[cfg(any(target_os = "linux", target_os = "android", test))]
        let wrapper = Self {
            connected_peer: Some(peer),
            ..wrapper
        };
        Ok(wrapper)
    }
}

impl quinn::AsyncUdpSocket for UdpSocketWrapper {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        #[derive(Debug)]
        struct Poller(Arc<UdpSocketWrapper>);
        impl quinn::UdpPoller for Poller {
            fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
                self.0.socket.poll_send_ready(cx)
            }
        }
        Box::pin(Poller(self))
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        if let Some(state) = &self.send_state {
            let transmit = quinn_udp::Transmit {
                destination: transmit.destination,
                ecn: None,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: None,
            };
            return state.try_send(quinn_udp::UdpSockRef::from(self.socket.as_ref()), &transmit);
        }
        // An explicit address bypasses the Linux connected route lookup.
        // Never redirect a different Quinn destination to the cached peer.
        #[cfg(any(target_os = "linux", target_os = "android", test))]
        if let Some(peer) = self.connected_peer {
            if transmit.destination != peer {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "QUIC destination differs from connected UDP peer",
                ));
            }
            return net::udp_batch::try_send_udp_segmented_to(
                &self.socket,
                None,
                transmit.contents,
                transmit.segment_size,
            );
        }
        net::try_send_udp_segmented(
            &self.socket,
            transmit.destination,
            transmit.contents,
            transmit.segment_size,
        )
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let mut out = [(SocketAddr::from(([0, 0, 0, 0], 0)), 0usize); net::UDP_BATCH_MAX];
        match net::poll_recv_udp_batch(&self.socket, &self.recv_latch, cx, bufs, &mut out) {
            Poll::Ready(Ok(count)) => {
                for (index, (addr, len)) in out.iter().take(count).enumerate() {
                    meta[index] = quinn::udp::RecvMeta {
                        addr: *addr,
                        len: *len,
                        stride: *len,
                        ecn: None,
                        dst_ip: None,
                    };
                }
                Poll::Ready(Ok(count))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn may_fragment(&self) -> bool {
        self.may_fragment
    }
    fn max_transmit_segments(&self) -> usize {
        if let Some(state) = &self.send_state {
            return state.max_gso_segments();
        }
        if cfg!(any(target_os = "linux", target_os = "android")) && !net::udp_gso_latched_off() {
            16
        } else {
            1
        }
    }
}

/// Bounded detour send queue, in datagrams (matches the
/// 1024-deep receive queue below; ~1.5 MiB at MTU size).
/// Quinn pacing/congestion bounds in-flight datagrams in
/// the steady state, but a stalled detour relay (slow
/// proxy UDP path) must backpressure quinn through
/// `poll_writable` instead of accumulating an unbounded
/// local queue.
const DETOUR_SEND_QUEUE: usize = 1024;

/// QUIC over a detour packet connection (official dialer detour
/// for QUIC outbounds: datagrams ride the detour outbound's UDP
/// relay). Sends are serialized through a task to keep order;
/// receives are queued from a recv task.
pub struct PacketConnSocket {
    send_tx: tokio::sync::mpsc::Sender<(Vec<u8>, SocketAddr)>,
    recv_rx: std::sync::Mutex<tokio::sync::mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    local: SocketAddr,
}

impl std::fmt::Debug for PacketConnSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketConnSocket").finish()
    }
}

impl PacketConnSocket {
    pub fn new(packet: common::PacketConn, local: SocketAddr) -> Self {
        Self::with_destination(packet, local, None)
    }

    /// Fixed-destination variant for a domain destination
    /// the leaf resolves remotely (official detour dialer
    /// without a domain_resolver passes the domain to the
    /// outbound; quic-go writes to the packet conn's bound
    /// destination). Quinn still needs a concrete remote:
    /// `remote` is a placeholder it connects to, sends are
    /// rewritten to `destination` (domain preserved), and
    /// replies are presented as coming from `remote`.
    pub fn new_fixed_destination(
        packet: common::PacketConn,
        local: SocketAddr,
        destination: common::UdpAddr,
        remote: SocketAddr,
    ) -> Self {
        Self::with_destination(packet, local, Some((destination, remote)))
    }

    fn with_destination(
        packet: common::PacketConn,
        local: SocketAddr,
        fixed: Option<(common::UdpAddr, SocketAddr)>,
    ) -> Self {
        // Bounded queue: `try_send` reports WouldBlock when
        // full and the io poller below stays Pending until a
        // slot frees (reserve_owned), so quinn waits instead
        // of spinning on WouldBlock.
        let (send_tx, mut send_rx) =
            tokio::sync::mpsc::channel::<(Vec<u8>, SocketAddr)>(DETOUR_SEND_QUEUE);
        let (recv_tx, recv_rx) = tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
        let send_packet = packet.clone();
        let fixed_send = fixed.clone();
        runtime::spawn_scoped(async move {
            // Drain already-queued transmits into one
            // send_batch (sendmmsg/GSO on a direct detour)
            // instead of a send per datagram.
            while let Some(first) = send_rx.recv().await {
                let mut queued = vec![first];
                while queued.len() < 64 {
                    match send_rx.try_recv() {
                        Ok(item) => queued.push(item),
                        Err(_) => break,
                    }
                }
                let batch: Vec<(common::UdpAddr, Vec<u8>)> = queued
                    .into_iter()
                    .map(|(data, dst)| {
                        let addr = match &fixed_send {
                            Some((destination, _)) => destination.clone(),
                            None => common::UdpAddr::new(dst.ip().to_string(), dst.port()),
                        };
                        (addr, data)
                    })
                    .collect();
                if send_packet.send_batch(&batch).await.is_err() {
                    break;
                }
            }
        });
        runtime::spawn_scoped(async move {
            // Batch receive: one recvmmsg on a direct
            // detour instead of a receive per datagram.
            while let Ok(batch) = packet.recv_batch(64).await {
                let mut closed = false;
                for (src, data) in batch {
                    let addr = match &fixed {
                        Some((_, remote)) => *remote,
                        None => {
                            let Ok(ip) = src.host.parse::<std::net::IpAddr>() else {
                                continue;
                            };
                            SocketAddr::new(ip, src.port)
                        }
                    };
                    if recv_tx.send((addr, data)).await.is_err() {
                        closed = true;
                        break;
                    }
                }
                if closed {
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
        // Writable exactly when the bounded send queue has a
        // free slot: hold a reserve_owned future so the
        // waker is registered while the queue is full and
        // quinn sleeps instead of spinning on WouldBlock.
        // The granted permit is dropped on Ready; quinn's
        // next try_send claims the slot (a lost race just
        // returns WouldBlock and re-polls here).
        type ReserveFuture = Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            tokio::sync::mpsc::OwnedPermit<(Vec<u8>, SocketAddr)>,
                            tokio::sync::mpsc::error::SendError<()>,
                        >,
                    > + Send
                    + Sync,
            >,
        >;
        struct Poller {
            send_tx: tokio::sync::mpsc::Sender<(Vec<u8>, SocketAddr)>,
            reserve: Option<ReserveFuture>,
        }
        impl std::fmt::Debug for Poller {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("PacketConnPoller").finish_non_exhaustive()
            }
        }
        impl quinn::UdpPoller for Poller {
            fn poll_writable(
                mut self: Pin<&mut Self>,
                cx: &mut Context,
            ) -> Poll<std::io::Result<()>> {
                // Fast path: a free slot is visible, no need
                // to allocate a reserve future. A lost race
                // against another sender surfaces as
                // WouldBlock in try_send and re-polls here.
                if self.send_tx.is_closed() {
                    self.reserve = None;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "detour packet connection closed",
                    )));
                }
                if self.reserve.is_none() && self.send_tx.capacity() > 0 {
                    return Poll::Ready(Ok(()));
                }
                if self.reserve.is_none() {
                    self.reserve = Some(Box::pin(self.send_tx.clone().reserve_owned()));
                }
                let reserve = self.reserve.as_mut().expect("reserve just set");
                match std::future::Future::poll(reserve.as_mut(), cx) {
                    Poll::Ready(Ok(_permit)) => {
                        self.reserve = None;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(_)) => {
                        self.reserve = None;
                        Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "detour packet connection closed",
                        )))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
        }
        Box::pin(Poller {
            send_tx: self.send_tx.clone(),
            reserve: None,
        })
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        use tokio::sync::mpsc::error::TrySendError;
        match self
            .send_tx
            .try_send((transmit.contents.to_vec(), transmit.destination))
        {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "detour send queue full",
            )),
            Err(TrySendError::Closed(_)) => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "detour packet connection closed",
            )),
        }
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
                let mut count = 0;
                let mut next = Some((addr, data));
                while let Some((addr, data)) = next {
                    let len = data.len().min(bufs[count].len());
                    bufs[count][..len].copy_from_slice(&data[..len]);
                    meta[count] = quinn::udp::RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    count += 1;
                    // Only consume another datagram when a
                    // buffer slot remains for it.
                    next = if count < bufs.len() && count < meta.len() {
                        rx.try_recv().ok()
                    } else {
                        None
                    };
                }
                Poll::Ready(Ok(count))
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

/// Compact batch-receive results after a transforming
/// wrapper dropped some datagrams: `kept` is
/// (source index, decoded length) in order; surviving
/// payloads/meta move to the front so the returned count
/// describes a dense prefix. Inner sockets now deliver
/// up to 32 datagrams per poll (recvmmsg), so wrappers
/// must process every meta, not just meta[0].
fn compact_recv(
    bufs: &mut [std::io::IoSliceMut<'_>],
    meta: &mut [quinn::udp::RecvMeta],
    kept: &[(usize, usize)],
) -> usize {
    for (dst, (src, len)) in kept.iter().enumerate() {
        if dst != *src {
            let (head, tail) = bufs.split_at_mut(*src);
            head[dst][..*len].copy_from_slice(&tail[0][..*len]);
            meta[dst] = meta[*src];
        }
        meta[dst].len = *len;
        meta[dst].stride = *len;
    }
    kept.len()
}

/// Hysteria2 obfs socket: salamander (sing-quic
/// hysteria2/salamander.go), optionally gecko (hysteria2/gecko.go:
/// salamander plus fragmentation of long-header packets into
/// 2-8 padded chunks with reassembly, 8s TTL).
pub struct SalamanderSocket {
    pub socket: Arc<dyn quinn::AsyncUdpSocket>,
    pub password: Vec<u8>,
    /// (min_packet_size, max_packet_size); None = salamander only.
    pub gecko: Option<(usize, usize)>,
    msg_counter: std::sync::atomic::AtomicU32,
    reassembly: std::sync::Mutex<std::collections::HashMap<(SocketAddr, u8), GeckoEntry>>,
}

struct GeckoEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    deadline: std::time::Instant,
}

impl SalamanderSocket {
    pub fn new(
        socket: Arc<dyn quinn::AsyncUdpSocket>,
        password: Vec<u8>,
        gecko: Option<(usize, usize)>,
    ) -> Self {
        Self {
            socket,
            password,
            gecko,
            msg_counter: std::sync::atomic::AtomicU32::new(0),
            reassembly: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn send_datagram(
        &self,
        destination: SocketAddr,
        ecn: Option<quinn::udp::EcnCodepoint>,
        src_ip: Option<std::net::IpAddr>,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let mut salt = [0u8; 8];
        getrandom::fill(&mut salt).map_err(|e| std::io::Error::other(e.to_string()))?;
        let datagram = salamander_encode(&self.password, &salt, payload);
        self.socket.try_send(&quinn::udp::Transmit {
            destination,
            ecn,
            contents: &datagram,
            segment_size: None,
            src_ip,
        })
    }

    fn gecko_accept(&self, addr: SocketAddr, frame: &[u8]) -> Option<Vec<u8>> {
        // gecko.go ReadFrom/acceptChunk validation.
        if frame.len() < 5 {
            return None;
        }
        let msg_id = frame[1];
        let chunk_idx = frame[2] >> 4;
        let total = frame[2] & 0x0f;
        let pad_len = u16::from_be_bytes([frame[3], frame[4]]) as usize;
        if !(2..=8).contains(&total) || chunk_idx >= total {
            return None;
        }
        let payload_start = 5 + pad_len;
        if payload_start > frame.len() {
            return None;
        }
        let payload = frame[payload_start..].to_vec();
        let mut map = self.reassembly.lock().unwrap();
        let now = std::time::Instant::now();
        map.retain(|_, e| e.deadline > now);
        let key = (addr, msg_id);
        if !map.contains_key(&key) {
            let per_source = map.keys().filter(|(a, _)| *a == addr).count();
            if per_source >= 8 {
                return None;
            }
            if map.len() >= 4096 {
                if let Some(oldest) = map.iter().min_by_key(|(_, e)| e.deadline).map(|(k, _)| *k) {
                    map.remove(&oldest);
                }
            }
            map.insert(
                key,
                GeckoEntry {
                    chunks: vec![None; total as usize],
                    received: 0,
                    deadline: now + std::time::Duration::from_secs(8),
                },
            );
        }
        let entry = map.get_mut(&key)?;
        if entry.chunks.len() != total as usize || entry.chunks[chunk_idx as usize].is_some() {
            return None;
        }
        entry.chunks[chunk_idx as usize] = Some(payload);
        entry.received += 1;
        if entry.received < entry.chunks.len() {
            return None;
        }
        let entry = map.remove(&key)?;
        Some(
            entry
                .chunks
                .into_iter()
                .flat_map(|c| c.unwrap_or_default())
                .collect(),
        )
    }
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
        // Split GSO batches back into datagrams (official writes
        // per packet).
        let segment = transmit.segment_size.unwrap_or(transmit.contents.len());
        for packet in transmit.contents.chunks(segment.max(1)) {
            match self.gecko {
                Some((min_size, max_size)) if !packet.is_empty() && packet[0] & 0x80 != 0 => {
                    // gecko.go writeFragmented.
                    let mut rand = [0u8; 8];
                    getrandom::fill(&mut rand).map_err(|e| std::io::Error::other(e.to_string()))?;
                    let chunks = 2 + (rand[0] as usize % 7);
                    let chunk_size = packet.len() / chunks;
                    let msg_id = (self
                        .msg_counter
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        + 1) as u8;
                    for i in 0..chunks {
                        let start = i * chunk_size;
                        let end = if i + 1 < chunks {
                            start + chunk_size
                        } else {
                            packet.len()
                        };
                        let chunk = &packet[start..end];
                        let base = 8 + 5 + chunk.len();
                        let lo = min_size.max(base);
                        let pad_len = if lo > max_size {
                            0
                        } else {
                            let span = max_size - lo + 1;
                            let r =
                                u16::from_le_bytes([rand[1 + (i % 6)], rand[2 + (i % 6)]]) as usize;
                            lo - base + r % span
                        };
                        let mut frame = Vec::with_capacity(5 + pad_len + chunk.len());
                        frame.push(0x80);
                        frame.push(msg_id);
                        frame.push(((i as u8) << 4) | (chunks as u8 & 0x0f));
                        frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
                        let mut pad = vec![0u8; pad_len];
                        getrandom::fill(&mut pad)
                            .map_err(|e| std::io::Error::other(e.to_string()))?;
                        frame.extend_from_slice(&pad);
                        frame.extend_from_slice(chunk);
                        self.send_datagram(
                            transmit.destination,
                            transmit.ecn,
                            transmit.src_ip,
                            &frame,
                        )?;
                    }
                }
                _ => {
                    self.send_datagram(
                        transmit.destination,
                        transmit.ecn,
                        transmit.src_ip,
                        packet,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            match self.socket.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(count)) => {
                    // Decode every datagram in the batch;
                    // undecodable/gecko-incomplete ones drop
                    // (official returns a 0-length packet,
                    // which quinn would drop anyway).
                    let mut kept: Vec<(usize, usize)> = Vec::with_capacity(count);
                    for index in 0..count {
                        let n = meta[index].len.min(bufs[index].len());
                        let Some(len) = salamander_decode(&self.password, &mut bufs[index][..n])
                        else {
                            continue;
                        };
                        if self.gecko.is_some() && len > 0 && bufs[index][0] & 0x80 != 0 {
                            let frame = bufs[index][..len].to_vec();
                            match self.gecko_accept(meta[index].addr, &frame) {
                                Some(out) if out.len() <= bufs[index].len() => {
                                    bufs[index][..out.len()].copy_from_slice(&out);
                                    kept.push((index, out.len()));
                                }
                                _ => continue,
                            }
                        } else {
                            kept.push((index, len));
                        }
                    }
                    if !kept.is_empty() {
                        return Poll::Ready(Ok(compact_recv(bufs, meta, &kept)));
                    }
                    // Whole batch dropped: receive again.
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
    fn max_transmit_segments(&self) -> usize {
        // try_send splits coalesced transmits back into
        // per-datagram obfs writes, so quinn may coalesce.
        self.socket.max_transmit_segments()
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
                Poll::Ready(Ok(count)) => {
                    let mut kept: Vec<(usize, usize)> = Vec::with_capacity(count);
                    for index in 0..count {
                        let n = meta[index].len.min(bufs[index].len());
                        if let Some(len) = xplus_decode(&self.key, &mut bufs[index][..n]) {
                            kept.push((index, len));
                        }
                    }
                    if !kept.is_empty() {
                        return Poll::Ready(Ok(compact_recv(bufs, meta, &kept)));
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
    // max_transmit_segments stays 1: try_send encodes the
    // whole transmit as one datagram, so quinn must not
    // coalesce segments into it.
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

// ---- Hysteria port hopping (sing-quic hysteria/hop.go) ----
// Destination port rotates through server_ports every
// hop_interval (default 30s upstream when unset... see
// hysteria2 hop defaults; v1 hop.go uses the same interval
// handling). Implemented as a socket wrapper rewriting the
// destination port.
//
// Source normalization (principle as in meow-rs / clash-rs
// hysteria2 port hopping, implemented independently): replies
// arrive from whichever hop port the server answered on, but
// are presented to quinn as from the canonical address it
// dialed (server IP + server_port, fixed for the life of the
// connection). Rewriting to the *current* hop port instead
// would change the peer address at every hop and force quinn
// path validation (PATH_CHALLENGE) each time; the canonical
// address never changes, so no revalidation is triggered.

#[derive(Debug)]
pub struct HopSocket {
    pub inner: Arc<dyn quinn::AsyncUdpSocket>,
    pub ports: Vec<u16>,
    /// Port quinn dialed (server_port); replies from any hop
    /// port are rewritten to this port.
    pub canonical_port: u16,
    pub interval: std::time::Duration,
    /// sing-quic hysteria/hop.go hop_interval_max: each hop
    /// waits a random interval in [interval, interval_max].
    pub interval_max: Option<std::time::Duration>,
    pub started: std::time::Instant,
    pub offset: usize,
    /// Sorted copy of `ports` for O(log n) source checks; a hop
    /// range can name thousands of ports and poll_recv runs per
    /// datagram.
    ports_sorted: Vec<u16>,
}

impl HopSocket {
    pub fn new(
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        ports: Vec<u16>,
        canonical_port: u16,
        interval: std::time::Duration,
        interval_max: Option<std::time::Duration>,
        offset: usize,
    ) -> Self {
        let mut ports_sorted = ports.clone();
        ports_sorted.sort_unstable();
        ports_sorted.dedup();
        Self {
            inner,
            ports,
            canonical_port,
            interval,
            interval_max,
            started: std::time::Instant::now(),
            offset,
            ports_sorted,
        }
    }

    fn current_port(&self) -> u16 {
        if self.ports.is_empty() {
            return 0;
        }
        let hops = if self.interval.is_zero() {
            0
        } else if let Some(max) = self.interval_max.filter(|m| *m > self.interval) {
            // Deterministic pseudo-random hop boundaries:
            // interval_i in [interval, max] from a splitmix
            // hash of (offset, i), so send/recv agree.
            let elapsed = self.started.elapsed().as_millis() as u64;
            let min_ms = self.interval.as_millis() as u64;
            let span = (max.as_millis() as u64).saturating_sub(min_ms);
            let mut acc = 0u64;
            let mut i = 0usize;
            loop {
                let mut z =
                    (self.offset as u64).wrapping_add((i as u64).wrapping_mul(0x9E3779B97F4A7C15));
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
                z ^= z >> 31;
                acc += min_ms + if span == 0 { 0 } else { z % span };
                if elapsed < acc {
                    break i;
                }
                i += 1;
                if i > 1_000_000 {
                    break i;
                }
            }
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
                // Only hop-port replies are normalized; anything
                // else keeps its real source so genuine peer
                // migration / stray packets stay visible to quinn.
                if meta.addr.port() == self.canonical_port
                    || self.ports_sorted.binary_search(&meta.addr.port()).is_ok()
                {
                    meta.addr.set_port(self.canonical_port);
                }
            }
        }
        result
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

#[cfg(test)]
mod hop_tests {
    use super::HopSocket;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    /// Inner socket that always "receives" one datagram from a
    /// fixed source port.
    #[derive(Debug)]
    struct FakeInner(std::sync::Mutex<u16>);

    impl quinn::AsyncUdpSocket for FakeInner {
        fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
            #[derive(Debug)]
            struct Poller;
            impl quinn::UdpPoller for Poller {
                fn poll_writable(
                    self: std::pin::Pin<&mut Self>,
                    _cx: &mut Context,
                ) -> Poll<std::io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
            }
            Box::pin(Poller)
        }
        fn try_send(&self, _transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
            Ok(())
        }
        fn poll_recv(
            &self,
            _cx: &mut Context,
            bufs: &mut [std::io::IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> Poll<std::io::Result<usize>> {
            bufs[0][0] = 1;
            meta[0] = quinn::udp::RecvMeta {
                addr: std::net::SocketAddr::from(([127, 0, 0, 1], *self.0.lock().unwrap())),
                len: 1,
                stride: 1,
                ecn: None,
                dst_ip: None,
            };
            Poll::Ready(Ok(1))
        }
        fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
            Ok(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        }
    }

    fn recv_port(socket: &HopSocket) -> u16 {
        let waker = futures_task_waker();
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 64];
        let mut bufs = [std::io::IoSliceMut::new(&mut buf)];
        let mut meta = [quinn::udp::RecvMeta {
            addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            len: 0,
            stride: 0,
            ecn: None,
            dst_ip: None,
        }];
        match quinn::AsyncUdpSocket::poll_recv(socket, &mut cx, &mut bufs, &mut meta) {
            Poll::Ready(Ok(1)) => meta[0].addr.port(),
            other => panic!("unexpected poll_recv: {other:?}"),
        }
    }

    fn futures_task_waker() -> std::task::Waker {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Noop(AtomicUsize);
        impl std::task::Wake for Noop {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        Arc::new(Noop(AtomicUsize::new(0))).into()
    }

    #[test]
    fn hop_replies_normalized_to_canonical_port() {
        let inner = Arc::new(FakeInner(std::sync::Mutex::new(20001)));
        let socket = HopSocket::new(
            inner.clone(),
            vec![20000, 20001, 20002],
            443,
            // Tiny interval: the current hop port cycles quickly,
            // but the presented source must stay canonical.
            std::time::Duration::from_millis(1),
            None,
            0,
        );
        for source in [20000u16, 20001, 20002, 443] {
            *inner.0.lock().unwrap() = source;
            assert_eq!(recv_port(&socket), 443, "source {source}");
            std::thread::sleep(std::time::Duration::from_millis(2));
            assert_eq!(recv_port(&socket), 443, "source {source} after hop");
        }
        // Non-hop sources are left alone.
        *inner.0.lock().unwrap() = 9999;
        assert_eq!(recv_port(&socket), 9999);
    }
}

#[cfg(test)]
mod fixed_destination_tests {
    use super::PacketConnSocket;
    use quinn::AsyncUdpSocket as _;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    #[tokio::test]
    async fn fixed_destination_keeps_domain_and_rewrites_reply_source() {
        // B-H3: a domain destination must reach the leaf
        // unresolved (remote resolution), and replies must
        // surface from the placeholder remote quinn dialed.
        let (packet, in_tx, mut out_rx) = common::channel_pair();
        let remote: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let socket = PacketConnSocket::new_fixed_destination(
            packet,
            "127.0.0.1:0".parse().unwrap(),
            common::UdpAddr::new("example.com".to_string(), 443),
            remote,
        );
        let transmit = quinn::udp::Transmit {
            destination: remote,
            ecn: None,
            contents: b"ping",
            segment_size: None,
            src_ip: None,
        };
        socket.try_send(&transmit).unwrap();
        let (dst, payload) = tokio::time::timeout(std::time::Duration::from_secs(5), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dst.host, "example.com");
        assert_eq!(dst.port, 443);
        assert_eq!(payload, b"ping");
        // Reply from the real (unknown) server IP is
        // presented as the placeholder remote.
        in_tx
            .send((
                common::UdpAddr::new("203.0.113.9".to_string(), 443),
                b"pong".to_vec(),
            ))
            .await
            .unwrap();
        let socket = Arc::new(socket);
        let mut buf = [0u8; 64];
        let mut bufs = [std::io::IoSliceMut::new(&mut buf)];
        let mut meta = [quinn::udp::RecvMeta::default()];
        let waker = std::task::Waker::noop().clone();
        let mut cx = Context::from_waker(&waker);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match socket.poll_recv(&mut cx, &mut bufs, &mut meta) {
                Poll::Ready(Ok(1)) => break,
                Poll::Ready(other) => panic!("poll_recv: {other:?}"),
                Poll::Pending => {
                    assert!(std::time::Instant::now() < deadline, "reply never arrived");
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            }
        }
        assert_eq!(meta[0].addr, remote);
        assert_eq!(&buf[..meta[0].len], b"pong");
    }
}

#[cfg(test)]
mod batch_tests {
    use super::{salamander_encode, SalamanderSocket, UdpSocketWrapper};
    use std::sync::Arc;
    use std::task::{Context, Poll};

    fn poll_batch(
        socket: &dyn quinn::AsyncUdpSocket,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> usize {
        let waker = std::task::Waker::noop().clone();
        let mut cx = Context::from_waker(&waker);
        match socket.poll_recv(&mut cx, bufs, meta) {
            Poll::Ready(Ok(count)) => count,
            other => panic!("poll_recv: {other:?}"),
        }
    }

    #[tokio::test]
    async fn connected_wrapper_preserves_datagram_boundaries() {
        use quinn::AsyncUdpSocket;

        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut sender = UdpSocketWrapper::connect(socket, peer).unwrap();
        assert_eq!(sender.socket.peer_addr().unwrap(), peer);
        assert_eq!(sender.connected_peer, Some(peer));
        // Exercise the native segmented sender even on a Mac with sendmsg_x.
        // Only Linux/Android can take the UDP_SEGMENT branch.
        sender.send_state = None;
        let other = std::net::SocketAddr::from(([127, 0, 0, 1], peer.port() ^ 1));
        let error = sender
            .try_send(&quinn::udp::Transmit {
                destination: other,
                ecn: None,
                contents: &[1],
                segment_size: None,
                src_ip: None,
            })
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        let data: Vec<u8> = (0..2407).map(|i| (i % 251) as u8).collect();
        for (contents, segment_size) in [(&data[..19], None), (&data[..], Some(1200))] {
            sender.socket.writable().await.unwrap();
            sender
                .try_send(&quinn::udp::Transmit {
                    destination: peer,
                    ecn: None,
                    contents,
                    segment_size,
                    src_ip: None,
                })
                .unwrap();
            for expected in contents.chunks(segment_size.unwrap_or(contents.len())) {
                let mut buf = [0; 2500];
                let (len, from) = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    receiver.recv_from(&mut buf),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(from, sender.local_addr().unwrap());
                assert_eq!(&buf[..len], expected);
            }
        }
    }

    #[tokio::test]
    async fn wrapper_poll_recv_drains_batch() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for index in 0..6u8 {
            // Sandboxed dev hosts may prohibit UDP sends.
            match sender.send_to(&[index; 50], target).await {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return,
                Err(error) => panic!("send_to: {error}"),
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let socket = UdpSocketWrapper::new(Arc::new(receiver));
        let mut storage = [[0u8; 2048]; 8];
        let mut bufs: Vec<std::io::IoSliceMut<'_>> = storage
            .iter_mut()
            .map(|buf| std::io::IoSliceMut::new(buf))
            .collect();
        let mut meta = [quinn::udp::RecvMeta::default(); 8];
        let count = poll_batch(&socket, &mut bufs, &mut meta);
        // One poll drains the queued burst (recvmmsg on
        // Linux/Android; the single-receive fallback
        // returns 1 and the rest stay queued).
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert_eq!(count, 6);
        } else {
            assert_eq!(count, 1);
        }
        for index in 0..count {
            assert_eq!(meta[index].len, 50);
            assert_eq!(meta[index].stride, 50);
            assert_eq!(bufs[index][..50], [index as u8; 50]);
        }
    }

    #[tokio::test]
    async fn salamander_decodes_every_datagram_in_batch() {
        // Regression: the wrapper used to decode only
        // meta[0] and silently drop the rest of a batch.
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let password = b"secret".to_vec();
        for index in 0..4u8 {
            let datagram = salamander_encode(&password, &[index; 8], &[index; 40]);
            match sender.send_to(&datagram, target).await {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return,
                Err(error) => panic!("send_to: {error}"),
            }
        }
        // One undecodable (too short) datagram in the middle
        // of the burst must drop without losing its peers.
        sender.send_to(b"tiny", target).await.unwrap();
        let datagram = salamander_encode(&password, &[9; 8], &[9; 40]);
        sender.send_to(&datagram, target).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let socket = SalamanderSocket::new(
            Arc::new(UdpSocketWrapper::new(Arc::new(receiver))),
            password,
            None,
        );
        let mut storage = [[0u8; 2048]; 8];
        let mut bufs: Vec<std::io::IoSliceMut<'_>> = storage
            .iter_mut()
            .map(|buf| std::io::IoSliceMut::new(buf))
            .collect();
        let mut meta = [quinn::udp::RecvMeta::default(); 8];
        let mut received = Vec::new();
        while received.len() < 5 {
            let count = poll_batch(&socket, &mut bufs, &mut meta);
            for index in 0..count {
                received.push(bufs[index][..meta[index].len].to_vec());
            }
        }
        assert_eq!(
            received,
            vec![
                vec![0u8; 40],
                vec![1u8; 40],
                vec![2u8; 40],
                vec![3u8; 40],
                vec![9u8; 40]
            ]
        );
    }
}

#[cfg(test)]
mod detour_queue_tests {
    use super::{PacketConnSocket, DETOUR_SEND_QUEUE};
    use quinn::AsyncUdpSocket as _;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    /// Detour packet conn whose sends block until the gate
    /// is notified, modelling a stalled proxy UDP relay.
    struct GatedPacket {
        gate: Arc<tokio::sync::Notify>,
    }

    impl common::PacketConnection for GatedPacket {
        fn send_to<'a>(
            &'a self,
            _payload: &'a [u8],
            _dst: &'a common::UdpAddr,
        ) -> common::BoxFuture<'a, Result<(), common::CoreError>> {
            Box::pin(async move {
                self.gate.notified().await;
                Ok(())
            })
        }
        fn send_batch<'a>(
            &'a self,
            _packets: &'a [(common::UdpAddr, Vec<u8>)],
        ) -> common::BoxFuture<'a, Result<(), common::CoreError>> {
            Box::pin(async move {
                self.gate.notified().await;
                Ok(())
            })
        }
        fn recv_from<'a>(
            &'a self,
        ) -> common::BoxFuture<'a, Result<(common::UdpAddr, Vec<u8>), common::CoreError>> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test]
    async fn detour_send_queue_is_bounded_and_poller_waits() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let packet: common::PacketConn = Arc::new(GatedPacket { gate: gate.clone() });
        let socket = Arc::new(PacketConnSocket::new(
            packet,
            "127.0.0.1:0".parse().unwrap(),
        ));
        let destination: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let contents = [7u8; 1200];
        let transmit = quinn::udp::Transmit {
            destination,
            ecn: None,
            contents: &contents,
            segment_size: None,
            src_ip: None,
        };
        // Fill past capacity: the send task takes at most one
        // 64-datagram batch into the blocked send_batch, so
        // WouldBlock must surface within queue + batch tries
        // instead of queueing without bound.
        let mut accepted = 0usize;
        let mut would_block = false;
        for _ in 0..(DETOUR_SEND_QUEUE + 128) {
            match socket.try_send(&transmit) {
                Ok(()) => accepted += 1,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    would_block = true;
                    break;
                }
                Err(error) => panic!("try_send: {error}"),
            }
            if accepted.is_multiple_of(64) {
                tokio::task::yield_now().await;
            }
        }
        assert!(would_block, "queue never reported WouldBlock");
        assert!(
            accepted <= DETOUR_SEND_QUEUE + 64,
            "accepted {accepted} beyond bounded queue + one batch"
        );
        // Full queue: poller stays Pending (quinn sleeps,
        // no WouldBlock spin).
        let mut poller = socket.clone().create_io_poller();
        let waker = std::task::Waker::noop().clone();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            poller.as_mut().poll_writable(&mut cx),
            Poll::Pending
        ));
        // Release the blocked batch: slots free up and the
        // poller reports writable again.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            gate.notify_waiters();
            if matches!(poller.as_mut().poll_writable(&mut cx), Poll::Ready(Ok(()))) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "poller never writable"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        socket.try_send(&transmit).unwrap();
    }
}
