//! Split from `realm.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- demux socket (punch_conn.go) ----

#[derive(Debug, Clone)]
pub struct PunchEvent {
    pub attempt_id: String,
    pub from: SocketAddr,
    pub packet_type: u8,
}

#[derive(Debug, Clone)]
pub struct StunEvent {
    pub message: StunMessage,
    pub address: SocketAddr,
}

/// Shared demux state: attempts registered by the server
/// puncher; STUN/punch packets are diverted from QUIC recv.
pub struct RealmDemux {
    pub(super) attempts: Mutex<HashMap<String, PunchMetadata>>,
    pub(super) punch_tx: mpsc::Sender<PunchEvent>,
    pub punch_rx: Mutex<Option<mpsc::Receiver<PunchEvent>>>,
    pub(super) stun_tx: mpsc::Sender<StunEvent>,
    pub(super) stun_rx: Mutex<Option<mpsc::Receiver<StunEvent>>>,
}

impl RealmDemux {
    pub fn new(event_buffer: usize) -> Arc<Self> {
        let (punch_tx, punch_rx) = mpsc::channel(event_buffer);
        let (stun_tx, stun_rx) = mpsc::channel(event_buffer);
        Arc::new(Self {
            attempts: Mutex::new(HashMap::new()),
            punch_tx,
            punch_rx: Mutex::new(Some(punch_rx)),
            stun_tx,
            stun_rx: Mutex::new(Some(stun_rx)),
        })
    }

    pub fn add_attempt(&self, id: &str, metadata: PunchMetadata) {
        self.attempts
            .lock()
            .unwrap()
            .insert(id.to_string(), metadata);
    }

    pub fn remove_attempt(&self, id: &str) {
        self.attempts.lock().unwrap().remove(id);
    }

    /// True when the packet was diverted (STUN or punch).
    pub(super) fn divert(&self, data: &[u8], from: SocketAddr) -> bool {
        if stun_is_message(data) {
            if let Ok(message) = stun_decode(data) {
                let _ = self.stun_tx.try_send(StunEvent {
                    message,
                    address: from,
                });
            }
            return true;
        }
        let attempts = self.attempts.lock().unwrap();
        if attempts.is_empty() {
            return false;
        }
        for (attempt_id, metadata) in attempts.iter() {
            if let Ok(packet_type) = decode_punch_packet(data, metadata) {
                let _ = self.punch_tx.try_send(PunchEvent {
                    attempt_id: attempt_id.clone(),
                    from,
                    packet_type,
                });
                return true;
            }
        }
        false
    }
}

/// QUIC socket wrapper diverting STUN/punch packets to the
/// demux (server side: raw -> demux -> obfs -> QUIC).
pub struct RealmSocket {
    pub inner: Arc<dyn quinn::AsyncUdpSocket>,
    pub demux: Arc<RealmDemux>,
}

impl std::fmt::Debug for RealmSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmSocket").finish()
    }
}

impl quinn::AsyncUdpSocket for RealmSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.inner.try_send(transmit)
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(count)) => {
                    // Inner sockets deliver a batch (recvmmsg);
                    // divert STUN/punch datagrams wherever
                    // they sit in it and compact the rest to
                    // a dense prefix.
                    let mut kept = 0usize;
                    for index in 0..count {
                        let len = meta[index].len.min(bufs[index].len());
                        if self.demux.divert(&bufs[index][..len], meta[index].addr) {
                            continue;
                        }
                        if kept != index {
                            let (head, tail) = bufs.split_at_mut(index);
                            head[kept][..len].copy_from_slice(&tail[0][..len]);
                            meta[kept] = meta[index];
                        }
                        kept += 1;
                    }
                    if kept > 0 {
                        return Poll::Ready(Ok(kept));
                    }
                    // Whole batch diverted: receive again.
                }
                other => return other,
            }
        }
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
