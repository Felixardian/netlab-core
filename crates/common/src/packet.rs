//! Packet-connection data-plane types (Phase 1b: sunk
//! from adapter to common; adapter re-exports).

use crate::{CoreError, UdpAddr};
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// A UDP packet connection through one outbound (official
/// `net.PacketConn` from ListenPacket): send to arbitrary
/// destinations, receive with source addresses.
pub trait PacketConnection: Send + Sync {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>>;
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>>;
    /// Batch send (sing bufio PacketConn WritePacketBatch):
    /// protocol conns send datagram by datagram; the direct
    /// conn overrides with one sendmmsg (+ UDP_SEGMENT GSO
    /// unless `udp_gso: false`).
    fn send_batch<'a>(
        &'a self,
        packets: &'a [(UdpAddr, Vec<u8>)],
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            for (dst, payload) in packets {
                self.send_to(payload, dst).await?;
            }
            Ok(())
        })
    }
    /// Non-blocking receive for batch draining
    /// (packetConnectionCopy read-waiter batch): `None`
    /// when nothing is queued or the conn cannot poll
    /// without risking partial stream reads — only
    /// datagram conns (direct socket, channel) override.
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        None
    }
    /// Batch receive: wait for one datagram, then drain
    /// up to `max` already-queued ones without waiting.
    /// Default composes recv_from + try_recv_from; the
    /// direct socket conn overrides with one recvmmsg
    /// (Linux/Android) so a burst costs one syscall.
    /// Returns at least one datagram or an error.
    #[allow(clippy::type_complexity)]
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        Box::pin(async move {
            let mut batch = vec![self.recv_from().await?];
            while batch.len() < max.max(1) {
                match self.try_recv_from() {
                    Some(Ok(pair)) => batch.push(pair),
                    _ => break,
                }
            }
            Ok(batch)
        })
    }
}

/// Route-options `udp_connect` wrapper (route/conn.go
/// NewPacketConnection + sing bufio UnbindPacketConn): the
/// connection is bound to one destination — writes ignore
/// the per-packet destination and go to the bound one, and
/// replies from any other peer are dropped (a connected
/// socket's kernel filtering, reproduced for protocol
/// packet conns; a domain destination cannot be compared
/// against reply IPs, so its replies pass and are presented
/// from the bound destination, like UnbindPacketConn
/// reporting the dialed remote address).
pub struct ConnectedPacket {
    inner: PacketConn,
    destination: UdpAddr,
}

impl ConnectedPacket {
    pub fn wrap(inner: PacketConn, destination: UdpAddr) -> PacketConn {
        std::sync::Arc::new(Self { inner, destination })
    }
}

impl PacketConnection for ConnectedPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        _dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { self.inner.send_to(payload, &self.destination).await })
    }
    fn send_batch<'a>(
        &'a self,
        packets: &'a [(UdpAddr, Vec<u8>)],
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let pinned: Vec<(UdpAddr, Vec<u8>)> = packets
                .iter()
                .map(|(_, payload)| (self.destination.clone(), payload.clone()))
                .collect();
            self.inner.send_batch(&pinned).await
        })
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        loop {
            let (source, payload) = match self.inner.try_recv_from()? {
                Ok(pair) => pair,
                Err(error) => return Some(Err(error)),
            };
            match self.destination.ip() {
                Some(ip) => {
                    if source.ip() == Some(ip) && source.port == self.destination.port {
                        return Some(Ok((source, payload)));
                    }
                    continue;
                }
                None => return Some(Ok((self.destination.clone(), payload))),
            }
        }
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        Box::pin(async move {
            loop {
                let batch = self.inner.recv_batch(max).await?;
                let kept: Vec<(UdpAddr, Vec<u8>)> = batch
                    .into_iter()
                    .filter_map(|(source, payload)| match self.destination.ip() {
                        Some(ip) => (source.ip() == Some(ip)
                            && source.port == self.destination.port)
                            .then_some((source, payload)),
                        None => Some((self.destination.clone(), payload)),
                    })
                    .collect();
                if !kept.is_empty() {
                    return Ok(kept);
                }
                // Whole batch was other peers: connected
                // filtering drops it and waits again.
            }
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            loop {
                let (source, payload) = self.inner.recv_from().await?;
                match self.destination.ip() {
                    Some(ip) => {
                        if source.ip() == Some(ip) && source.port == self.destination.port {
                            return Ok((source, payload));
                        }
                        // Connected-socket filtering: other
                        // peers' datagrams never surface.
                        continue;
                    }
                    None => return Ok((self.destination.clone(), payload)),
                }
            }
        })
    }
}

pub type PacketConn = Arc<dyn PacketConnection>;

/// In-memory packet conn for host embedding/tests: packets sent
/// through it arrive on the returned receiver; replies injected
/// on the returned sender are received from it.
#[allow(clippy::type_complexity)]
pub fn channel_pair() -> (
    PacketConn,
    mpsc::Sender<(UdpAddr, Vec<u8>)>,
    mpsc::Receiver<(UdpAddr, Vec<u8>)>,
) {
    let (out_tx, out_rx) = mpsc::channel(1024);
    let (in_tx, in_rx) = mpsc::channel(1024);
    (
        Arc::new(ChannelPacket {
            tx: out_tx,
            rx: tokio::sync::Mutex::new(in_rx),
        }),
        in_tx,
        out_rx,
    )
}

pub struct ChannelPacket {
    tx: mpsc::Sender<(UdpAddr, Vec<u8>)>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(UdpAddr, Vec<u8>)>>,
}

impl PacketConnection for ChannelPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            self.tx
                .send((dst.clone(), payload.to_vec()))
                .await
                .map_err(|_| crate::msg("packet channel closed"))
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| crate::msg("packet channel closed"))
        })
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        let mut rx = self.rx.try_lock().ok()?;
        match rx.try_recv() {
            Ok(pair) => Some(Ok(pair)),
            Err(mpsc::error::TryRecvError::Empty) => None,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                Some(Err(crate::msg("packet channel closed")))
            }
        }
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let first = rx
                .recv()
                .await
                .ok_or_else(|| crate::msg("packet channel closed"))?;
            let mut batch = vec![first];
            while batch.len() < max.max(1) {
                match rx.try_recv() {
                    Ok(pair) => batch.push(pair),
                    Err(_) => break,
                }
            }
            Ok(batch)
        })
    }
}

pub enum DatagramTransport {
    Socket(Arc<UdpSocket>),
    Packet(PacketConn, UdpAddr),
}

impl DatagramTransport {
    pub async fn send(&self, payload: &[u8]) -> Result<(), CoreError> {
        match self {
            DatagramTransport::Socket(socket) => {
                socket.send(payload).await?;
                Ok(())
            }
            DatagramTransport::Packet(conn, server) => {
                Box::pin(conn.send_to(payload, server)).await
            }
        }
    }

    pub async fn recv(&self) -> Result<Vec<u8>, CoreError> {
        match self {
            DatagramTransport::Socket(socket) => {
                // Capacity only; recv_buf fills spare
                // capacity without zero-initialising 64 KiB.
                let mut buf = Vec::with_capacity(65535);
                socket.recv_buf(&mut buf).await?;
                Ok(buf)
            }
            DatagramTransport::Packet(conn, _) => Ok(Box::pin(conn.recv_from()).await?.1),
        }
    }
}

// ---- shadowsocks UDP codec ----

/// Bidirectional address translation for route/conn.go's resolved UDP
/// destination. Preserve unrelated peers on unconnected associations.
pub struct ResolvedPacket {
    inner: PacketConn,
    original: UdpAddr,
    peer: UdpAddr,
    keep_ip: bool,
}
impl ResolvedPacket {
    pub fn wrap(inner: PacketConn, original: UdpAddr, peer: UdpAddr, keep_ip: bool) -> PacketConn {
        Arc::new(Self {
            inner,
            original,
            peer,
            keep_ip,
        })
    }
    fn outgoing<'a>(&'a self, addr: &'a UdpAddr) -> &'a UdpAddr {
        if addr.port == self.original.port && addr.host.eq_ignore_ascii_case(&self.original.host) {
            &self.peer
        } else {
            addr
        }
    }
    fn incoming(&self, packet: &mut (UdpAddr, Vec<u8>)) {
        if !self.keep_ip && packet.0.port == self.peer.port && packet.0.ip() == self.peer.ip() {
            packet.0 = self.original.clone();
        }
    }
}
impl PacketConnection for ResolvedPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_to(payload, self.outgoing(dst))
    }
    fn recv_from(&self) -> BoxFuture<'_, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let mut packet = self.inner.recv_from().await?;
            self.incoming(&mut packet);
            Ok(packet)
        })
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.try_recv_from().map(|r| {
            r.map(|mut p| {
                self.incoming(&mut p);
                p
            })
        })
    }
    fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        Box::pin(async move {
            let mut packets = self.inner.recv_batch(max).await?;
            for packet in &mut packets {
                self.incoming(packet);
            }
            Ok(packets)
        })
    }
}

#[cfg(test)]
mod beta6_udp {
    use super::*;
    #[tokio::test]
    async fn resolved_address_mapping_is_per_peer_and_reversible() {
        for keep in [false, true] {
            let (inner, tx, mut rx) = channel_pair();
            let original = UdpAddr::new("end.test", 81);
            let peer = UdpAddr::new("127.0.0.1", 81);
            let other = UdpAddr::new("127.0.0.1", 82);
            let mapped = ResolvedPacket::wrap(inner, original.clone(), peer.clone(), keep);
            mapped
                .send_batch(&[(original.clone(), vec![1]), (other.clone(), vec![2])])
                .await
                .unwrap();
            assert_eq!(rx.recv().await.unwrap().0, peer);
            assert_eq!(rx.recv().await.unwrap().0, other);
            let expected = if keep { &peer } else { &original };
            tx.send((peer.clone(), vec![1])).await.unwrap();
            assert_eq!(&mapped.recv_from().await.unwrap().0, expected);
            tx.send((peer.clone(), vec![2])).await.unwrap();
            assert_eq!(&mapped.try_recv_from().unwrap().unwrap().0, expected);
            tx.send((peer.clone(), vec![3])).await.unwrap();
            tx.send((other.clone(), vec![4])).await.unwrap();
            let batch = mapped.recv_batch(2).await.unwrap();
            assert_eq!(&batch[0].0, expected);
            assert_eq!(batch[1].0, other);
        }
    }
}
