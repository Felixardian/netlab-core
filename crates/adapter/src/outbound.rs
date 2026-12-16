use crate::context::BoxFuture;
use common::{CoreError, UdpAddr};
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
                .map_err(|_| common::msg("packet channel closed"))
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| common::msg("packet channel closed"))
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
                let mut buf = vec![0u8; 65535];
                let n = socket.recv(&mut buf).await?;
                buf.truncate(n);
                Ok(buf)
            }
            DatagramTransport::Packet(conn, _) => Ok(Box::pin(conn.recv_from()).await?.1),
        }
    }
}

// ---- shadowsocks UDP codec ----
