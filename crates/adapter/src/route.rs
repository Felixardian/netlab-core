use common::{socks_udp_encode, UdpAddr};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    Outbound(String),
    Reject,
    HijackDns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NatBehavior {
    #[default]
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
}

impl NatBehavior {
    pub fn parse(value: &str) -> Self {
        match value {
            "address_dependent" => Self::AddressDependent,
            "address_and_port_dependent" => Self::AddressAndPortDependent,
            _ => Self::EndpointIndependent,
        }
    }
}

/// Where session replies go back to the client.
pub enum ReplySink {
    Socks {
        socket: Arc<UdpSocket>,
        client: SocketAddr,
    },
    Tun {
        host_tx: mpsc::Sender<Vec<u8>>,
        client: (IpAddr, u16),
    },
    Channel(mpsc::Sender<(UdpAddr, Vec<u8>)>),
}

impl ReplySink {
    pub async fn deliver(&self, source: &UdpAddr, payload: &[u8]) {
        match self {
            ReplySink::Socks { socket, client } => {
                let _ = socket
                    .send_to(&socks_udp_encode(source, payload), client)
                    .await;
            }
            ReplySink::Tun { host_tx, client } => {
                if let Some(src_ip) = source.ip() {
                    let packet =
                        common::build_udp_packet(src_ip, source.port, client.0, client.1, payload);
                    let _ = host_tx.try_send(packet);
                }
            }
            ReplySink::Channel(tx) => {
                let _ = tx.send((source.clone(), payload.to_vec())).await;
            }
        }
    }
}
