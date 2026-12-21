use common::{socks_udp_encode, UdpAddr};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    Outbound(String),
    /// Rule action reject with its effective method (flood
    /// protection already applied by the engine). Packet inbounds
    /// (tun) answer per method; stream inbounds just close.
    Reject {
        method: option::RejectMethod,
        no_drop: bool,
    },
    HijackDns,
}

impl RouteDecision {
    pub fn reject_default() -> Self {
        RouteDecision::Reject {
            method: option::RejectMethod::Default,
            no_drop: false,
        }
    }

    pub fn is_reject(&self) -> bool {
        matches!(self, RouteDecision::Reject { .. })
    }
}

/// A matched sniff rule action (route/route.go actionSniff):
/// the inbound peeks the stream, fills protocol/domain metadata,
/// then re-walks rules after `rule_index`.
#[derive(Debug, Clone)]
pub struct SniffRequest {
    pub rule_index: usize,
    pub sniffers: Vec<String>,
    pub timeout: std::time::Duration,
}

/// A matched resolve rule action (route/rule/rule_action.go
/// RouteActionResolve): the inbound resolves the destination
/// domain, fills response_ips (CacheIPs) for later ip matching,
/// and re-walks rules after `rule_index`. `match_only` keeps the
/// domain as dial destination; otherwise resolved addresses
/// become the dial destination (DestinationAddresses).
#[derive(Debug, Clone)]
pub struct ResolveRequest {
    pub rule_index: usize,
    pub server: Option<String>,
    pub timeout: std::time::Duration,
    pub strategy: Option<String>,
    pub match_only: bool,
}

/// Result of walking route rules: either a terminal decision
/// (with any route-options override collected on the way), or a
/// pending sniff action.
#[derive(Debug, Clone)]
pub struct RoutePlan {
    pub decision: Option<RouteDecision>,
    pub override_address: Option<String>,
    pub override_port: u16,
    pub sniff: Option<SniffRequest>,
    pub resolve: Option<ResolveRequest>,
    /// Merged RawRouteOptionsActionOptions from every matched
    /// route/route-options/bypass action (route/route.go
    /// matchRule metadata assignments).
    pub options: option::RouteOptionsFields,
    /// A bypass action without outbound matched: normal matching
    /// continued to a terminal decision (official matchRule).
    /// TUN pre-match returns PreMatchBypass at that rule instead
    /// (see `bypass_rule`); L4 callers ignore it.
    pub bypass: bool,
    /// First bypass-without-outbound rule matched in this walk
    /// (route PreMatch returns bypass there; matchRule skips it).
    pub bypass_rule: Option<usize>,
    /// Terminal decision came from a bypass action with an
    /// outbound (pre-match: flow if eligible, else bypass).
    pub bypass_outbound: bool,
    /// Index of the route rule that produced the terminal
    /// decision (trafficcontrol TrackerMetadata.Rule); None
    /// for the final/default outbound.
    pub matched_rule: Option<usize>,
}

impl RoutePlan {
    pub fn terminal(decision: RouteDecision) -> Self {
        Self {
            decision: Some(decision),
            override_address: None,
            override_port: 0,
            sniff: None,
            resolve: None,
            options: Default::default(),
            bypass: false,
            bypass_rule: None,
            bypass_outbound: false,
            matched_rule: None,
        }
    }
    /// Apply collected override to a target (route-options /
    /// route action override_address/override_port).
    pub fn apply_override(&self, target: &mut common::Target) {
        if let Some(address) = &self.override_address {
            target.host = address.clone();
        }
        if self.override_port != 0 {
            target.port = self.override_port;
        }
        // Route-options metadata for dialer/UDP/TLS layers.
        let options = &self.options;
        if options.network_strategy.is_some() {
            target.meta.route_network_strategy = options.network_strategy.clone();
        }
        if options.fallback_delay.is_some() {
            target.meta.route_fallback_delay = options.fallback_delay;
        }
        target.meta.udp_disable_domain_unmapping |= options.udp_disable_domain_unmapping;
        target.meta.udp_connect |= options.udp_connect;
        if options.udp_timeout.is_some() {
            target.meta.udp_timeout = options.udp_timeout;
        }
        if options.tls_fragment {
            target.meta.tls_fragment = true;
            if options.tls_fragment_fallback_delay.is_some() {
                target.meta.tls_fragment_fallback_delay = options.tls_fragment_fallback_delay;
            }
        }
        target.meta.tls_record_fragment |= options.tls_record_fragment;
        if options.tls_spoof.is_some() {
            target.meta.tls_spoof = options.tls_spoof.clone();
            target.meta.tls_spoof_method = options.tls_spoof_method.clone();
        }
    }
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
#[derive(Clone)]
pub enum ReplySink {
    Socks {
        socket: Arc<UdpSocket>,
        client: SocketAddr,
        /// Inbound `udp_gso` resolved through
        /// common/udpgso Disabled (listener_udp.go
        /// udpPacketConn): false batches replies with
        /// UDP_SEGMENT, true plain sendmmsg.
        disable_gso: bool,
    },
    Tun {
        host_tx: mpsc::Sender<Vec<u8>>,
        client: (IpAddr, u16),
    },
    Channel(mpsc::Sender<(UdpAddr, Vec<u8>)>),
    /// Dispatcher-owned return path (accepted TUN UDP): the
    /// callback applies NAT filtering/unmapping and packet
    /// synthesis in the flow dispatcher.
    Callback(std::sync::Arc<dyn Fn(UdpAddr, Vec<u8>) + Send + Sync>),
}

impl ReplySink {
    pub async fn deliver(&self, source: &UdpAddr, payload: &[u8]) {
        match self {
            ReplySink::Socks { socket, client, .. } => {
                let _ = socket
                    .send_to(&socks_udp_encode(source, payload), client)
                    .await;
            }
            ReplySink::Tun { host_tx, client } => {
                if let Some(src_ip) = source.ip() {
                    let packet =
                        common::build_udp_packet(src_ip, source.port, client.0, client.1, payload);
                    if !packet.is_empty() {
                        let _ = host_tx.try_send(packet);
                    }
                }
            }
            ReplySink::Channel(tx) => {
                let _ = tx.send((source.clone(), payload.to_vec())).await;
            }
            ReplySink::Callback(callback) => {
                callback(source.clone(), payload.to_vec());
            }
        }
    }

    /// Batch reply delivery (packetConnectionCopy batch
    /// drain): the SOCKS relay socket sends one sendmmsg,
    /// GSO-coalesced unless the inbound set `udp_gso:
    /// false`; other sinks deliver per packet.
    pub async fn deliver_batch(&self, packets: &[(UdpAddr, Vec<u8>)]) {
        match self {
            ReplySink::Socks {
                socket,
                client,
                disable_gso,
            } if packets.len() > 1 => {
                let encoded: Vec<Vec<u8>> = packets
                    .iter()
                    .map(|(source, payload)| socks_udp_encode(source, payload))
                    .collect();
                let batch: Vec<(SocketAddr, &[u8])> = encoded
                    .iter()
                    .map(|packet| (*client, packet.as_slice()))
                    .collect();
                let _ = common::send_udp_batch(socket, &batch, *disable_gso).await;
            }
            _ => {
                for (source, payload) in packets {
                    self.deliver(source, payload).await;
                }
            }
        }
    }
}
