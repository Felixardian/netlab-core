//! WireGuard endpoint: outbound-graph node with userspace stack.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Fields: `option/wireguard.go` (`WireGuardEndpointOptions`,
//!   `WireGuardPeer`: peer endpoint is `address`+`port`).
//! - Construction: `protocol/wireguard/endpoint.go` (`NewEndpoint`:
//!   `listen_port` conflicts with `detour`, UDP timeout default,
//!   domain peer resolution through the DNS router, endpoint is an
//!   outbound for tcp/udp/icmp; `DialContext`/`ListenPacket`:
//!   domain destinations resolved first, "WireGuard is not ready
//!   yet" before start; `PreferredAddress`: allowed-IPs lookup).
//! - Device setup: `transport/wireguard/endpoint.go` (`NewEndpoint`:
//!   missing private key, base64 key decoding, missing allowed ips,
//!   reserved must be 3 bytes, MTU default 1408) and
//!   `transport/wireguard/client_bind.go` (reserved bytes patched
//!   into header bytes 1..4 at the bind layer, cleared on receive).
//!
//! Noise IK handshake + transport data plane choice: `gotatun`
//! 0.11 (Mullvad's WireGuard implementation, MPL-2.0, MSRV 1.95;
//! only its `noise::Tunn` state machine is used, no device/TUN
//! code, aws-lc-rs crypto backend). Unlike boringtun's single
//! `decapsulate`, gotatun splits the receive path and the caller
//! owns each step: `RateLimiter::verify_packet` (handshake MAC1
//! verification, per-source-IP rate limiting, cookie replies
//! under load), then `Tunn::handle_incoming_packet` (dispatch by
//! packet type), then draining `Tunn::get_queued_packets` once a
//! session exists, and finally validating the inner IP packet
//! (`Packet::try_into_ipvx`: version/header/total-length checks,
//! padding trimmed) plus cryptokey routing against allowed_ips.
//! One `IndexTable` and one `RateLimiter` are shared by all peers
//! (device semantics, as in wireguard-go). Inner TCP/UDP runs
//! over the generic endpoint stack (`crate::stack`, own TCP
//! engine since sing-tun 1:1 batch 3); this module owns only
//! the gotatun transport loop (encapsulate/decapsulate,
//! cryptokey routing, roaming, timers).
//!
//! Explicit deviations / unimplemented (error, never silent):
//! - `system: true` (OS interface + host routes) is
//!   unimplemented and errors at start; `name` alone is
//!   accepted (no-op without a system interface, as official).
//! - `on_demand: true` runs the OnDemandController
//!   (adapter/endpoint/on_demand.go): dial/listen hold
//!   activity leases, suspension stops peer timers and
//!   encapsulation (device Down analog), inbound packets
//!   wake it (WakeForPacket). No reference manager drives
//!   keep-idle false yet, so it stays referenced by default,
//!   as official before unreferencing.
//! - `tcp_congestion_control` reno/cubic/bbr select the own
//!   TCP engine controller on inner sockets ("" = cubic);
//!   `gso` only reaches the system device upstream
//!   (device_system.go tun Options.GSO; protocol/wireguard
//!   defaults it to `system`), so userspace `gso: true` is
//!   the same no-op as official.
//! - `inner_domain_resolver` is honored by the engine when
//!   dialing through the endpoint (see engine dial_endpoint).
//! - Empty `address` is accepted (server-only peers); dialing
//!   out then fails explicitly for lack of a local address.
//! - Unsolicited inbound flows from peers are routed into the
//!   engine (official `JudgeFlow`/`NewConnectionEx` handler path,
//!   protocol/wireguard/endpoint.go): TCP accepted on any inner
//!   destination and dialed through route rules with the endpoint
//!   tag as inbound (own tunnel address rewritten to loopback,
//!   adapter.JudgeHostFlow), UDP forwarded through the engine NAT
//!   with the configured `udp_mapping`/`udp_filtering` behaviors.
//!   Inbound UDP to a registered (or mapped) local port is
//!   delivered first, subject to the filtering behavior.
//! - ICMP from peers: echo to the tunnel address is answered
//!   by the generic stack, other echo is routed through the
//!   engine; ICMP dialing out is not exposed by the engine.
//! - Peer endpoint roaming: the last authenticated source address
//!   wins (wireguard-go semantics); domain peers re-resolve every
//!   30s in the background (official re-resolves on bind update)
//!   and an initial resolution failure no longer fails start.
//! - `workers` is accepted and ignored (parallelism hint only).

use crate::on_demand::{OnDemandController, OnDemandLease};
use crate::stack::{nat_behavior, start_stack, Forwarder, StackHandle, StackOptions};
use adapter::{DialContext, FlowPort, PacketConn};
use bytes::BytesMut;
use common::UdpAddr;
use common::{msg, BoxStream, CoreError};
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{PresharedKey, Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519::{PublicKey, StaticSecret};
use option::WireGuardOptions;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const DEFAULT_MTU: u32 = 1408; // transport/wireguard/endpoint.go
/// Handshake packets per source IP per second before cookie
/// replies are required (gotatun device-layer magnitude;
/// wireguard-go likewise only demands cookies under load).
const HANDSHAKE_RATE_LIMIT: u64 = 100;

/// Destination IP of an inner packet (cryptokey routing key).
fn dst_address(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        6 if packet.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        _ => None,
    }
}

fn wg_bytes(kind: WgKind) -> Vec<u8> {
    Packet::from(kind).as_ref().to_vec()
}

fn key32(s: &str) -> Option<[u8; 32]> {
    option::base64_decode_strict(s)?.try_into().ok()
}

/// (network, bits, is_v6) prefix match, longest-prefix wins.
fn prefix_match(prefix: &(u128, u32, bool), ip: IpAddr) -> bool {
    let (net, bits, is_v6) = *prefix;
    let (addr, total) = match ip {
        IpAddr::V4(v4) if !is_v6 => (u32::from(v4) as u128, 32),
        IpAddr::V6(v6) if is_v6 => (u128::from(v6), 128),
        _ => return false,
    };
    if bits == 0 {
        return true;
    }
    let shift = total - bits;
    (addr >> shift) == (net >> shift)
}

struct Peer {
    tunn: Tunn,
    allowed_ips: Vec<(u128, u32, bool)>,
    reserved: [u8; 3],
    /// Current endpoint (configured, or roamed). None = inbound-only
    /// peer that has not contacted us yet.
    endpoint: Option<SocketAddr>,
    /// Detour packet connection (per peer), when detour is set.
    detour_conn: Option<Arc<PacketConn>>,
    endpoint_addr: Option<UdpAddr>,
}

enum Cmd {
    Datagram {
        peer: usize,
        src: Option<SocketAddr>,
        data: Vec<u8>,
    },
    UpdatePeerEndpoint {
        peer: usize,
        endpoint: SocketAddr,
    },
}

pub struct WgEndpoint {
    tag: String,
    handle: Arc<StackHandle>,
    addresses: Vec<IpAddr>,
    allowed_ips: Vec<(u128, u32, bool)>,
    on_demand: Arc<OnDemandController>,
}

/// Stream holding an on-demand activity lease for its
/// lifetime (official WrapConn).
struct LeaseStream {
    inner: BoxStream,
    _lease: OnDemandLease,
}

impl tokio::io::AsyncRead for LeaseStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for LeaseStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Packet conn holding an on-demand activity lease
/// (official WrapPacketConn).
struct LeasePacketConn {
    inner: PacketConn,
    _lease: OnDemandLease,
}

impl adapter::PacketConnection for LeasePacketConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_to(payload, dst)
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.recv_from()
    }
}

impl WgEndpoint {
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    pub async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        if !self
            .allowed_ips
            .iter()
            .any(|prefix| prefix_match(prefix, dst.ip()))
        {
            return Err(msg(format!(
                "wireguard endpoint {}: no peer allowed_ips covers {dst}",
                self.tag
            )));
        }
        let lease = self
            .on_demand
            .acquire()
            .ok_or_else(|| msg(format!("wireguard endpoint {}: closed", self.tag)))?;
        let stream = self.handle.dial_tcp(dst).await?;
        if self.on_demand.enabled() {
            Ok(Box::pin(LeaseStream {
                inner: stream,
                _lease: lease,
            }))
        } else {
            Ok(stream)
        }
    }

    /// Reference-manager keep-idle policy (official
    /// SetKeepIdleConnections).
    pub fn set_keep_idle_connections(&self, keep: bool) {
        self.on_demand.set_keep_idle_connections(keep);
    }

    /// UDP packet connection through the endpoint (generic
    /// stack NAT registration).
    pub async fn listen_packet(&self) -> Result<PacketConn, CoreError> {
        let lease = self
            .on_demand
            .acquire()
            .ok_or_else(|| msg(format!("wireguard endpoint {}: closed", self.tag)))?;
        let conn = self.handle.listen_packet().await?;
        if self.on_demand.enabled() {
            Ok(Arc::new(LeasePacketConn {
                inner: conn,
                _lease: lease,
            }))
        } else {
            Ok(conn)
        }
    }
}

impl adapter::Endpoint for WgEndpoint {
    fn dial_tcp<'a>(
        &'a self,
        dst: std::net::SocketAddr,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move { WgEndpoint::dial_tcp(self, dst).await })
    }
    fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move { WgEndpoint::listen_packet(self).await })
    }
    fn flow_port(&self) -> Option<Arc<dyn FlowPort>> {
        self.handle.flow_port()
    }
    fn local_addresses(&self) -> Vec<IpAddr> {
        self.addresses.clone()
    }
}

pub async fn start_endpoint(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: WireGuardOptions,
) -> Result<Arc<WgEndpoint>, CoreError> {
    if options.system {
        return Err(msg(format!(
            "wireguard endpoint {tag}: unimplemented fields: system"
        )));
    }
    // on_demand controller (protocol/wireguard/endpoint.go):
    // suspend = device Down (timers/encapsulation stop),
    // resume = device Up.
    let suspended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let on_demand = {
        let suspend_flag = suspended.clone();
        let resume_flag = suspended.clone();
        OnDemandController::new(
            options.on_demand,
            move || {
                suspend_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                true
            },
            move || {
                resume_flag.store(false, std::sync::atomic::Ordering::SeqCst);
            },
        )
    };
    let private_key = key32(&options.private_key)
        .ok_or_else(|| msg(format!("wireguard endpoint {tag}: invalid private key")))?;
    let mtu = if options.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.mtu
    } as usize;

    // Resolve peer endpoints (protocol/wireguard/endpoint.go:
    // domain peers resolve through the DNS router/detour resolver).
    // Session indices and handshake rate limiting are device-wide,
    // shared across peers (wireguard-go device semantics).
    let index_table = IndexTable::from_os_rng();
    let own_public = PublicKey::from(&StaticSecret::from(private_key));
    let rate_limiter = Arc::new(RateLimiter::new(&own_public, HANDSHAKE_RATE_LIMIT));
    let mut peers: Vec<Peer> = Vec::new();
    // Domain peers to re-resolve in the background:
    // (peer index, address, port).
    let mut domain_peers: Vec<(usize, String, u16)> = Vec::new();
    for (index, peer) in options.peers.iter().enumerate() {
        let public_key = key32(&peer.public_key).ok_or_else(|| {
            msg(format!(
                "wireguard endpoint {tag}: invalid public key for peer {index}"
            ))
        })?;
        let preshared = if peer.pre_shared_key.is_empty() {
            None
        } else {
            Some(key32(&peer.pre_shared_key).ok_or_else(|| {
                msg(format!(
                    "wireguard endpoint {tag}: invalid pre shared key for peer {index}"
                ))
            })?)
        };
        let keepalive = if peer.persistent_keepalive_interval == 0 {
            None
        } else {
            Some(peer.persistent_keepalive_interval)
        };
        let tunn = Tunn::new(
            StaticSecret::from(private_key),
            PublicKey::from(public_key),
            preshared.map(PresharedKey::new),
            keepalive,
            index_table.clone(),
            rate_limiter.clone(),
        );
        let mut reserved = [0u8; 3];
        if peer.reserved.len() == 3 {
            reserved.copy_from_slice(&peer.reserved);
        }
        let (endpoint, endpoint_addr) = if peer.address.is_empty() {
            (None, None)
        } else if let Ok(ip) = peer.address.parse::<IpAddr>() {
            (
                Some(SocketAddr::new(ip, peer.port)),
                Some(UdpAddr::new(peer.address.clone(), peer.port)),
            )
        } else {
            // Domain peer: initial failure is not fatal; the
            // background re-resolution fills the endpoint in
            // (official bind update re-resolves domain peers).
            domain_peers.push((index, peer.address.clone(), peer.port));
            let resolver = options.domain_resolver.as_ref();
            let ips = engine
                .resolve_domain(
                    &peer.address,
                    resolver.and_then(|r| r.server_tag()),
                    resolver.and_then(|r| r.strategy.as_deref()),
                    &tag,
                    false,
                )
                .await
                .unwrap_or_default();
            (
                ips.first().map(|ip| SocketAddr::new(*ip, peer.port)),
                Some(UdpAddr::new(peer.address.clone(), peer.port)),
            )
        };
        peers.push(Peer {
            tunn,
            allowed_ips: peer
                .allowed_ips
                .iter()
                .filter_map(|p| option::parse_cidr(p))
                .collect(),
            reserved,
            endpoint,
            detour_conn: None,
            endpoint_addr,
        });
    }

    // Transport: detour packet connections, or one UDP socket bound
    // to listen_port (0 = ephemeral).
    let socket = if let Some(detour) = &options.detour {
        let leaf = engine.resolve_group_network(detour, 0, "udp")?;
        for peer in peers.iter_mut() {
            let Some(addr) = peer.endpoint_addr.clone() else {
                return Err(msg(format!(
                    "wireguard endpoint {tag}: detour requires peer address"
                )));
            };
            let conn = Box::pin(engine.listen_packet_leaf(&leaf, &addr, &tag, 0)).await?;
            peer.detour_conn = Some(Arc::new(conn));
        }
        None
    } else {
        let v6 = peers
            .iter()
            .any(|p| p.endpoint.is_some_and(|e| e.is_ipv6()))
            || options.address.iter().any(|a| a.contains(':'));
        let bind: SocketAddr = if v6 {
            format!("[::]:{}", options.listen_port).parse().unwrap()
        } else {
            format!("0.0.0.0:{}", options.listen_port).parse().unwrap()
        };
        Some(Arc::new(common::bind_udp(bind).await?))
    };

    let addresses: Vec<IpAddr> = options
        .address
        .iter()
        .filter_map(|p| p.split_once('/').and_then(|(a, _)| a.parse().ok()))
        .collect();
    let udp_timeout = options
        .udp_timeout
        .as_deref()
        .and_then(option::parse_duration)
        .unwrap_or(std::time::Duration::from_secs(5 * 60));
    let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>(1024);
    if options.detour.is_none() {
        for (index, address, port) in domain_peers {
            let engine = engine.clone();
            let cmd_tx = cmd_tx.clone();
            let tag = tag.clone();
            let resolver = options.domain_resolver.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    let ips = engine
                        .resolve_domain(
                            &address,
                            resolver.as_ref().and_then(|r| r.server_tag()),
                            resolver.as_ref().and_then(|r| r.strategy.as_deref()),
                            &tag,
                            false,
                        )
                        .await
                        .unwrap_or_default();
                    if let Some(ip) = ips.first() {
                        if cmd_tx
                            .send(Cmd::UpdatePeerEndpoint {
                                peer: index,
                                endpoint: SocketAddr::new(*ip, port),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            });
        }
    }
    // Detour receive pumps feed datagrams into the transport task.
    for (index, peer) in peers.iter().enumerate() {
        if let Some(conn) = &peer.detour_conn {
            let conn = conn.clone();
            let cmd_tx = cmd_tx.clone();
            tokio::spawn(async move {
                while let Ok((src, data)) = conn.recv_from().await {
                    let src = src
                        .host
                        .parse::<IpAddr>()
                        .ok()
                        .map(|ip| SocketAddr::new(ip, src.port));
                    if cmd_tx
                        .send(Cmd::Datagram {
                            peer: index,
                            src,
                            data,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    }
    // Generic endpoint stack (own TCP engine + UDP NAT +
    // server forwarder); inner packets to encapsulate arrive
    // on packet_out, decapsulated packets go to inner_tx
    // (the stack offers them to dispatcher return paths
    // before the inner stack/forwarder).
    let prefixes: Vec<(IpAddr, u8)> = options
        .address
        .iter()
        .filter_map(|prefix| {
            let (addr, bits) = prefix.split_once('/')?;
            Some((addr.parse().ok()?, bits.parse().ok()?))
        })
        .collect();
    let allowed_ips: Vec<(u128, u32, bool)> = peers
        .iter()
        .flat_map(|peer| peer.allowed_ips.iter().copied())
        .collect();
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        prefixes,
        mtu,
        udp_timeout,
        Some(Forwarder {
            engine: engine.clone(),
            inbound: tag.clone(),
            udp_timeout,
            udp_nat_max: options.udp_nat_max,
            udp_mapping: nat_behavior(&options.udp_mapping),
            udp_filtering: nat_behavior(&options.udp_filtering),
        }),
        packet_out_tx,
        StackOptions {
            tcp_congestion_control: options.tcp_congestion_control.clone(),
            udp_mapping: options.udp_mapping.clone(),
            udp_filtering: options.udp_filtering.clone(),
        },
    );
    // gotatun transport loop on a dedicated thread.
    let on_demand_transport = on_demand.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("wireguard runtime");
        runtime.block_on(run_transport(
            peers,
            rate_limiter,
            socket,
            mtu,
            cmd_rx,
            packet_out_rx,
            inner_tx,
            suspended,
            on_demand_transport,
        ));
    });
    Ok(Arc::new(WgEndpoint {
        tag,
        handle,
        addresses,
        allowed_ips,
        on_demand,
    }))
}

struct Stack {
    peers: Vec<Peer>,
    rate_limiter: Arc<RateLimiter>,
    socket: Option<Arc<UdpSocket>>,
    mtu: usize,
}

impl Stack {
    fn peer_for(&self, dst: IpAddr) -> Option<usize> {
        let mut best: Option<(u32, usize)> = None;
        for (index, peer) in self.peers.iter().enumerate() {
            for prefix in &peer.allowed_ips {
                if prefix_match(prefix, dst) && best.is_none_or(|(bits, _)| prefix.1 >= bits) {
                    best = Some((prefix.1, index));
                }
            }
        }
        best.map(|(_, index)| index)
    }

    async fn send_datagram(&self, peer_index: usize, data: Vec<u8>) {
        self.send_datagram_to(peer_index, data, None).await;
    }

    /// Send one outer datagram; `dst_override` addresses a source
    /// that is not (yet) the peer endpoint (cookie replies).
    async fn send_datagram_to(
        &self,
        peer_index: usize,
        mut data: Vec<u8>,
        dst_override: Option<SocketAddr>,
    ) {
        let peer = &self.peers[peer_index];
        // client_bind.go: reserved bytes patched at the bind layer.
        if peer.reserved != [0; 3] && data.len() > 3 {
            data[1..4].copy_from_slice(&peer.reserved);
        }
        if let Some(conn) = &peer.detour_conn {
            if let Some(addr) = &peer.endpoint_addr {
                let _ = conn.send_to(&data, addr).await;
            }
        } else if let (Some(socket), Some(endpoint)) =
            (&self.socket, dst_override.or(peer.endpoint))
        {
            let _ = socket.send_to(&data, endpoint).await;
        }
    }

    fn mtu_u16(&self) -> u16 {
        u16::try_from(self.mtu).unwrap_or(u16::MAX)
    }

    /// Encapsulate one inner IP packet towards its peer
    /// (cryptokey routing by allowed_ips longest prefix).
    async fn encapsulate(&mut self, packet: &[u8]) {
        let Some(dst) = dst_address(packet) else {
            return;
        };
        let Some(index) = self.peer_for(dst) else {
            return; // no peer: dropped, as in wireguard-go routing
        };
        if packet.len() > self.mtu {
            return;
        }
        // No session yet: gotatun queues the packet and returns a
        // handshake initiation (or None if one is in flight); the
        // queue is drained when the session is established.
        let mtu = self.mtu_u16();
        let out = self.peers[index]
            .tunn
            .handle_outgoing_packet(Packet::from_bytes(BytesMut::from(packet)), || mtu);
        if let Some(kind) = out {
            self.send_datagram(index, wg_bytes(kind)).await;
        }
    }

    /// Send packets queued while no session existed.
    async fn drain_queued(&mut self, peer_index: usize) {
        let mtu = self.mtu_u16();
        let queued: Vec<Vec<u8>> = self.peers[peer_index]
            .tunn
            .get_queued_packets(|| mtu)
            .map(wg_bytes)
            .collect();
        for data in queued {
            self.send_datagram(peer_index, data).await;
        }
    }

    fn roam(&mut self, peer_index: usize, src: Option<SocketAddr>) {
        // Roaming: the last authenticated source wins
        // (wireguard-go); detour peers keep their configured path.
        if let Some(src) = src {
            if self.peers[peer_index].detour_conn.is_none() {
                self.peers[peer_index].endpoint = Some(src);
            }
        }
    }

    /// Decapsulate one outer datagram; returns inner packets and
    /// whether this peer consumed the datagram (false lets the
    /// caller try the next candidate peer).
    async fn decapsulate(
        &mut self,
        peer_index: usize,
        src: Option<SocketAddr>,
        mut data: Vec<u8>,
    ) -> (Vec<Vec<u8>>, bool) {
        if self.peers[peer_index].reserved != [0; 3] && data.len() > 3 {
            data[1..4].copy_from_slice(&[0, 0, 0]);
        }
        // Step 1: verify handshake MACs and apply rate limiting.
        // Detour datagrams may lack a source address; fall back to
        // the configured endpoint (or unspecified) so the cookie
        // binding stays consistent across retries. Note the
        // per-IP counter is charged once per candidate peer tried,
        // so unknown-source handshakes to a multi-peer endpoint
        // hit the cookie threshold sooner, never later.
        let verify_src = src
            .or(self.peers[peer_index].endpoint)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let kind = match self
            .rate_limiter
            .verify_packet(verify_src, Packet::from_bytes(BytesMut::from(&data[..])))
        {
            Ok(kind) => kind,
            Err(TunnResult::WriteToNetwork(cookie_reply)) => {
                // Under load and no valid cookie: reply to the
                // source. MAC1 alone does not authenticate the
                // peer, so this must not roam the endpoint.
                self.send_datagram_to(peer_index, wg_bytes(cookie_reply), src)
                    .await;
                return (Vec::new(), true);
            }
            Err(TunnResult::Err(e)) => {
                eprintln!("wireguard verify error from {src:?}: {e:?}");
                return (Vec::new(), false);
            }
            Err(_) => return (Vec::new(), false),
        };
        // Step 2: dispatch by packet type.
        match self.peers[peer_index].tunn.handle_incoming_packet(kind) {
            TunnResult::WriteToNetwork(out) => {
                let out = wg_bytes(out);
                if std::env::var_os("SINGBOX_WG_DEBUG").is_some() {
                    eprintln!("wg write-to-network {} bytes", out.len());
                }
                self.roam(peer_index, src);
                self.send_datagram(peer_index, out).await;
                // Step 3: a session may now exist; flush the queue.
                self.drain_queued(peer_index).await;
                (Vec::new(), true)
            }
            TunnResult::WriteToTunnel(packet) => {
                if packet.as_ref().is_empty() {
                    // Authenticated keepalive: roam, nothing inner.
                    self.roam(peer_index, src);
                    return (Vec::new(), true);
                }
                // Step 4: validate the inner IP packet (version,
                // header and total length; padding trimmed), then
                // cryptokey routing against allowed_ips.
                let validated = packet.try_into_ipvx().ok().and_then(|either| {
                    if either.is_left() {
                        let packet = either.left()?;
                        let src_ip = IpAddr::V4(packet.header.source());
                        Some((src_ip, packet.into_bytes().as_ref().to_vec()))
                    } else {
                        let packet = either.right()?;
                        let src_ip = IpAddr::V6(packet.header.source());
                        Some((src_ip, packet.into_bytes().as_ref().to_vec()))
                    }
                });
                let Some((src_ip, inner)) = validated else {
                    if std::env::var_os("SINGBOX_WG_DEBUG").is_some() {
                        eprintln!("wg dropping invalid inner packet from {src:?}");
                    }
                    return (Vec::new(), true);
                };
                if std::env::var_os("SINGBOX_WG_DEBUG").is_some() {
                    eprintln!("wg inner {} bytes from {src_ip}", inner.len());
                }
                if !self.peers[peer_index]
                    .allowed_ips
                    .iter()
                    .any(|p| prefix_match(p, src_ip))
                {
                    return (Vec::new(), true);
                }
                self.roam(peer_index, src);
                // Receiving data can promote a rekeyed session to
                // current; flush anything queued meanwhile.
                self.drain_queued(peer_index).await;
                (vec![inner], true)
            }
            // Cookie reply consumed; no endpoint change.
            TunnResult::Done => (Vec::new(), true),
            TunnResult::Err(e) => {
                eprintln!("wireguard decapsulate error from {src:?}: {e:?}");
                (Vec::new(), false)
            }
        }
    }
}

/// gotatun transport loop: encapsulate inner packets from
/// the generic stack, decapsulate outer datagrams back into
/// it, drive peer timers.
#[allow(clippy::too_many_arguments)]
async fn run_transport(
    peers: Vec<Peer>,
    rate_limiter: Arc<RateLimiter>,
    socket: Option<Arc<UdpSocket>>,
    mtu: usize,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    mut packet_out_rx: mpsc::Receiver<Vec<u8>>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    suspended: Arc<std::sync::atomic::AtomicBool>,
    on_demand: Arc<OnDemandController>,
) {
    let is_suspended = || suspended.load(std::sync::atomic::Ordering::SeqCst);
    let mut stack = Stack {
        peers,
        rate_limiter,
        socket: socket.clone(),
        mtu,
    };
    let mut recv_buf = vec![0u8; 65536];
    let mut timer = tokio::time::interval(Duration::from_millis(200));
    // The command senders (domain re-resolution / detour
    // pumps) may all be gone for a plain socket endpoint;
    // that must not stop the transport loop.
    let mut cmd_open = true;
    loop {
        tokio::select! {
            cmd = cmd_rx.recv(), if cmd_open => {
                let Some(cmd) = cmd else {
                    cmd_open = false;
                    continue;
                };
                match cmd {
                    Cmd::UpdatePeerEndpoint { peer, endpoint } => {
                        if let Some(peer) = stack.peers.get_mut(peer) {
                            peer.endpoint = Some(endpoint);
                        }
                    }
                    Cmd::Datagram { peer, src, data } => {
                        // Inbound packet wakes a suspended device
                        // (WakeForPacket) and arms the grace window.
                        on_demand.touch_packet(is_suspended());
                        let (inner, _handled) = stack.decapsulate(peer, src, data).await;
                        for packet in inner {
                            if inner_tx.send(packet).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else { break };
                // Suspended (device Down): inner packets drop
                // until a lease/packet wake resumes.
                if !is_suspended() {
                    stack.encapsulate(&packet).await;
                }
            }
            recv = async {
                match &socket {
                    Some(socket) => socket.recv_from(&mut recv_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, src)) = recv {
                    on_demand.touch_packet(is_suspended());
                    if std::env::var_os("SINGBOX_WG_DEBUG").is_some() {
                        eprintln!("wg recv {n} bytes type={} from {src}", recv_buf.first().copied().unwrap_or(0));
                    }
                    let data = recv_buf[..n].to_vec();
                    // Demux: configured/roamed endpoint match first;
                    // unknown sources try inbound-only peers, then
                    // every peer (handshake identifies the static
                    // key; failures are dropped by gotatun).
                    let mut candidates: Vec<usize> = stack.peers.iter().enumerate()
                        .filter(|(_, p)| p.endpoint == Some(src))
                        .map(|(i, _)| i).collect();
                    if candidates.is_empty() {
                        candidates = stack.peers.iter().enumerate()
                            .filter(|(_, p)| p.endpoint.is_none())
                            .map(|(i, _)| i).collect();
                    }
                    if candidates.is_empty() {
                        candidates = (0..stack.peers.len()).collect();
                    }
                    for index in candidates {
                        let (inner, handled) =
                            stack.decapsulate(index, Some(src), data.clone()).await;
                        for packet in inner {
                            if inner_tx.send(packet).await.is_err() {
                                return;
                            }
                        }
                        if handled {
                            break;
                        }
                    }
                }
            }
            _ = timer.tick() => {
                if is_suspended() {
                    continue;
                }
                // gotatun timers: handshake retransmit, keepalive,
                // rekey (wireguard-go device timers).
                for index in 0..stack.peers.len() {
                    let out = match stack.peers[index].tunn.update_timers() {
                        Ok(Some(kind)) => Some(wg_bytes(kind)),
                        _ => None,
                    };
                    if let Some(data) = out {
                        stack.send_datagram(index, data).await;
                    }
                }
            }
        }
    }
}
