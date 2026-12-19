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
//! (device semantics, as in wireguard-go). Inner TCP runs over
//! the same smoltcp userspace stack as the tun inbound; inner
//! UDP is NATed by a small table here.
//!
//! Explicit deviations / unimplemented (error, never silent):
//! - `system: true` (OS interface) and `on_demand: true` are
//!   unimplemented and error at start; `name` alone is accepted
//!   (no-op without a system interface, as official).
//! - `tcp_congestion_control` reno/cubic select the smoltcp
//!   controller on inner TCP sockets ("" = stack default cubic;
//!   bbr errors at start); `gso: true` without system errors
//!   (official defaults gso to system).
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
//! - ICMP dialing is not exposed by the engine (official endpoint
//!   also serves icmp); ICMP packets from peers go to the stack.
//! - Peer endpoint roaming: the last authenticated source address
//!   wins (wireguard-go semantics); domain peers re-resolve every
//!   30s in the background (official re-resolves on bind update)
//!   and an initial resolution failure no longer fails start.
//! - `workers` is accepted and ignored (parallelism hint only).

use crate::stack::EndpointFlowPort;
use adapter::{channel_pair, DialContext, FlowPort, NatBehavior, PacketConn, ReplySink};
use bytes::BytesMut;
use common::UdpAddr;
use common::{msg, BoxStream, CoreError, Target};
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{PresharedKey, Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519::{PublicKey, StaticSecret};
use option::WireGuardOptions;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use transport::stack::QueueDevice;

const DEFAULT_MTU: u32 = 1408; // transport/wireguard/endpoint.go
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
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

type UdpNatMap = HashMap<(IpAddr, u16), mpsc::Sender<(UdpAddr, Vec<u8>)>>;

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
    DialTcp {
        dst: SocketAddr,
        reply: oneshot::Sender<Result<BoxStream, CoreError>>,
    },
    RegisterUdp {
        reply: oneshot::Sender<UdpRegistration>,
    },
    SendUdp {
        local_port: u16,
        dst: UdpAddr,
        payload: Vec<u8>,
    },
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

pub struct UdpRegistration {
    pub local_port: u16,
    pub src_ip: IpAddr,
    pub rx: mpsc::Receiver<(UdpAddr, Vec<u8>)>,
}

pub struct WgEndpoint {
    tag: String,
    cmd_tx: mpsc::Sender<Cmd>,
    addresses: Vec<IpAddr>,
    flow_port: Arc<EndpointFlowPort>,
}

impl WgEndpoint {
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    pub async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::DialTcp { dst, reply })
            .await
            .map_err(|_| msg(format!("wireguard endpoint {} is not ready yet", self.tag)))?;
        rx.await
            .map_err(|_| msg(format!("wireguard endpoint {} is not ready yet", self.tag)))?
    }

    /// UDP packet connection through the endpoint, bridged over a
    /// channel PacketConn (send_to destinations may vary;
    /// endpoint-independent filtering on replies).
    pub async fn listen_packet(&self) -> Result<PacketConn, CoreError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::RegisterUdp { reply })
            .await
            .map_err(|_| msg(format!("wireguard endpoint {} is not ready yet", self.tag)))?;
        let registration = rx
            .await
            .map_err(|_| msg(format!("wireguard endpoint {} is not ready yet", self.tag)))?;
        let (conn, inject_tx, mut out_rx) = channel_pair();
        let cmd_tx = self.cmd_tx.clone();
        let local_port = registration.local_port;
        tokio::spawn(async move {
            while let Some((dst, payload)) = out_rx.recv().await {
                if cmd_tx
                    .send(Cmd::SendUdp {
                        local_port,
                        dst,
                        payload,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let mut reg_rx = registration.rx;
        tokio::spawn(async move {
            while let Some((src, payload)) = reg_rx.recv().await {
                if inject_tx.send((src, payload)).await.is_err() {
                    break;
                }
            }
        });
        Ok(conn)
    }
}

pub async fn start_endpoint(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: WireGuardOptions,
) -> Result<Arc<WgEndpoint>, CoreError> {
    let mut unimplemented: Vec<String> = Vec::new();
    if options.system {
        unimplemented.push("system".into());
    }
    if options.on_demand {
        unimplemented.push("on_demand".into());
    }
    if options.tcp_congestion_control == "bbr" {
        unimplemented.push("tcp_congestion_control=bbr".into());
    }
    if options.gso == Some(true) && !options.system {
        unimplemented.push("gso".into());
    }
    if !unimplemented.is_empty() {
        return Err(msg(format!(
            "wireguard endpoint {tag}: unimplemented fields: {}",
            unimplemented.join(", ")
        )));
    }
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
    // Detour receive pumps feed datagrams into the stack task.
    for (index, peer) in peers.iter().enumerate() {
        if let Some(conn) = &peer.detour_conn {
            let conn = conn.clone();
            let cmd_tx = cmd_tx.clone();
            tokio::spawn(async move {
                while let Ok((src, data)) = conn.recv_from().await {
                    {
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
                }
            });
        }
    }
    // The smoltcp stack + gotatun state machines run on a
    // dedicated thread with a current-thread runtime (same
    // single-poll-task structure as the tun inbound stack).
    let stack_tag = tag.clone();
    let (inject_tx, inject_rx) = mpsc::channel::<Vec<u8>>(1024);
    let flow_port = EndpointFlowPort::new(addresses.clone(), mtu, inject_tx);
    let stack_flow_port = flow_port.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("wireguard runtime");
        runtime.block_on(run_stack(
            engine,
            stack_tag,
            options,
            peers,
            rate_limiter,
            socket,
            mtu,
            udp_timeout,
            cmd_rx,
            inject_rx,
            stack_flow_port,
        ));
    });
    Ok(Arc::new(WgEndpoint {
        tag,
        cmd_tx,
        addresses,
        flow_port,
    }))
}

// ---- stack task ----

enum FlowMsg {
    Data(SocketHandle, Vec<u8>),
    Eof(SocketHandle),
    Abort(SocketHandle),
}

struct TcpFlow {
    to_bridge: mpsc::Sender<Vec<u8>>,
    inbound: VecDeque<u8>,
    bridge_eof: bool,
    notified_eof: bool,
    pending: Option<oneshot::Sender<Result<BoxStream, CoreError>>>,
    deadline: Instant,
}

struct UdpReg {
    tx: mpsc::Sender<(UdpAddr, Vec<u8>)>,
    src_ip: IpAddr,
    last_seen: Instant,
    sent: HashSet<(IpAddr, u16)>,
    mappings: HashMap<(IpAddr, u16), u16>,
}

impl UdpReg {
    fn allows(&self, filtering: NatBehavior, src: IpAddr, src_port: u16) -> bool {
        match filtering {
            NatBehavior::EndpointIndependent => true,
            NatBehavior::AddressDependent => self.sent.iter().any(|(ip, _)| *ip == src),
            NatBehavior::AddressAndPortDependent => self.sent.contains(&(src, src_port)),
        }
    }
}

struct Stack {
    peers: Vec<Peer>,
    rate_limiter: Arc<RateLimiter>,
    socket: Option<Arc<UdpSocket>>,
    addresses: Vec<IpAddr>,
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

    fn src_for(&self, dst: IpAddr) -> Option<IpAddr> {
        self.addresses
            .iter()
            .copied()
            .find(|a| a.is_ipv6() == dst.is_ipv6())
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

#[allow(clippy::too_many_arguments)]
async fn run_stack(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: WireGuardOptions,
    peers: Vec<Peer>,
    rate_limiter: Arc<RateLimiter>,
    socket: Option<Arc<UdpSocket>>,
    mtu: usize,
    udp_timeout: Duration,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    mut inject_rx: mpsc::Receiver<Vec<u8>>,
    flow_port: Arc<EndpointFlowPort>,
) {
    let addresses: Vec<IpAddr> = options
        .address
        .iter()
        .filter_map(|p| p.split_once('/').and_then(|(a, _)| a.parse().ok()))
        .collect();
    let mut stack = Stack {
        peers,
        rate_limiter,
        socket: socket.clone(),
        addresses: addresses.clone(),
        mtu,
    };
    let mut device = QueueDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
        mtu,
    };
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut device,
        SmolInstant::from_millis(0),
    );
    let mut cidrs: Vec<IpCidr> = Vec::new();
    for prefix in &options.address {
        if let Some((addr, bits)) = prefix.split_once('/') {
            if let (Ok(ip), Ok(bits)) = (addr.parse::<IpAddr>(), bits.parse::<u8>()) {
                cidrs.push(IpCidr::new(IpAddress::from(ip), bits));
            }
        }
    }
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        for cidr in cidrs {
            let _ = addrs.push(cidr);
        }
    });
    for addr in &addresses {
        match addr {
            IpAddr::V4(v4) => {
                let _ = iface.routes_mut().add_default_ipv4_route(*v4);
            }
            IpAddr::V6(v6) => {
                let _ = iface.routes_mut().add_default_ipv6_route(*v6);
            }
        }
    }
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows: HashMap<SocketHandle, TcpFlow> = HashMap::new();
    let mut udp_regs: HashMap<u16, UdpReg> = HashMap::new();
    let mut udp_port_owner: HashMap<u16, u16> = HashMap::new();
    let udp_mapping = crate::stack::nat_behavior(&options.udp_mapping);
    let udp_filtering = crate::stack::nat_behavior(&options.udp_filtering);
    let tcp_congestion_control = options.tcp_congestion_control.clone();
    let (flow_tx, mut flow_rx) = mpsc::channel::<FlowMsg>(1024);
    // Server UDP NAT reply channels keyed by client (ip, port).
    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<((IpAddr, u16), UdpAddr, Vec<u8>)>(1024);
    let mut udp_nat: UdpNatMap = HashMap::new();
    let udp_nat_max = options.udp_nat_max;
    let started = Instant::now();
    let mut next_port: u16 = 49152;
    let mut alloc_port = || {
        let port = next_port;
        next_port = if next_port == u16::MAX {
            49152
        } else {
            next_port + 1
        };
        port
    };
    let mut recv_buf = vec![0u8; 65536];
    let mut timer = tokio::time::interval(Duration::from_millis(200));

    loop {
        let now = SmolInstant::from_millis(started.elapsed().as_millis() as i64);
        // Service TCP flows.
        let handles: Vec<SocketHandle> = flows.keys().copied().collect();
        for handle in handles {
            let mut remove = false;
            let mut abort = false;
            {
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                if let Some(flow) = flows.get_mut(&handle) {
                    if flow.pending.is_some() {
                        if socket.state() == tcp::State::Established {
                            let reply = flow.pending.take().unwrap();
                            let (to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(64);
                            flow.to_bridge = to_bridge;
                            let stream = bridge_stream(handle, from_stack, flow_tx.clone());
                            let _ = reply.send(Ok(stream));
                        } else if socket.state() == tcp::State::Closed
                            || Instant::now() > flow.deadline
                        {
                            let reply = flow.pending.take().unwrap();
                            let _ = reply.send(Err(msg(format!(
                                "wireguard endpoint {tag}: connect failed or timed out"
                            ))));
                            abort = true;
                            remove = true;
                        }
                    }
                    if !remove {
                        // Backpressure: recv_slice consumes and ACKs, so
                        // only read while the bridge channel has room;
                        // try_send into a full channel silently dropped
                        // payload and stalled large transfers (wireguard
                        // 256KiB interop flake).
                        while socket.can_recv() && flow.to_bridge.capacity() > 0 {
                            let mut buf = vec![0u8; 16 * 1024];
                            match socket.recv_slice(&mut buf) {
                                Ok(n) if n > 0 => {
                                    let _ = flow.to_bridge.try_send(buf[..n].to_vec());
                                }
                                _ => break,
                            }
                        }
                        while !flow.inbound.is_empty() && socket.can_send() {
                            let chunk: Vec<u8> = flow
                                .inbound
                                .drain(..flow.inbound.len().min(16 * 1024))
                                .collect();
                            match socket.send_slice(&chunk) {
                                Ok(sent) if sent < chunk.len() => {
                                    for b in chunk[sent..].iter().rev() {
                                        flow.inbound.push_front(*b);
                                    }
                                    break;
                                }
                                Ok(_) => {}
                                Err(_) => break,
                            }
                        }
                        if flow.bridge_eof && flow.inbound.is_empty() {
                            socket.close();
                        }
                        if !flow.notified_eof
                            && matches!(
                                socket.state(),
                                tcp::State::CloseWait
                                    | tcp::State::Closing
                                    | tcp::State::LastAck
                                    | tcp::State::TimeWait
                                    | tcp::State::Closed
                            )
                            && flow.to_bridge.try_send(Vec::new()).is_ok()
                        {
                            flow.notified_eof = true;
                        }
                        if socket.state() == tcp::State::Closed {
                            remove = true;
                        }
                    }
                }
            }
            if abort {
                sockets.get_mut::<tcp::Socket>(handle).abort();
            }
            if remove {
                if let Some(flow) = flows.remove(&handle) {
                    let _ = flow.to_bridge.try_send(Vec::new());
                }
                sockets.remove(handle);
            }
        }
        // UDP registration expiry (udp_timeout) and closed channels.
        let expired: Vec<u16> = udp_regs
            .iter()
            .filter(|(_, reg)| reg.tx.is_closed() || reg.last_seen.elapsed() >= udp_timeout)
            .map(|(port, _)| *port)
            .collect();
        for port in expired {
            if let Some(reg) = udp_regs.remove(&port) {
                for actual in reg.mappings.values() {
                    udp_port_owner.remove(actual);
                }
            }
        }
        udp_nat.retain(|_, tx| !tx.is_closed());

        iface.poll(now, &mut device, &mut sockets);
        while let Some(packet) = device.tx.pop_front() {
            stack.encapsulate(&packet).await;
        }

        let delay = iface
            .poll_delay(now, &sockets)
            .map(|d| Duration::from_millis(d.total_millis()))
            .unwrap_or(Duration::from_millis(100))
            .min(Duration::from_millis(100));
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    Cmd::DialTcp { dst, reply } => {
                        if stack.peer_for(dst.ip()).is_none() {
                            let _ = reply.send(Err(msg(format!(
                                "wireguard endpoint {tag}: no peer allowed_ips covers {dst}"
                            ))));
                            continue;
                        }
                        let Some(src_ip) = stack.src_for(dst.ip()) else {
                            let _ = reply.send(Err(msg(format!(
                                "wireguard endpoint {tag}: no local address for {dst}"
                            ))));
                            continue;
                        };
                        let mut socket = tcp::Socket::new(
                            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                        );
                        crate::stack::apply_congestion(&mut socket, &tcp_congestion_control);
                        let local = IpListenEndpoint {
                            addr: Some(IpAddress::from(src_ip)),
                            port: alloc_port(),
                        };
                        let remote = IpEndpoint::new(IpAddress::from(dst.ip()), dst.port());
                        if socket.connect(iface.context(), remote, local).is_err() {
                            let _ = reply.send(Err(msg(format!(
                                "wireguard endpoint {tag}: connect to {dst} failed"
                            ))));
                            continue;
                        }
                        let handle = sockets.add(socket);
                        let (to_bridge, _from_stack) = mpsc::channel::<Vec<u8>>(1);
                        flows.insert(handle, TcpFlow {
                            to_bridge,
                            inbound: VecDeque::new(),
                            bridge_eof: false,
                            notified_eof: false,
                            pending: Some(reply),
                            deadline: Instant::now() + CONNECT_TIMEOUT,
                        });
                    }
                    Cmd::RegisterUdp { reply } => {
                        let local_port = alloc_port();
                        let (tx, rx) = mpsc::channel(1024);
                        let src_ip = addresses.first().copied().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                        udp_regs.insert(
                            local_port,
                            UdpReg {
                                tx,
                                src_ip,
                                last_seen: Instant::now(),
                                sent: HashSet::new(),
                                mappings: HashMap::new(),
                            },
                        );
                        let _ = reply.send(UdpRegistration { local_port, src_ip, rx });
                    }
                    Cmd::SendUdp { local_port, dst, payload } => {
                        let dst_ip = dst.host.parse::<IpAddr>().ok();
                        if let Some(dst_ip) = dst_ip {
                            if let Some(src_ip) = stack.src_for(dst_ip) {
                                let taken: HashSet<u16> = udp_regs
                                    .keys()
                                    .copied()
                                    .chain(udp_port_owner.keys().copied())
                                    .collect();
                                let mut actual_port = local_port;
                                if let Some(reg) = udp_regs.get_mut(&local_port) {
                                    reg.last_seen = Instant::now();
                                    reg.src_ip = src_ip;
                                    reg.sent.insert((dst_ip, dst.port));
                                    if udp_mapping != NatBehavior::EndpointIndependent {
                                        let key = match udp_mapping {
                                            NatBehavior::AddressDependent => (dst_ip, 0),
                                            _ => (dst_ip, dst.port),
                                        };
                                        actual_port = match reg.mappings.get(&key) {
                                            Some(port) => *port,
                                            None => {
                                                let mut port = alloc_port();
                                                while taken.contains(&port) {
                                                    port = alloc_port();
                                                }
                                                reg.mappings.insert(key, port);
                                                udp_port_owner.insert(port, local_port);
                                                port
                                            }
                                        };
                                    }
                                }
                                let packet = common::build_udp_packet(
                                    src_ip, actual_port, dst_ip, dst.port, &payload,
                                );
                                if !packet.is_empty() {
                                    stack.encapsulate(&packet).await;
                                }
                            }
                        }
                    }
                    Cmd::UpdatePeerEndpoint { peer, endpoint } => {
                        if let Some(peer) = stack.peers.get_mut(peer) {
                            peer.endpoint = Some(endpoint);
                        }
                    }
                    Cmd::Datagram { peer, src, data } => {
                        let (inner, _handled) = stack.decapsulate(peer, src, data).await;
                        for packet in inner {
                            if flow_port.offer_return(&packet) {
                                continue;
                            }
                            handle_inner(
                                &engine, &tag, &addresses, udp_timeout, udp_nat_max,
                                &mut device, &mut sockets, &mut flows, &flow_tx,
                                &mut udp_regs, &udp_port_owner, &mut udp_nat, &udp_reply_tx,
                                udp_mapping, udp_filtering, &tcp_congestion_control, packet,
                            );
                        }
                    }
                }
            }
            injected = inject_rx.recv() => {
                if let Some(packet) = injected {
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
                            if flow_port.offer_return(&packet) {
                                continue;
                            }
                            handle_inner(
                                &engine, &tag, &addresses, udp_timeout, udp_nat_max,
                                &mut device, &mut sockets, &mut flows, &flow_tx,
                                &mut udp_regs, &udp_port_owner, &mut udp_nat, &udp_reply_tx,
                                udp_mapping, udp_filtering, &tcp_congestion_control, packet,
                            );
                        }
                        if handled {
                            break;
                        }
                    }
                }
            }
            reply = udp_reply_rx.recv() => {
                if let Some(((client_ip, client_port), source, payload)) = reply {
                    if let Ok(src_ip) = source.host.parse::<IpAddr>() {
                        let packet = common::build_udp_packet(
                            src_ip, source.port, client_ip, client_port, &payload,
                        );
                        if !packet.is_empty() {
                            stack.encapsulate(&packet).await;
                        }
                    }
                }
            }
            msg = flow_rx.recv() => {
                match msg {
                    Some(FlowMsg::Data(handle, data)) => {
                        if let Some(flow) = flows.get_mut(&handle) {
                            flow.inbound.extend(data);
                        }
                    }
                    Some(FlowMsg::Eof(handle)) => {
                        if let Some(flow) = flows.get_mut(&handle) {
                            flow.bridge_eof = true;
                        }
                    }
                    Some(FlowMsg::Abort(handle)) => {
                        if flows.remove(&handle).is_some() {
                            sockets.get_mut::<tcp::Socket>(handle).abort();
                            sockets.remove(handle);
                        }
                    }
                    None => break,
                }
            }
            _ = timer.tick() => {
                // gotatun timers: handshake retransmit, keepalive,
                // rekey (wireguard-go device timers). An expired
                // handshake surfaces as Err(ConnectionExpired); the
                // next outgoing packet starts a fresh handshake.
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
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

/// Inner packet from a peer: UDP to a registered local port is
/// delivered to that packet connection; unsolicited UDP is
/// forwarded through the engine NAT and unsolicited TCP SYN is
/// accepted and dialed through route rules (official
/// JudgeFlow/NewConnectionEx); everything else (TCP replies,
/// ICMP) goes to the smoltcp stack.
#[allow(clippy::too_many_arguments)]
fn handle_inner(
    engine: &Arc<dyn DialContext>,
    tag: &str,
    addresses: &[IpAddr],
    udp_timeout: Duration,
    udp_nat_max: u32,
    device: &mut QueueDevice,
    sockets: &mut SocketSet,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_tx: &mpsc::Sender<FlowMsg>,
    udp_regs: &mut HashMap<u16, UdpReg>,
    udp_port_owner: &HashMap<u16, u16>,
    udp_nat: &mut UdpNatMap,
    udp_reply_tx: &mpsc::Sender<((IpAddr, u16), UdpAddr, Vec<u8>)>,
    udp_mapping: NatBehavior,
    udp_filtering: NatBehavior,
    tcp_congestion_control: &str,
    packet: Vec<u8>,
) {
    if let Some(parsed) = transport::stack::parse_ip(&packet) {
        let payload = &packet[parsed.payload_offset.min(packet.len())..];
        if parsed.protocol == 17 && payload.len() >= 8 {
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            let base_port = if udp_regs.contains_key(&dst_port) {
                Some(dst_port)
            } else {
                udp_port_owner.get(&dst_port).copied()
            };
            if let Some(reg) = base_port.and_then(|port| udp_regs.get_mut(&port)) {
                if reg.allows(udp_filtering, parsed.src, src_port) {
                    reg.last_seen = Instant::now();
                    let _ = reg.tx.try_send((
                        UdpAddr::new(parsed.src.to_string(), src_port),
                        payload[8..].to_vec(),
                    ));
                }
                return;
            }
            // Unsolicited UDP: engine NAT forwarding. Own tunnel
            // address rewritten to loopback (JudgeHostFlow).
            let client = (parsed.src, src_port);
            let reply_tx = udp_nat.entry(client).or_insert_with(|| {
                let (tx, mut rx) = mpsc::channel::<(UdpAddr, Vec<u8>)>(1024);
                let udp_reply_tx = udp_reply_tx.clone();
                tokio::spawn(async move {
                    while let Some((source, payload)) = rx.recv().await {
                        if udp_reply_tx.send((client, source, payload)).await.is_err() {
                            break;
                        }
                    }
                });
                tx
            });
            let dst_host = if addresses.contains(&parsed.dst) {
                if parsed.dst.is_ipv6() {
                    "::1".to_string()
                } else {
                    "127.0.0.1".to_string()
                }
            } else {
                parsed.dst.to_string()
            };
            let engine = engine.clone();
            let inbound = tag.to_string();
            let dst = UdpAddr::new(dst_host, dst_port);
            let payload = payload[8..].to_vec();
            let sink = ReplySink::Channel(reply_tx.clone());
            tokio::spawn(async move {
                let _ = engine
                    .udp_forward(
                        &inbound,
                        client,
                        &dst,
                        &payload,
                        udp_timeout,
                        udp_mapping,
                        udp_filtering,
                        udp_nat_max,
                        sink,
                    )
                    .await;
            });
            return;
        }
        if parsed.protocol == 6 && payload.len() >= 20 {
            let flags = payload[13];
            if flags & 0x02 != 0 && flags & 0x10 == 0 {
                let src_port = u16::from_be_bytes([payload[0], payload[1]]);
                let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
                let known = flows.keys().any(|handle| {
                    let socket = sockets.get::<tcp::Socket>(*handle);
                    socket.remote_endpoint()
                        == Some(IpEndpoint::new(IpAddress::from(parsed.src), src_port))
                        && socket.local_endpoint().map(|e| e.port) == Some(dst_port)
                });
                if !known {
                    let mut socket = tcp::Socket::new(
                        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                    );
                    crate::stack::apply_congestion(&mut socket, tcp_congestion_control);
                    let listen = IpListenEndpoint {
                        addr: Some(IpAddress::from(parsed.dst)),
                        port: dst_port,
                    };
                    if socket.listen(listen).is_ok() {
                        let handle = sockets.add(socket);
                        let (to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(64);
                        flows.insert(
                            handle,
                            TcpFlow {
                                to_bridge,
                                inbound: VecDeque::new(),
                                bridge_eof: false,
                                notified_eof: false,
                                pending: None,
                                deadline: Instant::now() + CONNECT_TIMEOUT,
                            },
                        );
                        let stream = bridge_stream(handle, from_stack, flow_tx.clone());
                        let engine = engine.clone();
                        let dst_host = if addresses.contains(&parsed.dst) {
                            if parsed.dst.is_ipv6() {
                                "::1".to_string()
                            } else {
                                "127.0.0.1".to_string()
                            }
                        } else {
                            parsed.dst.to_string()
                        };
                        let target = Target {
                            host: dst_host,
                            port: dst_port,
                            network: "tcp".into(),
                            inbound: tag.to_string(),
                            meta: common::TargetMeta {
                                source_ip: Some(parsed.src),
                                source_port: Some(src_port),
                                ..Default::default()
                            },
                        };
                        tokio::spawn(async move {
                            if let Ok(upstream) = engine.dial(&target).await {
                                let (mut a_read, mut a_write) = tokio::io::split(stream);
                                let (mut b_read, mut b_write) = tokio::io::split(upstream);
                                let _ = tokio::join!(
                                    async {
                                        let _ = tokio::io::copy(&mut a_read, &mut b_write).await;
                                        let _ = b_write.shutdown().await;
                                    },
                                    async {
                                        let _ = tokio::io::copy(&mut b_read, &mut a_write).await;
                                        let _ = a_write.shutdown().await;
                                    },
                                );
                            }
                        });
                    }
                }
            }
        }
    }
    device.rx.push_back(packet);
}

/// Bridge a stack TCP flow to an async stream (duplex pair).
fn bridge_stream(
    handle: SocketHandle,
    mut from_stack: mpsc::Receiver<Vec<u8>>,
    to_stack: mpsc::Sender<FlowMsg>,
) -> BoxStream {
    let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        let mut stack_eof = false;
        loop {
            tokio::select! {
                chunk = from_stack.recv(), if !stack_eof => {
                    match chunk {
                        Some(data) if !data.is_empty() => {
                            if server_side.write_all(&data).await.is_err() {
                                let _ = to_stack.send(FlowMsg::Abort(handle)).await;
                                return;
                            }
                        }
                        _ => {
                            stack_eof = true;
                            let _ = server_side.shutdown().await;
                        }
                    }
                }
                read = server_side.read(&mut buf) => {
                    match read {
                        Ok(0) | Err(_) => {
                            let _ = to_stack.send(FlowMsg::Eof(handle)).await;
                            if stack_eof {
                                return;
                            }
                            // Keep draining stack -> client until EOF.
                            loop {
                                match from_stack.recv().await {
                                    Some(data) if !data.is_empty() => {
                                        if server_side.write_all(&data).await.is_err() {
                                            return;
                                        }
                                    }
                                    _ => return,
                                }
                            }
                        }
                        Ok(n) => {
                            if to_stack.send(FlowMsg::Data(handle, buf[..n].to_vec())).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        }
    });
    Box::pin(client_side)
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
        Some(self.flow_port.clone() as Arc<dyn FlowPort>)
    }
    fn local_addresses(&self) -> Vec<IpAddr> {
        self.addresses.clone()
    }
}
